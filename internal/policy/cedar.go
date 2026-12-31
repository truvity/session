// Package policy decides who may reach a route with Cedar, as a library (decisions 0007 and 0051). The policy is a plain document
// of the source port: a JSON object of a Cedar schema and the policies by id, the payload shape of atom's policy bundle without the
// signature around it. The engine reads it through the source port, validates it against its schema in strict mode and swaps it in
// atomically. A failed reload keeps the last good set, a cold start without a valid set is refused, and every decision carries the
// SHA-384 digest of the bytes of the document its set was made from. A decision does no I/O.
//
// Nothing in the document is signed. Trust in it comes from the way it is delivered: who may write the source it is read from, and
// the workload identity of the process that reads it (decision 0051).
//
// The entities of a decision come from the session the check already read and from the route (docs/policy.md):
//
//	principal  User::"<subject>"     attrs { issuer, email, name, groups: Set<String> }, parents Group::"<g>" for every group
//	action     Action::"<METHOD>"    GET, POST, ... as the proxy saw it; the bundle's schema declares the actions
//	resource   Route::"<route name>" attrs { site, mode }
//	context    { path, method }
//
// Schema is the schema these entities fit. A bundle's schema may differ; a request that does not fit it is a misfit and a denial.
package policy

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"sync/atomic"
	"time"

	"atoom.id/common/age"
	atpolicy "atoom.id/policy"
	sourcev1 "atoom.id/source/gen/atoom/source/v1alpha1"
	"atoom.id/source/gen/atoom/source/v1alpha1/sourcev1alpha1connect"
	"connectrpc.com/connect"
	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/x/exp/ast"

	"github.com/truvity/session/core"
)

// Schema is the Cedar schema of the entities session gives a decision: the schema of the example bundle
// (examples/policy-bundle.json). The actions are the HTTP methods; a bundle that serves other methods declares them.
const Schema = `entity Group;
entity User in [Group] {
  issuer: String,
  email: String,
  name: String,
  groups: Set<String>,
};
entity Route {
  site: String,
  mode: String,
};
action "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS" appliesTo {
  principal: [User],
  resource: [Route],
  context: { path: String, method: String },
};
`

// The defaults of Options.
const (
	// DefaultMinInterval is the least time between two reads of the source by Run.
	DefaultMinInterval = time.Second
	// DefaultPollEvery is how often Run reads a POLL source that gives no poll_after, and how often it reads a NOTIFY source while
	// its watch cannot be opened.
	DefaultPollEvery = 30 * time.Second
	// readTimeout bounds one call to the source.
	readTimeout = 10 * time.Second
)

// Options are what Start needs.
type Options struct {
	// Source is the client of the source port that serves the document.
	Source sourcev1alpha1connect.SourceServiceClient
	// Name is the document of the policy (the site file's policy.document). Required.
	Name string
	// MinInterval is the least time between two reads by Run; DefaultMinInterval when zero.
	MinInterval time.Duration
	// PollEvery: see DefaultPollEvery; used when zero.
	PollEvery time.Duration
	// Log, when set, is told of every reload that is not unchanged; slog's default when nil.
	Log *slog.Logger
	// Now is the time by which ReloadIfDue decides; time.Now when nil.
	Now func() time.Time
}

// held is a compiled policy set and the digest of the bytes it was made from.
type held struct {
	set    *atpolicy.Set
	digest string
}

// Engine keeps the policy set of one document in force, as core.Policy.
type Engine struct {
	opts    Options
	log     *slog.Logger
	current atomic.Pointer[held]

	gate      chan struct{} // holds one value: one pass at a time, and a wait for it that can be given up
	version   string        // the version label of the source for the set in force
	last      time.Time     // the time of the last read by Run
	pollAfter time.Duration
	tried     time.Time // when the last pass began
	away      bool      // the last pass did not reach the document
}

// Start reads and compiles the document once. A cold start without a valid set is refused.
func Start(ctx context.Context, o Options) (*Engine, error) {
	if o.Source == nil {
		return nil, errors.New("policy: Options.Source is required")
	}
	if o.Name == "" {
		return nil, errors.New("policy: Options.Name is required: the document of the policy")
	}
	if o.MinInterval <= 0 {
		o.MinInterval = DefaultMinInterval
	}
	if o.PollEvery <= 0 {
		o.PollEvery = DefaultPollEvery
	}
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	e := &Engine{opts: o, log: log, gate: make(chan struct{}, 1)}
	if out := e.Reload(ctx); out.Result != atpolicy.Applied {
		return nil, fmt.Errorf("policy: no valid policy document %q at start: %w", o.Name, out.Err)
	}
	return e, nil
}

// Digest is the digest of the set in force: the SHA-384 of the bytes of its document, in lower-case hex.
func (e *Engine) Digest() string { return e.current.Load().digest }

// Reload is one pass: read the document, compile it and swap the set in, or keep the set in force. It is safe to call at any time;
// Run calls it. A document that does not parse, does not validate or is not a plain Cedar bundle is Rejected, and the set stays.
func (e *Engine) Reload(ctx context.Context) atpolicy.Outcome {
	e.gate <- struct{}{}
	defer func() { <-e.gate }()
	return e.reload(ctx)
}

// ReloadIfDue makes one pass when the time after which the source is to be read again has passed since the last one began: the
// source's poll_after, else PollEvery, at least MinInterval, and at least PollEvery after a pass that did not reach the document.
// It is for a process that can stand still, such as an AWS Lambda function, where the timer of Run does not advance: the age is
// that of atoom's package age, which counts that time. It is called before a decision, and ctx bounds the wait for a pass of Run
// and the call to the source, not the compiling of a new document. A pass that fails or is cut off keeps the set in force, as
// Reload does.
func (e *Engine) ReloadIfDue(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	select {
	case e.gate <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-e.gate }()
	every := e.opts.PollEvery
	if e.pollAfter > 0 && (!e.away || e.pollAfter > every) {
		every = e.pollAfter
	}
	if age.Of(e.opts.Now(), e.tried) < max(every, e.opts.MinInterval) {
		return
	}
	e.reload(ctx)
}

// reload is Reload with the gate held.
func (e *Engine) reload(ctx context.Context) atpolicy.Outcome {
	e.tried = e.opts.Now()
	out := e.pass(ctx)
	e.away = out.Result == atpolicy.Unavailable
	if cur := e.current.Load(); cur != nil {
		out.Digest = cur.digest
	}
	if out.Result != atpolicy.Unchanged {
		level := slog.LevelInfo
		if out.Result != atpolicy.Applied {
			level = slog.LevelWarn
		}
		attrs := []any{"document", e.opts.Name, "result", out.Result.String(), "digest", out.Digest}
		if out.Err != nil {
			attrs = append(attrs, "error", out.Err.Error())
		}
		e.log.Log(context.Background(), level, "policy document", attrs...)
	}
	return out
}

func (e *Engine) pass(ctx context.Context) atpolicy.Outcome {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	resp, err := e.opts.Source.Read(ctx, connect.NewRequest(&sourcev1.ReadRequest{Name: e.opts.Name, IfNoneMatch: e.version}))
	if err != nil {
		return atpolicy.Outcome{Result: atpolicy.Unavailable, Err: fmt.Errorf("policy: read %q: %w", e.opts.Name, err)}
	}
	m := resp.Msg
	if pa := m.GetPollAfter(); pa != nil {
		e.pollAfter = pa.AsDuration()
	}
	cur := e.current.Load()
	if m.GetUnchanged() {
		if cur != nil {
			return atpolicy.Outcome{Result: atpolicy.Unchanged}
		}
		return atpolicy.Outcome{Result: atpolicy.Unavailable, Err: errors.New("policy: the source answered unchanged with nothing in force")}
	}
	data := m.GetData()
	sum := sha512.Sum384(data)
	digest := hex.EncodeToString(sum[:])
	if cur != nil && cur.digest == digest {
		e.version = m.GetVersion()
		return atpolicy.Outcome{Result: atpolicy.Unchanged}
	}
	compiled, err := Compile(data)
	if err != nil {
		return atpolicy.Outcome{Result: atpolicy.Rejected, Err: err}
	}
	e.current.Store(&held{set: compiled, digest: digest})
	e.version = m.GetVersion()
	return atpolicy.Outcome{Result: atpolicy.Applied}
}

// Compile reads a plain policy document and compiles it: a JSON object of the Cedar schema and the policies by id (atoom's
// ParseBundle shape), every policy checked against the schema in strict mode. A document that is a signed bundle is refused with a
// message that says so: policy documents are no longer signed (decision 0051).
func Compile(doc []byte) (*atpolicy.Set, error) {
	if looksSigned(doc) {
		return nil, errors.New("policy: the document is a signed bundle (a JWS); policy documents are plain Cedar bundles now, " +
			"unsigned: publish the JSON object of the schema and the policies, which is the payload of the signed bundle")
	}
	b, err := atpolicy.ParseBundle(doc)
	if err != nil {
		return nil, err
	}
	set, err := atpolicy.Compile(b)
	if err != nil {
		return nil, err
	}
	if err := checkFields(b); err != nil {
		return nil, err
	}
	return set, nil
}

// fields are the attributes Request gives each variable of a policy. A document's schema may declare more; a policy may not read them
// (decision 0060).
var fields = map[string][]string{
	"principal": {"issuer", "email", "name", "groups"},
	"resource":  {"site", "mode"},
	"context":   {"path", "method"},
}

// checkFields refuses a policy that reads, or tests with `has`, anything but a field of fields, directly on its variable.
func checkFields(b *atpolicy.Bundle) error {
	ids := make([]string, 0, len(b.Policies))
	for id := range b.Policies {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		var p cedar.Policy
		if err := p.UnmarshalCedar([]byte(b.Policies[id])); err != nil {
			return fmt.Errorf("policy: %s: %w", id, err)
		}
		if field := unprovided((*ast.Policy)(p.AST())); field != "" {
			return &atpolicy.Fault{Class: atpolicy.ClassValidation, ID: id, Rule: "reads " + field + ", a field that session does not provide"}
		}
	}
	return nil
}

// unprovided walks the conditions of a policy and names the first field it reads, or tests with `has`, that Request does not give,
// or "". A scope reads no field, and an annotation is not read by a decision.
func unprovided(p *ast.Policy) string {
	var found string
	look := func(n ast.IsNode) bool {
		var op ast.StrOpNode
		switch t := n.(type) {
		case ast.NodeTypeAccess:
			op = t.StrOpNode
		case ast.NodeTypeHas:
			op = t.StrOpNode
		case ast.NodeTypeGetTag, ast.NodeTypeHasTag: // No entity of a request has tags.
			found = "a tag"
			return false
		default:
			return found == ""
		}
		v, ok := op.Arg.(ast.NodeTypeVariable)
		switch {
		case !ok:
			found = "the field " + strconv.Quote(string(op.Value)) + " of something other than principal, resource or context"
		case !slices.Contains(fields[string(v.Name)], string(op.Value)):
			found = string(v.Name) + "." + string(op.Value)
		}
		return found == ""
	}
	for _, c := range p.Conditions {
		ast.Inspect(ast.NewNode(c.Body), look)
	}
	return found
}

// looksSigned says whether doc is a signed document of atoom's format (a JSON object with payload and signatures). It decides only
// which message to give.
func looksSigned(doc []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(doc, &top) != nil {
		return false
	}
	_, hasP := top["payload"]
	_, hasS := top["signatures"]
	return hasP && hasS
}

// Run keeps the set current, as the source says it can, until ctx ends: NOTIFY, a watch of the document and a read after each
// message; POLL, a read after poll_after; NONE, nothing (a Lambda layer does not change), and Run returns at once. Two reads are at
// least MinInterval apart. A failed read or a refused document keeps the set in force.
func (e *Engine) Run(ctx context.Context) error {
	caps, err := e.opts.Source.Capabilities(ctx, connect.NewRequest(&sourcev1.CapabilitiesRequest{}))
	if err != nil {
		return fmt.Errorf("policy: the capabilities of the source: %w", err)
	}
	switch caps.Msg.GetWatch() {
	case sourcev1.Watch_NONE:
		return nil
	case sourcev1.Watch_NOTIFY:
		return e.runWatch(ctx)
	default:
		return e.runPoll(ctx)
	}
}

// throttled waits until MinInterval has passed since the last read, then reads. It returns false when ctx ended.
func (e *Engine) throttled(ctx context.Context) bool {
	if wait := time.Until(e.last.Add(e.opts.MinInterval)); wait > 0 {
		if !sleep(ctx, wait) {
			return false
		}
	}
	e.last = time.Now()
	e.Reload(ctx)
	return ctx.Err() == nil
}

func (e *Engine) runPoll(ctx context.Context) error {
	for {
		wait := e.opts.PollEvery
		if d := e.pollAfterHeld(); d > 0 {
			wait = d
		}
		if !sleep(ctx, max(wait, e.opts.MinInterval)) || !e.throttled(ctx) {
			return nil
		}
	}
}

func (e *Engine) runWatch(ctx context.Context) error {
	for ctx.Err() == nil {
		stream, err := e.opts.Source.Watch(ctx, connect.NewRequest(&sourcev1.SourceWatchRequest{Name: e.opts.Name}))
		if err != nil {
			// The watch cannot be opened: read on a timer until it can.
			if !sleep(ctx, e.opts.PollEvery) || !e.throttled(ctx) {
				return nil
			}
			continue
		}
		// A change may have come between the last read and the opening of the watch.
		if !e.throttled(ctx) {
			_ = stream.Close()
			return nil
		}
		for stream.Receive() {
			if !e.throttled(ctx) {
				_ = stream.Close()
				return nil
			}
		}
		_ = stream.Close()
		if !sleep(ctx, e.opts.MinInterval) {
			return nil
		}
	}
	return nil
}

func (e *Engine) pollAfterHeld() time.Duration {
	e.gate <- struct{}{}
	defer func() { <-e.gate }()
	return e.pollAfter
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Request builds the Cedar request and entities of a check.
func Request(in core.PolicyInput) atpolicy.Request {
	user := cedar.NewEntityUID("User", cedar.String(in.Subject))
	route := cedar.NewEntityUID("Route", cedar.String(in.Route.Name))
	groups := make([]cedar.Value, 0, len(in.Claims.Groups))
	parents := make([]cedar.EntityUID, 0, len(in.Claims.Groups))
	entities := cedar.EntityMap{}
	for _, g := range in.Claims.Groups {
		groups = append(groups, cedar.String(g))
		gid := cedar.NewEntityUID("Group", cedar.String(g))
		parents = append(parents, gid)
		entities[gid] = cedar.Entity{UID: gid}
	}
	entities[user] = cedar.Entity{UID: user, Parents: cedar.NewEntityUIDSet(parents...), Attributes: cedar.NewRecord(cedar.RecordMap{
		"issuer": cedar.String(in.Issuer),
		"email":  cedar.String(in.Claims.Email),
		"name":   cedar.String(in.Claims.Name),
		"groups": cedar.NewSet(groups...),
	})}
	entities[route] = cedar.Entity{UID: route, Attributes: cedar.NewRecord(cedar.RecordMap{
		"site": cedar.String(in.Site),
		"mode": cedar.String(string(in.Route.Mode)),
	})}
	return atpolicy.Request{
		Principal: user,
		Action:    cedar.NewEntityUID("Action", cedar.String(in.Method)),
		Resource:  route,
		Context: cedar.NewRecord(cedar.RecordMap{
			"path":   cedar.String(in.Path),
			"method": cedar.String(in.Method),
		}),
		Entities: entities,
	}
}

// Decide implements core.Policy. A policy that errors counts as neither permit nor forbid, as Cedar defines. A request that
// does not fit the bundle's schema (an action it does not declare, say) is a denial with Misfit set. The result carries the digest of
// the set that decided.
func (e *Engine) Decide(_ context.Context, in core.PolicyInput) (core.PolicyResult, error) {
	cur := e.current.Load()
	d, err := cur.set.Decide(Request(in))
	var misfit *atpolicy.Misfit
	if errors.As(err, &misfit) {
		return core.PolicyResult{Allow: false, Misfit: true, Digest: cur.digest}, nil
	}
	if err != nil {
		return core.PolicyResult{}, err
	}
	return core.PolicyResult{Allow: d.Allow, Digest: cur.digest}, nil
}

var _ core.Policy = (*Engine)(nil)
