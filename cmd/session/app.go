package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	awskmsapi "github.com/aws/aws-sdk-go-v2/service/kms"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"

	tokenv1 "atoom.id/blocks/token/gen/atoom/token/v1alpha1"
	"atoom.id/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"atoom.id/key/awskms"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	sourcev1 "atoom.id/source/gen/atoom/source/v1alpha1"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/envoy"
	"github.com/truvity/session/internal/exchange"
	"github.com/truvity/session/internal/nginx"
	"github.com/truvity/session/internal/policy"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/site"
	"github.com/truvity/session/internal/sites"
	"github.com/truvity/session/internal/telemetry"
)

// app is an installation (decision 0039): the drivers it shares, and its sites, each loaded on its own.
type app struct {
	f   serveFlags
	cfg aws.Config
	// src is the source port, which serves every site file and every bundle of the installation.
	src   *atoomx.Source
	store *atoomx.Store
	// routed is the one key client in front of the key drivers: every site's signing keys and the installation's wrapping key.
	routed keyv1alpha1connect.KeyStoreServiceClient
	// minter is a `session mint` run: it holds the root with the right to make pairs only, and no wrapping key, no anchor key and no
	// seal block (decision 0052).
	minter bool
	// pairs notes the pair calls of the minter's KMS client (the request ids); nil unless the root is on the awskms driver of a minter.
	pairs *pairCalls
	// anchors are the sites whose client assertion is on one anchor key (--anchor-client-assertion).
	anchors map[string]bool
	// hostKeys are the public keys of the retired slots that the JWKS still publishes (--overlap-key), by site and purpose.
	hostKeys map[string]map[string][]*tokenv1.HostKey
	// transport is the audit transport, one for the installation; each site has its own emitter over it.
	transport transportv1alpha1connect.TransportServiceClient
	// auditAway is true while the connection of --audit-nats is not up; the other transports keep no connection and leave it false.
	auditAway atomic.Bool
	// installation is the installation's name; names the sites it serves, in order.
	installation string
	names        []string
	// legacyDoc is the site file of an installation without --site (the YAML), read once to learn the site's name; nil with --site.
	legacyDoc []byte
	// files are the site files openInstallation read to learn which purposes each site uses, by site, so that loadSite does not read
	// them twice.
	files map[string]siteRead
	// emailHeaders are the email_header of each of those files, "" for a site with none.
	emailHeaders []string
	sites        []*siteApp
	table        *sites.Table
	// byName finds a site (*sites.Site) by the scope of a key call, from before its rings are opened, to count a pair that does not open.
	byName  sync.Map
	closers []func()
	// erase is the site `session site erase` is offboarding: it joins the sites the flags name, so that the flags of the installation
	// as it was serving it are accepted, and the installation is not read for its site file.
	erase string
	// auditOut is where the lines driver (--audit-stdout) writes; os.Stdout when nil.
	auditOut io.Writer
	// start is the wait for a key store that is not available while `session serve` starts (startwait.go); nil in every other command.
	start *startWait
	// dataKeysLooked are the sites whose marker the guard of --data-keys has read and found to fit, and dataKeysMarked those that
	// have one (datakeys.go).
	dataKeysLooked, dataKeysMarked map[string]bool
	// limits are the limits of the ports, nil for defaultLimits; a test sets short times.
	limits *serveLimits
}

// siteRead is a site file as openInstallation read it: the document, or the reason it could not be read.
type siteRead struct {
	doc []byte
	err error
}

// siteApp is one site as the process runs it: its core and sign-in handler, its blocks and the runners beside the servers.
type siteApp struct {
	name   string
	site   *sites.Site
	core   *core.Core
	signin *signin.Handler
	file   *site.File
	signer signin.Signer
	ident  signin.Signer
	// sealer is the site's seal block, over its data keys (startkeys.go).
	sealer *sealer.Sealer
	// tokens are the token blocks of the site that hold a ring: the wrapped rings', and the anchor client assertion's when the site
	// has one.
	tokens []tokenv1alpha1connect.TokenServiceClient
	// keyRing sends the audit records of the changes of the site's rings, in the background.
	keyRing *audit.KeyRing
	// runners run beside the servers until the context ends: the policy loader's refresh, and in serve the rings' Reconcile.
	runners []func(context.Context) error
	// policy is the site's policy engine, nil when the site file names no policy. The authorizer reloads it when it is due.
	policy  *policy.Engine
	closers []func()
}

func (s *siteApp) close() {
	for i := len(s.closers) - 1; i >= 0; i-- {
		s.closers[i]()
	}
	s.closers = nil
}

func (a *app) close() {
	for _, s := range slices.Backward(a.sites) {
		s.close()
	}
	for i := len(a.closers) - 1; i >= 0; i-- {
		a.closers[i]()
	}
}

// build starts the installation: the drivers it shares, then each site on its own (decision 0039, D4). A site that fails any step
// is not served: its host answers 503, the reason is logged and session_site_up{site} is 0. The start fails only when no site can
// be served, or when the key store stays away for as long as a start waits for it: then no site starts without its keys (decision
// 0070). With serve false (the authorizer, `ring`, `site erase`) the sites have no sign-in handler, and nothing waits; the
// authorizer tries to open the pairs that sign now, best effort (decision 0075).
func build(ctx context.Context, f serveFlags, serve bool) (*app, error) {
	// A Lambda execution environment is frozen between requests, and its monotonic clock does not count that time: what the seal and
	// token blocks keep for a time is timed by the wall clock (decision 0075). Since atoom 0.43.0 the blocks count that time
	// themselves for their opened keys and pairs, but not for every limit: the seal block repeats its notice of an untrusted item
	// (internal/sealer/clock_test.go holds this), the token block ends the wait before a next try, and session's own limit of the
	// lines of sealFacts, by the monotonic clock of a time.Now.
	if f.harden.Place.Lambda() && f.clock == nil {
		f.clock = wallClock
	}
	a := &app{f: f}
	if serve {
		a.start = newStartWait(f.harden.Place.Lambda())
	}
	defer a.start.done()
	ok := false
	defer func() {
		if !ok {
			a.close()
		}
	}()
	if err := a.openInstallation(ctx); err != nil {
		return nil, err
	}
	// Under the root a store that does not fit the flags stops the whole start (decision 0073). Wrapped data keys are checked site
	// by site, in openSigning.
	if err := a.guardDataKeys(ctx); err != nil {
		return nil, err
	}
	// A site that the defaults must not open stops the whole start, not only that site (decision 0068). Any other failure of the
	// look is the site's own: openSigning looks again.
	for _, name := range a.names {
		if err := a.refuseEarlierData(ctx, name); errors.Is(err, errEarlierData) {
			return nil, err
		}
	}
	var list []*sites.Site
	for _, name := range a.names {
		sa, st, err := a.startSite(ctx, name, serve)
		if err != nil {
			return nil, err
		}
		if sa != nil {
			a.sites = append(a.sites, sa)
		}
		list = append(list, st)
	}
	table, err := sites.New(list, sites.Options{AnyHost: len(f.sites) == 0, MoveUnfinished: f.moveUnfinished(),
		AuditAway: a.auditAway.Load})
	if err != nil {
		return nil, err
	}
	a.table = table
	if err := f.telemetry.Observe(telemetry.Families(), table.Samples); err != nil {
		return nil, err
	}
	var failed []string
	for _, st := range list {
		if st.Served() {
			slog.Info("site", "site", st.Name, "host", st.Host, "served", true)
			continue
		}
		slog.Error("site not served", "site", st.Name, "host", st.Host, "error", st.Err.Error())
		failed = append(failed, st.Name+": "+st.Err.Error())
	}
	if table.Served() == 0 {
		return nil, fmt.Errorf("no site can be served: %s", strings.Join(failed, "; "))
	}
	if f.opensPairs {
		a.openPairsAtStart(ctx)
	}
	ok = true
	return a, nil
}

// openInstallation mounts what the sites share: the source, the store, the key drivers and the one key client over them, and the
// audit transport. It reads the site files only to learn which key purposes each site uses (a.logins), and, without --site, the name of the one site.
func (a *app) openInstallation(ctx context.Context) error {
	f := a.f
	names, err := f.siteNames()
	if err != nil {
		return err
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	a.cfg = cfg
	if a.erase != "" && !slices.Contains(names, a.erase) {
		names = append(names, a.erase)
	}
	// The offboarding of a site reads no site file, so it needs no source unless it is asked to look at the one of an installation
	// without --site (siteErase).
	if a.erase == "" || f.configDir != "" || f.sourceAppConfig != "" {
		src, err := openSource(f, cfg)
		if err != nil {
			return err
		}
		a.src = src
		a.closers = append(a.closers, src.Stop)
	}
	if len(names) == 0 {
		// An installation without --site is the one site of the document site, whose file names it.
		doc, err := a.siteText(ctx, "")
		if err != nil {
			return err
		}
		sf, err := site.Parse(doc)
		if err != nil {
			return err
		}
		a.legacyDoc, names = doc, []string{sf.Site}
	}
	a.names = names
	a.installation = f.installation
	if a.installation == "" {
		a.installation = names[0]
	}
	if err := signin.CheckKeyFlags(f.keys); err != nil {
		return err
	}
	if a.store = f.sharedStore; a.store == nil {
		st, err := openStore(ctx, cfg, f)
		if err != nil {
			return err
		}
		a.store = st
		a.closers = append(a.closers, st.Stop)
	}
	// A site has a client assertion only when it has an issuer people sign in at (logins), and it is on an anchor key only when
	// --anchor-client-assertion names it.
	logins := a.logins(ctx, names)
	a.anchors = map[string]bool{}
	for _, s := range f.anchorSites {
		if !slices.Contains(names, s) {
			return fmt.Errorf("--anchor-client-assertion %q is not a site of this installation (%s)", s, strings.Join(names, ", "))
		}
		if !logins[s] {
			return fmt.Errorf("--anchor-client-assertion %q: the site's issuers are all verify-only (login: false), so it has no client assertion", s)
		}
		a.anchors[s] = true
	}
	// The wrapping key and the anchor keys are key-port keys that --key names; the root and the keys of the overlap are not. Under the
	// root the data root stands where the wrapping key stood, and takes the root's driver and key.
	var slots, keySlots []atoomx.KeySlot
	keySlots = sealer.KeySlotsFor(f.dataKeyMode(), a.installation)
	for _, s := range names {
		if a.anchors[s] {
			keySlots = append(keySlots, signin.KeySlots(s)...)
		}
	}
	// A minter holds the root and nothing else: it accepts serve's --key values (they are checked) and opens none of those keys.
	if !a.minter {
		slots = append(slots, keySlots...)
	}
	rootOp := purpose.Decrypt
	if a.minter {
		rootOp = purpose.Encrypt
	}
	var rootChoice atoomx.KeyChoice
	if f.rootKey != "" || f.rootInstallation != "" {
		if rootChoice, err = f.rootChoice(); err != nil {
			return err
		}
		slots = append(slots, sealer.RootKeySlot(a.installation, rootOp))
	}
	overlap, err := parseOverlapKeys(f.overlapKeys, names)
	if err != nil {
		return err
	}
	for _, o := range overlap {
		if a.minter {
			break
		}
		slots = append(slots, atoomx.KeySlot{Site: o.site, Slot: o.name, Declaration: purpose.Declaration{Name: o.name, Algorithm: purpose.ES256}})
	}
	defaultDriver := atoomx.DriverSoftware
	if f.keySocket != "" {
		defaultDriver = atoomx.DriverSocket
	}
	choices, err := atoomx.ParseKeyChoicesOn(f.keys, keySlots, defaultDriver)
	if err != nil {
		return err
	}
	if f.rootKey != "" || f.rootInstallation != "" {
		choices[sealer.RootPurpose(a.installation)] = rootChoice
	}
	// The lab root is a file beside the software keys, and the software driver refuses a state directory that holds a file of a
	// purpose it was not declared. So the local run's minter declares the software keys too (decision 0065), and under the root the
	// data root, whose file is in that directory as well; it makes and uses none.
	if a.minter && rootChoice.Driver == atoomx.DriverLab {
		for _, k := range keySlots {
			if d := choices[k.ChoiceName()].Driver; d == atoomx.DriverSoftware || d == atoomx.DriverLab {
				slots = append(slots, k)
			}
		}
	}
	for _, o := range overlap {
		choices[o.name] = atoomx.KeyChoice{Driver: atoomx.DriverAWSKMS, Key: o.key}
	}
	// The hardening went on without a step (decision 0066): no key that lasts long is opened in such a process.
	if f.memoryReadable {
		if err := refuseSoftwareKeys(slots, choices); err != nil {
			return err
		}
	}
	prefix := f.kmsAliasPrefix
	if prefix == "" {
		prefix = "session"
	}
	// A minter makes one attempt: the SDK's own retries are off for its KMS client, so that a call in the log is one request in
	// CloudTrail. The minter's calls are noted for their request ids (kmscalls.go).
	kmsCfg := cfg
	if a.minter {
		kmsCfg.RetryMaxAttempts = 1
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: slots, Choices: choices, StateDir: f.keyDir, Socket: f.keySocket, AliasPrefix: prefix,
		Installation: a.installation, MakeLabRoot: f.makeLabRoot, KMS: func() (awskms.API, error) {
			api := openKMS(kmsCfg, f)
			if a.minter {
				a.pairs = notePairs(api)
				return a.pairs, nil
			}
			return api, nil
		}})
	if err != nil {
		return err
	}
	a.closers = append(a.closers, keys.Stop)
	for _, k := range slots {
		slog.Info("key", "purpose", k.Declaration.Name, "driver", keys.Driver(k.Declaration.Name))
	}
	// One key client in front of the drivers (atoom's key/route): each purpose's calls go to the driver that holds it.
	if a.routed, err = keys.Route(); err != nil {
		return err
	}
	if !a.minter {
		a.routed = a.start.over(logRefusedOpens(a.routed, func(site, purpose, kind string) {
			if s, ok := a.byName.Load(site); ok {
				s.(*sites.Site).OpenRefused(purpose, kind)
			}
		}))
	}
	return a.readOverlap(ctx, overlap)
}

// overlapKey is one --overlap-key: the KMS key of a retired slot, as the key port's purpose that reads its public key.
type overlapKey struct {
	site, purpose, key, name string
}

// parseOverlapKeys reads the values of --overlap-key, each [SITE/]PURPOSE=awskms:KEY, against the sites served. The site may be left
// out only when the installation has one site; the purpose is a ring purpose; the driver is awskms, and the key is named.
func parseOverlapKeys(values, sites []string) ([]overlapKey, error) {
	var out []overlapKey
	seen := map[string]bool{}
	for _, v := range values {
		name, spec, ok := strings.Cut(v, "=")
		driver, key, _ := strings.Cut(spec, ":")
		if !ok || driver != atoomx.DriverAWSKMS || key == "" {
			return nil, fmt.Errorf("--overlap-key %q: want [SITE/]PURPOSE=awskms:KEY", v)
		}
		site, p := "", name
		if i := strings.IndexByte(name, '/'); i >= 0 {
			site, p = name[:i], name[i+1:]
		}
		if site == "" {
			if len(sites) != 1 {
				return nil, fmt.Errorf("--overlap-key %q: a key is one site's: name the site, SITE/%s=awskms:KEY", v, p)
			}
			site = sites[0]
		}
		if !slices.Contains(sites, site) {
			return nil, fmt.Errorf("--overlap-key %q: %q is not a site this installation serves (%s)", v, site, strings.Join(sites, ", "))
		}
		if !slices.Contains(signin.RingPurposes, p) {
			return nil, fmt.Errorf("--overlap-key %q: %q is not a ring purpose (%s)", v, p, strings.Join(signin.RingPurposes, ", "))
		}
		if seen[site+"/"+p] {
			return nil, fmt.Errorf("--overlap-key %q: the purpose %q of %q is named twice", v, p, site)
		}
		seen[site+"/"+p] = true
		out = append(out, overlapKey{site: site, purpose: p, key: key, name: "previous-" + p + "-" + site})
	}
	return out, nil
}

// readOverlap reads the public key of each --overlap-key once, at the start, and keeps it as a host key of its purpose: the key set
// publishes it beside the ring's keys, under the kid the old slot gave it, and nothing signs with it (decision 0052, "The identity
// header and the client assertion during the switch").
func (a *app) readOverlap(ctx context.Context, keys []overlapKey) error {
	a.hostKeys = map[string]map[string][]*tokenv1.HostKey{}
	for _, o := range keys {
		if a.minter {
			continue
		}
		var res *connect.Response[keyv1alpha1.PublicKeyResponse]
		var err error
		if ended := a.start.do(ctx, o.site, func() {
			res, err = a.routed.PublicKey(ctx, connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: o.name}))
		}); ended != nil {
			return ended
		}
		if err != nil {
			return fmt.Errorf("--overlap-key %s/%s: %w", o.site, o.purpose, err)
		}
		if a.hostKeys[o.site] == nil {
			a.hostKeys[o.site] = map[string][]*tokenv1.HostKey{}
		}
		a.hostKeys[o.site][o.purpose] = append(a.hostKeys[o.site][o.purpose],
			&tokenv1.HostKey{Kid: res.Msg.GetKeyId(), Algorithm: purpose.ES256, SpkiDer: res.Msg.GetSpkiDer()})
		slog.Info("overlap key", "site", o.site, "purpose", o.purpose, "kid", res.Msg.GetKeyId())
	}
	return nil
}

// logins say, for each of the sites, whether it has an issuer people sign in at, which decides whether it uses the client assertion's
// keys. It reads the site files, once: loadSite takes them from a.files. A site whose file cannot be read or parsed is not served
// (loadSite says why), and declares all its purposes here as it did before. The offboarding of a site reads no site file, and
// declares them all.
func (a *app) logins(ctx context.Context, names []string) map[string]bool {
	out := make(map[string]bool, len(names))
	a.files = map[string]siteRead{}
	for _, n := range names {
		out[n] = true
		if a.erase != "" || a.src == nil {
			continue
		}
		doc := a.legacyDoc
		if doc == nil {
			d, err := a.siteText(ctx, n)
			a.files[n] = siteRead{doc: d, err: err}
			if err != nil {
				continue
			}
			doc = d
		}
		if sf, err := site.Parse(doc); err == nil {
			out[n] = sf.HasLoginIssuer()
			// Every site removes every site's email header from a caller's request (decision 0057).
			a.emailHeaders = append(a.emailHeaders, sf.EmailHeader)
		}
	}
	return out
}

// openKMS makes the KMS client of the awskms key driver. A test replaces it with the in-process double (internal/kmstest).
var openKMS = func(cfg aws.Config, f serveFlags) awskms.API {
	return awskmsapi.NewFromConfig(cfg, func(o *awskmsapi.Options) {
		if f.kmsEndpoint != "" {
			o.BaseEndpoint = aws.String(f.kmsEndpoint)
		}
	})
}

// read reads a document of the source port.
func (a *app) read(ctx context.Context, name string) ([]byte, error) {
	doc, err := a.src.Source.Read(ctx, connect.NewRequest(&sourcev1.ReadRequest{Name: name}))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return doc.Msg.GetData(), nil
}

// siteText reads the document of a site: the site file's YAML, as it is (decision 0051: nothing is signed, so nothing is verified). An
// empty name is the one site of an installation without --site. A document that is a signed one is refused, with the reason.
func (a *app) siteText(ctx context.Context, name string) ([]byte, error) {
	doc, err := a.read(ctx, a.f.siteDocument(name))
	if err != nil {
		return nil, err
	}
	out, err := site.Plain(doc)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", a.f.siteDocument(name), err)
	}
	return out, nil
}

// openTransport mounts the audit transport, once for the installation.
func (a *app) openTransport() error {
	if a.transport != nil {
		return nil
	}
	var out io.Writer = os.Stdout
	if a.auditOut != nil {
		out = a.auditOut
	}
	f := a.f.audit
	f.nats.Away = &a.auditAway
	tr, stop, err := auditTransport(f, auditScope(a.f.auditScope), a.cfg, out)
	if err != nil {
		return err
	}
	a.closers = append(a.closers, stop)
	kind, _ := a.f.audit.choice()
	switch kind {
	case "socket":
		slog.Info("audit", "transport", "socket", "socket", a.f.audit.socket)
	case "nats":
		slog.Info("audit", "transport", "nats", "stream", a.f.audit.nats.Stream, "subject", a.f.audit.nats.Subject)
	case "sqs":
		slog.Info("audit", "transport", "sqs", "queue", a.f.audit.sqs)
	default:
		slog.Info("audit", "transport", "lines", "to", "stdout")
	}
	a.transport = tr
	return nil
}

// signing is what openSigning mounts for one site: the seal and token blocks over the installation's keys, and the audit emitter,
// which also receives the changes of the rings.
type signing struct {
	blocks  *sealer.Block
	wrapped *sealer.Wrapped
	auditor *audit.Auditor
	keyRing *audit.KeyRing
	// metrics are the site's counters: the rings change before the site has a core.
	metrics *core.Metrics
	// clientAssertion and identityHeader are the token blocks that sign each purpose: the wrapped server's, and for a site on an
	// anchor key the anchor block's for the client assertion. clientAssertion is nil for a site without a login issuer.
	clientAssertion, identityHeader tokenv1alpha1connect.TokenServiceClient
}

// tokens are the site's token blocks, each once, in the order of its purposes.
func (g *signing) tokens() []tokenv1alpha1connect.TokenServiceClient {
	out := []tokenv1alpha1connect.TokenServiceClient{g.wrapped.Tokens}
	if g.blocks.Tokens != nil {
		out = append(out, g.blocks.Tokens)
	}
	return out
}

// tokensFor is the token block that holds the ring of a purpose.
func (g *signing) tokensFor(purposeName string) tokenv1alpha1connect.TokenServiceClient {
	if purposeName == signin.PurposeClientAssertion {
		return g.clientAssertion
	}
	return g.identityHeader
}

// openSigning mounts the seal block of a site (its scope and its prefix, over the installation's one wrapping key), the seal block
// of its wrapped pairs and the token server over it (decision 0052), the anchor client assertion's token block when the site has one,
// and the site's audit emitter: what serve, the authorizer and `session ring` share. Its closers go to s. The start of the blocks
// ensures every key and reads every ring, so a missing or wrong key fails this site's load and no other.
func (a *app) openSigning(ctx context.Context, s *siteApp, bundle string) (*signing, error) {
	// A site whose issuers are all verify-only (login: false) has no client, so no client-assertion ring (decision 0040).
	login := s.file.HasLoginIssuer()
	anchor := login && a.anchors[s.name]
	root := sealer.RootPurpose(a.installation)
	wrappedPurposes := signin.WrappedPurposes(s.name, root, login, anchor)
	anchorPurposes := signin.AnchorPurposes(s.name, login, anchor)
	var ringNames []string
	for _, p := range wrappedPurposes {
		ringNames = append(ringNames, p.Name)
	}
	s.site.Rings(ringNames...)
	for _, p := range wrappedPurposes {
		slog.Info("ring", "site", s.name, "purpose", p.Name, "source", "wrapped", "scope", s.name)
	}
	for _, p := range anchorPurposes {
		slog.Warn("client assertion is on an anchor key, which never rotates (the named exception of decision 0052)", "site", s.name,
			"purpose", p.Name, "slot", p.Ring.Current)
	}
	// The seal block keeps its wraps in session's store under <site>/seal/ and signs for the anchor purpose's token block, if any. The
	// wrapped pairs have a seal block of their own, which holds the installation of the root's encryption context. The changes of the
	// rings are audited once the emitter exists (audit.KeyRing), which needs the data seal block and nothing after it: it is made before
	// the wrapped rings are opened, so that a change of one ring is on record also when the next key, or the next ring, fails the load.
	// The next load finds that ring changed and reports nothing.
	kr, metrics := audit.NewKeyRing(s.name), core.NewMetrics()
	kr.Lost = lostKeyRecord(metrics)
	if err := a.checkDataKeys(ctx, s.name); err != nil {
		return nil, err
	}
	if err := a.refuseEarlierData(ctx, s.name); err != nil {
		return nil, err
	}
	observe := ringFacts(s.name, s.site, kr.Observe)
	sb, err := sealer.Open(ctx, sealer.Options{Keys: a.routed, Items: a.store.Items, Installation: sealer.InstallationPrefix + a.installation, Site: s.name,
		Tokens: anchorPurposes, Observe: observe, Wraps: a.f.wrapForm(), Entries: a.f.ringEntries(), Revoked: a.f.revokedKids,
		SealObserve: sealFacts(s.name, s.site, a.f.clock), Clock: a.f.clock, DataKeys: a.f.dataKeyMode(), RootInstallation: a.f.rootInstallation})
	if err != nil {
		return nil, a.ringHint(err)
	}
	s.closers = append(s.closers, sb.Stop)
	if err := a.openTransport(); err != nil {
		return nil, err
	}
	auditor, err := audit.New(audit.Options{Transport: a.transport, Pseudonyms: sb.Sealer, Release: version, Scope: auditScope(a.f.auditScope),
		Policy: bundle})
	if err != nil {
		return nil, err
	}
	kr.Attach(auditor)
	// The records of the changes go out in the background: the closers wait for them before the transport stops.
	s.closers = append(s.closers, kr.Wait)
	if err := a.firstProvenKey(ctx, sb); err != nil {
		return nil, err
	}
	wb, err := sealer.OpenWrapped(ctx, sealer.WrappedOptions{Keys: a.routed, Items: a.store.Items, Site: s.name, LocalInstallation: a.installation,
		Installation: a.f.rootInstallation, Purposes: wrappedPurposes, Observe: observe, Entries: a.f.ringEntries(), Revoked: a.f.revokedKids,
		SealObserve: sealFacts(s.name, s.site, a.f.clock), Clock: a.f.clock, DataKeys: a.f.dataKeyMode()})
	if err != nil {
		return nil, a.ringHint(err)
	}
	s.closers = append(s.closers, wb.Stop)
	g := &signing{blocks: sb, wrapped: wb, auditor: auditor, keyRing: kr, metrics: metrics, identityHeader: wb.Tokens}
	if login {
		g.clientAssertion = wb.Tokens
		if anchor {
			g.clientAssertion = sb.Tokens
		}
	}
	return g, nil
}

// lostKeyRecord counts and logs a change of a signing key whose audit record the transport did not take. The code says what the
// transport answered; its text is not logged.
func lostKeyRecord(m *core.Metrics) func(audit.KeyChange, error) {
	return func(c audit.KeyChange, err error) {
		m.CountAuditDropped()
		slog.Error("the audit record of a signing key's change is lost", "site", c.Site, "purpose", c.Purpose, "kid", c.Kid, "change", c.Change,
			"state", c.State, "code", connect.CodeOf(err).String())
	}
}

// loadSite loads one site on its own (decision 0039, D4): its file, its bundle, its keys and rings, its issuers. The result is the
// site as the table serves it; when a step fails the site carries the reason and is not served, and what the steps made is stopped.
func (a *app) loadSite(ctx context.Context, name string, serve bool) (*siteApp, *sites.Site) {
	st := &sites.Site{Name: name, MaxInflight: a.f.siteMaxInflight}
	a.byName.Store(name, st)
	doc := a.legacyDoc
	if doc == nil {
		r, ok := a.files[name]
		if !ok {
			r.doc, r.err = a.siteText(ctx, name)
		}
		d, err := r.doc, r.err
		if err != nil {
			// A file that could not be read, or that is a signed document, names no host: its host is a 404 like any host no site has.
			st.Err = fmt.Errorf("site file: %w", err)
			return nil, st
		}
		doc = d
	}
	// A file that does not parse, once it is read, still names the host that answers 503 for it.
	st.Host = site.HostOf(doc)
	sa := &siteApp{name: name, site: st}
	if err := a.assemble(ctx, sa, doc, serve); err != nil {
		sa.close()
		st.Err = err
		return nil, st
	}
	st.Host, st.Core, st.Handler = sa.file.Host, sa.core, sa.handler(serve)
	return sa, st
}

// handler is the site's sign-in paths; nil in the authorizer, which has none.
func (s *siteApp) handler(serve bool) http.Handler {
	if !serve || s.signin == nil {
		return nil
	}
	mux := http.NewServeMux()
	s.signin.Register(mux)
	return mux
}

// actorToken reads the workload's token at every call, because the platform replaces the file as the token ages.
func actorToken(path string) func() (string, error) {
	return func() (string, error) {
		f, err := os.Open(path) //nolint:gosec // G304: the path of an operator's flag
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		b, err := io.ReadAll(io.LimitReader(f, core.MaxBearerSize+1))
		if err != nil {
			return "", err
		}
		t := strings.TrimSpace(string(b))
		if t == "" || len(t) > core.MaxBearerSize {
			return "", fmt.Errorf("%s holds no token, or one of over %d bytes", path, core.MaxBearerSize)
		}
		return t, nil
	}
}

// assemble makes the core of a site, and with serve its sign-in handler.
func (a *app) assemble(ctx context.Context, sa *siteApp, doc []byte, serve bool) error {
	f := a.f
	sf, err := site.Parse(doc)
	if err != nil {
		return err
	}
	sa.file = sf
	sa.site.Host = sf.Host
	if sf.Site != sa.name {
		return fmt.Errorf("the site file %q is the site %q", f.siteDocument(sa.name), sf.Site)
	}
	if err := a.checkDocuments(sf); err != nil {
		return err
	}
	rules, err := sf.Rules()
	if err != nil {
		return err
	}
	rules.StoreTimeout = f.storeTimeout
	rules.OtherEmailHeaders = a.emailHeaders
	rules.ExchangeTimeout = f.exchangeTimeout
	if sf.ErrorPage != "" {
		page, err := a.read(ctx, sf.ErrorPage)
		if err != nil {
			return fmt.Errorf("error page: %w", err)
		}
		rules.ErrorPage = page
	}
	var pol core.Policy
	bundle := ""
	if sf.Policy != nil {
		bundle = sf.Policy.Document
		eng, err := policy.Start(ctx, policy.Options{Source: a.src.Source, Name: sf.Policy.Document, Now: a.f.clock})
		if err != nil {
			return fmt.Errorf("policy document: %w", err)
		}
		slog.Info("policy document", "site", sa.name, "digest", eng.Digest())
		sa.runners = append(sa.runners, eng.Run)
		sa.policy = eng
		pol = eng
	}
	sg, err := a.openSigning(ctx, sa, bundle)
	if err != nil {
		return err
	}
	// Every issuer verify-only: the site makes no client assertion, and no token block has a ring for one.
	signer := signin.Signer{}
	if sg.clientAssertion != nil {
		signer = signin.Signer{Tokens: sg.clientAssertion, Purpose: signin.PurposeClientAssertion, HostKeys: a.hostKeys[sa.name][signin.PurposeClientAssertion]}
	}
	identity := signin.Signer{Tokens: sg.identityHeader, Purpose: signin.PurposeIdentityHeader, Typ: core.IdentityType,
		HostKeys: a.hostKeys[sa.name][signin.PurposeIdentityHeader]}
	// One exchange client for each issuer that people sign in at (decision 0034): a session's exchange and refresh go to its own
	// issuer. A verify-only issuer has no client and no exchange (decision 0040).
	issuers := map[string]core.Issuer{}
	var actor func() (string, error)
	if rules.Delegates() {
		if f.actorTokenFile == "" {
			return errors.New("a route with bearer.delegation needs --actor-token-file, the workload's own token")
		}
		actor = actorToken(f.actorTokenFile)
		if _, err := actor(); err != nil {
			return fmt.Errorf("--actor-token-file: %w", err)
		}
	}
	for _, is := range sf.Issuers {
		if !is.CanLogin() {
			continue
		}
		ex, err := exchange.New(ctx, exchange.Options{Issuer: is.Issuer, ClientID: is.Client.ID, Asserter: signer, ActorToken: actor})
		if err != nil {
			return fmt.Errorf("issuer %s: %w", is.ID, err)
		}
		issuers[is.Issuer] = ex
	}
	c, err := core.New(core.Options{Rules: rules, Items: a.store.Items, Seal: sg.blocks.Sealer, Policy: pol, Issuers: issuers, Identity: identity,
		Audit: sg.auditor, Metrics: sg.metrics, Trace: f.telemetry.Trace(sa.name)})
	if err != nil {
		return err
	}
	sa.core, sa.signer, sa.ident, sa.tokens, sa.keyRing = c, signer, identity, sg.tokens(), sg.keyRing
	sa.sealer = sg.blocks.Sealer
	if !serve {
		return nil
	}
	// The rings' Reconcile loop (decision 0038, R6 A): an idle site activates a pre-published key and drops a retired one on time. A
	// server only moves the states: it makes no pair (decision 0052). The authorizer runs none: a frozen function has no clock.
	for _, t := range sa.tokens {
		sa.runners = append(sa.runners, reconcileLoop(t, sa.site, ReconcileEvery, ReconcileJitter))
	}
	var is []signin.Issuer
	for _, i := range sf.Issuers {
		if !i.CanLogin() {
			is = append(is, signin.Issuer{ID: i.ID, URL: i.Issuer, VerifyOnly: true})
			continue
		}
		is = append(is, signin.Issuer{ID: i.ID, Label: i.Label, URL: i.Issuer, ClientID: i.Client.ID, Scopes: i.Scopes,
			WithoutPAR: i.Client.WithoutPAR(), Resources: i.Resources,
			Endpoints: signin.Endpoints{Authorization: i.Endpoints.Authorization, Token: i.Endpoints.Token, EndSession: i.Endpoints.EndSession}})
	}
	h, err := signin.New(ctx, signin.Options{Core: c, Issuers: is, Remember: sf.Remember(),
		PostLogoutRedirect: sf.PostLogoutRedirect(), Signer: signer, Identity: &identity})
	if err != nil {
		return err
	}
	sa.signin = h
	return nil
}

// checkDocuments refuses a site file that names another site's file as its policy or its error page: a document of its own, never
// a site file of the installation (decision 0039, D3).
func (a *app) checkDocuments(sf *site.File) error {
	own := map[string]bool{atoomx.SiteDocument: true}
	for _, n := range a.names {
		own[a.f.siteDocument(n)] = true
	}
	if sf.Policy != nil && own[sf.Policy.Document] {
		return fmt.Errorf("policy.document %q: a site file of the installation, not a policy document", sf.Policy.Document)
	}
	if own[sf.ErrorPage] {
		return fmt.Errorf("error_page %q: a site file of the installation, not a page", sf.ErrorPage)
	}
	return nil
}

// requireGenerations is the check of a service's start (decision 0052): for every site it serves and each of its wrapped rings, the ring
// has a generation that is active, so that the site can sign. A server makes no pair, so a ring with none is a ring that the minter has
// not made yet, and a service that started on it would answer every check that needs a signature with an error until someone ran the
// minter. The error names each site and purpose that has none and says what to run.
func (a *app) requireGenerations(ctx context.Context) error {
	var missing []error
	for _, s := range a.sites {
		if len(s.tokens) == 0 {
			continue
		}
		// The wrapped rings' token block is the first; the anchor key of a site that has one is in the second, and is no ring of pairs.
		res, err := s.tokens[0].Ring(ctx, connect.NewRequest(&tokenv1.RingRequest{}))
		if err != nil {
			missing = append(missing, fmt.Errorf("site %q: the signing rings cannot be read: %w", s.name, err))
			continue
		}
		lastGenerations(s.site, res.Msg.GetRings())
		for _, r := range res.Msg.GetRings() {
			if r.GetSigningKid() == "" {
				missing = append(missing, fmt.Errorf("site %q, purpose %q: the ring has no active generation: run `session mint` first, "+
					"which makes the generations (decision 0052), and start the service after it", s.name, r.GetPurpose()))
			}
		}
	}
	return errors.Join(missing...)
}

func (a *app) run(ctx context.Context, f serveFlags) error {
	mux := a.table
	admin := http.NewServeMux()
	admin.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		// Ready while at least one site is served: a replica that cannot serve one site still serves the others (D4).
		if a.table.Served() == 0 {
			http.Error(w, "no site is served", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	admin.HandleFunc("GET /metrics", a.metricsPage)
	limits := a.limits
	if limits == nil {
		d := defaultLimits()
		limits = &d
	}
	servers := []*http.Server{
		newHTTPServer(f.listen, mux, limits.signIn),
		newHTTPServer(f.admin, admin, limits.admin),
	}
	if f.checkHTTP != "" {
		servers = append(servers, newHTTPServer(f.checkHTTP, &envoy.HTTP{Core: a.table, Prefix: "/check"}, limits.checks))
	}
	if f.checkNginx != "" {
		servers = append(servers, newHTTPServer(f.checkNginx, &nginx.Handler{Core: a.table, Pages: a.table.ErrorPage}, limits.checks))
	}
	for _, s := range servers {
		s.ConnState = limits.connState
	}
	errs := make(chan error, len(servers)+1)
	// Before the server listens: the data keys of a sign-in, so that one works when the key store goes away after the start.
	a.openDataKeysAtStart(ctx)
	a.startRunners(ctx)
	var gs *grpc.Server
	if f.checkGRPC != "" {
		ln, err := net.Listen("tcp", f.checkGRPC)
		if err != nil {
			return err
		}
		gs = newGRPCServer(limits.grpc)
		authv3.RegisterAuthorizationServer(gs, &envoy.GRPC{Core: a.table})
		slog.Info("listening", "address", ln.Addr().String(), "service", "envoy.service.auth.v3.Authorization")
		go func() { errs <- gs.Serve(ln) }()
		// For a return on an error; after the stop below it does nothing.
		defer stopGRPC(gs, limits.stopWait)
	}
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.Addr)
		if err != nil {
			return err
		}
		slog.Info("listening", "address", ln.Addr().String())
		go func() { errs <- s.Serve(ln) }()
	}
	select {
	case <-ctx.Done():
	case err := <-errs:
		return err
	}
	began := time.Now()
	stopServers(servers, gs, limits.stopWait)
	// The logouts of the issuers go on after their requests (decision 0072), and need the store and the keys. They have what is
	// left of stopWait and logoutsWait more, for all sites at once.
	end := began.Add(limits.stopWait)
	if now := time.Now(); now.After(end) {
		end = now
	}
	logouts, cancel := context.WithDeadline(context.Background(), end.Add(limits.logoutsWait))
	defer cancel()
	var all sync.WaitGroup
	for _, s := range a.sites {
		if s.signin != nil {
			all.Go(func() { s.signin.FinishLogouts(logouts) })
		}
	}
	all.Wait()
	return nil
}

// startRunners starts the runners of every served site beside the servers or the Lambda handler: the policy loaders' refresh, and
// in serve the rings' Reconcile. A site that is not served runs none.
func (a *app) startRunners(ctx context.Context) {
	for _, s := range a.sites {
		if !s.site.Served() {
			continue
		}
		for _, r := range s.runners {
			go func() {
				if err := r(ctx); err != nil {
					slog.Error("runner", "site", s.name, "error", err.Error())
				}
			}()
		}
	}
}
