package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	awskmsapi "github.com/aws/aws-sdk-go-v2/service/kms"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"

	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"github.com/truvity/atoom/key/awskms"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	sourcev1 "github.com/truvity/atoom/source/gen/atoom/source/v1alpha1"
	"github.com/truvity/atoom/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"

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
	// current is the current slot of each site's rings (--signing-slot).
	current map[string]signin.CurrentSlots
	// named are the purposes a --signing-slot names for one site with SITE/PURPOSE=..., by site: a purpose in current that is not
	// among them came from a value without SITE/, which is for every site that has the ring.
	named map[string]map[string]bool
	// noSpare are the ring purposes of each site whose spare slot is left unbound (--key SLOT=none, decision 0050).
	noSpare signin.NoSpare
	// transport is the audit transport, one for the installation; each site has its own emitter over it.
	transport transportv1alpha1connect.TransportServiceClient
	// installation is the installation's name; names the sites it serves, in order.
	installation string
	names        []string
	// legacyDoc is the site file of an installation without --site (the YAML, verified when a publisher is pinned), read once to
	// learn the site's name.
	legacyDoc *site.Signed
	// files are the site files openInstallation read to learn which purposes each site uses, by site, so that loadSite does not read
	// them twice.
	files map[string]siteRead
	// pubs are the publisher keys pinned for the site files (--site-publisher, decision 0039, T3 B).
	pubs    *site.Publishers
	sites   []*siteApp
	table   *sites.Table
	closers []func()
	// erase is the site `session site erase` is offboarding: it joins the sites the flags name, so that the flags of the installation
	// as it was serving it are accepted, and the installation is not read for its site file.
	erase string
	// auditOut is where the lines driver (--audit-stdout) writes; os.Stdout when nil.
	auditOut io.Writer
}

// siteRead is a site file as openInstallation read it: the document, or the reason it could not be read.
type siteRead struct {
	doc site.Signed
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
	tokens tokenv1alpha1connect.TokenServiceClient
	// runners run beside the servers until the context ends: the policy loader's refresh, and in serve the rings' Reconcile.
	runners []func(context.Context) error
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
// be served. With serve false (the authorizer) the sites have no sign-in handler.
func build(ctx context.Context, f serveFlags, serve bool) (*app, error) {
	a := &app{f: f}
	ok := false
	defer func() {
		if !ok {
			a.close()
		}
	}()
	if err := a.openInstallation(ctx); err != nil {
		return nil, err
	}
	var list []*sites.Site
	for _, name := range a.names {
		sa, st := a.loadSite(ctx, name, serve)
		if sa != nil {
			a.sites = append(a.sites, sa)
		}
		list = append(list, st)
	}
	table, err := sites.New(list, sites.Options{AnyHost: len(f.sites) == 0})
	if err != nil {
		return nil, err
	}
	a.table = table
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
	if a.erase == "" {
		if a.pubs, err = f.publishers(names); err != nil {
			return err
		}
	}
	if len(names) == 0 {
		// An installation without --site is the one site of the document site, whose file names it.
		doc, err := a.siteText(ctx, "")
		if err != nil {
			return err
		}
		sf, err := site.Parse(doc.Text)
		if err != nil {
			return err
		}
		a.legacyDoc, names = &doc, []string{sf.Site}
	}
	a.names = names
	a.installation = f.installation
	if a.installation == "" {
		a.installation = names[0]
	}
	if err := signin.CheckKeyFlags(f.keys); err != nil {
		return err
	}
	if a.current, err = signin.ParseSigningSlots(f.signingSlots, names); err != nil {
		return err
	}
	a.named = map[string]map[string]bool{}
	for _, v := range f.signingSlots {
		if name, _, _ := strings.Cut(v, "="); strings.Contains(name, "/") {
			site, purpose, _ := strings.Cut(name, "/")
			if a.named[site] == nil {
				a.named[site] = map[string]bool{}
			}
			a.named[site][purpose] = true
		}
	}
	st, err := openStore(cfg, f)
	if err != nil {
		return err
	}
	a.store = st
	a.closers = append(a.closers, st.Stop)
	// A site declares only the key purposes it uses: the identity header's always, and the client assertion's when it has an issuer
	// people sign in at.
	logins := a.logins(ctx, names)
	// A spare slot may be left unbound with --key SLOT=none (decision 0050): it is read first, so that the slot is declared to no key
	// driver, and a --signing-slot cannot make it the current one.
	keyArgs, noSpare, err := signin.SplitNoSpare(f.keys, logins)
	if err != nil {
		return err
	}
	if err := noSpare.CheckCurrent(a.current); err != nil {
		return err
	}
	a.noSpare = noSpare
	slots := append(sealer.KeySlots(a.installation), signin.KeySlotsWith(logins, noSpare)...)
	keyFlags, ignored, err := signin.UsedKeyFlags(keyArgs, slots)
	if err != nil {
		return err
	}
	if len(ignored) > 0 {
		slog.Info("--key names a key slot no site uses (the issuers of every site are verify-only, so there is no client assertion); ignored",
			"keys", strings.Join(ignored, ","))
	}
	defaultDriver := atoomx.DriverSoftware
	if f.keySocket != "" {
		defaultDriver = atoomx.DriverSocket
	}
	choices, err := atoomx.ParseKeyChoicesOn(keyFlags, slots, defaultDriver)
	if err != nil {
		return err
	}
	prefix := f.kmsAliasPrefix
	if prefix == "" {
		prefix = "session"
	}
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: slots, Choices: choices, StateDir: f.keyDir, Socket: f.keySocket, AliasPrefix: prefix,
		Installation: a.installation, KMS: func() (awskms.API, error) { return openKMS(cfg, f), nil }})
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
			doc = &d
		}
		if sf, err := site.Parse(doc.Text); err == nil {
			out[n] = sf.HasLoginIssuer()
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

// openStore mounts the store driver. A test replaces it with the in-process store double.
var openStore = func(cfg aws.Config, f serveFlags) (*atoomx.Store, error) {
	if f.storeSocket != "" {
		slog.Info("store", "driver", "socket", "socket", f.storeSocket)
		return atoomx.StoreSocket(f.storeSocket), nil
	}
	return atoomx.DynamoDB(newDynamoDB(cfg, f.endpoint), f.table)
}

// read reads a document of the source port.
func (a *app) read(ctx context.Context, name string) ([]byte, error) {
	doc, err := a.src.Source.Read(ctx, connect.NewRequest(&sourcev1.ReadRequest{Name: name}))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return doc.Msg.GetData(), nil
}

// siteText reads the document of a site and, when a publisher is pinned for it, verifies it (decision 0039, T3 B): what comes back is
// the site file's YAML. An empty name is the one site of an installation without --site. A refused file is an error that names the
// reason, and nothing of the file has been read.
func (a *app) siteText(ctx context.Context, name string) (site.Signed, error) {
	doc, err := a.read(ctx, a.f.siteDocument(name))
	if err != nil {
		return site.Signed{}, err
	}
	out, err := site.Open(doc, name, a.pubs)
	if err != nil {
		return site.Signed{}, fmt.Errorf("%s: %w", a.f.siteDocument(name), err)
	}
	if out.Signed {
		slog.Info("site file", "document", a.f.siteDocument(name), "signed", true, "kid", strings.Join(out.KIDs, ","), "seq", out.Seq, "digest", out.Digest)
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
	tr, stop, err := auditTransport(a.f.audit, a.cfg, out)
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
	auditor *audit.Auditor
	keyRing *audit.KeyRing
}

// openSigning mounts the seal block of a site (its scope and its prefix, over the installation's one wrapping key), the token
// block over it and the site's audit emitter: what serve, the authorizer and `session ring` share. Its closers go to s. The
// start of the seal block ensures every key of the site, so a missing or wrong key fails this site's load and no other.
func (a *app) openSigning(ctx context.Context, s *siteApp, bundle string) (*signing, error) {
	// A site whose issuers are all verify-only (login: false) has no client, so no client-assertion ring (decision 0040). It
	// declares no client-assertion key slot either (openInstallation, signin.KeySlotsFor).
	login := s.file.HasLoginIssuer()
	current := a.current[s.name]
	if _, set := current[signin.PurposeClientAssertion]; set && !login {
		if a.named[s.name][signin.PurposeClientAssertion] {
			return nil, fmt.Errorf("--signing-slot %s: the site's issuers are all verify-only (login: false), so it has no client "+
				"assertion and no such ring", signin.PurposeClientAssertion)
		}
		// A value without SITE/ is for every site that has the ring: this one has none, so it is not for it.
		slog.Info("the site's issuers are all verify-only; the installation-wide --signing-slot client-assertion is not for it",
			"site", s.name)
	}
	noSpare := a.noSpare[s.name]
	tokens := signin.TokenPurposesWith(s.name, current, login, noSpare)
	for _, p := range tokens {
		slog.Info("ring", "site", s.name, "purpose", p.Name, "current", p.Ring.Current)
		if noSpare[p.Name] {
			// Decision 0050: the interim of a deployment with one key for each purpose. The ring has one slot.
			slog.Warn("ring has no spare slot: rotation and the swap to slot b are unavailable, and revoking the key leaves the purpose "+
				"with no signing key until a key is bound again", "site", s.name, "purpose", p.Name, "slot", p.Ring.Current,
				"unbound", signin.SlotName(p.Name, signin.SlotB))
		}
	}
	// The seal block keeps its wraps in session's store under <site>/seal/ and signs for the token block, which makes the client
	// assertion and the identity header on the rings of decision 0038, kept in the same store under <site>/token-ring/. Its start
	// brings each ring in line with the slots' keys; the changes are audited once the emitter exists (audit.KeyRing).
	kr := audit.NewKeyRing(s.name)
	sb, err := sealer.Open(ctx, sealer.Options{Keys: a.routed, Items: a.store.Items, Installation: sealer.InstallationPrefix + a.installation, Site: s.name,
		Tokens: tokens, Observe: kr.Observe})
	if err != nil {
		return nil, err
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
	return &signing{blocks: sb, auditor: auditor, keyRing: kr}, nil
}

// loadSite loads one site on its own (decision 0039, D4): its file, its bundle, its keys and rings, its issuers. The result is the
// site as the table serves it; when a step fails the site carries the reason and is not served, and what the steps made is stopped.
func (a *app) loadSite(ctx context.Context, name string, serve bool) (*siteApp, *sites.Site) {
	st := &sites.Site{Name: name, MaxInflight: a.f.siteMaxInflight}
	doc := a.legacyDoc
	if doc == nil {
		r, ok := a.files[name]
		if !ok {
			r.doc, r.err = a.siteText(ctx, name)
		}
		d, err := r.doc, r.err
		if err != nil {
			// A file that could not be read, or whose signature is refused, names no host: nothing of it is trusted, so its host is a
			// 404 like any host no site has, and a forged file cannot take another site's host from it.
			st.Err = fmt.Errorf("site file: %w", err)
			return nil, st
		}
		doc = &d
	}
	// A file that does not parse, once it is read, still names the host that answers 503 for it.
	st.Host = site.HostOf(doc.Text)
	sa := &siteApp{name: name, site: st}
	if err := a.assemble(ctx, sa, doc.Text, serve); err != nil {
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
		pub, err := sf.Policy.Publisher()
		if err != nil {
			return err
		}
		bundle = sf.Policy.Bundle
		eng, err := policy.Start(ctx, policy.Options{Source: a.src.Source, Name: sf.Policy.Bundle, Publisher: pub})
		if err != nil {
			return fmt.Errorf("policy bundle: %w", err)
		}
		slog.Info("policy bundle", "site", sa.name, "digest", eng.Digest())
		sa.runners = append(sa.runners, eng.Run)
		pol = eng
	}
	sg, err := a.openSigning(ctx, sa, bundle)
	if err != nil {
		return err
	}
	signer, identity, err := signin.Signers(sg.blocks.Tokens)
	if err != nil {
		return err
	}
	if !sf.HasLoginIssuer() {
		// Every issuer is verify-only: the site makes no client assertion, and the token block has no ring for one.
		signer = signin.Signer{}
	}
	// One exchange client for each issuer that people sign in at (decision 0034): a session's exchange and refresh go to its own
	// issuer. A verify-only issuer has no client and no exchange (decision 0040).
	issuers := map[string]core.Issuer{}
	for _, is := range sf.Issuers {
		if !is.CanLogin() {
			continue
		}
		ex, err := exchange.New(ctx, exchange.Options{Issuer: is.Issuer, ClientID: is.Client.ID, Asserter: signer})
		if err != nil {
			return fmt.Errorf("issuer %s: %w", is.ID, err)
		}
		issuers[is.Issuer] = ex
	}
	c, err := core.New(core.Options{Rules: rules, Items: a.store.Items, Seal: sg.blocks.Sealer, Policy: pol, Issuers: issuers, Identity: identity,
		Audit: sg.auditor})
	if err != nil {
		return err
	}
	sa.core, sa.signer, sa.ident, sa.tokens = c, signer, identity, sg.blocks.Tokens
	if !serve {
		return nil
	}
	// The rings' Reconcile loop (decision 0038, R6 A): an idle site activates a pre-published key and drops a retired one on time.
	// The authorizer runs none: a frozen function has no clock.
	sa.runners = append(sa.runners, reconcileLoop(sa.tokens, ReconcileEvery, ReconcileJitter))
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

// checkDocuments refuses a site file that names another site's file as its bundle or its error page: a document of its own, never
// a site file of the installation (decision 0039, D3).
func (a *app) checkDocuments(sf *site.File) error {
	own := map[string]bool{atoomx.SiteDocument: true}
	for _, n := range a.names {
		own[a.f.siteDocument(n)] = true
	}
	if sf.Policy != nil && own[sf.Policy.Bundle] {
		return fmt.Errorf("policy.bundle %q: a site file of the installation, not a bundle", sf.Policy.Bundle)
	}
	if own[sf.ErrorPage] {
		return fmt.Errorf("error_page %q: a site file of the installation, not a page", sf.ErrorPage)
	}
	return nil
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
	admin.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_ = a.table.WriteMetrics(w)
	})
	servers := []*http.Server{
		{Addr: f.listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second},
		{Addr: f.admin, Handler: admin, ReadHeaderTimeout: 10 * time.Second},
	}
	if f.checkHTTP != "" {
		servers = append(servers, &http.Server{Addr: f.checkHTTP, Handler: &envoy.HTTP{Core: a.table, Prefix: "/check"}, ReadHeaderTimeout: 10 * time.Second})
	}
	if f.checkNginx != "" {
		servers = append(servers, &http.Server{Addr: f.checkNginx, Handler: &nginx.Handler{Core: a.table, Pages: a.table.ErrorPage},
			ReadHeaderTimeout: 10 * time.Second})
	}
	errs := make(chan error, len(servers)+1)
	a.startRunners(ctx)
	if f.checkGRPC != "" {
		ln, err := net.Listen("tcp", f.checkGRPC)
		if err != nil {
			return err
		}
		gs := grpc.NewServer()
		authv3.RegisterAuthorizationServer(gs, &envoy.GRPC{Core: a.table})
		slog.Info("listening", "address", ln.Addr().String(), "service", "envoy.service.auth.v3.Authorization")
		go func() { errs <- gs.Serve(ln) }()
		defer gs.GracefulStop()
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
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shut)
	}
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
