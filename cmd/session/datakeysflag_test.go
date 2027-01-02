package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"

	"atoom.id/key/awskms"
	"atoom.id/key/purpose"
	"atoom.id/key/software"
	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/offboard"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0073: the flag --data-keys, and the guard that keeps every process of an installation to one mode and, under the root,
// to one root installation.

const underMarker = "under-root " + testRootInstallation

// storeLog records the calls of the store clients made from now on, as "Get KEY", "Query PREFIX" and "Transact KEY ...".
type storeLog struct {
	mu    sync.Mutex
	calls []string
	// fail answers a recorded call in place of the store when it returns an error.
	fail func(ctx context.Context, call string) error
	// items is a client of the same store that is not recorded.
	items storev1alpha1connect.ItemServiceClient
}

type loggedItems struct {
	storev1alpha1connect.ItemServiceClient
	log *storeLog
}

func (l *storeLog) add(ctx context.Context, s string) error {
	l.mu.Lock()
	l.calls = append(l.calls, s)
	fail := l.fail
	l.mu.Unlock()
	if fail == nil {
		return nil
	}
	return fail(ctx, s)
}

// failOn makes the store answer the calls of the name as unavailable; "" takes it back.
func (l *storeLog) failOn(call string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if call == "" {
		l.fail = nil
		return
	}
	l.fail = func(_ context.Context, c string) error {
		if c == call {
			return connect.NewError(connect.CodeUnavailable, errors.New("injected"))
		}
		return nil
	}
}

// take are the calls so far, which are then forgotten.
func (l *storeLog) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.calls
	l.calls = nil
	return out
}

func (i loggedItems) Get(ctx context.Context, r *connect.Request[storev1.ItemGetRequest]) (*connect.Response[storev1.ItemGetResponse], error) {
	if err := i.log.add(ctx, "Get "+string(r.Msg.GetKey())); err != nil {
		return nil, err
	}
	return i.ItemServiceClient.Get(ctx, r)
}

func (i loggedItems) Query(ctx context.Context, r *connect.Request[storev1.QueryRequest]) (*connect.Response[storev1.QueryResponse], error) {
	if err := i.log.add(ctx, "Query "+string(r.Msg.GetPrefix())); err != nil {
		return nil, err
	}
	return i.ItemServiceClient.Query(ctx, r)
}

func (i loggedItems) Transact(ctx context.Context, r *connect.Request[storev1.TransactRequest]) (*connect.Response[storev1.TransactResponse], error) {
	s := "Transact"
	for _, p := range r.Msg.GetPuts() {
		s += " " + string(p.GetKey())
	}
	for _, d := range r.Msg.GetDeletes() {
		s += " -" + string(d.GetKey())
	}
	if err := i.log.add(ctx, s); err != nil {
		return nil, err
	}
	return i.ItemServiceClient.Transact(ctx, r)
}

// logStore puts the recorder in front of the store that openStore mounts (the stand's).
func logStore(t *testing.T) *storeLog {
	t.Helper()
	prev := openStore
	t.Cleanup(func() { openStore = prev })
	plain, err := prev(t.Context(), aws.Config{}, serveFlags{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plain.Stop)
	l := &storeLog{items: plain.Items}
	openStore = func(ctx context.Context, cfg aws.Config, f serveFlags) (*atoomx.Store, error) {
		st, err := prev(ctx, cfg, f)
		if err != nil {
			return nil, err
		}
		return &atoomx.Store{Items: loggedItems{st.Items, l}, Stop: st.Stop}, nil
	}
	return l
}

// marker is the value of the site's marker, "" when there is none.
func (l *storeLog) marker(t *testing.T, site string) string {
	t.Helper()
	res, err := l.items.Get(context.Background(), connect.NewRequest(&storev1.ItemGetRequest{Key: []byte(offboard.DataKeysMarker(site)), Linearizable: true}))
	if connect.CodeOf(err) == connect.CodeNotFound {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(res.Msg.GetItem().GetValue())
}

func (l *storeLog) put(t *testing.T, key, value string) {
	t.Helper()
	if _, err := l.items.Transact(context.Background(), connect.NewRequest(&storev1.TransactRequest{
		Puts: []*storev1.Put{{Key: []byte(key), Value: []byte(value)}}})); err != nil {
		t.Fatal(err)
	}
}

// dataKeysStand is an installation of the sites on the root in the KMS double, with a recorded store. In the mode wrapped the
// wrapping key is on software.
func dataKeysStand(t *testing.T, mode string, sites ...string) (*mintStand, *storeLog) {
	t.Helper()
	noHardening(t)
	issuer := discovery(t)
	files := map[string]string{}
	for _, s := range sites {
		files[s] = siteFile(s, s+".example.test", issuer, "")
	}
	var extra []string
	if mode != "" {
		extra = []string{"--data-keys", mode}
	}
	m := newMintStand(t, files, extra...)
	return m, logStore(t)
}

// as is the stand with other flags: in the mode, and with the root installation when one is given.
func (m *mintStand) as(mode, rootInstallation string) *mintStand {
	args := slices.Clone(m.args)
	if rootInstallation != "" {
		args[slices.Index(args, "--root-installation")+1] = rootInstallation
	}
	if i := slices.Index(args, "--data-keys"); i >= 0 {
		args = slices.Delete(args, i, i+2)
	}
	return &mintStand{args: append(args, "--data-keys", mode), kms: m.kms}
}

func (m *mintStand) ringShow(t *testing.T) error {
	t.Helper()
	return ring(append([]string{"show", "--audit-stdout"}, m.args...), io.Discard)
}

// mustRun is a mint and a start of the service, closed again, after which the store holds what the installation keeps.
func (m *mintStand) mustRun(t *testing.T) {
	t.Helper()
	if out, err := m.run(t); err != nil {
		t.Fatalf("mint: %v\n%s", err, out)
	}
	a, err := m.start(t)
	if err != nil {
		t.Fatal(err)
	}
	signs(t, a)
	a.close()
}

func count(calls []string, call string) int {
	n := 0
	for _, c := range calls {
		if c == call {
			n++
		}
	}
	return n
}

func TestTheDataKeysFlagRefusals(t *testing.T) {
	for _, v := range realEnvironment {
		t.Setenv(v, "")
	}
	base := []string{"--config-dir", "/etc/session", "--audit-stdout", "--dynamodb-table", "t", "--root-installation", "local/session", "--root-key", "awskms"}
	for name, tc := range map[string]struct {
		extra []string
		says  string
	}{
		"no mode":              {[]string{"--data-keys", "rooted"}, `--data-keys "rooted": wrapped or under-root`},
		"a wrapping key":       {[]string{"--data-keys", "under-root", "--key", "wrapping=awskms"}, "there is no wrapping key"},
		"a wrapping key named": {[]string{"--data-keys", "under-root", "--key", "wrapping=software"}, "there is no wrapping key"},
		"a site's wrapping":    {[]string{"--data-keys", "under-root", "--key", "docs/wrapping=software"}, "there is no wrapping key"},
		"the first form":       {[]string{"--data-keys", "under-root", "--wraps", "first-form", "--entries", "unproven"}, "--wraps first-form: with --data-keys under-root"},
		"the first form alone": {[]string{"--data-keys", "under-root", "--wraps", "first-form"}, "--wraps first-form: with --data-keys under-root"},
	} {
		t.Run(name, func(t *testing.T) {
			args := slices.Concat(base, tc.extra)
			for command, err := range map[string]error{
				"serve":      serve(args),
				"authorizer": authorizer(args),
				"mint":       mint(args, io.Discard),
				"ring show":  ring(append([]string{"show"}, args...), io.Discard),
				"site erase": siteErase(append([]string{"--erase-site", "docs"}, args...), io.Discard, io.Discard),
			} {
				if err == nil || !strings.Contains(err.Error(), tc.says) {
					t.Errorf("%s: %v", command, err)
				}
			}
		})
	}
	// What the default passes today stays: --wraps proven, and --entries unproven, the way out of a lost data key of a ring.
	f := parseServe(t, slices.Concat(base, []string{"--data-keys", "under-root", "--wraps", "proven", "--entries", "unproven"})...)
	wantError(t, f.wrappedRequired(), "")

	wantError(t, purposesCmd([]string{"--site", "docs", "--data-keys", "rooted"}, io.Discard), "wrapped or under-root")
	wantError(t, purposesCmd([]string{"--site", "docs", "--data-keys", "under-root"}, io.Discard), "needs --root-for")
	for rootFor, want := range map[string][]string{"serve": {"data-root-docs", "root-docs"}, "mint": {"root-docs"}} {
		var out bytes.Buffer
		if err := purposesCmd([]string{"--site", "docs", "--data-keys", "under-root", "--root-for", rootFor}, &out); err != nil {
			t.Fatal(err)
		}
		set, err := purpose.Parse(&out)
		if err != nil {
			t.Fatal(err)
		}
		got := set.Names()
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("--root-for %s: %v, want %v", rootFor, got, want)
		}
	}
}

// The names a ring and a wrapping key have in the store are derived, so the lists below name them "R" and "K".
var (
	ringName     = regexp.MustCompile(`\.ring-[a-z0-9]+`)
	recipientOfK = regexp.MustCompile(`(/ring-entry/1/)[a-z0-9]+$`)
)

// defaultCalls are the store calls of one start of each process of a default installation of one site, with how often each is made.
// The one call that decision 0073 added is the Get of <site>/data-keys. The Gets of <site>/seal-wrapped/import, the Query of the
// whole of <site>/seal-wrapped/ and of one generation are the seal block's look for an unfinished import of its items.
var defaultCalls = map[string]map[string]int{
	"mint": {
		"Get %s/data-keys":                                1,
		"Get %s/token-ring-wrapped/client-assertion":      2,
		"Get %s/token-ring-wrapped/identity-header":       2,
		"Transact %s/token-ring-wrapped/client-assertion": 1,
		"Transact %s/token-ring-wrapped/identity-header":  1,
	},
	"serve": {
		"Get %s/data-keys": 1,
		"Get %[1]s/seal-wrapped/mark2/%[1]s.ring-R/ring-entry/1":        2,
		"Get %[1]s/seal-wrapped/wrap2/%[1]s.ring-R/ring-entry/1/K":      2,
		"Query %[1]s/seal-wrapped/wrap2/%[1]s.ring-R/ring-entry/":       2,
		"Query %[1]s/seal-wrapped/wrap2/%[1]s.ring-R/ring-entry/1/":     1,
		"Query %s/seal-wrapped/":                                        1,
		"Get %s/seal-wrapped/import":                                    2,
		"Transact %[1]s/seal-wrapped/wrap2/%[1]s.ring-R/ring-entry/1/K": 2,
		"Query %s/seal/wrap/":                                           2,
		"Get %s/token-ring-wrapped/client-assertion":                    3,
		"Get %s/token-ring-wrapped/identity-header":                     3,
		"Transact %s/token-ring-wrapped/client-assertion":               1,
		"Transact %s/token-ring-wrapped/identity-header":                1,
	},
	"ring show": {
		"Get %s/data-keys": 1,
		"Get %[1]s/seal-wrapped/mark2/%[1]s.ring-R/ring-entry/1":   2,
		"Get %[1]s/seal-wrapped/wrap2/%[1]s.ring-R/ring-entry/1/K": 3,
		"Query %s/seal-wrapped/":                                   1,
		"Get %s/seal-wrapped/import":                               2,
		"Query %s/seal/wrap/":                                      1,
		"Get %s/token-ring-wrapped/client-assertion":               2,
		"Get %s/token-ring-wrapped/identity-header":                2,
	},
}

// A default installation makes the calls and keeps the items it did, but for one read of the marker of each site at a start.
func TestADefaultStartOnlyReadsTheMarker(t *testing.T) {
	for _, mode := range []string{"", "wrapped"} {
		t.Run("mode "+mode, func(t *testing.T) {
			m, log := dataKeysStand(t, mode, "docs", "wiki")
			check := func(process string) {
				t.Helper()
				var calls, want []string
				for _, c := range log.take() {
					calls = append(calls, recipientOfK.ReplaceAllString(ringName.ReplaceAllString(c, ".ring-R"), "${1}K"))
				}
				for _, s := range []string{"docs", "wiki"} {
					for call, n := range defaultCalls[process] {
						for range n {
							want = append(want, fmt.Sprintf(call, s))
						}
					}
				}
				slices.Sort(calls)
				slices.Sort(want)
				if !slices.Equal(calls, want) {
					t.Errorf("%s: the store calls are\n%s\nwant\n%s", process, strings.Join(calls, "\n"), strings.Join(want, "\n"))
				}
			}
			if _, err := m.run(t); err != nil {
				t.Fatal(err)
			}
			check("mint")
			a, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			check("serve")
			signs(t, a)
			a.close()
			log.take()
			if err := m.ringShow(t); err != nil {
				t.Fatal(err)
			}
			check("ring show")
			if v := log.marker(t, "docs"); v != "" {
				t.Errorf("a marker: %q", v)
			}
			for _, c := range m.kms.RootCalls() {
				if c.Op == kmstest.OpGenerateDataKey || c.Context["domain"] != "token" {
					t.Errorf("%s with the domain %q", c.Op, c.Context["domain"])
				}
			}
		})
	}
}

// Under the root each process makes its own calls and no others: mint the pairs alone and one read of the marker; the service
// data keys and Decrypt, after it has marked each site, and nothing of a wrapping key.
func TestTheCallsOfEachProcessUnderTheRoot(t *testing.T) {
	m, log := dataKeysStand(t, "under-root", "docs", "wiki")
	root := "alias/session/vendor/root"
	onlyTheRoot := func(process string) {
		t.Helper()
		for _, op := range []string{kmstest.OpDescribeKey, kmstest.OpGetPublicKey, kmstest.OpDeriveSharedSecret, kmstest.OpSign} {
			for id := range m.kms.Calls(op) {
				if op != kmstest.OpDescribeKey || id != root {
					t.Errorf("%s: %s on %s", process, op, id)
				}
			}
		}
	}

	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	for _, c := range m.kms.RootCalls() {
		if c.Op != kmstest.OpGenerateDataKeyPairWithoutPlaintext {
			t.Errorf("mint: %s", c.Op)
		}
	}
	onlyTheRoot("mint")
	calls := log.take()
	for _, s := range []string{"docs", "wiki"} {
		if count(calls, "Get "+s+"/data-keys") != 1 || count(calls, "Transact "+s+"/data-keys") != 0 || log.marker(t, s) != "" {
			t.Errorf("mint, site %s: %v", s, calls)
		}
	}
	for _, c := range calls {
		if strings.Contains(c, "/seal/") || strings.Contains(c, "/seal-wrapped/") {
			t.Errorf("mint: %s", c)
		}
	}

	// The marker of a site is in the store before the first data key is made.
	prev := openKMS
	first := true
	openKMS = func(aws.Config, serveFlags) awskms.API {
		return &flakyKMS{KMS: m.kms, fault: func(_ context.Context, op string) error {
			if op == kmstest.OpGenerateDataKey && first {
				first = false
				for _, s := range []string{"docs", "wiki"} {
					if v := log.marker(t, s); v != underMarker {
						t.Errorf("at the first data key the marker of %s is %q", s, v)
					}
				}
			}
			return nil
		}}
	}
	t.Cleanup(func() { openKMS = prev })
	pairs := len(m.kms.RootCalls())
	for start, writes := range []int{1, 0} {
		a, err := m.start(t)
		if err != nil {
			t.Fatal(err)
		}
		signs(t, a)
		a.close()
		calls = log.take()
		for _, s := range []string{"docs", "wiki"} {
			if n := count(calls, "Get "+s+"/data-keys"); n != 1 {
				t.Errorf("start %d, site %s: %d reads of the marker", start, s, n)
			}
			if n := count(calls, "Transact "+s+"/data-keys"); n != writes {
				t.Errorf("start %d, site %s: %d writes of the marker", start, s, n)
			}
			for _, p := range []string{"/seal/wrap/", "/seal/wrap2/", "/seal-wrapped/wrap2/"} {
				if n := count(calls, "Query "+s+p); n != 1 {
					t.Errorf("start %d: %d looks at %s%s", start, n, s, p)
				}
			}
			if v := log.marker(t, s); v != underMarker {
				t.Errorf("start %d: the marker of %s is %q", start, s, v)
			}
		}
	}
	if first {
		t.Error("no data key was made")
	}
	for _, c := range m.kms.RootCalls()[pairs:] {
		if c.Op != kmstest.OpGenerateDataKey && c.Op != kmstest.OpDecrypt || c.Context["installation"] != testRootInstallation {
			t.Errorf("serve: %s with %v", c.Op, c.Context)
		}
	}
	onlyTheRoot("serve")
}

func TestTheGuardOfDataKeys(t *testing.T) {
	const other = otherRootInstallation
	// refused runs serve and, when they may, ring show and mint, and wants each to say all of says, before any call under the root.
	refused := func(t *testing.T, m *mintStand, commands bool, says ...string) {
		t.Helper()
		before := len(m.kms.RootCalls())
		_, serveErr := m.start(t)
		errs := map[string]error{"serve": serveErr}
		if commands {
			errs["ring show"] = m.ringShow(t)
			_, errs["mint"] = m.run(t)
		}
		for process, err := range errs {
			if err == nil {
				t.Errorf("%s: accepted", process)
				continue
			}
			for _, s := range says {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("%s: %q does not say %q", process, err, s)
				}
			}
		}
		if n := len(m.kms.RootCalls()) - before; n != 0 {
			t.Errorf("%d calls under the root", n)
		}
	}

	t.Run("under-root over wrapped data", func(t *testing.T) {
		m, log := dataKeysStand(t, "wrapped", "docs", "wiki")
		m.mustRun(t)
		// The first site has no data any more, and is still not marked: the whole installation is looked at before anything is written.
		items := log.items
		if _, err := offboard.Delete(context.Background(), items, "docs"); err != nil {
			t.Fatal(err)
		}
		under := m.as("under-root", "")
		refused(t, under, false, `site "wiki"`, "wrapped data keys", "give --data-keys wrapped", "docs/key-rotation.md")
		// `ring` does not list: the store has no marker, so it stops.
		wantError(t, under.ringShow(t), "start serve first")
		for _, s := range []string{"docs", "wiki"} {
			if v := log.marker(t, s); v != "" {
				t.Errorf("a marker in %s: %q", s, v)
			}
		}
	})
	t.Run("another mode or installation over a store under the root", func(t *testing.T) {
		m, log := dataKeysStand(t, "under-root", "docs")
		m.mustRun(t)
		refused(t, m.as("wrapped", ""), true, `site "docs"`, "data keys under the root", "docs/data-keys", "--data-keys under-root")
		refused(t, m.as("under-root", other), true, `site "docs"`, testRootInstallation, other, "--root-installation", "empty the store")
		if v := log.marker(t, "docs"); v != underMarker {
			t.Errorf("the marker is %q", v)
		}
		if _, err := m.start(t); err != nil {
			t.Errorf("the right one: %v", err)
		}
	})
	t.Run("a value that cannot be read", func(t *testing.T) {
		for _, value := range []string{"", "under-root", "under-root ", "under-root a b", "something else"} {
			m, log := dataKeysStand(t, "under-root", "docs")
			log.put(t, "docs/data-keys", value)
			refused(t, m, true, "cannot read", `site "docs"`)
			refused(t, m.as("wrapped", ""), true, "data keys under the root")
			if v := log.marker(t, "docs"); v != value {
				t.Errorf("the marker %q became %q", value, v)
			}
		}
	})
	t.Run("an older version wrote wraps into a store under the root", func(t *testing.T) {
		m, log := dataKeysStand(t, "under-root", "docs")
		m.mustRun(t)
		log.put(t, "docs/seal/wrap2/x", "v")
		refused(t, m, false, "docs/data-keys", "wrapped data keys", "docs/seal/wrap2/", "an older version", "empty the store")
		// The message does not send the operator to the other mode, which the marker refuses.
		if _, err := m.start(t); err == nil || strings.Contains(err.Error(), "give --data-keys") {
			t.Errorf("serve: %v", err)
		}
	})
	t.Run("claimed by another between the look and the write", func(t *testing.T) {
		m, log := dataKeysStand(t, "under-root", "docs")
		a := &app{f: stageFlags(t, append(slices.Clone(m.args), "--audit-stdout"))}
		t.Cleanup(a.close)
		if err := a.openInstallation(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := a.checkDataKeys(t.Context(), "docs"); err != nil {
			t.Fatal(err)
		}
		log.put(t, "docs/data-keys", "under-root "+other)
		err := a.claimDataKeys(t.Context(), "docs")
		if err == nil || !strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), testRootInstallation) {
			t.Errorf("the claim: %v", err)
		}
	})
}

const otherRootInstallation = "devel/another-installation"

// untouched fails when the store holds other items than before.
func untouched(t *testing.T, log *storeLog, calls []string) {
	t.Helper()
	for _, c := range calls {
		if strings.HasPrefix(c, "Transact") {
			t.Errorf("a write: %s", c)
		}
	}
	for _, s := range []string{"docs", "wiki"} {
		if v := log.marker(t, s); v != "" {
			t.Errorf("a marker in %s: %q", s, v)
		}
	}
}

// Under the root `ring` takes no store: it reads the markers and stops at a site without one, and an unknown --ring-site stops it
// before anything is read.
func TestRingUnderTheRootTakesNoStore(t *testing.T) {
	m, log := dataKeysStand(t, "under-root", "docs", "wiki")
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	log.take()
	before := len(m.kms.RootCalls())
	for name, stand := range map[string]*mintStand{"the right flags": m, "a mistyped --root-installation": m.as("under-root", otherRootInstallation)} {
		wantError(t, stand.ringShow(t), "start serve first")
		wantError(t, ring(append([]string{"revoke", "--audit-stdout", "--ring-site", "docs", "--purpose", "identity-header", "--kid", "k"},
			stand.args...), io.Discard), "start serve first")
		calls := log.take()
		for _, c := range calls {
			if !strings.HasSuffix(c, "/data-keys") || !strings.HasPrefix(c, "Get ") {
				t.Errorf("%s: %s", name, c)
			}
		}
		untouched(t, log, calls)
	}
	err := ring(append([]string{"show", "--audit-stdout", "--ring-site", "dosc"}, m.args...), io.Discard)
	wantError(t, err, `--ring-site "dosc" is not a site of this installation`)
	if calls := log.take(); len(calls) != 0 {
		t.Errorf("an unknown --ring-site: %v", calls)
	}
	if n := len(m.kms.RootCalls()) - before; n != 0 {
		t.Errorf("%d calls under the root", n)
	}
	// After the first start of serve it works, and writes no marker.
	a, err := m.start(t)
	if err != nil {
		t.Fatal(err)
	}
	a.close()
	log.take()
	if err := m.ringShow(t); err != nil {
		t.Fatal(err)
	}
	for _, c := range log.take() {
		if strings.HasSuffix(c, "/data-keys") && !strings.HasPrefix(c, "Get ") || strings.HasSuffix(c, "/seal-wrapped/wrap2/") ||
			strings.HasSuffix(c, "/seal/wrap2/") {
			t.Errorf("ring show: %s", c)
		}
	}
}

// Under the root a site that cannot be looked at, or whose marker names another installation, ends the whole start and every
// command, and no site is marked.
func TestUnderTheRootOneSiteStopsTheWholeStart(t *testing.T) {
	for name, call := range map[string]string{
		"the marker":   "Get wiki/data-keys",
		"the wraps":    "Query wiki/seal/wrap2/",
		"the wrapped":  "Query wiki/seal-wrapped/wrap2/",
		"first marker": "Get docs/data-keys",
	} {
		t.Run("no answer for "+name, func(t *testing.T) {
			m, log := dataKeysStand(t, "under-root", "docs", "wiki")
			if _, err := m.run(t); err != nil {
				t.Fatal(err)
			}
			log.take()
			log.failOn(call)
			before := len(m.kms.RootCalls())
			_, err := m.start(t)
			wantError(t, err, "injected")
			if strings.HasPrefix(call, "Get ") {
				out, err := m.run(t)
				wantError(t, err, "injected")
				if out != "" {
					t.Errorf("mint: %s", out)
				}
				wantError(t, m.ringShow(t), "injected")
			}
			untouched(t, log, log.take())
			if n := len(m.kms.RootCalls()) - before; n != 0 {
				t.Errorf("%d calls under the root", n)
			}
		})
	}
	t.Run("a marker that cannot be written", func(t *testing.T) {
		m, log := dataKeysStand(t, "under-root", "docs", "wiki")
		if _, err := m.run(t); err != nil {
			t.Fatal(err)
		}
		log.failOn("Transact wiki/data-keys")
		_, err := m.start(t)
		wantError(t, err, "data keys: write wiki/data-keys")
	})
	t.Run("another installation in one site", func(t *testing.T) {
		m, log := dataKeysStand(t, "under-root", "docs", "wiki")
		log.put(t, "wiki/data-keys", "under-root "+otherRootInstallation)
		before := len(m.kms.RootCalls())
		_, err := m.start(t)
		wantError(t, err, `site "wiki"`)
		out, err := m.run(t)
		wantError(t, err, `site "wiki"`)
		if out != "" {
			t.Errorf("mint: %s", out)
		}
		wantError(t, m.ringShow(t), `site "wiki"`)
		if v := log.marker(t, "docs"); v != "" || len(m.kms.RootCalls()) != before {
			t.Errorf("docs is marked %q, or a call under the root was made", v)
		}
	})
}

// Wrapped, a marker stops its own site and no other, with an ERROR line that says what to do. A marker that cannot be read is not
// taken for none.
func TestAMarkerStopsOnlyItsSiteWhenWrapped(t *testing.T) {
	for name, arrange := range map[string]func(*testing.T, *storeLog){
		"a marker":                    func(t *testing.T, log *storeLog) { log.put(t, "wiki/data-keys", underMarker) },
		"a marker that does not read": func(_ *testing.T, log *storeLog) { log.failOn("Get wiki/data-keys") },
	} {
		t.Run(name, func(t *testing.T) {
			says := "give --data-keys under-root"
			if name != "a marker" {
				says = "injected"
			}
			m, log := dataKeysStand(t, "wrapped", "docs", "wiki")
			m.mustRun(t)
			arrange(t, log)
			logs := captureLog(t)
			noWrite := func(process string) {
				t.Helper()
				for _, c := range log.take() {
					if strings.HasPrefix(c, "Transact wiki/") {
						t.Errorf("%s: %s", process, c)
					}
				}
			}
			log.take()

			a, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			if a.table.Served() != 1 || len(a.sites) != 1 || a.sites[0].name != "docs" {
				t.Errorf("serve: %d sites are served", a.table.Served())
			}
			a.close()
			noWrite("serve")
			found := logs.records("site not served")
			if len(found) != 1 || found[0].attrs["site"] != "wiki" || !strings.Contains(fmt.Sprint(found[0].attrs["error"]), says) {
				t.Errorf("serve: the log is %+v", found)
			}

			_, err = m.run(t)
			if err == nil || !strings.Contains(err.Error(), "site wiki: ") || strings.Contains(err.Error(), "site docs: ") {
				t.Errorf("mint: %v", err)
			}
			noWrite("mint")
			var out bytes.Buffer
			err = ring(append([]string{"show", "--audit-stdout"}, m.args...), &out)
			if err == nil || !strings.Contains(err.Error(), says) || strings.Contains(err.Error(), "site docs: ") {
				t.Errorf("ring show: %v", err)
			}
			if !strings.Contains(out.String(), "SITE docs") || strings.Contains(out.String(), "SITE wiki") {
				t.Errorf("ring show printed:\n%s", out.String())
			}
			noWrite("ring show")
			if name == "a marker" {
				for _, msg := range []string{"site not minted for", "site not opened"} {
					if found := logs.records(msg); len(found) != 1 || found[0].attrs["site"] != "wiki" {
						t.Errorf("%s: %+v", msg, found)
					}
				}
			}
		})
	}
}

// A message repeats at most 200 bytes of a stored value, and no control character.
func TestAStoredMarkerIsCutInAMessage(t *testing.T) {
	long := strings.Repeat("b", 1000)
	for name, value := range map[string]string{"unreadable": "x\x1b\n\x00" + long, "another installation": "under-root " + long} {
		t.Run(name, func(t *testing.T) {
			m, log := dataKeysStand(t, "under-root", "docs")
			log.put(t, "docs/data-keys", value)
			_, err := m.start(t)
			if err == nil {
				t.Fatal("accepted")
			}
			got := err.Error()
			if !strings.Contains(got, strings.Repeat("b", 190)) || strings.Contains(got, strings.Repeat("b", 201)) ||
				strings.Contains(got, `\x`) || strings.Contains(got, `\n`) {
				t.Errorf("the message: %s", got)
			}
		})
	}
}

// A store that takes a read of the guard and never answers ends the start after the deadline of one call.
func TestTheGuardOfDataKeysHasADeadline(t *testing.T) {
	m, log := dataKeysStand(t, "under-root", "docs")
	prev := startClock
	t.Cleanup(func() { startClock = prev })
	startClock.callTimeout = 50 * time.Millisecond
	for _, stuck := range []string{"Get docs/data-keys", "Query docs/seal/wrap/"} {
		log.fail = func(ctx context.Context, call string) error {
			if call != stuck {
				return nil
			}
			select {
			case <-ctx.Done():
				return connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
			case <-time.After(10 * time.Second):
				return errors.New("no deadline")
			}
		}
		_, err := m.start(t)
		wantError(t, err, "deadline")
	}
}

// The offboarding under the root calls nothing on the key store, and takes the data keys and the marker of the one site.
func TestSiteEraseUnderTheRoot(t *testing.T) {
	m, log := dataKeysStand(t, "under-root", "docs", "wiki")
	m.mustRun(t)
	flags := []string{"--erase-site", "docs", "--site", "wiki", "--installation", "vendor", "--key-dir", flagValue(m.args, "--key-dir"),
		"--dynamodb-table", "t", "--audit-stdout", "--data-keys", "under-root"}
	err := siteErase(flags, io.Discard, io.Discard)
	wantError(t, err, "needs the service's --root-installation and --root-key")
	flags = append(flags, "--root-installation", testRootInstallation, "--root-key", "awskms")

	calls, described := len(m.kms.RootCalls()), m.kms.Calls(kmstest.OpDescribeKey)["alias/session/vendor/root"]
	var out, audit bytes.Buffer
	if err := siteErase(flags, &out, &audit); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "data-keys") || log.marker(t, "docs") != underMarker {
		t.Errorf("the dry run:\n%s", out.String())
	}
	out.Reset()
	if err := siteErase(append(flags, "--confirm", "docs"), &out, &audit); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(m.kms.RootCalls()) != calls || m.kms.Calls(kmstest.OpDescribeKey)["alias/session/vendor/root"] != described ||
		len(m.kms.Calls(kmstest.OpDeriveSharedSecret))+len(m.kms.Calls(kmstest.OpGetPublicKey)) != 0 {
		t.Error("the erasure called KMS")
	}
	if !strings.Contains(out.String(), "site docs is erased") || log.marker(t, "docs") != "" || log.marker(t, "wiki") != underMarker {
		t.Errorf("after the erasure:\n%s", out.String())
	}
	tally, err := offboard.Count(t.Context(), log.items, "docs")
	if err != nil || tally.Total != 0 {
		t.Errorf("left of docs: %+v %v", tally, err)
	}
}

// The first start under the root makes the data keys of the rings' proofs: it waits for a key store that is away, and a right
// that is missing ends it, with a line that names the call.
func TestAStartUnderTheRootAndTheMakingOfADataKey(t *testing.T) {
	t.Run("away", func(t *testing.T) {
		m, _ := dataKeysStand(t, "under-root", "docs")
		if _, err := m.run(t); err != nil {
			t.Fatal(err)
		}
		clock := fakeStartTime(t, 0)
		f := &faults{op: kmstest.OpGenerateDataKey, n: 2, err: unavailable()}
		m.withFault(t, f.answer)
		a, err := m.start(t)
		if err != nil {
			t.Fatal(err)
		}
		signs(t, a)
		if _, failed := f.count(); failed != 2 || len(clock.pauses) == 0 {
			t.Errorf("%d failed calls, pauses %v", failed, clock.pauses)
		}
	})
	t.Run("denied", func(t *testing.T) {
		m, _ := dataKeysStand(t, "under-root", "docs")
		if _, err := m.run(t); err != nil {
			t.Fatal(err)
		}
		clock, logs := fakeStartTime(t, 0), captureLog(t)
		f := &faults{op: kmstest.OpGenerateDataKey, n: -1, err: accessDenied()}
		m.withFault(t, f.answer)
		if _, err := m.start(t); err == nil {
			t.Fatal("the service started with no right to make a data key")
		}
		if len(clock.pauses) != 0 {
			t.Errorf("a refusal was tried again: %v", clock.pauses)
		}
		found := logs.records("a data key cannot be made: the root refused the GenerateDataKey")
		if len(found) == 0 || found[0].attrs["kind"] != "access_denied" || found[0].attrs["purpose"] != "ring-entry" {
			t.Errorf("the log: %+v", found)
		}
	})
}

// A developer's run on the lab root under the root: no wrapping key, two root files, and a second start over the same directory.
func TestServeOnTheLabRootUnderTheRoot(t *testing.T) {
	const host = "docs.example.test"
	listen, admin := addr(freePort(t)), addr(freePort(t))
	issuer := newSigningIssuer(t, listen, host)
	dir, keyDir := t.TempDir(), filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(filepath.Join(dir, "site-docs.jws"), []byte(siteFile("docs", host, issuer.srv.URL, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--memory-store-loses-everything", "--config-dir", dir, "--key-dir", keyDir, "--audit-stdout", "--site", "docs",
		"--root-installation", "local/session", "--root-key", "lab", "--data-keys", "under-root", "--listen", listen, "--admin", admin,
		"--check-grpc", ""}
	for range 2 {
		stop := startServe(t, admin, &lockedBuffer{}, args)
		signIn(t, issuer, listen, host)
		stop()
		entries, err := os.ReadDir(keyDir)
		if err != nil {
			t.Fatal(err)
		}
		var files []string
		for _, e := range entries {
			files = append(files, e.Name())
		}
		slices.Sort(files)
		if want := []string{"data-root-docs.root", "root-docs.root"}; !slices.Equal(files, want) {
			t.Fatalf("the directory holds %v, want %v", files, want)
		}
	}
}

// signIn signs a person in at the service and returns the cookies of the session.
func signIn(t *testing.T, issuer *signingIssuer, listen, host string) []*http.Cookie {
	t.Helper()
	res := browse(t, listen, host, core.PathLogin+"?return_to=%2Fapp")
	loc, err := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || err != nil || loc.Query().Get("request_uri") == "" {
		t.Fatalf("login: %d %q (the issuer refused: %v)", res.StatusCode, res.Header.Get("Location"), issuer.refused())
	}
	code, state := issuer.authorize(t, loc.Query().Get("request_uri"))
	back := browse(t, listen, host, core.PathCallback+"?"+url.Values{"code": {code}, "state": {state}, "iss": {issuer.srv.URL}}.Encode(), res.Cookies()...)
	if back.StatusCode != http.StatusFound || back.Header.Get("Location") != "/app" {
		t.Fatalf("callback: %d %q (the issuer refused: %v)", back.StatusCode, back.Header.Get("Location"), issuer.refused())
	}
	return back.Cookies()
}

// allows says whether the check allows a request with the cookies.
func allows(t *testing.T, a *app, host string, cookies []*http.Cookie) bool {
	t.Helper()
	var values []string
	for _, c := range cookies {
		values = append(values, c.Name+"="+c.Value)
	}
	d := a.table.Check(t.Context(), core.Request{Method: http.MethodGet, Host: host, Path: "/app", Header: http.Header{"Cookie": {strings.Join(values, "; ")}}})
	if d.Outcome != core.Allow {
		t.Logf("the check of %s: outcome %v, status %d, reason %q", host, d.Outcome, d.Status, d.Reason)
	}
	return d.Outcome == core.Allow
}

// `session serve` under the root, whole: a person signs in, the session is there after a restart, and a second replica reads it.
func TestServeUnderTheRootAcrossARestartAndASecondReplica(t *testing.T) {
	const host = "docs.example.test"
	listen, admin := addr(freePort(t)), addr(freePort(t))
	issuer := newSigningIssuer(t, listen, host)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", host, issuer.srv.URL, "")}, "--data-keys", "under-root")
	log := logStore(t)
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	prevBuild := buildApp
	t.Cleanup(func() { buildApp = prevBuild })
	var built *app
	buildApp = func(ctx context.Context, f serveFlags, serve bool) (*app, error) {
		a, err := build(ctx, f, serve)
		built = a
		return a, err
	}
	args := append(slices.Clone(m.args), "--audit-stdout", "--listen", listen, "--admin", admin, "--check-grpc", "")

	stop := startServe(t, admin, &lockedBuffer{}, args)
	cookies := signIn(t, issuer, listen, host)
	if !allows(t, built, host, cookies) {
		t.Fatal("the session is not allowed")
	}
	stop()

	startServe(t, admin, &lockedBuffer{}, args)
	if !allows(t, built, host, cookies) {
		t.Fatal("the session is gone after a restart")
	}
	replica, err := build(context.Background(), stageFlags(t, append(slices.Clone(m.args), "--audit-stdout")), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replica.close)
	if !allows(t, replica, host, cookies) {
		t.Fatal("the second replica does not read the session")
	}
	signs(t, replica)
	if v := log.marker(t, "docs"); v != underMarker {
		t.Errorf("the marker is %q", v)
	}
}

// A key driver over a socket under the root, with a site whose client assertion is on an anchor key: the service's driver holds
// the data root, the root and the anchor key, the minter's the root alone, and there is no wrapping key. Each has a state
// directory of its own with the same root for the pairs, since a software driver refuses a directory with a key it did not
// declare.
func TestAnAnchoredSiteOnAKeySocketUnderTheRoot(t *testing.T) {
	issuer := discovery(t)
	mem := storetest.New(nil)
	storeSock := serveStore(t, mem)
	declared := func(rootFor string) []purpose.Declaration {
		var out bytes.Buffer
		if err := purposesCmd([]string{"--installation", "vendor", "--site", "docs", "--anchor-client-assertion", "docs",
			"--data-keys", "under-root", "--root-for", rootFor}, &out); err != nil {
			t.Fatal(err)
		}
		set, err := purpose.Parse(&out)
		if err != nil {
			t.Fatal(err)
		}
		return set.List()
	}
	stateDir := func() string {
		dir := filepath.Join(shortDir(t), "state")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	mintDir, serveDir := stateDir(), stateDir()
	if _, err := software.AddRootVersion(mintDir, declared("mint"), "root-vendor"); err != nil {
		t.Fatal(err)
	}
	root, err := os.ReadFile(filepath.Join(mintDir, "root-vendor.root")) //nolint:gosec // G304: the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(serveDir, "root-vendor.root"), root, 0o600); err != nil { //nolint:gosec // G703: the test's own directories
		t.Fatal(err)
	}
	if _, err := software.AddRootVersion(serveDir, declared("serve"), "data-root-vendor"); err != nil {
		t.Fatal(err)
	}
	socketOf := func(dir, rootFor string) string {
		svc, err := software.New(software.Options{StateDir: dir, Purposes: declared(rootFor), LabRoot: true})
		if err != nil {
			t.Fatal(err)
		}
		path, h := svc.Handler()
		return serveOnSocket(t, filepath.Join(shortDir(t), "key.sock"), path, h)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "site-docs.jws"), []byte(siteFile("docs", "docs.example.test", issuer, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_REGION", "eu-west-1")
	flags := func(keySock string) serveFlags {
		return stageFlags(t, []string{"--config-dir", dir, "--store-socket", storeSock, "--key-socket", keySock, "--audit-stdout",
			"--site", "docs", "--installation", "vendor", "--anchor-client-assertion", "docs", "--data-keys", "under-root",
			"--root-installation", testRootInstallation, "--root-key", "socket"})
	}
	if err := runMint(context.Background(), flags(socketOf(mintDir, "mint")), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	serveSock := socketOf(serveDir, "serve")
	a, err := build(context.Background(), flags(serveSock), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.close)
	if a.table.Served() != 1 {
		t.Fatal("the site is not served")
	}
	signs(t, a)
	if _, err := a.sites[0].signer.Sign(t.Context(), map[string]any{"sub": "session-docs"}); err != nil {
		t.Fatalf("the client assertion on the anchor key: %v", err)
	}
	docs := a.sites[0].core
	id, err := docs.Create(t.Context(), &core.Record{Subject: "alice", Issuer: issuer, SID: "s1", Claims: core.Claims{Name: "Alice"},
		IDToken: "id-token", AccessToken: "access-token"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !allows(t, a, "docs.example.test", []*http.Cookie{{Name: docs.CookieName(), Value: id}}) { //nolint:gosec // G124: a request's cookie, not one that is set
		t.Fatal("the session is not allowed")
	}
	var data int
	for _, k := range mem.Keys() {
		if strings.HasPrefix(k, "docs/seal/rootkey/") {
			data++
		}
		if strings.Contains(k, "/wrap/") || strings.Contains(k, "/wrap2/") {
			t.Errorf("a wrap: %s", k)
		}
	}
	if data == 0 {
		t.Error("no data key under the root")
	}
}
