package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/kmstest"
	"github.com/truvity/session/internal/sealer"
)

// Decision 0077: `session data-keys rotate`.

var bothDataKeys = []string{dataKeysWrapped, dataKeysUnderRoot}

// rotateKeys runs `session data-keys rotate` with the stand's flags and more, and returns what it printed.
func (m *mintStand) rotateKeys(more ...string) (string, error) {
	var w bytes.Buffer
	err := dataKeysCommand(append(append([]string{"rotate"}, m.args...), more...), &w)
	return w.String(), err
}

// dataKeyItems are the store's items of the data key of a site's purpose, with what follows the purpose in each name.
func dataKeyItems(t *testing.T, log *storeLog, mode, site, purpose string) map[string]*storev1.DriverItem {
	t.Helper()
	kind := "wrap2/"
	if mode == dataKeysUnderRoot {
		kind = "rootkey/"
	}
	prefix := sealer.SealPrefix(site) + kind + site + "/" + purpose + "/"
	res, err := log.items.Query(context.Background(), connect.NewRequest(&storev1.QueryRequest{Prefix: []byte(prefix), PageSize: 500, Linearizable: true}))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*storev1.DriverItem{}
	for _, it := range res.Msg.GetItems() {
		out[strings.TrimPrefix(string(it.GetKey()), prefix)] = it
	}
	return out
}

// generations are the numbers of those items.
func generations(t *testing.T, log *storeLog, mode, site, purpose string) string {
	t.Helper()
	var out []string
	for k := range dataKeyItems(t, log, mode, site, purpose) {
		n, _, _ := strings.Cut(k, "/")
		out = append(out, n)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// dropGeneration takes a generation of a data key out of the store.
func dropGeneration(t *testing.T, log *storeLog, mode, site, purpose, generation string) {
	t.Helper()
	dropped := false
	for k, it := range dataKeyItems(t, log, mode, site, purpose) {
		if n, _, _ := strings.Cut(k, "/"); n != generation {
			continue
		}
		if _, err := log.items.Transact(context.Background(), connect.NewRequest(&storev1.TransactRequest{
			Deletes: []*storev1.Delete{{Key: it.GetKey()}}})); err != nil {
			t.Fatal(err)
		}
		dropped = true
	}
	if !dropped {
		t.Fatalf("no generation %s of %s/%s", generation, site, purpose)
	}
}

// siteOf is a site of the installation by its name.
func siteOf(t *testing.T, a *app, name string) *siteApp {
	t.Helper()
	for _, s := range a.sites {
		if s.name == name {
			return s
		}
	}
	t.Fatalf("no site %s", name)
	return nil
}

// signedIn makes a session at the site, as a sign-in does.
func signedIn(t *testing.T, a *app, site string) *http.Cookie {
	t.Helper()
	s := siteOf(t, a, site)
	c := s.core
	id, err := c.Create(t.Context(), &core.Record{Subject: "alice", Issuer: s.file.Issuers[0].Issuer, SID: "s1", Claims: core.Claims{Name: "Alice"},
		IDToken: "id-token", AccessToken: "access-token"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: c.CookieName(), Value: id} //nolint:gosec // G124: a request's cookie, not one that is set
}

func allowed(t *testing.T, a *app, site string, c *http.Cookie) bool {
	t.Helper()
	return allows(t, a, site+".example.test", []*http.Cookie{c})
}

// sealsAll makes a data key for every sealing purpose of the site, as use does.
func sealsAll(t *testing.T, a *app, site string) {
	t.Helper()
	b, err := sealer.Open(t.Context(), sealer.Options{Keys: a.routed, Items: a.store.Items, Installation: "session/vendor", Site: site,
		Wraps: a.f.wrapForm(), DataKeys: a.f.dataKeyMode(), RootInstallation: a.f.rootInstallation})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Stop()
	for _, p := range sealer.RotatedPurposes() {
		if _, err := b.Seal(t.Context(), p, []byte("x"), []byte("v")); err != nil {
			t.Fatal(err)
		}
	}
}

// movableClock is the time of the seal blocks, which a test moves on.
type movableClock struct{ on atomic.Int64 }

func (c *movableClock) now() time.Time          { return time.Now().Add(time.Duration(c.on.Load())) }
func (c *movableClock) advance(d time.Duration) { c.on.Add(int64(d)) }

func lines(out, start string) []string {
	var found []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, start) {
			found = append(found, l)
		}
	}
	return found
}

// The command makes a new data key for what each site seals while the service runs. The sessions of before still open, in the
// service that runs and in one that starts later; new ones are sealed under the new generation; a purpose without a key gets none,
// and the keys that find a session stay.
func TestDataKeysRotateWhileTheServiceRuns(t *testing.T) {
	for _, mode := range bothDataKeys {
		t.Run(mode, func(t *testing.T) {
			m, log := dataKeysStand(t, mode, "docs", "wiki")
			if _, err := m.run(t); err != nil {
				t.Fatal(err)
			}
			clock := &movableClock{}
			a, err := m.start(t, func(f *serveFlags) { f.clock = clock.now })
			if err != nil {
				t.Fatal(err)
			}
			before := map[string]*http.Cookie{"docs": signedIn(t, a, "docs"), "wiki": signedIn(t, a, "wiki")}
			macs := map[string]string{}
			for _, p := range sealer.KeptPurposes() {
				macs[p] = generations(t, log, mode, "docs", p)
			}

			pairs := m.kms.Calls(kmstest.OpGenerateDataKeyPairWithoutPlaintext)["alias/session/vendor/root"]
			out, err := m.rotateKeys("--listen", ":8080", "--audit-stdout")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, site := range []string{"docs", "wiki"} {
				for _, want := range []string{
					"rotated site=" + site + " purpose=session-record generation=2 finished=yes",
					"nothing to rotate site=" + site + " purpose=signin-record: it has no data key yet",
					"nothing to rotate site=" + site + " purpose=exchanged: it has no data key yet",
				} {
					if !slices.Contains(strings.Split(out, "\n"), want) {
						t.Errorf("no line %q in\n%s", want, out)
					}
				}
				if got := generations(t, log, mode, site, core.PurposeSessionRecord); got != "1 2" {
					t.Errorf("%s: the generations are %q", site, got)
				}
				for _, p := range []string{core.PurposeSignInRecord, core.PurposeExchanged} {
					if got := generations(t, log, mode, site, p); got != "" {
						t.Errorf("%s: a key was made for %s, which is not used: %q", site, p, got)
					}
				}
			}
			if !strings.Contains(out, "left as they are: the keys of session-key and lookup-key") {
				t.Errorf("no word of the keys that stay:\n%s", out)
			}
			for p, was := range macs {
				if got := generations(t, log, mode, "docs", p); got != was || was != "1" {
					t.Errorf("the generations of %s: %q, before %q", p, got, was)
				}
			}
			// The command makes no signing pair: it needs no right of the minter.
			if got := m.kms.Calls(kmstest.OpGenerateDataKeyPairWithoutPlaintext)["alias/session/vendor/root"]; got != pairs {
				t.Errorf("%d pairs were made", got-pairs)
			}

			// The service that runs goes on, before and after it takes the new generation.
			between := signedIn(t, a, "docs")
			clock.advance(16 * time.Minute)
			after := signedIn(t, a, "docs")
			for what, c := range map[string]*http.Cookie{"before": before["docs"], "between": between, "after": after} {
				if !allowed(t, a, "docs", c) {
					t.Errorf("the running service does not open the session of %s", what)
				}
			}
			if !allowed(t, a, "wiki", before["wiki"]) {
				t.Error("the running service does not open wiki's session")
			}
			b, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			if !allowed(t, b, "docs", before["docs"]) || !allowed(t, b, "docs", between) || !allowed(t, b, "docs", after) {
				t.Error("a new server does not open every session")
			}

			// Which generation sealed what: without the first one, the session of before is gone and the one of after is not.
			dropGeneration(t, log, mode, "docs", core.PurposeSessionRecord, "1")
			c, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			if allowed(t, c, "docs", before["docs"]) || !allowed(t, c, "docs", after) {
				t.Error("the session made after the rotation is not under the new generation")
			}
		})
	}
}

// Again is safe, and one site can be rotated alone.
func TestDataKeysRotateTwiceAndOneSite(t *testing.T) {
	for _, mode := range bothDataKeys {
		t.Run(mode, func(t *testing.T) {
			m, log := dataKeysStand(t, mode, "docs", "wiki")
			if _, err := m.run(t); err != nil {
				t.Fatal(err)
			}
			a, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			was := signedIn(t, a, "docs")
			sealsAll(t, a, "docs")
			sealsAll(t, a, "wiki")
			for i := 2; i <= 3; i++ {
				out, err := m.rotateKeys("--rotate-site", "docs")
				if err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				if got := lines(out, "rotated site=docs"); len(got) != 3 || !strings.Contains(got[0], fmt.Sprintf("generation=%d finished=yes", i)) {
					t.Errorf("run %d:\n%s", i, out)
				}
				if strings.Contains(out, "site=wiki") {
					t.Errorf("the other site was touched:\n%s", out)
				}
			}
			for site, want := range map[string]string{"docs": "1 2 3", "wiki": "1"} {
				if got := generations(t, log, mode, site, core.PurposeSessionRecord); got != want {
					t.Errorf("%s: the generations are %q, want %q", site, got, want)
				}
			}
			if !allowed(t, a, "docs", was) {
				t.Error("the session of before does not open after two rotations")
			}
			if _, err := m.rotateKeys("--rotate-site", "blog"); err == nil || !strings.Contains(err.Error(), `"blog" is not a site of this installation`) {
				t.Errorf("a site that is none: %v", err)
			}
		})
	}
}

// A line that fails does not stop the others, and the run ends with an error that names it. The next run does what is left.
func TestDataKeysRotateGoesOnAfterAFailure(t *testing.T) {
	for _, mode := range bothDataKeys {
		t.Run(mode, func(t *testing.T) {
			m, log := dataKeysStand(t, mode, "docs", "wiki")
			if _, err := m.run(t); err != nil {
				t.Fatal(err)
			}
			a, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			sealsAll(t, a, "docs")
			sealsAll(t, a, "wiki")
			log.mu.Lock()
			log.fail = func(_ context.Context, call string) error {
				if strings.HasPrefix(call, "Transact") && strings.Contains(call, "/docs/"+core.PurposeSignInRecord+"/") {
					return connect.NewError(connect.CodeUnavailable, errors.New("injected"))
				}
				return nil
			}
			log.mu.Unlock()
			out, err := m.rotateKeys()
			if err == nil || !strings.Contains(err.Error(), "site docs: purpose signin-record") || strings.Contains(err.Error(), "wiki") {
				t.Errorf("the error: %v", err)
			}
			if len(lines(out, "rotated ")) != 5 || len(lines(out, "failed site=docs purpose=signin-record: ")) != 1 {
				t.Errorf("one line of six fails:\n%s", out)
			}
			log.failOn("")
			if out, err := m.rotateKeys(); err != nil || len(lines(out, "rotated ")) != 6 {
				t.Errorf("the next run: %v\n%s", err, out)
			}
		})
	}
}

// A store that does not answer ends the run at its time limit, with a line for each line of data keys.
func TestDataKeysRotateEndsAtItsTimeLimit(t *testing.T) {
	m, log := dataKeysStand(t, dataKeysWrapped, "docs", "wiki")
	m.mustRun(t)
	log.mu.Lock()
	log.fail = func(ctx context.Context, call string) error {
		if strings.HasPrefix(call, "Query") {
			<-ctx.Done()
			return connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
		}
		return nil
	}
	log.mu.Unlock()
	start := time.Now()
	out, err := m.rotateKeys("--time-limit", "300ms")
	if err == nil || len(lines(out, "failed ")) != 6 {
		t.Errorf("%v\n%s", err, out)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("it took %s", took)
	}
	if _, err := m.rotateKeys("--time-limit", "0"); err == nil || !strings.Contains(err.Error(), "--time-limit") {
		t.Errorf("no time at all: %v", err)
	}
}

// A generation that stands above the new one is said, with an error; the next runs pass it.
func TestDataKeysRotateThatIsNotFinished(t *testing.T) {
	for _, mode := range bothDataKeys {
		t.Run(mode, func(t *testing.T) {
			m, log := dataKeysStand(t, mode, "docs")
			if _, err := m.run(t); err != nil {
				t.Fatal(err)
			}
			a, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			was := signedIn(t, a, "docs")
			// An item under another number than its own does not open.
			for k, it := range dataKeyItems(t, log, mode, "docs", core.PurposeSessionRecord) {
				key := strings.TrimSuffix(string(it.GetKey()), k) + "4" + strings.TrimPrefix(k, "1")
				log.put(t, key, string(it.GetValue()))
			}
			warned := logs(t)
			for i := 2; i <= 3; i++ {
				out, err := m.rotateKeys()
				if err == nil || !strings.Contains(err.Error(), "site docs: purpose session-record: not finished: run the command again") {
					t.Errorf("the error: %v", err)
				}
				if want := fmt.Sprintf("not finished site=docs purpose=session-record generation=%d above=4: run the command again", i); !strings.Contains(out, want) {
					t.Errorf("no %q in\n%s", want, out)
				}
			}
			if !strings.Contains(warned.String(), "a rotation of the data keys is not finished: run `session data-keys rotate`") {
				t.Errorf("no warning:\n%s", warned.String())
			}
			out, err := m.rotateKeys()
			if err != nil || !strings.Contains(out, "rotated site=docs purpose=session-record generation=5 finished=yes") {
				t.Errorf("the run that passes it: %v\n%s", err, out)
			}
			if !allowed(t, a, "docs", was) {
				t.Error("the session of before does not open")
			}
		})
	}
}

// A generation far above is said, and is not the command's to pass: the line is finished, and the sessions of before open.
func TestDataKeysRotateSaysWhatStandsFarAbove(t *testing.T) {
	for _, mode := range bothDataKeys {
		t.Run(mode, func(t *testing.T) {
			m, log := dataKeysStand(t, mode, "docs")
			if _, err := m.run(t); err != nil {
				t.Fatal(err)
			}
			a, err := m.start(t)
			if err != nil {
				t.Fatal(err)
			}
			was := signedIn(t, a, "docs")
			for k, it := range dataKeyItems(t, log, mode, "docs", core.PurposeSessionRecord) {
				log.put(t, strings.TrimSuffix(string(it.GetKey()), k)+"5000"+strings.TrimPrefix(k, "1"), string(it.GetValue()))
			}
			out, err := m.rotateKeys()
			if err != nil || !slices.Contains(strings.Split(out, "\n"), "rotated site=docs purpose=session-record generation=2 finished=yes far_above=5000") {
				t.Errorf("%v\n%s", err, out)
			}
			if !allowed(t, a, "docs", was) {
				t.Error("the session of before does not open")
			}
		})
	}
}

// A site where nothing could be rotated is no success: it was never used, or the command looked in the wrong place. The other sites are
// rotated all the same.
func TestDataKeysRotateOfASiteWithNoDataKeyIsAnError(t *testing.T) {
	m, _ := dataKeysStand(t, dataKeysWrapped, "docs", "wiki")
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	a, err := m.start(t)
	if err != nil {
		t.Fatal(err)
	}
	signedIn(t, a, "docs")
	out, err := m.rotateKeys()
	if !errors.Is(err, errNothingRotated) || !strings.Contains(err.Error(), "site wiki: ") || strings.Contains(err.Error(), "site docs") {
		t.Errorf("a site that was never used: %v", err)
	}
	if len(lines(out, "rotated site=docs purpose=session-record ")) != 1 || len(lines(out, "nothing to rotate site=wiki ")) != 3 {
		t.Errorf("the lines:\n%s", out)
	}
	for _, want := range []string{"never sealed anything", "--wraps", "the table"} {
		if !strings.Contains(errNothingRotated.Error(), want) {
			t.Errorf("the error does not name %q", want)
		}
	}
	// The flags of an earlier stage of the move to proven wraps, against the store after it.
	out, err = m.rotateKeys("--rotate-site", "docs", "--wraps", "first-form", "--entries", "unproven")
	if !errors.Is(err, errNothingRotated) || len(lines(out, "nothing to rotate site=docs ")) != 3 {
		t.Errorf("flags that are not serve's: %v\n%s", err, out)
	}
}

// Under the root the command refuses a site that also holds wrapped data keys, as serve does.
func TestDataKeysRotateRefusesWrapsUnderTheRoot(t *testing.T) {
	m, log := dataKeysStand(t, dataKeysUnderRoot, "docs")
	m.mustRun(t)
	log.put(t, sealer.SealPrefix("docs")+"wrap2/docs/"+core.PurposeSessionRecord+"/1/n", "a wrap")
	out, err := m.rotateKeys()
	if !errors.Is(err, errOtherDataKeys) || len(lines(out, "failed ")) != 3 {
		t.Errorf("%v\n%s", err, out)
	}
}

// The issuer's logout ends a session that was made before the rotation, on a server that started after it: by sid and by subject. The
// keys that find a session are the ones of before.
func TestTheIssuersLogoutEndsASessionOfBeforeTheRotation(t *testing.T) {
	for _, mode := range bothDataKeys {
		for by, claims := range map[string]map[string]any{"sid": {"sid": "sid-1"}, "subject": {"sub": "person-1"}} {
			t.Run(mode+" by "+by, func(t *testing.T) {
				const host = "docs.example.test"
				noHardening(t)
				listen, admin := addr(freePort(t)), addr(freePort(t))
				issuer := newSigningIssuer(t, listen, host)
				m := newMintStand(t, map[string]string{"docs": siteFile("docs", host, issuer.srv.URL, "")}, "--data-keys", mode)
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
				said := &lockedBuffer{}
				stop := startServe(t, admin, said, args)
				before := signIn(t, issuer, listen, host)
				if out, err := m.rotateKeys(); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				stop()
				startServe(t, admin, said, args)
				after := signIn(t, issuer, listen, host)
				if got := generations(t, log, mode, "docs", core.PurposeSessionRecord); got != "1 2" {
					t.Fatalf("the generations are %q", got)
				}
				if !allows(t, built, host, before) || !allows(t, built, host, after) {
					t.Fatal("a session does not open before the logout")
				}
				form := url.Values{"logout_token": {issuer.logoutToken(t, claims)}}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+listen+core.PathBackChannel, strings.NewReader(form.Encode()))
				if err != nil {
					t.Fatal(err)
				}
				req.Host = host
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = res.Body.Close()
				if res.StatusCode != http.StatusOK {
					t.Fatalf("the logout: %d\n%s", res.StatusCode, said.String())
				}
				if allows(t, built, host, before) {
					t.Error("the session of before the rotation is still there")
				}
				if allows(t, built, host, after) {
					t.Error("the session of after the rotation is still there")
				}
			})
		}
	}
}

// The command takes no store that the service has not taken, or that is of the other form, and makes nothing in it.
func TestDataKeysRotateNeedsTheStoreOfTheFlags(t *testing.T) {
	m, log := dataKeysStand(t, dataKeysUnderRoot, "docs")
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	out, err := m.rotateKeys()
	if err == nil || !strings.Contains(err.Error(), "start serve first") || len(lines(out, "failed ")) != 3 {
		t.Errorf("before the first start: %v\n%s", err, out)
	}
	m.mustRun(t)
	if _, err := m.as(dataKeysWrapped, "").rotateKeys(); !errors.Is(err, errOtherDataKeys) {
		t.Errorf("the other form: %v", err)
	}
	if got := generations(t, log, dataKeysWrapped, "docs", core.PurposeSessionRecord); got != "" {
		t.Errorf("wraps were made: %s", got)
	}
	for _, args := range [][]string{nil, {"show"}} {
		if err := dataKeysCommand(args, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage: session data-keys rotate") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := dataKeysCommand([]string{"rotate", "-h"}, &bytes.Buffer{}); err != nil {
		t.Errorf("the help: %v", err)
	}
	// The order for a server that refuses: no rotation of an older copy, then every server, then the command.
	old, restart, run := strings.Index(rotateHelp, "do NOT rotate. Empty the store"), strings.Index(rotateHelp, "restart ALL servers"),
		strings.Index(rotateHelp, "run this command once")
	if old < 0 || restart < old || run < restart {
		t.Error("the help does not say to look for an older copy first, then to restart, then to rotate")
	}
}

// A server whose newest data key is gone from the store answers 503, calls it rotate and not store, and says what to do, at most once
// in ten minutes for a purpose. Restarting the servers and then running the command puts it right, and nobody is signed out.
func TestAServerThatNeedsARotationSaysSo(t *testing.T) {
	for _, mode := range bothDataKeys {
		t.Run(mode, func(t *testing.T) {
			const host = "docs.example.test"
			noHardening(t)
			listen, admin := addr(freePort(t)), addr(freePort(t))
			issuer := newSigningIssuer(t, listen, host)
			m := newMintStand(t, map[string]string{"docs": siteFile("docs", host, issuer.srv.URL, "")}, "--data-keys", mode)
			log := logStore(t)
			if _, err := m.run(t); err != nil {
				t.Fatal(err)
			}
			clock := &movableClock{}
			prevBuild := buildApp
			t.Cleanup(func() { buildApp = prevBuild })
			var built *app
			buildApp = func(ctx context.Context, f serveFlags, serve bool) (*app, error) {
				f.clock = clock.now
				a, err := build(ctx, f, serve)
				built = a
				return a, err
			}
			args := append(slices.Clone(m.args), "--audit-stdout", "--listen", listen, "--admin", admin, "--check-grpc", "")
			said := &lockedBuffer{}
			stop := startServe(t, admin, said, args)
			first := signIn(t, issuer, listen, host)
			if out, err := m.rotateKeys(); err != nil || len(lines(out, "rotated ")) != 2 {
				t.Fatalf("%v\n%s", err, out)
			}
			clock.advance(16 * time.Minute)
			second := signIn(t, issuer, listen, host) // the server takes the second generation
			dropGeneration(t, log, mode, "docs", core.PurposeSignInRecord, "2")
			clock.advance(16 * time.Minute)

			line := func() int { return strings.Count(said.String(), needsRestart) }
			refused := func() {
				t.Helper()
				if res := browse(t, listen, host, core.PathLogin+"?return_to=%2Fapp"); res.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("the sign-in: %d", res.StatusCode)
				}
			}
			for range 3 {
				refused()
			}
			if line() != 1 {
				t.Errorf("%d lines that say what to do:\n%s", line(), said.String())
			}
			var end string
			for _, l := range strings.Split(said.String(), "\n") {
				if strings.Contains(l, `"msg":"sign-in path refused"`) {
					end = l
				}
			}
			if !strings.Contains(end, `"reason":"rotate"`) || !strings.Contains(end, `"refusal":"rotate"`) || !strings.Contains(end, `"status":503`) {
				t.Errorf("the end of the sign-in: %s", end)
			}
			page := pageOf(t, admin)
			if !strings.Contains(page, `session_signins_total{site="docs",outcome="unavailable",reason="rotate"} 3`) ||
				!strings.Contains(page, `session_signins_total{site="docs",outcome="unavailable",reason="store"} 0`) {
				t.Errorf("the counters:\n%s", page)
			}
			clock.advance(rotateLineEvery)
			refused()
			if line() != 2 {
				t.Errorf("%d lines after ten more minutes", line())
			}
			if !allows(t, built, host, first) {
				t.Error("a person who is signed in is refused, although only sign-ins need the key")
			}

			// The documented way out.
			stop()
			startServe(t, admin, said, args)
			if out, err := m.rotateKeys(); err != nil || len(lines(out, "rotated ")) != 2 {
				t.Fatalf("%v\n%s", err, out)
			}
			third := signIn(t, issuer, listen, host)
			for i, c := range [][]*http.Cookie{first, second, third} {
				if !allows(t, built, host, c) {
					t.Errorf("session %d does not open", i+1)
				}
			}
			if line() != 2 {
				t.Error("the restarted server refuses")
			}
		})
	}
}

// The lines of the block's warnings that say something of their own. A refusal and the warning before it give one line.
func TestTheWarningsAboutAGenerationSayWhatToDo(t *testing.T) {
	out := logs(t)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	observe := sealFacts("docs", nil, func() time.Time { return now })
	said := func(e seal.Event) string {
		before := len(out.String())
		observe(context.Background(), e)
		return out.String()[before:]
	}
	event := func(reason string) seal.Event {
		return seal.Event{Action: seal.EventWarning, Purpose: core.PurposeSessionRecord, Scope: "docs", Generation: 7, Reason: reason}
	}
	for reason, want := range map[string]string{seal.WarningPassedOver: passedOver, seal.WarningUnfinished: "run `session data-keys rotate`"} {
		if got := said(event(reason)); !strings.Contains(got, `"level":"WARN"`) || !strings.Contains(got, want) ||
			!strings.Contains(got, `"generation":7`) || !strings.Contains(got, `"reason":"`+reason+`"`) {
			t.Errorf("%s: %s", reason, got)
		}
	}
	got := said(event(seal.WarningRotate))
	if !strings.Contains(got, `"level":"ERROR"`) || !strings.Contains(got, needsRestart) || !strings.Contains(got, `"generation":7`) {
		t.Errorf("rotate: %s", got)
	}
	refusal := seal.Event{Action: seal.EventRefuse, Op: seal.OpSeal, Purpose: core.PurposeSessionRecord, Reason: seal.ReasonRotate}
	if got := said(refusal); got != "" {
		t.Errorf("the refusal after the warning: %s", got)
	}
	other := refusal
	other.Purpose = core.PurposeSignInRecord
	if got := said(other); !strings.Contains(got, needsRestart) {
		t.Errorf("another purpose: %s", got)
	}
	now = now.Add(rotateLineEvery)
	if got := said(refusal); !strings.Contains(got, needsRestart) {
		t.Errorf("ten minutes later: %s", got)
	}
	refusal.Reason = seal.ReasonStore
	if got := said(refusal); got != "" {
		t.Errorf("another refusal: %s", got)
	}
	old, restart, run := strings.Index(needsRestart, "do not rotate: empty the store"), strings.Index(needsRestart, "restart ALL servers"),
		strings.Index(needsRestart, "run `session data-keys rotate` once")
	if old < 0 || restart < old || run < restart {
		t.Error("the line does not say to look for an older copy first, then to restart, then to rotate")
	}
}
