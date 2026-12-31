package main

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// Decision 0079: `session serve` opens at its start what a sign-in opens, so that a server that was restarted and then lost its key
// store still takes a sign-in. The production wiring of serve runs over the KMS double, with a fault in front of it.

// switchedStore is the key store of a test: it notes the calls, and fails or holds all of them when told to.
type switchedStore struct {
	mu    sync.Mutex
	away  bool
	hang  bool
	slow  time.Duration // what each call takes before it answers
	calls []string
}

func (s *switchedStore) fault(ctx context.Context, op string) error {
	s.mu.Lock()
	s.calls = append(s.calls, op)
	away, hang, slow := s.away, s.hang, s.slow
	s.mu.Unlock()
	if slow > 0 {
		select {
		case <-time.After(slow):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if hang {
		<-ctx.Done()
		return ctx.Err()
	}
	if away {
		return unavailable()
	}
	return nil
}

func (s *switchedStore) set(away, hang bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.away, s.hang = away, hang
}

func (s *switchedStore) setSlow(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slow = d
}

// take is the calls since the last take.
func (s *switchedStore) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.calls)
	s.calls = nil
	return out
}

// signInStand is a minted installation of one site that people sign in at, to run `session serve` on.
type signInStand struct {
	store         *switchedStore
	issuer        *signingIssuer
	listen, admin string
	args          []string
}

const signInHost = "docs.example.test"

func newSignInStand(t *testing.T, underRoot bool) *signInStand {
	t.Helper()
	s := &signInStand{store: &switchedStore{}, listen: addr(freePort(t)), admin: addr(freePort(t))}
	s.issuer = newSigningIssuer(t, s.listen, signInHost)
	extra := []string{"--key", "wrapping=awskms"}
	if underRoot {
		extra = []string{"--data-keys", "under-root"}
	}
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", signInHost, s.issuer.srv.URL, "")}, extra...)
	if !underRoot {
		m.kms.AddAgreementKey("alias/session/vendor/wrapping")
	}
	if out, err := m.run(t); err != nil {
		t.Fatalf("mint: %v\n%s", err, out)
	}
	m.withFault(t, s.store.fault)
	s.args = append(slices.Clone(m.args), "--audit-stdout", "--listen", s.listen, "--admin", s.admin, "--check-grpc", "")
	return s
}

// signIn takes a browser through a sign-in and answers the status of the last step: 302 to the page it asked for when it worked.
func (s *signInStand) signIn(t *testing.T) int {
	t.Helper()
	res := browse(t, s.listen, signInHost, core.PathLogin+"?return_to=%2Fapp")
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), s.issuer.srv.URL) {
		return res.StatusCode
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code, state := s.issuer.authorize(t, loc.Query().Get("request_uri"))
	res = browse(t, s.listen, signInHost, core.PathCallback+"?"+url.Values{"code": {code}, "state": {state}}.Encode(), res.Cookies()...)
	if res.StatusCode == http.StatusFound && res.Header.Get("Location") != "/app" {
		t.Fatalf("the callback sent the browser to %q", res.Header.Get("Location"))
	}
	return res.StatusCode
}

var dataKeyShapes = []struct {
	name      string
	underRoot bool
}{{"wrapped", false}, {"under-root", true}}

func TestASignInAfterTheKeyStoreIsGone(t *testing.T) {
	for _, shape := range dataKeyShapes {
		t.Run(shape.name, func(t *testing.T) {
			s := newSignInStand(t, shape.underRoot)
			logs := &lockedBuffer{}
			// The first start makes the data keys, the second opens them.
			for _, start := range []string{"the first start after mint", "a restart"} {
				stop := startServe(t, s.admin, logs, s.args)
				s.store.take()
				s.store.set(true, false)
				if got := s.signIn(t); got != http.StatusFound {
					t.Fatalf("%s, then the store away: a sign-in answered %d\n%s", start, got, logs.String())
				}
				if calls := s.store.take(); len(calls) != 0 {
					t.Errorf("%s: the sign-in called the key store: %v", start, calls)
				}
				s.store.set(false, false)
				stop()
			}
			if strings.Contains(logs.String(), dataKeyNotOpened) {
				t.Errorf("a warning of a start that opened its keys:\n%s", logs.String())
			}
		})
	}
}

// The store goes away between the pairs and the data keys: the start goes on, says so once, and a sign-in works when the store is
// back, as before.
func TestAStartThatCannotOpenTheDataKeys(t *testing.T) {
	for _, c := range []struct {
		name string
		hang bool
	}{{"the store answers that it is away", false}, {"the store does not answer", true}} {
		for _, shape := range dataKeyShapes {
			t.Run(shape.name+", "+c.name, func(t *testing.T) {
				s := newSignInStand(t, shape.underRoot)
				prev, prevLimit := buildApp, dataKeysLimit
				dataKeysLimit = 500 * time.Millisecond
				t.Cleanup(func() { buildApp, dataKeysLimit = prev, prevLimit })
				buildApp = func(ctx context.Context, f serveFlags, serve bool) (*app, error) {
					a, err := build(ctx, f, serve)
					s.store.set(!c.hang, c.hang)
					return a, err
				}
				logs := &lockedBuffer{}
				began := time.Now()
				startServe(t, s.admin, logs, s.args)
				if d := time.Since(began); d > 10*time.Second {
					t.Errorf("the start took %s", d)
				}
				if n := strings.Count(logs.String(), dataKeyNotOpened); n != 1 {
					t.Errorf("%d warnings, want one:\n%s", n, logs.String())
				}
				// The driver logs its own failure (its line is not session's); the start's warning carries none of its text.
				for _, line := range strings.Split(logs.String(), "\n") {
					if strings.Contains(line, dataKeyNotOpened) && strings.Contains(line, driverText) {
						t.Errorf("the text of the driver is in the warning: %s", line)
					}
				}
				s.store.set(true, false)
				if got := s.signIn(t); got != http.StatusServiceUnavailable {
					t.Errorf("a sign-in with no key and no store answered %d", got)
				}
				s.store.set(false, false)
				if got := s.signIn(t); got != http.StatusFound {
					t.Errorf("a sign-in with the store back answered %d\n%s", got, logs.String())
				}
			})
		}
	}
}

// A key store that is slow and then away: the start still opens all the data keys within its 5 seconds, because it asks for them side
// by side. The stand has no data keys yet, so this is the start with the most calls.
func TestASignInAfterASlowKeyStoreIsGone(t *testing.T) {
	for _, shape := range dataKeyShapes {
		t.Run(shape.name, func(t *testing.T) {
			s := newSignInStand(t, shape.underRoot)
			prev := buildApp
			t.Cleanup(func() { buildApp = prev })
			// Slow from here on: what the start does before the data keys is not what is tested.
			buildApp = func(ctx context.Context, f serveFlags, serve bool) (*app, error) {
				a, err := build(ctx, f, serve)
				s.store.take()
				s.store.setSlow(1100 * time.Millisecond)
				return a, err
			}
			logs := &lockedBuffer{}
			startServe(t, s.admin, logs, s.args)
			t.Logf("calls of the start for the data keys: %v", s.store.take())
			s.store.set(true, false)
			s.store.setSlow(0)
			if got := s.signIn(t); got != http.StatusFound {
				t.Fatalf("a sign-in with the store away answered %d\n%s", got, logs.String())
			}
		})
	}
}
