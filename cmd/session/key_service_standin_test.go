package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"atoom.id/common/call"
	"atoom.id/common/refusal"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/software"
	"atoom.id/socket/sockettest"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/storetest"
)

// A stand-in of a key service, for tests only: atoom's `seal` block served over TLS, a bearer token as the sign-in of a caller, the
// rights `seal` and `open` of each caller apart, by purpose and scope, the limits of a service (serviceRate calls a minute and
// serviceAtOnce at once for each caller, serviceValues values and serviceBytes of a request in an Open, which is all or none and
// counts as one call), and faults that a test switches.

const (
	serviceRate   = 60
	serviceAtOnce = 10
	serviceValues = seal.MaxOpenItems // 64
	serviceBytes  = 64 << 10
)

// The faults of the stand-in. Away is not among them: it is stop, which closes the listener.
const (
	faultLocked = "locked"
	faultBusy   = "busy"
)

// served is one call the stand-in got from a caller it knows.
type served struct {
	caller, token, method string
	// items are the values of an Open, 0 for any other call.
	items int
}

type keyService struct {
	t    *testing.T
	addr string
	path string
	h    http.Handler

	mu     sync.Mutex
	srv    *httptest.Server
	cert   tls.Certificate
	ca     *sockettest.CA
	tokens map[string]string          // bearer token to caller
	rights map[string]map[string]bool // caller to "op purpose/scope"
	fault  string
	busy   int // the calls that faultBusy still refuses
	calls  []served
	window map[string][]time.Time
	// rate calls in per are allowed to each caller: serviceRate a minute, unless a test lowers it.
	rate int
	per  time.Duration
	// retryAfter says whether a refusal over a limit names a time, in whole seconds, rounded up. Without it (the default, as a
	// service may answer) a caller is told the reason `rate` alone.
	retryAfter bool
	out        map[string]int
	most       int
	// limited counts the calls refused because of a limit of the stand-in.
	limited int
	// hold, when set, is waited for by each Open; held is told of each that waits.
	hold, held chan struct{}
}

type callerKey struct{}

// newKeyService is a stand-in that serves on a port of the loopback.
func newKeyService(t *testing.T) *keyService {
	t.Helper()
	s := &keyService{t: t, tokens: map[string]string{}, rights: map[string]map[string]bool{}, window: map[string][]time.Time{}, out: map[string]int{},
		rate: serviceRate, per: time.Minute}
	purposes := []seal.Purpose{{Name: "pairs", Use: seal.UseSeal, Code: 1}, {Name: "data", Use: seal.UseSeal, Code: 2}}
	dir := shortDir(t)
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	keys, err := software.New(software.Options{StateDir: dir, Purposes: seal.KeyPurposes("wrapping", purposes)})
	if err != nil {
		t.Fatal(err)
	}
	keyPath, keyHandler := keys.Handler()
	keyHC, stopKeys := atoomx.Mount(keyPath, keyHandler)
	t.Cleanup(stopKeys)
	items, stopItems := storetest.New(nil).Client()
	t.Cleanup(stopItems)
	block, err := seal.New(context.Background(), seal.Options{
		Keys:            keyv1alpha1connect.NewKeyStoreServiceClient(keyHC, "http://key", call.ClientOptions()...),
		Items:           items,
		Purposes:        purposes,
		Installation:    "key-service",
		WrappingPurpose: "wrapping",
		Wraps:           seal.WrapsProven,
		Rules:           seal.RulesFunc(s.decide),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(block.Close)
	s.path, s.h = block.Handler(connect.WithReadMaxBytes(serviceBytes), connect.WithInterceptors(connect.UnaryInterceptorFunc(s.note)))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = l.Addr().String()
	s.newCA()
	s.serve(l)
	t.Cleanup(s.stop)
	return s
}

// newCA gives the stand-in an authority and a certificate of it, for the handshakes after the next start.
func (s *keyService) newCA() {
	s.t.Helper()
	ca := sockettest.NewCA(s.t, "key service CA")
	certFile, keyFile := ca.ServerFiles(s.t, "127.0.0.1")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		s.t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ca, s.cert = ca, cert
}

// caPEM is the file of the authority of the certificate.
func (s *keyService) caPEM() []byte {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.ca.File())
	if err != nil {
		s.t.Fatal(err)
	}
	return b
}

func (s *keyService) serve(l net.Listener) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(s.serveHTTP))
	_ = srv.Listener.Close()
	srv.Listener = l
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	s.mu.Lock()
	defer s.mu.Unlock()
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{s.cert}}
	srv.StartTLS()
	s.srv = srv
}

// start serves again on the address, after stop.
func (s *keyService) start() {
	s.t.Helper()
	l, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.t.Fatal(err)
	}
	s.serve(l)
}

// stop makes the service away: nothing listens and every connection is closed.
func (s *keyService) stop() {
	s.mu.Lock()
	srv := s.srv
	s.srv = nil
	s.mu.Unlock()
	if srv != nil {
		srv.CloseClientConnections()
		srv.Close()
	}
}

// allow signs a caller in with the token and gives it the rights, each "seal PURPOSE/SCOPE" or "open PURPOSE/SCOPE".
func (s *keyService) allow(token, caller string, rights ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token] = caller
	if len(rights) == 0 {
		return
	}
	s.rights[caller] = map[string]bool{}
	for _, r := range rights {
		s.rights[caller][r] = true
	}
}

func (s *keyService) revokeToken(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, token)
}

func (s *keyService) revokeRights(caller string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rights, caller)
}

// setFault switches a fault on, or off with "". busy is how many calls faultBusy refuses before it ends by itself.
func (s *keyService) setFault(fault string, busy int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fault, s.busy = fault, busy
}

func (s *keyService) holdOpens(hold chan struct{}) (held chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hold, s.held = hold, make(chan struct{}, 128)
	return s.held
}

// seen are the calls since the last forget, of the caller, or of every caller with "".
func (s *keyService) seen(caller string) []served {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.calls)
	if caller == "" {
		return out
	}
	return slices.DeleteFunc(out, func(c served) bool { return c.caller != caller })
}

func (s *keyService) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = nil
}

// limit sets the rate of each caller and forgets the calls that count against it.
func (s *keyService) limit(rate int, per time.Duration, retryAfter bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rate, s.per, s.retryAfter, s.limited = rate, per, retryAfter, 0
	clear(s.window)
}

func (s *keyService) limits() (most, limited int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.most, s.limited
}

func refuse(w http.ResponseWriter, r *http.Request, code connect.Code, reason string) {
	_ = connect.NewErrorWriter().Write(w, r, refusal.New(code, reason, ""))
}

func (s *keyService) serveHTTP(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	caller, known := s.tokens[token]
	if !known {
		s.mu.Unlock()
		refuse(w, r, connect.CodeUnauthenticated, "token")
		return
	}
	now := time.Now()
	s.window[caller] = slices.DeleteFunc(s.window[caller], func(at time.Time) bool { return now.Sub(at) >= s.per })
	if len(s.window[caller]) >= s.rate || s.out[caller] >= serviceAtOnce {
		s.limited++
		// A refused call does not count against the rate. Retry-After, when the stand-in names one, is the time until a slot is
		// free: the oldest call of the window leaves it, or 1 second over the calls at once.
		after := time.Second
		if len(s.window[caller]) >= s.rate {
			after = s.per - now.Sub(s.window[caller][0])
		}
		named := s.retryAfter
		s.mu.Unlock()
		if named {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int((after+time.Second-1)/time.Second))))
		}
		refuse(w, r, connect.CodeResourceExhausted, "rate")
		return
	}
	s.window[caller] = append(s.window[caller], now)
	s.out[caller]++
	s.most = max(s.most, s.out[caller])
	fault := s.fault
	if fault == faultBusy {
		if s.busy == 0 {
			fault = ""
		} else {
			s.busy--
		}
	}
	named := s.retryAfter
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.out[caller]--
		s.mu.Unlock()
	}()
	switch fault {
	case faultLocked:
		s.record(served{caller: caller, token: token, method: "refused: locked"})
		refuse(w, r, connect.CodeFailedPrecondition, "locked")
		return
	case faultBusy:
		s.record(served{caller: caller, token: token, method: "refused: busy"})
		if named {
			w.Header().Set("Retry-After", "1")
		}
		refuse(w, r, connect.CodeResourceExhausted, "rate")
		return
	}
	s.h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, [2]string{caller, token})))
}

func (s *keyService) record(c served) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, c)
}

// note records each call that reaches the block, and holds an Open while a test says so.
func (s *keyService) note(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		who, _ := ctx.Value(callerKey{}).([2]string)
		c := served{caller: who[0], token: who[1], method: req.Spec().Procedure[strings.LastIndexByte(req.Spec().Procedure, '/')+1:]}
		open, isOpen := req.Any().(*sealv1alpha1.OpenRequest)
		if isOpen {
			c.items = len(open.GetItems())
		}
		s.record(c)
		s.mu.Lock()
		hold, held := s.hold, s.held
		s.mu.Unlock()
		if isOpen && hold != nil {
			held <- struct{}{}
			select {
			case <-hold:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return next(ctx, req)
	}
}

// decide holds a call to the rights of its caller.
func (s *keyService) decide(ctx context.Context, r seal.Request) (seal.Decision, error) {
	who, _ := ctx.Value(callerKey{}).([2]string)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.rights[who[0]][string(r.Op)+" "+r.Purpose+"/"+r.Scope] {
		return seal.Decision{}, errors.New("no right")
	}
	return seal.Decision{MayCreate: true}, nil
}

// client is a client of the seal contract at the stand-in with the token, as anything that holds the token could be.
func (s *keyService) client(token string) sealv1alpha1connect.SealServiceClient {
	s.t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bytes.TrimSpace(s.caPEM())) {
		s.t.Fatal("no certificate in the CA file")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}, ForceAttemptHTTP2: true}
	s.t.Cleanup(transport.CloseIdleConnections)
	bearer := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set("Authorization", "Bearer "+token)
			return next(ctx, req)
		}
	})
	return sealv1alpha1connect.NewSealServiceClient(&http.Client{Transport: transport}, "https://"+s.addr,
		append(call.ClientOptions(), connect.WithInterceptors(bearer))...)
}
