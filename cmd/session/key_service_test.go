package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"

	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/common/refusal"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	"atoom.id/key/service"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// The root of an installation at a key service (`just test-key-service`): the built program atoom-key-service on session's key
// socket, one for `session mint` and one for `session serve`, each with its own token and rights, against the stand-in of
// key_service_standin_test.go. The data keys stay wrapped, by the wrapping key on the software driver in session's process, but in
// the cases that say under the root, where they are under a second key of the service (decision 0073).
//
// The cases that wait in real time and replace no global of the package run at the same time, after the others.
//
// The program hardens its process and does not start on a host with swap unless it may lock its memory (atoom's record 0049). On such a
// host the test is skipped, unless SESSION_TEST_KEY_SERVICE=required, as in CI. SESSION_TEST_KEY_SERVICE_BIN names a program that is
// built already, for a place with no Go.

const (
	keyServiceRoot  = "root-vendor"
	keyServiceScope = "pairs/vendor-pairs"
	// The data keys under the root: the server's second named key and its scope at the service.
	keyServiceDataRoot  = "data-root-vendor"
	keyServiceDataScope = "data/vendor-data"
)

var (
	// keyServiceProgram is the built program; keyServiceModule keeps its module a requirement of this one.
	keyServiceProgram string
	_                 = service.DefaultMaxCalls
)

func TestSessionWithItsRootAtAKeyService(t *testing.T) {
	keyServiceProgram = buildKeyService(t)
	// Set here, not in a case: a case that runs in parallel may set no environment.
	t.Setenv("AWS_REGION", "eu-west-1")
	for _, c := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"mint makes the pairs and serve signs with them", keyServiceMintAndServe},
		{"the server cannot seal on the scope of the pairs", keyServiceServerCannotSeal},
		{"the service is away at the start and comes back", keyServiceAwayAtStart},
		{"the service is away under a running program", keyServiceAwayBehindTheProgram},
		{"the service is locked at the start", keyServiceLockedAtStart},
		{"the service is busy at the start", keyServiceBusyAtStart},
		{"the right is missing when the program starts", keyServiceNoRightAtProgramStart},
		{"the right is refused when session starts", keyServiceNoRightAtSessionStart},
		{"the token file changes", keyServiceTokenFileChanges},
		{"one bad value in a gathered open", keyServiceOneBadValue},
		{"the calls of a cold start of serve, 1 site", func(t *testing.T) { keyServiceColdStart(t, false, "docs") }},
		{"the calls of a cold start of serve, 3 sites", func(t *testing.T) { keyServiceColdStart(t, false, "docs", "wiki", "blog") }},
		{"under the root, the calls of a cold start of serve, 1 site", func(t *testing.T) { keyServiceColdStart(t, true, "docs") }},
		{"under the root, the calls of a cold start of serve, 3 sites", func(t *testing.T) { keyServiceColdStart(t, true, "docs", "wiki", "blog") }},
		{"in real time, at once", keyServiceInRealTime},
		{"the real limit of calls", keyServiceRealLimit},
	} {
		t.Run(c.name, c.run)
	}
}

// keyServiceInRealTime are the cases that wait in real time, run at the same time: each has a stand-in of its own and, while they
// run together, none replaces a global of the package.
func keyServiceInRealTime(t *testing.T) {
	// First: it replaces the clock of a start, and is done with that before the cases after it begin to run.
	t.Run("the CA file changes", keyServiceCAFileChanges)
	at := func(name string, run func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run(t)
		})
	}
	at("a refused call does not count", keyServiceRefusedDoesNotCount)
	// The limit is lowered, so that the test is quick: 18, 36 and 34 calls against 8, 24 and 12 in a few seconds. A service that
	// names a time is waited for by the program; one that names none is left to session's own pauses once the window is longer
	// than a call of the start (keyCallTimeout).
	start := func(name string, under bool, pods, rate int, per time.Duration, retryAfter bool) {
		at(name, func(t *testing.T) { startsOverTheLimit(t, nil, under, pods, 3, rate, per, retryAfter) })
	}
	start("a start over the limit of calls waits", false, 1, 8, 3*time.Second, true)
	start("two pods that start together over the limit wait", false, 2, 24, 5*time.Second, true)
	start("a start over a limit that names no time waits", false, 1, 12, 12*time.Second, false)
	start("under the root, a start over the limit of calls waits", true, 1, 8, 3*time.Second, true)
	at("a mint over a limit that names a time finishes", func(t *testing.T) { mintOverTheLimit(t, 4, mintRate(), 5*time.Second, 0, true) })
	at("a mint over a limit that names no time is repaired by the next run", func(t *testing.T) {
		mintOverTheLimit(t, 4, mintRate(), 25*time.Second, 0, false)
	})
}

// buildKeyService builds the program of the module's version that session requires, and skips the test where it cannot start.
func buildKeyService(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("SESSION_TEST_KEY_SERVICE_BIN")
	if bin == "" {
		bin = filepath.Join(t.TempDir(), "atoom-key-service")
		out, err := exec.Command("go", "build", "-o", bin, "atoom.id/key/service/cmd/service").CombinedOutput() //nolint:gosec // G204: the path is the test's own
		if err != nil {
			t.Fatalf("build atoom-key-service: %v\n%s", err, out)
		}
	}
	// `check` hardens before it calls: at an address where nothing listens it ends with "away" (75) on a host that can run it.
	dir := t.TempDir()
	write(t, filepath.Join(dir, "token"), []byte("probe"))
	write(t, filepath.Join(dir, "ca.pem"), newKeyService(t).caPEM())
	out, err := exec.Command(bin, "check", "--address", "127.0.0.1:1", "--ca-file", filepath.Join(dir, "ca.pem"), //nolint:gosec // G204: the program built here
		"--token-file", filepath.Join(dir, "token"), "--target", keyServiceRoot+"="+keyServiceScope,
		"--purposes", purposesFile(t, dir, "mint")).CombinedOutput()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit) && exit.ExitCode() == 75:
		return bin
	case bytes.Contains(out, []byte("RLIMIT_MEMLOCK")) && os.Getenv("SESSION_TEST_KEY_SERVICE") != "required":
		t.Skipf("atoom-key-service does not start on a host with swap without an unlimited memlock (`just test-key-service` in CI): %s", out)
	}
	t.Fatalf("atoom-key-service check: %v\n%s", err, out)
	return ""
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	// A file replaced by a rename, as a mounted Secret changes.
	if err := os.WriteFile(path+".new", b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// purposesFile is the declaration of a key service program: what `session purposes` writes for the process, less every purpose that is
// not a root, which such a program refuses.
func purposesFile(t *testing.T, dir, rootFor string, more ...purpose.Operation) string {
	t.Helper()
	return purposesFileOf(t, dir, rootFor, dataKeysWrapped, more...)
}

func purposesFileOf(t *testing.T, dir, rootFor, dataKeys string, more ...purpose.Operation) string {
	t.Helper()
	var out bytes.Buffer
	if err := purposesCmd([]string{"--installation", "vendor", "--site", "docs", "--root-for", rootFor, "--data-keys", dataKeys}, &out); err != nil {
		t.Fatal(err)
	}
	set, err := purpose.Parse(&out)
	if err != nil {
		t.Fatal(err)
	}
	roots := slices.DeleteFunc(set.List(), func(d purpose.Declaration) bool { return d.Algorithm != purpose.ROOT })
	roots[0].Operations = append(slices.Clone(roots[0].Operations), more...)
	only, err := purpose.New(roots)
	if err != nil {
		t.Fatal(err)
	}
	b, err := purpose.Marshal(only)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "purposes-"+rootFor+".json")
	write(t, path, b)
	return path
}

// keyStand is an installation of session whose root is at the stand-in: the stand-in, the files of the two key service programs and
// the flags of mint and serve.
type keyStand struct {
	t       *testing.T
	service *keyService
	dir     string
	sites   []string
	common  []string
	keyDir  string
	// replica tells the sockets of the programs of several pods apart.
	replica string
	// under says that the data keys are under the root.
	under bool
}

func newKeyStand(t *testing.T, sites ...string) *keyStand {
	t.Helper()
	return newKeyStandOf(t, false, sites...)
}

func newKeyStandOf(t *testing.T, under bool, sites ...string) *keyStand {
	t.Helper()
	if len(sites) == 0 {
		sites = []string{"docs"}
	}
	s := &keyStand{t: t, service: newKeyService(t), dir: shortDir(t), sites: sites, keyDir: t.TempDir(), under: under}
	if err := os.Chmod(s.keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	s.service.allow("minter-token", "minter", "seal "+keyServiceScope)
	rights := []string{"open " + keyServiceScope}
	if under {
		rights = append(rights, "seal "+keyServiceDataScope, "open "+keyServiceDataScope)
	}
	s.service.allow("server-token", "server", rights...)
	write(t, filepath.Join(s.dir, "token-mint"), []byte("minter-token\n"))
	write(t, filepath.Join(s.dir, "token-serve"), []byte("server-token\n"))
	write(t, filepath.Join(s.dir, "ca.pem"), s.service.caPEM())
	issuer := discovery(t)
	config := t.TempDir()
	s.common = []string{"--config-dir", config, "--store-socket", serveStore(t, storetest.New(nil)), "--audit-stdout",
		"--installation", "vendor", "--root-installation", testRootInstallation, "--root-key", "socket"}
	for _, n := range sites {
		write(t, filepath.Join(config, "site-"+n+".jws"), []byte(siteFile(n, n+".example.test", issuer, "")))
		s.common = append(s.common, "--site", n)
	}
	if under {
		s.common = append(s.common, "--data-keys", dataKeysUnderRoot)
	}
	return s
}

// program is one run of atoom-key-service.
type program struct {
	socket string
	exited chan struct{}
	// code is the exit status, to read after exited.
	code int
	log  string
	stop func()
}

// run starts the program for mint or serve and does not wait for it.
func (s *keyStand) run(rootFor, purposes string, settings ...string) *program {
	t := s.t
	t.Helper()
	p := &program{socket: filepath.Join(s.dir, rootFor+s.replica+".sock"), exited: make(chan struct{})}
	_ = os.Remove(p.socket)
	log, err := os.CreateTemp(t.TempDir(), "key-service-*.log")
	if err != nil {
		t.Fatal(err)
	}
	p.log = log.Name()
	// The server's program of an installation under the root has the data root as a second target.
	if s.under && rootFor == "serve" {
		settings = append([]string{"--target", keyServiceDataRoot + "=" + keyServiceDataScope}, settings...)
	}
	cmd := exec.Command(keyServiceProgram, append([]string{"serve", "--socket", p.socket, "--address", s.service.addr, //nolint:gosec // G204: the program built here
		"--ca-file", filepath.Join(s.dir, "ca.pem"), "--token-file", filepath.Join(s.dir, "token-"+rootFor),
		"--target", keyServiceRoot + "=" + keyServiceScope, "--purposes", purposes}, settings...)...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = cmd.Wait()
		p.code = cmd.ProcessState.ExitCode()
		_ = log.Close()
		close(p.exited)
	}()
	p.stop = sync.OnceFunc(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-p.exited
		}
	})
	t.Cleanup(func() {
		p.stop()
		if t.Failed() {
			b, _ := os.ReadFile(p.log)
			t.Logf("atoom-key-service of %s:\n%s", rootFor, tail(string(b), 3000))
		}
	})
	return p
}

// start starts the program and waits for its socket: it serves only after its check of the root.
func (s *keyStand) start(rootFor string, settings ...string) *program {
	s.t.Helper()
	dataKeys := dataKeysWrapped
	if s.under {
		dataKeys = dataKeysUnderRoot
	}
	p := s.run(rootFor, purposesFileOf(s.t, s.dir, rootFor, dataKeys), settings...)
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(p.socket); err == nil {
			return p
		}
		select {
		case <-p.exited:
			b, _ := os.ReadFile(p.log)
			s.t.Fatalf("atoom-key-service of %s ended with %d:\n%s", rootFor, p.code, b)
		default:
		}
	}
	s.t.Fatalf("atoom-key-service of %s made no socket", rootFor)
	return nil
}

// ends waits for a program that is not to serve, and returns its status and log.
func (s *keyStand) ends(p *program) (int, string) {
	s.t.Helper()
	select {
	case <-p.exited:
	case <-time.After(30 * time.Second):
		s.t.Fatal("the program did not end")
	}
	b, _ := os.ReadFile(p.log)
	return p.code, string(b)
}

func (s *keyStand) mintFlags(socket string) serveFlags {
	s.t.Helper()
	return stageFlags(s.t, append(slices.Clone(s.common), "--key-socket", socket))
}

func (s *keyStand) mint(socket string) (string, error) {
	s.t.Helper()
	var w bytes.Buffer
	err := runMint(context.Background(), s.mintFlags(socket), &w)
	return w.String(), err
}

// minted makes the pairs of every site through a program of the minter, which is stopped again, as the pod of a CronJob is.
func (s *keyStand) minted() {
	s.t.Helper()
	p := s.start("mint")
	defer p.stop()
	out, err := s.mint(p.socket)
	if err != nil {
		s.t.Fatalf("mint: %v\n%s", err, out)
	}
	if n := len(minted(out)); n < 2*len(s.sites) {
		s.t.Fatalf("%d pairs minted:\n%s", n, out)
	}
}

// serveFlags are the flags of `session serve` with its program on the socket.
func (s *keyStand) serveFlags(socket string) serveFlags {
	s.t.Helper()
	args := append(slices.Clone(s.common), "--key-socket", socket)
	if !s.under {
		args = append(args, "--key", "wrapping=software", "--key-dir", s.keyDir)
	}
	return stageFlags(s.t, args)
}

// serve is the build of `session serve` with its root on the socket, and the check of the generations that follows it.
func (s *keyStand) serve(socket string) (*app, error) {
	t := s.t
	t.Helper()
	a, err := build(t.Context(), s.serveFlags(socket), true)
	if err != nil {
		return nil, err
	}
	t.Cleanup(a.close)
	return a, a.requireGenerations(t.Context())
}

// serveSocket is where the server's program is when it serves.
func (s *keyStand) serveSocket() string { return filepath.Join(s.dir, "serve.sock") }

func (s *keyStand) serves(socket string) *app {
	s.t.Helper()
	a, err := s.serve(socket)
	if err != nil {
		s.t.Fatalf("serve: %v", err)
	}
	if a.table.Served() != len(s.sites) {
		s.t.Fatalf("%d sites served", a.table.Served())
	}
	signs(s.t, a)
	return a
}

// methods are the calls as words, an Open with its number of values.
func methods(calls []served) string {
	var out []string
	for _, c := range calls {
		if c.items > 0 {
			out = append(out, fmt.Sprintf("%s(%d)", c.method, c.items))
			continue
		}
		out = append(out, c.method)
	}
	return strings.Join(out, " ")
}

func keyContext(generation uint64) *keyv1alpha1.EncryptionContext {
	return &keyv1alpha1.EncryptionContext{Domain: "token", Installation: testRootInstallation, Scope: "docs", Purpose: "test", Generation: generation}
}

func encryptAt(t *testing.T, c keyv1alpha1connect.KeyStoreServiceClient, generation uint64, value string) ([]byte, error) {
	res, err := c.Encrypt(t.Context(), connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: keyServiceRoot, Context: keyContext(generation), Plaintext: []byte(value)}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetBlob(), nil
}

func decryptAt(ctx context.Context, c keyv1alpha1connect.KeyStoreServiceClient, generation uint64, blob []byte) (string, error) {
	res, err := c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: keyServiceRoot, Context: keyContext(generation), Blob: blob}))
	if err != nil {
		return "", err
	}
	return string(res.Msg.GetPlaintext()), nil
}

func keyServiceMintAndServe(t *testing.T) {
	s := newKeyStand(t)
	s.minted()
	for _, c := range s.service.seen("minter") {
		if c.method == "Open" {
			t.Errorf("the minter opened: %s", methods(s.service.seen("minter")))
		}
	}
	p := s.start("serve")
	s.serves(p.socket)
	calls := s.service.seen("server")
	for _, c := range calls {
		if c.method == "Seal" {
			t.Errorf("the server sealed: %s", methods(calls))
		}
	}
}

func keyServiceServerCannotSeal(t *testing.T) {
	s := newKeyStand(t)
	s.minted()
	purposeName, scope, _ := strings.Cut(keyServiceScope, "/")
	seals := &sealv1alpha1.SealRequest{Purpose: purposeName, Scope: scope, Address: []string{"a"}, Plaintext: []byte("value")}
	// The service itself refuses the server's identity, whatever a program declares, and gives the minter's no open.
	_, err := s.service.client("server-token").Seal(t.Context(), connect.NewRequest(seals))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the server's identity seals: %v", err)
	}
	sealed, err := s.service.client("minter-token").Seal(t.Context(), connect.NewRequest(seals))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.service.client("minter-token").Open(t.Context(), connect.NewRequest(&sealv1alpha1.OpenRequest{Items: []*sealv1alpha1.OpenItem{
		{Purpose: purposeName, Scope: scope, Address: []string{"a"}, Envelope: sealed.Msg.GetEnvelope()}}}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the minter's identity opens: %v", err)
	}
	// The server's program declares decrypt only, and answers an Encrypt itself, without a call of the service.
	p := s.start("serve")
	s.service.forget()
	if _, err := encryptAt(t, atoomx.KeySocket(p.socket), 1, "value"); err == nil {
		t.Error("the server's program encrypts")
	}
	if calls := s.service.seen(""); len(calls) != 0 {
		t.Errorf("calls of the service: %s", methods(calls))
	}
	p.stop()
	// A server's program that declares encrypt as well does not start: the service refuses the seal of its check.
	code, log := s.ends(s.run("serve", purposesFile(t, s.dir, "serve", purpose.Encrypt)))
	if code != 1 || !strings.Contains(log, "the root \""+keyServiceRoot+"\"") {
		t.Errorf("status %d:\n%s", code, log)
	}
}

// The service is away when the pod starts: the program ends with 75 and is started again, as a sidecar is, and session, which finds
// no socket, waits.
func keyServiceAwayAtStart(t *testing.T) {
	s := newKeyStand(t)
	s.minted()
	s.service.stop()
	if code, log := s.ends(s.run("serve", purposesFile(t, s.dir, "serve"))); code != 75 {
		t.Fatalf("the program of an away service ended with %d:\n%s", code, log)
	}
	clock := fakeStartTime(t, 0)
	clock.onPause = func(context.Context) {
		if len(clock.pauses) == 3 {
			s.service.start()
			s.start("serve")
		}
	}
	s.serves(s.serveSocket())
	if len(clock.pauses) != 3 {
		t.Errorf("pauses %v, want 3", clock.pauses)
	}
}

// The program is up and the service goes away before session starts: the program answers unavailable, and session waits. A service
// that stays away ends the start at its limit of 2 minutes.
func keyServiceAwayBehindTheProgram(t *testing.T) {
	s := newKeyStand(t)
	s.minted()
	p := s.start("serve")
	s.service.stop()
	clock := fakeStartTime(t, 0)
	if _, err := s.serve(p.socket); err == nil || !strings.Contains(err.Error(), "the key store is not available") {
		t.Fatalf("a start with the service away for good: %v", err)
	}
	if clock.sum() != startWaitLimit {
		t.Errorf("waited %s, want %s", clock.sum(), startWaitLimit)
	}
	clock = fakeStartTime(t, 0)
	clock.onPause = func(context.Context) {
		if len(clock.pauses) == 2 {
			s.service.start()
		}
	}
	s.serves(p.socket)
	if len(clock.pauses) != 2 {
		t.Errorf("pauses %v, want 2", clock.pauses)
	}
}

func keyServiceLockedAtStart(t *testing.T) {
	s := newKeyStand(t)
	s.minted()
	p := s.start("serve")
	s.service.setFault(faultLocked, 0)
	clock, logs := fakeStartTime(t, 0), captureLog(t)
	clock.onPause = func(context.Context) {
		if len(clock.pauses) == 2 {
			s.service.setFault("", 0)
		}
	}
	s.serves(p.socket)
	warned := logs.records("the key store is not available, trying again")
	if len(clock.pauses) != 2 || len(warned) != 2 || warned[0].attrs["kind"] != "locked" {
		t.Errorf("pauses %v, the log of the wait: %+v", clock.pauses, warned)
	}
}

// Two answers of "too many": the program waits as Retry-After says and asks again, and session never hears of it.
func keyServiceBusyAtStart(t *testing.T) {
	s := newKeyStand(t)
	s.minted()
	p := s.start("serve")
	s.service.forget()
	s.service.setFault(faultBusy, 2)
	clock := fakeStartTime(t, 0)
	s.serves(p.socket)
	var refused int
	for _, c := range s.service.seen("server") {
		if c.method == "refused: busy" {
			refused++
		}
	}
	if refused != 2 || len(clock.pauses) != 0 {
		t.Errorf("%d refused calls, pauses of session %v", refused, clock.pauses)
	}
}

// A right that is missing when the program starts ends the program with 1. Session finds no socket, so it sees a key store that is not
// available, not a refusal: it waits its 2 minutes and gives up. The reason is in the program's log only.
func keyServiceNoRightAtProgramStart(t *testing.T) {
	s := newKeyStand(t)
	s.minted()
	s.service.revokeRights("server")
	code, log := s.ends(s.run("serve", purposesFile(t, s.dir, "serve")))
	if code != 1 || !strings.Contains(log, "the root \""+keyServiceRoot+"\"") {
		t.Errorf("status %d:\n%s", code, log)
	}
	clock := fakeStartTime(t, 0)
	_, err := s.serve(s.serveSocket())
	if err == nil || !strings.Contains(err.Error(), "the key store is not available") || clock.sum() != startWaitLimit {
		t.Errorf("after %s: %v", clock.sum(), err)
	}
	// The minter has no program either, and makes one attempt.
	s.service.revokeRights("minter")
	if code, log := s.ends(s.run("mint", purposesFile(t, s.dir, "mint"))); code != 1 {
		t.Errorf("status %d:\n%s", code, log)
	}
}

// cannotSign says that no site signs its identity header: no pair of it opens.
func cannotSign(t *testing.T, a *app) {
	t.Helper()
	for _, s := range a.sites {
		if _, err := s.ident.Sign(t.Context(), map[string]any{"sub": "x"}); err == nil {
			t.Errorf("site %s signs with no pair it may open", s.name)
		}
	}
}

// A right that is taken away after the program's check is a refusal that session hears: it is final, with no wait. The first start
// of an installation ends with it. A later start, which finds the generations in use, serves and cannot sign: that the pairs do not
// open is in its log, as for every key driver.
func keyServiceNoRightAtSessionStart(t *testing.T) {
	for _, started := range []bool{false, true} {
		s := newKeyStand(t)
		s.minted()
		p := s.start("serve")
		if started {
			s.serves(p.socket)
		}
		s.service.revokeRights("server")
		clock, logs := fakeStartTime(t, 0), captureLog(t)
		a, err := s.serve(p.socket)
		switch {
		case !started && (err == nil || !strings.Contains(err.Error(), "no active generation")):
			t.Errorf("a first start with the right refused: %v", err)
		case started && err != nil:
			t.Errorf("a later start with the right refused: %v", err)
		case started:
			cannotSign(t, a)
		}
		if len(clock.pauses) != 0 {
			t.Errorf("a refusal was tried again: %v", clock.pauses)
		}
		if len(logs.records("a signing pair of the ring cannot be opened: the root refused the Decrypt")) == 0 {
			t.Error("the log does not say that a pair cannot be opened")
		}
		p.stop()
	}
}

func keyServiceTokenFileChanges(t *testing.T) {
	s := newKeyStand(t)
	s.minted()
	p := s.start("serve")
	s.serves(p.socket)
	s.service.allow("server-token-2", "server")
	s.service.revokeToken("server-token")
	s.service.forget()
	// The old token is refused. A session that starts now has no pair and cannot sign.
	a, err := s.serve(p.socket)
	if err != nil {
		t.Fatal(err)
	}
	cannotSign(t, a)
	// The file changes, and the same session and program sign at the next request.
	write(t, filepath.Join(s.dir, "token-serve"), []byte("server-token-2\n"))
	signs(t, a)
	calls := s.service.seen("server")
	if len(calls) == 0 || slices.ContainsFunc(calls, func(c served) bool { return c.token != "server-token-2" }) {
		t.Errorf("the calls the service answered after the change: %+v", calls)
	}
}

// A certificate of a new authority is refused until the program's CA file has that authority; the file is taken up without a restart,
// at most 30 seconds after the change.
func keyServiceCAFileChanges(t *testing.T) {
	s := newKeyStand(t)
	s.minted()
	p := s.start("serve")
	s.serves(p.socket)
	s.service.stop()
	s.service.newCA()
	s.service.start()
	s.service.forget()
	// A case of its own, so that the clock is real again before this one runs in parallel.
	t.Run("a start is refused", func(t *testing.T) {
		clock := fakeStartTime(t, 0)
		if _, err := s.serve(p.socket); err == nil {
			t.Fatal("a start with a certificate of an unknown authority")
		}
		if calls := s.service.seen(""); len(calls) != 0 || clock.sum() != startWaitLimit {
			t.Errorf("calls %s, waited %s", methods(calls), clock.sum())
		}
	})
	t.Parallel()
	client := atoomx.KeySocket(p.socket)
	// The program has just read the old file again when this call ends, so the wait below is the whole of its 30 seconds.
	if _, err := decryptAt(t.Context(), client, 1, make([]byte, 34)); err == nil {
		t.Fatal("a call with a certificate of an unknown authority")
	}
	write(t, filepath.Join(s.dir, "ca.pem"), s.service.caPEM())
	began := time.Now()
	for {
		// Any answer of the service will do: this one is that the value does not open.
		_, err := decryptAt(t.Context(), client, 1, make([]byte, 34))
		if connect.CodeOf(err) == connect.CodeInvalidArgument {
			break
		}
		if time.Since(began) > 45*time.Second {
			t.Fatalf("the new CA file was not taken up: %v", err)
		}
		time.Sleep(time.Second)
	}
	t.Logf("the new CA file was in use %s after the change", time.Since(began).Round(time.Second))
	s.serves(p.socket)
}

// Opens that wait for a free call go in one Open, which is all or none. A bad value among good ones costs the program more calls, and
// only the bad one is refused.
func keyServiceOneBadValue(t *testing.T) {
	const values, bad = 9, 5
	s := newKeyStand(t)
	minter := s.start("mint")
	blobs := make([][]byte, values)
	for i := range blobs {
		b, err := encryptAt(t, atoomx.KeySocket(minter.socket), uint64(i+1), fmt.Sprint("value ", i))
		if err != nil {
			t.Fatal(err)
		}
		blobs[i] = b
	}
	blobs[bad][len(blobs[bad])-1] ^= 1
	p := s.start("serve", "--max-calls", "1", "--try-timeout", "30s")
	s.service.forget()
	hold := make(chan struct{})
	held := s.service.holdOpens(hold)
	client := atoomx.KeySocket(p.socket)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	got := make([]string, values)
	errs := make([]error, values)
	var wg sync.WaitGroup
	open := func(i int) {
		wg.Go(func() { got[i], errs[i] = decryptAt(ctx, client, uint64(i+1), blobs[i]) }) //nolint:gosec // G115: i is a small index
	}
	open(0)
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal("the first open did not reach the service")
	}
	for i := 1; i < values; i++ {
		open(i)
	}
	// Nothing says how many wait in the program, so the others get a moment to reach it.
	time.Sleep(time.Second)
	close(hold)
	wg.Wait()
	for i := range values {
		switch {
		case i == bad:
			if reason, _ := refusal.Reason(errs[i]); connect.CodeOf(errs[i]) != connect.CodeInvalidArgument || reason != "blob" {
				t.Errorf("the bad value: %q, %v", got[i], errs[i])
			}
		case errs[i] != nil || got[i] != fmt.Sprint("value ", i):
			t.Errorf("value %d: %q, %v", i, got[i], errs[i])
		}
	}
	calls := s.service.seen("server")
	if !slices.ContainsFunc(calls, func(c served) bool { return c.items == values-1 }) {
		t.Errorf("the opens were not gathered: %s", methods(calls))
	}
	t.Logf("%d opens, one bad: %d calls of the service: %s", values, len(calls), methods(calls))
}

// The calls of a cold start of the server's pod: its program, then session.
func keyServiceColdStart(t *testing.T, under bool, sites ...string) {
	s := newKeyStandOf(t, under, sites...)
	s.minted()
	minter := s.service.seen("minter")
	t.Logf("CALLS mint on an empty store, under the root %t, %d site(s): %d in all, its program's check included [%s]", under, len(sites), len(minter), methods(minter))
	s.service.forget()
	p := s.start("serve")
	program := s.service.seen("server")
	s.service.forget()
	s.serves(p.socket)
	start := s.service.seen("server")
	most, limited := s.service.limits()
	t.Logf("CALLS cold start, under the root %t, %d site(s): %d in all: %d of the program's check [%s], %d of session serve up to its first signatures [%s]; most at once %d, limited %d",
		under, len(sites), len(program)+len(start), len(program), methods(program), len(start), methods(start), most, limited)
	if limited != 0 {
		t.Errorf("%d calls over the limits", limited)
	}
	opened := 0
	for _, c := range start {
		opened += c.items
	}
	// The number depends on the generations the rings hold at the time; each of the 2 rings of a site has at least the one that signs.
	if opened < 2*len(sites) {
		t.Errorf("%d values opened, want at least one pair for each of the 2 rings of %d site(s)", opened, len(sites))
	}
	// A later start of the same generations: the entries of the rings have their proofs, so no pair is opened only to be checked.
	p.stop()
	s.service.forget()
	p = s.start("serve")
	check := s.service.seen("server")
	s.service.forget()
	s.serves(p.socket)
	later := s.service.seen("server")
	t.Logf("CALLS later start, under the root %t, %d site(s): %d of the program's check [%s], %d of session serve [%s]",
		under, len(sites), len(check), methods(check), len(later), methods(later))
	// One pair for each of the 2 rings of a site, and under the root one data key for each of them.
	want := 2 * len(sites)
	if under {
		want *= 2
	}
	if len(later) != want {
		t.Errorf("%d calls, want %d for %d site(s)", len(later), want, len(sites))
	}
}

// startsOverTheLimit is the start of the pods of an installation together, each a program and a `session serve`, under the one
// identity of the server, against a service that allows rate calls in per. The first pods of a day: no entry of a ring has a proof.
// logs, when the case has the log of the process to itself, says how often session paused.
func startsOverTheLimit(t *testing.T, logs *logCapture, under bool, pods, sites, rate int, per time.Duration, retryAfter bool) {
	s := newKeyStandOf(t, under, siteNames(sites)...)
	if !under {
		// The wrapping key of the pods is one, and is made before they start.
		keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: sealer.KeySlots("vendor"), StateDir: s.keyDir})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := keys.For("wrapping-vendor").Ensure(t.Context(), connect.NewRequest(&keyv1alpha1.EnsureRequest{
			Purpose: "wrapping-vendor", Algorithm: purpose.ECDHP384})); err != nil {
			t.Fatal(err)
		}
		keys.Stop()
	}
	s.minted()
	s.service.limit(rate, per, retryAfter)
	s.service.forget()
	flags := make([]serveFlags, pods)
	for i := range flags {
		s.replica = fmt.Sprintf("-%d", i)
		p := s.start("serve")
		flags[i] = s.serveFlags(p.socket)
	}
	began := time.Now()
	apps, errs, took := make([]*app, pods), make([]error, pods), make([]time.Duration, pods)
	var wg sync.WaitGroup
	for i := range pods {
		wg.Go(func() {
			apps[i], errs[i] = build(t.Context(), flags[i], true)
			if errs[i] == nil {
				errs[i] = apps[i].requireGenerations(t.Context())
			}
			took[i] = time.Since(began).Round(100 * time.Millisecond)
		})
	}
	wg.Wait()
	_, limited := s.service.limits()
	calls := s.service.seen("server")
	paused := ""
	if logs != nil {
		var pauses []string
		for _, w := range logs.records("the key store is not available, trying again") {
			pauses = append(pauses, w.attrs["pause"])
		}
		paused = fmt.Sprintf("; %d pauses of session %v", len(pauses), pauses)
	}
	t.Logf("LIMIT %d pod(s), %d site(s), %d calls in %s, under the root %t, a time named %t: started after %v; %d calls taken by the service, "+
		"%d refused over the limit%s; errors %v", pods, sites, rate, per, under, retryAfter, took, len(calls), limited, paused, errors.Join(errs...))
	for i := range pods {
		if apps[i] != nil {
			t.Cleanup(apps[i].close)
		}
		if errs[i] == nil {
			signs(t, apps[i])
		} else {
			t.Errorf("pod %d: %v", i, errs[i])
		}
	}
	if need := pods * 6 * sites; need > rate && limited == 0 {
		t.Errorf("%d calls are over %d, and none was refused", need, rate)
	}
}

// The real limit, 60 calls a minute, with the real times: not in CI, it takes minutes. SESSION_TEST_KEY_SERVICE_LIMIT=real.
func keyServiceRealLimit(t *testing.T) {
	if os.Getenv("SESSION_TEST_KEY_SERVICE_LIMIT") != "real" {
		t.Skip("set SESSION_TEST_KEY_SERVICE_LIMIT=real")
	}
	for _, named := range []bool{false, true} {
		form := map[bool]string{false: "no time named", true: "a time named"}[named]
		for _, c := range []struct{ pods, sites int }{{2, 3}, {1, 10}, {2, 6}} {
			for _, under := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %d pods %d sites, under the root %t", form, c.pods, c.sites, under), func(t *testing.T) {
					startsOverTheLimit(t, captureLog(t), under, c.pods, c.sites, serviceRate, time.Minute, named)
				})
			}
		}
		// The mint of 10 sites alone is under 60 calls, so 50 of the minute are taken before it begins.
		t.Run(form+", mint of 10 sites", func(t *testing.T) { mintOverTheLimit(t, 10, serviceRate, time.Minute, 50, named) })
	}
}

func siteNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("site%d", i)
	}
	return names
}

// keyServiceRefusedDoesNotCount holds the stand-in to the limit of a service: a refused call takes none of the rate, and the
// refusal names a time only when the stand-in is told to.
func keyServiceRefusedDoesNotCount(t *testing.T) {
	s := newKeyStand(t)
	client := s.service.client("server-token")
	ask := func() error {
		_, err := client.Capabilities(t.Context(), connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{}))
		return err
	}
	for _, named := range []bool{false, true} {
		s.service.limit(2, 2*time.Second, named)
		// Taken when the first call has returned, so that the handshake of the connection takes none of the margin below.
		var began time.Time
		for i := range 8 {
			err := ask()
			if i == 0 {
				began = time.Now()
			}
			switch {
			case i < 2 && err != nil:
				t.Fatalf("call %d: %v", i, err)
			case i >= 2:
				var refused *connect.Error
				reason, _ := refusal.Reason(err)
				if !errors.As(err, &refused) || refused.Code() != connect.CodeResourceExhausted || reason != "rate" {
					t.Fatalf("call %d: %v", i, err)
				}
				if got := refused.Meta().Get("Retry-After"); got != map[bool]string{false: "", true: "2"}[named] {
					t.Errorf("Retry-After %q, a time named %t", got, named)
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		// Both slots are free when the two calls that were taken leave the window, whatever was refused after them.
		time.Sleep(time.Until(began.Add(2*time.Second + 100*time.Millisecond)))
		if err := errors.Join(ask(), ask()); err != nil {
			t.Errorf("after the window: %v", err)
		}
	}
}

// mintRate is a limit of calls that the first mint of four sites meets at any time of the day: it makes 16 pairs, and 8 in the first
// hour of a day (UTC), when the next day's are not due yet (signin.MintAhead).
func mintRate() int {
	if time.Since(time.Now().UTC().Truncate(signin.Interval)) < signin.Interval-signin.MintAhead {
		return 6
	}
	return 12
}

// mintOverTheLimit is one run of `session mint` for the sites against a service that allows rate calls in per, of which used are
// taken when the run begins, and, when a ring failed, a next run with the whole rate, as the next run of the scheduler has.
func mintOverTheLimit(t *testing.T, sites, rate int, per time.Duration, used int, retryAfter bool) {
	s := newKeyStand(t, siteNames(sites)...)
	s.service.limit(rate, per, retryAfter)
	p := s.start("mint")
	program := len(s.service.seen("minter"))
	minter := s.service.client("minter-token")
	for range used {
		if _, err := minter.Capabilities(t.Context(), connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{})); err != nil {
			t.Fatal(err)
		}
	}
	s.service.forget()
	run := func(name string) error {
		began := time.Now()
		out, err := s.mint(p.socket)
		var made, failed int
		for _, line := range strings.Split(out, "\n") {
			switch {
			case strings.HasPrefix(line, "minted "):
				made++
			case strings.HasPrefix(line, "failed "):
				failed++
			}
		}
		_, limited := s.service.limits()
		t.Logf("MINT %s run, %d site(s), %d calls in %s (%d used before, %d of them the program's check), a time named %t: %s; %d pairs "+
			"made, %d rings failed; %d calls taken by the service, %d refused over the limit", name, sites, rate, per, used+program, program,
			retryAfter, time.Since(began).Round(100*time.Millisecond), made, failed, len(s.service.seen("minter")), limited)
		return err
	}
	err := run("first")
	// Each case is about the limit: without a time named a ring fails, with one the run waits for calls that were refused.
	_, limited := s.service.limits()
	switch {
	case retryAfter && err != nil:
		t.Errorf("the run with a time named: %v", err)
	case retryAfter && limited == 0:
		t.Error("no call was refused: the run did not meet the limit")
	case !retryAfter && err == nil:
		t.Errorf("the run without a time named did not fail (%d calls refused)", limited)
	}
	if err != nil {
		// limit forgets the calls of the window: the next run of the scheduler is long after it. When the first hour of the day ends
		// between the two runs, the next one also makes the next day's pairs: 12 calls are enough for that.
		s.service.limit(max(rate, 12), per, retryAfter)
		s.service.forget()
		used, program = 0, 0
		if err := run("next"); err != nil {
			t.Errorf("the next run: %v", err)
		}
	}
}
