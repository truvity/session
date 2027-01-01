package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// Decision 0044, the off-node proof (`just test-socket-drivers`): the real `session serve` binary and a second replica of it in this
// process, both on the store and the keys that atoom's thin mains serve on UNIX sockets (rqlite over an rqlite cluster, and
// key/software), the way the tier-0 core nodes run them, but in containers on a CI runner, with no card and no PIN. It measures the
// resident memory of the binary, the latency of a check (a linearizable read of the session, a sealed record opened with the
// wrapping key), and what happens to the check and to a sign-in's write when the cluster's leader is killed. It runs only with
// SESSION_TEST_STORE_SOCKET, SESSION_TEST_KEY_SOCKET, SESSION_TEST_MINT_SOCKET and SESSION_TEST_SESSION_BIN (the binary);
// SESSION_TEST_KILL_LEADER is a command that kills the rqlite leader and prints its name; SESSION_TEST_REPORT is a file that the
// figures are appended to.
//
// The root of the wrapped rings (decision 0052) is key/software's lab root (--lab-root: development and tests only), on two key
// drivers over one state directory: the minter's declares the root with encrypt only, the service's with decrypt only.

const benchHost = "bench.example.test"

func TestSessionOnSocketDrivers(t *testing.T) {
	storeSock, keySock, bin := os.Getenv("SESSION_TEST_STORE_SOCKET"), os.Getenv("SESSION_TEST_KEY_SOCKET"), os.Getenv("SESSION_TEST_SESSION_BIN")
	mintSock := os.Getenv("SESSION_TEST_MINT_SOCKET")
	if storeSock == "" || keySock == "" || mintSock == "" || bin == "" {
		t.Skip("run `just test-socket-drivers`: it starts rqlite, atoom's store-rqlite and key-software, and builds the binary")
	}
	kill := os.Getenv("SESSION_TEST_KILL_LEADER")
	report := &figures{path: os.Getenv("SESSION_TEST_REPORT")}

	issuer := discovery(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "site-bench.jws"), []byte(siteFile("bench", benchHost, issuer, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_REGION", "eu-west-1")
	flags := []string{"--config-dir", dir, "--store-socket", storeSock, "--audit-stdout", "--site", "bench", "--installation", "bench",
		"--root-installation", "devel/shared-session-bench", "--root-key", "socket"}
	if out, err := runSession(bin, append([]string{"mint", "--key-socket", mintSock}, flags...)...); err != nil {
		t.Fatalf("mint: %v\n%s", err, out)
	}
	flags = append(flags, "--key-socket", keySock)

	// The binary: the replica that is measured.
	measured := startSession(t, bin, flags)
	idleRSS, idleHWM := rss(t, measured.pid)

	// A second replica of the installation, in this process: it writes the sign-ins that the binary's checks read.
	var f serveFlags
	fs := newFlagSet("serve")
	commonFlags(fs, &f)
	if err := fs.Parse(flags); err != nil {
		t.Fatal(err)
	}
	if err := f.required(); err != nil {
		t.Fatal(err)
	}
	replica, err := build(context.Background(), f, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replica.close)
	writer := replica.sites[0].core
	newSession := func(i int) (string, error) {
		return writer.Create(context.Background(), &core.Record{Subject: fmt.Sprintf("person-%d", i), Issuer: issuer, SID: fmt.Sprintf("sid-%d", i),
			Claims: core.Claims{Name: "Person", Groups: []string{"staff"}}, IDToken: "id-token", AccessToken: "access-token"}, time.Now())
	}
	const people = 200
	cookies := make([]string, people)
	var createTimes []time.Duration
	for i := range cookies {
		start := time.Now()
		id, err := newSession(i)
		if err != nil {
			t.Fatalf("sign-in %d: %v", i, err)
		}
		createTimes = append(createTimes, time.Since(start))
		cookies[i] = writer.CookieName() + "=" + id
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	check := func(cookie string) (int, time.Duration) {
		req, _ := http.NewRequest(http.MethodGet, "http://"+measured.check+"/check/app/x", nil) //nolint:gosec,noctx // G704: the service this test started
		req.Host = benchHost
		req.Header.Set("Cookie", cookie)
		start := time.Now()
		res, err := client.Do(req) //nolint:gosec // G704: the service this test started
		if err != nil {
			return 0, time.Since(start)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res.StatusCode, time.Since(start)
	}
	// Every sign-in the replica wrote is a session the binary allows: the store is one, whichever process reads it.
	for i, c := range cookies {
		if s, _ := check(c); s != http.StatusOK {
			t.Fatalf("session %d: the binary answered %d for a session the other replica wrote", i, s)
		}
	}
	if s, _ := check(writer.CookieName() + "=" + core.NewID()); s != http.StatusUnauthorized {
		t.Fatalf("an unknown session: %d", s)
	}

	report.line("sign-in write (Create: a sealed record, one transaction on the cluster): p50 %s, p99 %s, over %d", pct(createTimes, 50), pct(createTimes, 99), len(createTimes))
	report.line("session binary resident memory, idle after start: %d MiB (peak %d MiB)", idleRSS/1024, idleHWM/1024)

	// Latency of a check, one caller and then eight.
	for _, workers := range []int{1, 8} {
		per := 3000 / workers
		var mu sync.Mutex
		var all []time.Duration
		var bad int
		var wg sync.WaitGroup
		begin := time.Now()
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var mine []time.Duration
				for j := 0; j < per; j++ {
					s, d := check(cookies[(w*per+j)%people])
					mine = append(mine, d)
					if s != http.StatusOK {
						mu.Lock()
						bad++
						mu.Unlock()
					}
				}
				mu.Lock()
				all = append(all, mine...)
				mu.Unlock()
			}()
		}
		wg.Wait()
		el := time.Since(begin)
		if bad != 0 {
			t.Fatalf("%d of the checks were not allowed", bad)
		}
		report.line("check, %d caller(s), %d checks over a signed-in session: p50 %s, p99 %s, %.0f checks/s", workers, len(all), pct(all, 50), pct(all, 99), float64(len(all))/el.Seconds())
	}
	loadRSS, loadHWM := rss(t, measured.pid)
	report.line("session binary resident memory, after the 6000 checks: %d MiB (peak %d MiB)", loadRSS/1024, loadHWM/1024)

	if kill == "" {
		return
	}
	// The leader of the rqlite cluster is killed while four callers check without pause and one signs people in every 100 ms.
	type event struct {
		at     time.Duration
		status int
		lat    time.Duration
	}
	var mu sync.Mutex
	var checks, writes []event
	ctx, stop := context.WithCancel(context.Background())
	begin := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := w; ctx.Err() == nil; j += 4 {
				at := time.Since(begin)
				s, d := check(cookies[j%people])
				mu.Lock()
				checks = append(checks, event{at, s, d})
				mu.Unlock()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; ctx.Err() == nil; j++ {
			at := time.Since(begin)
			start := time.Now()
			status := 200
			if _, err := newSession(1000 + j); err != nil {
				status = 503
			}
			mu.Lock()
			writes = append(writes, event{at, status, time.Since(start)})
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
		}
	}()
	time.Sleep(5 * time.Second)
	killedAt := time.Since(begin)
	out, err := exec.Command("sh", "-c", kill).CombinedOutput() //nolint:gosec // G204: the recipe's own command
	if err != nil {
		stop()
		wg.Wait()
		t.Fatalf("kill the leader: %v\n%s", err, out)
	}
	time.Sleep(25 * time.Second)
	stop()
	wg.Wait()
	report.line("the cluster's leader was killed (%s) %s into a run of four callers checking without pause and one sign-in every 100 ms", strings.TrimSpace(string(out)), killedAt.Round(10*time.Millisecond))

	summarise := func(name string, ev []event, mustNotBe ...int) {
		var firstBad, lastBad time.Duration = -1, -1
		counts := map[int]int{}
		var okAfter []time.Duration
		for _, e := range ev {
			counts[e.status]++
			if e.status != http.StatusOK {
				if firstBad < 0 {
					firstBad = e.at
				}
				lastBad = e.at + e.lat
			}
			if slices.Contains(mustNotBe, e.status) {
				t.Errorf("%s: an answer %d at %s: a refusal that is not the store's outage", name, e.status, e.at)
			}
			if e.at > killedAt+10*time.Second {
				okAfter = append(okAfter, e.lat)
			}
		}
		if firstBad < 0 {
			report.line("%s: %d calls, none failed", name, len(ev))
			return
		}
		report.line("%s: %d calls, answers %v; the first failure %s after the kill, the last ended %s after it (outage about %s); p50 %s, p99 %s of the calls begun 10 s or more after the kill",
			name, len(ev), counts, (firstBad - killedAt).Round(10*time.Millisecond), (lastBad - killedAt).Round(10*time.Millisecond),
			(lastBad - firstBad).Round(10*time.Millisecond), pct(okAfter, 50), pct(okAfter, 99))
		if last := ev[len(ev)-1]; last.status != http.StatusOK {
			t.Errorf("%s: the last call failed with %d, the cluster did not come back", name, last.status)
		}
	}
	// A failed check is the store's outage, 503, never a 401 for a person who is signed in and never an allow it cannot know.
	summarise("check", checks, http.StatusUnauthorized, 0)
	summarise("sign-in write", writes)
	if s, _ := check(cookies[0]); s != http.StatusOK {
		t.Fatalf("after the leader was killed, a session written before it: %d", s)
	}
}

func addr(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }

// runSession runs one command of the binary to its end, at most a minute, and returns what it wrote.
func runSession(bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput() //nolint:gosec // G204: the binary the recipe built
	return string(out), err
}

// running is a `session serve` process of the binary: its addresses, its pid and the file of its log.
type running struct {
	listen, check, admin string
	log                  string
	pid                  int
	stop                 func()
}

// startSession runs `session serve` with the flags on free ports and waits for its /healthz. It is stopped when the test ends, or by
// stop; its log is on the test's when the test failed.
func startSession(t *testing.T, bin string, flags []string) *running {
	t.Helper()
	return startSessionOn(t, bin, addr(freePort(t)), flags)
}

// startSessionOn is startSession with the address of the sign-in paths chosen by the caller.
func startSessionOn(t *testing.T, bin, listen string, flags []string) *running {
	t.Helper()
	r := &running{listen: listen, check: addr(freePort(t)), admin: addr(freePort(t))}
	cmd := exec.Command(bin, append([]string{"serve", "--listen", r.listen, "--check-grpc", "", "--check-http", r.check, "--admin", r.admin}, flags...)...) //nolint:gosec // G204: the binary the recipe built
	logFile, err := os.Create(filepath.Join(t.TempDir(), "session.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = io.Discard, logFile
	r.log = logFile.Name()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.pid = cmd.Process.Pid
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	r.stop = sync.OnceFunc(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
	})
	t.Cleanup(func() {
		r.stop()
		if t.Failed() {
			b, _ := os.ReadFile(logFile.Name())
			t.Logf("session log:\n%s", tail(string(b), 3000))
		}
	})
	waitFor(t, 60*time.Second, "the binary's /healthz", func() bool { return get(r.admin, "/healthz", "") == http.StatusOK })
	return r
}

// freePort is a port that nothing listens on, below those that the kernel gives out by itself (from 32768 on Linux). One of
// those can be taken again, by a listener on :0 or as the source of a connection, before the server under test binds it.
func freePort(t *testing.T) int {
	t.Helper()
	for range 100 {
		port := 20000 + rand.IntN(12000) //nolint:gosec // a test's port, no secret
		if _, given := portsGiven.LoadOrStore(port, true); given {
			continue
		}
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		_ = l.Close()
		return port
	}
	t.Fatal("no free port")
	return 0
}

// portsGiven are the ports that freePort has answered, so that it answers none twice.
var portsGiven sync.Map

func waitFor(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// rss is the resident set size and its peak of a process, in KiB, from /proc.
func rss(t *testing.T, pid int) (cur, peak int) {
	t.Helper()
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var v int
		switch {
		case strings.HasPrefix(sc.Text(), "VmRSS:"):
			_, _ = fmt.Sscanf(strings.TrimPrefix(sc.Text(), "VmRSS:"), "%d", &v)
			cur = v
		case strings.HasPrefix(sc.Text(), "VmHWM:"):
			_, _ = fmt.Sscanf(strings.TrimPrefix(sc.Text(), "VmHWM:"), "%d", &v)
			peak = v
		}
	}
	return cur, peak
}

// pct is the p-th percentile of the durations, to a tenth of a millisecond.
func pct(d []time.Duration, p int) time.Duration {
	if len(d) == 0 {
		return 0
	}
	s := slices.Clone(d)
	slices.Sort(s)
	return s[min(len(s)-1, len(s)*p/100)].Round(10 * time.Microsecond)
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// figures collects the lines of the report: on the test's log, and in the file the recipe names.
type figures struct{ path string }

func (f *figures) line(format string, a ...any) {
	s := fmt.Sprintf(format, a...)
	fmt.Println("FIGURE: " + s)
	if f.path == "" {
		return
	}
	if w, err := os.OpenFile(f.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		_, _ = fmt.Fprintln(w, "- "+s)
		_ = w.Close()
	}
}
