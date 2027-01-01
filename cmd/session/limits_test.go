package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/truvity/session/internal/sites"
)

func TestEveryHTTPServerHasItsLimits(t *testing.T) {
	d := defaultLimits()
	for _, c := range []struct {
		name                          string
		l                             httpLimits
		readHeader, read, write, idle time.Duration
		header                        int
	}{
		{"sign-in", d.signIn, 10 * time.Second, 30 * time.Second, time.Minute, 75 * time.Minute, 64 << 10},
		{"checks", d.checks, 10 * time.Second, 10 * time.Second, 30 * time.Second, 75 * time.Minute, 64 << 10},
		{"admin", d.admin, 10 * time.Second, 10 * time.Second, 30 * time.Second, 2 * time.Minute, 8 << 10},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := http.NewServeMux()
			s := newHTTPServer("127.0.0.1:0", h, c.l)
			if s.Addr != "127.0.0.1:0" || s.Handler != h {
				t.Fatalf("address %q, handler %v", s.Addr, s.Handler)
			}
			if s.ReadHeaderTimeout != c.readHeader || s.ReadTimeout != c.read || s.WriteTimeout != c.write || s.IdleTimeout != c.idle {
				t.Fatalf("times %v %v %v %v", s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout)
			}
			if s.MaxHeaderBytes != c.header {
				t.Fatalf("header bytes %d", s.MaxHeaderBytes)
			}
		})
	}
	if d.grpc != (grpcLimits{streams: 2048, message: 256 << 10, headerList: 128 << 10}) {
		t.Fatalf("gRPC: %+v", d.grpc)
	}
	if d.stopWait != 10*time.Second || d.logoutsWait != 3*time.Second {
		t.Fatalf("stop: %v and %v", d.stopWait, d.logoutsWait)
	}
}

func TestTheReadLimit(t *testing.T) {
	l := defaultLimits().signIn
	l.read = 300 * time.Millisecond
	read := make(chan error, 1)
	s := newHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		read <- err
		w.WriteHeader(http.StatusBadRequest)
	}), l)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close() })
	conn := dialAndWrite(t, ln.Addr().String(), "POST / HTTP/1.1\r\nHost: a.example.test\r\nContent-Length: 100\r\n\r\nhalf")
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("the body was read to its end")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the read of the body did not end")
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatalf("the connection was not closed: %v", err)
	}
}

// dialAndWrite opens a connection to address, which is closed when the test ends, and writes text on it.
func dialAndWrite(t *testing.T, address, text string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := io.WriteString(conn, text); err != nil {
		t.Fatal(err)
	}
	return conn
}

type allowAll struct {
	authv3.UnimplementedAuthorizationServer
}

func (allowAll) Check(context.Context, *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	return &authv3.CheckResponse{}, nil
}

func grpcConn(t *testing.T, address string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestTheGRPCCheckBoundsAMessage(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := newGRPCServer(defaultLimits().grpc)
	authv3.RegisterAuthorizationServer(s, allowAll{})
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(s.Stop)
	client := authv3.NewAuthorizationClient(grpcConn(t, ln.Addr().String()))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, c := range []struct {
		size int
		want codes.Code
	}{{200 << 10, codes.OK}, {300 << 10, codes.ResourceExhausted}} {
		_, err := client.Check(ctx, &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{Body: strings.Repeat("a", c.size)}},
		}})
		if got := status.Code(err); got != c.want {
			t.Fatalf("a message of %d bytes: %v, want %v (%v)", c.size, got, c.want, err)
		}
	}
}

// runningApp is `run` of an app with no site, with its four HTTP and gRPC ports.
type runningApp struct {
	signIn, admin, check, grpc string
	stop                       context.CancelFunc
	done                       chan error
	// ended is closed when run has returned.
	ended chan struct{}
	// active gets the local address of each HTTP connection whose request's headers have been read.
	active chan string
}

func startRun(t *testing.T, stopWait time.Duration) *runningApp {
	t.Helper()
	table, err := sites.New(nil, sites.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := &runningApp{signIn: addr(freePort(t)), admin: addr(freePort(t)), check: addr(freePort(t)), grpc: addr(freePort(t)),
		done: make(chan error, 1), ended: make(chan struct{}), active: make(chan string, 100)}
	l := defaultLimits()
	l.stopWait, l.logoutsWait = stopWait, 100*time.Millisecond
	l.connState = func(c net.Conn, s http.ConnState) {
		if s == http.StateActive {
			select {
			case r.active <- c.LocalAddr().String():
			default:
			}
		}
	}
	a := &app{table: table, limits: &l}
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	f := serveFlags{listen: r.signIn, admin: r.admin, checkHTTP: r.check, checkGRPC: r.grpc}
	go func() {
		defer close(r.ended)
		r.done <- a.run(ctx, f)
	}()
	// The run has ended when the test ends, so that the next one finds nothing of it.
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.ended:
		case <-time.After(30 * time.Second):
			t.Error("the run did not end")
		}
	})
	for _, address := range []string{r.signIn, r.admin, r.check, r.grpc} {
		waitFor(t, 30*time.Second, address, func() bool {
			c, err := net.Dial("tcp", address)
			if err != nil {
				return false
			}
			_ = c.Close()
			return true
		})
	}
	return r
}

// waitActive waits until the HTTP server at address has read the headers of a request.
func (r *runningApp) waitActive(t *testing.T, address string) {
	t.Helper()
	timeout := time.After(20 * time.Second)
	for {
		select {
		case a := <-r.active:
			if a == address {
				return
			}
		case <-timeout:
			t.Fatalf("no request at %s", address)
		}
	}
}

func TestRunSetsTheHeaderLimits(t *testing.T) {
	r := startRun(t, time.Second)
	// A connection for each request: none is left from another run on the same port.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for _, c := range []struct {
		address string
		size    int
		refused bool
	}{
		{r.signIn, 60 << 10, false}, {r.signIn, 70 << 10, true},
		{r.check, 60 << 10, false}, {r.check, 70 << 10, true},
		{r.admin, 4 << 10, false}, {r.admin, 16 << 10, true},
	} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+c.address+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Filler", strings.Repeat("a", c.size))
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s, %d bytes: %v", c.address, c.size, err)
		}
		_ = res.Body.Close()
		if got := res.StatusCode == http.StatusRequestHeaderFieldsTooLarge; got != c.refused {
			t.Errorf("%s, %d bytes: status %d", c.address, c.size, res.StatusCode)
		}
	}
}

func TestTheStopLimit(t *testing.T) {
	const stopWait = 5 * time.Second
	r := startRun(t, stopWait)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Open requests on three ports.
	const half = "POST /check/ HTTP/1.1\r\nHost: a.example.test\r\nContent-Length: 8\r\n\r\nhalf"
	dialAndWrite(t, r.signIn, half)
	r.waitActive(t, r.signIn)
	check := dialAndWrite(t, r.check, half)
	r.waitActive(t, r.check)
	conn := grpcConn(t, r.grpc)
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true}, authv3.Authorization_Check_FullMethodName)
	if err != nil {
		t.Fatal(err)
	}
	// A whole call on the same connection: the server has the open one by then.
	if _, err := authv3.NewAuthorizationClient(conn).Check(ctx, &authv3.CheckRequest{}); err != nil {
		t.Fatal(err)
	}

	began := time.Now()
	r.stop()
	// All ports stop taking connections at once, while the requests above are open.
	for _, address := range []string{r.signIn, r.admin, r.check, r.grpc} {
		waitFor(t, stopWait/2, "the end of listening at "+address, func() bool {
			c, err := net.Dial("tcp", address)
			if err != nil {
				return true
			}
			_ = c.Close()
			return false
		})
	}
	late, lateCancel := context.WithTimeout(ctx, time.Second)
	defer lateCancel()
	if _, err := authv3.NewAuthorizationClient(grpcConn(t, r.grpc)).Check(late, &authv3.CheckRequest{}); err == nil {
		t.Fatal("a new gRPC check was answered after the stop began")
	}

	// The running checks are answered.
	if _, err := io.WriteString(check, "rest"); err != nil {
		t.Fatal(err)
	}
	_ = check.SetReadDeadline(time.Now().Add(stopWait))
	res, err := http.ReadResponse(bufio.NewReader(check), nil)
	if err != nil {
		t.Fatalf("the running HTTP check: %v", err)
	}
	_ = res.Body.Close()
	if err := stream.SendMsg(&authv3.CheckRequest{}); err != nil {
		t.Fatalf("the running gRPC check: %v", err)
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if err := stream.RecvMsg(&authv3.CheckResponse{}); err != nil {
		t.Fatalf("the running gRPC check: %v", err)
	}

	// The sign-in request stays open, and the stop ends after its wait.
	select {
	case err := <-r.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the stop did not return")
	}
	if took := time.Since(began); took < stopWait || took > 3*stopWait {
		t.Fatalf("the stop took %v, its wait is %v", took, stopWait)
	}
}

func TestTheStopLimitOfGRPC(t *testing.T) {
	r := startRun(t, 300*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn := grpcConn(t, r.grpc)
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true}, authv3.Authorization_Check_FullMethodName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authv3.NewAuthorizationClient(conn).Check(ctx, &authv3.CheckRequest{}); err != nil {
		t.Fatal(err)
	}
	r.stop()
	select {
	case err := <-r.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the stop did not return")
	}
	if err := stream.RecvMsg(&authv3.CheckResponse{}); err == nil {
		t.Fatal("the open call was answered")
	}
}
