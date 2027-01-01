package main

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// A stop with no open request leaves a logout of the issuer what is left of stopWait, not only logoutsWait.
func TestTheStopTimeOfALogout(t *testing.T) {
	const host = "docs.example.test"
	const stopWait = 20 * time.Second
	noHardening(t)
	listen, admin := addr(freePort(t)), addr(freePort(t))
	issuer := newSigningIssuer(t, listen, host)
	m := newMintStand(t, map[string]string{"docs": siteFile("docs", host, issuer.srv.URL, "")})
	logStore(t)
	if _, err := m.run(t); err != nil {
		t.Fatal(err)
	}
	prevBuild := buildApp
	t.Cleanup(func() { buildApp = prevBuild })
	var built *app
	closed := make(chan struct{}, 100)
	buildApp = func(ctx context.Context, f serveFlags, serve bool) (*app, error) {
		a, err := build(ctx, f, serve)
		if a != nil {
			l := defaultLimits()
			l.stopWait, l.logoutsWait = stopWait, 100*time.Millisecond
			l.connState = func(c net.Conn, s http.ConnState) {
				if s == http.StateClosed && c.LocalAddr().String() == listen {
					select {
					case closed <- struct{}{}:
					default:
					}
				}
			}
			a.limits = &l
		}
		built = a
		return a, err
	}
	args := append(slices.Clone(m.args), "--audit-stdout", "--listen", listen, "--admin", admin, "--check-grpc", "")
	said := &lockedBuffer{}
	stop := startServe(t, admin, said, args)
	cookies := signIn(t, issuer, listen, host)
	stop()

	// A new process has no keys of the issuer: the logout's token waits for them.
	issuer.keys, issuer.asked = make(chan struct{}), make(chan struct{}, 10)
	release := func() {
		select {
		case <-issuer.keys:
		default:
			close(issuer.keys)
		}
	}
	t.Cleanup(release)
	stop = startServe(t, admin, said, args)
	form := url.Values{"logout_token": {issuer.logoutToken(t, map[string]any{"sid": "sid-1"})}}.Encode()
	for len(closed) > 0 {
		<-closed
	}
	conn := dialAndWrite(t, listen, "POST "+core.PathBackChannel+" HTTP/1.1\r\nHost: "+host+
		"\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "+strconv.Itoa(len(form))+"\r\n\r\n"+form)
	select {
	case <-issuer.asked:
	case <-time.After(20 * time.Second):
		t.Fatalf("the keys were not asked for\n%s", said.String())
	}
	// The issuer no longer waits: no request is open.
	_ = conn.Close()
	select {
	case <-closed:
	case <-time.After(20 * time.Second):
		t.Fatal("the request did not end")
	}

	stopped := make(chan struct{})
	began := time.Now()
	go func() {
		defer close(stopped)
		stop()
	}()
	// Longer than logoutsWait and the second that giving up takes.
	select {
	case <-stopped:
		t.Fatalf("the stop did not wait for the logout\n%s", said.String())
	case <-time.After(2 * time.Second):
	}
	release()
	select {
	case <-stopped:
	case <-time.After(30 * time.Second):
		t.Fatal("the stop did not return")
	}
	if took := time.Since(began); took >= stopWait {
		t.Fatalf("the stop took %v", took)
	}
	if strings.Contains(said.String(), "given up") {
		t.Fatalf("the logout was given up\n%s", said.String())
	}

	// The session is gone.
	startServe(t, admin, said, args)
	if allows(t, built, host, cookies) {
		t.Fatalf("the session is still there\n%s", said.String())
	}
}
