package main

// The limits of every port that `session serve` opens, and the times of its stop, in one place.

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"google.golang.org/grpc"
)

// httpLimits bounds the connections of one HTTP server.
type httpLimits struct {
	readHeader time.Duration // for a request's headers
	read       time.Duration // for a whole request, its body included
	write      time.Duration // from the headers' end to the last byte of the answer
	idle       time.Duration // for a kept-alive connection that waits for its next request
	header     int           // bytes of a request's headers; net/http allows 4 KiB on top
}

// grpcLimits bounds the connections of the gRPC server.
type grpcLimits struct {
	streams    uint32 // calls at once on one connection
	message    int    // bytes of one received message
	headerList uint32 // bytes of one call's metadata
}

// serveLimits are the limits and the times of `session serve`.
type serveLimits struct {
	signIn, checks, admin httpLimits
	grpc                  grpcLimits
	// stopWait is how long a stop waits for the open requests and calls of all ports, which it waits for at the same time. It bounds
	// connections, not handlers: then the gRPC server closes its connections and still waits for a handler that is running, and a
	// handler that does not end on its cancel keeps the process up until it returns. No gRPC check is cut by force: one that has
	// refreshed a token still saves it. An HTTP or nginx check that is still running after the wait ends with the process.
	stopWait time.Duration
	// logoutsWait is how long the logouts that are still worked on get after the end of stopWait, besides what is left of it.
	// FinishLogouts takes up to a second more.
	logoutsWait time.Duration
	// connState, when set, is told each change of a connection of the HTTP servers.
	connState func(net.Conn, http.ConnState)
}

// proxyIdle is longer than a proxy keeps an unused connection to its upstream by default (an hour in Envoy and Envoy Gateway, a
// minute in nginx), so the proxy is the side that closes it.
const proxyIdle = 75 * time.Minute

// defaultLimits are the limits of `session serve`.
//
// The stop fits the chart's grace period of 30 s like this: 5 s of its pre-stop sleep, 10 s of stopWait, 4 s for the logouts
// (logoutsWait and its second), at most 5 s to close PostgreSQL and at most 5 s to send the telemetry: 29 s. A gRPC handler that
// runs longer than stopWait adds its time to that. A gRPC check that saves a refreshed token against a slow store can add about
// 10 s, 39 s in all: then the pod is killed at 30 s, and what comes after the ports (the logouts, the close, the telemetry) is cut short.
func defaultLimits() serveLimits {
	return serveLimits{
		// The paths under /_session/. A callback makes several calls to the issuer, the key store and the audit log in a row, each
		// with a time of its own, and write is above their sum. The header limit is above the 60 KiB that Envoy lets in.
		signIn: httpLimits{readHeader: 10 * time.Second, read: 30 * time.Second, write: time.Minute, idle: proxyIdle, header: 64 << 10},
		// The HTTP and nginx checks. write is above the longest a check takes when it refreshes tokens against a slow store.
		checks: httpLimits{readHeader: 10 * time.Second, read: 10 * time.Second, write: 30 * time.Second, idle: proxyIdle, header: 64 << 10},
		// /healthz and /metrics: a probe and a scraper, which send little.
		admin: httpLimits{readHeader: 10 * time.Second, read: 10 * time.Second, write: 30 * time.Second, idle: 2 * time.Minute, header: 8 << 10},
		// The gRPC check. A check request carries the browser's headers and, when the proxy is told to send it, the body, which
		// session does not read.
		// streams must stay above what a proxy sends at once on one connection (Envoy: 1024 by default).
		grpc:        grpcLimits{streams: 2048, message: 256 << 10, headerList: 128 << 10},
		stopWait:    10 * time.Second,
		logoutsWait: 3 * time.Second,
	}
}

func newHTTPServer(addr string, h http.Handler, l httpLimits) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: l.readHeader, ReadTimeout: l.read, WriteTimeout: l.write,
		IdleTimeout: l.idle, MaxHeaderBytes: l.header}
}

func newGRPCServer(l grpcLimits) *grpc.Server {
	return grpc.NewServer(grpc.MaxConcurrentStreams(l.streams), grpc.MaxRecvMsgSize(l.message), grpc.MaxHeaderListSize(l.headerList))
}

// stopServers stops the HTTP servers and the gRPC server, nil for none, all at the same time and under one wait.
func stopServers(servers []*http.Server, gs *grpc.Server, wait time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	var all sync.WaitGroup
	for _, s := range servers {
		all.Go(func() { _ = s.Shutdown(ctx) })
	}
	if gs != nil {
		all.Go(func() { stopGRPC(gs, wait) })
	}
	all.Wait()
}

// stopGRPC stops the server gracefully: no new connection and no new call from now on. After wait it closes what is still open.
// It returns when the handlers have ended.
func stopGRPC(s *grpc.Server, wait time.Duration) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.GracefulStop()
	}()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		s.Stop()
		<-done
	}
}
