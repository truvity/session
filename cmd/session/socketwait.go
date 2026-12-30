package main

import (
	"context"
	"log/slog"
	"net"
	"time"
)

// keySocketWait is how long `session mint` waits for the socket of its key driver (decision 0076). The driver is a sidecar that
// starts beside the minter and listens only after its own start checks, which on a loaded machine takes longer than the minter.
// A test shortens it.
var keySocketWait = 30 * time.Second

const keySocketPoll = 100 * time.Millisecond

// waitForKeySocket returns when something listens on the UNIX socket at path, when the limit is over or when ctx ends. It sends
// nothing: it is not a call at the key store, and so not an attempt or a retry of one (docs/key-rotation.md). Without a listener
// after the limit the run goes on, and its one attempt says what is wrong.
func waitForKeySocket(ctx context.Context, path string, limit time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var d net.Dialer
	for first := true; ; first = false {
		c, err := d.DialContext(ctx, "unix", path)
		if err == nil {
			_ = c.Close()
			return
		}
		if first {
			slog.Info("waiting for the key driver to listen on its socket", "socket", path, "limit", limit.String())
		}
		select {
		case <-ctx.Done():
			slog.Warn("the key driver does not listen on its socket, going on", "socket", path, "limit", limit.String())
			return
		case <-time.After(keySocketPoll):
		}
	}
}
