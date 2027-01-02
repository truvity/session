package audit

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	natsgo "github.com/nats-io/nats.go"

	transportv1alpha1 "atoom.id/transport/gen/atoom/transport/v1alpha1"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
)

const (
	// reconnectFirst is the longest wait before the first attempt to connect again, and reconnectMax the longest before any later one.
	// The first is far below DefaultTimeout, so that a best-effort record outlives an ordinary reconnect: a server ends a connection
	// when the token that opened it expires.
	reconnectFirst = 200 * time.Millisecond
	reconnectMax   = 4 * time.Second
	// shortLived is a connection that a server takes and ends soon: the wait grows over several of them, as over refused attempts, and
	// their lines in the log are limited.
	shortLived = 10 * time.Second
	// linesEvery is how often a line that repeats is written.
	linesEvery = time.Minute
)

// reconnectDelay is the wait before the attempt n, from 1: it doubles from reconnectFirst to reconnectMax, and its second half is
// random, so that replicas that lost one server do not come back at one moment.
func reconnectDelay(n int) time.Duration {
	d := reconnectFirst
	for i := 1; i < n && d < reconnectMax; i++ {
		d *= 2
	}
	d = min(d, reconnectMax)
	return d/2 + rand.N(d/2) //nolint:gosec // a spread of attempts, not a secret
}

// reconnectWait is reconnectDelay. A test sets another, so that it knows when a connection comes back.
var reconnectWait = reconnectDelay

// natsLink follows the connection to NATS: it writes its lines in the log, says whether it is away, holds a record while it is, and
// sends a record again that was on its way when the connection ended.
type natsLink struct {
	transportv1alpha1connect.TransportServiceClient // the driver over the connection

	away  *atomic.Bool
	conn  atomic.Pointer[natsgo.Conn]
	lines limiter
	wait  func(n int) time.Duration // the wait before an attempt

	mu       sync.Mutex
	back     chan struct{} // closed while a connection is up, and for ever once it is closed for good
	open     bool          // back is closed
	gone     bool          // closed for good
	ended    chan struct{} // closed when the connection that is up now ends, or, while away, the next one
	since    time.Time     // when it ended; zero while it is up
	began    time.Time     // when the last one began
	short    int           // how many short-lived ones came one after the other
	why      string        // expired or refused, when the server has said so of the credentials of this connection
	quiet    bool          // the end of the last one had no line, so its return has none
	stopping bool
}

func newNATSLink(away *atomic.Bool) *natsLink {
	if away == nil {
		away = &atomic.Bool{}
	}
	away.Store(true)
	return &natsLink{away: away, wait: reconnectWait, back: make(chan struct{}), ended: make(chan struct{})}
}

// release lets the records that wait go to the driver. The caller holds mu.
func (l *natsLink) release() {
	if !l.open {
		l.open = true
		close(l.back)
	}
}

// options make the connection never give up. Without IgnoreAuthErrorAbort nats.go closes it for good when a server refuses the
// credentials twice in a row, whatever MaxReconnects says, and also when it was never up. With ReconnectBufSize(-1) nats.go keeps
// no publish while the connection is away: it would send it after the reconnect, when the emit has failed and a sign-in was refused.
// atoom's driver waits and publishes again by itself, and asks its host for this option.
func (l *natsLink) options() []natsgo.Option {
	return []natsgo.Option{natsgo.MaxReconnects(-1), natsgo.RetryOnFailedConnect(true), natsgo.IgnoreAuthErrorAbort(),
		natsgo.ReconnectBufSize(-1),
		natsgo.CustomReconnectDelay(l.delay), natsgo.ConnectHandler(l.up), natsgo.ReconnectHandler(l.up),
		natsgo.DisconnectErrHandler(l.down), natsgo.ErrorHandler(l.failed), natsgo.ClosedHandler(l.closed)}
}

// delay is called once for each round of attempts over the servers of the list, before the last server of the round. With one server
// that is before each attempt. n is the number of the round, so from the second on a whole round has failed: an ordinary reconnect has
// no warning. With several servers the first of a round are tried without a wait, and when one of them takes the connection delay is
// not called at all, so the wait over short-lived connections grows more slowly, or not.
func (l *natsLink) delay(n int) time.Duration {
	if n > 1 {
		if _, ok := l.lines.due("away", time.Now()); ok {
			l.mu.Lock()
			l.quiet = false // a warning has its line back
			l.mu.Unlock()
			reason := "unreachable"
			if nc := l.conn.Load(); nc != nil {
				reason = refusedOr(nc.LastError(), reason)
			}
			slog.Warn("the audit connection to NATS is not up, session goes on trying", "reason", reason, "tries", n-1)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if n == 1 {
		if time.Since(l.began) < shortLived {
			l.short++
		} else {
			l.short = 0
		}
	}
	return l.wait(n + l.short)
}

func (l *natsLink) up(*natsgo.Conn) {
	l.mu.Lock()
	since, quiet := l.since, l.quiet
	l.since, l.began, l.why, l.quiet = time.Time{}, time.Now(), "", false
	l.away.Store(false)
	l.release()
	l.mu.Unlock()
	if since.IsZero() {
		slog.Info("the audit connection to NATS is up")
		return
	}
	if !quiet {
		slog.Info("the audit connection to NATS is back", "away_ms", time.Since(since).Milliseconds())
	}
}

// down writes its line, and up then the one that belongs to it. Of short-lived connections one in a minute has them.
func (l *natsLink) down(*natsgo.Conn, error) {
	l.mu.Lock()
	reason := cmp.Or(l.why, "closed")
	l.since = time.Now()
	if l.since.Sub(l.began) < shortLived {
		_, ok := l.lines.due("short", l.since)
		l.quiet = !ok
	}
	close(l.ended)
	l.ended = make(chan struct{})
	if l.open && !l.gone {
		l.open, l.back = false, make(chan struct{})
	}
	silent := l.stopping || l.quiet
	l.mu.Unlock()
	l.away.Store(true)
	if !silent {
		slog.Info("the audit connection to NATS ended, session connects again", "reason", reason)
	}
}

// failed takes what the server says beside an answer, and what the library itself meets, a write that failed for example. The text is
// not logged: it may name a subject. A refusal while session connects again is the line of delay.
func (l *natsLink) failed(_ *natsgo.Conn, _ *natsgo.Subscription, err error) {
	if why := refusedOr(err, ""); why != "" {
		if errors.Is(err, natsgo.ErrAuthExpired) || errors.Is(err, natsgo.ErrAccountAuthExpired) {
			why = "expired"
		}
		l.mu.Lock()
		l.why = why
		l.mu.Unlock()
		return
	}
	reason := "other"
	if errors.Is(err, natsgo.ErrPermissionViolation) {
		reason = "permission"
	}
	if _, ok := l.lines.due(reason, time.Now()); ok {
		slog.Warn("a fault on the audit connection to NATS", "reason", reason)
	}
}

// closed is the end of the connection for good: session's own at a stop, or else nats.go's, which it does only on an error of the
// protocol that it does not know. No record waits for a connection then: the driver answers at once that there is none.
func (l *natsLink) closed(*natsgo.Conn) {
	l.mu.Lock()
	stopping := l.stopping
	l.gone = true
	l.release()
	l.mu.Unlock()
	l.away.Store(true)
	if !stopping {
		slog.Error("the audit connection to NATS is closed for good: restart this server, nobody can sign in through it")
	}
}

// stop says that the end that follows is session's own.
func (l *natsLink) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopping = true
}

// Emit sends the record, and sends it again each time the connection ends before the answer, until ctx ends: nothing brings back what
// went to a connection that was ending. The message is the same, with the same id, so that the stream drops the second one within its
// duplicate window, and the writer after it.
//
// While there is no connection the record waits here, and goes as soon as one is up: the driver would find that only at its next try,
// up to half a second later, which is too late for many a record. One that waits until ctx ends was never sent.
func (l *natsLink) Emit(ctx context.Context, req *connect.Request[transportv1alpha1.EmitRequest]) (*connect.Response[transportv1alpha1.EmitResponse], error) {
	for {
		l.mu.Lock()
		ended, back := l.ended, l.back
		l.mu.Unlock()
		select {
		case <-back:
		case <-ctx.Done():
			return nil, connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
		}
		res, err := l.once(ctx, req.Msg, ended)
		if err == nil || ctx.Err() != nil {
			return res, err
		}
		select {
		case <-ended:
		default:
			return nil, err
		}
	}
}

// once sends the record and gives up when the connection ends.
func (l *natsLink) once(ctx context.Context, m *transportv1alpha1.EmitRequest, ended <-chan struct{}) (*connect.Response[transportv1alpha1.EmitResponse], error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ended:
			cancel()
		case <-ctx.Done():
		}
	}()
	return l.TransportServiceClient.Emit(ctx, connect.NewRequest(m))
}

// refusedOr is refused for an error with which a server refuses or ends the credentials of a connection, and other for any other.
// nats.go gives the server's own text for one that it gets while it connects.
func refusedOr(err error, other string) string {
	if err == nil {
		return other
	}
	text := strings.ToLower(err.Error())
	for _, s := range []string{"authorization violation", "authentication expired", "authentication revoked"} {
		if strings.Contains(text, s) {
			return "refused"
		}
	}
	return other
}

// limiter lets one line of a kind through in linesEvery, with the number since the last one.
type limiter struct {
	mu   sync.Mutex
	last map[string]time.Time
	held map[string]int
}

func (l *limiter) due(kind string, now time.Time) (n int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last, l.held = map[string]time.Time{}, map[string]int{}
	}
	l.held[kind]++
	if last, ok := l.last[kind]; ok && now.Sub(last) < linesEvery {
		return 0, false
	}
	n = l.held[kind]
	l.last[kind], l.held[kind] = now, 0
	return n, true
}
