package audit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"atoom.id/blocks/token"

	"github.com/truvity/session/internal/audit"
)

// slowWriter holds each record until release is closed.
type slowWriter struct {
	release chan struct{}
	syncBuffer
}

func (w *slowWriter) Write(p []byte) (int, error) {
	<-w.release
	return w.syncBuffer.Write(p)
}

// Decision 0075: Flush gives up when its context ends, and returns once the records are sent.
func TestFlushOfTheKeyRingIsBounded(t *testing.T) {
	w := &slowWriter{release: make(chan struct{})}
	a := newAuditor(t, w, nil)
	kr := audit.NewKeyRing("docs")
	kr.Attach(a)
	if err := kr.Flush(context.Background()); err != nil {
		t.Fatalf("nothing to send: %v", err)
	}
	kr.Observe(context.Background(), token.Event{Action: token.EventRing, Op: token.OpSign, Purpose: "identity-header", Kid: "kid-a",
		Change: token.ChangeActivated, State: "active"})
	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := kr.Flush(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Flush while the record is held: %v", err)
	}
	close(w.release)
	long, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := kr.Flush(long); err != nil {
		t.Fatal(err)
	}
	if len(w.lines()) != 1 {
		t.Fatalf("records: %v", w.lines())
	}
}
