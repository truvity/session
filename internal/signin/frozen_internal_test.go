package signin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	tokenv1 "atoom.id/blocks/token/gen/atoom/token/v1alpha1"
	"atoom.id/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"

	"github.com/truvity/session/internal/freezetest"
)

// frozenClock is time.Now as it was at its start, and then as it reads after a freeze: only the wall clock moves (decision 0075).
type frozenClock struct{ t time.Time }

func (c *frozenClock) now() time.Time { return c.t }

type countingKeys struct {
	tokenv1alpha1connect.TokenServiceClient
	reads int
}

func (k *countingKeys) KeySet(context.Context, *connect.Request[tokenv1.KeySetRequest]) (*connect.Response[tokenv1.KeySetResponse], error) {
	k.reads++
	return connect.NewResponse(&tokenv1.KeySetResponse{JwksJson: []byte(`{"keys":[]}`)}), nil
}

func TestTheJwksCopyAgesWhileTheProcessStandsStill(t *testing.T) {
	start := time.Now()
	clock := &frozenClock{start}
	keys := &countingKeys{}
	h := &Handler{o: Options{Now: clock.now, Signer: Signer{Tokens: keys, Purpose: "identity-header"}}}
	read := func() {
		t.Helper()
		if _, err := h.keySet(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	read()
	read()
	if keys.reads != 1 {
		t.Fatalf("%d reads of the key set", keys.reads)
	}
	clock.t = freezetest.Frozen(start, JWKSCopyAge+time.Second)
	read()
	if keys.reads != 2 {
		t.Fatal("the copy outlived its age while the process stood still")
	}
}

func TestTheIssuersKeysAgeWhileTheProcessStandsStill(t *testing.T) {
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		w.Header().Set("Cache-Control", "max-age=600")
		_, _ = w.Write([]byte(`{"keys":[{"kty":"EC","crv":"P-256","kid":"a","use":"sig",` +
			`"x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}]}`))
	}))
	defer srv.Close()
	start := time.Now()
	clock := &frozenClock{start}
	k := newBearerKeys(srv.URL, srv.Client(), clock.now)
	if _, err := k.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, fresh := k.cached(); !fresh || fetches.Load() != 1 {
		t.Fatalf("fresh %v after %d fetch(es)", fresh, fetches.Load())
	}
	clock.t = freezetest.Frozen(start, time.Hour)
	if _, fresh := k.cached(); fresh {
		t.Fatal("the keys are trusted past their life after a freeze")
	}
	if _, err := k.refresh(context.Background()); err != nil || fetches.Load() != 2 {
		t.Fatalf("after a freeze: %v, %d fetch(es)", err, fetches.Load())
	}
}
