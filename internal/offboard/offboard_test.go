package offboard_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"

	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/internal/offboard"
	"github.com/truvity/session/internal/storetest"
)

func put(t *testing.T, items storev1alpha1connect.ItemServiceClient, keys ...string) {
	t.Helper()
	var puts []*storev1.Put
	for _, k := range keys {
		puts = append(puts, &storev1.Put{Key: []byte(k), Value: []byte("v")})
	}
	if _, err := items.Transact(context.Background(), connect.NewRequest(&storev1.TransactRequest{Puts: puts})); err != nil {
		t.Fatal(err)
	}
}

func TestCountAndDeleteTouchOnlyTheSitesPrefix(t *testing.T) {
	ctx := context.Background()
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	put(t, items, "docs/s/a", "docs/s/a/e/x", "docs/s/a/l/y", "docs/t/sid/h", "docs/x/n", "docs/o/j", "docs/seal/wrap/docs/p/1/r", "docs/token-ring/identity-header",
		"docs/odd", "docs/seal-wrapped/wrap2/docs/p/1/r", "docs/token-ring-wrapped/identity-header",
		"docs", "docs2/s/a", "docs-x/s/a", "wiki/s/a", "wiki/seal/wrap/wiki/p/1/r", "Docs/s/a")
	tally, err := offboard.Count(ctx, items, "docs")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"sessions": 3, "tombstones": 1, "sign-ins": 1, "logout-jti": 1, "seal": 2, "token-rings": 2, "other": 1}
	if tally.Total != 11 || fmt.Sprint(tally.ByKind) != fmt.Sprint(want) {
		t.Fatalf("%+v", tally)
	}
	if got := strings.Join(tally.Kinds(), " "); got != "logout-jti other seal sessions sign-ins token-rings tombstones" {
		t.Fatalf("kinds: %s", got)
	}
	n, err := offboard.Delete(ctx, items, "docs")
	if err != nil || n != 11 {
		t.Fatalf("deleted %d: %v", n, err)
	}
	if got := strings.Join(mem.Keys(), " "); got != "Docs/s/a docs docs-x/s/a docs2/s/a wiki/s/a wiki/seal/wrap/wiki/p/1/r" {
		t.Fatalf("what is left: %s", got)
	}
	// Nothing to do is not an error.
	if n, err = offboard.Delete(ctx, items, "docs"); err != nil || n != 0 {
		t.Fatalf("a second run: %d %v", n, err)
	}
}

func TestDeleteWorksThroughMoreThanOneBatchAndPage(t *testing.T) {
	ctx := context.Background()
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	var keys []string
	for i := range 1234 {
		keys = append(keys, fmt.Sprintf("docs/s/%05d", i))
	}
	for i := 0; i < len(keys); i += 100 {
		put(t, items, keys[i:min(i+100, len(keys))]...)
	}
	put(t, items, "wiki/s/keep")
	n, err := offboard.Delete(ctx, items, "docs")
	if err != nil || n != 1234 {
		t.Fatalf("deleted %d: %v", n, err)
	}
	if got := mem.Keys(); len(got) != 1 || got[0] != "wiki/s/keep" {
		t.Fatalf("left: %v", got)
	}
}

// writer is a store client behind which something still writes under the site: every deletion is followed by a new item.
type writer struct {
	storev1alpha1connect.ItemServiceClient
	n int
}

func (w *writer) Transact(ctx context.Context, r *connect.Request[storev1.TransactRequest]) (*connect.Response[storev1.TransactResponse], error) {
	res, err := w.ItemServiceClient.Transact(ctx, r)
	if err == nil && len(r.Msg.GetDeletes()) > 0 {
		w.n++
		_, err = w.ItemServiceClient.Transact(ctx, connect.NewRequest(&storev1.TransactRequest{
			Puts: []*storev1.Put{{Key: []byte(fmt.Sprintf("docs/s/late-%d", w.n)), Value: []byte("v")}}}))
	}
	return res, err
}

func TestDeleteFailsWhenSomethingStillWritesUnderTheSite(t *testing.T) {
	mem := storetest.New(nil)
	items, stop := mem.Client()
	t.Cleanup(stop)
	put(t, items, "docs/s/a", "wiki/s/a")
	n, err := offboard.Delete(context.Background(), &writer{ItemServiceClient: items}, "docs")
	if err == nil || !strings.Contains(err.Error(), "still writes") || n != 1 {
		t.Fatalf("deleted %d: %v", n, err)
	}
	if mem.Item("wiki/s/a") == nil {
		t.Fatal("another site's item was deleted")
	}
}

func TestASiteNameIsChecked(t *testing.T) {
	items, stop := storetest.New(nil).Client()
	t.Cleanup(stop)
	for _, bad := range []string{"", "Docs", "a/b", "docs/", "a b", strings.Repeat("a", 33)} {
		if _, err := offboard.Count(context.Background(), items, bad); err == nil {
			t.Errorf("Count %q", bad)
		}
		if _, err := offboard.Delete(context.Background(), items, bad); err == nil {
			t.Errorf("Delete %q", bad)
		}
	}
}
