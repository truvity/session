package core_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/truvity/session/core"
)

// Decision 0063: an error answer is a problem (RFC 9457) that keeps session's members, and a 503 says when to try again.
func TestAnErrorIsAProblem(t *testing.T) {
	var got map[string]any
	if err := json.Unmarshal(core.Problem(401, map[string]string{"error": "login_required", "login_url": "/x"}), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"type": "about:blank", "title": "Unauthorized", "status": 401.0, "error": "login_required", "login_url": "/x"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	d := core.SiteUnavailable("site_busy")
	if d.ContentType != core.ProblemType || !reflect.DeepEqual(d.Headers["retry-after"], []string{"5"}) {
		t.Fatalf("%+v", d)
	}
}
