package audit_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/docsexample"
)

// standInPseudonyms is a fixed key for the example, so that the pseudonym on the page does not change from run to run. A real
// installation's key is in its key store.
type standInPseudonyms struct{}

func (standInPseudonyms) Pseudonym(_ context.Context, label string, input []byte, _ uint32) ([]byte, error) {
	sum := sha256.Sum256(append([]byte("docs example "+label), input...))
	return sum[:], nil
}

// The sign-in record of docs/examples.md, as the auditor makes it, with the values that differ from run to run replaced.
func TestDocsExample(t *testing.T) {
	var w syncBuffer
	tr, stop := audit.NewLines(&w).Mount()
	t.Cleanup(stop)
	a, err := audit.New(audit.Options{Transport: tr, Pseudonyms: standInPseudonyms{}, Release: "0.17.2", Scope: "example",
		Now: func() time.Time { return time.Date(2027, 1, 2, 9, 30, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	b, err := a.Record(context.Background(), core.Event{Kind: core.EventSignIn, Site: "docs", Subject: "3f1c9a6e-made-up",
		Issuer: "https://issuer.example.com/realms/corp"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	// The record's own identifier is new each time.
	if meta, ok := m["metadata"].(map[string]any); ok {
		if _, ok := meta["uid"]; ok {
			meta["uid"] = "(a new identifier for each record)"
		}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		t.Fatal(err)
	}
	docsexample.Check(t, "sign-in", out.String())
}
