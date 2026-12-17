// Package policytest makes plain policy documents for tests: the JSON object of session's schema and the policies, written where the
// source port's file driver serves it. Nothing is signed (decision 0051). It is for tests only.
package policytest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/policy"
)

// DefaultName is the name of the document in the tests: the file driver serves it as policy-bundle.jws, whatever it holds.
const DefaultName = "policy-bundle"

// Payload is a policy document of session's schema (policy.Schema) and the policies, by id.
func Payload(t testing.TB, policies map[string]string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"schema": policy.Schema, "policies": policies})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Dir is a config directory with the document as policy-bundle.jws, served by the file driver.
type Dir struct {
	Path string
	src  *atoomx.Source
}

// NewDir writes doc as the policy document in a new directory and mounts the file driver over it.
func NewDir(t testing.TB, doc []byte) *Dir {
	t.Helper()
	d := &Dir{Path: t.TempDir()}
	d.Write(t, doc)
	src, err := atoomx.FileSource(d.Path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Stop)
	d.src = src
	return d
}

// Write replaces the document.
func (d *Dir) Write(t testing.TB, doc []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(d.Path, DefaultName+".jws"), doc, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Options are the options of an engine over the directory, for a test that sets more of them.
func (d *Dir) Options() policy.Options {
	return policy.Options{Source: d.src.Source, Name: DefaultName}
}

// Start starts the engine over the directory.
func (d *Dir) Start(ctx context.Context) (*policy.Engine, error) {
	return policy.Start(ctx, d.Options())
}

// Engine is an engine over a document of session's schema and the policies.
func Engine(t testing.TB, policies map[string]string) *policy.Engine {
	t.Helper()
	e, err := NewDir(t, Payload(t, policies)).Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return e
}
