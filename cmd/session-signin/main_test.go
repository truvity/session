package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSessionFileIsNewAndPrivate(t *testing.T) {
	dir := t.TempDir()
	target, link, open := filepath.Join(dir, "target"), filepath.Join(dir, "link"), filepath.Join(dir, "open")
	for _, f := range []string{target, open} {
		if err := os.WriteFile(f, []byte("before"), 0o644); err != nil { //nolint:gosec // G306: the mode under test
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{link, open} {
		if err := writeSecret(f, []byte("session")); err != nil {
			t.Fatal(err)
		}
		st, err := os.Lstat(f)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode() != 0o600 {
			t.Errorf("%s: mode %v, want a regular file of 0600", filepath.Base(f), st.Mode())
		}
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "before" { //nolint:gosec // G304: the test's own file
		t.Errorf("the link's target was written: %q %v", b, err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 3 {
		t.Errorf("files left: %v %v", left, err)
	}
}
