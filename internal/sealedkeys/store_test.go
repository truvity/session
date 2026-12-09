package sealedkeys_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/truvity/session/internal/sealedkeys"
	"github.com/truvity/session/internal/sealedkeys/recipients"
)

func digest(b byte) (d [32]byte) {
	for i := range d {
		d[i] = b
	}
	return d
}

func TestFileStoreStartsEmpty(t *testing.T) {
	s := sealedkeys.NewFileStore(filepath.Join(t.TempDir(), "state", "recipients-version.json"))
	_, _, ok, err := s.Last()
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

func TestFileStoreKeepsWhatItAcceptedWithMode0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "recipients-version.json")
	s := sealedkeys.NewFileStore(path)
	if err := s.Accept(7, digest(1), recipients.Signed{}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	// A new store over the same file, as after a restart.
	v, d, ok, err := sealedkeys.NewFileStore(path).Last()
	if err != nil || !ok || v != 7 || d != digest(1) {
		t.Fatalf("got %d %x %v %v", v, d, ok, err)
	}
	if err := s.Accept(8, digest(2), recipients.Signed{}); err != nil {
		t.Fatal(err)
	}
	if v, d, _, _ := s.Last(); v != 8 || d != digest(2) {
		t.Fatalf("got %d %x", v, d)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("a temporary file is left: %v", entries)
	}
}

func TestFileStoreRefusesToGoBack(t *testing.T) {
	s := sealedkeys.NewFileStore(filepath.Join(t.TempDir(), "v.json"))
	if err := s.Accept(5, digest(1), recipients.Signed{}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		v    uint64
		d    [32]byte
		ok   bool
	}{
		{"a lower version", 4, digest(1), false},
		{"the same version, another digest", 5, digest(2), false},
		{"the same version and digest", 5, digest(1), true},
		{"a higher version", 6, digest(3), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := s.Accept(c.v, c.d, recipients.Signed{})
			if c.ok && err != nil {
				t.Fatal(err)
			}
			if !c.ok && !errors.Is(err, sealedkeys.ErrStoreRollback) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if err := s.Accept(0, digest(1), recipients.Signed{}); err == nil {
		t.Fatal("version 0 accepted")
	}
}

// A store that cannot be read is an error and never "nothing accepted": that would let a replay in.
func TestFileStoreCorruptFileIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":       "{",
		"a short hash":   `{"version":1,"digest":"00"}`,
		"version zero":   `{"version":0,"digest":"` + "00000000000000000000000000000000000000000000000000000000000000aa" + `"}`,
		"empty file":     "",
		"digest not hex": `{"version":1,"digest":"zz"}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "v.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			s := sealedkeys.NewFileStore(path)
			if _, _, ok, err := s.Last(); err == nil || ok {
				t.Fatalf("ok=%v err=%v", ok, err)
			}
			if err := s.Accept(9, digest(1), recipients.Signed{}); err == nil {
				t.Fatal("Accept wrote over a store it could not read")
			}
		})
	}
}

func TestFileStoreKeepsTheSignedListBesideTheVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "recipients-version.json")
	s := sealedkeys.NewFileStore(path)
	if _, ok, err := s.Cached(); err != nil || ok {
		t.Fatalf("a cache before any accept: ok=%v err=%v", ok, err)
	}
	signed := recipients.Signed{Document: []byte(`{"a":1}`), Signature: []byte{1, 2, 3}, Signer: "fp"}
	if err := s.Accept(3, digest(1), signed); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	// A new store over the same file, as after a restart.
	got, ok, err := sealedkeys.NewFileStore(path).Cached()
	if err != nil || !ok || string(got.Document) != `{"a":1}` || !bytes.Equal(got.Signature, signed.Signature) || got.Signer != "fp" {
		t.Fatalf("got %+v %v %v", got, ok, err)
	}
	if v, d, ok, err := s.Last(); err != nil || !ok || v != 3 || d != digest(1) {
		t.Fatalf("got %d %x %v %v", v, d, ok, err)
	}
	// The next accept replaces the cache with the new list; one without a list leaves no stale cache behind.
	if err := s.Accept(4, digest(2), recipients.Signed{Document: []byte(`{"b":2}`), Signature: []byte{9}}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.Cached(); string(got.Document) != `{"b":2}` {
		t.Fatalf("got %s", got.Document)
	}
	if err := s.Accept(5, digest(3), recipients.Signed{}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Cached(); err != nil || ok {
		t.Fatalf("a stale cache: ok=%v err=%v", ok, err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("a temporary file is left: %v", entries)
	}
}
