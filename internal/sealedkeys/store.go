package sealedkeys

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// VersionStore keeps the highest list version a node accepted, and the digest of that list's canonical bytes (record 0046,
// decision 3). It is the node's memory against a replay, so a store that cannot be read is an error and never "nothing accepted".
type VersionStore interface {
	// Last returns the accepted version and digest; ok is false when none was ever accepted.
	Last() (version uint64, digest [32]byte, ok bool, err error)
	// Accept records a version and digest. It refuses a lower version, and the same version with another digest.
	Accept(version uint64, digest [32]byte) error
}

// ErrStoreRollback is returned by Accept for a version lower than the stored one, or the same version with another digest.
var ErrStoreRollback = errors.New("sealedkeys: the version store refuses to go back")

// FileStore is a VersionStore in one file: {"version":N,"digest":"<hex>"}, mode 0600, replaced whole by a rename.
type FileStore struct {
	path string
	mu   sync.Mutex
}

// NewFileStore returns the store at path. The path is the caller's choice (record 0046 leaves it open); the directory is made, 0700,
// at the first Accept.
func NewFileStore(path string) *FileStore { return &FileStore{path: path} }

type storedVersion struct {
	Version uint64 `json:"version"`
	Digest  string `json:"digest"`
}

// Last implements VersionStore.
func (s *FileStore) Last() (uint64, [32]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

func (s *FileStore) read() (uint64, [32]byte, bool, error) {
	var d [32]byte
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, d, false, nil
	}
	if err != nil {
		return 0, d, false, fmt.Errorf("sealedkeys: reading the version store: %w", err)
	}
	var sv storedVersion
	if err := json.Unmarshal(b, &sv); err != nil {
		return 0, d, false, fmt.Errorf("sealedkeys: the version store is not readable: %w", err)
	}
	raw, err := hex.DecodeString(sv.Digest)
	if err != nil || len(raw) != len(d) || sv.Version == 0 {
		return 0, d, false, errors.New("sealedkeys: the version store is not valid")
	}
	copy(d[:], raw)
	return sv.Version, d, true, nil
}

// Accept implements VersionStore: it writes a temporary file in the same directory, syncs it, renames it over the store and syncs
// the directory, so a stop at any point leaves the old file or the new one.
func (s *FileStore) Accept(version uint64, digest [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version == 0 {
		return errors.New("sealedkeys: version 0 cannot be accepted")
	}
	if last, lastDigest, ok, err := s.read(); err != nil {
		return err
	} else if ok {
		if version < last || (version == last && digest != lastDigest) {
			return fmt.Errorf("%w: have %d, got %d", ErrStoreRollback, last, version)
		}
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("sealedkeys: %w", err)
	}
	body, err := json.Marshal(storedVersion{Version: version, Digest: hex.EncodeToString(digest[:])})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".version-*") // 0600
	if err != nil {
		return fmt.Errorf("sealedkeys: %w", err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("sealedkeys: writing the version store: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(body); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("sealedkeys: writing the version store: %w", err)
	}
	if err := os.Rename(name, s.path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("sealedkeys: writing the version store: %w", err)
	}
	return syncDir(dir)
}

// syncDir makes a rename in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("sealedkeys: syncing the version store directory: %w", err)
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("sealedkeys: syncing the version store directory: %w", err)
	}
	return nil
}
