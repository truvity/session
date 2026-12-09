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

	"github.com/truvity/session/internal/sealedkeys/recipients"
)

// VersionStore keeps the highest list version a node accepted, and the digest of that list's canonical bytes (record 0046,
// decision 3). It is the node's memory against a replay, so a store that cannot be read is an error and never "nothing accepted".
//
// It also keeps the last good SIGNED list (the document bytes, the signature and the signer, if one is recorded) in the same record, so
// that the version, the digest and the list are replaced together and never disagree after a stop (record 0046, decision 7). The
// copy is a cache and never a trust source: the Controller re-verifies it against the pinned operator keys and accepts it only if its
// version and digest equal the ones stored beside it.
type VersionStore interface {
	// Last returns the accepted version and digest; ok is false when none was ever accepted.
	Last() (version uint64, digest [32]byte, ok bool, err error)
	// Cached returns the signed list stored beside the version; ok is false when the record has none.
	Cached() (signed recipients.Signed, ok bool, err error)
	// Accept records a version, the digest and the signed list they come from, in one replace. It refuses a lower version, and the
	// same version with another digest. A Signed with an empty Document stores the version and the digest with no cached list.
	Accept(version uint64, digest [32]byte, signed recipients.Signed) error
}

// ErrStoreRollback is returned by Accept for a version lower than the stored one, or the same version with another digest.
var ErrStoreRollback = errors.New("sealedkeys: the version store refuses to go back")

// FileStore is a VersionStore in one file: {"version":N,"digest":"<hex>","list":{"document":"<base64>","signature":"<base64>","signer":"<fp>"}},
// mode 0600, written to a temporary file, synced and replaced whole by a rename.
type FileStore struct {
	path string
	mu   sync.Mutex
}

// NewFileStore returns the store at path. The path is the caller's choice (record 0046 leaves it open); the directory is made, 0700,
// at the first Accept.
func NewFileStore(path string) *FileStore { return &FileStore{path: path} }

type storedVersion struct {
	Version uint64      `json:"version"`
	Digest  string      `json:"digest"`
	List    *storedList `json:"list,omitempty"`
}

// storedList is the cached signed list; the byte fields are base64 in the JSON.
type storedList struct {
	Document  []byte `json:"document"`
	Signature []byte `json:"signature"`
	Signer    string `json:"signer,omitempty"`
}

// Last implements VersionStore.
func (s *FileStore) Last() (uint64, [32]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

// Cached implements VersionStore.
func (s *FileStore) Cached() (recipients.Signed, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sv, _, ok, err := s.load()
	if err != nil || !ok || sv.List == nil || len(sv.List.Document) == 0 {
		return recipients.Signed{}, false, err
	}
	return recipients.Signed{Document: sv.List.Document, Signature: sv.List.Signature, Signer: sv.List.Signer}, true, nil
}

func (s *FileStore) read() (uint64, [32]byte, bool, error) {
	sv, d, ok, err := s.load()
	if err != nil || !ok {
		return 0, d, false, err
	}
	return sv.Version, d, true, nil
}

// load reads the record whole; ok is false when there is no file.
func (s *FileStore) load() (sv storedVersion, d [32]byte, ok bool, err error) {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return sv, d, false, nil
	}
	if err != nil {
		return sv, d, false, fmt.Errorf("sealedkeys: reading the version store: %w", err)
	}
	if err := json.Unmarshal(b, &sv); err != nil {
		return storedVersion{}, d, false, fmt.Errorf("sealedkeys: the version store is not readable: %w", err)
	}
	raw, err := hex.DecodeString(sv.Digest)
	if err != nil || len(raw) != len(d) || sv.Version == 0 {
		return storedVersion{}, d, false, errors.New("sealedkeys: the version store is not valid")
	}
	copy(d[:], raw)
	return sv, d, true, nil
}

// Accept implements VersionStore: it writes a temporary file in the same directory, syncs it, renames it over the store and syncs
// the directory, so a stop at any point leaves the old file or the new one.
func (s *FileStore) Accept(version uint64, digest [32]byte, signed recipients.Signed) error {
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
	sv := storedVersion{Version: version, Digest: hex.EncodeToString(digest[:])}
	if len(signed.Document) > 0 {
		sv.List = &storedList{Document: signed.Document, Signature: signed.Signature, Signer: signed.Signer}
	}
	body, err := json.Marshal(sv)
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
