package recipients

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/gowebpki/jcs"
)

// Signed is a list as it arrives: the document's bytes and the detached signature. How it arrives is not this package's concern.
type Signed struct {
	// Document is the JSON of the list. It need not be canonical: the node canonicalises it (RFC 8785) and verifies the signature
	// over the canonical bytes.
	Document []byte
	// Signature is the DER ECDSA signature over SHA-384 of the canonical bytes.
	Signature []byte
	// Signer is optional: the fingerprint (Fingerprint of the SPKI) of the operator key that signed. With it, a signer that is not
	// pinned is ErrUnknownSigner and a signature that fails is ErrBadSignature. Without it, a signature that no pinned key verifies
	// is ErrBadSignature, since a foreign signer and a damaged signature cannot be told apart.
	Signer string
}

// Last is the node's memory of what it accepted: the highest version and the digest of that list's canonical bytes.
type Last struct {
	Version uint64
	Digest  [32]byte
}

// Verified is a list that passed every check, with the digest of its canonical bytes.
type Verified struct {
	List      List
	Digest    [32]byte // SHA-256 of Canonical
	Canonical []byte
	// Same is true when the list is the last accepted one, same version and same bytes: not an event.
	Same bool
}

// Verifier checks lists against a pinned set of operator keys and the installation it serves.
type Verifier struct {
	installation string
	keys         []pinned
}

type pinned struct {
	key *ecdsa.PublicKey
	fp  string
}

// NewVerifier pins the operator keys (SPKI DER, the main and the backup key). At least one is required, each must be a P-384 key, and
// no key may be given twice.
func NewVerifier(installation string, operatorSPKI ...[]byte) (*Verifier, error) {
	if installation == "" {
		return nil, errors.New("recipients: the installation is required")
	}
	if len(operatorSPKI) == 0 {
		return nil, ErrNoPinnedKey
	}
	v := &Verifier{installation: installation}
	seen := map[string]bool{}
	for i, der := range operatorSPKI {
		k, err := parseP384(der, fmt.Sprintf("operator key %d", i))
		if err != nil {
			return nil, err
		}
		fp := Fingerprint(der)
		if seen[fp] {
			return nil, fmt.Errorf("recipients: operator key %d is pinned twice", i)
		}
		seen[fp] = true
		v.keys = append(v.keys, pinned{key: k, fp: fp})
	}
	return v, nil
}

// Installation is the installation the verifier serves.
func (v *Verifier) Installation() string { return v.installation }

// Verify runs the checks of record 0046 in its order: the signature over the canonical bytes by a pinned key; the installation; the
// fingerprint and the curve of each recipient; then the version against last (nil when nothing was ever accepted). It returns the
// verified list, or the first refusal as one of the typed errors.
func (v *Verifier) Verify(s Signed, last *Last) (*Verified, error) {
	canon, err := jcs.Transform(s.Document)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := v.checkSignature(canon, s); err != nil {
		return nil, err
	}
	list, err := decode(canon)
	if err != nil {
		return nil, err
	}
	if err := list.validate(); err != nil {
		return nil, err
	}
	if list.Installation != v.installation {
		return nil, fmt.Errorf("%w: got %q", ErrWrongInstallation, list.Installation)
	}
	if err := list.checkRecipients(); err != nil {
		return nil, err
	}
	out := &Verified{List: *list, Digest: sha256.Sum256(canon), Canonical: canon}
	if last != nil {
		switch {
		case list.Version < last.Version:
			return nil, fmt.Errorf("%w: got %d, last %d", ErrVersionRollback, list.Version, last.Version)
		case list.Version == last.Version && subtle.ConstantTimeCompare(out.Digest[:], last.Digest[:]) != 1:
			return nil, fmt.Errorf("%w: version %d", ErrSameVersionOtherBytes, list.Version)
		case list.Version == last.Version:
			out.Same = true
		}
	}
	return out, nil
}

func (v *Verifier) checkSignature(canon []byte, s Signed) error {
	digest := sha512.Sum384(canon)
	candidates := v.keys
	if s.Signer != "" {
		candidates = nil
		for _, k := range v.keys {
			if strings.EqualFold(k.fp, s.Signer) {
				candidates = append(candidates, k)
			}
		}
		if len(candidates) == 0 {
			return fmt.Errorf("%w: %q", ErrUnknownSigner, s.Signer)
		}
	}
	for _, k := range candidates {
		if ecdsa.VerifyASN1(k.key, digest[:], s.Signature) {
			return nil
		}
	}
	return ErrBadSignature
}

// decode reads canonical bytes strictly: no unknown member, no trailing data. Duplicate members were refused by the canonicaliser.
func decode(canon []byte) (*List, error) {
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.DisallowUnknownFields()
	var l List
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the document", ErrMalformed)
	}
	return &l, nil
}

// SPKIOf returns the SPKI DER encoding of a P-384 key, for pinning it or listing it.
func SPKIOf(k *ecdsa.PublicKey) ([]byte, error) { return x509.MarshalPKIXPublicKey(k) }

// EncodeKey is the list's form of an SPKI: base64, standard alphabet, padded.
func EncodeKey(spki []byte) string { return base64.StdEncoding.EncodeToString(spki) }
