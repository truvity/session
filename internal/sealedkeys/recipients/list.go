// Package recipients is the signed recipients list of record 0046: the cards a node seals working keys to. A list is JSON in
// canonical form (RFC 8785), signed by a detached ECDSA P-384 signature over the SHA-384 digest of the canonical bytes, and a node
// acts on nothing that has not verified (Verifier.Verify).
//
// The package decides nothing about where a list comes from or where the last accepted version is kept: the caller gives it the
// bytes, the signature and the last accepted version, and it answers with the verified list or a typed error (errors.go).
package recipients

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"
)

// MaxVersion is the highest version a list may have: the canonical form writes a number as an IEEE 754 double, which holds an
// integer exactly up to 2^53-1, so a larger version would not survive the canonical form unchanged.
const MaxVersion uint64 = 1<<53 - 1

// List is the recipients list: the document that the operator signs.
type List struct {
	Installation string      `json:"installation"`
	Version      uint64      `json:"version"`
	IssuedAt     string      `json:"issued_at"` // RFC 3339, UTC ("Z")
	Recipients   []Recipient `json:"recipients"`
}

// Recipient is one card of the list. The card's key is the ECDH-P384 key in Slot of the card.
type Recipient struct {
	Node       string `json:"node"`        // the node's name
	CardSerial string `json:"card_serial"` // a string, so that a serial never meets the canonical form's number rules
	Slot       string `json:"slot"`        // the PIV slot, for example "9d"
	PublicKey  string `json:"public_key"`  // the P-384 public key as base64 (standard alphabet, padded) of its SPKI DER bytes
	// Fingerprint is the SHA-256 of the SPKI DER bytes, as lower-case hex. It is a check and a way to read the list: the node
	// derives it from PublicKey and refuses a list where the two differ.
	Fingerprint string `json:"fingerprint"`
}

// Fingerprint is the fingerprint of an SPKI DER encoding as a list writes it: SHA-256, lower-case hex.
func Fingerprint(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

// Key returns the recipient's public key. It is a P-384 key or an error (ErrNotP384, ErrMalformed).
func (r Recipient) Key() (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(r.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: recipient %q: public_key is not base64: %w", ErrMalformed, r.Node, err)
	}
	return parseP384(der, "recipient "+fmt.Sprintf("%q", r.Node))
}

// parseP384 reads an SPKI DER encoding that must hold an ECDSA or ECDH key on P-384 and nothing else.
func parseP384(der []byte, who string) (*ecdsa.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrNotP384, who, err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P384() {
		return nil, fmt.Errorf("%w: %s: the key is %T", ErrNotP384, who, pub)
	}
	return ec, nil
}

// validate checks the shape of a parsed list, before any check that needs the node's state.
func (l *List) validate() error {
	if l.Installation == "" {
		return fmt.Errorf("%w: installation is empty", ErrMalformed)
	}
	if l.Version == 0 || l.Version > MaxVersion {
		return fmt.Errorf("%w: version %d is not in 1..%d", ErrMalformed, l.Version, MaxVersion)
	}
	t, err := time.Parse(time.RFC3339, l.IssuedAt)
	if err != nil {
		return fmt.Errorf("%w: issued_at: %w", ErrMalformed, err)
	}
	if _, off := t.Zone(); off != 0 || len(l.IssuedAt) == 0 || l.IssuedAt[len(l.IssuedAt)-1] != 'Z' {
		return fmt.Errorf("%w: issued_at %q is not UTC (a trailing Z)", ErrMalformed, l.IssuedAt)
	}
	if len(l.Recipients) == 0 {
		// An empty list would remove every wrap, and with it every key: it is a mistake or an attack, never a change.
		return fmt.Errorf("%w: the list has no recipient", ErrMalformed)
	}
	nodes := map[string]bool{}
	keys := map[string]bool{}
	for i, r := range l.Recipients {
		if r.Node == "" || r.CardSerial == "" || r.Slot == "" || r.PublicKey == "" || r.Fingerprint == "" {
			return fmt.Errorf("%w: recipient %d has an empty field", ErrMalformed, i)
		}
		if nodes[r.Node] {
			return fmt.Errorf("%w: node %q is listed twice", ErrMalformed, r.Node)
		}
		nodes[r.Node] = true
		if keys[r.PublicKey] {
			return fmt.Errorf("%w: the key of node %q is listed twice", ErrMalformed, r.Node)
		}
		keys[r.PublicKey] = true
	}
	return nil
}

// checkRecipients runs, for each recipient, the fingerprint check and then the curve check, so that a list whose fingerprint does not
// match says so before it says anything about the key.
func (l *List) checkRecipients() error {
	for _, r := range l.Recipients {
		der, err := base64.StdEncoding.DecodeString(r.PublicKey)
		if err != nil {
			return fmt.Errorf("%w: recipient %q: public_key is not base64: %w", ErrMalformed, r.Node, err)
		}
		sum := sha256.Sum256(der)
		got, err := hex.DecodeString(r.Fingerprint)
		if err != nil || subtle.ConstantTimeCompare(got, sum[:]) != 1 {
			return fmt.Errorf("%w: recipient %q: listed %q, derived %q", ErrFingerprintMismatch, r.Node, r.Fingerprint, hex.EncodeToString(sum[:]))
		}
		if _, err := parseP384(der, fmt.Sprintf("recipient %q", r.Node)); err != nil {
			return err
		}
	}
	return nil
}
