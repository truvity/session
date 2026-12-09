package recipients

import "errors"

// The refusals of Verify. Each is returned wrapped with the detail (a node's name, a version), so test with errors.Is. None of them
// carries key material.
var (
	// ErrMalformed says the document does not parse, is not canonicalisable, has an unknown or missing field, or breaks a rule of the
	// shape (no recipient, a node twice, a version out of range, issued_at not UTC).
	ErrMalformed = errors.New("recipients: the list is malformed")
	// ErrUnknownSigner says the signature names a signer that is not one of the pinned operator keys.
	ErrUnknownSigner = errors.New("recipients: the signer is not pinned")
	// ErrBadSignature says the signature does not verify, or is not a DER ECDSA signature.
	ErrBadSignature = errors.New("recipients: the signature does not verify")
	// ErrWrongInstallation says the list is for another installation.
	ErrWrongInstallation = errors.New("recipients: the list is for another installation")
	// ErrFingerprintMismatch says a recipient's fingerprint is not the SHA-256 of its public key.
	ErrFingerprintMismatch = errors.New("recipients: a fingerprint does not match its key")
	// ErrNotP384 says a key is not an ECDSA/ECDH key on P-384 (a pinned operator key or a recipient's key).
	ErrNotP384 = errors.New("recipients: a key is not on P-384")
	// ErrVersionRollback says the list's version is lower than the last accepted one (record 0046, decision 3).
	ErrVersionRollback = errors.New("recipients: the version is lower than the last accepted one")
	// ErrSameVersionOtherBytes says the version is the last accepted one and the canonical bytes are not.
	ErrSameVersionOtherBytes = errors.New("recipients: the same version with other bytes")
	// ErrNoPinnedKey says the verifier has no pinned operator key; a configuration without one is an error.
	ErrNoPinnedKey = errors.New("recipients: no pinned operator key")
)
