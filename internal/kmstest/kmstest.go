// Package kmstest is a test double of AWS KMS for atoom's key/awskms driver: the part of the KMS API the driver calls
// (awskms.API), in this process, with real P-256 keys behind it. atoom's own fake KMS is internal to its driver module, so session
// keeps this small one. No AWS account and no network are used: session's tests never call AWS (the real-AWS check is step 5 of
// the plan).
//
// It holds keys that the test makes (the deployment's keys, under an alias or by ARN), answers DescribeKey, GetPublicKey and Sign
// as KMS does for an ECC_NIST_P256 SIGN_VERIFY key, and DeriveSharedSecret for an ECC_NIST_P384 KEY_AGREEMENT key (the seal
// block's wrapping key), counts the Sign and DeriveSharedSecret calls, records every DescribeKey, GetPublicKey, Sign and
// DeriveSharedSecret call by the key id or alias it names (Calls), and refuses CreateKey: session never makes its keys.
//
// It also plays the installation's root of decision 0052: a symmetric key (AddRootKey) that makes asymmetric pairs without plaintext
// (GenerateDataKeyPairWithoutPlaintext), wraps and unwraps them (Encrypt, Decrypt, GenerateDataKey) with the encryption context bound
// to the blob, as KMS does, and records every such call with its operation, key, context and request id (RootCalls). Each call has
// a request id, which GenerateDataKeyPairWithoutPlaintext answers in the result metadata, where the SDK puts it; Fail makes the next
// calls of an operation fail, the failure carrying the request id too.
package kmstest

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/truvity/atoom/key/awskms"
)

// arnPrefix is the ARN prefix of the double's keys: the account of the AWS documentation's examples, never a real one.
const arnPrefix = "arn:aws:kms:eu-west-1:111122223333:key/"

// KMS is the double. Its zero value is not usable; call New.
type KMS struct {
	mu      sync.Mutex
	keys    map[string]*Key   // by ARN
	aliases map[string]string // alias name to ARN
	n       int
	calls   map[string]map[string]int // operation to the key id or alias named in the call, to the count
	root    []RootCall
	// failures are the failures Fail set, by root operation; requests counts the request ids given.
	failures map[string]*failure
	requests int

	// Signs counts the Sign calls that reached the double; Derives the DeriveSharedSecret calls.
	Signs, Derives atomic.Int64
	// Down makes every call fail as an unreachable KMS would (a throttling answer, which the driver maps to unavailable).
	Down atomic.Bool
}

// The operations Calls tells apart.
const (
	OpDescribeKey        = "DescribeKey"
	OpGetPublicKey       = "GetPublicKey"
	OpSign               = "Sign"
	OpDeriveSharedSecret = "DeriveSharedSecret"
)

// Key is one KMS key of the double.
type Key struct {
	ARN     string
	Spec    types.KeySpec
	Usage   types.KeyUsageType
	State   types.KeyState
	private *ecdsa.PrivateKey
	sym     []byte // a root key's key material (AddRootKey)
}

var _ awskms.API = (*KMS)(nil)

// New returns an empty double.
func New() *KMS {
	return &KMS{keys: map[string]*Key{}, aliases: map[string]string{}, calls: map[string]map[string]int{}}
}

// AddKey makes an enabled ECC_NIST_P256 signing key, as the deployment would, and names it by alias when alias is not empty
// ("alias/..."). It returns the key's ARN.
func (k *KMS) AddKey(alias string) string {
	return k.add(alias, types.KeySpecEccNistP256, types.KeyUsageTypeSignVerify, elliptic.P256())
}

// AddAgreementKey makes an enabled ECC_NIST_P384 KEY_AGREEMENT key: the seal block's wrapping key, as the deployment would.
func (k *KMS) AddAgreementKey(alias string) string {
	return k.add(alias, types.KeySpecEccNistP384, types.KeyUsageTypeKeyAgreement, elliptic.P384())
}

// AddKeyP384 makes an ECC_NIST_P384 signing key: a key of another spec than session's purposes, which the driver refuses.
func (k *KMS) AddKeyP384(alias string) string {
	return k.add(alias, types.KeySpecEccNistP384, types.KeyUsageTypeSignVerify, elliptic.P384())
}

func (k *KMS) add(alias string, spec types.KeySpec, usage types.KeyUsageType, curve elliptic.Curve) string {
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.n++
	arn := fmt.Sprintf("%s%08d-0000-4000-8000-000000000000", arnPrefix, k.n)
	k.keys[arn] = &Key{ARN: arn, Spec: spec, Usage: usage, State: types.KeyStateEnabled, private: priv}
	if alias != "" {
		k.aliases[alias] = arn
	}
	return arn
}

// Disable puts a key in the state Disabled.
func (k *KMS) Disable(arn string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys[arn].State = types.KeyStateDisabled
}

// record counts a call of the operation under the key id, ARN or alias the call names, found or not.
func (k *KMS) record(op string, ref *string) {
	id := "<nil>"
	if ref != nil {
		id = *ref
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.calls[op] == nil {
		k.calls[op] = map[string]int{}
	}
	k.calls[op][id]++
}

// Calls answers how many times the operation (one of the Op constants) was called, by the key id, ARN or alias each call named,
// including the calls that found no key. The map is a copy.
func (k *KMS) Calls(op string) map[string]int {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make(map[string]int, len(k.calls[op]))
	for id, n := range k.calls[op] {
		out[id] = n
	}
	return out
}

func (k *KMS) find(ref *string) (*Key, error) {
	if k.Down.Load() {
		return nil, &types.KMSInternalException{Message: new("the double is down")}
	}
	if ref == nil {
		return nil, &types.NotFoundException{Message: new("no key id")}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	id := *ref
	if strings.HasPrefix(id, "alias/") {
		id = k.aliases[id]
	} else if !strings.HasPrefix(id, "arn:") {
		id = arnPrefix + id
	}
	key, ok := k.keys[id]
	if !ok {
		return nil, &types.NotFoundException{Message: new("no such key")}
	}
	return key, nil
}

// DescribeKey answers the metadata of a key found by alias, ARN or key ID.
func (k *KMS) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	k.record(OpDescribeKey, in.KeyId)
	key, err := k.find(in.KeyId)
	if err != nil {
		return nil, err
	}
	created := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	return &kms.DescribeKeyOutput{KeyMetadata: &types.KeyMetadata{
		Arn: new(key.ARN), KeyId: new(strings.TrimPrefix(key.ARN, arnPrefix)), KeySpec: key.Spec, KeyUsage: key.Usage,
		KeyState: key.State, Origin: types.OriginTypeAwsKms, CreationDate: &created,
	}}, nil
}

// GetPublicKey answers the SubjectPublicKeyInfo of a key.
func (k *KMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	k.record(OpGetPublicKey, in.KeyId)
	key, err := k.find(in.KeyId)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.private.PublicKey)
	if err != nil {
		return nil, err
	}
	return &kms.GetPublicKeyOutput{KeyId: new(key.ARN), PublicKey: der, KeySpec: key.Spec, KeyUsage: key.Usage}, nil
}

// Sign signs a digest (MessageType DIGEST) with ECDSA_SHA_256 and answers the DER signature, as KMS does.
func (k *KMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	k.Signs.Add(1)
	k.record(OpSign, in.KeyId)
	key, err := k.find(in.KeyId)
	if err != nil {
		return nil, err
	}
	if key.State != types.KeyStateEnabled {
		return nil, &types.DisabledException{Message: new("disabled")}
	}
	if in.MessageType != types.MessageTypeDigest || in.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha256 || len(in.Message) != 32 ||
		key.Spec != types.KeySpecEccNistP256 || key.Usage != types.KeyUsageTypeSignVerify {
		return nil, &types.InvalidKeyUsageException{Message: new("not an ES256 digest")}
	}
	sig, err := ecdsa.SignASN1(rand.Reader, key.private, in.Message)
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{KeyId: new(key.ARN), Signature: sig, SigningAlgorithm: in.SigningAlgorithm}, nil
}

var errNotMade = errors.New("kmstest: session never makes or deletes its keys")

// CreateKey is refused: session runs the driver with CreateKeys off.
func (k *KMS) CreateKey(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	return nil, errNotMade
}

// CreateAlias is refused, as CreateKey.
func (k *KMS) CreateAlias(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
	return nil, errNotMade
}

// ScheduleKeyDeletion is refused, as CreateKey.
func (k *KMS) ScheduleKeyDeletion(context.Context, *kms.ScheduleKeyDeletionInput, ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	return nil, errNotMade
}

// The symmetric root layer of the double (atoom's root layer, records 0048 and 0050): a root key is a SYMMETRIC_DEFAULT
// ENCRYPT_DECRYPT key (AddRootKey) whose AES-256-GCM blobs name the key and bind the encryption context as associated data, so a blob
// opens only under the context it was made with, as under KMS. Every call that carries a context is recorded (RootCalls).

// RootCall is one call of the root layer that reached the double: the operation (Encrypt, Decrypt, GenerateDataKey or
// GenerateDataKeyPairWithoutPlaintext), the key it named and the encryption context it carried, as KMS saw them.
type RootCall struct {
	Op      string
	Key     string
	Context map[string]string
	// RequestID is the request id the double gave the call, as KMS gives one to each (CloudTrail's requestID): "kmstest-req-N".
	RequestID string
}

// RequestError is an error of a call that carries the request id of KMS's answer, as the AWS SDK's response errors do
// (ServiceRequestID): the error a call fails with, when Fail makes it fail, is wrapped in one.
type RequestError struct {
	ID  string
	Err error
}

func (e *RequestError) Error() string { return e.Err.Error() }

// Unwrap is the error the call failed with.
func (e *RequestError) Unwrap() error { return e.Err }

// ServiceRequestID is the request id of the failed call.
func (e *RequestError) ServiceRequestID() string { return e.ID }

// Fail makes the next n calls of the root operation op (one of the Op constants of the root layer) fail with err, after they are
// recorded (RootCalls), and the calls after them go on as before. Fail(op, 0, nil) takes the failure away.
func (k *KMS) Fail(op string, n int, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.failures == nil {
		k.failures = map[string]*failure{}
	}
	k.failures[op] = &failure{left: n, err: err}
}

type failure struct {
	left int
	err  error
}

// The root operations of RootCall.
const (
	OpEncrypt                             = "Encrypt"
	OpDecrypt                             = "Decrypt"
	OpGenerateDataKey                     = "GenerateDataKey"
	OpGenerateDataKeyPairWithoutPlaintext = "GenerateDataKeyPairWithoutPlaintext"
)

// AddRootKey makes an enabled SYMMETRIC_DEFAULT ENCRYPT_DECRYPT key, as the deployment would, named by alias when it is not empty.
func (k *KMS) AddRootKey(alias string) string {
	sym := make([]byte, 32)
	if _, err := rand.Read(sym); err != nil {
		panic(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.n++
	arn := fmt.Sprintf("%s%08d-0000-4000-8000-000000000000", arnPrefix, k.n)
	k.keys[arn] = &Key{ARN: arn, Spec: types.KeySpecSymmetricDefault, Usage: types.KeyUsageTypeEncryptDecrypt, State: types.KeyStateEnabled, sym: sym}
	if alias != "" {
		k.aliases[alias] = arn
	}
	return arn
}

// RootCalls are the calls of the root layer so far, in order, each with the context it carried. The slice is a copy.
func (k *KMS) RootCalls() []RootCall {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]RootCall, len(k.root))
	copy(out, k.root)
	return out
}

// rootKey is the start of every call of the root layer: it records the call, gives it a request id and answers the key, or the error
// the call fails with. The request id is answered with the error too: a failed call has one in KMS.
func (k *KMS) rootKey(op string, ref *string, ctx map[string]string) (*Key, string, error) {
	k.record(op, ref)
	key, err := k.find(ref)
	if err != nil {
		return nil, "", err
	}
	c := make(map[string]string, len(ctx))
	for n, v := range ctx {
		c[n] = v
	}
	k.mu.Lock()
	k.requests++
	id := fmt.Sprintf("kmstest-req-%d", k.requests)
	k.root = append(k.root, RootCall{Op: op, Key: *ref, Context: c, RequestID: id})
	var injected error
	if f := k.failures[op]; f != nil && f.left > 0 {
		f.left--
		injected = &RequestError{ID: id, Err: f.err}
	}
	k.mu.Unlock()
	if injected != nil {
		return nil, id, injected
	}
	if key.State != types.KeyStateEnabled {
		return nil, id, &types.DisabledException{Message: new("disabled")}
	}
	if key.Usage != types.KeyUsageTypeEncryptDecrypt || len(key.sym) == 0 {
		return nil, id, &types.InvalidKeyUsageException{Message: new("not a symmetric key")}
	}
	return key, id, nil
}

// context is the encryption context as one byte string: the names sorted, each name and value with its length in front.
func canonical(ctx map[string]string) []byte {
	names := make([]string, 0, len(ctx))
	for n := range ctx {
		names = append(names, n)
	}
	slices.Sort(names)
	var out []byte
	for _, n := range names {
		for _, s := range []string{n, ctx[n]} {
			out = binary.BigEndian.AppendUint32(out, uint32(len(s))) //nolint:gosec // a test double's context value
			out = append(out, s...)
		}
	}
	return out
}

func (k *Key) gcm() cipher.AEAD {
	block, err := aes.NewCipher(k.sym)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

// seal makes the blob of a plaintext: the key's ARN length and ARN in the clear, the nonce and the ciphertext with the context bound.
func (k *Key) seal(plaintext []byte, ctx map[string]string) ([]byte, error) {
	aead := k.gcm()
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	blob := append([]byte{byte(len(k.ARN))}, k.ARN...) //nolint:gosec // G115: the double's ARNs are well under 256 bytes
	blob = append(blob, nonce...)
	return aead.Seal(blob, nonce, plaintext, canonical(ctx)), nil
}

// open reads a blob under a context and the key the request names: a blob of another key is IncorrectKey, one that does not open under
// the context (or is not one) is InvalidCiphertext, as under KMS.
func (k *KMS) open(key *Key, blob []byte, ctx map[string]string) ([]byte, error) {
	bad := &types.InvalidCiphertextException{Message: new("the ciphertext is not valid for this key and context")}
	if len(blob) < 1 || len(blob) < 1+int(blob[0]) {
		return nil, bad
	}
	if arn := string(blob[1 : 1+int(blob[0])]); arn != key.ARN {
		return nil, &types.IncorrectKeyException{Message: new("the key cannot decrypt the ciphertext")}
	}
	aead := key.gcm()
	rest := blob[1+int(blob[0]):]
	if len(rest) < aead.NonceSize() {
		return nil, bad
	}
	pt, err := aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], canonical(ctx))
	if err != nil {
		return nil, bad
	}
	return pt, nil
}

// Encrypt encrypts key material under a root key and a context.
func (k *KMS) Encrypt(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	key, _, err := k.rootKey(OpEncrypt, in.KeyId, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	blob, err := key.seal(in.Plaintext, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	return &kms.EncryptOutput{KeyId: new(key.ARN), CiphertextBlob: blob}, nil
}

// Decrypt opens a blob under a root key and the context it was made with.
func (k *KMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	key, _, err := k.rootKey(OpDecrypt, in.KeyId, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	pt, err := k.open(key, in.CiphertextBlob, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	return &kms.DecryptOutput{KeyId: new(key.ARN), Plaintext: pt}, nil
}

// GenerateDataKey makes an AES-256 data key under a root key and a context: the plaintext and its blob.
func (k *KMS) GenerateDataKey(_ context.Context, in *kms.GenerateDataKeyInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	key, _, err := k.rootKey(OpGenerateDataKey, in.KeyId, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	pt := make([]byte, 32)
	if _, err := rand.Read(pt); err != nil {
		return nil, err
	}
	blob, err := key.seal(pt, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	return &kms.GenerateDataKeyOutput{KeyId: new(key.ARN), Plaintext: pt, CiphertextBlob: blob}, nil
}

// GenerateDataKeyPairWithoutPlaintext makes a P-256 or P-384 key pair under a root key and a context: the public key as
// SubjectPublicKeyInfo, and the private key as a blob that Decrypt opens to PKCS#8 DER. The plaintext private key is never answered.
func (k *KMS) GenerateDataKeyPairWithoutPlaintext(_ context.Context, in *kms.GenerateDataKeyPairWithoutPlaintextInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyPairWithoutPlaintextOutput, error) {
	key, id, err := k.rootKey(OpGenerateDataKeyPairWithoutPlaintext, in.KeyId, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	var curve elliptic.Curve
	switch in.KeyPairSpec {
	case types.DataKeyPairSpecEccNistP256:
		curve = elliptic.P256()
	case types.DataKeyPairSpecEccNistP384:
		curve = elliptic.P384()
	default:
		return nil, &types.InvalidKeyUsageException{Message: new("the double makes P-256 and P-384 pairs")}
	}
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	blob, err := key.seal(pkcs8, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	out := &kms.GenerateDataKeyPairWithoutPlaintextOutput{KeyId: new(key.ARN), KeyPairSpec: in.KeyPairSpec, PublicKey: pub, PrivateKeyCiphertextBlob: blob}
	// The request id is in the result metadata, where the SDK puts it (aws/middleware.GetRequestIDMetadata reads it).
	awsmiddleware.SetRequestIDMetadata(&out.ResultMetadata, id)
	return out, nil
}

// DeriveSharedSecret answers the raw ECDH secret (the x coordinate) of a KEY_AGREEMENT key with the peer's SubjectPublicKeyInfo,
// as KMS does for the algorithm ECDH.
func (k *KMS) DeriveSharedSecret(_ context.Context, in *kms.DeriveSharedSecretInput, _ ...func(*kms.Options)) (*kms.DeriveSharedSecretOutput, error) {
	k.Derives.Add(1)
	k.record(OpDeriveSharedSecret, in.KeyId)
	key, err := k.find(in.KeyId)
	if err != nil {
		return nil, err
	}
	if key.State != types.KeyStateEnabled {
		return nil, &types.DisabledException{Message: new("disabled")}
	}
	if key.Usage != types.KeyUsageTypeKeyAgreement || in.KeyAgreementAlgorithm != types.KeyAgreementAlgorithmSpecEcdh {
		return nil, &types.InvalidKeyUsageException{Message: new("not a key-agreement key")}
	}
	pub, err := x509.ParsePKIXPublicKey(in.PublicKey)
	if err != nil {
		return nil, &types.InvalidKeyUsageException{Message: new("not a public key")}
	}
	peer, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, &types.InvalidKeyUsageException{Message: new("not an EC key")}
	}
	pe, err := peer.ECDH()
	if err != nil {
		return nil, &types.InvalidKeyUsageException{Message: new("not a P-384 point")}
	}
	priv, err := key.private.ECDH()
	if err != nil {
		return nil, err
	}
	secret, err := priv.ECDH(pe)
	if err != nil {
		return nil, &types.InvalidKeyUsageException{Message: new("another curve")}
	}
	return &kms.DeriveSharedSecretOutput{KeyId: new(key.ARN), SharedSecret: secret, KeyAgreementAlgorithm: in.KeyAgreementAlgorithm}, nil
}
