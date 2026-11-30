package signin

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/atoom/blocks/token"
	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"

	"github.com/truvity/session/core"
)

// The signing purposes of the token block (decision 0022). Each has its own keys, so the client assertion and the identity header
// never share one (decision 0016), and each has a rotation ring (decision 0038, R1 A).
const (
	// PurposeClientAssertion signs the private_key_jwt client assertion (S3).
	PurposeClientAssertion = "client-assertion"
	// PurposeIdentityHeader signs the identity header of the route mode identity-header.
	PurposeIdentityHeader = "identity-header"
)

// RingPurposes are the purposes with a rotation ring, in the order of /_session/jwks: the client assertion first.
var RingPurposes = []string{PurposeClientAssertion, PurposeIdentityHeader}

// The slots of a ring purpose (decision 0038, R2 B): two, <purpose>-a and <purpose>-b, both bound at every start. The key
// port's purposes session declares to the key drivers are the slots, not the purposes: --key names a slot.
const (
	SlotA = "a"
	SlotB = "b"
)

// Slots are the slot letters, in order.
var Slots = []string{SlotA, SlotB}

// Slot is the key port's purpose of one slot of a ring purpose: <purpose>-<letter>.
func Slot(purposeName, letter string) string { return purposeName + "-" + letter }

// clientAssertionType is the JWS typ of the client assertion.
const clientAssertionType = "JWT"

// ClientAssertionLifetime is the life of a client assertion: its exp is iat plus this.
const ClientAssertionLifetime = 60 * time.Second

// JWKSMaxAge is the max-age of /_session/jwks: how long a reader may keep its copy.
const JWKSMaxAge = 300 * time.Second

// The inputs of the ring's figures (decision 0038, R3).
const (
	// ClockSkew is the skew a reader of a token or of the JWKS may have.
	ClockSkew = 60 * time.Second
	// EdgeCopy is a cache in front of the site that honours max-age: the identity header's readers may fetch the JWKS through it.
	EdgeCopy = JWKSMaxAge
)

// Figures are the timings of one ring (decision 0038, R3 and R4): constants of the code, not settings. A change of the JWKS's
// max-age or of a token's lifetime changes them in the same change; a test holds them to their inputs.
type Figures struct {
	TokenLifetime time.Duration
	CacheMaxAge   time.Duration
	Lead          time.Duration
	Retain        time.Duration
	Overlap       time.Duration
}

// FiguresOf are the figures of a ring purpose.
func FiguresOf(purposeName string) Figures {
	switch purposeName {
	case PurposeClientAssertion:
		return Figures{TokenLifetime: 2 * time.Minute, CacheMaxAge: 6 * time.Minute, Lead: 10 * time.Minute, Retain: 10 * time.Minute,
			Overlap: 10 * time.Minute}
	case PurposeIdentityHeader:
		return Figures{TokenLifetime: 2 * time.Minute, CacheMaxAge: 11 * time.Minute, Lead: 15 * time.Minute, Retain: 10 * time.Minute,
			Overlap: 10 * time.Minute}
	}
	return Figures{}
}

// Purposes are the key purposes session declares for its signing keys, each to the driver that holds it: the two slots of each
// ring purpose (decision 0038).
func Purposes() []purpose.Declaration {
	sign := []purpose.Operation{purpose.Sign}
	var out []purpose.Declaration
	for _, p := range RingPurposes {
		for _, l := range Slots {
			out = append(out, purpose.Declaration{Name: Slot(p, l), Algorithm: purpose.ES256, Operations: sign})
		}
	}
	return out
}

// CurrentSlots names the current slot of each ring purpose, by purpose: SlotA or SlotB. A purpose it does not name is on SlotA.
type CurrentSlots map[string]string

// ParseSigningSlots reads the values of --signing-slot, each PURPOSE=a or PURPOSE=b. A purpose without a ring, a purpose named
// twice and a letter that is not a slot are refused.
func ParseSigningSlots(values []string) (CurrentSlots, error) {
	out := CurrentSlots{}
	for _, v := range values {
		name, letter, ok := strings.Cut(v, "=")
		if !ok {
			return nil, fmt.Errorf("--signing-slot %q: want PURPOSE=a or PURPOSE=b", v)
		}
		if !slices.Contains(RingPurposes, name) {
			return nil, fmt.Errorf("--signing-slot %q: %q is not a purpose with a ring (%s)", v, name, strings.Join(RingPurposes, ", "))
		}
		if !slices.Contains(Slots, letter) {
			return nil, fmt.Errorf("--signing-slot %q: the slot is a or b", v)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("--signing-slot %q: the purpose %q is named twice", v, name)
		}
		out[name] = letter
	}
	return out, nil
}

// CheckKeyFlags refuses a --key that names a ring purpose instead of one of its slots (decision 0038: --key names slots, a
// breaking change of the start-up flags), with a message that names the slots.
func CheckKeyFlags(values []string) error {
	for _, v := range values {
		name, _, _ := strings.Cut(v, "=")
		if slices.Contains(RingPurposes, name) {
			return fmt.Errorf("--key %q: %s has a rotation ring and its keys are in slots: name %s and %s (decision 0038); "+
				"the existing key of %s is the slot %s", v, name, Slot(name, SlotA), Slot(name, SlotB), name, Slot(name, SlotA))
		}
	}
	return nil
}

// TokenPurposes are the same purposes declared to atoom's token block (decisions 0022 and 0038): ES256, one type each, the kid
// the key port's key_id (decisions 0016 and 0019), and a ring of two slots with the current slot of current, the figures of
// FiguresOf, Bootstrap 0, AtOnce and Confirm off.
func TokenPurposes(current CurrentSlots) []token.Purpose {
	types := map[string]string{PurposeClientAssertion: clientAssertionType, PurposeIdentityHeader: core.IdentityType}
	out := make([]token.Purpose, 0, len(RingPurposes))
	for _, p := range RingPurposes {
		letter := current[p]
		if letter == "" {
			letter = SlotA
		}
		f := FiguresOf(p)
		out = append(out, token.Purpose{Name: p, Algorithm: purpose.ES256, Types: []string{types[p]}, Kid: token.KidKeyID,
			Ring: &token.Ring{
				Slots: []string{Slot(p, SlotA), Slot(p, SlotB)}, Current: Slot(p, letter),
				Lead: f.Lead, Retain: f.Retain, CacheMaxAge: f.CacheMaxAge, TokenLifetime: f.TokenLifetime,
				Bootstrap: 0, Overlap: f.Overlap, AtOnce: false, Confirm: false,
			}})
	}
	return out
}

// Signers returns the signer of the client assertion and the signer of the identity header over the token block. The block has
// read the keys of every slot at its start (sealer.Open), so a key the deployment has not made has already failed it.
func Signers(tokens tokenv1alpha1connect.TokenServiceClient) (client, identity Signer, err error) {
	if tokens == nil {
		return Signer{}, Signer{}, errors.New("signin: no token block")
	}
	return Signer{Tokens: tokens, Purpose: PurposeClientAssertion},
		Signer{Tokens: tokens, Purpose: PurposeIdentityHeader, Typ: core.IdentityType}, nil
}

// Signer signs JWTs of one purpose through atoom's token block, which signs through the seal block and the key port. The key
// never leaves its driver.
type Signer struct {
	Tokens  tokenv1alpha1connect.TokenServiceClient
	Purpose string
	// Typ is the JWS typ; empty is JWT. The identity header's is core.IdentityType.
	Typ string
}

func (s Signer) typ() string {
	if s.Typ == "" {
		return clientAssertionType
	}
	return s.Typ
}

// JWK is the public key the ring signs with on this node, as a JSON Web Key, with the key port's key id as kid.
func (s Signer) JWK(ctx context.Context) (jose.JSONWebKey, error) {
	res, err := s.Tokens.Ring(ctx, connect.NewRequest(&tokenv1.RingRequest{Purposes: []string{s.Purpose}}))
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	rings := res.Msg.GetRings()
	if len(rings) != 1 || rings[0].GetSigningKid() == "" {
		return jose.JSONWebKey{}, fmt.Errorf("signin: the ring of %s has no key this node signs with", s.Purpose)
	}
	for _, k := range rings[0].GetKeys() {
		if k.GetKid() != rings[0].GetSigningKid() {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(k.GetSpkiDer())
		if err != nil {
			return jose.JSONWebKey{}, err
		}
		return jose.JSONWebKey{Key: pub, KeyID: k.GetKid(), Algorithm: k.GetAlgorithm(), Use: "sig"}, nil
	}
	return jose.JSONWebKey{}, fmt.Errorf("signin: the ring of %s does not hold the key it signs with", s.Purpose)
}

// Sign makes a compact JWS of the claims, of the signer's typ: the header alg, kid and typ, the payload the claims as JSON with
// their names in order.
func (s Signer) Sign(ctx context.Context, claims map[string]any) (string, error) {
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	res, err := s.Tokens.Sign(ctx, connect.NewRequest(&tokenv1.SignRequest{Purpose: s.Purpose, Typ: s.typ(), ClaimsJson: c}))
	if err != nil {
		return "", err
	}
	return res.Msg.GetToken(), nil
}

// ClientAssertion is a private_key_jwt assertion (RFC 7523): issuer and subject the client, audience the issuer's identifier
// (FAPI 2.0; Keycloak accepts it, the reference stand's finding), a new jti for every request, so an assertion is never presented
// twice (the stand's finding at logout), and a life of 60 seconds.
func (s Signer) ClientAssertion(ctx context.Context, clientID, audience string, now time.Time) (string, error) {
	return s.Sign(ctx, map[string]any{
		"iss": clientID, "sub": clientID, "aud": audience, "jti": core.NewID(),
		"iat": now.Unix(), "exp": now.Add(ClientAssertionLifetime).Unix(),
	})
}
