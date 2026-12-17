package signin

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/atoom/blocks/token"
	tokenv1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
)

// The signing purposes of the token block (decision 0022). Each has its own keys, so the client assertion and the identity header
// never share one (decision 0016). Both are working purposes on wrapped rings (decision 0052), except the client assertion of a site
// that is on an anchor key (AnchorSlot, decision 0052, "A site whose issuer holds the client assertion's key inline").
const (
	// PurposeClientAssertion signs the private_key_jwt client assertion (S3).
	PurposeClientAssertion = "client-assertion"
	// PurposeIdentityHeader signs the identity header of the route mode identity-header.
	PurposeIdentityHeader = "identity-header"
)

// RingPurposes are the purposes with a ring, in the order of /_session/jwks: the client assertion first.
var RingPurposes = []string{PurposeClientAssertion, PurposeIdentityHeader}

// RingPurposesFor are the ring purposes of a site: all of them when people sign in at one of its issuers, and without the client
// assertion's when every issuer is verify-only (decision 0040). A verify-only issuer has no client, so a site of such issuers makes
// no client assertion and has no ring for one. The client assertion's key is one for the site, never one for each issuer, so a
// verify-only issuer beside a login issuer changes nothing here.
func RingPurposesFor(login bool) []string {
	if login {
		return RingPurposes
	}
	return []string{PurposeIdentityHeader}
}

// AnchorSlot is the --key name of the one anchor key of a site's client assertion: client-assertion-a, the name of slot a before
// decision 0052, so that the key a deployment made for it (alias/<prefix>/<site>/client-assertion-a) is the same. It is the
// named exception of decision 0052: a key that never rotates, for a site whose issuer holds the client assertion's key inline (a
// static registration, as sluis v1 does) and cannot follow a key set.
const AnchorSlot = PurposeClientAssertion + "-a"

// AnchorPurpose is the key port's purpose of a site's anchor client-assertion key: client-assertion-<site>-a (decision 0039, D6). The
// key port and KMS refuse a dot, so the site joins the name with a dash. At most 51 characters for a site of 32.
func AnchorPurpose(site string) string { return PurposeClientAssertion + "-" + site + "-a" }

// KeySlots are the anchor keys of the sites as --key names them: for each site, the one slot client-assertion-a with its key port
// purpose. A site that is not on an anchor key declares none (decision 0052: the wrapped rings hold no key of the key port).
func KeySlots(sites ...string) []atoomx.KeySlot {
	var out []atoomx.KeySlot
	for _, site := range sites {
		out = append(out, atoomx.KeySlot{Site: site, Slot: AnchorSlot,
			Declaration: purpose.Declaration{Name: AnchorPurpose(site), Algorithm: purpose.ES256, Operations: []purpose.Operation{purpose.Sign}}})
	}
	return out
}

// Purposes are the key purposes session declares for its anchor keys, each to the driver that holds it.
func Purposes(sites ...string) []purpose.Declaration {
	var out []purpose.Declaration
	for _, k := range KeySlots(sites...) {
		out = append(out, k.Declaration)
	}
	return out
}

// CheckKeyFlags refuses a --key that names a slot session no longer has: the four slots of decisions 0038 and 0050 are retired by
// decision 0052, and a deployment that still passes one must not believe it is honoured.
func CheckKeyFlags(values []string) error {
	for _, v := range values {
		name, _, _ := strings.Cut(v, "=")
		_, name = splitSite(name)
		switch name {
		case AnchorSlot, "wrapping":
			continue
		case PurposeClientAssertion, PurposeIdentityHeader, PurposeClientAssertion + "-b", PurposeIdentityHeader + "-a", PurposeIdentityHeader + "-b":
			return fmt.Errorf("--key %q: the slot %s is retired (decision 0052): the signing keys are wrapped rings under --root-key; "+
				"only %s (the anchor key of a site named by --anchor-client-assertion) and wrapping remain", v, name, AnchorSlot)
		}
	}
	return nil
}

// splitSite splits the SITE/ of a flag's name; the site is empty when there is none.
func splitSite(name string) (site, rest string) {
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[:i], name[i+1:]
	}
	return "", name
}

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

// The figures of the wrapped rings (decision 0052).
const (
	// Interval is the life of one generation, atoom's default: a day.
	Interval = token.DefaultInterval
	// MintAheadMargin is how long before the end of a generation's interval the longest MintAhead stops: atoom needs a MintAhead
	// below the interval, and the next generation is made as early as the API allows, so that a minter that is down for most of a
	// day does not stop the signing. A pair is published for its whole mint-ahead before it signs.
	MintAheadMargin = time.Hour
	// MintAhead is how far ahead `session mint` makes the next generation: just under one interval.
	MintAhead = Interval - MintAheadMargin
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

// FiguresOf are the figures of a ring purpose. Overlap is atoom's default for a wrapped ring, none: it only delays the retirement of
// the earlier generation, which stays published for Retain anyway.
func FiguresOf(purposeName string) Figures {
	switch purposeName {
	case PurposeClientAssertion:
		return Figures{TokenLifetime: 2 * time.Minute, CacheMaxAge: 6 * time.Minute, Lead: 10 * time.Minute, Retain: 10 * time.Minute}
	case PurposeIdentityHeader:
		return Figures{TokenLifetime: 2 * time.Minute, CacheMaxAge: 11 * time.Minute, Lead: 15 * time.Minute, Retain: 10 * time.Minute}
	}
	return Figures{}
}

// WrappedPurposes are the token block's purposes of a site on wrapped rings (decision 0052): the identity header's, and the client
// assertion's when the site has an issuer people sign in at and is not on an anchor key (anchor). Each is a working purpose of
// class working, ES256, one type each, the kid the pair's thumbprint, a daily generation, and the root named by root (the key port's
// ROOT purpose, sealer.RootPurpose), with the site as the scope of the encryption context.
func WrappedPurposes(site, root string, login, anchor bool) []token.Purpose {
	types := map[string]string{PurposeClientAssertion: clientAssertionType, PurposeIdentityHeader: core.IdentityType}
	var out []token.Purpose
	for _, p := range RingPurposesFor(login) {
		if p == PurposeClientAssertion && anchor {
			continue
		}
		f := FiguresOf(p)
		out = append(out, token.Purpose{Name: p, Class: token.ClassWorking, Algorithm: purpose.ES256, Types: []string{types[p]}, Kid: token.KidThumbprint,
			Ring: &token.Ring{Lead: f.Lead, Retain: f.Retain, CacheMaxAge: f.CacheMaxAge, TokenLifetime: f.TokenLifetime, Overlap: f.Overlap,
				Wrapped: &token.Wrapped{Root: root, Scope: site, Interval: Interval, MintAhead: MintAhead}}})
	}
	return out
}

// AnchorPurposes are the token block's purposes of a site that is on an anchor key for its client assertion: the one purpose, class
// anchor, on a ring of the one slot AnchorPurpose(site), which never rotates (decision 0052: a named exception). Empty for a site
// that is not on an anchor key or has no login issuer.
func AnchorPurposes(site string, login, anchor bool) []token.Purpose {
	if !login || !anchor {
		return nil
	}
	f := FiguresOf(PurposeClientAssertion)
	slot := AnchorPurpose(site)
	return []token.Purpose{{Name: PurposeClientAssertion, Class: token.ClassAnchor, Algorithm: purpose.ES256, Types: []string{clientAssertionType},
		Kid: token.KidKeyID, Ring: &token.Ring{Slots: []string{slot}, Current: slot, Lead: f.Lead, Retain: f.Retain, CacheMaxAge: f.CacheMaxAge,
			TokenLifetime: f.TokenLifetime}}}
}

// Signers returns the signer of the client assertion and the signer of the identity header over one token block that holds both
// purposes. A site with an anchor client assertion has two blocks: SignersOf.
func Signers(tokens tokenv1alpha1connect.TokenServiceClient) (client, identity Signer, err error) {
	return SignersOf(tokens, tokens)
}

// SignersOf returns the signer of the client assertion over the client of its token block (the wrapped block, or the anchor block of
// a site that is on an anchor key) and the signer of the identity header over the wrapped block.
func SignersOf(clientAssertion, identityHeader tokenv1alpha1connect.TokenServiceClient) (client, identity Signer, err error) {
	if clientAssertion == nil || identityHeader == nil {
		return Signer{}, Signer{}, errors.New("signin: no token block")
	}
	return Signer{Tokens: clientAssertion, Purpose: PurposeClientAssertion},
		Signer{Tokens: identityHeader, Purpose: PurposeIdentityHeader, Typ: core.IdentityType}, nil
}

// Signer signs JWTs of one purpose through atoom's token block, which signs through the seal block: a wrapped pair opened in its
// memory, or an anchor key that never leaves its driver.
type Signer struct {
	Tokens  tokenv1alpha1connect.TokenServiceClient
	Purpose string
	// Typ is the JWS typ; empty is JWT. The identity header's is core.IdentityType.
	Typ string
	// HostKeys are public keys that the key set publishes beside the ring's: the keys of the slots that decision 0052 retires, for the
	// one release of the switch (--overlap-key). They sign nothing.
	HostKeys []*tokenv1.HostKey
}

func (s Signer) typ() string {
	if s.Typ == "" {
		return clientAssertionType
	}
	return s.Typ
}

// JWK is the public key the ring signs with on this node, as a JSON Web Key.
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
