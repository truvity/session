package signin

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	"github.com/truvity/session/internal/atoomx"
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

// RingPurposesFor are the ring purposes of a site: all of them when people sign in at one of its issuers, and without the client
// assertion's when every issuer is verify-only (decision 0040). A verify-only issuer has no client, so a site of such issuers makes
// no client assertion and has no ring for one. The client assertion's key is one for the site, never one for each issuer, so a
// verify-only issuer beside a login issuer changes nothing here. A site declares only the key slots of the purposes it uses
// (KeySlotsFor), so a verify-only site has no client-assertion slot and no key for one.
func RingPurposesFor(login bool) []string {
	if login {
		return RingPurposes
	}
	return []string{PurposeIdentityHeader}
}

// The slots of a ring purpose (decision 0038, R2 B): two, a and b, both bound at every start. The key port's purposes session
// declares to the key drivers are the slots of each site, not the purposes: <purpose>-<site>-a (decision 0039, D6). --key names a
// slot, <purpose>-a, with or without the site it is of.
const (
	SlotA = "a"
	SlotB = "b"
)

// Slots are the slot letters, in order.
var Slots = []string{SlotA, SlotB}

// SlotName is the name of a slot in --key and --signing-slot, without a site: <purpose>-<letter>.
func SlotName(purposeName, letter string) string { return purposeName + "-" + letter }

// Slot is the key port's purpose of one slot of a ring purpose at a site: <purpose>-<site>-<letter> (decision 0039, D6). The key
// port and KMS refuse a dot, so the site joins the name with a dash; the slot letter is the last character, so a name cannot
// belong to two sites. At most 51 characters for a site of 32.
func Slot(purposeName, site, letter string) string { return purposeName + "-" + site + "-" + letter }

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
// ring purpose of each site (decisions 0038 and 0039).
func Purposes(sites ...string) []purpose.Declaration {
	var out []purpose.Declaration
	for _, k := range KeySlots(sites...) {
		out = append(out, k.Declaration)
	}
	return out
}

// KeySlots are the signing keys of the sites as --key names them: each slot of each site, with its key port purpose, as for sites
// that all have a login issuer. An installation declares KeySlotsFor, which leaves out what a site does not use.
func KeySlots(sites ...string) []atoomx.KeySlot {
	var out []atoomx.KeySlot
	for _, site := range sites {
		out = append(out, siteKeySlots(site, true)...)
	}
	return out
}

// KeySlotsFor are the signing keys of the sites as --key names them, each site's by the purposes it uses (RingPurposesFor): the
// identity header's two slots always, and the client assertion's two only when the site has an issuer people sign in at. The map
// is the sites, each with whether it has a login issuer (site.File.HasLoginIssuer). The sites come in the order of their names.
func KeySlotsFor(sites map[string]bool) []atoomx.KeySlot {
	var out []atoomx.KeySlot
	for _, site := range slices.Sorted(maps.Keys(sites)) {
		out = append(out, siteKeySlots(site, sites[site])...)
	}
	return out
}

func siteKeySlots(site string, login bool) []atoomx.KeySlot {
	sign := []purpose.Operation{purpose.Sign}
	var out []atoomx.KeySlot
	for _, p := range RingPurposesFor(login) {
		for _, l := range Slots {
			out = append(out, atoomx.KeySlot{Site: site, Slot: SlotName(p, l),
				Declaration: purpose.Declaration{Name: Slot(p, site, l), Algorithm: purpose.ES256, Operations: sign}})
		}
	}
	return out
}

// UsedKeyFlags drops from the values of --key those that name a signing slot no site declares, which are for a purpose no site
// uses: an installation whose issuers are all verify-only has no client assertion, and a deployment that still passes
// `--key client-assertion-a=awskms` keeps starting. It returns the values to read and the values it dropped. A value with SITE/
// that names a ring purpose's slot the served site does not declare is refused: the site has no such purpose, and that is a
// mistake, not a leftover.
func UsedKeyFlags(values []string, slots []atoomx.KeySlot) (used, dropped []string, err error) {
	declared, served := map[string]bool{}, map[string]bool{}
	for _, k := range slots {
		declared[k.Site+"/"+k.Slot] = true
		declared[k.Slot] = true
		served[k.Site] = true
	}
	var signing []string
	for _, p := range RingPurposes {
		for _, l := range Slots {
			signing = append(signing, SlotName(p, l))
		}
	}
	for _, v := range values {
		name, _, _ := strings.Cut(v, "=")
		site, slot := splitSite(name)
		switch {
		case !slices.Contains(signing, slot) || declared[name]:
			used = append(used, v)
		case site == "":
			dropped = append(dropped, v)
		case served[site]:
			return nil, nil, fmt.Errorf("--key %q: the site %q declares no %s: its issuers are all verify-only (login: false), so it "+
				"has no client assertion and no such key", v, site, slot)
		default:
			used = append(used, v)
		}
	}
	return used, dropped, nil
}

// CurrentSlots names the current slot of each ring purpose, by purpose: SlotA or SlotB. A purpose it does not name is on SlotA.
type CurrentSlots map[string]string

// ParseSigningSlots reads the values of --signing-slot, each [SITE/]PURPOSE=a or [SITE/]PURPOSE=b (decision 0039, D5), for the
// sites given: a value without SITE/ is the current slot of that purpose at every site, one with it at that site only, and the
// site's own wins. It returns the current slots of each site. A purpose without a ring, a site that is not served, a purpose named
// twice for the same site and a letter that is not a slot are refused.
func ParseSigningSlots(values []string, sites []string) (map[string]CurrentSlots, error) {
	general := CurrentSlots{}
	special := map[string]CurrentSlots{}
	seen := map[string]bool{}
	for _, v := range values {
		name, letter, ok := strings.Cut(v, "=")
		if !ok {
			return nil, fmt.Errorf("--signing-slot %q: want [SITE/]PURPOSE=a or [SITE/]PURPOSE=b", v)
		}
		site, name := splitSite(name)
		if site != "" && !slices.Contains(sites, site) {
			return nil, fmt.Errorf("--signing-slot %q: %q is not a site this installation serves (%s)", v, site, strings.Join(sites, ", "))
		}
		if !slices.Contains(RingPurposes, name) {
			return nil, fmt.Errorf("--signing-slot %q: %q is not a purpose with a ring (%s)", v, name, strings.Join(RingPurposes, ", "))
		}
		if !slices.Contains(Slots, letter) {
			return nil, fmt.Errorf("--signing-slot %q: the slot is a or b", v)
		}
		if seen[site+"/"+name] {
			return nil, fmt.Errorf("--signing-slot %q: the purpose %q is named twice", v, name)
		}
		seen[site+"/"+name] = true
		if site == "" {
			general[name] = letter
			continue
		}
		if special[site] == nil {
			special[site] = CurrentSlots{}
		}
		special[site][name] = letter
	}
	out := map[string]CurrentSlots{}
	for _, site := range sites {
		cur := CurrentSlots{}
		for k, v := range general {
			cur[k] = v
		}
		for k, v := range special[site] {
			cur[k] = v
		}
		out[site] = cur
	}
	return out, nil
}

// splitSite splits the SITE/ of a flag's name; the site is empty when there is none.
func splitSite(name string) (site, rest string) {
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[:i], name[i+1:]
	}
	return "", name
}

// CheckKeyFlags refuses a --key that names a ring purpose instead of one of its slots (decision 0038: --key names slots, a
// breaking change of the start-up flags), with a message that names the slots.
func CheckKeyFlags(values []string) error {
	for _, v := range values {
		name, _, _ := strings.Cut(v, "=")
		_, name = splitSite(name)
		if slices.Contains(RingPurposes, name) {
			return fmt.Errorf("--key %q: %s has a rotation ring and its keys are in slots: name %s and %s (decision 0038); "+
				"the existing key of %s is the slot %s", v, name, SlotName(name, SlotA), SlotName(name, SlotB), name, SlotName(name, SlotA))
		}
	}
	return nil
}

// TokenPurposes are the same purposes declared to the token block of a site (decisions 0022, 0038 and 0039): ES256, one type each,
// the kid the key port's key_id (decisions 0016 and 0019), and a ring of the site's two slots with the current slot of current, the
// figures of FiguresOf, Bootstrap 0, AtOnce and Confirm off. The purposes keep their names in every site's block, so the JWKS and
// the typ of each token are the same as with one site.
func TokenPurposes(site string, current CurrentSlots) []token.Purpose {
	return TokenPurposesFor(site, current, true)
}

// TokenPurposesFor are the token block's purposes of a site by RingPurposesFor: the identity header's alone when every issuer is
// verify-only. `session ring` and the key set read the block's purposes, so a verify-only site lists no client-assertion ring.
func TokenPurposesFor(site string, current CurrentSlots, login bool) []token.Purpose {
	types := map[string]string{PurposeClientAssertion: clientAssertionType, PurposeIdentityHeader: core.IdentityType}
	ring := RingPurposesFor(login)
	out := make([]token.Purpose, 0, len(ring))
	for _, p := range ring {
		letter := current[p]
		if letter == "" {
			letter = SlotA
		}
		f := FiguresOf(p)
		out = append(out, token.Purpose{Name: p, Algorithm: purpose.ES256, Types: []string{types[p]}, Kid: token.KidKeyID,
			Ring: &token.Ring{
				Slots: []string{Slot(p, site, SlotA), Slot(p, site, SlotB)}, Current: Slot(p, site, letter),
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
