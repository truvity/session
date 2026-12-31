// Package sealer runs atoom's seal block (blocks/seal) for session (decision 0006): data keys per purpose and site, wrapped
// through the key port by the wrapping key (ECDH-P384) and kept in the store port, values sealed and opened under them, and keyed
// hashes. An installation has one seal block per site, all over its one wrapping key (decision 0039, D6): the site is the seal
// scope of every call and the start of every key the block writes, so one site's data keys never open another site's records. The block is mounted in process and called through its generated client, as every port is; Sealer is
// core.Sealer over that client.
//
// Over the same seal block it runs atoom's token block (blocks/token) when the host names token purposes (Options.Tokens): the
// compact JWS of session's client assertion and identity header, signed by the seal block's Sign, and the key set of their keys
// (decision 0022). Each token purpose has a rotation ring (decision 0038): its keys are in the seal block's signing purposes of
// its slots, and the ring is an item of session's store under <site>/token-ring/, for the node session/<site>.
//
// session declares its purposes to the block (Purposes) and hands it its rules (Rules): session's own code is the block's one
// caller, and it may seal, open and hash under its own purposes in the site's scope and no other (the audit emitter's pseudonyms
// among the hashes, decision 0023), sign and read the public key under its token purposes, hash the proofs of its token rings in
// the scopes of those rings (decision 0068), and nothing else.
//
// The above is the mode `wrapped`. In the mode `under-root` (seal.DataKeysUnderRoot, decision 0073) each data key is one blob under
// the data root, data-root-<installation>: there is no wrapping key, and every context names the installation of the root's
// encryption context.
package sealer

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	sealv1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"atoom.id/blocks/token"
	"atoom.id/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"atoom.id/common/call"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
)

// WrappingSlot is the name --key gives the wrapping key (atoom's default purpose name): the same in every installation.
const WrappingSlot = seal.DefaultWrappingPurpose

// WrappingPurpose is the key port's purpose of the wrapping key (ECDH-P384) of an installation: wrapping-<installation>
// (decision 0044). A key driver holds the purposes its host declared and scopes nothing by caller, so the plain name `wrapping`
// would be one key for two installations, or for session and another client of the driver. The KMS alias is unchanged,
// alias/<prefix>/<installation>/wrapping, and so is the slot --key names.
func WrappingPurpose(installation string) string { return WrappingSlot + "-" + installation }

// PseudonymPurpose is the keyed-hash purpose of the pseudonyms of the security-audit records (decision 0023): truvity/audit's
// name, whose generation is the caller's, the epoch YYYYMM of the record (audit record 0011, "Pseudonyms").
const PseudonymPurpose = "pseudonym"

// Purposes is session's declaration to the block: its sealing and keyed-hash purposes, then a signing purpose for each token
// purpose (token.SealPurposes). A seal purpose's code is in every envelope it seals, so a code is never given to another purpose.
func Purposes(tokens ...token.Purpose) ([]seal.Purpose, error) {
	out := []seal.Purpose{
		{Name: core.PurposeSessionRecord, Use: seal.UseSeal, Code: 1},
		{Name: core.PurposeSignInRecord, Use: seal.UseSeal, Code: 2},
		{Name: core.PurposeExchanged, Use: seal.UseSeal, Code: 3},
		{Name: core.PurposeSessionKey, Use: seal.UseMac},
		{Name: core.PurposeLookupKey, Use: seal.UseMac},
		{Name: PseudonymPurpose, Use: seal.UseMac, CallerGeneration: true},
	}
	if len(tokens) == 0 {
		return out, nil
	}
	signing, err := token.SealPurposes(tokens)
	if err != nil {
		return nil, err
	}
	return append(out, signing...), nil
}

// KeyPurposes is the block's declaration to the key driver that holds the wrapping key of the installation. The token purposes'
// keys are declared to their own drivers by the host (internal/signin.Purposes).
func KeyPurposes(installation string) []purpose.Declaration {
	ps, _ := Purposes() // no token purpose: no error
	return seal.KeyPurposes(WrappingPurpose(installation), ps)
}

// KeySlots are the block's keys as --key names them: the wrapping key of the installation, which has no site. Its slot is
// `wrapping` whatever the installation, and its purpose in the key port is WrappingPurpose(installation).
func KeySlots(installation string) []atoomx.KeySlot {
	var out []atoomx.KeySlot
	for _, d := range KeyPurposes(installation) {
		out = append(out, atoomx.KeySlot{Declaration: d, Slot: WrappingSlot})
	}
	return out
}

// DataRootPurpose is the key port's purpose of the root of the data keys (algorithm ROOT) under the root: data-root-<installation>.
// It takes the driver and key of RootPurpose(installation).
func DataRootPurpose(installation string) string { return "data-root-" + installation }

// KeyPurposesFor is the block's own declaration to a key driver in the mode: KeyPurposes (wrapped), or the data root with data_key
// and decrypt (under the root).
func KeyPurposesFor(mode seal.DataKeys, installation string) []purpose.Declaration {
	if mode != seal.DataKeysUnderRoot {
		return KeyPurposes(installation)
	}
	ps, _ := Purposes() // no token purpose: no error
	return seal.KeyPurposesUnderRoot(DataRootPurpose(installation), RootPurpose(installation), ps)
}

// KeySlotsFor is KeySlots in the mode. Under the root it is the data root alone, which takes the driver and key of the root: the
// root must have a choice (RootPurpose) when the keys are opened.
func KeySlotsFor(mode seal.DataKeys, installation string) []atoomx.KeySlot {
	if mode != seal.DataKeysUnderRoot {
		return KeySlots(installation)
	}
	var out []atoomx.KeySlot
	for _, d := range KeyPurposesFor(mode, installation) {
		out = append(out, atoomx.KeySlot{Declaration: d, Slot: RootSlot, SameAs: RootPurpose(installation)})
	}
	return out
}

// setDataKeys sets where the data keys of a seal block lie, and the options that belong to that place alone. installation is the
// local name; wraps is used by the mode wrapped only.
func setDataKeys(o *seal.Options, mode seal.DataKeys, installation string, wraps seal.WrapForm) {
	o.DataKeys = mode
	if mode == seal.DataKeysUnderRoot {
		o.DataRootPurpose = DataRootPurpose(installation)
		return
	}
	o.WrappingPurpose, o.Wraps = WrappingPurpose(installation), wraps
}

// contextInstallation is the installation that a site's data block names: session/<installation> when the data keys are wrapped,
// and the installation of the root's encryption context, verbatim, when they are under the root.
func contextInstallation(mode seal.DataKeys, installation, root string) (string, error) {
	if mode != seal.DataKeysUnderRoot {
		return installation, nil
	}
	if root == "" {
		return "", errors.New("sealer: data keys under the root need the installation of the root's encryption context")
	}
	return root, nil
}

// ProofScopes are the seal scopes in which the token block asks for the proofs of the rings of the purposes (atoom's
// token.Options.ProofScope), one for each purpose with a ring. installation, entryScope and ringPrefix are what the token block
// is given.
func ProofScopes(installation, entryScope, ringPrefix string, purposes []token.Purpose) []string {
	o := token.Options{Installation: installation, EntryScope: entryScope, RingPrefix: ringPrefix, Purposes: purposes}
	var out []string
	for _, p := range purposes {
		if p.Ring != nil {
			out = append(out, o.ProofScope(p.Name))
		}
	}
	return out
}

// Rules are session's rules for the block of one site: Seal, Open and Mac in the scope of the site and in no other, making a
// missing data key on first need; Mac of the proofs of the rings in the rings' own scopes (ProofScopes) and in no other; Sign and
// PublicKey under the signing purposes named (the slots of the token purposes' rings), which only the token block calls and which
// take no scope. Rotate, Erase, Rewrap and MarkCompromised are not the server's, and are refused on its client: `session site erase`
// calls Erase through EraseRules (decision 0039, D6), and `session data-keys rotate` calls Rotate through RotateRules (decision 0077).
func Rules(site string, proofScopes []string, signing ...string) seal.Rules {
	return seal.RulesFunc(func(_ context.Context, r seal.Request) (seal.Decision, error) {
		if r.Op == seal.OpMac && r.Purpose == token.DefaultEntryPurpose {
			if slices.Contains(proofScopes, r.Scope) {
				return seal.Decision{MayCreate: true}, nil
			}
			return seal.Decision{}, fmt.Errorf("sealer: the scope %q is not a ring's of the site", r.Scope)
		}
		switch r.Op {
		case seal.OpSeal, seal.OpOpen, seal.OpMac:
			if r.Scope != site {
				return seal.Decision{}, fmt.Errorf("sealer: the scope %q is not the site's", r.Scope)
			}
		}
		switch r.Op {
		case seal.OpSeal, seal.OpMac:
			return seal.Decision{MayCreate: true}, nil
		case seal.OpOpen:
			return seal.Decision{}, nil
		case seal.OpSign, seal.OpPublicKey:
			if slices.Contains(signing, r.Purpose) {
				return seal.Decision{}, nil
			}
		}
		return seal.Decision{}, fmt.Errorf("sealer: %s is not session's", r.Op)
	})
}

// EraseRules are the rules of the block `session site erase` mounts (decision 0039, D6 and D9): Erase of the one site's scope, and
// nothing else. The block of a running site never allows Erase (Rules): only the offboarding command, which runs after the site is
// no longer served, mounts this one.
func EraseRules(site string) seal.Rules {
	return seal.RulesFunc(func(_ context.Context, r seal.Request) (seal.Decision, error) {
		if r.Op == seal.OpErase && r.Scope == site {
			return seal.Decision{}, nil
		}
		return seal.Decision{}, fmt.Errorf("sealer: %s of the scope %q is not the offboarding of %q", r.Op, r.Scope, site)
	})
}

// SiteOptions are what Erase and OpenRotator need: the key client that holds the installation's wrapping key, the store of the seal
// block's wraps, the installation's name as the sites' blocks were made with it, and the site.
type SiteOptions struct {
	Keys         keyv1alpha1connect.KeyStoreServiceClient
	Items        storev1alpha1connect.ItemServiceClient
	Installation string
	Site         string
	// Wraps is the form of wrap the sites' blocks use (atoom's seal.Options.Wraps); required when the data keys are wrapped, and
	// not used under the root. Erase deletes both forms.
	Wraps seal.WrapForm
	// DataKeys and RootInstallation are as in Options.
	DataKeys         seal.DataKeys
	RootInstallation string
	// SealObserve and Clock are as in Options.
	SealObserve func(context.Context, seal.Event)
	Clock       func() time.Time
}

// bare is a site's seal block with session's own purposes and no token block: what a command mounts for one operation, which its
// rules name.
type bare struct {
	client sealv1alpha1connect.SealServiceClient
	stop   func()
}

func openBare(ctx context.Context, o SiteOptions, rules seal.Rules) (*bare, error) {
	if !core.ValidSiteName(o.Site) {
		return nil, fmt.Errorf("sealer: %q is not a site name", o.Site)
	}
	purposes, err := Purposes()
	if err != nil {
		return nil, err
	}
	installation, err := contextInstallation(o.DataKeys, o.Installation, o.RootInstallation)
	if err != nil {
		return nil, err
	}
	so := seal.Options{Keys: o.Keys, Items: o.Items, Purposes: purposes, Rules: rules, Installation: installation,
		KeyPrefix: SealPrefix(o.Site), Observe: o.SealObserve, Now: o.Clock}
	setDataKeys(&so, o.DataKeys, strings.TrimPrefix(o.Installation, InstallationPrefix), o.Wraps)
	b, err := seal.New(ctx, so)
	if err != nil {
		return nil, err
	}
	path, h := b.Handler()
	hc, stop := atoomx.Mount(path, h)
	return &bare{client: sealv1alpha1connect.NewSealServiceClient(hc, "http://seal", call.ClientOptions()...),
		stop: func() { stop(); b.Close() }}, nil
}

// Stop unmounts the block and wipes its cache.
func (b *bare) Stop() { b.stop() }

// Erase deletes every wrap of the site's seal scope, every purpose, generation and recipient (the seal block's Erase): what the site
// sealed, its sessions, sign-in transactions and cached tokens, no longer opens with what the store holds: a copy made before still has the wrapped data keys. It returns
// the number of wraps deleted. Another instance that still serves the site stops opening within the cache's life (15 minutes), which
// is why the site must not be served any more; the command that calls it refuses a site that is.
func Erase(ctx context.Context, o SiteOptions) (int, error) {
	b, err := openBare(ctx, o, EraseRules(o.Site))
	if err != nil {
		return 0, err
	}
	defer b.Stop()
	res, err := b.client.Erase(ctx, connect.NewRequest(&sealv1.EraseRequest{Scope: o.Site}))
	if err != nil {
		return 0, err
	}
	return int(res.Msg.GetWraps()), nil
}

// SealPrefix is the start of every item the seal block of a site writes: <site>/seal/ (decision 0039, D6).
func SealPrefix(site string) string { return site + "/" + "seal/" }

// HoldsOnlyFirstFormData says whether the site's block has data keys under wraps of the first form (<site>/seal/wrap/) and none
// under proven wraps (<site>/seal/wrap2/): the data of an earlier release, or of the first stage of the move (decision 0068).
func HoldsOnlyFirstFormData(ctx context.Context, items storev1alpha1connect.ItemServiceClient, site string) (bool, error) {
	has := func(prefix string) (bool, error) {
		res, err := items.Query(ctx, connect.NewRequest(&storev1.QueryRequest{Prefix: []byte(prefix), PageSize: 1, Linearizable: true}))
		if err != nil {
			return false, fmt.Errorf("sealer: list %s: %w", prefix, err)
		}
		return len(res.Msg.GetItems()) > 0, nil
	}
	old, err := has(SealPrefix(site) + "wrap/")
	if err != nil || !old {
		return false, err
	}
	moved, err := has(SealPrefix(site) + "wrap2/")
	return !moved, err
}

// RingPrefix is the prefix of a site's rings in session's store: <site>/token-ring/ (decisions 0038 and 0039).
func RingPrefix(site string) string { return site + "/" + token.DefaultRingPrefix }

// InstallationPrefix starts the name of an installation in the seal block's key derivation: Options.Installation is
// InstallationPrefix + <installation>.
const InstallationPrefix = "session/"

// Node is the token block's node of a site: session/<site>. The replicas of an installation share a site's keys, so they are one
// node (decision 0038); a site's node does not depend on its installation, so a promotion keeps it (decision 0039, D9).
func Node(site string) string { return "session/" + site }

// Options are what Open needs.
type Options struct {
	// Keys is the client of the key drivers that hold the wrapping key, or under the root the data root, started with KeyPurposesFor
	// among its purposes, and the keys of the token purposes: one client, a key/route in front of the drivers when the purposes are
	// on more than one (atoomx.KeySet.Route).
	Keys keyv1alpha1connect.KeyStoreServiceClient
	// Items is the client of the store where the wraps are kept, under the prefix <site>/seal/, and the token purposes' rings,
	// under <site>/token-ring/: session's own store.
	Items storev1alpha1connect.ItemServiceClient
	// Installation names the installation in every wrap's key derivation: session/<installation>, the same for every site of the
	// installation (decision 0039, D6). The wrapping key's purpose is WrappingPurpose(<installation>).
	Installation string
	// Site is the site this block is for: the scope of every call, and the start of every key the block writes. Required, and a
	// valid site name (core.ValidSiteName).
	Site string
	// Tokens are the token block's purposes (internal/signin.TokenPurposes). None runs no token block.
	Tokens []token.Purpose
	// Observe receives the token block's facts, the changes of its rings among them (decision 0038, audit action signing-key). It
	// is called on the path of a signature, so it must not wait. Nil observes nothing.
	Observe func(context.Context, token.Event)
	// Clock is the time of the seal and token blocks; nil is time.Now. On AWS Lambda it is the wall clock alone (decision 0075).
	Clock func() time.Time
	// Wraps is the form of wrap the seal block writes and uses (--wraps); required when the data keys are wrapped, and not used
	// under the root.
	Wraps seal.WrapForm
	// DataKeys says where the data keys lie: seal.DataKeysWrapped (`wrapped`, the zero value) or seal.DataKeysUnderRoot
	// (`under-root`, decision 0073).
	DataKeys seal.DataKeys
	// RootInstallation is the installation of the root's encryption context (--root-installation). Under the root it is required,
	// and the blocks name it in place of Installation, which then only gives the local name of the data root. Not used otherwise.
	RootInstallation string
	// Entries says which entries of the rings the token block accepts (--entries); required with token purposes.
	Entries token.Entries
	// Revoked are kids that are always refused (--revoked-kid).
	Revoked []string
	// SealObserve receives the seal block's facts; nil observes nothing.
	SealObserve func(context.Context, seal.Event)
}

// Block is the mounted seal block and the core.Sealer over its client, and, with token purposes, the client of the token block
// mounted over it.
type Block struct {
	*Sealer
	// Tokens is the client of the token block; nil without token purposes.
	Tokens tokenv1alpha1connect.TokenServiceClient
	block  *seal.Block
	stops  []func()
}

// Open makes the seal block (it ensures the wrapping key and the key of every signing purpose at once, so a missing or wrong key
// fails the start; under the root there is no wrapping key, and the data root is first called for the first data key) and mounts it; then, with token purposes, makes the token block over its client (it reads the public key of
// every token purpose at once) and mounts that.
func Open(ctx context.Context, o Options) (*Block, error) {
	if !core.ValidSiteName(o.Site) {
		return nil, fmt.Errorf("sealer: %q is not a site name", o.Site)
	}
	purposes, err := Purposes(o.Tokens...)
	if err != nil {
		return nil, err
	}
	// The token purposes' signing purposes: the slots of their rings, or their own names (token.SealPurposes).
	sp, err := token.SealPurposes(o.Tokens)
	if err != nil {
		return nil, err
	}
	signing := make([]string, 0, len(sp))
	for _, p := range sp {
		if p.Use == seal.UseSign {
			signing = append(signing, p.Name)
		}
	}
	installation, err := contextInstallation(o.DataKeys, o.Installation, o.RootInstallation)
	if err != nil {
		return nil, err
	}
	proofs := ProofScopes(installation, o.Site, RingPrefix(o.Site), o.Tokens)
	keys := &keyCalls{KeyStoreServiceClient: o.Keys}
	so := seal.Options{Keys: keys, Items: o.Items, Purposes: purposes, Rules: Rules(o.Site, proofs, signing...), Installation: installation,
		KeyPrefix: SealPrefix(o.Site), Now: o.Clock, Observe: o.SealObserve}
	setDataKeys(&so, o.DataKeys, strings.TrimPrefix(o.Installation, InstallationPrefix), o.Wraps)
	b, err := seal.New(ctx, so)
	if err != nil {
		return nil, err
	}
	path, h := b.Handler()
	hc, stop := atoomx.Mount(path, h)
	out := &Block{Sealer: &Sealer{C: sealv1alpha1connect.NewSealServiceClient(hc, "http://seal", call.ClientOptions()...), Scope: o.Site, keys: keys}, block: b,
		stops: []func(){func() { stop(); b.Close() }}}
	if len(o.Tokens) == 0 {
		return out, nil
	}
	// The token block's rules allow every call: its one caller is session's own code in this process, and the block refuses a
	// type that is not its purpose's by itself. The seal block's rules above are what bound its signatures to the token purposes.
	// The rings are items of session's own store, under <site>/token-ring/, and this instance is the node session/<site>: every
	// replica of a site shares its keys, so the replicas are one node (decision 0038).
	tb, err := token.New(ctx, token.Options{Seal: out.C, Purposes: o.Tokens, Rules: token.AllowAll(), Items: o.Items,
		RingPrefix: RingPrefix(o.Site), Node: Node(o.Site), Observe: o.Observe, Clock: o.Clock,
		Installation: installation, EntryScope: o.Site, Entries: o.Entries, Revoked: o.Revoked})
	if err != nil {
		out.Stop()
		return nil, err
	}
	tpath, th := tb.Handler()
	thc, tstop := atoomx.Mount(tpath, th)
	out.stops = append(out.stops, tstop)
	out.Tokens = tokenv1alpha1connect.NewTokenServiceClient(thc, "http://token", call.ClientOptions()...)
	return out, nil
}

// Stop unmounts the blocks, the token block first, and wipes the seal block's cache.
func (b *Block) Stop() {
	for _, s := range slices.Backward(b.stops) {
		s()
	}
}

// Sealer is core.Sealer over a client of the seal block. The address of a value is one part: the store key it is kept under. A
// keyed hash is labelled with its purpose. Every call is in the scope of the site (decision 0039, D6): the data keys of a site are
// its own, so a record of one site never opens at another.
type Sealer struct {
	C sealv1alpha1connect.SealServiceClient
	// Scope is the seal scope of every call: the site's name.
	Scope string
	// keys watches the block's calls of the key port (keystore.go); nil marks only what the block's own refusal says.
	keys *keyCalls
}

var errAddress = errors.New("sealer: an address that is not UTF-8")

func address(aad []byte) ([]string, error) {
	if !utf8.Valid(aad) {
		return nil, errAddress
	}
	return []string{string(aad)}, nil
}

// Seal seals plaintext under the purpose, bound to aad.
func (s *Sealer) Seal(ctx context.Context, p string, aad, plaintext []byte) ([]byte, error) {
	a, err := address(aad)
	if err != nil {
		return nil, err
	}
	before := s.failedSoFar()
	res, err := s.C.Seal(ctx, connect.NewRequest(&sealv1.SealRequest{Purpose: p, Scope: s.Scope, Address: a, Plaintext: plaintext}))
	if err != nil {
		return nil, s.told(ctx, before, err)
	}
	return res.Msg.GetEnvelope(), nil
}

// Open opens a value sealed under the purpose and the same aad.
func (s *Sealer) Open(ctx context.Context, p string, aad, sealed []byte) ([]byte, error) {
	a, err := address(aad)
	if err != nil {
		return nil, err
	}
	before := s.failedSoFar()
	res, err := s.C.Open(ctx, connect.NewRequest(&sealv1.OpenRequest{Items: []*sealv1.OpenItem{{Purpose: p, Scope: s.Scope, Address: a, Envelope: sealed}}}))
	if err != nil {
		return nil, s.told(ctx, before, err)
	}
	if pts := res.Msg.GetPlaintexts(); len(pts) == 1 {
		return pts[0], nil
	}
	return nil, errors.New("sealer: the block answered an open of one item with another count")
}

// Pseudonym is the keyed hash of a pseudonym's input under the data key of the epoch (generation) of the purpose pseudonym, with the
// audit emitter's domain label bound in: HMAC-SHA384, 48 bytes. The site's scope: the same person has another pseudonym at another
// site of the installation (decision 0039, D10).
func (s *Sealer) Pseudonym(ctx context.Context, label string, input []byte, generation uint32) ([]byte, error) {
	before := s.failedSoFar()
	res, err := s.C.Mac(ctx, connect.NewRequest(&sealv1.MacRequest{Purpose: PseudonymPurpose, Scope: s.Scope, Label: label, Input: input, Generation: generation}))
	if err != nil {
		return nil, s.told(ctx, before, err)
	}
	return res.Msg.GetMac(), nil
}

// Mac is the keyed hash of data under the purpose: HMAC-SHA384, 48 bytes.
func (s *Sealer) Mac(ctx context.Context, p string, data []byte) ([]byte, error) {
	before := s.failedSoFar()
	res, err := s.C.Mac(ctx, connect.NewRequest(&sealv1.MacRequest{Purpose: p, Scope: s.Scope, Label: p, Input: data}))
	if err != nil {
		return nil, s.told(ctx, before, err)
	}
	return res.Msg.GetMac(), nil
}

var _ core.Sealer = (*Sealer)(nil)
