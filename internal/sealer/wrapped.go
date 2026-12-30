package sealer

// The wrapped signing rings of decision 0052: the token block's wrapped-pair rings, minted by `session mint` and signed by `session
// serve`. Two blocks are mounted for a site, each with the one caller it has:
//
//   - The seal block of the site's data keys (Open) seals, opens and hashes, and refuses sign_wrapped and revoke_wrapped like every
//     operation that is not its own: no call of session's code through its client can sign with a wrapped pair.
//   - The seal block of the wrapped pairs (OpenWrapped) holds the installation of the root's encryption context, verbatim, and the
//     rules of WrappedRules: sign_wrapped, revoke_wrapped and check_wrapped for the site's scope and the ring purposes, and mac of the
//     rings' proofs, nothing else. Its client is given to the token server mounted over it and to no other code, so the token server
//     is its only caller (atoom's record 0050, decision 0068).
//
// The two are separate because the installation of a seal block is part of every data key's wrap, which existing sessions depend on,
// and the installation of the root's encryption context is the platform's string, used as it is (decision 0052).

import (
	"context"
	"fmt"
	"slices"
	"time"

	"atoom.id/blocks/seal"
	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"atoom.id/blocks/token"
	"atoom.id/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"atoom.id/common/call"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/internal/atoomx"
)

// RootSlot is the name --root-key gives the installation's root: the same in every installation.
const RootSlot = "root"

// RootPurpose is the key port's purpose of the installation's root key (algorithm ROOT): root-<installation>, where installation is
// the local name (--installation), like WrappingPurpose. A key driver holds the purposes its host declared and scopes nothing by
// caller. The KMS alias is alias/<prefix>/<installation>/root.
func RootPurpose(installation string) string { return RootSlot + "-" + installation }

// RootDeclaration is the declaration of the root to the key driver of one process, by the operation that process may do with it
// (record 0049): `session mint` declares purpose.Encrypt, which is what GenerateDataKeyPairWithoutPlaintext needs, and `session
// serve` declares purpose.Decrypt, which is what the seal block's SignWrapped needs. Never both.
func RootDeclaration(installation string, op purpose.Operation) purpose.Declaration {
	return purpose.Declaration{Name: RootPurpose(installation), Algorithm: purpose.ROOT, Operations: []purpose.Operation{op}}
}

// RootKeySlot is the root as --root-key names it: the slot `root`, with no site.
func RootKeySlot(installation string, op purpose.Operation) atoomx.KeySlot {
	return atoomx.KeySlot{Declaration: RootDeclaration(installation, op), Slot: RootSlot}
}

// WrappedSealPrefix is the start of every item the seal block of the wrapped pairs writes: <site>/seal-wrapped/, the wraps of the
// data keys of its rings' proofs.
func WrappedSealPrefix(site string) string { return site + "/seal-wrapped/" }

// WrappedRingPrefix is the prefix of a site's wrapped rings in session's store: <site>/token-ring-wrapped/. It is not the slot rings'
// prefix (RingPrefix): atoom refuses a wrapped ring whose item still holds a slot key, so the wrapped rings start empty beside the
// old items (decision 0052).
func WrappedRingPrefix(site string) string { return site + "/token-ring-wrapped/" }

// WrappedRules are the rules of the seal block of a site's wrapped pairs: sign_wrapped, revoke_wrapped and check_wrapped, for the
// site's scope and the named ring purposes, and mac of the rings' proofs in the rings' own scopes (ProofScopes), and nothing else.
// A holder of a blob who could call the block would sign around the token block, its ring, its revocations and its rules (atoom's
// record 0050): the block's client goes to the token server alone.
func WrappedRules(site string, proofScopes []string, purposes ...string) seal.Rules {
	return seal.RulesFunc(func(_ context.Context, r seal.Request) (seal.Decision, error) {
		switch r.Op {
		case seal.OpMac:
			if r.Purpose == token.DefaultEntryPurpose && slices.Contains(proofScopes, r.Scope) {
				return seal.Decision{MayCreate: true}, nil
			}
			return seal.Decision{}, fmt.Errorf("sealer: mac of %q in the scope %q is not the proof of a ring of the site", r.Purpose, r.Scope)
		case seal.OpSignWrapped, seal.OpRevokeWrapped, seal.OpCheckWrapped:
			if r.Scope != site {
				return seal.Decision{}, fmt.Errorf("sealer: the scope %q is not the site's", r.Scope)
			}
			if !slices.Contains(purposes, r.Purpose) {
				return seal.Decision{}, fmt.Errorf("sealer: %s is not a wrapped purpose of the site", r.Op)
			}
			return seal.Decision{}, nil
		}
		return seal.Decision{}, fmt.Errorf("sealer: %s is not the wrapped pairs' block's", r.Op)
	})
}

// WrappedOptions are what OpenWrapped needs.
type WrappedOptions struct {
	// Keys is the client of the key drivers that hold the installation's wrapping key and the root, the root declared with decrypt
	// only (RootDeclaration).
	Keys keyv1alpha1connect.KeyStoreServiceClient
	// Items is the client of the store where the rings are kept, under WrappedRingPrefix(Site).
	Items storev1alpha1connect.ItemServiceClient
	// Site is the site: the scope of the encryption context, and the seal scope of the block's calls. A valid site name.
	Site string
	// LocalInstallation is the installation's local name (--installation): it names the wrapping purpose and the root purpose.
	LocalInstallation string
	// Installation is the installation of the root's encryption context, as the operator gave it, used verbatim (--root-installation).
	Installation string
	// Purposes are the site's wrapped token purposes (signin.WrappedPurposes).
	Purposes []token.Purpose
	// Observe receives the token block's facts, the changes of its rings among them.
	Observe func(context.Context, token.Event)
	// Clock is the time of both blocks; nil is time.Now. For tests.
	Clock func() time.Time
	// Entries says which entries of the rings the token server accepts (--entries); required.
	Entries token.Entries
	// Revoked are kids that are always refused (--revoked-kid).
	Revoked []string
	// SealObserve receives the seal block's facts; nil observes nothing.
	SealObserve func(context.Context, seal.Event)
	// DataKeys says where the data keys of the rings' proofs lie (Options.DataKeys). Under the root, Keys holds the data root in
	// place of the wrapping key.
	DataKeys seal.DataKeys
}

// Wrapped is the token server over the wrapped rings of a site, and the seal block under it.
type Wrapped struct {
	// Tokens is the client of the token server (atoom's RoleServer): the signer and the key set of the wrapped purposes.
	Tokens tokenv1alpha1connect.TokenServiceClient
	// Seal is the client of the seal block of the wrapped pairs. It is for the token server; it is exposed for the tests that show no
	// other call is admitted, and no code of session's uses it.
	Seal  sealv1alpha1connect.SealServiceClient
	stops []func()
}

// OpenWrapped mounts the seal block of the wrapped pairs and the token server over it. The seal block is started with the
// installation of the root's encryption context and the root declared with decrypt only (it refuses a root it could encrypt under);
// the token server (atoom's RoleServer) holds no root and makes no pair.
func OpenWrapped(ctx context.Context, o WrappedOptions) (*Wrapped, error) {
	sp, err := token.SealPurposes(o.Purposes)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(o.Purposes))
	for _, p := range o.Purposes {
		names = append(names, p.Name)
	}
	proofs := ProofScopes(o.Installation, o.Site, WrappedRingPrefix(o.Site), o.Purposes)
	// Always proven wraps, whatever --wraps says: this block's only data keys are those of the rings' proofs, which are new with
	// atoom 0.38.0, so there is nothing to move, and a proof made before the switch stays valid after it (decision 0068).
	so := seal.Options{Keys: o.Keys, Items: o.Items, Purposes: sp, Rules: WrappedRules(o.Site, proofs, names...),
		Installation: o.Installation, RootPurpose: RootPurpose(o.LocalInstallation),
		KeyPrefix: WrappedSealPrefix(o.Site), Now: o.Clock, Observe: o.SealObserve}
	setDataKeys(&so, o.DataKeys, o.LocalInstallation, seal.WrapsProven)
	b, err := seal.New(ctx, so)
	if err != nil {
		return nil, err
	}
	path, h := b.Handler()
	hc, stop := atoomx.Mount(path, h)
	w := &Wrapped{Seal: sealv1alpha1connect.NewSealServiceClient(hc, "http://seal", call.ClientOptions()...),
		stops: []func(){func() { stop(); b.Close() }}}
	tb, err := token.New(ctx, token.Options{Role: token.RoleServer, Installation: o.Installation, Seal: w.Seal, Purposes: o.Purposes,
		Rules: token.AllowAll(), Items: o.Items, RingPrefix: WrappedRingPrefix(o.Site), Node: Node(o.Site), Observe: o.Observe, Clock: o.Clock,
		EntryScope: o.Site, Entries: o.Entries, Revoked: o.Revoked})
	if err != nil {
		w.Stop()
		return nil, err
	}
	tpath, th := tb.Handler()
	thc, tstop := atoomx.Mount(tpath, th)
	w.stops = append(w.stops, tstop)
	w.Tokens = tokenv1alpha1connect.NewTokenServiceClient(thc, "http://token", call.ClientOptions()...)
	return w, nil
}

// Stop unmounts the token server and the seal block, and wipes the opened pairs.
func (w *Wrapped) Stop() {
	for _, s := range slices.Backward(w.stops) {
		s()
	}
	w.stops = nil
}

// MinterOptions are what OpenMinter needs.
type MinterOptions struct {
	// Keys is the client of the key driver that holds the root, declared with encrypt only (RootDeclaration): the minter makes pairs
	// and never opens one.
	Keys keyv1alpha1connect.KeyStoreServiceClient
	// Items is the client of the store where the rings are kept, under WrappedRingPrefix(Site).
	Items storev1alpha1connect.ItemServiceClient
	// Site, Installation and Purposes are as for WrappedOptions.
	Site         string
	Installation string
	Purposes     []token.Purpose
	Observe      func(context.Context, token.Event)
	Clock        func() time.Time
	// Entries and Revoked are as for WrappedOptions.
	Entries token.Entries
	Revoked []string
}

// Minter is the token block of the minter (atoom's RoleMinter) over the wrapped rings of a site.
type Minter struct {
	Tokens tokenv1alpha1connect.TokenServiceClient
	stop   func()
}

// OpenMinter mounts the token block of the minter. It makes the generations that are missing at its start (atoom's token.New does);
// Reconcile makes them again, so a loop or a scheduler keeps them ahead.
func OpenMinter(ctx context.Context, o MinterOptions) (*Minter, error) {
	tb, err := token.New(ctx, token.Options{Role: token.RoleMinter, Installation: o.Installation, Keys: o.Keys, Purposes: o.Purposes,
		Rules: token.AllowAll(), Items: o.Items, RingPrefix: WrappedRingPrefix(o.Site), Node: Node(o.Site), Observe: o.Observe, Clock: o.Clock,
		EntryScope: o.Site, Entries: o.Entries, Revoked: o.Revoked})
	if err != nil {
		return nil, err
	}
	path, h := tb.Handler()
	hc, stop := atoomx.Mount(path, h)
	return &Minter{Tokens: tokenv1alpha1connect.NewTokenServiceClient(hc, "http://token", call.ClientOptions()...), stop: stop}, nil
}

// Stop unmounts the token block.
func (m *Minter) Stop() {
	if m.stop != nil {
		m.stop()
		m.stop = nil
	}
}
