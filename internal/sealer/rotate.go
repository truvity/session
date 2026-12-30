package sealer

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	sealv1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/common/refusal"
	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"
)

// The rotation of the data keys by an operator (decision 0077): `session data-keys rotate`.

// RotatedPurposes are the purposes whose data keys the command rotates: those that seal. KeptPurposes are the others that have a data
// key without a generation of session's own: the keyed hashes that find a session and its lookups in the store. A new key there would
// give every hash another value, so every session would be lost, and a logout of the issuer would find none. Two are in neither, because
// session names their generation: the pseudonyms (the month of the record) and the proofs of the ring entries (always the same one).
func RotatedPurposes() []string { return purposesOf(seal.UseSeal) }

// KeptPurposes are described at RotatedPurposes.
func KeptPurposes() []string { return purposesOf(seal.UseMac) }

func purposesOf(use seal.Use) []string {
	ps, _ := Purposes() // no token purpose: no error
	var out []string
	for _, p := range ps {
		if p.Use == use && !p.CallerGeneration {
			out = append(out, p.Name)
		}
	}
	return out
}

// RotateRules are the rules of the block that `session data-keys rotate` mounts: Rotate of the sealing purposes in the scope of the one
// site, and nothing else.
func RotateRules(site string) seal.Rules {
	purposes := RotatedPurposes()
	return seal.RulesFunc(func(_ context.Context, r seal.Request) (seal.Decision, error) {
		if r.Op == seal.OpRotate && r.Scope == site && slices.Contains(purposes, r.Purpose) {
			return seal.Decision{}, nil
		}
		return seal.Decision{}, fmt.Errorf("sealer: %s of the purpose %q and the scope %q is not the rotation of %q", r.Op, r.Purpose, r.Scope, site)
	})
}

// Rotator rotates the data keys of one site.
type Rotator struct {
	*bare
	o SiteOptions
}

// Rotation is what a rotation of one purpose did.
type Rotation struct {
	// Generation is the generation that new values are sealed under.
	Generation uint32
	// Finished says that no other generation stands near above it: atoom's block says how near. Above is the highest one that does; 0
	// with Finished false means that the store did not answer after the generation was made.
	Finished bool
	Above    uint32
	// FarAbove is the lowest generation further above, 0 when there is none. It is passed over for new values, what was sealed under
	// it still opens, and it does not change Finished.
	FarAbove uint32
}

// ErrNoDataKey says that a site has no data key of a purpose yet: there is nothing to rotate, and none is made.
var ErrNoDataKey = errors.New("sealer: the site has no data key of the purpose yet")

// OpenRotator mounts the block of a site that rotates and does nothing else.
func OpenRotator(ctx context.Context, o SiteOptions) (*Rotator, error) {
	b, err := openBare(ctx, o, RotateRules(o.Site))
	if err != nil {
		return nil, err
	}
	return &Rotator{bare: b, o: o}, nil
}

// Rotate makes the next generation of the data key of a purpose, or answers ErrNoDataKey.
func (r *Rotator) Rotate(ctx context.Context, purpose string) (Rotation, error) {
	res, err := r.client.Rotate(ctx, connect.NewRequest(&sealv1.RotateRequest{Purpose: purpose, Scope: r.o.Site}))
	if err != nil {
		// The block has one word for a purpose with no data key and for one with no free number: the store says which it is.
		if word, ok := refusal.Reason(err); ok && word == seal.ReasonGeneration {
			has, lookErr := r.hasDataKey(ctx, purpose)
			switch {
			case lookErr != nil:
				return Rotation{}, errors.Join(err, lookErr)
			case !has:
				return Rotation{}, ErrNoDataKey
			}
		}
		return Rotation{}, err
	}
	return Rotation{Generation: res.Msg.GetGeneration(), Finished: res.Msg.GetFinished(), Above: res.Msg.GetAbove(),
		FarAbove: res.Msg.GetFarAbove()}, nil
}

// hasDataKey says whether the store holds a data key of the purpose, in the form that the block uses.
func (r *Rotator) hasDataKey(ctx context.Context, purpose string) (bool, error) {
	kind := "wrap2/"
	switch {
	case r.o.DataKeys == seal.DataKeysUnderRoot:
		kind = "rootkey/"
	case r.o.Wraps == seal.WrapsFirstForm:
		kind = "wrap/"
	}
	prefix := SealPrefix(r.o.Site) + kind + r.o.Site + "/" + purpose + "/"
	res, err := r.o.Items.Query(ctx, connect.NewRequest(&storev1.QueryRequest{Prefix: []byte(prefix), PageSize: 1, Linearizable: true}))
	if err != nil {
		return false, fmt.Errorf("sealer: list %s: %w", prefix, err)
	}
	return len(res.Msg.GetItems()) > 0, nil
}
