package sealer_test

import (
	"context"
	"testing"

	"atoom.id/blocks/seal"
	"atoom.id/blocks/token"

	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
	"github.com/truvity/session/internal/signin"
)

// The blocks' rules admit the calls of the rings in the rings' scopes alone: not in the site's scope, where session's own code
// hashes, and not for another ring.
func TestTheRulesAdmitTheProofsInTheRingsScopesAlone(t *testing.T) {
	ctx := context.Background()
	purposes := sealertest.Purposes("docs", true, false)
	proofs := sealer.ProofScopes(sealertest.RootInstallation, "docs", sealer.WrappedRingPrefix("docs"), purposes)
	if len(proofs) != 2 || proofs[0] == proofs[1] {
		t.Fatalf("scopes %v", proofs)
	}
	for name, r := range map[string]seal.Rules{
		"data":    sealer.Rules("docs", proofs),
		"wrapped": sealer.WrappedRules("docs", proofs, signin.PurposeClientAssertion, signin.PurposeIdentityHeader),
	} {
		d, err := r.Decide(ctx, seal.Request{Op: seal.OpMac, Purpose: token.DefaultEntryPurpose, Scope: proofs[0]})
		if err != nil || !d.MayCreate {
			t.Errorf("%s: %v", name, err)
		}
		for _, bad := range []seal.Request{
			{Op: seal.OpMac, Purpose: token.DefaultEntryPurpose, Scope: "docs"},
			{Op: seal.OpMac, Purpose: token.DefaultEntryPurpose, Scope: "docs.ring-another"},
			{Op: seal.OpSeal, Purpose: token.DefaultEntryPurpose, Scope: proofs[0]},
		} {
			if _, err := r.Decide(ctx, bad); err == nil {
				t.Errorf("%s: admitted %+v", name, bad)
			}
		}
	}
	w := sealer.WrappedRules("docs", proofs, signin.PurposeIdentityHeader)
	if _, err := w.Decide(ctx, seal.Request{Op: seal.OpCheckWrapped, Purpose: signin.PurposeIdentityHeader, Scope: "docs"}); err != nil {
		t.Error(err)
	}
	if _, err := w.Decide(ctx, seal.Request{Op: seal.OpCheckWrapped, Purpose: signin.PurposeIdentityHeader, Scope: "wiki"}); err == nil {
		t.Error("check_wrapped of another site")
	}
	if _, err := sealer.Rules("docs", proofs).Decide(ctx, seal.Request{Op: seal.OpCheckWrapped, Purpose: signin.PurposeIdentityHeader, Scope: "docs"}); err == nil {
		t.Error("the data keys' block admitted check_wrapped")
	}
}
