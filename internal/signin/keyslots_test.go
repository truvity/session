package signin_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/signin"
)

func slotNamesOf(slots []atoomx.KeySlot) string {
	var n []string
	for _, k := range slots {
		n = append(n, k.Declaration.Name)
	}
	return strings.Join(n, " ")
}

// Decision 0052: the wrapped rings hold no key of the key port. The one signing key a site declares is the anchor client-assertion
// key, named by --anchor-client-assertion, one slot a site, in the order the sites are given.
func TestKeySlotsAreTheAnchorKeysOfTheSitesNamed(t *testing.T) {
	if got := slotNamesOf(signin.KeySlots("docs", "wiki")); got != "client-assertion-docs-a client-assertion-wiki-a" {
		t.Fatalf("slots %q", got)
	}
	if got := slotNamesOf(signin.KeySlots()); got != "" {
		t.Fatalf("no site, slots %q", got)
	}
	for _, k := range signin.KeySlots("docs") {
		if k.Slot != signin.AnchorSlot || k.Site != "docs" {
			t.Errorf("slot %+v", k)
		}
	}
	if got := signin.AnchorPurpose("docs"); got != "client-assertion-docs-a" {
		t.Fatalf("anchor purpose %q", got)
	}
}

// The slots decisions 0038 and 0050 named are retired by decision 0052: a deployment that still passes one is refused, in words that
// say what replaces it; the anchor key, the wrapping key and a value of another kind pass.
func TestACheckRefusesTheRetiredSlots(t *testing.T) {
	for _, v := range []string{"client-assertion-b=awskms", "identity-header-a=awskms", "identity-header-b=none", "docs/identity-header-a=awskms",
		"client-assertion=awskms", "identity-header=software"} {
		err := signin.CheckKeyFlags([]string{v})
		if err == nil || !strings.Contains(err.Error(), "retired") {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []string{"wrapping=awskms", "client-assertion-a=awskms", "docs/client-assertion-a=awskms:alias/x", "nothing=software"} {
		if err := signin.CheckKeyFlags([]string{v}); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
}

// A site on wrapped rings declares the identity header's purpose and, with a login issuer that is not on an anchor key, the client
// assertion's; with the anchor key, the client assertion is a one-slot ring of class anchor and the wrapped purposes name it no more.
func TestWrappedAndAnchorPurposesDivideTheClientAssertion(t *testing.T) {
	names := func(site string, login, anchor bool) string {
		var n []string
		for _, p := range signin.WrappedPurposes(site, "root-x", login, anchor) {
			n = append(n, p.Name)
		}
		return strings.Join(n, ",")
	}
	for _, c := range []struct {
		login, anchor bool
		want          string
	}{{true, false, "client-assertion,identity-header"}, {true, true, "identity-header"}, {false, false, "identity-header"}, {false, true, "identity-header"}} {
		if got := names("docs", c.login, c.anchor); got != c.want {
			t.Errorf("login %v anchor %v: %s, want %s", c.login, c.anchor, got, c.want)
		}
	}
	a := signin.AnchorPurposes("docs", true, true)
	if len(a) != 1 || a[0].Name != signin.PurposeClientAssertion || a[0].Ring.Wrapped != nil || !slices.Equal(a[0].Ring.Slots, []string{"client-assertion-docs-a"}) ||
		a[0].Ring.Current != "client-assertion-docs-a" {
		t.Fatalf("anchor purposes %+v", a)
	}
	if len(signin.AnchorPurposes("docs", true, false)) != 0 || len(signin.AnchorPurposes("docs", false, true)) != 0 {
		t.Fatal("an anchor purpose where the site is not on an anchor key or has no login issuer")
	}
	for _, p := range signin.WrappedPurposes("docs", "root-x", true, false) {
		w := p.Ring.Wrapped
		if w.Root != "root-x" || w.Scope != "docs" || w.Interval != signin.Interval || w.MintAhead != signin.MintAhead || w.MintAhead >= w.Interval {
			t.Errorf("%s: %+v", p.Name, w)
		}
	}
}
