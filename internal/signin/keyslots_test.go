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

// A site declares only the purposes it uses: the identity header's two slots always, the client assertion's two when the site has
// an issuer people sign in at. The sites come in the order of their names.
func TestKeySlotsForDeclaresOnlyTheUsedPurposes(t *testing.T) {
	got := slotNamesOf(signin.KeySlotsFor(map[string]bool{"robots": false, "docs": true}))
	want := "client-assertion-docs-a client-assertion-docs-b identity-header-docs-a identity-header-docs-b identity-header-robots-a identity-header-robots-b"
	if got != want {
		t.Fatalf("slots:\n%s\nwant\n%s", got, want)
	}
	if got := slotNamesOf(signin.KeySlotsFor(map[string]bool{"docs": true})); got != slotNamesOf(signin.KeySlots("docs")) {
		t.Fatalf("a login site's slots are KeySlots': %s", got)
	}
	if got := slotNamesOf(signin.KeySlotsFor(nil)); got != "" {
		t.Fatalf("no sites, slots %q", got)
	}
	for _, k := range signin.KeySlotsFor(map[string]bool{"robots": false}) {
		if !strings.HasPrefix(k.Slot, signin.PurposeIdentityHeader+"-") || k.Site != "robots" {
			t.Errorf("a verify-only site's slot: %+v", k)
		}
	}
}

// The values of --key that name a signing slot no site declares are dropped, and a SITE/ value of a served site that does not
// declare the slot is refused; everything else passes through, in order.
func TestUsedKeyFlags(t *testing.T) {
	slots := signin.KeySlotsFor(map[string]bool{"docs": true, "robots": false})
	used, dropped, err := signin.UsedKeyFlags([]string{"wrapping=awskms", "client-assertion-a=awskms", "docs/client-assertion-b=software",
		"identity-header-a=awskms", "robots/identity-header-b=awskms", "nothing=software"}, slots)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(used, []string{"wrapping=awskms", "client-assertion-a=awskms", "docs/client-assertion-b=software", "identity-header-a=awskms",
		"robots/identity-header-b=awskms", "nothing=software"}) || len(dropped) != 0 {
		t.Fatalf("used %v dropped %v", used, dropped)
	}
	if _, _, err := signin.UsedKeyFlags([]string{"robots/client-assertion-a=awskms"}, slots); err == nil || !strings.Contains(err.Error(), "verify-only") {
		t.Fatalf("a client-assertion key of a verify-only site: %v", err)
	}
	// An installation of verify-only sites alone: the installation-wide values of the client assertion are leftovers.
	slots = signin.KeySlotsFor(map[string]bool{"robots": false})
	used, dropped, err = signin.UsedKeyFlags([]string{"client-assertion-a=awskms", "client-assertion-b=software", "identity-header-a=awskms"}, slots)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(used, []string{"identity-header-a=awskms"}) || !slices.Equal(dropped, []string{"client-assertion-a=awskms", "client-assertion-b=software"}) {
		t.Fatalf("used %v dropped %v", used, dropped)
	}
	// A site that is not served is left for the parser to refuse, as it says.
	if used, _, err = signin.UsedKeyFlags([]string{"other/client-assertion-a=awskms"}, slots); err != nil || len(used) != 1 {
		t.Fatalf("used %v: %v", used, err)
	}
}
