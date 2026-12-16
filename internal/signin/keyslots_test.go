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

// Decision 0050: `--key SLOT=none` leaves the spare slot b of a signing purpose unbound. It is read before the drivers: what is not
// none passes through in order, and the purposes with no spare come out by site.
func TestSplitNoSpare(t *testing.T) {
	sites := map[string]bool{"docs": true, "robots": false}
	rest, none, err := signin.SplitNoSpare([]string{"wrapping=awskms", "client-assertion-a=awskms", "client-assertion-b=none",
		"identity-header-a=awskms"}, sites)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rest, []string{"wrapping=awskms", "client-assertion-a=awskms", "identity-header-a=awskms"}) {
		t.Fatalf("rest %v", rest)
	}
	// The client assertion is the purpose of the login site only: the verify-only site has no ring for it.
	if got := none.Purposes("docs"); !slices.Equal(got, []string{signin.PurposeClientAssertion}) || len(none.Purposes("robots")) != 0 {
		t.Fatalf("no spare: docs %v, robots %v", got, none.Purposes("robots"))
	}

	_, none, err = signin.SplitNoSpare([]string{"identity-header-b=none", "client-assertion-b=none"}, sites)
	if err != nil || !slices.Equal(none.Purposes("docs"), signin.RingPurposes) || !slices.Equal(none.Purposes("robots"), []string{signin.PurposeIdentityHeader}) {
		t.Fatalf("the installation-wide values: %v %v", none, err)
	}

	// A value with SITE/ is that site's; one without is for every site, and the site's own wins over it.
	_, none, err = signin.SplitNoSpare([]string{"robots/identity-header-b=none"}, sites)
	if err != nil || len(none.Purposes("docs")) != 0 || !slices.Equal(none.Purposes("robots"), []string{signin.PurposeIdentityHeader}) {
		t.Fatalf("SITE/: %v %v", none, err)
	}
	rest, none, err = signin.SplitNoSpare([]string{"identity-header-b=none", "docs/identity-header-b=awskms"}, sites)
	if err != nil || !slices.Equal(rest, []string{"docs/identity-header-b=awskms"}) || len(none.Purposes("docs")) != 0 ||
		!slices.Equal(none.Purposes("robots"), []string{signin.PurposeIdentityHeader}) {
		t.Fatalf("the site's own value wins: %v %v %v", rest, none, err)
	}

	// Nothing is none unless it says so: a forgotten flag still leaves the slot to the drivers, which fail the start for its key.
	rest, none, err = signin.SplitNoSpare([]string{"client-assertion-a=awskms"}, sites)
	if err != nil || len(rest) != 1 || len(none.Purposes("docs")) != 0 {
		t.Fatalf("no none: %v %v %v", rest, none, err)
	}
}

func TestSplitNoSpareRefuses(t *testing.T) {
	sites := map[string]bool{"docs": true, "robots": false}
	for _, c := range []struct{ value, want string }{
		{"client-assertion-a=none", "only the spare slot client-assertion-b may be none"},
		{"identity-header-a=none", "only the spare slot identity-header-b may be none"},
		{"docs/identity-header-a=none", "must be bound"},
		{"wrapping=none", "wrapping key can never be none"},
		{"docs/wrapping=none", "wrapping key can never be none"},
		{"client-assertion=none", "spare slot of a signing purpose"},
		{"nothing-b=none", "spare slot of a signing purpose"},
		{"client-assertion-b=none:KEY", "none takes no key"},
		{"robots/client-assertion-b=none", "verify-only"},
		{"other/identity-header-b=none", "not a site this installation serves"},
	} {
		if _, _, err := signin.SplitNoSpare([]string{c.value}, sites); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.value, err, c.want)
		}
	}
	if _, _, err := signin.SplitNoSpare([]string{"identity-header-b=none", "identity-header-b=awskms"}, sites); err == nil || !strings.Contains(err.Error(), "named twice") {
		t.Errorf("a slot named twice: %v", err)
	}
}

// A slot left none is declared to no key driver, and the ring of its purpose has the slot a alone, whatever the current slot says.
func TestAPurposeWithNoSpareHasOneSlot(t *testing.T) {
	none := signin.NoSpare{"docs": {signin.PurposeClientAssertion: true}}
	got := slotNamesOf(signin.KeySlotsWith(map[string]bool{"docs": true}, none))
	if want := "client-assertion-docs-a identity-header-docs-a identity-header-docs-b"; got != want {
		t.Fatalf("slots:\n%s\nwant\n%s", got, want)
	}
	if got := slotNamesOf(signin.KeySlotsWith(map[string]bool{"docs": true}, nil)); got != slotNamesOf(signin.KeySlots("docs")) {
		t.Fatalf("no none: %s", got)
	}
	for _, p := range signin.TokenPurposesWith("docs", signin.CurrentSlots{signin.PurposeClientAssertion: signin.SlotB}, true, none["docs"]) {
		slots := strings.Join(p.Ring.Slots, ",")
		switch p.Name {
		case signin.PurposeClientAssertion:
			if slots != "client-assertion-docs-a" || p.Ring.Current != "client-assertion-docs-a" {
				t.Errorf("client-assertion: slots %s current %s", slots, p.Ring.Current)
			}
		default:
			if slots != "identity-header-docs-a,identity-header-docs-b" {
				t.Errorf("%s: slots %s", p.Name, slots)
			}
		}
	}
}

func TestACurrentSlotThatIsNoneIsRefused(t *testing.T) {
	none := signin.NoSpare{"docs": {signin.PurposeClientAssertion: true}}
	cur := map[string]signin.CurrentSlots{"docs": {signin.PurposeClientAssertion: signin.SlotB}, "wiki": {signin.PurposeClientAssertion: signin.SlotB}}
	err := none.CheckCurrent(cur)
	if err == nil || !strings.Contains(err.Error(), "no spare slot: bind client-assertion-b to rotate") {
		t.Fatalf("got %v", err)
	}
	cur["docs"] = signin.CurrentSlots{signin.PurposeIdentityHeader: signin.SlotB}
	if err := none.CheckCurrent(cur); err != nil {
		t.Fatalf("the identity header has a spare: %v", err)
	}
}
