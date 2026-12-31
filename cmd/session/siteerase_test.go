package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"

	"atoom.id/blocks/seal"
	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/storetest"
)

// Decision 0039, D9: `session site erase` offboards one site of an installation, and nothing of the others.

type eraseStand struct {
	mem    *storetest.Store
	keyDir string
	dir    string
	sealed map[string][]byte // the sealed value of each site, at <site>/s/rec
	sites  []string
}

// erasable starts an installation of the sites over a store double and a key directory, puts into the store what a running site keeps
// (a session, a sign-in transaction, a tombstone, a claimed jti, each sealed where it is sealed), and stops the installation, as a
// restart without the site does. The stand is what `session site erase` is run against.
func erasable(t *testing.T, sites ...string) *eraseStand {
	t.Helper()
	issuer := discovery(t)
	st := &eraseStand{mem: storetest.New(nil), keyDir: t.TempDir(), dir: t.TempDir(), sealed: map[string][]byte{}, sites: sites}
	if err := os.Chmod(st.keyDir, 0o700); err != nil { //nolint:gosec // G302: the key driver wants its state directory private
		t.Fatal(err)
	}
	prev := openStore
	openStore = func(context.Context, aws.Config, serveFlags) (*atoomx.Store, error) {
		items, stop := st.mem.Client()
		return &atoomx.Store{Items: items, Stop: stop}, nil
	}
	t.Cleanup(func() { openStore = prev })
	t.Setenv("AWS_REGION", "eu-west-1")
	args := []string{"--config-dir", st.dir, "--key-dir", st.keyDir, "--dynamodb-table", "t", "--audit-stdout", "--installation", "vendor"}
	for _, s := range sites {
		if err := os.WriteFile(filepath.Join(st.dir, "site-"+s+".jws"), []byte(siteFile(s, s+".example.test", issuer, "")), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--site", s)
	}
	var f serveFlags
	fs := newFlagSet("serve")
	commonFlags(fs, &f)
	if err := fs.Parse(withRoot(t, args)); err != nil {
		t.Fatal(err)
	}
	// The installation that ran has its generations made, as `session mint` does before the service starts (decision 0052).
	if err := runMint(context.Background(), f, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	a, err := build(context.Background(), f, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sites {
		blk, err := sealer.Open(context.Background(), sealer.Options{Keys: a.routed, Items: a.store.Items, Installation: "session/vendor", Site: s, Wraps: seal.WrapsProven})
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := blk.Seal(context.Background(), core.PurposeSessionRecord, []byte(s+"/s/rec"), []byte("secret of "+s))
		if err != nil {
			t.Fatal(err)
		}
		blk.Stop()
		st.sealed[s] = envelope
		puts := []*storev1.Put{{Key: []byte(s + "/s/rec"), Value: envelope}, {Key: []byte(s + "/s/rec/e/https://x"), Value: []byte("v")},
			{Key: []byte(s + "/x/txn"), Value: []byte("v")}, {Key: []byte(s + "/t/sid/h"), Value: []byte("v")}, {Key: []byte(s + "/o/jti")}}
		if _, err := a.store.Items.Transact(context.Background(), connect.NewRequest(&storev1.TransactRequest{Puts: puts})); err != nil {
			t.Fatal(err)
		}
	}
	a.close() // the restart: the installation no longer runs
	return st
}

// keysUnder are the store's keys that begin with prefix.
func (s *eraseStand) keysUnder(prefix string) []string {
	var out []string
	for _, k := range s.mem.Keys() {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out
}

// opens says whether a fresh seal block over the installation's wrapping key and store opens what the site sealed.
func (s *eraseStand) opens(t *testing.T, site string) bool {
	t.Helper()
	keys, err := atoomx.OpenKeys(atoomx.KeyOptions{Slots: append(sealer.KeySlots("vendor"), signin.KeySlots(s.sites...)...), StateDir: s.keyDir, AliasPrefix: "session", Installation: "vendor"})
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Stop()
	routed, err := keys.Route()
	if err != nil {
		t.Fatal(err)
	}
	items, stop := s.mem.Client()
	defer stop()
	blk, err := sealer.Open(context.Background(), sealer.Options{Keys: routed, Items: items, Installation: "session/vendor", Site: site, Wraps: seal.WrapsProven})
	if err != nil {
		t.Fatal(err)
	}
	defer blk.Stop()
	got, err := blk.Open(context.Background(), core.PurposeSessionRecord, []byte(site+"/s/rec"), s.sealed[site])
	return err == nil && string(got) == "secret of "+site
}

// erase runs `session site erase` with the flags of the installation as it runs after the site left it, and returns what it printed
// and what the audit transport wrote.
func (s *eraseStand) erase(t *testing.T, args ...string) (out, audit string, err error) {
	t.Helper()
	var w, au bytes.Buffer
	all := append([]string{"--key-dir", s.keyDir, "--dynamodb-table", "t", "--installation", "vendor"}, args...)
	err = siteErase(all, &w, &au)
	return w.String(), au.String(), err
}

func TestSiteEraseDryRunChangesNothing(t *testing.T) {
	st := erasable(t, "docs", "wiki")
	before := st.mem.Keys()
	out, _, err := st.erase(t, "--erase-site", "docs", "--site", "wiki")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"site docs: ", "sessions", "sign-ins", "tombstones", "logout-jti", "dry run: nothing was changed", "--confirm docs"} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in\n%s", want, out)
		}
	}
	if after := st.mem.Keys(); !slices.Equal(before, after) {
		t.Fatalf("a dry run changed the store:\nbefore %v\nafter  %v", before, after)
	}
	if !st.opens(t, "docs") || !st.opens(t, "wiki") {
		t.Fatal("a dry run made a site's records unreadable")
	}
}

func TestSiteEraseRemovesOneSitesRecordsAndNoOtherSites(t *testing.T) {
	st := erasable(t, "docs", "wiki")
	// Keys that look like the site's but are not under <site>/: a site whose name begins with it, and a key that is the bare name.
	for _, k := range []string{"docs2/s/rec", "docs-extra/x/1", "docs"} {
		st.mem.SetItem(&storev1.DriverItem{Key: []byte(k), Value: []byte("v"), Version: 1})
	}
	wikiBefore := st.keysUnder("wiki/")
	lookalikes := []string{"docs", "docs-extra/x/1", "docs2/s/rec"}
	if len(st.keysUnder("docs/")) == 0 || len(wikiBefore) == 0 {
		t.Fatalf("the stand holds nothing: %v", st.mem.Keys())
	}
	out, audit, err := st.erase(t, "--erase-site", "docs", "--site", "wiki", "--confirm", "docs", "--audit-stdout")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if left := st.keysUnder("docs/"); len(left) != 0 {
		t.Fatalf("items of the erased site are left: %v", left)
	}
	if after := st.keysUnder("wiki/"); !slices.Equal(wikiBefore, after) {
		t.Fatalf("the other site's items changed:\nbefore %v\nafter  %v", wikiBefore, after)
	}
	for _, k := range lookalikes {
		if st.mem.Item(k) == nil {
			t.Fatalf("%q was deleted with the site", k)
		}
	}
	// Cryptographic erasure: what docs sealed no longer opens with what the store holds, also when the sealed items stayed; what wiki sealed still does.
	if st.opens(t, "docs") {
		t.Fatal("what the erased site sealed still opens")
	}
	if !st.opens(t, "wiki") {
		t.Fatal("what the other site sealed no longer opens")
	}
	for _, want := range []string{"erased the seal scope \"docs\"", "deleted ", "site docs is erased"} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in\n%s", want, out)
		}
	}
	// One audit record, of the action site-erase, naming the erased site and no other.
	if strings.Count(audit, "\n") != 1 || !strings.Contains(audit, `"event_code":"session.site-erase"`) || !strings.Contains(audit, `"site":"docs"`) ||
		strings.Contains(audit, "wiki") {
		t.Fatalf("audit:\n%s", audit)
	}
	// A second run finds nothing to do and succeeds: the command can be run again after a failure.
	if out, _, err = st.erase(t, "--erase-site", "docs", "--site", "wiki", "--confirm", "docs", "--audit-stdout"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "0 items") {
		t.Fatalf("a second run:\n%s", out)
	}
}

func TestSiteEraseRefusesWhileTheSiteIsStillServed(t *testing.T) {
	st := erasable(t, "docs", "wiki")
	before := st.mem.Keys()
	_, _, err := st.erase(t, "--erase-site", "docs", "--site", "docs", "--site", "wiki", "--confirm", "docs", "--audit-stdout")
	if err == nil || !strings.Contains(err.Error(), "still serves it") {
		t.Fatalf("a site in --site: %v", err)
	}
	if after := st.mem.Keys(); !slices.Equal(before, after) {
		t.Fatalf("a refused erasure changed the store:\nbefore %v\nafter  %v", before, after)
	}
}

// An installation without --site is the one site of the document site: while that document names the site, it is served.
func TestSiteEraseRefusesWhileTheDocumentSiteNamesIt(t *testing.T) {
	st := erasable(t, "docs")
	before := st.mem.Keys()
	issuer := discovery(t)
	if err := os.WriteFile(filepath.Join(st.dir, "site.jws"), []byte(siteFile("docs", "docs.example.test", issuer, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := st.erase(t, "--erase-site", "docs", "--config-dir", st.dir, "--confirm", "docs", "--audit-stdout")
	if err == nil || !strings.Contains(err.Error(), "still names the site") {
		t.Fatalf("the document site names it: %v", err)
	}
	if after := st.mem.Keys(); !slices.Equal(before, after) {
		t.Fatalf("a refused erasure changed the store:\nbefore %v\nafter  %v", before, after)
	}
	// Once the document no longer names it, the same command goes through.
	if err := os.WriteFile(filepath.Join(st.dir, "site.jws"), []byte(siteFile("other", "other.example.test", issuer, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = st.erase(t, "--erase-site", "docs", "--config-dir", st.dir, "--confirm", "docs", "--audit-stdout"); err != nil {
		t.Fatal(err)
	}
	if left := st.keysUnder("docs/"); len(left) != 0 {
		t.Fatalf("left: %v", left)
	}
}

func TestSiteEraseNeedsTheConfirmationAndEverythingItWillUse(t *testing.T) {
	st := erasable(t, "docs", "wiki")
	before := st.mem.Keys()
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"another name":    {[]string{"--erase-site", "docs", "--confirm", "wiki", "--site", "wiki", "--audit-stdout"}, "is not the site's name"},
		"no site":         {[]string{"--confirm", "docs", "--audit-stdout"}, "--erase-site"},
		"a bad site name": {[]string{"--erase-site", "Docs", "--audit-stdout"}, "--erase-site"},
		"no audit switch": {[]string{"--erase-site", "docs", "--site", "wiki", "--confirm", "docs"}, "audit"},
	} {
		if _, _, err := st.erase(t, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if after := st.mem.Keys(); !slices.Equal(before, after) {
		t.Fatalf("a refused erasure changed the store:\nbefore %v\nafter  %v", before, after)
	}
	var out bytes.Buffer
	if err := siteCommand([]string{"purge"}, &out); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Errorf("another subcommand: %v", err)
	}
}
