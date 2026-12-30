package main

// Where the data keys lie (--data-keys, decision 0073), and the guard that keeps every process of an installation to the same
// answer. The two modes read nothing of each other's data keys, and each would make its own beside the other's: keyed hashes would
// differ and people would be signed out at random. Under the root the same holds for --root-installation, which every context of a
// data key names: a process with another string makes a data key that no other process can open. So a site of a store under the
// root has a marker, <site>/data-keys, whose value names the mode and that string:
//
//   - under-root, `serve` and the authorizer: before any block is opened they look at every site (the marker, and wraps), and
//     with all looked at and nothing against them write the marker of each with a create-if-absent write. Anything else ends the
//     whole start. They are the only processes that write it.
//   - under-root, `ring` and `mint`: they read the marker and refuse another installation, which ends the run. `ring` also
//     refuses a site without one: a command that looks must not take a store. `mint` goes on there, since it runs before the
//     first start.
//   - wrapped, every process: a site that has a marker is not opened, and the other sites go on. Nothing is written.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"connectrpc.com/connect"

	"atoom.id/blocks/seal"
	storev1 "atoom.id/store/gen/atoom/store/v1alpha1"

	"github.com/truvity/session/internal/offboard"
	"github.com/truvity/session/internal/sealer"
)

// What --data-keys takes.
const (
	dataKeysWrapped   = "wrapped"
	dataKeysUnderRoot = "under-root"
)

// underRoot says that the data keys lie under the root. An unset value is wrapped, the default.
func (f serveFlags) underRoot() bool { return f.dataKeys == dataKeysUnderRoot }

// dataKeyMode is the mode as the seal blocks take it.
func (f serveFlags) dataKeyMode() seal.DataKeys {
	if f.underRoot() {
		return seal.DataKeysUnderRoot
	}
	return seal.DataKeysWrapped
}

// dataKeysChoice refuses a value of --data-keys that is none, and with under-root the flags that belong to wrapped data keys.
func (f serveFlags) dataKeysChoice() error {
	switch f.dataKeys {
	case "", dataKeysWrapped:
		return nil
	case dataKeysUnderRoot:
	default:
		return fmt.Errorf("--data-keys %q: %s or %s", f.dataKeys, dataKeysWrapped, dataKeysUnderRoot)
	}
	for _, v := range f.keys {
		slot, _, _ := strings.Cut(v, "=")
		if slot[strings.LastIndexByte(slot, '/')+1:] == "wrapping" {
			return fmt.Errorf("--key %q: with --data-keys under-root there is no wrapping key: take the flag away (the data keys are under "+
				"the root, which --root-key names)", v)
		}
	}
	if f.wraps == wrapsFirstForm {
		return errors.New("--wraps first-form: with --data-keys under-root there are no wraps, and so no earlier form of them: " +
			"leave --wraps out")
	}
	return nil
}

// errOtherDataKeys is the refusal of a store whose data keys are of the other mode, or of another root installation.
var errOtherDataKeys = errors.New("the store does not agree with the flags of this process")

const switchHint = `or empty the store to switch (docs/key-rotation.md, "Where the data keys lie")`

// markerValue is what the marker of an installation under the root holds: the mode and --root-installation, which has no space.
func (f serveFlags) markerValue() string { return dataKeysUnderRoot + " " + f.rootInstallation }

// maxShownValue is how much of a stored value a message repeats, in bytes.
const maxShownValue = 200

// shownValue is a stored value as a message may repeat it: without control characters and no longer than maxShownValue.
func shownValue(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(v, ""))
	if len(v) > maxShownValue {
		v = strings.ToValidUTF8(v[:maxShownValue], "")
	}
	return v
}

// guardDataKeys is the guard of `serve` and the authorizer under the root; wrapped data keys are checked site by site
// (checkDataKeys). Every site is looked at before any marker is written: a start with the wrong flags must not leave a marker in
// one site before it finds the data of another, which would stop the processes that run with the right ones. Any failure, also of
// a look or of a write, ends the whole start.
func (a *app) guardDataKeys(ctx context.Context) error {
	if !a.f.underRoot() {
		return nil
	}
	for _, name := range a.names {
		if err := a.checkDataKeys(ctx, name); err != nil {
			return err
		}
		if err := a.refuseWraps(ctx, name); err != nil {
			return err
		}
	}
	for _, name := range a.names {
		if err := a.claimDataKeys(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

// readRootMarkers is the guard of `ring` and `mint` under the root: it reads the markers of the sites and writes nothing. Both may
// run where the store cannot be listed.
func (a *app) readRootMarkers(ctx context.Context, names []string) error {
	if !a.f.underRoot() {
		return nil
	}
	for _, name := range names {
		if err := a.checkDataKeys(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

// requireMarkers refuses, under the root, a site that no server has taken yet.
func (a *app) requireMarkers(names []string) error {
	if !a.f.underRoot() {
		return nil
	}
	for _, name := range names {
		if !a.dataKeysMarked[name] {
			return fmt.Errorf("site %q: the store has no item %s: start serve first, with the same --data-keys under-root and "+
				"--root-installation", name, offboard.DataKeysMarker(name))
		}
	}
	return nil
}

// checkDataKeys reads the site's marker, once in a process, and refuses one that does not fit the flags. It writes nothing. No
// marker is no refusal; one that fits is remembered, so that it is not written.
func (a *app) checkDataKeys(ctx context.Context, site string) error {
	if a.dataKeysLooked[site] {
		return nil
	}
	if err := a.readDataKeysMarker(ctx, site); err != nil {
		return err
	}
	if a.dataKeysLooked == nil {
		a.dataKeysLooked = map[string]bool{}
	}
	a.dataKeysLooked[site] = true
	return nil
}

// dataKeysDeadline bounds one store call of the guard, so that a store that never answers ends the look.
func dataKeysDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, startClock.callTimeout)
}

// refuseWraps refuses, under the root, a site that holds wrapped data keys.
func (a *app) refuseWraps(ctx context.Context, site string) error {
	for _, prefix := range []string{sealer.SealPrefix(site) + "wrap/", sealer.SealPrefix(site) + "wrap2/", sealer.WrappedSealPrefix(site) + "wrap2/"} {
		bounded, cancel := dataKeysDeadline(ctx)
		res, err := a.store.Items.Query(bounded, connect.NewRequest(&storev1.QueryRequest{Prefix: []byte(prefix), PageSize: 1, Linearizable: true}))
		cancel()
		switch {
		case err != nil:
			return fmt.Errorf("data keys: list %s: %w", prefix, err)
		case len(res.Msg.GetItems()) == 0:
		case a.dataKeysMarked[site]:
			return fmt.Errorf("site %q: %w: the store has the item %s and also holds wrapped data keys (items under %s): an older version "+
				"of session, or a process with --data-keys wrapped, has written to it: stop every process of the installation and empty "+
				`the store (docs/key-rotation.md, "Where the data keys lie")`, site, errOtherDataKeys, offboard.DataKeysMarker(site), prefix)
		default:
			return fmt.Errorf("site %q: %w: the store holds wrapped data keys (items under %s) and this process runs with "+
				"--data-keys under-root: give --data-keys wrapped, %s", site, errOtherDataKeys, prefix, switchHint)
		}
	}
	return nil
}

// readDataKeysMarker reads the site's marker. None is no refusal.
func (a *app) readDataKeysMarker(ctx context.Context, site string) error {
	key := offboard.DataKeysMarker(site)
	bounded, cancel := dataKeysDeadline(ctx)
	defer cancel()
	res, err := a.store.Items.Get(bounded, connect.NewRequest(&storev1.ItemGetRequest{Key: []byte(key), Linearizable: true}))
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil
	case err != nil:
		return fmt.Errorf("data keys: read %s: %w", key, err)
	}
	value := string(res.Msg.GetItem().GetValue())
	if !a.f.underRoot() {
		return fmt.Errorf("site %q: %w: the store holds data keys under the root (the item %s is there) and this process runs with "+
			"--data-keys wrapped: give --data-keys under-root, %s", site, errOtherDataKeys, key, switchHint)
	}
	installation, ok := strings.CutPrefix(value, dataKeysUnderRoot+" ")
	if !ok || installation == "" || strings.ContainsFunc(installation, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return fmt.Errorf("site %q: %w: the item %s holds %q, which this version of session cannot read: run the version that "+
			"wrote it, %s", site, errOtherDataKeys, key, shownValue(value), switchHint)
	}
	if installation != a.f.rootInstallation {
		return fmt.Errorf("site %q: %w: the data keys of the store are under the root installation %q (the item %s) and this process "+
			"runs with --root-installation %q: give the same on every process of the installation; if it is the item that is wrong, "+
			`stop every process of the installation and empty the store (docs/key-rotation.md, "Where the data keys lie")`,
			site, errOtherDataKeys, shownValue(installation), key, a.f.rootInstallation)
	}
	if a.dataKeysMarked == nil {
		a.dataKeysMarked = map[string]bool{}
	}
	a.dataKeysMarked[site] = true
	return nil
}

// claimDataKeys writes the marker of a site under the root, unless it is there. Only guardDataKeys calls it, after it has looked
// at every site.
func (a *app) claimDataKeys(ctx context.Context, site string) error {
	if a.dataKeysMarked[site] {
		return nil
	}
	key := []byte(offboard.DataKeysMarker(site))
	bounded, cancel := dataKeysDeadline(ctx)
	defer cancel()
	_, err := a.store.Items.Transact(bounded, connect.NewRequest(&storev1.TransactRequest{
		Conditions: []*storev1.Condition{{Key: key, Expect: &storev1.Condition_Absent{Absent: true}}},
		Puts:       []*storev1.Put{{Key: key, Value: []byte(a.f.markerValue())}}}))
	switch {
	case connect.CodeOf(err) == connect.CodeAborted:
		// Another process wrote it first: what it wrote has to fit.
		if err := a.readDataKeysMarker(ctx, site); err != nil {
			return err
		}
		if !a.dataKeysMarked[site] {
			return fmt.Errorf("data keys: write %s: the store refused the write and holds no such item", key)
		}
		return nil
	case err != nil:
		return fmt.Errorf("data keys: write %s: %w", key, err)
	}
	if a.dataKeysMarked == nil {
		a.dataKeysMarked = map[string]bool{}
	}
	a.dataKeysMarked[site] = true
	return nil
}
