package main

// Where the data keys lie (--data-keys, decision 0073), and the guard that keeps every process of an installation to the same
// answer. The two modes read nothing of each other's data keys, and each would make its own beside the other's: keyed hashes would
// differ and people would be signed out at random. Under the root the same holds for --root-installation, which every context of a
// data key names: a process with another string makes a data key that no other process can open. So a site of a store under the
// root has a marker, <site>/data-keys, whose value names the mode and that string:
//
//   - under-root: every process reads the marker and refuses a value that is not its own. `serve`, the authorizer and `ring` also
//     look for wraps in the site and, with none there, write the marker with a create-if-absent write, before anything of theirs
//     can make a data key. `mint` writes nothing: it may not query, and it must not claim a store that holds wraps.
//   - wrapped: every process reads the marker once for each site, refuses any that is there, and writes nothing.

import (
	"context"
	"errors"
	"fmt"
	"strings"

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

// guardDataKeys checks every site of the installation before anything is made or written: a start with the wrong flags must not
// leave a marker in one site before it finds the data of another, which would stop the processes that run with the right ones.
// The error is a mismatch, which ends the whole start. A look that fails for another reason is the site's own (checkDataKeys runs
// again when the site loads), and then no marker is written here.
func (a *app) guardDataKeys(ctx context.Context) error {
	looked := true
	for _, name := range a.names {
		switch err := a.lookDataKeys(ctx, name); {
		case errors.Is(err, errOtherDataKeys):
			return err
		case err != nil:
			looked = false
		}
	}
	if !looked {
		return nil
	}
	for _, name := range a.names {
		// Another process may have claimed the site since the look, with other flags. A failed write is the site's own.
		if err := a.claimDataKeys(ctx, name); errors.Is(err, errOtherDataKeys) {
			return err
		}
	}
	return nil
}

// checkDataKeys looks at one site and claims it, once each in a process.
func (a *app) checkDataKeys(ctx context.Context, site string) error {
	if err := a.lookDataKeys(ctx, site); err != nil {
		return err
	}
	return a.claimDataKeys(ctx, site)
}

// lookDataKeys reads what says how the site's store was written, and refuses one that does not fit the flags. It writes nothing.
func (a *app) lookDataKeys(ctx context.Context, site string) error {
	if a.dataKeysLooked[site] {
		return nil
	}
	if err := a.readDataKeysMarker(ctx, site); err != nil {
		return err
	}
	// The minter has no right to query.
	if a.f.underRoot() && !a.minter {
		for _, prefix := range []string{sealer.SealPrefix(site) + "wrap/", sealer.SealPrefix(site) + "wrap2/", sealer.WrappedSealPrefix(site) + "wrap2/"} {
			res, err := a.store.Items.Query(ctx, connect.NewRequest(&storev1.QueryRequest{Prefix: []byte(prefix), PageSize: 1, Linearizable: true}))
			if err != nil {
				return fmt.Errorf("data keys: list %s: %w", prefix, err)
			}
			if len(res.Msg.GetItems()) > 0 {
				return fmt.Errorf("site %q: %w: the store holds wrapped data keys (items under %s) and this process runs with "+
					"--data-keys under-root: give --data-keys wrapped, %s", site, errOtherDataKeys, prefix, switchHint)
			}
		}
	}
	if a.dataKeysLooked == nil {
		a.dataKeysLooked = map[string]bool{}
	}
	a.dataKeysLooked[site] = true
	return nil
}

// readDataKeysMarker reads the site's marker. None is no refusal. One that is there and fits is remembered, so that it is not
// written.
func (a *app) readDataKeysMarker(ctx context.Context, site string) error {
	key := offboard.DataKeysMarker(site)
	res, err := a.store.Items.Get(ctx, connect.NewRequest(&storev1.ItemGetRequest{Key: []byte(key), Linearizable: true}))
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
		return fmt.Errorf("site %q: %w: the item %s holds %.200q, which this version of session cannot read: run the version that "+
			"wrote it, %s", site, errOtherDataKeys, key, value, switchHint)
	}
	if installation != a.f.rootInstallation {
		return fmt.Errorf("site %q: %w: the data keys of the store are under the root installation %q (the item %s) and this process "+
			"runs with --root-installation %q: give the same on every process of the installation, %s", site, errOtherDataKeys,
			installation, key, a.f.rootInstallation, switchHint)
	}
	if a.dataKeysMarked == nil {
		a.dataKeysMarked = map[string]bool{}
	}
	a.dataKeysMarked[site] = true
	return nil
}

// claimDataKeys writes the marker of a site under the root, unless it is there. Only a process that looked for wraps writes it, so
// never the minter.
func (a *app) claimDataKeys(ctx context.Context, site string) error {
	if !a.f.underRoot() || a.minter || a.dataKeysMarked[site] {
		return nil
	}
	key := []byte(offboard.DataKeysMarker(site))
	_, err := a.store.Items.Transact(ctx, connect.NewRequest(&storev1.TransactRequest{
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
