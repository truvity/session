package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"atoom.id/common/harden"

	"github.com/truvity/session/internal/sealer"
)

const (
	// rotateTimeLimit is the default of --time-limit.
	rotateTimeLimit = 5 * time.Minute
	// rotateLineLimit is the longest that one line of data keys takes, so that one that hangs leaves time for the others.
	rotateLineLimit = 30 * time.Second
)

const rotateUsage = "usage: session data-keys rotate [--rotate-site NAME] [--time-limit 5m] [the flags of session serve]"

// rotateHelp is what `session data-keys rotate -h` says before the flags.
const rotateHelp = rotateUsage + `

Makes a new data key for everything that the sites seal: sessions, sign-ins and cached tokens. New values use the
new key. What is sealed already still opens, so nobody is signed out and no server is stopped.

Run it once, after an update that asks for it: update every server first (a rolling update is enough) and wait until
the last old one is gone.

When a server logs that the newest data key is gone from the store (reason "rotate"), first look why:
  - an older copy of the store was put back: do NOT rotate. Empty the store, in the order of docs/choose-installation.md,
    "When the store is lost".
  - the missing item is back: there is nothing to do.
  - otherwise:
    1. restart ALL servers of the installation, one after the other;
    2. wait until the last old one is gone;
    3. run this command once. Never put the old item back after it.

Run it where session serve runs, with the same image, role, flags and memory lock: it does not start when its memory can
go to swap. It prints one line for each site and purpose, and ends with an error when one failed or is not finished, or
when a site had nothing to rotate. After a failure run it again: that is safe, and only makes one more key.
A site that nobody has used yet has nothing to rotate, so for that site the error stays; the other sites are done.
It leaves the keys of the purposes that find a session in the store as they are, because new ones would sign everybody out.

`

// dataKeysCommand is `session data-keys rotate` (decision 0077).
func dataKeysCommand(args []string, w io.Writer) error {
	if len(args) == 0 || args[0] != "rotate" {
		return errors.New(rotateUsage)
	}
	err := dataKeysRotate(args[1:], w)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

// dataKeysRotate makes the next generation of the data keys that seal, for every site of the installation or the one of --rotate-site.
// Like `session ring` it runs where the service runs, with its flags and its role, so that it needs no new right. It holds data keys, and
// with a wrapping key on the software driver that one too, so it is hardened as the minter is. It writes no audit record: the catalogue
// has no action for it.
func dataKeysRotate(args []string, w io.Writer) error {
	const command = "data-keys rotate"
	fs := newFlagSet(command)
	var f serveFlags
	commonFlags(fs, &f)
	var name string
	var limit time.Duration
	fs.StringVar(&name, "rotate-site", "", "rotate the data keys of this one site: one of the --site of the installation; empty is every site")
	fs.DurationVar(&limit, "time-limit", rotateTimeLimit, "the longest that the whole run takes: a line that is not reached by then has failed")
	// The serve-only flags are accepted and ignored, so that the command runs with the service's flags as they are.
	var ignored string
	for _, n := range []string{"listen", "check-grpc", "check-http", "check-nginx", "admin"} {
		fs.StringVar(&ignored, n, "", "ignored: a flag of session serve")
	}
	fs.Bool(harden.AllowFlag, false, "ignored: a flag of session serve")
	fs.Usage = func() {
		_, _ = io.WriteString(fs.Output(), rotateHelp)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := refuseArguments(command, fs); err != nil {
		return err
	}
	if limit <= 0 {
		return fmt.Errorf("%s: --time-limit must be more than 0", command)
	}
	if err := f.required(); err != nil {
		return err
	}
	if err := f.wrappedRequired(); err != nil {
		return err
	}
	if err := f.refuseMemoryStore("session " + command); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// The flags are checked and nothing is read yet, as in mint.
	if _, err := hardenStart(command, harden.Options{}, func(reason error) {
		slog.Error("swap found while running without a memory lock, stopping", "reason", reason.Error())
		stop()
	}); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return runDataKeysRotate(ctx, f, name, w)
}

// runDataKeysRotate is dataKeysRotate after its flags are read. A line that fails does not stop the others, and the error names each
// that failed or is not finished.
func runDataKeysRotate(ctx context.Context, f serveFlags, only string, w io.Writer) error {
	// The command makes no tables: a store without them has nothing to rotate.
	f.storeCheckOnly = true
	a := &app{f: f}
	defer a.close()
	if err := a.openInstallation(ctx); err != nil {
		return err
	}
	names := a.names
	if only != "" {
		if !slices.Contains(names, only) {
			return fmt.Errorf("data-keys rotate: --rotate-site %q is not a site of this installation (%s)", only, strings.Join(names, ", "))
		}
		names = []string{only}
	}
	var failed []error
	for _, name := range names {
		failed = append(failed, a.rotateSite(ctx, name, w)...)
	}
	_, _ = fmt.Fprintf(w, "left as they are: the keys of %s: they find a session in the store, and new ones would sign everybody out\n",
		strings.Join(sealer.KeptPurposes(), " and "))
	return errors.Join(failed...)
}

// errNothingRotated is a site without any data key to rotate. The store looks the same for a site that is not used yet and for a command
// that looks in the wrong place, so it is no success.
var errNothingRotated = errors.New("nothing was rotated: the site has never sealed anything, or the flags are not those of its " +
	"session serve (--wraps, --entries, --data-keys, --installation, the table or the database)")

// rotateSite rotates the data keys of one site, a line for each purpose. A site with no data key at all is an error.
func (a *app) rotateSite(ctx context.Context, name string, w io.Writer) (failed []error) {
	fail := func(purpose string, err error) {
		_, _ = fmt.Fprintf(w, "failed site=%s purpose=%s: %v\n", name, purpose, err)
		slog.Error("data key not rotated", "site", name, "purpose", purpose, "error", err.Error())
		failed = append(failed, fmt.Errorf("site %s: purpose %s: %w", name, purpose, err))
	}
	purposes := sealer.RotatedPurposes()
	r, err := a.openRotator(ctx, name)
	if err != nil {
		for _, p := range purposes {
			fail(p, err)
		}
		return failed
	}
	defer r.Stop()
	none := 0
	for _, p := range purposes {
		bounded, cancel := context.WithTimeout(ctx, rotateLineLimit)
		res, err := r.Rotate(bounded, p)
		cancel()
		far := ""
		if res.FarAbove != 0 {
			far = fmt.Sprintf(" far_above=%d", res.FarAbove)
		}
		switch {
		case errors.Is(err, sealer.ErrNoDataKey):
			none++
			_, _ = fmt.Fprintf(w, "nothing to rotate site=%s purpose=%s: it has no data key yet\n", name, p)
		case err != nil:
			fail(p, err)
		case !res.Finished:
			above := "unknown"
			if res.Above != 0 {
				above = fmt.Sprint(res.Above)
			}
			_, _ = fmt.Fprintf(w, "not finished site=%s purpose=%s generation=%d above=%s%s: run the command again\n", name, p, res.Generation, above, far)
			slog.Warn("data key rotated, not finished", "site", name, "purpose", p, "generation", res.Generation, "above", above,
				"far_above", res.FarAbove)
			failed = append(failed, fmt.Errorf("site %s: purpose %s: not finished: run the command again", name, p))
		default:
			_, _ = fmt.Fprintf(w, "rotated site=%s purpose=%s generation=%d finished=yes%s\n", name, p, res.Generation, far)
			slog.Info("data key rotated", "site", name, "purpose", p, "generation", res.Generation, "far_above", res.FarAbove)
		}
	}
	if none == len(purposes) {
		slog.Error("no data key rotated", "site", name, "error", errNothingRotated.Error())
		failed = append(failed, fmt.Errorf("site %s: %w", name, errNothingRotated))
	}
	return failed
}

// openRotator looks at a site's store as the service does before it opens the site, and mounts the block that rotates.
func (a *app) openRotator(ctx context.Context, name string) (*sealer.Rotator, error) {
	bounded, cancel := context.WithTimeout(ctx, rotateLineLimit)
	defer cancel()
	if err := a.checkDataKeys(bounded, name); err != nil {
		return nil, err
	}
	if a.f.underRoot() {
		if err := a.refuseWraps(bounded, name); err != nil {
			return nil, err
		}
	}
	if err := a.requireMarkers([]string{name}); err != nil {
		return nil, err
	}
	if err := a.refuseEarlierData(bounded, name); err != nil {
		return nil, err
	}
	return sealer.OpenRotator(bounded, sealer.SiteOptions{Keys: a.routed, Items: a.store.Items, Installation: sealer.InstallationPrefix + a.installation,
		Site: name, Wraps: a.f.wrapForm(), DataKeys: a.f.dataKeyMode(), RootInstallation: a.f.rootInstallation,
		SealObserve: sealFacts(name, nil, a.f.clock), Clock: a.f.clock})
}
