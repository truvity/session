package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"connectrpc.com/connect"

	"atoom.id/common/harden"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/atoomx"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/offboard"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/site"
)

// siteCommand is `session site` (decision 0039, D9), whose one subcommand is erase: the offboarding of one site of an installation, run where the service runs,
// with its start-up flags and its role.
func siteCommand(args []string, w io.Writer) error {
	if len(args) == 0 || args[0] != "erase" {
		return errors.New("usage: session site erase --erase-site NAME [--confirm NAME] [the flags of session serve, without --site NAME]")
	}
	err := siteErase(args[1:], w, os.Stdout)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

// siteErase is `session site erase`: it removes one site's records from the installation's store and makes what the site sealed
// unreadable, in this order, as 0039 D9 says: the seal block's Erase of the site's scope (every data key of the site, so every
// sealed item left behind can no longer be opened), then the deletion of every item under <site>/.
//
// It takes the flags of `session serve`, those of the installation as it runs after the site left it: --site names the sites that
// are still served, and the command refuses to touch one of them. --erase-site names the site to offboard (the flag --site is the
// installation's list, as it is for `session ring`, whose --ring-site is its counterpart). It is safe by construction:
//
//   - Without --confirm it is a dry run: it prints what the site holds and changes nothing. It reads only the store.
//   - With --confirm NAME, which must be the site's name typed again, it erases. It then needs the wrapping key (--key wrapping=...),
//     or with --data-keys under-root the flags of the root, under which it calls nothing, and one audit switch, and it sends the
//     record of the action site-erase.
//   - It does not ask which mode the store is in: the seal block deletes the data keys of both, and the marker goes with the site.
//   - It refuses while the site is still served: when --erase-site is among the --site, or, for an installation without --site, when
//     the one site file names it.
//   - It deletes only under <site>/, and it fails, saying so, if items are still written there after it finished: a replica that
//     still serves the site. Run again once it is stopped.
//
// What it leaves is the deployment's: the site's KMS signing keys, its site file and its bundle, its issuers' clients, and its route.
func siteErase(args []string, w, auditOut io.Writer) error {
	fs := newFlagSet("site erase")
	var f serveFlags
	commonFlags(fs, &f)
	var name, confirm string
	fs.StringVar(&name, "erase-site", "", "the site to offboard: not one of the --site, which are the sites the installation still serves")
	fs.StringVar(&confirm, "confirm", "", "the site's name again: without it the command is a dry run that changes nothing")
	// The serve-only flags are accepted and ignored, so that the command runs with the service's flags as they are.
	var ignored string
	for _, n := range []string{"listen", "check-grpc", "check-http", "check-nginx", "admin"} {
		fs.StringVar(&ignored, n, "", "ignored: a flag of session serve")
	}
	fs.Bool(harden.AllowFlag, false, "ignored: a flag of session serve")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		// The values are not repeated: one may be a part of a connection string that was not quoted.
		return fmt.Errorf("site erase: %d unexpected arguments after the flags (their values are not shown)", fs.NArg())
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runSiteErase(ctx, f, name, confirm, w, auditOut)
}

// runSiteErase is siteErase after its flags are read.
func runSiteErase(ctx context.Context, f serveFlags, name, confirm string, w, auditOut io.Writer) error {
	if !core.ValidSiteName(name) {
		return errors.New("site erase: --erase-site NAME is required: 1 to 32 lower-case letters, digits and '-'")
	}
	// Before anything is deleted: a scope that the emitter refuses would fail the record of the erasure after it.
	if err := f.auditScopeChoice(); err != nil {
		return fmt.Errorf("site erase: %w", err)
	}
	if err := f.storeChoice(); err != nil {
		return fmt.Errorf("site erase: %w", err)
	}
	if err := f.refuseMemoryStore("session site erase"); err != nil {
		return err
	}
	if err := f.dataKeysChoice(); err != nil {
		return fmt.Errorf("site erase: %w", err)
	}
	if err := f.stageChoice(); err != nil {
		return fmt.Errorf("site erase: %w", err)
	}
	// The offboarding reads no root, but it takes the service's flags: the lab root is refused before the store is opened.
	if driver, _, _ := strings.Cut(f.rootKey, ":"); driver == atoomx.DriverLab {
		_, err := f.rootChoice()
		return fmt.Errorf("site erase: %w", err)
	}
	// Under the root the seal block names the root's installation and declares the data root, which takes the root's driver: nothing
	// is called under it.
	if f.underRoot() && (f.rootInstallation == "" || f.rootKey == "") {
		return errors.New("site erase: --data-keys under-root needs the service's --root-installation and --root-key")
	}
	// The offboarding makes no tables: a store without them holds nothing to erase.
	f.storeCheckOnly = true
	if _, err := f.siteNames(); err != nil {
		return err
	}
	if slices.Contains(f.sites, name) {
		return fmt.Errorf("site erase: the site %q is in --site: the installation still serves it. Take it out of --site, restart every replica, "+
			"and run this again", name)
	}
	if confirm != "" && confirm != name {
		return fmt.Errorf("site erase: --confirm %q is not the site's name: type %q again to erase it", confirm, name)
	}
	if confirm != "" {
		// Everything the erasure needs is checked before it starts: a half-flagged command must not get as far as the first delete.
		if _, err := f.audit.choice(); err != nil {
			return fmt.Errorf("site erase: the action is audited: %w", err)
		}
	}
	a := &app{f: f, erase: name, auditOut: auditOut}
	defer a.close()
	if err := a.openInstallation(ctx); err != nil {
		return err
	}
	// An installation without --site is the one site of the document site: if that file names the site, it is still served. The
	// file is read as it is, without its signature, because the refusal is the safe answer to whatever it says.
	if len(f.sites) == 0 && a.src != nil {
		doc, err := a.read(ctx, f.siteDocument(""))
		switch {
		case err == nil:
			if n := site.NameOf(doc); n == name {
				return fmt.Errorf("site erase: the document %q still names the site %q: the installation without --site still serves it. "+
					"Remove the document (or start the installation with --site for the sites it keeps) and restart every replica", f.siteDocument(""), name)
			}
		case connect.CodeOf(err) == connect.CodeNotFound:
		default:
			return fmt.Errorf("site erase: cannot tell whether the installation still serves %q: %w", name, err)
		}
	}
	tally, err := offboard.Count(ctx, a.store.Items, name)
	if err != nil {
		return err
	}
	where := "the table " + f.table
	switch {
	case f.storeSocket != "":
		where = "the store on the socket " + f.storeSocket
	case f.postgresDSNFile != "" || f.postgresDSNEnv != "":
		where = "PostgreSQL, schema " + f.schema()
	}
	_, _ = fmt.Fprintf(w, "site %s: %d items under %s in %s\n", name, tally.Total, offboard.Prefix(name), where)
	for _, k := range tally.Kinds() {
		_, _ = fmt.Fprintf(w, "  %-12s %d\n", k, tally.ByKind[k])
	}
	if confirm == "" {
		_, _ = fmt.Fprintf(w, "dry run: nothing was changed. To erase the site, give the same flags with --confirm %s\n", name)
		return nil
	}
	wraps, err := sealer.Erase(ctx, sealer.SiteOptions{Keys: a.routed, Items: a.store.Items, Installation: "session/" + a.installation, Site: name,
		Wraps: f.wrapForm(), DataKeys: f.dataKeyMode(), RootInstallation: f.rootInstallation})
	if err != nil {
		return fmt.Errorf("site erase: the seal scope of %q: %w", name, err)
	}
	_, _ = fmt.Fprintf(w, "erased the seal scope %q: %d wraps\n", name, wraps)
	deleted, err := offboard.Delete(ctx, a.store.Items, name)
	_, _ = fmt.Fprintf(w, "deleted %d items under %s\n", deleted, offboard.Prefix(name))
	if err != nil {
		return fmt.Errorf("site erase: %w", err)
	}
	// The record of the action, which waits until the transport says it is durable: a failure is told to the person who ran it.
	if err := a.openTransport(); err != nil {
		return err
	}
	aud, err := audit.New(audit.Options{Transport: a.transport, Pseudonyms: noPseudonyms{}, Release: version, Scope: auditScope(f.auditScope)})
	if err != nil {
		return err
	}
	if err := aud.EmitSiteErase(ctx, audit.SiteErasure{Site: name}); err != nil {
		return fmt.Errorf("site erase: the site is erased, but the audit record was not accepted: %w", err)
	}
	_, _ = fmt.Fprintf(w, "site %s is erased. What is left is the deployment's: its KMS signing keys, its site file and bundle, its clients at the issuers, its route\n", name)
	return nil
}

// noPseudonyms is the pseudonymiser of an audit record that names no person: the offboarding of a site has none, and the seal scope
// that made pseudonyms is the one that was just erased.
type noPseudonyms struct{}

func (noPseudonyms) Pseudonym(context.Context, string, []byte, uint32) ([]byte, error) {
	return nil, errors.New("site erase: the record names no person")
}
