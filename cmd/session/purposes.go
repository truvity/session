package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/truvity/atoom/key/purpose"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
	"github.com/truvity/session/internal/site"
)

// purposesNote is where `session purposes` says what it did not read; a test replaces it.
var purposesNote io.Writer = os.Stderr

// purposesCmd writes the declaration of the key purposes of an installation (decision 0044): the JSON file that a key driver's
// --purposes takes (atoom's key/software and key/yubikeypiv thin mains), so that the driver holds, and offers session, the keys
// session asks for with --key-socket. A driver serves only the purposes its host declared, and the purposes session asks for are the
// four signing slots of each --site and the installation's wrapping key (wrapping-<installation>). The driver scopes nothing by caller: every uid its guard
// admits may use every purpose it declares, so a purpose of another client of the same driver is declared beside these, never the
// same name.
func purposesCmd(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("purposes", flag.ContinueOnError)
	var sites, slots, files, publishers listFlag
	var installation string
	fs.Var(&sites, "site", "a site of the installation (as `session serve --site`), repeatable; at least one")
	fs.StringVar(&installation, "installation", "", "the installation's name (as `session serve --installation`): its wrapping key's purpose is "+
		"wrapping-NAME. Required with two or more --site; with one it is the site's name")
	fs.Var(&files, "site-file", "the site file of a --site (the YAML, as `session serve` reads it), repeatable: a site whose issuers are all "+
		"verify-only (login: false) declares only the identity header's purposes, so the card driver needs no slot for the client "+
		"assertion's. Once any is given, every --site needs one. Without it every site declares all four signing purposes")
	fs.Var(&publishers, "site-publisher", "[SITE/]KID=FILE, as `session serve --site-publisher`: verify the signature of a signed --site-file")
	fs.Var(&slots, "slot", "PURPOSE=HH: the PIV slot of a purpose on a card (two lower-case hex digits), repeatable; the card driver needs a "+
		"slot for every purpose, and the other drivers ignore it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("purposes: unexpected arguments %q", fs.Args())
	}
	if len(sites) == 0 {
		return errors.New("purposes: --site is required: the signing purposes are a site's")
	}
	login, err := siteLogins(sites, files, publishers)
	if err != nil {
		return err
	}
	if files == nil {
		_, _ = fmt.Fprintln(purposesNote, "session purposes: no --site-file given, so every site declares all four signing purposes; a site whose "+
			"issuers are all verify-only (login: false) uses only the identity header's two, and declares only those when its --site-file is given")
	}
	set, err := declarations(installation, sites, slots, login)
	if err != nil {
		return err
	}
	b, err := purpose.Marshal(set)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// siteLogins reads the --site-file of each site and says whether the site has an issuer people sign in at. Nil without files: every
// site is taken to have one. With files, each --site has exactly one, whose site is its name.
func siteLogins(sites, files, publishers []string) (map[string]bool, error) {
	if len(files) == 0 {
		return nil, nil
	}
	pubs, err := readPublishers(publishers, sites)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, path := range files {
		text, err := os.ReadFile(path) //nolint:gosec // G304: the file the operator names
		if err != nil {
			return nil, fmt.Errorf("purposes: --site-file: %w", err)
		}
		name := site.NameOf(text)
		if !slices.Contains(sites, name) {
			return nil, fmt.Errorf("purposes: --site-file %q is the site %q, which is not one of the --site", path, name)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("purposes: two --site-file for the site %q", name)
		}
		doc, err := site.Open(text, name, pubs)
		if err != nil {
			return nil, fmt.Errorf("purposes: --site-file %q: %w", path, err)
		}
		sf, err := site.Parse(doc.Text)
		if err != nil {
			return nil, fmt.Errorf("purposes: --site-file %q: %w", path, err)
		}
		out[name] = sf.HasLoginIssuer()
	}
	for _, n := range sites {
		if _, ok := out[n]; !ok {
			return nil, fmt.Errorf("purposes: --site %q has no --site-file: give one for every site, or none", n)
		}
	}
	return out, nil
}

// declarations are the purposes of the installation of the sites, with the PIV slots that --slot names. An installation that is not
// named is the one site's name, as `session serve` takes it (decision 0039, D11). login says for each site whether it has an issuer
// people sign in at, and so declares the client assertion's purposes; nil is every site.
func declarations(installation string, sites, slots []string, login map[string]bool) (*purpose.Set, error) {
	for _, n := range sites {
		if !core.ValidSiteName(n) {
			return nil, fmt.Errorf("purposes: --site %q: 1 to 32 lower-case letters, digits and '-'", n)
		}
	}
	switch {
	case installation != "" && !core.ValidSiteName(installation):
		return nil, fmt.Errorf("purposes: --installation %q: 1 to 32 lower-case letters, digits and '-'", installation)
	case installation == "" && len(sites) > 1:
		return nil, errors.New("purposes: --installation is required with two or more --site: the installation has a name of its own")
	case installation == "":
		installation = sites[0]
	}
	if login == nil {
		login = map[string]bool{}
		for _, n := range sites {
			login[n] = true
		}
	}
	all := append(sealer.KeySlots(installation), signin.KeySlotsFor(login)...)
	byName := map[string]*purpose.Declaration{}
	var out []purpose.Declaration
	for _, k := range all {
		out = append(out, k.Declaration)
	}
	for i := range out {
		byName[out[i].Name] = &out[i]
	}
	seen := map[string]bool{}
	for _, v := range slots {
		name, hex, ok := strings.Cut(v, "=")
		d := byName[name]
		switch {
		case !ok || name == "" || hex == "":
			return nil, fmt.Errorf("purposes: --slot %q: want PURPOSE=HH", v)
		case d == nil:
			return nil, fmt.Errorf("purposes: --slot %q: no such purpose (they are %s)", v, strings.Join(purposeNames(out), ", "))
		case seen[name]:
			return nil, fmt.Errorf("purposes: --slot %q: the purpose is named twice", v)
		}
		seen[name] = true
		d.Slot = hex
	}
	return purpose.New(out)
}

func purposeNames(ds []purpose.Declaration) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Name)
	}
	slices.Sort(out)
	return out
}
