package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"atoom.id/blocks/seal"
	"atoom.id/key/purpose"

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
// installation's wrapping key (wrapping-<installation>), the anchor client-assertion key of each --anchor-client-assertion site
// (decision 0052: the wrapped rings hold no key of the key port), and with --root-for the root. The driver scopes nothing by caller:
// every uid its guard admits may use every purpose it declares, so a purpose of another client of the same driver is declared beside
// these, never the same name.
func purposesCmd(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("purposes", flag.ContinueOnError)
	var sites, slots, files, anchors listFlag
	var installation, rootFor, dataKeys string
	fs.StringVar(&dataKeys, "data-keys", dataKeysWrapped, "wrapped or under-root, as `session serve --data-keys` (decision 0073): under the root "+
		"there is no wrapping key, the data root (data-root-NAME, with data_key and decrypt) is declared for serve beside the root, and "+
		"--root-for is required")
	fs.StringVar(&rootFor, "root-for", "", "mint or serve: declare the installation's root (root-NAME, decision 0052) for that process, with the one operation "+
		"it may do under it: encrypt for mint, which declares nothing else, decrypt for serve, the authorizer and ring")
	fs.Var(&anchors, "anchor-client-assertion", "a --site whose client assertion is on one anchor key (as `session serve --anchor-client-assertion`), repeatable")
	fs.Var(&sites, "site", "a site of the installation (as `session serve --site`), repeatable; at least one")
	fs.StringVar(&installation, "installation", "", "the installation's name (as `session serve --installation`): its wrapping key's purpose is "+
		"wrapping-NAME. Required with two or more --site; with one it is the site's name")
	fs.Var(&files, "site-file", "the site file of a --site (the YAML, as `session serve` reads it), repeatable: it lets an "+
		"--anchor-client-assertion of a site whose issuers are all verify-only (login: false) be refused here, as `session serve` refuses it. "+
		"Once any is given, every --site needs one")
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
	login, err := siteLogins(sites, files)
	if err != nil {
		return err
	}
	if files == nil {
		_, _ = fmt.Fprintln(purposesNote, "session purposes: no --site-file given, so every site is taken to have an issuer people sign in at; an "+
			"--anchor-client-assertion of a site whose issuers are all verify-only (login: false) is refused only when its --site-file is given")
	}
	mode := serveFlags{dataKeys: dataKeys}
	if err := mode.dataKeysChoice(); err != nil {
		return fmt.Errorf("purposes: %w", err)
	}
	if mode.underRoot() && rootFor == "" {
		return errors.New("purposes: --data-keys under-root needs --root-for mint|serve: the data root is a second purpose of the root's key, " +
			"and which of the two a process declares depends on the process")
	}
	set, err := declarations(mode.dataKeyMode(), installation, sites, slots, login, anchors, rootFor)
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
func siteLogins(sites, files []string) (map[string]bool, error) {
	if len(files) == 0 {
		return nil, nil
	}
	out := map[string]bool{}
	for _, path := range files {
		text, err := os.ReadFile(path) //nolint:gosec // G304: the file the operator names
		if err != nil {
			return nil, fmt.Errorf("purposes: --site-file: %w", err)
		}
		doc, err := site.Plain(text)
		if err != nil {
			return nil, fmt.Errorf("purposes: --site-file %q: %w", path, err)
		}
		name := site.NameOf(doc)
		if !slices.Contains(sites, name) {
			return nil, fmt.Errorf("purposes: --site-file %q is the site %q, which is not one of the --site", path, name)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("purposes: two --site-file for the site %q", name)
		}
		sf, err := site.Parse(doc)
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
func declarations(mode seal.DataKeys, installation string, sites, slots []string, login map[string]bool, anchors []string,
	rootFor string) (*purpose.Set, error) {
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
	all := sealer.KeySlotsFor(mode, installation)
	for _, s := range sites {
		if slices.Contains(anchors, s) {
			if !login[s] {
				return nil, fmt.Errorf("purposes: --anchor-client-assertion %q: the site has no issuer people sign in at, so no client assertion", s)
			}
			all = append(all, signin.KeySlots(s)...)
		}
	}
	for _, s := range anchors {
		if !slices.Contains(sites, s) {
			return nil, fmt.Errorf("purposes: --anchor-client-assertion %q is not one of the --site", s)
		}
	}
	// The root is declared to the process that holds it with the one operation it may do (decision 0052): `session mint` encrypts
	// (it makes pairs), `session serve`, `session authorizer` and `session ring` decrypt. A driver holds one declaration, so each
	// of the two has a key driver of its own.
	switch rootFor {
	case "":
	case "mint":
		all = append(all, sealer.RootKeySlot(installation, purpose.Encrypt))
	case "serve":
		all = append(all, sealer.RootKeySlot(installation, purpose.Decrypt))
	default:
		return nil, fmt.Errorf("purposes: --root-for %q: mint or serve", rootFor)
	}
	if rootFor == "mint" {
		// A minter holds the root and nothing else.
		all = all[len(all)-1:]
	}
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
