package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/truvity/atoom/key/purpose"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/signin"
)

// purposesCmd writes the declaration of the key purposes of an installation (decision 0044): the JSON file that a key driver's
// --purposes takes (atoom's key/software and key/yubikeypiv thin mains), so that the driver holds, and offers session, the keys
// session asks for with --key-socket. A driver serves only the purposes its host declared, and the purposes session asks for are the
// four signing slots of each --site and the installation's wrapping key (wrapping-<installation>). The driver scopes nothing by caller: every uid its guard
// admits may use every purpose it declares, so a purpose of another client of the same driver is declared beside these, never the
// same name.
func purposesCmd(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("purposes", flag.ContinueOnError)
	var sites, slots listFlag
	var installation string
	fs.Var(&sites, "site", "a site of the installation (as `session serve --site`), repeatable; at least one")
	fs.StringVar(&installation, "installation", "", "the installation's name (as `session serve --installation`): its wrapping key's purpose is "+
		"wrapping-NAME. Required with two or more --site; with one it is the site's name")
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
	set, err := declarations(installation, sites, slots)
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

// declarations are the purposes of the installation of the sites, with the PIV slots that --slot names. An installation that is not
// named is the one site's name, as `session serve` takes it (decision 0039, D11).
func declarations(installation string, sites, slots []string) (*purpose.Set, error) {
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
	all := append(sealer.KeySlots(installation), signin.KeySlots(sites...)...)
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
