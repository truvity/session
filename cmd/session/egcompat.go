package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/truvity/session/internal/egcompat"
)

// fromSecurityPolicy is `session from-securitypolicy`, the level-1 drop-in for Envoy Gateway's OIDC filter (decision 0041): it reads
// a SecurityPolicy with oidc and/or jwt and the HTTPRoute it protects, and writes the site file, the extAuth SecurityPolicy, the
// HTTPRoute of /_session/, the text to register the client again, and a report of every field it could not carry over. It reads
// files only: no cluster, no issuer, no network.
func fromSecurityPolicy(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("from-securitypolicy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var o egcompat.Options
	fs.StringVar(&o.PolicyName, "name", "", "the SecurityPolicy to convert, when the input has several")
	fs.StringVar(&o.Site, "site", "", "the site's name (the cookie is __Host-<site>); default: the policy's name")
	fs.StringVar(&o.Host, "host", "", "the site's host; default: the HTTPRoute's first hostname")
	fs.StringVar(&o.ClientID, "client-id", "", "the site's client id at the issuer, in place of the policy's; default: oidc.clientID")
	fs.BoolVar(&o.NoPAR, "no-par", false, "the sign-in issuer has no pushed authorization request endpoint (sluis v1): write client.par: unavailable")
	fs.StringVar(&o.SessionService, "session-service", "session", "the name of session's Service in the cluster")
	out := fs.String("out-dir", "", "write the files here; without it every file is printed, one after the other")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(fs.Output(), "usage: session from-securitypolicy [flags] FILE...   (FILE - is standard input; YAML with the SecurityPolicy and its HTTPRoute)")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("from-securitypolicy: no file")
	}
	var in egcompat.Input
	for _, name := range fs.Args() {
		r := stdin
		if name != "-" {
			f, err := os.Open(name) //nolint:gosec // G304: the manifest the person names
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			r = f
		}
		if err := egcompat.Read(&in, r); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	res, err := egcompat.Generate(&in, o)
	if err != nil {
		return fmt.Errorf("from-securitypolicy: %w", err)
	}
	if *out == "" {
		for _, f := range res.Files {
			_, _ = fmt.Fprintf(stdout, "# ===== %s =====\n%s\n", f.Name, f.Data)
		}
		return nil
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return err
	}
	for _, f := range res.Files {
		if err := os.WriteFile(filepath.Join(*out, f.Name), f.Data, 0o600); err != nil {
			return err
		}
	}
	rep := res.Report
	_, _ = fmt.Fprintf(stdout, "site %s (%s): %d files in %s\nreport: %d carried, %d mapped, %d not carried, %d refused (level 2), %d open, %d notes; read %s first\n",
		res.Site, res.Host, len(res.Files), *out, rep.Count(egcompat.Carried), rep.Count(egcompat.Mapped), rep.Count(egcompat.NotCarried),
		rep.Count(egcompat.Refused), rep.Count(egcompat.Open), rep.Count(egcompat.Note), filepath.Join(*out, egcompat.FileReport))
	return nil
}
