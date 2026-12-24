// Command signin signs a test identity in to a site behind session and checks the site (decision 0059). It is for test
// identity providers and test sites; `smoke` alone needs no identity and may be pointed at any site.
//
//	signin check --config FILE [--browser URL]          the standard list: PASS, FAIL or BLOCKED for each check
//	signin smoke [--api PATH] SITE                      the signed-out checks, with no identity
//	signin login --config FILE [--as ROLE] --out FILE   a session for another test tool (Playwright storageState or a cookie)
//	signin token --config FILE [--as ROLE]              a test identity's access token, on stdout
//	signin version
//
// Every command takes --ca FILE and --resolve ADDRESS. The exit status of check and smoke is 0 when every check passed or was
// declared blocked by the product file, 1 when one failed, 2 when one was blocked otherwise or none passed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/truvity/session/internal/signintool"
)

var version = "0.0.0-dev"

const usage = "usage: signin check|smoke|login|token|version [flags]"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code, err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "signin:", signintool.Redact(err.Error()))
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

// writeSecret puts b in a new file of mode 0600 and renames it to path: an existing file's mode is not kept, and a
// symbolic link at path is replaced, not followed.
func writeSecret(path string, b []byte) (err error) {
	// CreateTemp makes the file with O_EXCL and mode 0600.
	f, err := os.CreateTemp(filepath.Dir(path), ".signin-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func run(ctx context.Context, args []string, w io.Writer) (int, error) {
	if len(args) == 0 {
		return 1, errors.New(usage)
	}
	cmd := args[0]
	if cmd == "version" {
		_, err := fmt.Fprintln(w, version)
		return 0, err
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	var o signintool.Options
	fs.StringVar(&o.CA, "ca", "", "a PEM file of the certificate authority of the site or the issuer")
	fs.StringVar(&o.Resolve, "resolve", "", "an address to connect to instead of the DNS answer for the site's host")
	var config, role, format, out, api string
	switch cmd {
	case "check":
		fs.StringVar(&config, "config", "signin.yaml", "the product file")
		fs.StringVar(&o.Browser, "browser", "", "the DevTools address of a headless Chromium, such as http://127.0.0.1:9222")
	case "smoke":
		fs.StringVar(&api, "api", "/", "a path that a signed-out API call gets 401 on")
	case "login":
		fs.StringVar(&config, "config", "signin.yaml", "the product file")
		fs.StringVar(&role, "as", signintool.RoleUser, "the identity of the product file")
		fs.StringVar(&format, "format", signintool.FormatPlaywright, "playwright or cookie")
		fs.StringVar(&out, "out", "", "the file to write the session to, mode 0600 (required: it is a live credential)")
	case "token":
		fs.StringVar(&config, "config", "signin.yaml", "the product file")
		fs.StringVar(&role, "as", signintool.RoleUser, "the identity of the product file")
	default:
		return 1, errors.New(usage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 1, err
	}
	if cmd == "smoke" {
		if fs.NArg() != 1 {
			return 1, errors.New("smoke takes one site, after the flags")
		}
		return signintool.Smoke(ctx, w, fs.Arg(0), api, o)
	}
	if fs.NArg() != 0 {
		return 1, fmt.Errorf("%s: unexpected arguments", cmd)
	}
	c, err := signintool.Load(config)
	if err != nil {
		return 1, err
	}
	switch cmd {
	case "check":
		return signintool.Check(ctx, w, c, o)
	case "login":
		if out == "" {
			return 1, errors.New("login: --out is required")
		}
		b, err := signintool.Login(ctx, c, role, format, o)
		if err != nil {
			return 1, err
		}
		return 0, writeSecret(out, b)
	default:
		t, err := signintool.Token(ctx, c, role, o)
		if err != nil {
			return 1, err
		}
		_, err = fmt.Fprintln(w, t)
		return 0, err
	}
}
