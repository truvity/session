package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// commands are the commands of session and what each is for. The list is held to the program's usage line.
var commands = []struct{ name, purpose string }{
	{"serve", "The service: the sign-in paths and the check that the proxy asks."},
	{"authorizer", "The authorizer of AWS API Gateway, as a Lambda function."},
	{"mint", "Makes the signing generations that are missing, and ends. A scheduler runs it."},
	{"ring show", "Prints the rings of signing keys."},
	{"ring revoke", "Revokes one signing key, at once and for good."},
	{"data-keys rotate", "Makes new data keys for what the sites seal, when release notes or an alert ask for it. Nobody is signed out."},
	{"site erase", "Offboards one site: a dry run, or with --confirm the erasure of its data."},
	{"check", "Checks site files before you deploy them."},
	{"purposes", "Prints the key purposes that a key driver over a socket must declare."},
	{"from-securitypolicy", "Makes a site file and its manifests from an Envoy Gateway SecurityPolicy."},
	{"catalogue", "Prints the catalogue of session's audit records, for the audit writer."},
	{"version", "Prints the version."},
}

// cliFlag is one flag as `-h` prints it: its value's name ("" for a switch), its default ("" for none) and its help.
type cliFlag struct{ name, value, def, help string }

var (
	flagLine    = regexp.MustCompile(`^  -([A-Za-z0-9-]+)(?: ([^\t]+))?(?:\t(.*))?$`)
	flagDefault = regexp.MustCompile(`(?s) \(default (.*)\)$`)
	usageLine   = regexp.MustCompile(`usage: session ([a-z|-]+)`)
)

// parseHelp reads what flag.PrintDefaults prints.
func parseHelp(out string) []cliFlag {
	var flags []cliFlag
	open := false
	for _, line := range strings.Split(out, "\n") {
		if m := flagLine.FindStringSubmatch(line); m != nil {
			flags = append(flags, cliFlag{name: m[1], value: m[2], help: m[3]})
			open = true
		} else if rest, ok := strings.CutPrefix(line, "    \t"); ok && open {
			flags[len(flags)-1].help += " " + rest
		} else {
			open = false
		}
	}
	for i := range flags {
		f := &flags[i]
		if m := flagDefault.FindStringSubmatch(f.help); m != nil {
			f.def = strings.Trim(m[1], `"`)
			f.help = strings.TrimSuffix(f.help, m[0])
		}
		f.help = strings.TrimSpace(f.help)
	}
	return flags
}

// helpOf builds session and asks every command for its flags.
func helpOf(root string) (map[string][]cliFlag, error) {
	dir, err := os.MkdirTemp("", "docsref-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	bin := filepath.Join(dir, "session")
	build := exec.Command("go", "build", "-o", bin, "./cmd/session") //nolint:gosec // G204: fixed arguments
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("build session: %w: %s", err, out)
	}
	// A command ends with a status of its own after -h; what counts is what it prints.
	output := func(args ...string) string {
		out, _ := exec.Command(bin, args...).CombinedOutput() //nolint:gosec // G204: the binary just built
		return string(out)
	}
	m := usageLine.FindStringSubmatch(output())
	if m == nil {
		return nil, fmt.Errorf("session prints no usage line")
	}
	var named []string
	for _, c := range commands {
		first, _, _ := strings.Cut(c.name, " ")
		named = append(named, first)
	}
	for _, n := range strings.Split(m[1], "|") {
		if !slices.Contains(named, n) {
			return nil, fmt.Errorf("session has a command %q that hack/docsref/cli.go does not name", n)
		}
	}
	help := map[string][]cliFlag{}
	for _, c := range commands {
		if c.name == "version" {
			continue
		}
		help[c.name] = parseHelp(output(append(strings.Fields(c.name), "-h")...))
		if len(help[c.name]) == 0 {
			return nil, fmt.Errorf("session %s -h prints no flag", c.name)
		}
		if err := checkHelp(c.name, help[c.name]); err != nil {
			return nil, err
		}
	}
	return help, nil
}

// checkHelp refuses a flag that says nothing about itself.
func checkHelp(command string, flags []cliFlag) error {
	for _, f := range flags {
		if f.help == "" {
			return fmt.Errorf("session %s: the flag --%s has no help text", command, f.name)
		}
	}
	return nil
}

// noMemoryStore are the commands that refuse the store in memory. The list is held to the source.
var noMemoryStore = []string{"authorizer", "mint", "ring show", "ring revoke", "data-keys rotate", "site erase"}

// group are the flags that the same commands take.
type group struct {
	commands []string
	flags    []cliFlag
}

func (g group) title() string { return "Flags of " + list(g.commands) }

func list(s []string) string {
	if len(s) == 1 {
		return s[0]
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

// anchor is the heading's id, as GitHub and the site make it.
func anchor(title string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(title), ",", ""), " ", "-")
}

func renderCLI(root string) ([]byte, error) {
	help, err := helpOf(root)
	if err != nil {
		return nil, err
	}
	// Which commands take each flag, the same in name, value, default and help.
	takes := map[cliFlag][]string{}
	var all []cliFlag
	ignored := map[string][]string{}
	for _, c := range commands {
		for _, f := range help[c.name] {
			if strings.HasPrefix(f.help, "ignored:") {
				ignored[c.name] = append(ignored[c.name], "`--"+f.name+"`")
				continue
			}
			if takes[f] == nil {
				all = append(all, f)
			}
			takes[f] = append(takes[f], c.name)
		}
	}
	own := map[string][]cliFlag{}
	var shared []group
	for _, f := range all {
		cs := takes[f]
		if len(cs) == 1 {
			own[cs[0]] = append(own[cs[0]], f)
			continue
		}
		i := slices.IndexFunc(shared, func(g group) bool { return slices.Equal(g.commands, cs) })
		if i < 0 {
			shared = append(shared, group{commands: cs})
			i = len(shared) - 1
		}
		shared[i].flags = append(shared[i].flags, f)
	}
	slices.SortStableFunc(shared, func(a, b group) int { return len(b.commands) - len(a.commands) })

	var b bytes.Buffer
	fmt.Fprintf(&b, generated, "the flags that `session <command> -h` prints")
	b.WriteString("# The `session` command line\n\n")
	b.WriteString("Every command of `session` and its flags. `session <command> -h` prints the same. A flag is written `--name value`; " +
		"`-name` works too. A flag that several commands take stands once, under [the shared flags](#shared-flags). " +
		"A switch has no value.\n\n")
	b.WriteString("| Command | Purpose |\n| --- | --- |\n")
	for _, c := range commands {
		fmt.Fprintf(&b, "| [`%s`](#%s) | %s |\n", c.name, anchor("session "+c.name), codeFlags(c.purpose))
	}
	for _, c := range commands {
		fmt.Fprintf(&b, "\n## session %s\n\n%s\n", c.name, codeFlags(c.purpose))
		if c.name == "from-securitypolicy" {
			b.WriteString("\nIt takes one or more files after the flags; `-` is standard input.\n")
		}
		var links []string
		for _, g := range shared {
			if slices.Contains(g.commands, c.name) {
				links = append(links, fmt.Sprintf("[%s](#%s)", g.title(), anchor(g.title())))
			}
		}
		if len(links) > 0 {
			fmt.Fprintf(&b, "\nShared flags that it takes: %s.\n", strings.Join(links, "; "))
		}
		// What a command does with a shared flag is not in the flag's declaration, so the page does not list it.
		if c.name != "serve" && len(links) > 0 {
			b.WriteString("\nIt does not use every shared flag that it takes. Some change only how `serve` answers or runs, " +
				"and are accepted here so that one set of flags serves both.\n")
		}
		if c.name == "data-keys rotate" {
			b.WriteString("\nIt writes no audit record, so it uses none of the audit flags. It locks its memory as `serve` does, and does not " +
				"start without. When to run it, and what each line of its output means: [Rotating the data keys](../key-rotation.md#rotating-the-data-keys).\n")
		}
		if slices.Contains(noMemoryStore, c.name) {
			b.WriteString("\nIt refuses `--memory-store-loses-everything`: that store is in the memory of one `serve`.\n")
		}
		if len(ignored[c.name]) > 0 {
			fmt.Fprintf(&b, "\nIt also accepts and ignores %s.\n", list(ignored[c.name]))
		}
		writeFlags(&b, strings.ReplaceAll(c.name, " ", "-"), own[c.name])
	}
	b.WriteString("\n## Shared flags\n")
	for _, g := range shared {
		fmt.Fprintf(&b, "\n### %s\n", g.title())
		writeFlags(&b, "flag", g.flags)
	}
	return b.Bytes(), nil
}

var flagWord = regexp.MustCompile(`--[a-z-]+`)

func codeFlags(s string) string { return flagWord.ReplaceAllString(s, "`$0`") }

// writeFlags writes a short table of the flags, and each explanation under it, where it has the width of the page. An
// explanation has the id SCOPE-NAME.
func writeFlags(b *bytes.Buffer, scope string, flags []cliFlag) {
	if len(flags) == 0 {
		return
	}
	b.WriteString("\n| Flag | Value | Default |\n| --- | --- | --- |\n")
	for _, f := range flags {
		value, def := f.value, "none"
		switch value {
		case "":
			value = "none (switch)"
		case "value":
			value = "string"
		}
		switch {
		case f.def == "0.0.0-dev":
			def = "the program's version"
		case f.def != "":
			def = "`" + f.def + "`"
		case f.value == "":
			def = "off"
		case f.value == "int":
			def = "`0`"
		}
		fmt.Fprintf(b, "| `--%s` | %s | %s |\n", f.name, value, def)
	}
	for _, f := range flags {
		fmt.Fprintf(b, "\n%s: %s\n", linked(scope+"-"+f.name, "--"+f.name), sentence(f.help))
	}
}
