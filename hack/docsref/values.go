package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

var charts = []string{"session", "session-infra"}

// schema is the part of a values.schema.json that the page reads.
type schema struct {
	Type        any                `json:"type"`
	Enum        []string           `json:"enum"`
	Description string             `json:"description"`
	Properties  map[string]*schema `json:"properties"`
	Ref         string             `json:"$ref"`
	Definitions map[string]*schema `json:"definitions"`
}

// entry is one value of a chart, or a group of values that has a comment of its own (group).
type entry struct {
	path, kind, def, note string
	enum                  []string
	group                 bool
}

type chartValues struct {
	name, intro string
	entries     []entry
}

// comments are the comments of a values.yaml by the line of the key they explain: the lines above it, and the one after it with
// the lines that continue it.
type comments struct {
	intro string
	lines []string
	used  map[int]bool
}

// hashAt is where the comment of a line starts, or -1: a # at the start or after a blank, outside quotes.
func hashAt(line string) int {
	var quote rune
	for i, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		case r == '#' && (i == 0 || line[i-1] == ' '):
			return i
		}
	}
	return -1
}

func onlyComment(line string) bool { return strings.HasPrefix(strings.TrimSpace(line), "#") }

func text(line string) string { return strings.TrimPrefix(line[hashAt(line)+1:], " ") }

func readComments(src string) *comments {
	c := &comments{lines: strings.Split(src, "\n"), used: map[int]bool{}}
	// The comment at the top of the file that a blank line ends is the chart's own. Indented lines in it are an example.
	var intro []string
	fenced := false
	n := 0
	for n < len(c.lines) && onlyComment(c.lines[n]) {
		t := text(c.lines[n])
		if indented := strings.HasPrefix(t, "  "); indented != fenced {
			intro = append(intro, "```")
			fenced = indented
		}
		intro = append(intro, strings.TrimPrefix(t, "  "))
		c.used[n] = true
		n++
	}
	if fenced {
		intro = append(intro, "```")
	}
	c.intro = strings.Join(intro, "\n")
	return c
}

// of is the comment of the key on line n (from 0), whose indentation is indent.
func (c *comments) of(n, indent int) string {
	var parts []string
	first := n
	for first > 0 && onlyComment(c.lines[first-1]) && !c.used[first-1] {
		first--
	}
	for i := first; i < n; i++ {
		parts = append(parts, text(c.lines[i]))
		c.used[i] = true
	}
	if at := hashAt(c.lines[n]); at >= 0 {
		parts = append(parts, text(c.lines[n]))
		for i := n + 1; i < len(c.lines) && onlyComment(c.lines[i]) && hashAt(c.lines[i]) >= at && hashAt(c.lines[i]) > indent; i++ {
			parts = append(parts, text(c.lines[i]))
			c.used[i] = true
		}
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	// The lines above and the comment after the key are two texts: a stop stands between them.
	above := strings.TrimSpace(strings.Join(parts[:n-first], " "))
	return strings.TrimSpace(stop(above) + " " + strings.Join(parts[n-first:], " "))
}

func readChart(root, name string) (chartValues, error) {
	out := chartValues{name: name}
	dir := filepath.Join(root, "charts", name)
	src, err := os.ReadFile(filepath.Join(dir, "values.yaml")) //nolint:gosec // G304: a chart of the repository
	if err != nil {
		return out, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "values.schema.json")) //nolint:gosec // G304: a chart of the repository
	if err != nil {
		return out, err
	}
	var s schema
	if err := json.Unmarshal(raw, &s); err != nil {
		return out, fmt.Errorf("%s: schema: %w", name, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return out, fmt.Errorf("%s: values: %w", name, err)
	}
	c := readComments(string(src))
	out.intro = c.intro
	out.entries, err = walk(c, &s, &s, doc.Content[0], "")
	if err != nil {
		return out, fmt.Errorf("%s: %w", name, err)
	}
	var bare []string
	for _, e := range out.entries {
		if strings.TrimSpace(e.note) == "" {
			bare = append(bare, e.path)
		}
	}
	if len(bare) > 0 {
		return out, fmt.Errorf("chart %s: %s: no comment in values.yaml and no description in values.schema.json", name, strings.Join(bare, ", "))
	}
	return out, nil
}

// walk lists the values under a mapping of values.yaml. A map whose keys the schema names is a group of values; any other map is
// one value.
func walk(c *comments, root, s *schema, node *yaml.Node, prefix string) ([]entry, error) {
	var out []entry
	seen := map[string]bool{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		path := prefix + key.Value
		seen[key.Value] = true
		p := root.resolve(s.Properties[key.Value])
		if p == nil {
			return nil, fmt.Errorf("%s is in values.yaml and not in the schema", path)
		}
		note := c.of(key.Line-1, key.Column-1)
		if p.Description != "" {
			note = strings.TrimSpace(stop(note) + " " + p.Description)
		}
		if value.Kind == yaml.MappingNode && len(value.Content) > 0 && p.Properties != nil {
			if note != "" {
				out = append(out, entry{path: path, note: note, group: true})
			}
			children, err := walk(c, root, p, value, path+".")
			if err != nil {
				return nil, err
			}
			out = append(out, children...)
			continue
		}
		def, err := flow(value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, entry{path: path, kind: p.kind(), def: def, note: note, enum: p.Enum})
	}
	// What the schema takes and values.yaml does not write.
	var rest []string
	for name := range s.Properties {
		if !seen[name] && name != "global" {
			rest = append(rest, name)
		}
	}
	slices.Sort(rest)
	for _, name := range rest {
		p := root.resolve(s.Properties[name])
		out = append(out, entry{path: prefix + name, kind: p.kind(), note: p.Description, enum: p.Enum})
	}
	return out, nil
}

func (s *schema) resolve(p *schema) *schema {
	if p == nil {
		return nil
	}
	if name, ok := strings.CutPrefix(p.Ref, "#/definitions/"); ok {
		return s.Definitions[name]
	}
	return p
}

func (s *schema) kind() string {
	name := func(v any) string {
		switch v {
		case "array":
			return "list"
		case "object":
			return "map"
		}
		return fmt.Sprint(v)
	}
	switch t := s.Type.(type) {
	case nil:
		if len(s.Enum) > 0 {
			return "string"
		}
		return "any"
	case []any:
		var names []string
		for _, v := range t {
			names = append(names, name(v))
		}
		return strings.Join(names, " or ")
	default:
		return name(t)
	}
}

// flow is a default as one line of YAML.
func flow(n *yaml.Node) (string, error) {
	var plain func(*yaml.Node)
	plain = func(n *yaml.Node) {
		n.HeadComment, n.LineComment, n.FootComment = "", "", ""
		if n.Kind != yaml.ScalarNode {
			n.Style = yaml.FlowStyle
		}
		for _, child := range n.Content {
			plain(child)
		}
	}
	plain(n)
	if n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
		b, err := json.Marshal(n.Value)
		return string(b), err
	}
	b, err := yaml.Marshal(n)
	return strings.TrimSpace(string(b)), err
}

// byDigest is an image named by digest: its registry and path, then the name and the tag, which are what a reader needs.
var byDigest = regexp.MustCompile(`(?:[^\s"{}\[\],]*/)?([a-z0-9._-]+):([A-Za-z0-9._-]+)@sha256:[0-9a-f]{64}`)

// defaultOf is how a default is written. An image by digest is another program's, pinned: it is named by its name and release, and
// its address stays in values.yaml.
func defaultOf(def string) string {
	switch m := byDigest.FindStringSubmatch(def); {
	case def == "":
		return "no default"
	case m != nil:
		what := "default"
		if strings.HasPrefix(def, "{image: ") {
			what = "default `image`"
		}
		return fmt.Sprintf("%s: the image `%s` %s, pinned by digest (not the image of session)", what, m[1], m[2])
	}
	return "default `" + def + "`"
}

func renderValues(root string) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, generated, "charts/*/values.yaml and values.schema.json")
	b.WriteString("# The chart values\n\n")
	b.WriteString("Every value of the two charts, with its type and default. [`session`](#the-chart-session) is the service and its minting " +
		"job; [`session-infra`](#the-chart-session-infra) is what it needs around it. The charts refuse a key that they do not know. " +
		"Where each is used: [install.md](../install.md).\n")
	for _, name := range charts {
		c, err := readChart(root, name)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "\n## The chart %s\n\n%s\n", name, prose(c.intro))
		// The single values of the top level first, then each group under its own heading.
		var groups []string
		top := map[string][]entry{}
		for _, e := range c.entries {
			head, _, nested := strings.Cut(e.path, ".")
			if !nested && !e.group {
				head = ""
			}
			if _, ok := top[head]; !ok && head != "" {
				groups = append(groups, head)
			}
			top[head] = append(top[head], e)
		}
		fmt.Fprintf(&b, "\n### %s: top-level values\n", name)
		writeEntries(&b, name, top[""])
		for _, g := range groups {
			fmt.Fprintf(&b, "\n### %s: %s\n", name, g)
			writeEntries(&b, name, top[g])
		}
	}
	return b.Bytes(), nil
}

// prose makes the comment at the top of a chart into Markdown, leaving its examples as they are.
func prose(intro string) string {
	parts := strings.Split(intro, "```")
	for i := 0; i < len(parts); i += 2 {
		if t := strings.TrimSpace(parts[i]); t != "" {
			parts[i] = "\n" + sentence(t) + "\n"
		}
	}
	return strings.TrimSpace(strings.Join(parts, "```"))
}

// linked is a name in bold that is a link to itself, with an id of its own.
func linked(id, name string) string {
	return fmt.Sprintf(`<a id="%s"></a>[**`+"`%s`"+`**](#%s)`, id, name, id)
}

// writeEntries writes the values of a chart, each with the id CHART.PATH.
func writeEntries(b *bytes.Buffer, chart string, entries []entry) {
	for _, e := range entries {
		name := linked(chart+"."+e.path, e.path)
		if e.group {
			fmt.Fprintf(b, "\n%s (group): %s\n", name, sentence(e.note))
			continue
		}
		kind := e.kind
		if len(e.enum) > 0 {
			var values []string
			for _, v := range e.enum {
				if v != "" {
					values = append(values, "`"+v+"`")
				}
			}
			kind = "one of " + strings.Join(values, ", ")
		}
		fmt.Fprintf(b, "\n%s · %s · %s\n\n%s\n", name, kind, defaultOf(e.def), sentence(e.note, e.enum...))
	}
}
