package egcompat

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"

	"go.yaml.in/yaml/v3"
)

// Doc is one manifest read: the kind's name and namespace, and the document as a map.
type Doc struct {
	Name, Namespace string
	Body            map[string]any
}

// Input is the manifests read: the SecurityPolicies and the HTTPRoutes among them. Other kinds are ignored and counted.
type Input struct {
	Policies []*Doc
	Routes   []*Doc
	Ignored  []string // kinds read and not used, once each, sorted
}

// Read reads YAML documents (several to a stream, and a v1 List) and keeps the SecurityPolicies and the HTTPRoutes.
func Read(in *Input, r io.Reader) error {
	b, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var m map[string]any
		if err := dec.Decode(&m); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("manifest: %w", err)
		}
		in.add(m)
	}
}

func (in *Input) add(m map[string]any) {
	if m == nil {
		return
	}
	kind, _ := m["kind"].(string)
	if items, ok := m["items"].([]any); ok && (kind == "List" || kind == "") {
		for _, it := range items {
			if im, ok := it.(map[string]any); ok {
				in.add(im)
			}
		}
		return
	}
	meta, _ := m["metadata"].(map[string]any)
	d := &Doc{Body: m}
	d.Name, _ = meta["name"].(string)
	d.Namespace, _ = meta["namespace"].(string)
	switch kind {
	case "SecurityPolicy":
		in.Policies = append(in.Policies, d)
	case "HTTPRoute":
		in.Routes = append(in.Routes, d)
	default:
		if kind != "" && !slices.Contains(in.Ignored, kind) {
			in.Ignored = append(in.Ignored, kind)
			slices.Sort(in.Ignored)
		}
	}
}

// obj is a map of a manifest that notes which keys were read, so that what is left is reported: a field the generator does not
// know is named, never dropped without a word.
type obj struct {
	path string
	m    map[string]any
	seen map[string]bool
}

func asObj(path string, v any) *obj {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return &obj{path: path, m: m, seen: map[string]bool{}}
}

func (o *obj) at(k string) string {
	if o.path == "" {
		return k
	}
	return o.path + "." + k
}

// take marks the key as read and returns its value.
func (o *obj) take(k string) (any, bool) {
	if o == nil {
		return nil, false
	}
	v, ok := o.m[k]
	if ok {
		o.seen[k] = true
	}
	return v, ok && v != nil
}

// skip marks keys as read without reading them: the line that says why a whole part is left out covers them.
func (o *obj) skip(keys ...string) {
	for _, k := range keys {
		o.take(k)
	}
}

func (o *obj) has(k string) bool { _, ok := o.take(k); return ok }

func (o *obj) child(k string) *obj {
	v, ok := o.take(k)
	if !ok {
		return nil
	}
	return asObj(o.at(k), v)
}

func (o *obj) str(k string) (string, bool) {
	v, ok := o.take(k)
	s, isStr := v.(string)
	return s, ok && isStr
}

// flag reads a boolean: its value, and whether it is set.
func (o *obj) flag(k string) (val, set bool) {
	v, ok := o.take(k)
	b, isBool := v.(bool)
	return b, ok && isBool
}

func (o *obj) strs(k string) []string {
	v, _ := o.take(k)
	list, _ := v.([]any)
	var out []string
	for _, e := range list {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (o *obj) objs(k string) []*obj {
	v, _ := o.take(k)
	list, _ := v.([]any)
	var out []*obj
	for i, e := range list {
		if c := asObj(fmt.Sprintf("%s[%d]", o.at(k), i), e); c != nil {
			out = append(out, c)
		}
	}
	return out
}

// rest returns the paths of the keys not read, sorted.
func (o *obj) rest() []string {
	if o == nil {
		return nil
	}
	var out []string
	for k := range o.m {
		if !o.seen[k] {
			out = append(out, o.at(k))
		}
	}
	slices.Sort(out)
	return out
}
