package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/truvity/audit/emitter"
)

// CatalogueFile is the path, from the repository's root, of the committed catalogue (decision 0036): the payload of session's
// AuditCatalogue for the release CatalogueRelease, as the document the deployment publishes. `just catalogue` writes it and CI
// fails while it differs from Catalogue.
const CatalogueFile = "deploy/audit/audit-catalogue.json"

// CatalogueRelease is the release of the committed catalogue, 0.0.0, so that the file does not change with each release. audit's
// writer does not compare a record's release with it (audit record 0043, since writer 0.31.0): a record is judged by its action
// and its schema. A tagged release's catalogue is `session catalogue --release X.Y.Z`: the same table with that release.
const CatalogueRelease = "0.0.0"

// CatalogueItem is the id of the catalogue's one item: the kind AuditCatalogue is a singleton for each project (audit record 0015).
const CatalogueItem = "default"

// The catalogue's item, in the members of audit's AuditCatalogue ("Configuration kinds"): the release it covers, the version of
// the schema policy, the names of the actions and the schema documents. There is no action table in it, and session has no
// meters, so no action_meters.
type catalogue struct {
	Release string          `json:"release"`
	Policy  int             `json:"policy"`
	Actions []string        `json:"actions"`
	Schemas []catalogueFile `json:"schemas"`
}

// catalogueFile is one schema document (audit's AuditSchema): its file name, which the documents reference one another by, and
// its JSON text, the bytes that the schema policy was checked on.
type catalogueFile struct {
	Name string `json:"name"`
	JSON string `json:"json"`
}

// Catalogue is session's AuditCatalogue document for release, a plain document that nothing signs (decision 0051): the one item
// CatalogueItem, holding the release, the schema policy's version, the names of the actions and their schemas (defs.schema.json
// and one document for each action, nothing else), as indented JSON with a final newline. The actions and the schemas are in the
// order of their names, so the same table always gives the same bytes. It fails unless release is a semantic version, the table
// loads with its schemas, and the schemas pass the emitter's schema policy, so that a catalogue that a writer would refuse at its
// start is never made.
func Catalogue(release string) ([]byte, error) {
	if !emitter.ValidRelease(release) {
		return nil, fmt.Errorf("audit: the release %q is not a semantic version", release)
	}
	if _, err := Table(); err != nil {
		return nil, err
	}
	files := Schemas()
	if err := emitter.CheckPolicy(files); err != nil {
		return nil, fmt.Errorf("audit: the schemas fail the schema policy: %w", err)
	}
	c := catalogue{Release: release, Policy: emitter.PolicyVersion, Actions: []string{}}
	for _, r := range rows {
		c.Actions = append(c.Actions, r.Name)
	}
	slices.Sort(c.Actions)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		c.Schemas = append(c.Schemas, catalogueFile{Name: name, JSON: files[name]})
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]catalogue{CatalogueItem: c}); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
