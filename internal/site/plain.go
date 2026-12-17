package site

import (
	"encoding/json"
	"errors"

	"go.yaml.in/yaml/v3"
)

// ErrSigned is why a site file that is a signed document is refused (decision 0051).
var ErrSigned = errors.New("site file: this is a signed document (a JWS), and site files are plain YAML; signed site files were removed: " +
	"publish the YAML itself (what a signed file carried as its payload), and let the delivery path say who may change it")

// Looks says whether doc is a signed document of atoom's format (a JSON object with payload and signatures) rather than the YAML of
// a site file. It decides only which message to give.
func Looks(doc []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(doc, &top) != nil {
		return false
	}
	_, hasP := top["payload"]
	_, hasS := top["signatures"]
	return hasP && hasS
}

// Plain returns the site file as the YAML it is, or refuses it with ErrSigned when it is a signed document. Nothing about a site file
// is verified: its trust comes from who may write the source it is read from, and from the identity of the process that reads it
// (decision 0051).
func Plain(doc []byte) ([]byte, error) {
	if Looks(doc) {
		return nil, ErrSigned
	}
	return doc, nil
}

// NameOf reads the name of a site file, for `session check` and `session purposes`, which need it before they parse the file.
// Empty when the file cannot be read as YAML or names none.
func NameOf(doc []byte) string {
	var f struct {
		Site string `yaml:"site"`
	}
	_ = yaml.Unmarshal(doc, &f)
	return f.Site
}
