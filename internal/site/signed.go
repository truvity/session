package site

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	atpolicy "github.com/truvity/atoom/policy"
	"go.yaml.in/yaml/v3"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/policy"
)

// Kind is the kind a signed site file names in its protected header (decision 0039, T3 B): the signed document of atoom's record
// 0019, as the policy bundle is, whose payload is the site file's YAML, byte for byte. It is not the bundle's kind, so a signed
// bundle is never taken for a site file nor a site file for a bundle, whoever signed it.
const Kind = "SessionSite"

// Publishers are the keys an installation pins for its site files (--site-publisher): the way the policy bundle is pinned in a site
// file, but pinned by the start-up flags, because the site file is itself what is signed. A key is pinned by the deployment and
// never by a document. The zero value pins nothing: every site file is then read as it is, which is how every installation reads
// them until it pins a publisher.
type Publishers struct {
	all    []atpolicy.Publisher
	bySite map[string][]atpolicy.Publisher
}

// Pin is one --site-publisher value, read: the site it is for (empty is every site without a pin of its own) and the key.
type Pin struct {
	Site string
	Key  atpolicy.Publisher
}

// ParsePin reads one value of --site-publisher, [SITE/]KID=FILE, with the PEM text of the key's file already read: the key is a
// P-384 public key (PEM, PUBLIC KEY), the same form as the site file's policy.verify_key.public_key. read gives the text of a file.
func ParsePin(value string, read func(path string) ([]byte, error)) (Pin, error) {
	name, path, ok := strings.Cut(value, "=")
	if !ok || name == "" || path == "" {
		return Pin{}, fmt.Errorf("--site-publisher %q: want [SITE/]KID=FILE, the file a P-384 public key in PEM", value)
	}
	site, kid := "", name
	if i := strings.IndexByte(name, '/'); i >= 0 {
		site, kid = name[:i], name[i+1:]
		if !core.ValidSiteName(site) {
			return Pin{}, fmt.Errorf("--site-publisher %q: %q is not a site name (1 to 32 lower-case letters, digits and '-')", value, site)
		}
	}
	if kid == "" || strings.ContainsAny(kid, "/= \t\r\n") {
		return Pin{}, fmt.Errorf("--site-publisher %q: the kid is the name the signature carries, with no '/', '=' or space", value)
	}
	text, err := read(path)
	if err != nil {
		return Pin{}, fmt.Errorf("--site-publisher %q: %w", value, err)
	}
	key, err := policy.PublisherFromPEM(kid, string(text))
	if err != nil {
		return Pin{}, fmt.Errorf("--site-publisher %q: %w", value, err)
	}
	return Pin{Site: site, Key: key}, nil
}

// NewPublishers pins the keys. A key without a site is pinned for every site that has no key of its own; a site that has one is
// verified under its own keys alone, so that a publisher of one site never signs for another. A kid is pinned once for one scope.
// sites, when not nil, is the set of site names the installation serves, and a key for a site outside it is refused; nil means an
// installation without --site, which has the one global form only.
func NewPublishers(pins []Pin, sites []string) (*Publishers, error) {
	p := &Publishers{bySite: map[string][]atpolicy.Publisher{}}
	seen := map[[2]string]bool{}
	for _, pin := range pins {
		k := [2]string{pin.Site, pin.Key.KID}
		if seen[k] {
			return nil, fmt.Errorf("--site-publisher: the kid %q is pinned twice%s", pin.Key.KID, forSite(pin.Site))
		}
		seen[k] = true
		if pin.Site == "" {
			p.all = append(p.all, pin.Key)
			continue
		}
		if sites == nil {
			return nil, fmt.Errorf("--site-publisher %s/%s: a key of one site needs --site (an installation without it has one site, whose key is the global form)",
				pin.Site, pin.Key.KID)
		}
		found := false
		for _, s := range sites {
			found = found || s == pin.Site
		}
		if !found {
			return nil, fmt.Errorf("--site-publisher %s/%s: %q is not a site this installation serves", pin.Site, pin.Key.KID, pin.Site)
		}
		p.bySite[pin.Site] = append(p.bySite[pin.Site], pin.Key)
	}
	return p, nil
}

func forSite(site string) string {
	if site == "" {
		return ""
	}
	return " for the site " + site
}

// Pinned says whether any key is pinned at all. From then on no site file is read unsigned: a site with no key of its own and no
// global key is not served.
func (p *Publishers) Pinned() bool { return p != nil && (len(p.all) > 0 || len(p.bySite) > 0) }

// For is the keys that verify the site file of a site: its own, or else the global ones.
func (p *Publishers) For(site string) []atpolicy.Publisher {
	if p == nil {
		return nil
	}
	if own := p.bySite[site]; len(own) > 0 {
		return own
	}
	return p.all
}

// Signed is a site file after Open: the YAML text, and when it was signed, which key signed it and the digest of the payload.
type Signed struct {
	// Text is the site file's YAML: the payload of a signed file, or the file itself.
	Text []byte
	// Signed says the file was a signed document and verified under a pinned key.
	Signed bool
	KIDs   []string
	Seq    uint64
	// Digest is the SHA-384 of the payload in lower-case hex; empty for a file that was not signed.
	Digest string
}

// Looks says whether doc is a signed document of atoom's format (a JSON object with payload and signatures) rather than the YAML of
// a site file. It decides only which message to give; the verification never depends on it.
func Looks(doc []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(doc, &top) != nil {
		return false
	}
	_, hasP := top["payload"]
	_, hasS := top["signatures"]
	return hasP && hasS
}

// Open turns the document of a site into its YAML. With keys pinned for the site, the document must be a signed document of the kind
// SessionSite whose signature verifies under one of them: an unsigned file, a file signed under another key, a tampered file and
// a document of another kind are all refused, with nothing of the file read. With no key pinned for the site, nothing is verified and
// the document is the YAML as before the signed file existed, which is the migration of an installation that has not pinned a
// publisher yet (decision 0039, T3 B); a signed document with no key to verify it is refused, with a message that says why, because
// its text is not a site file.
// When the installation pins a publisher at all, a site that has no key refuses the file, so that one site left out of the pins is
// not read unsigned beside the others.
func Open(doc []byte, site string, pubs *Publishers) (Signed, error) {
	keys := pubs.For(site)
	if len(keys) == 0 {
		if pubs.Pinned() {
			if site == "" {
				return Signed{}, errors.New("site file: the installation pins no key for this file, and pins keys for others")
			}
			return Signed{}, fmt.Errorf("site file of %q: no publisher key is pinned for this site, and the installation pins keys: "+
				"pin one for it (--site-publisher %s/KID=FILE) or for every site (--site-publisher KID=FILE)", site, site)
		}
		if Looks(doc) {
			return Signed{}, errors.New("site file: a signed document, and no publisher key is pinned: start with --site-publisher KID=FILE to verify it")
		}
		return Signed{Text: doc}, nil
	}
	v, err := atpolicy.VerifyDocument(doc, Kind, keys)
	if err != nil {
		var r *atpolicy.Refused
		if errors.As(err, &r) && !Looks(doc) {
			return Signed{}, fmt.Errorf("site file: not signed, and the publisher is pinned: the file must be a signed document of the kind %s (%w)", Kind, err)
		}
		return Signed{}, fmt.Errorf("site file: %w", err)
	}
	return Signed{Text: v.Payload, Signed: true, KIDs: v.KIDs, Seq: v.Seq, Digest: v.DigestHex()}, nil
}

// NameOf reads the name of a site file whatever its signature says, for `session check`, which verifies once it knows which site's
// keys apply. Nothing decides on what it returns except which keys to try, and the file is verified under them before it is read.
func NameOf(doc []byte) string {
	if Looks(doc) {
		var top struct {
			Payload string `json:"payload"`
		}
		if json.Unmarshal(doc, &top) == nil {
			if text, err := base64.RawURLEncoding.DecodeString(top.Payload); err == nil {
				doc = text
			}
		}
	}
	var f struct {
		Site string `yaml:"site"`
	}
	_ = yaml.Unmarshal(doc, &f)
	return f.Site
}
