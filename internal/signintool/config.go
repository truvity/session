// Package signintool is the work of the signin command (decision 0059): it signs a test identity in to a site behind
// session the way a browser does, and checks what a signed-in and a signed-out caller get. It depends on session's public
// contract only: the paths under /_session/, the CSRF header and the cookie.
package signintool

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Config is the file a product brings: its site, its test identities and the few paths the checks use.
type Config struct {
	// Site is the origin of the site, https://host[:port].
	Site string `yaml:"site"`
	// Issuer is the identity provider that the site signs people in at. A test identity's password is sent to its origin and
	// nowhere else.
	Issuer string `yaml:"issuer"`
	// Cookie is the name of the site's session cookie, __Host-<site name>.
	Cookie string `yaml:"cookie"`
	// API is a path that a signed-out caller gets 401 on and the identity "user" gets 200 on.
	API string `yaml:"api"`
	// Change is a path that takes a POST from a signed-in person: the CSRF check.
	Change string `yaml:"change,omitempty"`
	// Restricted is a path that the identity "user" may open and the identity "outsider" may not.
	Restricted string `yaml:"restricted,omitempty"`
	// Identities are the test people, by role: "user", and "outsider" for Restricted.
	Identities map[string]Identity `yaml:"identities"`
	// Button is the one real click of the browser check.
	Button *Button `yaml:"button,omitempty"`
	// Token is how `signin token` gets a test identity's access token.
	Token *TokenClient `yaml:"token,omitempty"`
	// BackChannel is the realm's admin API, for the check of the back-channel logout. For a throwaway realm only.
	BackChannel *Admin `yaml:"backchannel,omitempty"`
	// Blocked names the checks this product cannot run, with the reason. They are reported BLOCKED and do not fail the run.
	Blocked map[string]string `yaml:"blocked,omitempty"`
}

// Identity is one test person. With says who proves it: "password" (the default), at the identity provider's form.
type Identity struct {
	With        string `yaml:"with,omitempty"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password,omitempty"`
	PasswordEnv string `yaml:"passwordEnv,omitempty"`
}

// Button is a page of the product and one element of it whose click changes something.
type Button struct {
	Page     string `yaml:"page"`
	Selector string `yaml:"selector"`
	// Request is the path of the call that the click makes.
	Request string `yaml:"request"`
}

// TokenClient is a public client of the realm with the authorization code flow and PKCE.
type TokenClient struct {
	// Issuer is the realm of the client; the product file's issuer when empty.
	Issuer   string `yaml:"issuer,omitempty"`
	Client   string `yaml:"client"`
	Redirect string `yaml:"redirect"`
	// Route is a path of the site that takes the token as a bearer, for the check of it. Optional.
	Route string `yaml:"route,omitempty"`
}

// Admin is a Keycloak realm's admin API and a person who may use it.
type Admin struct {
	URL         string `yaml:"url"`
	Realm       string `yaml:"realm"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password,omitempty"`
	PasswordEnv string `yaml:"passwordEnv,omitempty"`
}

// The roles of Identities.
const (
	RoleUser     = "user"
	RoleOutsider = "outsider"
)

// Load reads and checks a product's file. An unknown key is refused.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the file the operator names
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// quoted is what a YAML error copies out of the file, which may be a password.
var quoted = regexp.MustCompile("(?s)`.*`|'.*'")

// Parse checks a product's file.
func Parse(raw []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, errors.New("the product file: " + quoted.ReplaceAllString(err.Error(), "[value]"))
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the product file: one YAML document only")
	}
	origin, err := Origin(c.Site)
	if err != nil {
		return nil, fmt.Errorf("the product file: site: %w", err)
	}
	c.Site = origin
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("the product file: %w", err)
	}
	for role, id := range c.Identities {
		if id.Password == "" && id.PasswordEnv != "" {
			id.Password = os.Getenv(id.PasswordEnv)
			c.Identities[role] = id
		}
	}
	if _, ok := c.Identities[RoleUser]; !ok {
		return nil, errors.New("the product file: identities.user is required")
	}
	if a := c.BackChannel; a != nil && a.Password == "" && a.PasswordEnv != "" {
		a.Password = os.Getenv(a.PasswordEnv)
	}
	for name := range c.Blocked {
		if !slices.Contains(CheckNames, name) {
			return nil, fmt.Errorf("the product file: blocked: %q is not a check (%s)", name, strings.Join(CheckNames, ", "))
		}
	}
	return &c, nil
}

// check refuses the addresses and paths that would send a credential, or a request, anywhere but where the file says.
func (c *Config) check() error {
	if err := checkBase(c.Issuer); err != nil {
		return fmt.Errorf("issuer: %w", err)
	}
	if !strings.HasPrefix(c.Cookie, "__Host-") {
		return errors.New("cookie: the name of the site's session cookie, __Host-<site name>")
	}
	paths := map[string]string{"api": c.API}
	optional := func(name, p string) {
		if p != "" {
			paths[name] = p
		}
	}
	optional("change", c.Change)
	optional("restricted", c.Restricted)
	if b := c.Button; b != nil {
		paths["button.page"], paths["button.request"] = b.Page, b.Request
	}
	if t := c.Token; t != nil {
		optional("token.route", t.Route)
		if t.Issuer == "" {
			t.Issuer = c.Issuer
		}
		if err := checkBase(t.Issuer); err != nil {
			return fmt.Errorf("token.issuer: %w", err)
		}
	}
	for name, p := range paths {
		if err := checkPath(p); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if a := c.BackChannel; a != nil {
		if err := checkBase(a.URL); err != nil {
			return fmt.Errorf("backchannel.url: %w", err)
		}
	}
	return nil
}

// Origin is the origin of a site given as https://host or as a bare host.
func Origin(s string) (string, error) {
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" {
		return "", errors.New("an https origin, such as https://site.example")
	}
	return "https://" + strings.TrimSuffix(u.Host, ":443"), nil
}

// secrets are the values of the file that must never reach a log.
func (c *Config) secrets() []string {
	var out []string
	for _, id := range c.Identities {
		out = append(out, id.Password)
	}
	if c.BackChannel != nil {
		out = append(out, c.BackChannel.Password)
	}
	return out
}
