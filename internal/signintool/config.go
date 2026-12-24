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
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Config is the file a product brings: its site, its test identities and the few paths the checks use.
type Config struct {
	// Site is the origin of the site, https://host[:port].
	Site string `yaml:"site"`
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
}

// TokenClient is a public client of the realm with the authorization code flow and PKCE.
type TokenClient struct {
	Issuer   string `yaml:"issuer"`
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

// Parse checks a product's file.
func Parse(raw []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("the product file: %w", err)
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
	for name, p := range map[string]string{"api": c.API, "change": c.Change, "restricted": c.Restricted} {
		if p == "" && name != "api" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("the product file: %s: a path that starts with /", name)
		}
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
