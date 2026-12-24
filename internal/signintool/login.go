package signintool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
)

// The formats of Login.
const (
	FormatPlaywright = "playwright"
	FormatCookie     = "cookie"
)

// Login signs the identity of a role in and returns the session for another test tool: a Playwright storageState, or one
// Cookie header line. Either is a live credential.
func Login(ctx context.Context, c *Config, role, format string, o Options) ([]byte, error) {
	id, ok := c.Identities[role]
	if !ok {
		return nil, fmt.Errorf("the product file has no identity %q", role)
	}
	if format != FormatPlaywright && format != FormatCookie {
		return nil, errors.New("--format: playwright or cookie")
	}
	rt, err := o.roundTripper(c.Site)
	if err != nil {
		return nil, err
	}
	p := newPerson(ctx, c.Site, rt)
	if _, err := signIn(p, c, id); err != nil {
		return nil, errors.New(Redact(err.Error(), c.secrets()...))
	}
	ck := p.sessionCookie(c.Cookie)
	if format == FormatCookie {
		return []byte(ck.Name + "=" + ck.Value + "\n"), nil
	}
	u, err := url.Parse(c.Site)
	if err != nil {
		return nil, err
	}
	state := map[string]any{"origins": []any{}, "cookies": []any{map[string]any{
		"name": ck.Name, "value": ck.Value, "domain": u.Hostname(), "path": "/", "expires": -1,
		"httpOnly": true, "secure": true, "sameSite": "Lax",
	}}}
	b, err := json.MarshalIndent(state, "", "  ")
	return append(b, '\n'), err
}

// Token is the access token of the identity of a role, for calls of an API with a bearer.
func Token(ctx context.Context, c *Config, role string, o Options) (string, error) {
	id, ok := c.Identities[role]
	if !ok {
		return "", fmt.Errorf("the product file has no identity %q", role)
	}
	if c.Token == nil {
		return "", errors.New("the product file has no token")
	}
	rt, err := o.roundTripper(c.Site)
	if err != nil {
		return "", err
	}
	t, err := accessToken(ctx, c.Token, id, rt)
	if err != nil {
		return "", errors.New(Redact(err.Error(), c.secrets()...))
	}
	return t, nil
}
