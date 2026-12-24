package signintool

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

func rand16() string { return strings.ToLower(rand.Text()[:16]) }

var formType = http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Accept": {"application/json"}}

// accessToken is the access token of a test identity, by the authorization code flow with PKCE: the identity proves itself at
// the provider's page, and the code is read from the redirect, which is never followed.
func accessToken(ctx context.Context, tc *TokenClient, id Identity, rt http.RoundTripper) (string, error) {
	pr, err := providerOf(id, tc.Issuer)
	if err != nil {
		return "", err
	}
	p := newPerson(ctx, "", rt)
	d, err := p.do(http.MethodGet, strings.TrimSuffix(tc.Issuer, "/")+"/.well-known/openid-configuration", nil, "")
	if err := want(d, err, http.StatusOK); err != nil {
		return "", err
	}
	var meta struct {
		Authorization string `json:"authorization_endpoint"`
		Token         string `json:"token_endpoint"`
	}
	if json.Unmarshal([]byte(d.Body), &meta) != nil || meta.Authorization == "" || meta.Token == "" {
		return "", errors.New("the issuer's discovery document names no endpoints")
	}
	for name, endpoint := range map[string]string{"authorization_endpoint": meta.Authorization, "token_endpoint": meta.Token} {
		if err := onOrigin(tc.Issuer, endpoint); err != nil {
			return "", errors.New("the issuer's " + name + " is " + err.Error())
		}
	}
	verifier, state := rand.Text()+rand.Text(), rand.Text()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {tc.Client}, "redirect_uri": {tc.Redirect}, "response_type": {"code"}, "scope": {"openid"},
		"state": {state}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	form, err := p.open(meta.Authorization + "?" + q.Encode())
	if err != nil {
		return "", err
	}
	a, err := pr.submit(p, form, id)
	if err != nil {
		return "", err
	}
	atRedirect := func(u *url.URL) bool { return strings.HasPrefix(u.String(), tc.Redirect+"?") }
	if a, err = p.follow(a, atRedirect); err != nil {
		return "", err
	}
	back, err := a.URL.Parse(a.Location)
	if a.Location == "" || err != nil || !atRedirect(back) || back.Query().Get("state") != state || back.Query().Get("code") == "" {
		return "", errors.New("no code came back: " + where(a))
	}
	t, err := p.do(http.MethodPost, meta.Token, formType, url.Values{"grant_type": {"authorization_code"}, "client_id": {tc.Client},
		"redirect_uri": {tc.Redirect}, "code": {back.Query().Get("code")}, "code_verifier": {verifier}}.Encode())
	if err := want(t, err, http.StatusOK); err != nil {
		return "", err
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal([]byte(t.Body), &out) != nil || out.AccessToken == "" {
		return "", errors.New("the token endpoint answered no access token")
	}
	return out.AccessToken, nil
}

// logoutAll ends every session of a person at Keycloak through its admin API, which then sends the back-channel logout.
func logoutAll(ctx context.Context, a *Admin, username string, rt http.RoundTripper) error {
	p := newPerson(ctx, "", rt)
	base := strings.TrimSuffix(a.URL, "/")
	t, err := p.do(http.MethodPost, base+"/realms/master/protocol/openid-connect/token", formType,
		url.Values{"client_id": {"admin-cli"}, "grant_type": {"password"}, "username": {a.Username}, "password": {a.Password}}.Encode())
	if err := want(t, err, http.StatusOK); err != nil {
		return err
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal([]byte(t.Body), &token) != nil {
		return errors.New("no admin token")
	}
	auth := http.Header{"Authorization": {"Bearer " + token.AccessToken}}
	users := base + "/admin/realms/" + url.PathEscape(a.Realm) + "/users"
	u, err := p.do(http.MethodGet, users+"?exact=true&username="+url.QueryEscape(username), auth, "")
	if err := want(u, err, http.StatusOK); err != nil {
		return err
	}
	var found []struct {
		ID string `json:"id"`
	}
	if json.Unmarshal([]byte(u.Body), &found) != nil || len(found) != 1 {
		return errors.New("the realm does not have exactly one such user")
	}
	out, err := p.do(http.MethodPost, users+"/"+url.PathEscape(found[0].ID)+"/logout", auth, "")
	return want(out, err, http.StatusNoContent)
}
