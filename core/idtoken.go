package core

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// The ID token of a refresh (OpenID Connect Core 12.2, decision 0055). A refresh may answer with a new ID token. It replaces
// the session's only when it says the same as the sign-in's about who signed in, for whom and when.

// The reasons of a refresh whose ID token was not taken: closed words, in the audit record.
const (
	// reasonIDToken: the ID token failed a check. The session keeps the old one and takes the other new tokens.
	reasonIDToken = "id_token"
	// reasonIDTokenSubject: the ID token names another person. The session ends and no token of the answer is used.
	reasonIDTokenSubject = "id_token_subject"
)

// idTokenSkew is how far the iat of a refreshed ID token may be from now.
const idTokenSkew = 5 * time.Minute

// idToken is the claims of an ID token that a refresh is compared by.
type idToken struct {
	Issuer   string      `json:"iss"`
	Subject  string      `json:"sub"`
	Audience audienceSet `json:"aud"`
	AZP      string      `json:"azp"`
	IssuedAt float64     `json:"iat"` // a NumericDate may have a fraction
	AuthTime float64     `json:"auth_time"`
}

// audienceSet is the aud claim, a string or a list of strings, sorted.
type audienceSet []string

func (a *audienceSet) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audienceSet{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	slices.Sort(many)
	*a = many
	return nil
}

// readIDToken reads the payload of a compact JWS. It checks no signature.
func readIDToken(raw string) (idToken, bool) {
	var t idToken
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return t, false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(b, &t) != nil {
		return idToken{}, false
	}
	return t, true
}

// checkRefreshedIDToken compares the ID token of a refresh with the session, and returns why it is not taken: empty when it
// is. verified says that the issuer's client checked its signature, iss, aud and exp.
func (c *Core) checkRefreshedIDToken(s *Session, raw string, verified bool) string {
	t, ok := readIDToken(raw)
	// Another person, whether or not the token verifies: nothing of this answer may act for the session.
	if ok && ((t.Subject != "" && t.Subject != s.Subject) || (t.Issuer != "" && t.Issuer != s.Issuer)) {
		return reasonIDTokenSubject
	}
	if !ok || !verified || t.Subject != s.Subject || t.Issuer != s.Issuer {
		return reasonIDToken
	}
	// The sign-in's ID token, or the last one that was taken: both were checked, and the record is sealed.
	old, ok := readIDToken(s.IDToken)
	if !ok || !slices.Equal(t.Audience, old.Audience) || t.AZP != old.AZP {
		return reasonIDToken
	}
	age := c.now().Sub(time.Unix(int64(t.IssuedAt), 0))
	if t.IssuedAt <= 0 || age > idTokenSkew || age < -idTokenSkew {
		return reasonIDToken
	}
	if t.AuthTime != 0 && s.Claims.AuthTime != 0 && int64(t.AuthTime) != s.Claims.AuthTime {
		return reasonIDToken
	}
	return ""
}
