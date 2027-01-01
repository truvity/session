package core

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// The ID token of a refresh (OpenID Connect Core 12.2, decision 0055). A refresh may answer with a new ID token. It replaces
// the session's only when it says the same as the sign-in's about who signed in, for whom and when. The groups of one that
// is taken replace the session's (decision 0082).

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
	// Groups is read apart (groupList): whatever its shape, the token still reads.
	Groups json.RawMessage `json:"groups"`
}

// groupList is the groups claim of a token: one that is missing or is not a list of strings is no groups, never a guess.
func groupList(raw json.RawMessage) []string {
	var groups []string
	if err := json.Unmarshal(raw, &groups); err != nil {
		return nil
	}
	return groups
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

// idTokenVerdict is what a session takes of the ID token of a refresh. There are three outcomes but the end of the session
// (reason is reasonIDTokenSubject): the token is stored and its groups taken (no reason); its groups are taken and it is not
// stored (a reason and groups); nothing is taken (a reason alone).
type idTokenVerdict struct {
	reason      string // why the token is not stored, for the audit record: empty when it is
	takesGroups bool   // groups replace the session's
	groups      []string
}

// checkRefreshedIDToken compares the ID token of a refresh with the session. verified says that the issuer's client checked
// its signature, iss, aud and exp.
//
// The auth_time is compared last, and one that differs alone keeps the token from being stored but not its groups (decision
// 0082): a person who signs in again at the issuer gets another auth_time into every later ID token of the session, and
// would otherwise keep the groups of before for as long as it lives.
func (c *Core) checkRefreshedIDToken(s *Session, raw string, verified bool) idTokenVerdict {
	dropped := idTokenVerdict{reason: reasonIDToken}
	t, ok := readIDToken(raw)
	// Another person, whether or not the token verifies: nothing of this answer may act for the session.
	if ok && ((t.Subject != "" && t.Subject != s.Subject) || (t.Issuer != "" && t.Issuer != s.Issuer)) {
		return idTokenVerdict{reason: reasonIDTokenSubject}
	}
	if !ok || !verified || t.Subject != s.Subject || t.Issuer != s.Issuer {
		return dropped
	}
	// The sign-in's ID token, or the last one that was stored: both were checked, and the record is sealed.
	old, ok := readIDToken(s.IDToken)
	if !ok || !slices.Equal(t.Audience, old.Audience) || t.AZP != old.AZP {
		return dropped
	}
	age := c.now().Sub(time.Unix(int64(t.IssuedAt), 0))
	if t.IssuedAt <= 0 || age > idTokenSkew || age < -idTokenSkew {
		return dropped
	}
	v := idTokenVerdict{takesGroups: true, groups: groupList(t.Groups)}
	if t.AuthTime != 0 && s.Claims.AuthTime != 0 && int64(t.AuthTime) != s.Claims.AuthTime {
		v.reason = reasonIDToken
	}
	return v
}
