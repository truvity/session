package audit_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/truvity/audit/emitter"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
)

// testdata/pseudonym-vectors.json is the file emitter/vectors/pseudonym-vectors.json of the public repository truvity/audit at
// the tag v0.36.0, unchanged: https://github.com/truvity/audit/blob/v0.36.0/emitter/vectors/pseudonym-vectors.json. Its key is a
// test key.
type pseudonymVectors struct {
	KeyHex string `json:"key_hex"`
	Cases  []struct {
		Name       string `json:"name"`
		Scope      string `json:"scope"`
		Tenant     string `json:"tenant"`
		Kind       string `json:"kind"`
		Identifier string `json:"identifier"`
		Month      string `json:"month"`
		InputHex   string `json:"input_hex"`
		MacHex     string `json:"mac_hex"`
		Pseudonym  string `json:"pseudonym"`
	} `json:"cases"`
}

// hmacPseudonyms stands for the seal block with the key of the vectors: it keeps what it was asked to hash.
type hmacPseudonyms struct {
	key, input []byte
	label      string
}

func (h *hmacPseudonyms) Pseudonym(_ context.Context, label string, input []byte, _ uint32) ([]byte, error) {
	h.label, h.input = label, input
	m := hmac.New(sha512.New384, h.key)
	m.Write(input)
	return m.Sum(nil), nil
}

func readPseudonymVectors(t *testing.T) (pseudonymVectors, []byte) {
	t.Helper()
	b, err := os.ReadFile("testdata/pseudonym-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v pseudonymVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(v.KeyHex)
	if err != nil {
		t.Fatal(err)
	}
	return v, key
}

// The emitter's input and form, with an HMAC-SHA384 between them, give every vector, whatever its tenant and kind.
func TestTheEmittersPseudonymsAreThoseOfTheVectors(t *testing.T) {
	v, key := readPseudonymVectors(t)
	if len(v.Cases) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.Cases {
		input := emitter.PseudonymInput(c.Scope, c.Tenant, c.Kind, c.Identifier)
		if got := hex.EncodeToString(input); got != c.InputHex {
			t.Errorf("%s: input %s, want %s", c.Name, got, c.InputHex)
		}
		mac, err := (&hmacPseudonyms{key: key}).Pseudonym(context.Background(), audit.Label, input, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(mac); got != c.MacHex {
			t.Errorf("%s: mac %s, want %s", c.Name, got, c.MacHex)
		}
		got, err := emitter.FormatPseudonym(c.Month, mac)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got != c.Pseudonym {
			t.Errorf("%s: pseudonym %s, want %s", c.Name, got, c.Pseudonym)
		}
	}
}

// session names only persons, and no tenant. The vectors of that shape give, in session's record, the pseudonym they say.
func TestSessionsRecordHasThePseudonymOfTheVectors(t *testing.T) {
	v, key := readPseudonymVectors(t)
	ran := 0
	for _, c := range v.Cases {
		if c.Tenant != "" || c.Kind != "person" {
			continue
		}
		ran++
		month, err := time.Parse("200601", c.Month)
		if err != nil {
			t.Fatal(err)
		}
		p := &hmacPseudonyms{key: key}
		tr, stop := audit.NewLines(&syncBuffer{}).Mount()
		t.Cleanup(stop)
		a, err := audit.New(audit.Options{Transport: tr, Pseudonyms: p, Release: "0.0.0-dev", Scope: c.Scope,
			Now: func() time.Time { return month.AddDate(0, 0, 14) }})
		if err != nil {
			t.Fatal(err)
		}
		m := record(t, a, core.Event{Kind: core.EventSignIn, Subject: c.Identifier, Issuer: issuer})
		if got := at(m, "user", "uid"); got != c.Pseudonym {
			t.Errorf("%s: pseudonym %v, want %s", c.Name, got, c.Pseudonym)
		}
		if got := hex.EncodeToString(p.input); got != c.InputHex {
			t.Errorf("%s: input %s, want %s", c.Name, got, c.InputHex)
		}
		// The literal, not audit.Label: another label changes every pseudonym.
		if p.label != "session-pseudonym-v1" {
			t.Errorf("%s: label %q", c.Name, p.label)
		}
	}
	if ran == 0 {
		t.Fatal("no vector has session's shape")
	}
}
