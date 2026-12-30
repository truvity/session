package main

import (
	"context"
	"log/slog"
	"testing"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
)

// refusingKeys answers its error to the two calls of a data key.
type refusingKeys struct {
	keyv1alpha1connect.KeyStoreServiceClient
	err error
}

func (k refusingKeys) Decrypt(context.Context, *connect.Request[keyv1alpha1.DecryptRequest]) (*connect.Response[keyv1alpha1.DecryptResponse], error) {
	return nil, k.err
}

func (k refusingKeys) GenerateDataKey(context.Context, *connect.Request[keyv1alpha1.GenerateDataKeyRequest]) (*connect.Response[keyv1alpha1.GenerateDataKeyResponse], error) {
	return nil, k.err
}

// Decision 0073: a data key that is made at the root is a call the start waits for, like the others (decision 0070).
func TestAStartWatchesTheMakingOfADataKey(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		kind string
	}{
		"away":    {refusal.New(connect.CodeUnavailable, "store", ""), "unavailable"},
		"refused": {connect.NewError(connect.CodePermissionDenied, nil), ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := newStartWait(false)
			c := w.over(refusingKeys{err: tc.err})
			w.watch.begin()
			req := connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: "data-root-docs"})
			if _, err := c.GenerateDataKey(t.Context(), req); err == nil {
				t.Fatal("no refusal")
			}
			f := w.watch.seen()
			switch {
			case tc.kind == "" && f != nil:
				t.Errorf("a final refusal is waited for: %+v", *f)
			case tc.kind != "" && (f == nil || *f != keyFault{call: "GenerateDataKey", purpose: "data-root-docs", kind: tc.kind}):
				t.Errorf("fault = %+v", f)
			}
		})
	}
}

// A refused Decrypt of a data key is not one of a signing pair: its line says so, and the count of pairs does not have it.
func TestARefusedDataKeyIsNotCountedAsAPair(t *testing.T) {
	const pair = "a signing pair of the ring cannot be opened: the root refused the Decrypt"
	const data = "a data key cannot be opened: the root refused the Decrypt"
	for domain, want := range map[string]struct {
		line    string
		counted int
	}{"seal": {data, 0}, "token": {pair, 1}} {
		t.Run(domain, func(t *testing.T) {
			logs, counted := captureLog(t), 0
			c := logRefusedOpens(refusingKeys{err: connect.NewError(connect.CodePermissionDenied, nil)}, func(string, string, string) { counted++ })
			_, err := c.Decrypt(t.Context(), connect.NewRequest(&keyv1alpha1.DecryptRequest{Context: &keyv1alpha1.EncryptionContext{
				Domain: domain, Installation: "i", Scope: "docs", Purpose: "session-record", Generation: 3}}))
			if err == nil {
				t.Fatal("no refusal")
			}
			found := logs.records(want.line)
			if len(found) != 1 || counted != want.counted || len(logs.records(pair))+len(logs.records(data)) != 1 {
				t.Fatalf("%d lines, %d counted", len(found), counted)
			}
			r := found[0]
			scope := "site"
			if domain == "seal" {
				scope = "scope"
			}
			if r.level != slog.LevelError || r.attrs[scope] != "docs" || r.attrs["generation"] != "3" || r.attrs["kind"] != "access_denied" {
				t.Errorf("record = %+v", r)
			}
		})
	}
}
