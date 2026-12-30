package main

import (
	"context"
	"errors"
	"log/slog"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"

	"github.com/truvity/session/internal/sites"
)

// What `session serve` says when a generation does not open. The seal block opens a wrapped pair through the key port's Decrypt and
// turns every refusal into a word of its own (a blob that does not open, a root that did not answer), none of which names the
// generation, and the token block turns it again into a refusal of the call that signed. The key port's refusal, the one that tells
// KMS's answer apart, is only here, in front of the drivers: so `session serve` logs there, at ERROR, each Decrypt of the root that
// the root refused, with the site, the purpose and the generation of the encryption context the call carried (the context is the
// one place that names all three).
//
// With data keys under the root (decision 0073) a data key is opened by Decrypt too, and its context has the domain `seal`. Such a
// refusal is not of a signing pair: it has a line of its own, with the seal scope, and is not in the count of pairs. A data key is
// made with GenerateDataKey, and a refusal of that call has a line too: a right that is missing there shows nowhere else, because
// nothing is called under the data root until a data key is needed.
//
// What the port can tell apart, and so what is logged:
//   - an invalid ciphertext (KMS's InvalidCiphertextException or IncorrectKeyException: a blob of another key, another context, or a
//     changed blob): invalid_argument, reason blob. kind=invalid_ciphertext.
//   - an access denial, of KMS (its key policy or IAM refuses the driver's role) or of the socket driver's guard: permission_denied.
//     kind=access_denied. A key driver over a socket older than atoom 0.25.0 answers internal for a denial of KMS: kind=refused.
//   - anything else the root does not take (a disabled key is failed_precondition): kind=refused, with the code of the port.
//
// An unavailable root (a throttle, a timeout) and a cancelled call are not a refusal of the root and are not logged here.
//
// The code is for this log only. The blocks over the port answer an access denial as unavailable, so a request that needed the key
// is answered 503, never as a permission that its sender lacks.

// dataKeyDomain is the domain of the encryption context of a data key under the root (atoom's record 0099).
const dataKeyDomain = "seal"

// openLogger is the key client with the refusals of Decrypt logged and counted, and those of GenerateDataKey logged.
type openLogger struct {
	keyv1alpha1connect.KeyStoreServiceClient
	count func(site, purpose, kind string)
}

// logRefusedOpens is c with the refusals of Decrypt logged, and given to count.
func logRefusedOpens(c keyv1alpha1connect.KeyStoreServiceClient, count func(site, purpose, kind string)) keyv1alpha1connect.KeyStoreServiceClient {
	return openLogger{c, count}
}

// Decrypt is the call of the client under it; a refusal is logged and counted.
func (o openLogger) Decrypt(ctx context.Context, req *connect.Request[keyv1alpha1.DecryptRequest]) (*connect.Response[keyv1alpha1.DecryptResponse], error) {
	res, err := o.KeyStoreServiceClient.Decrypt(ctx, req)
	if err != nil {
		o.refused(ctx, req.Msg, err)
	}
	return res, err
}

// GenerateDataKey is the call of the client under it; a refusal is logged.
func (o openLogger) GenerateDataKey(ctx context.Context, req *connect.Request[keyv1alpha1.GenerateDataKeyRequest]) (*connect.Response[keyv1alpha1.GenerateDataKeyResponse], error) {
	res, err := o.KeyStoreServiceClient.GenerateDataKey(ctx, req)
	if err != nil {
		if kind, code, reason := refusedBy(err); kind != "" {
			c := req.Msg.GetContext()
			slog.ErrorContext(ctx, "a data key cannot be made: the root refused the GenerateDataKey", "scope", c.GetScope(),
				"purpose", c.GetPurpose(), "generation", c.GetGeneration(), "kind", kind, "code", code.String(), "reason", reason)
		}
	}
	return res, err
}

// refusedBy is the kind of a refusal of the root, with the code and reason of the port; "" is no refusal of the root.
func refusedBy(err error) (kind string, code connect.Code, reason string) {
	code = connect.CodeOf(err)
	reason, _ = refusal.Reason(err)
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
	case code == connect.CodeInvalidArgument && reason == "blob":
		kind = sites.OpenInvalidCiphertext
	case code == connect.CodePermissionDenied:
		kind = sites.OpenAccessDenied
	case code == connect.CodeInternal, code == connect.CodeFailedPrecondition, code == connect.CodeInvalidArgument:
		kind = sites.OpenRefused
	}
	return kind, code, reason
}

func (o openLogger) refused(ctx context.Context, m *keyv1alpha1.DecryptRequest, err error) {
	kind, code, reason := refusedBy(err)
	if kind == "" {
		return
	}
	c := m.GetContext()
	if c.GetDomain() == dataKeyDomain {
		slog.ErrorContext(ctx, "a data key cannot be opened: the root refused the Decrypt", "scope", c.GetScope(), "purpose", c.GetPurpose(),
			"generation", c.GetGeneration(), "kind", kind, "code", code.String(), "reason", reason)
		return
	}
	o.count(c.GetScope(), c.GetPurpose(), kind)
	slog.ErrorContext(ctx, "a signing pair of the ring cannot be opened: the root refused the Decrypt", "site", c.GetScope(), "purpose", c.GetPurpose(),
		"generation", c.GetGeneration(), "kind", kind, "code", code.String(), "reason", reason)
}
