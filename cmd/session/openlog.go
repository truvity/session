package main

import (
	"context"
	"errors"
	"log/slog"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/refusal"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
)

// What `session serve` says when a generation does not open. The seal block opens a wrapped pair through the key port's Decrypt and
// turns every refusal into a word of its own (a blob that does not open, a root that did not answer), none of which names the
// generation, and the token block turns it again into a refusal of the call that signed. The key port's refusal, the one that tells
// KMS's answer apart, is only here, in front of the drivers: so `session serve` logs there, at ERROR, each Decrypt of the root that
// the root refused, with the site, the purpose and the generation of the encryption context the call carried (the context is the
// one place that names all three).
//
// What the port can tell apart, and so what is logged:
//   - an invalid ciphertext (KMS's InvalidCiphertextException or IncorrectKeyException: a blob of another key, another context, or a
//     changed blob): invalid_argument, reason blob. kind=invalid_ciphertext.
//   - an access denial of the socket driver's guard: permission_denied. kind=access_denied.
//   - KMS's own AccessDeniedException: the awskms driver maps it to internal, with the code in its own journal, and does not tell it
//     from any other answer KMS does not take (a disabled key is failed_precondition). kind=refused, with the code of the port.
//
// An unavailable root (a throttle, a timeout) and a cancelled call are not a refusal of the root and are not logged here.

// openLogger is the key client with the refusals of Decrypt logged.
type openLogger struct {
	keyv1alpha1connect.KeyStoreServiceClient
}

// logRefusedOpens is c with the refusals of Decrypt logged.
func logRefusedOpens(c keyv1alpha1connect.KeyStoreServiceClient) keyv1alpha1connect.KeyStoreServiceClient {
	return openLogger{c}
}

// Decrypt is the call of the client under it; a refusal is logged.
func (o openLogger) Decrypt(ctx context.Context, req *connect.Request[keyv1alpha1.DecryptRequest]) (*connect.Response[keyv1alpha1.DecryptResponse], error) {
	res, err := o.KeyStoreServiceClient.Decrypt(ctx, req)
	if err != nil {
		logRefusedOpen(ctx, req.Msg, err)
	}
	return res, err
}

func logRefusedOpen(ctx context.Context, m *keyv1alpha1.DecryptRequest, err error) {
	code := connect.CodeOf(err)
	reason, _ := refusal.Reason(err)
	kind := ""
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return
	case code == connect.CodeInvalidArgument && reason == "blob":
		kind = "invalid_ciphertext"
	case code == connect.CodePermissionDenied:
		kind = "access_denied"
	case code == connect.CodeInternal, code == connect.CodeFailedPrecondition, code == connect.CodeInvalidArgument:
		kind = "refused"
	default:
		return
	}
	c := m.GetContext()
	slog.ErrorContext(ctx, "a signing pair of the ring cannot be opened: the root refused the Decrypt", "site", c.GetScope(), "purpose", c.GetPurpose(),
		"generation", c.GetGeneration(), "kind", kind, "code", code.String(), "reason", reason)
}
