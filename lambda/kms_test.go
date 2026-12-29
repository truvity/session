package lambda_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/truvity/session/internal/kmstest"
)

// kmsHandler serves session's KMS double (internal/kmstest) over KMS's HTTP protocol (awsJson1.1), so that the functions in
// their containers reach it as they would reach KMS. The emulator image of the other recipes has no DeriveSharedSecret, which
// the wrapping key of a Lambda function needs. The SDK's input and output types have the wire's member names, and []byte is
// base64 in both.
func kmsHandler(k *kmstest.KMS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var out any
		var err error
		switch op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService."); op {
		case "DescribeKey":
			out, err = call(r.Context(), body, k.DescribeKey)
		case "GetPublicKey":
			out, err = call(r.Context(), body, k.GetPublicKey)
		case "Sign":
			out, err = call(r.Context(), body, k.Sign)
		case "DeriveSharedSecret":
			out, err = call(r.Context(), body, k.DeriveSharedSecret)
		case "Encrypt":
			out, err = call(r.Context(), body, k.Encrypt)
		case "Decrypt":
			out, err = call(r.Context(), body, k.Decrypt)
		case "GenerateDataKey":
			out, err = call(r.Context(), body, k.GenerateDataKey)
		case "GenerateDataKeyPairWithoutPlaintext":
			out, err = call(r.Context(), body, k.GenerateDataKeyPairWithoutPlaintext)
		default:
			http.Error(w, `{"__type":"UnknownOperationException"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		// The one time of an answer: the protocol writes it as a number, and nothing reads it here.
		if d, ok := out.(*kms.DescribeKeyOutput); ok && err == nil {
			d.KeyMetadata.CreationDate = nil
		}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"__type": "KMSInternalException", "message": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	})
}

// call decodes the request into the operation's input type and calls the double.
func call[In, Out any](ctx context.Context, body []byte, op func(context.Context, *In, ...func(*kms.Options)) (*Out, error)) (any, error) {
	in := new(In)
	if err := json.Unmarshal(body, in); err != nil {
		return nil, err
	}
	return op(ctx, in)
}
