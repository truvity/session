package main

import (
	"context"
	"errors"
	"strconv"
	"sync"

	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/truvity/atoom/key/awskms"
)

// What atoom 0.20 leaves out, and what session adds here. The awskms driver answers the token block with the public key, the private
// blob and the key id of a pair, and drops the rest of KMS's answer: the request id that CloudTrail records as requestID is in the SDK's
// result metadata (and, for a refused call, in the error), and neither crosses the key port. The KMS client is the host's (the
// driver takes it as awskms.API), so `session mint` puts a thin layer over it that notes the request id of each
// GenerateDataKeyPairWithoutPlaintext call under the call's encryption context (the site's scope, the purpose and the generation),
// and reads it back when the pair has joined its ring. It changes no call and no answer. It sees only a root that the awskms driver
// holds in this process: a root on a key driver over a socket (--root-key socket) has its own KMS client, whose request ids session
// cannot read, and `session mint` says so (noRequestID) instead of making one up.

// noRequestID is what `session mint` logs for a pair whose KMS request id it cannot know.
const noRequestID = "unavailable"

// pairCall is one GenerateDataKeyPairWithoutPlaintext call that the KMS client made.
type pairCall struct {
	scope, purpose string
	generation     string // decimal, as the encryption context has it
	requestID      string // "" when KMS gave none
	err            error
}

// pairCalls notes the calls of a KMS client that make pairs.
type pairCalls struct {
	awskms.API
	mu    sync.Mutex
	calls []pairCall
}

// notePairs is the KMS client with its pair calls noted.
func notePairs(api awskms.API) *pairCalls { return &pairCalls{API: api} }

// GenerateDataKeyPairWithoutPlaintext is the call of the client under it, noted.
func (p *pairCalls) GenerateDataKeyPairWithoutPlaintext(ctx context.Context, in *kms.GenerateDataKeyPairWithoutPlaintextInput,
	opts ...func(*kms.Options)) (*kms.GenerateDataKeyPairWithoutPlaintextOutput, error) {
	out, err := p.API.GenerateDataKeyPairWithoutPlaintext(ctx, in, opts...)
	c := pairCall{scope: in.EncryptionContext["scope"], purpose: in.EncryptionContext["purpose"], generation: in.EncryptionContext["generation"], err: err}
	if out != nil {
		c.requestID, _ = awsmiddleware.GetRequestIDMetadata(out.ResultMetadata)
	}
	// A refused call carries the request id in its error (the SDK's response errors have ServiceRequestID).
	var re interface{ ServiceRequestID() string }
	if err != nil && errors.As(err, &re) {
		c.requestID = re.ServiceRequestID()
	}
	p.mu.Lock()
	p.calls = append(p.calls, c)
	p.mu.Unlock()
	return out, err
}

// requestID is the request id of the last call that made the pair of the generation of a site's purpose. ok is false when no call is
// noted or KMS gave no id.
func (p *pairCalls) requestID(site, purpose string, generation uint64) (string, bool) {
	if p == nil {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	g := strconv.FormatUint(generation, 10)
	for i := len(p.calls) - 1; i >= 0; i-- {
		if c := p.calls[i]; c.err == nil && c.scope == site && c.purpose == purpose && c.generation == g {
			return c.requestID, c.requestID != ""
		}
	}
	return "", false
}

// failures are the calls of a site's purpose that failed, in order.
func (p *pairCalls) failures(site, purpose string) []pairCall {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []pairCall
	for _, c := range p.calls {
		if c.err != nil && c.scope == site && c.purpose == purpose {
			out = append(out, c)
		}
	}
	return out
}
