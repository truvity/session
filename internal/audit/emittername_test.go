package audit_test

import (
	"context"
	"crypto/md5" //nolint:gosec // the checksum of SQS
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"

	awssqs "github.com/aws/aws-sdk-go-v2/service/sqs"
	"google.golang.org/protobuf/proto"

	transportv1alpha1 "atoom.id/transport/gen/atoom/transport/v1alpha1"
	sqstransport "atoom.id/transport/sqs"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/audit"
	"github.com/truvity/session/internal/sealer"
	"github.com/truvity/session/internal/sealer/sealertest"
)

// sentSQS keeps the messages an emit sends. The other calls of the API are the consumer's, which session never makes.
type sentSQS struct {
	sqstransport.API
	sent []*awssqs.SendMessageInput
}

func (s *sentSQS) SendMessage(_ context.Context, in *awssqs.SendMessageInput, _ ...func(*awssqs.Options)) (*awssqs.SendMessageOutput, error) {
	s.sent = append(s.sent, in)
	// The driver takes a send as stored only with an id and the MD5 of the body it sent.
	sum := md5.Sum([]byte(*in.MessageBody)) //nolint:gosec // the checksum of SQS
	return &awssqs.SendMessageOutput{MessageId: new(strconv.Itoa(len(s.sent))), MD5OfMessageBody: new(hex.EncodeToString(sum[:]))}, nil
}

// Decision 0081: the emitter that the in-process driver names is actor.user.uid of the record it carries, <component>@<scope>,
// for every kind of event: the audit writer refuses a record where they differ.
func TestTheDriverNamesTheActorOfTheRecord(t *testing.T) {
	for scope, want := range map[string]string{"production": "session@production", "local": "session@local"} {
		api := &sentSQS{}
		tr, stop, err := audit.SQS(api, "https://sqs.example.com/000000000000/audit.fifo", scope)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		a, err := audit.New(audit.Options{Transport: tr, Pseudonyms: sealertest.New(t).(*sealer.Sealer), Release: "0.0.0-dev", Scope: scope})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range []core.Event{
			{Kind: core.EventSignIn, Site: "docs", Subject: subject, Issuer: issuer},
			{Kind: core.EventDenied, Site: "docs"},
			{Kind: core.EventBearer, Site: "docs", Subject: subject, Issuer: issuer, Reason: "expired"},
		} {
			if err := a.Emit(t.Context(), e); err != nil {
				t.Fatal(err)
			}
			in := api.sent[len(api.sent)-1]
			raw, err := base64.StdEncoding.DecodeString(*in.MessageBody)
			if err != nil {
				t.Fatal(err)
			}
			var m transportv1alpha1.Message
			if err := proto.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			var rec struct {
				Actor struct {
					User struct {
						UID string `json:"uid"`
					} `json:"user"`
				} `json:"actor"`
			}
			if err := json.Unmarshal(m.GetPayload(), &rec); err != nil {
				t.Fatal(err)
			}
			got := *in.MessageAttributes[sqstransport.EmitterAttribute].StringValue
			if got != want || rec.Actor.User.UID != want {
				t.Errorf("%s: emitter %q, actor.user.uid %q, want %q", e.Kind, got, rec.Actor.User.UID, want)
			}
		}
	}
}

// A driver without a scope has no name to give.
func TestADriverNeedsTheScope(t *testing.T) {
	if _, _, err := audit.SQS(&sentSQS{}, "https://sqs.example.com/000000000000/audit.fifo", ""); err == nil {
		t.Error("SQS without a scope")
	}
	if _, _, err := audit.NATS(audit.NATSOptions{URL: "nats://127.0.0.1:1", Stream: "audit", Subject: "audit.session"}); err == nil {
		t.Error("NATS without a scope")
	}
}
