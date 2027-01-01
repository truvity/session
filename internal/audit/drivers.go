package audit

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"

	natsgo "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"atoom.id/common/call"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
	natstransport "atoom.id/transport/nats"
	sqstransport "atoom.id/transport/sqs"

	"github.com/truvity/session/internal/atoomx"
)

// EmitterName is the name session gives itself to an in-process transport driver (the header Atoom-Emitter of NATS, the message
// attribute atoom-emitter of SQS): <component>@<scope>, which is what every record of that scope says in actor.user.uid. The
// audit writer refuses a record whose actor is not the emitter that the transport names (decision 0081). The component and the
// scope are the ones the Auditor gives emitter.Config, so pass Options.Scope here. Over --audit-socket the transport driver beside
// session names the emitter, and the operator gives it this name.
func EmitterName(scope string) string { return Component + "@" + scope }

// errNoScope says a driver was asked for without the scope that its emitter name needs.
var errNoScope = errors.New("audit: the scope of the log is required")

// NATSConsumer is the durable consumer name the NATS driver's options require. session only emits, and an emit never reads it
// (atoom's transport/nats: Emit publishes to the subject); the consumer is the writer's, made by the deployment.
const NATSConsumer = "session-emits-only"

// NATSOptions are the host's side of the NATS JetStream driver: the connection and its credentials, and the stream and subject the
// deployment made. atoom's driver knows none of it; session is given it at start-up.
type NATSOptions struct {
	// URL is the NATS server or servers, comma separated.
	URL string
	// Stream is the JetStream stream of the log; Subject is the subject an emit publishes to, which the stream captures.
	Stream, Subject string
	// Scope is the scope of the log, the Options.Scope of the Auditor: it is the second half of the emitter name (EmitterName).
	Scope string
	// Creds is a NATS credentials file (a user JWT and its seed); TokenFile a file that holds a token, read at every connect.
	// At most one of the two.
	Creds, TokenFile string
	// TLSCA is a PEM file of the CAs that sign the server's certificate.
	TLSCA string
	// Away, when set, is true while the connection is not up.
	Away *atomic.Bool
}

// NATS dials NATS and mounts atoom's Go transport/nats driver in this process over that connection, emit side only: the driver
// makes no stream or consumer (Create off), so the deployment's user needs only to publish on the subject and STREAM.INFO.
// The connection retries in the background for as long as the process runs, also at start and also when the credentials are refused:
// while NATS is down an emit fails (a sign-in fails closed, every other event is counted as lost) and the check goes on. A connection
// that ends and comes back at once loses no record (natsLink). stop stops the driver and closes the connection.
func NATS(o NATSOptions) (transportv1alpha1connect.TransportServiceClient, func(), error) {
	switch {
	case o.URL == "" || o.Stream == "" || o.Subject == "":
		return nil, nil, errors.New("audit: the NATS URL, stream and subject are required")
	case o.Scope == "":
		return nil, nil, errNoScope
	case o.Creds != "" && o.TokenFile != "":
		return nil, nil, errors.New("audit: a NATS credentials file and a token file are exclusive")
	}
	link := newNATSLink(o.Away)
	copts := append([]natsgo.Option{natsgo.Name("session")}, link.options()...)
	switch {
	case o.Creds != "":
		copts = append(copts, natsgo.UserCredentials(o.Creds))
	case o.TokenFile != "":
		// Read at every connect, so that a token the deployment renews is the current one.
		path := o.TokenFile
		copts = append(copts, natsgo.TokenHandler(func() string {
			b, err := os.ReadFile(path) //nolint:gosec // the path is the operator's flag
			if err != nil {
				return ""
			}
			return strings.TrimSpace(string(b))
		}))
	}
	if o.TLSCA != "" {
		copts = append(copts, natsgo.RootCAs(o.TLSCA))
	}
	nc, err := natsgo.Connect(o.URL, copts...)
	if err != nil {
		return nil, nil, err
	}
	link.conn.Store(nc)
	end := func() { link.stop(); nc.Close() }
	js, err := jetstream.New(nc)
	if err != nil {
		end()
		return nil, nil, err
	}
	svc, err := natstransport.New(natstransport.Options{JetStream: js, Stream: o.Stream, Subject: o.Subject, Consumer: NATSConsumer,
		Emitter: EmitterName(o.Scope)})
	if err != nil {
		end()
		return nil, nil, err
	}
	client, stop := mount(svc.Handler())
	link.TransportServiceClient = client
	return link, func() { stop(); end() }, nil
}

// SQS mounts atoom's Go transport/sqs driver in this process over the given client and FIFO queue (a Lambda function, which has no
// spool sidecar, decision 0030). The queue is the deployment's; the driver makes nothing and refuses a queue that is not FIFO.
// scope is the Options.Scope of the Auditor, as in NATSOptions.
func SQS(api sqstransport.API, queueURL, scope string) (transportv1alpha1connect.TransportServiceClient, func(), error) {
	if scope == "" {
		return nil, nil, errNoScope
	}
	svc, err := sqstransport.New(sqstransport.Options{SQS: api, QueueURL: queueURL, Emitter: EmitterName(scope)})
	if err != nil {
		return nil, nil, err
	}
	client, stop := mount(svc.Handler())
	return client, stop, nil
}

func mount(path string, h http.Handler) (transportv1alpha1connect.TransportServiceClient, func()) {
	hc, stop := atoomx.Mount(path, h)
	return transportv1alpha1connect.NewTransportServiceClient(hc, "http://transport", call.ClientOptions()...), stop
}
