// Package telemetry connects session to atoom's OpenTelemetry module (decision 0071). Logs, metrics and traces are in every build;
// nothing leaves the process unless an address is set, and traces need a switch of their own besides (docs/telemetry.md).
//
// What this package may give away is small by construction: the counters come from the program's own atomics with labels of closed
// words and the site's name, a span has a constant name, the site and two words, and a log line leaves only through the filter of
// atoom's module, which passes the fields on its own list and no other.
package telemetry

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/otel"
	"atoom.id/store/gen/atoom/store/v1alpha1/storev1alpha1connect"

	"github.com/truvity/session/core"
)

// The names of the services, service.name of what is sent. OTEL_SERVICE_NAME replaces them.
const (
	ServiceServe = "session"
	ServiceMint  = "session-mint"
)

// The time that Stop has to send what is left. A minter is a short job, so it waits less.
const (
	serveStop = 5 * time.Second
	mintStop  = 2 * time.Second
)

const scope = "github.com/truvity/session"

// disabled is the standard switch that turns the whole of OpenTelemetry off.
const disabled = "OTEL_SDK_DISABLED"

// Options are what a command says about itself.
type Options struct {
	// Service is ServiceServe or ServiceMint.
	Service string
	// Version is session's release.
	Version string
	// Stderr writes the log as it was before: every line, unchanged.
	Stderr slog.Handler
	// AllowPlainHTTP is --otel-allow-plain-http.
	AllowPlainHTTP bool
	// OnLambda says that the process runs on AWS Lambda, where nothing is sent: an execution environment is frozen between two requests,
	// and whatever sends beside them with it (docs/lambda.md).
	OnLambda bool
	// DataKeysUnderRoot says that the service makes data keys at the root (decision 0073).
	DataKeysUnderRoot bool
	// Getenv reads the environment; nil is os.Getenv. For tests.
	Getenv func(string) string
}

// Telemetry is the telemetry of one process. The nil Telemetry is one that is off.
type Telemetry struct {
	t    *otel.Telemetry
	stop time.Duration
}

// Start connects what the environment asks for and opens no connection. An error names the variable that is wrong, never its value.
// Without an address no variable can stop the start: nothing is sent, and a platform may set them in every program. It is called once in
// a process.
func Start(ctx context.Context, o Options) (*Telemetry, error) {
	getenv := o.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	asked := Asked(getenv)
	switch {
	case o.OnLambda, isDisabled(getenv):
		getenv = off
	case !asked:
		getenv = unset
	default:
		if err := check(getenv); err != nil {
			return nil, err
		}
	}
	mint := o.Service == ServiceMint
	// The procedures whose counters start at 0, so that the first failure after a start is seen as an increase. They are the ones that
	// a request or a run waits for; any other call of a port is counted from its first one on.
	calls := []string{storev1alpha1connect.ItemServiceGetProcedure, storev1alpha1connect.ItemServiceTransactProcedure,
		storev1alpha1connect.ItemServiceQueryProcedure}
	if mint {
		calls = append(calls, keyv1alpha1connect.KeyStoreServiceGenerateDataKeyPairWithoutPlaintextProcedure)
	} else {
		calls = append(calls, keyv1alpha1connect.KeyStoreServiceDecryptProcedure)
		if o.DataKeysUnderRoot {
			calls = append(calls, keyv1alpha1connect.KeyStoreServiceGenerateDataKeyProcedure)
		}
	}
	options := otel.Options{Service: o.Service, Version: o.Version, Stderr: o.Stderr, Getenv: getenv,
		AllowPlainHTTP: o.AllowPlainHTTP, Prometheus: !mint, Ports: &otel.Ports{Calls: calls}}
	t, err := otel.Start(ctx, options)
	if err != nil && !asked {
		// The library reads OTEL_RESOURCE_ATTRIBUTES by itself, for its part of /metrics. That part is then left out.
		options.Getenv = off
		t, err = otel.Start(ctx, options)
	}
	if err != nil {
		return nil, err
	}
	out := &Telemetry{t: t, stop: serveStop}
	if mint {
		out.stop = mintStop
	}
	return out, nil
}

// Handler writes each record to Options.Stderr as it is, and a filtered copy to the collector when logs are sent.
func (t *Telemetry) Handler() slog.Handler { return t.t.Logger().Handler() }

// Stop sends what is left and stops, in a bounded time: a collector that is away costs that time at most and no error.
func (t *Telemetry) Stop() {
	if t == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), t.stop)
	defer cancel()
	t.t.Shutdown(ctx)
}

// Source gives every series of the process with its value: sites.Table.Samples.
type Source func(yield func(core.Sample))

// Observe makes an instrument for each of the families and reads their series from source whenever the metrics are collected. Nothing
// is done on the path of a request.
func (t *Telemetry) Observe(families []Family, source Source) error {
	if t == nil {
		return nil
	}
	meter := t.t.MeterProvider().Meter(scope)
	instruments := make(map[string]metric.Int64Observable, len(families))
	all := make([]metric.Observable, 0, len(families))
	for _, f := range families {
		var i metric.Int64Observable
		var err error
		if f.Gauge {
			i, err = meter.Int64ObservableGauge(f.Name, metric.WithDescription(f.Help))
		} else {
			i, err = meter.Int64ObservableCounter(f.Name, metric.WithDescription(f.Help))
		}
		if err != nil {
			return errors.New("telemetry: the instrument " + f.Name + " cannot be made")
		}
		instruments[f.Name] = i
		all = append(all, i)
	}
	_, err := meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		source(func(s core.Sample) {
			i, ok := instruments[s.Name]
			if !ok {
				return
			}
			attrs := make([]attribute.KeyValue, len(s.Labels))
			for n, l := range s.Labels {
				attrs[n] = attribute.String(l.Name, l.Value)
			}
			o.ObserveInt64(i, s.Value, metric.WithAttributes(attrs...))
		})
		return nil
	}, all...)
	if err != nil {
		return errors.New("telemetry: the metrics cannot be observed")
	}
	return nil
}

// WritePage writes the page of /metrics: first what written writes, byte for byte, then the families that are not in it with their
// series from source, and then what the libraries count themselves: the calls of the ports, and target_info. session's own metrics so
// depend neither on the telemetry being on nor on a limit of its libraries. The nil Telemetry writes the first two parts.
func (t *Telemetry) WritePage(ctx context.Context, w io.Writer, written func(io.Writer) error, families []Family, source Source) error {
	var own bytes.Buffer
	if err := written(&own); err != nil {
		return err
	}
	writeFamilies(&own, families, names(own.Bytes()), source)
	if _, err := w.Write(own.Bytes()); err != nil {
		return err
	}
	if t == nil || t.t.MetricsHandler() == nil {
		return nil
	}
	page := &page{header: http.Header{}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil)
	if err != nil {
		return err
	}
	t.t.MetricsHandler().ServeHTTP(page, req)
	if page.status != 0 && page.status != http.StatusOK {
		// The library could not collect; its page is then the text of an error. The metrics above are whole.
		return nil
	}
	_, err = w.Write(without(page.body.Bytes(), names(own.Bytes())))
	return err
}

// writeFamilies writes each of the families that is not in has, in their order, in the text format of the page.
func writeFamilies(w *bytes.Buffer, families []Family, has map[string]bool, source Source) {
	series := map[string]*bytes.Buffer{}
	for _, f := range families {
		if !has[f.Name] {
			series[f.Name] = &bytes.Buffer{}
		}
	}
	source(func(s core.Sample) {
		b, ok := series[s.Name]
		if !ok {
			return
		}
		b.WriteString(s.Name)
		for i, l := range s.Labels {
			before := ","
			if i == 0 {
				before = "{"
			}
			_, _ = fmt.Fprintf(b, "%s%s=%q", before, l.Name, l.Value)
		}
		if len(s.Labels) > 0 {
			b.WriteByte('}')
		}
		_, _ = fmt.Fprintf(b, " %d\n", s.Value)
	})
	for _, f := range families {
		b, ok := series[f.Name]
		if !ok || b.Len() == 0 {
			continue
		}
		kind := "counter"
		if f.Gauge {
			kind = "gauge"
		}
		_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.Name, f.Help, f.Name, kind)
		_, _ = w.Write(b.Bytes())
	}
}

// page keeps an answer of the handler of the library.
type page struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (p *page) Header() http.Header         { return p.header }
func (p *page) WriteHeader(status int)      { p.status = status }
func (p *page) Write(b []byte) (int, error) { return p.body.Write(b) }

// comment is the family that a line of the text format such as "# TYPE name counter" is about.
func comment(line string) (family string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 3 || f[0] != "#" || f[1] != "HELP" && f[1] != "TYPE" {
		return "", false
	}
	return f[2], true
}

// names are the families of a page.
func names(text []byte) map[string]bool {
	out := map[string]bool{}
	for line := range strings.Lines(string(text)) {
		if n, ok := comment(line); ok {
			out[n] = true
		}
	}
	return out
}

// without is a page without the families of drop.
func without(text []byte, drop map[string]bool) []byte {
	var out bytes.Buffer
	keep := true
	s := bufio.NewScanner(bytes.NewReader(text))
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		if n, ok := comment(s.Text()); ok {
			keep = !drop[n]
		}
		if keep {
			out.Write(s.Bytes())
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

// Trace makes the spans of a site; it is nil when the traces are off.
//
// A span begins at the last whole millisecond before its work and ends at the first one after it. The work can hold one signature or
// the opening of one key, and the exact times would tell how long that took.
func (t *Telemetry) Trace(site string) core.Trace {
	if t == nil {
		return nil
	}
	provider := t.t.TracerProvider()
	if _, off := provider.(tracenoop.TracerProvider); off {
		return nil
	}
	tracer := provider.Tracer(scope)
	return func(ctx context.Context, name string) (context.Context, func(outcome, reason string)) {
		kind := trace.SpanKindServer
		if trace.SpanContextFromContext(ctx).IsValid() {
			kind = trace.SpanKindInternal
		}
		ctx, span := tracer.Start(ctx, name, trace.WithSpanKind(kind), trace.WithTimestamp(time.Now().Truncate(time.Millisecond)),
			trace.WithAttributes(attribute.String("session.site", site)))
		return ctx, func(outcome, reason string) {
			span.SetAttributes(attribute.String("session.outcome", outcome))
			if reason != "" {
				span.SetAttributes(attribute.String("session.reason", reason))
			}
			switch outcome {
			case core.OutcomeError, core.OutcomeIssuer, core.OutcomeUnavailable:
				span.SetStatus(codes.Error, "")
			}
			span.End(trace.WithTimestamp(time.Now().Add(time.Millisecond - 1).Truncate(time.Millisecond)))
		}
	}
}
