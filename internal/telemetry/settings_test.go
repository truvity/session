package telemetry_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/trace"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/telemetry"
)

// start starts the telemetry with these variables of OpenTelemetry and no other. The libraries read some of them by themselves, so they
// are in the environment of the process.
func start(t *testing.T, service string, env map[string]string) (*telemetry.Telemetry, error) {
	t.Helper()
	for _, v := range os.Environ() {
		if name, _, _ := strings.Cut(v, "="); strings.HasPrefix(name, "OTEL_") {
			t.Setenv(name, "")
		}
	}
	for name, v := range env {
		t.Setenv(name, v)
	}
	out, err := telemetry.Start(t.Context(), telemetry.Options{Service: service, Version: "1.2.3", Stderr: slog.DiscardHandler})
	t.Cleanup(out.Stop)
	return out, err
}

// Without an address nothing is sent, so nothing that a platform sets in every program can stop session, and session's own metrics are
// on the page.
func TestWithoutAnAddressNoVariableStopsTheStart(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"the protocol":     {"OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"},
		"an exporter":      {"OTEL_METRICS_EXPORTER": "prometheus"},
		"another exporter": {"OTEL_LOGS_EXPORTER": "console"},
		"the sampler":      {"OTEL_TRACES_EXPORTER": "otlp", "OTEL_TRACES_SAMPLER": "ratio"},
		"the headers":      {"OTEL_EXPORTER_OTLP_HEADERS": "canary"},
		"the attributes":   {"OTEL_RESOURCE_ATTRIBUTES": "canary"},
	} {
		for _, service := range []string{telemetry.ServiceServe, telemetry.ServiceMint} {
			t.Run(name+" of "+service, func(t *testing.T) {
				tel, err := start(t, service, env)
				if err != nil {
					t.Fatalf("the start: %v", err)
				}
				var page bytes.Buffer
				source := func(yield func(core.Sample)) { yield(core.Sample{Name: "session_no_site_total", Value: 7}) }
				if err := tel.WritePage(context.Background(), &page, func(io.Writer) error { return nil }, telemetry.Families(), source); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(page.String(), "\nsession_no_site_total 7\n") {
					t.Errorf("the page has lost session's own metrics:\n%s", page.String())
				}
			})
		}
	}
}

// Who set a variable and forgot the address is told, and nobody else.
func TestUnanswered(t *testing.T) {
	for name, tc := range map[string]struct {
		env  map[string]string
		want bool
	}{
		"nothing":           {nil, false},
		"traces":            {map[string]string{"OTEL_TRACES_EXPORTER": "otlp"}, true},
		"the protocol":      {map[string]string{"OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"}, true},
		"all off":           {map[string]string{"OTEL_LOGS_EXPORTER": "none", "OTEL_METRICS_EXPORTER": "none"}, false},
		"with an address":   {map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "https://collector.example.com/v1/traces"}, false},
		"disabled":          {map[string]string{"OTEL_TRACES_EXPORTER": "otlp", "OTEL_SDK_DISABLED": "TRUE"}, false},
		"only what we name": {map[string]string{"OTEL_RESOURCE_ATTRIBUTES": "a=b", "OTEL_SERVICE_NAME": "x"}, false},
	} {
		if got := telemetry.Unanswered(func(name string) string { return tc.env[name] }); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// With an address, a value that the libraries would drop without a word stops the start. The error names the variable, and never the
// value.
func TestAValueThatTheLibrariesWouldDropStopsTheStart(t *testing.T) {
	const canary = "canary"
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"no such sampler":            {map[string]string{"OTEL_TRACES_SAMPLER": "ratio"}, "OTEL_TRACES_SAMPLER "},
		"a ratio with a comma":       {map[string]string{"OTEL_TRACES_SAMPLER": "traceidratio", "OTEL_TRACES_SAMPLER_ARG": "0,0001"}, "OTEL_TRACES_SAMPLER_ARG"},
		"a ratio above one":          {map[string]string{"OTEL_TRACES_SAMPLER": "parentbased_traceidratio", "OTEL_TRACES_SAMPLER_ARG": "10"}, "OTEL_TRACES_SAMPLER_ARG"},
		"a ratio that is no number":  {map[string]string{"OTEL_TRACES_SAMPLER": "traceidratio", "OTEL_TRACES_SAMPLER_ARG": "NaN"}, "OTEL_TRACES_SAMPLER_ARG"},
		"a header without a name":    {map[string]string{"OTEL_EXPORTER_OTLP_HEADERS": "Bearer " + canary}, "OTEL_EXPORTER_OTLP_HEADERS"},
		"a second header without =":  {map[string]string{"OTEL_EXPORTER_OTLP_HEADERS": "a=b,Bearer " + canary}, "OTEL_EXPORTER_OTLP_HEADERS"},
		"a header with a space":      {map[string]string{"OTEL_EXPORTER_OTLP_HEADERS": "x key=" + canary}, "OTEL_EXPORTER_OTLP_HEADERS"},
		"a header with a wrong code": {map[string]string{"OTEL_EXPORTER_OTLP_HEADERS": "key=" + canary + "%zz"}, "OTEL_EXPORTER_OTLP_HEADERS"},
		"a header with a new line":   {map[string]string{"OTEL_EXPORTER_OTLP_HEADERS": "key=" + canary + "%0Ax"}, "OTEL_EXPORTER_OTLP_HEADERS"},
		"the headers of one signal":  {map[string]string{"OTEL_EXPORTER_OTLP_LOGS_HEADERS": canary}, "OTEL_EXPORTER_OTLP_LOGS_HEADERS"},
		"an interval with a unit":    {map[string]string{"OTEL_METRIC_EXPORT_INTERVAL": "60s"}, "OTEL_METRIC_EXPORT_INTERVAL"},
		"an interval of ages":        {map[string]string{"OTEL_METRIC_EXPORT_INTERVAL": "9223372036854775807"}, "OTEL_METRIC_EXPORT_INTERVAL"},
		"a time limit with a unit":   {map[string]string{"OTEL_EXPORTER_OTLP_TIMEOUT": "10s"}, "OTEL_EXPORTER_OTLP_TIMEOUT"},
		"a delay with a unit":        {map[string]string{"OTEL_BSP_SCHEDULE_DELAY": "5s"}, "OTEL_BSP_SCHEDULE_DELAY"},
		"an exporter we do not have": {map[string]string{"OTEL_METRICS_EXPORTER": "prometheus"}, "OTEL_METRICS_EXPORTER"},
		"attributes without =":       {map[string]string{"OTEL_RESOURCE_ATTRIBUTES": canary}, "OTEL_RESOURCE_ATTRIBUTES"},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.example.com", "OTEL_TRACES_EXPORTER": "otlp"}
			maps.Copy(env, tc.env)
			_, err := start(t, telemetry.ServiceServe, env)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), canary) {
				t.Errorf("the start: %v; want a refusal that names %s and no value", err, tc.want)
			}
		})
	}
	// What a signal that is off would use is not looked at.
	if _, err := start(t, telemetry.ServiceServe, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.example.com", "OTEL_TRACES_SAMPLER": "ratio",
		"OTEL_METRICS_EXPORTER": "none", "OTEL_METRIC_EXPORT_INTERVAL": "60s", "OTEL_LOGS_EXPORTER": "none"}); err != nil {
		t.Errorf("a sampler without traces and an interval without metrics: %v", err)
	}
}

// What the check lets through is what the libraries then do: the ratio of the traces, and the headers of a request.
func TestTheSettingsThatPassAreTaken(t *testing.T) {
	arrived := make(chan http.Header, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		arrived <- r.Header
	}))
	defer srv.Close()
	tel, err := start(t, telemetry.ServiceServe, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": srv.URL, "OTEL_TRACES_EXPORTER": "otlp",
		"OTEL_TRACES_SAMPLER": "TraceIDRatio", "OTEL_TRACES_SAMPLER_ARG": "0.0", "OTEL_METRIC_EXPORT_INTERVAL": "60000",
		"OTEL_EXPORTER_OTLP_HEADERS": "x-key=one%20two==, x-tenant=docs\n"})
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		ctx, end := tel.Trace("docs")(context.Background(), core.SpanCheck)
		if trace.SpanFromContext(ctx).IsRecording() {
			t.Fatal("a trace is recorded at the ratio 0")
		}
		end("allow", "")
	}
	if err := tel.Observe(telemetry.Families(), func(yield func(core.Sample)) { yield(core.Sample{Name: "session_no_site_total"}) }); err != nil {
		t.Fatal(err)
	}
	tel.Stop()
	select {
	case h := <-arrived:
		if !slices.Equal([]string{h.Get("X-Key"), h.Get("X-Tenant")}, []string{"one two==", "docs"}) {
			t.Errorf("the headers of the request: %v", h)
		}
	default:
		t.Error("nothing was sent")
	}
}
