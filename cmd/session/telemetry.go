package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"atoom.id/common/place"

	"github.com/truvity/session/internal/telemetry"
)

// The telemetry of the process (decision 0071, docs/telemetry.md). `serve` and `mint` start it after the hardening, as they read
// nothing before that, and stop it when everything else has stopped. The authorizer starts it to say that it is off. The other
// commands accept its flag and send nothing.

// logHandler writes the log to stderr. A test replaces it.
var logHandler slog.Handler = slog.NewJSONHandler(os.Stderr, nil)

// startTelemetry connects the telemetry of the command to the flags and to the default logger. The refusals that the log leaves out
// are left out before a copy is made, so they are not sent either. stop sends what is left, within a few seconds at most.
func startTelemetry(ctx context.Context, service string, f *serveFlags) (stop func(), err error) {
	onLambda := place.Here().Lambda()
	t, err := telemetry.Start(ctx, telemetry.Options{Service: service, Version: version, Stderr: logHandler,
		AllowPlainHTTP: f.otel.AllowPlainHTTP, OnLambda: onLambda, DataKeysUnderRoot: f.underRoot()})
	if err != nil {
		// The library names its option; whoever starts the program knows the flag.
		if !f.otel.AllowPlainHTTP && strings.Contains(err.Error(), "AllowPlainHTTP") {
			err = fmt.Errorf("%w: use https, or --otel-allow-plain-http for a collector in the cluster", err)
		}
		return nil, err
	}
	prev := slog.Default()
	slog.SetDefault(slog.New(quietRefusals{t.Handler()}))
	switch {
	case onLambda && telemetry.Asked(os.Getenv):
		slog.Warn("telemetry is off on AWS Lambda: an address of a collector is set and nothing is sent")
	case !onLambda && telemetry.Unanswered(os.Getenv):
		slog.Info("telemetry is not sent: variables of OpenTelemetry are set, and no address of a collector")
	}
	f.telemetry = t
	return func() {
		t.Stop()
		slog.SetDefault(prev)
	}, nil
}

// metricsPage serves /metrics.
func (a *app) metricsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_ = a.f.telemetry.WritePage(r.Context(), w, a.table.WriteMetrics, telemetry.Families(), a.table.Samples)
}
