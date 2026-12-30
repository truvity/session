package telemetry_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/telemetry"
)

// Decision 0073: the counter of the calls that make a data key at the root starts at 0 under the root, and is not there otherwise.
func TestTheDataKeyCounterStartsUnderTheRootOnly(t *testing.T) {
	for _, under := range []bool{false, true} {
		tel, err := telemetry.Start(t.Context(), telemetry.Options{Service: telemetry.ServiceServe, Version: "1.2.3", Stderr: slog.DiscardHandler,
			DataKeysUnderRoot: under, Getenv: func(string) string { return "" }})
		if err != nil {
			t.Fatal(err)
		}
		var page bytes.Buffer
		if err := tel.WritePage(context.Background(), &page, func(io.Writer) error { return nil }, nil, func(func(core.Sample)) {}); err != nil {
			t.Fatal(err)
		}
		tel.Stop()
		if !strings.Contains(page.String(), "Decrypt") {
			t.Fatalf("no counter of Decrypt on the page:\n%s", page.String())
		}
		if got := strings.Contains(page.String(), "GenerateDataKey\""); got != under {
			t.Errorf("under the root %v: the counter of GenerateDataKey is there: %v", under, got)
		}
	}
}
