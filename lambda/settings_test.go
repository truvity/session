package lambda_test

import (
	"encoding/json"
	"os"
	"testing"
)

// Each function says its memory and timeout (Lambda's defaults, 128 MB and 3 s, do not suit), and the authorizer ends before an
// HTTP API stops waiting for it, which is 10 s (docs/lambda.md).
func TestTheFunctionsSayTheirMemoryAndTimeout(t *testing.T) {
	b, err := os.ReadFile("functions.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Functions map[string]struct {
			Memory  int `json:"memory_mb"`
			Timeout int `json:"timeout_seconds"`
		} `json:"functions"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	for name, fn := range f.Functions {
		if fn.Memory <= 128 || fn.Timeout <= 3 {
			t.Errorf("%s: %d MB, %d s", name, fn.Memory, fn.Timeout)
		}
	}
	if a := f.Functions["authorizer"]; a.Timeout >= 10 {
		t.Errorf("the authorizer's timeout of %d s is not under the 10 s that an HTTP API waits", a.Timeout)
	}
}
