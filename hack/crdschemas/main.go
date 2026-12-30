// Command crdschemas writes the JSON schemas that charts/testdata/crds holds: the custom resources that the charts render are
// checked against them (hack/kubeconform.sh). It fetches each CustomResourceDefinition at a pinned version, refuses one whose digest is
// not the pinned one, takes the schema of the version the chart uses, drops the descriptions, and closes every object, so that a
// misspelled field fails. `just crd-schemas` runs it, after a change to the pins below; charts/testdata/crds/README.md names the
// same versions.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	dir = "charts/testdata/crds"
	ack = "https://raw.githubusercontent.com/aws-controllers-k8s/"
)

var pins = []struct{ url, sha256, version string }{
	{"https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/v0.96.0/example/prometheus-operator-crd/monitoring.coreos.com_podmonitors.yaml", "c5c36f8972d1a4e61a1c24394c401fbb2b872698e7630268aff3dae9a303a86c", "v1"},
	{"https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/v0.96.0/example/prometheus-operator-crd/monitoring.coreos.com_prometheusrules.yaml", "775f47be1659f21f355b356c118a077ea10802eecb766991d02affdf6d5cc8ef", "v1"},
	{ack + "kms-controller/v1.9.0/LICENSE", "09e8a9bcec8067104652c168685ab0931e7868f9c8284b66f5ae6edae5f1130b", ""},
}

type definition struct {
	Spec struct {
		Group string `yaml:"group"`
		Names struct {
			Kind string `yaml:"kind"`
		} `yaml:"names"`
		Versions []struct {
			Name   string `yaml:"name"`
			Schema struct {
				OpenAPI map[string]any `yaml:"openAPIV3Schema"`
			} `yaml:"schema"`
		} `yaml:"versions"`
	} `yaml:"spec"`
}

func main() {
	log.SetFlags(0)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, p := range pins {
		if err := write(ctx, p.url, p.sha256, p.version); err != nil {
			log.Fatalf("crdschemas: %s: %v", p.url, err)
		}
	}
}

func fetch(ctx context.Context, url, digest string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("status %d, and the digest is %x, not the pinned one", res.StatusCode, sum)
	}

	return body, nil
}

func write(ctx context.Context, url, digest, version string) error {
	body, err := fetch(ctx, url, digest)
	if err != nil {
		return err
	}
	// The licence that all of them are under, beside them.
	if version == "" {
		return os.WriteFile(filepath.Join(dir, "LICENSE"), body, 0o600)
	}
	var crd definition
	if err := yaml.Unmarshal(body, &crd); err != nil {
		return err
	}
	for _, v := range crd.Spec.Versions {
		if v.Name != version {
			continue
		}
		out, err := json.Marshal(closed(v.Schema.OpenAPI))
		if err != nil {
			return err
		}
		// The name is the one hack/kubeconform.sh looks for.
		name := fmt.Sprintf("%s_%s_%s.json", crd.Spec.Group, strings.ToLower(crd.Spec.Names.Kind), version)

		return os.WriteFile(filepath.Join(dir, name), append(out, '\n'), 0o600)
	}

	return fmt.Errorf("the definition has no version %s", version)
}

// closed is an OpenAPI schema as a strict JSON schema: an object with named properties takes no others.
func closed(s map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range s {
		switch k {
		case "description", "format", "default", "example":
			continue
		case "properties":
			properties, _ := v.(map[string]any)
			inner := make(map[string]any, len(properties))
			for name, p := range properties {
				if m, ok := p.(map[string]any); ok {
					inner[name] = closed(m)
				}
			}
			out[k] = inner
			if s["x-kubernetes-preserve-unknown-fields"] != true {
				out["additionalProperties"] = false
			}
		case "items", "additionalProperties", "not":
			if m, ok := v.(map[string]any); ok {
				v = closed(m)
			}
			out[k] = v
		default:
			if !strings.HasPrefix(k, "x-kubernetes-") {
				out[k] = v
			}
		}
	}

	return out
}
