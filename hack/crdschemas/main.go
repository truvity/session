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
	dir                = "charts/testdata/crds"
	ack                = "https://raw.githubusercontent.com/aws-controllers-k8s/"
	prometheusOperator = "https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/v0.96.0/"
)

var pins = []struct{ url, sha256, version string }{
	{prometheusOperator + "example/prometheus-operator-crd/monitoring.coreos.com_podmonitors.yaml", "c5c36f8972d1a4e61a1c24394c401fbb2b872698e7630268aff3dae9a303a86c", "v1"},
	{prometheusOperator + "example/prometheus-operator-crd/monitoring.coreos.com_prometheusrules.yaml", "775f47be1659f21f355b356c118a077ea10802eecb766991d02affdf6d5cc8ef", "v1"},
	{ack + "dynamodb-controller/v1.17.1/config/crd/bases/dynamodb.services.k8s.aws_tables.yaml", "e2c733205c7ecfa81a8eeef7194f4e715fd778e80e89fdce9c3cbce824a79eb0", "v1alpha1"},
	{ack + "iam-controller/v1.14.0/config/crd/bases/iam.services.k8s.aws_roles.yaml", "60a4abf1a8832c315343e1c18e52337b7e7dc30256e4a1d8165c7c782daf2f77", "v1alpha1"},
	{ack + "eks-controller/v1.29.2/config/crd/bases/eks.services.k8s.aws_podidentityassociations.yaml", "4ce1a47ebcd79fe26e6481412d8df7dc60140dbd4d81f983f9f27b805b91c597", "v1alpha1"},
	{ack + "kms-controller/v1.9.0/config/crd/bases/kms.services.k8s.aws_keys.yaml", "f139883f3211ddc1651d4e774007fb298e2e2796c825d861cbe83eb8f314f5f0", "v1alpha1"},
	{ack + "kms-controller/v1.9.0/config/crd/bases/kms.services.k8s.aws_aliases.yaml", "9d4e27823ca41c09864c1abb220747df369d701e87ff99f11f2e15a75e46aa96", "v1alpha1"},
	{"https://raw.githubusercontent.com/cloudnative-pg/cloudnative-pg/v1.31.0/config/crd/bases/postgresql.cnpg.io_clusters.yaml", "c52d637d96fde0a1b5169b7da322b01fdf2e1530c9446b64c601a579c4a36fce", "v1"},
	{prometheusOperator + "LICENSE", "d944a57b4a9807adbf98cf93ebe7b30e70b43d4742dda15640b86d099a7f65f3", ""},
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
