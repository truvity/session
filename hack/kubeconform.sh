#!/usr/bin/env bash
#
# Validate what the charts render against the Kubernetes API's own schemas, and the custom resources against those of their
# operators (charts/testdata/crds). The chart tests would pass for a Deployment with a misspelled field, which the API server
# ignores. The input is the committed renders, which a reviewer read.
set -euo pipefail
cd "$(dirname "$0")/.."

# The newest Kubernetes line the renders are checked against. Override with KUBERNETES_VERSION.
version="${KUBERNETES_VERSION:-1.36.0}"
kubeconform -kubernetes-version "$version" -strict -summary \
    -schema-location default \
    -schema-location 'charts/testdata/crds/{{ .Group }}_{{ .ResourceKind }}_{{ .ResourceAPIVersion }}.json' \
    charts/testdata/golden/*.yaml charts/testdata/golden/session-infra/*.yaml
