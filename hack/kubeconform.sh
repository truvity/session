#!/usr/bin/env bash
#
# Validate what the chart renders against the Kubernetes API's own schemas. The chart tests would pass for a Deployment with a
# misspelled field, which the API server ignores. The input is the committed renders, which a reviewer read.
set -euo pipefail
cd "$(dirname "$0")/.."

# The newest Kubernetes line the renders are checked against. Override with KUBERNETES_VERSION.
version="${KUBERNETES_VERSION:-1.36.0}"
kubeconform -kubernetes-version "$version" -strict -summary charts/testdata/golden/*.yaml
