#!/usr/bin/env bash
#
# The files of a release that GoReleaser does not build: the zip of the Lambda functions for each architecture, in
# dist-assets/. The Lambda Web Adapter's layer is not attached: it is another project's executable, which `just build-lambda`
# takes from its own image. So it is not built here either, and a release pulls no image for its files.
#
#   hack/release-assets.sh VERSION
set -euo pipefail
cd "$(dirname "$0")/.."
version=$1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rm -rf dist-assets
mkdir -p dist-assets
just build-lambda "$version" "arm64 amd64" "$work" no
for arch in arm64 amd64; do
    cp "$work/$arch/session.zip" "dist-assets/session-lambda_${version}_linux_${arch}.zip"
done
