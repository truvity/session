#!/usr/bin/env bash
#
# Fail when one of the images already has the tag: a tag is never moved (decision 0028, kept by 0067). All are checked before
# anything is pushed, so a refused tag leaves every image as it was.
#
#   hack/refuse-existing-tags.sh TAG IMAGE [IMAGE ...]
set -euo pipefail
tag=$1
shift
for image in "$@"; do
    ref="ghcr.io/truvity/$image:$tag"
    if out=$(docker manifest inspect "$ref" 2>&1); then
        echo "image: $ref is already in the registry; a tag is never moved" >&2
        exit 1
    fi
    # Only the registry's own "manifest unknown" says the tag is free: a refused login, a limit or an outage says nothing.
    if [[ "$out" != *"manifest unknown"* ]]; then
        echo "image: cannot tell whether $ref is in the registry: $out" >&2
        exit 1
    fi
done
