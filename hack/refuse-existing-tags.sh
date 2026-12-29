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
    if docker manifest inspect "$ref" >/dev/null 2>&1; then
        echo "image: $ref is already in the registry; a tag is never moved" >&2
        exit 1
    fi
done
