#!/usr/bin/env bash
#
# Build the images and package the charts the way a release does: GoReleaser builds and pushes every image and records what it
# pushed, then helmctl puts the digest into charts/session and packages it and charts/session-infra (into dist/charts; nothing
# pushes a chart).
#
# Without IMAGE_REPO the images go to a registry in a container on the loopback, removed at the end, so nothing leaves this
# machine. The chart then names that registry: it is for looking at, not for installing elsewhere. image.yaml sets
# IMAGE_REPO=ghcr.io/truvity to publish the images of master.
#
#   IMAGE_REPO   the namespace the images go to; unset is a registry of this run
#   IMAGE_TAG    default snapshot-<12 of the commit>
#   SNAPSHOT_IMAGES_ONLY=true   stop after the images and the check of their architectures: no release files, no chart.
#                               image.yaml sets it, so nothing else runs beside its login to the registry.
#
# `--skip=validate` lets a commit that is not a tag be built. NEVER `--snapshot`: it pushes nothing, and then there is no
# digest to put into the chart.
set -euo pipefail
cd "$(dirname "$0")/.."

sha=$(git rev-parse HEAD)
export IMAGE_TAG="${IMAGE_TAG:-snapshot-${sha:0:12}}"
export GITHUB_RELEASE_DISABLED=true
# The version of the build and of the chart. No tag is made: it only names the version.
export GORELEASER_CURRENT_TAG="${GORELEASER_CURRENT_TAG:-v0.0.0-snapshot.${sha:0:12}}"

step() { printf '\n==> %s\n' "$1"; }

if [ -z "${IMAGE_REPO:-}" ]; then
    registry="registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"
    name="session-snapshot-$$"
    docker run -d --rm --name "$name" -p 127.0.0.1::5000 "$registry" >/dev/null
    trap 'docker rm -f -v "$name" >/dev/null 2>&1 || true' EXIT
    port=$(docker port "$name" 5000/tcp | head -1 | awk -F: '{print $NF}')
    for _ in $(seq 1 60); do
        curl -sf -o /dev/null "http://127.0.0.1:$port/v2/" && break
        sleep 0.5
    done
    IMAGE_REPO="127.0.0.1:$port/truvity"
fi
export KO_DOCKER_REPO="$IMAGE_REPO"

step "the images, built and pushed to ${IMAGE_REPO} as ${IMAGE_TAG}"
# No Docker daemon for GoReleaser: ko takes a base image that the daemon already holds, which is of one platform, in place of the
# pinned index, and then publishes an image of that platform alone.
skip=validate,announce
# `before` is the hook that builds the release's files (hack/release-assets.sh); `archive` packs them.
[ "${SNAPSHOT_IMAGES_ONLY:-}" != true ] || skip="$skip,before,archive"
SNAPSHOT_DOCKER_HOST="${DOCKER_HOST:-}" DOCKER_HOST=unix:///nonexistent goreleaser release --clean --skip="$skip"

step "every image is of both architectures"
jq -r '.[] | select(.type == "Docker Manifest") | .name' dist/artifacts.json | while read -r ref; do
    got=$(docker buildx imagetools inspect --raw "$ref" </dev/null | jq -r '[.manifests[]? | .platform | "\(.os)/\(.architecture)"] | sort | join(" ")')
    [ "$got" = "linux/amd64 linux/arm64" ] || { echo "snapshot: $ref is of [$got], not of linux/amd64 and linux/arm64" >&2; exit 1; }
    echo "$ref: $got"
done

[ "${SNAPSHOT_IMAGES_ONLY:-}" != true ] || exit 0

step "the charts, packaged from what was just pushed"
rm -rf dist/charts
bin/helmctl goreleaser-manifest --goreleaser-dist dist -o dist/goreleaser-manifest.json
for chart in session session-infra; do
    bin/helmctl package \
        --chart "charts/$chart" \
        --manifest dist/goreleaser-manifest.json \
        --require-image-digests \
        --output dist/charts
done

# The chart renders with the digest it carries: nothing but a site's own settings is given. session-infra holds no image. Both
# have the version of this build.
step "the packaged charts, rendered"
version=${GORELEASER_CURRENT_TAG#v}
helm template session "dist/charts/session-$version.tgz" --values charts/testdata/dynamodb.yaml | grep -m1 'image: .*@sha256:'
helm template session-infra "dist/charts/session-infra-$version.tgz" --values charts/testdata/session-infra/dynamodb-roles-keys.yaml |
    grep -m1 "helm.sh/chart: session-infra-$version\$"
ls dist/charts
