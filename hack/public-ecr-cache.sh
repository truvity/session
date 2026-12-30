#!/usr/bin/env bash
# The images that a test pulls from public.ecr.aws, in a registry on the loopback that keeps them in a directory. CI keeps that directory
# in the GitHub Actions cache: public.ecr.aws limits what one address may pull without an account, the runners share their addresses,
# and a retry on the same runner is refused again.
#
#   public-ecr-cache.sh key SET         the cache's key: a hash of the pins of the set, so only a new pin makes a new one
#   public-ecr-cache.sh start SET DIR   start the registry on DIR, and copy into it what DIR lacks of the set. With all of it in DIR,
#                                       public.ecr.aws is not asked. The recipes pull from the registry when PUBLIC_ECR names it; in a
#                                       GitHub job this script sets that for the steps after it. Run it as `just public-ecr-cache`
#
# The sets are `lambda` (build-lambda, test-lambda) and `dynamodb` (test-chart-dynamodb).
#
# When the registry does not start or cannot be filled in time, DIR is removed, so that no half of a set is kept, PUBLIC_ECR stays
# unset, and the recipes pull from public.ecr.aws themselves: a failed fill never fails a job.
#
# DIR is not trusted, and may be damaged: a cache that could not be unpacked leaves what it had written. A blob that is not of its name
# empties DIR, and what is missing is copied again. Beyond that the recipes ask for every image by the digest of its pin, and Docker,
# containerd and Helm check what they get against it, whoever serves it. The release and image workflows still do not use this: they
# pull no image from public.ecr.aws.
#
# Not a pull-through cache (the registry's proxy mode): that asks for a blob with HEAD first, which public.ecr.aws answers with 401.
set -euo pipefail
cd "$(dirname "$0")/.."
usage() { echo "usage: public-ecr-cache.sh key SET | start SET DIR, where SET is lambda or dynamodb" >&2; exit 2; }

# What this script puts in DIR for a pin. A cache is never written again under its key, so raise it when that changes.
layout="layout 1"

case "${2:-}" in
    lambda) of='^public\.ecr\.aws/(lambda|awsguru)/' ;;
    dynamodb) of='^public\.ecr\.aws/aws-controllers-k8s/' ;;
    *) usage ;;
esac
pins=$(grep -ohE 'public\.ecr\.aws/[^" ]+@sha256:[0-9a-f]{64}' Justfile lambda/web-adapter.image | grep -E "$of" | sort -u)

# fill REGISTRY: copy into it what it lacks of the set. An index keeps its digest, and only the images of this architecture are copied.
fill() {
    here="$1/v2" there=https://public.ecr.aws/v2
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    arch=$(go env GOARCH)
    accept='Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
    has() { curl -sfI -m 20 -o /dev/null -H "$accept" "$here/$1"; }
    # The token is asked for with the first thing that is missing, so that a full registry makes no request to public.ecr.aws.
    get() { # REPOSITORY PATH FILE
        if [ -z "$token" ]; then
            echo "public-ecr-cache: copying $pin" >&2
            token=$(curl -sSf --retry 2 -m 30 "https://public.ecr.aws/token/?service=public.ecr.aws&scope=repository:$1:pull" | jq -er .token)
        fi
        curl -sSfL --retry 2 -H "Authorization: Bearer $token" -H "$accept" -o "$work/$3" "$there/$1/$2"
    }
    # The registry refuses an upload that is not of the digest.
    blob() { # REPOSITORY DIGEST
        if has "$1/blobs/$2"; then return; fi
        get "$1" "blobs/$2" blob
        local to
        to=$(curl -sSf -X POST -D - -o /dev/null "$here/$1/blobs/uploads/" | tr -d '\r' | awk 'tolower($1) == "location:" { print $2 }')
        curl -sSf -o /dev/null -H 'Content-Type: application/octet-stream' -T "$work/blob" "$to&digest=$2"
    }
    # A manifest that is there does not say that its parts are: they are looked at every time.
    manifest() { # REPOSITORY DIGEST
        local parts part type missing=""
        if has "$1/manifests/$2"; then
            curl -sSf -m 20 -H "$accept" -o "$work/$2" "$here/$1/manifests/$2"
        else
            missing=1
            get "$1" "manifests/$2" "$2"
        fi
        if jq -e .manifests "$work/$2" >/dev/null; then
            type=application/vnd.oci.image.index.v1+json
            parts=$(jq -er --arg arch "$arch" '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch) | .digest' "$work/$2")
            for part in $parts; do manifest "$1" "$part"; done
        else
            type=application/vnd.oci.image.manifest.v1+json
            parts=$(jq -er '.config.digest, .layers[].digest' "$work/$2")
            for part in $parts; do blob "$1" "$part"; done
        fi
        [ -n "$missing" ] || return 0
        type=$(jq -r --arg type "$type" '.mediaType // $type' "$work/$2")
        curl -sSf -o /dev/null -H "Content-Type: $type" -T "$work/$2" "$here/$1/manifests/$2"
    }
    for pin in $pins; do
        repository=${pin#public.ecr.aws/} digest=${pin##*@} token=""
        repository=${repository%@*} repository=${repository%:*}
        manifest "$repository" "$digest"
        [ -n "$token" ] || echo "public-ecr-cache: kept: $pin" >&2
    done
}

case "$1" in
    key) printf '%s\n' "$layout" "$pins" | sha256sum | cut -c1-32; exit ;;
    fill) fill "$3"; exit ;; # a process of its own, so that its first failure ends it
    start) dir=$(realpath -m "${3:?DIR}") ;;
    *) usage ;;
esac

# Every blob in DIR has the digest that is its name: .../blobs/sha256/<two digits>/<digest>/data.
sound() {
    local blobs="$dir/docker/registry/v2/blobs/sha256"
    [ -d "$blobs" ] || return 0
    find "$blobs" -type f -name data -exec sha256sum {} + | awk '{ n = split($0, at, "/"); if ($1 != at[n - 1]) bad = 1 } END { exit bad }'
}

# As this user, so that the cache can read the files. Validation is off because an index stays without its other architectures.
start() {
    mkdir -p "$dir"
    timeout 120 docker run -d --name "$name" --user "$(id -u):$(id -g)" -p 127.0.0.1::5000 -v "$dir:/var/lib/registry" \
        -e OTEL_TRACES_EXPORTER=none -e REGISTRY_LOG_LEVEL=info -e REGISTRY_VALIDATION_DISABLED=true "${REGISTRY_IMAGE:?}" >/dev/null || return 1
    at=$(docker port "$name" 5000/tcp | head -1) || return 1
    for _ in $(seq 1 40); do
        if curl -sf -m 2 -o /dev/null "http://$at/v2/"; then return 0; fi
        sleep 0.5
    done
    return 1
}

if ! sound; then
    echo "public-ecr-cache: $dir is damaged: emptied, and filled again" >&2
    rm -rf "$dir/docker"
fi
name="session-public-ecr-$$"
# The time limit is for the whole fill: a refusal can name a long wait, and a transfer can crawl.
if ! { start && timeout -k 10 300 bash hack/public-ecr-cache.sh fill "$2" "http://$at"; }; then
    docker rm -f -v "$name" >/dev/null 2>&1 || true
    rm -rf "$dir/docker"
    rmdir "$dir" || true
    echo "public-ecr-cache: no registry; the recipes pull from public.ecr.aws themselves" >&2
    exit 0
fi
[ -z "${GITHUB_ENV:-}" ] || echo "PUBLIC_ECR=$at" >>"$GITHUB_ENV"
echo "export PUBLIC_ECR=$at   # remove it with: docker rm -f -v $name"
