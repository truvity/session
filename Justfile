# Recipes for session: what CI and people run. Run them inside the devbox shell (`devbox shell`, or `devbox run -- just <recipe>`).
# The test containers are pinned by digest here and nowhere else; each recipe that starts one removes it at the end.

set shell := ["bash", "-euo", "pipefail", "-c"]

keycloak_image := "quay.io/keycloak/keycloak:26.8.1@sha256:3f3c5f8e03c614774b4bd9173b88391fefa4153bfc010d8012d59ad825377332"
envoy_image := "envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed"
nginx_image := "nginx:1.30.8-alpine-slim@sha256:e9eaa7298465eab06d618c51556fdcf3fb5061f9ff40bd28ee898fbd7ee7f900"
browser_image := "chromedp/headless-shell:157.0.8103.27@sha256:7bee201478b2f6266aae01243740ee85c16281e32f42d3aed9fdf04f4eace7a1"
nats_image := "nats:2.15.2-alpine@sha256:afae2fdbe2e326c65e1246cb83b9d05d319188734f3bd577ac8072daae78a10f"
# sluis v1, the issuer without PAR and with private_key_jwt (decision 0033): the first release with private_key_jwt is 1.88.0; the test runs 1.88.3.
sluis_v1_image := "ghcr.io/truvity/sluis/sluis:1.88.3@sha256:58eaee7d9dd58d13c700f7de3522d5d45aa90c747eec7ac3807abbbcb1295b2c"
dynamodb_image := "amazon/dynamodb-local@sha256:6ada631ec7aa5fc83446855eb17233e3dad184fec47477e8140c6c569cfe0c86"
# The OpenID Foundation conformance suite's server, release v5.3.6, as its project publishes it, and the MongoDB its own compose file
# runs it with (decision 0056).
oidf_image := "registry.gitlab.com/openid/conformance-suite:release-v5.3.6@sha256:d138e9c6001468a676446ae817573203f824788b85cda968b7a998428f887510"
oidf_mongo_image := "mongo:6.0.13@sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070"
# The drivers of the off-node proof (decision 0044): rqlite as atoom pins it for its own tests (v10.6.6), PostgreSQL, and atoom's own images of
# the rqlite and PostgreSQL stores and the software key driver, release 0.46.0. They are the thin mains that a tier-0 core node runs as processes
# beside session.
# The KMS emulator and the HTTP client of examples/stack, for the one-machine check.
local_kms_image := "nsmithuk/local-kms@sha256:e070866476b20973a9e23a9b636204b7a222e4169a6e03198d27b80d47ed28e3"
curl_image := "curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40"
rqlite_image := "rqlite/rqlite:10.6.6@sha256:e98baaf915dcbb0abb43f6ef0c1ba7c1dc35efb3d0e63ecd42f313f7fecb7f0d"
atoom_store_rqlite_image := "ghcr.io/opwerm/atoom-store-rqlite:0.46.0@sha256:b8a6da5c508b36aa039594d6671243cff639f4d5066a5e4d734a34d41985081a"
atoom_key_software_image := "ghcr.io/opwerm/atoom-key-software:0.46.0@sha256:e3993f61b647176de849e55bb3c8c2610062e2385c2d5e87555ff0a16934ea60"
postgres_image := "postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"
atoom_store_postgres_image := "ghcr.io/opwerm/atoom-store-postgres:0.46.0@sha256:32bc291fb535e45b10e16897359946fdfd39dc6dc6030c897e746f1dbf1f17b1"
# OpenBao and atoom's OpenBao key driver, for the root in OpenBao (test-openbao-root).
openbao_image := "openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908"
atoom_key_openbao_image := "ghcr.io/opwerm/atoom-key-openbao:0.46.0@sha256:6351b8c0e08f1cdb996d06cb1e428b95523df48418512c667b49ce0c590b2fc9"
# The charts in a cluster (test-chart-postgres, test-chart-dynamodb): the node image that kind 0.32.0 was released with, a registry for the
# image of the tree, the CloudNativePG operator with its manifest and the PostgreSQL it runs by default (the smaller variant), and ACK's
# controller. The operators' versions are those of the schemas in charts/testdata/crds.
kind_node_image := "kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5"
registry_image := "registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"
cnpg_version := "1.31.0"
cnpg_manifest_sha256 := "8c21ba315125dc9b32f7c7e91dd25afd417b13865d5d4b1fd924b3387a404520"
cnpg_image := "ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:6ed63fb1eabc68487e1abdc5ca70973ccb8caced885f887a8953f0260ca9293e"
cnpg_postgres_image := "ghcr.io/cloudnative-pg/postgresql:19.0-minimal-trixie@sha256:6d49d27c46357c97e4e6b3226c5a7128abf20f342ee8efb5571ac501c64ba800"
ack_dynamodb_chart := "oci://public.ecr.aws/aws-controllers-k8s/dynamodb-chart:1.17.1@sha256:05796d63862476eff002dd785635bb24aae93ae15c0251cf7c19918cb469f28c"
ack_dynamodb_image := "public.ecr.aws/aws-controllers-k8s/dynamodb-controller:1.17.1@sha256:4c852ac58e7249904f656531d7b3caf0748cceac7d2f97c7e24bee514fdc22c3"

default:
    @just --list

# Where the images pinned from public.ecr.aws are pulled from. CI sets PUBLIC_ECR to a registry on the loopback that keeps them between
# runs (public-ecr-cache). The digest of the pin is asked for and checked in both cases. When that registry cannot be filled, PUBLIC_ECR
# stays unset and nothing fails; when it ends later, the Docker pulls of build-lambda and test-lambda do fail.
public_ecr := env("PUBLIC_ECR", "public.ecr.aws")

# AWS's base image of the runtime provided.al2023, which carries the runtime interface emulator (aws-lambda-rie).
lambda_image := replace("public.ecr.aws/lambda/provided:al2023@sha256:4389209379db22f6caca72748d8cbfd86a470b5d0a9ff9efcdcf47198175edce", "public.ecr.aws", public_ecr)

# Everything CI runs.
check: lint check-catalogue check-docs-reference check-atoom-images release-hold-test goreleaser-check chart build test test-dynamodb test-postgres test-nats test-keycloak test-sluis-v1 test-envoy test-nginx test-conformance test-oidf test-socket-drivers test-stack test-lambda test-one-machine test-chart-postgres test-chart-dynamodb snapshot vuln

# Build every package. CGO is off: the binary is static.
build:
    CGO_ENABLED=0 go build ./...

# The committed catalogue (decisions 0036 and 0051): session's AuditCatalogue document, plain and unsigned, made from the action table in internal/audit,
# for the release 0.0.0, which every build before the first tag is a pre-release of. Run it after a change to the table.
catalogue:
    go run ./cmd/session catalogue --release 0.0.0 > deploy/audit/audit-catalogue.json

# Fails while the committed catalogue is not what the table makes.
check-catalogue:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! go run ./cmd/session catalogue --release 0.0.0 | diff -u deploy/audit/audit-catalogue.json -; then
        echo "::error file=deploy/audit/audit-catalogue.json::not what the action table makes: run 'just catalogue' and commit it"
        exit 1
    fi

# The reference pages of the website, made from the program's flags and the charts' values (hack/docsref). Run it after a
# change to a flag, its help text, values.yaml or values.schema.json.
docs-reference:
    go run ./hack/docsref

# Fails while a committed reference page is old.
check-docs-reference:
    go run ./hack/docsref -check

# The images and the chart, built as a release builds them, into dist/ (decision 0067). The images go to a registry of this run
# on the loopback unless IMAGE_REPO names one, so nothing leaves the machine; hack/snapshot.sh says what it needs.
snapshot:
    hack/snapshot.sh

# The atoom images that the tests run are of the atoom version that session is built with (go.mod): before atoom 1.0 a library
# and a driver of different versions are not promised to work together. The chart's default driver images are the pins
# here, tag and digest, so what the tests run is what the chart runs. The trial of examples/kubernetes names no image: its README
# takes the pin from here, and so does test-shapes.
check-atoom-images:
    #!/usr/bin/env bash
    set -euo pipefail
    want=$(awk '$1 == "atoom.id/common" { sub(/^v/, "", $2); print $2; exit }' go.mod)
    refs() { grep -ohE 'ghcr\.io/[a-z0-9-]+/atoom-[a-z-]+:[^" ]+' "$@" | sort -u; }
    got=$(refs Justfile charts/session/values.yaml | sed -E 's/^[^:]+:([^@]+).*/\1/' | sort -u)
    [ -n "$want" ] && [ "$got" = "$want" ] || { echo "check-atoom-images: the Justfile and the chart name atoom images of [$(echo $got)], go.mod has [$want]" >&2; exit 1; }
    chart=$(refs charts/session/values.yaml)
    other=$(comm -23 <(printf '%s\n' "$chart") <(refs Justfile))
    [ -n "$chart" ] && [ -z "$other" ] || { echo "check-atoom-images: charts/session/values.yaml must name the Justfile's pins, tag and digest; not among them: [$(echo $other)]" >&2; exit 1; }
    for file in trial/values.yaml trial/root.yaml key-service/values.yaml; do
        images=$(grep -c 'image: KEY_DRIVER_IMAGE$' "examples/kubernetes/$file") || true
        [ "$images" -gt 0 ] && ! refs "examples/kubernetes/$file" | grep . || { echo "check-atoom-images: examples/kubernetes/$file must say KEY_DRIVER_IMAGE and name no atoom image" >&2; exit 1; }
    done

# The rule that holds the automatic release back (hack/release-hold.sh).
release-hold-test:
    bash hack/release-hold.test.sh

# The release configuration is one GoReleaser accepts, and both of its files build on the same base.
goreleaser-check:
    #!/usr/bin/env bash
    set -euo pipefail
    KO_DOCKER_REPO=ghcr.io/truvity IMAGE_TAG=0.0.0 goreleaser check
    release=$(grep -oE 'gcr\.io/distroless/[^ ]+@sha256:[0-9a-f]{64}' .goreleaser.yaml | sort -u)
    local=$(grep -oE 'gcr\.io/distroless/[^ ]+@sha256:[0-9a-f]{64}' .ko.yaml | sort -u)
    [ -n "$release" ] && [ "$release" = "$local" ] || { echo "goreleaser-check: .goreleaser.yaml and .ko.yaml name different bases" >&2; exit 1; }

# The two charts: lint, the render tests (goldens, schema, the rights of the AWS roles), and every committed render against the
# Kubernetes API's schemas, which kubeconform fetches, and those of the operators (charts/testdata/crds). After a change to a
# template run `just golden` and read the diff.
chart:
    #!/usr/bin/env bash
    set -euo pipefail
    for values in charts/testdata/*.yaml; do
        helm lint --strict charts/session --values "$values" --set images.session.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000
    done
    for values in charts/testdata/session-infra/*.yaml; do
        helm lint --strict charts/session-infra --values "$values"
    done
    go test -count=1 ./charts/...
    hack/kubeconform.sh

# Write the schemas of the operators' custom resources again, after a change to the versions in hack/crdschemas.
crd-schemas:
    go run ./hack/crdschemas

# Write the charts' golden renders. Read the diff before committing it.
golden:
    UPDATE_GOLDEN=1 go test -count=1 -run '^TestWhatThe(Infra)?ChartRenders$' ./charts/

# With the images built from this tree: start the stack, run `signin check` with a headless browser, see that the check fails
# on a page that forgets the CSRF header, run the other commands, see that nothing in the stack reaches another network, and
# remove it. The other images are pinned by digest in the stack's compose file.
# The sign-in stack of examples/stack, started and checked end to end (decision 0059).
test-stack:
    #!/usr/bin/env bash
    set -euo pipefail
    began=$(date +%s)
    arch=$(go env GOARCH)
    export COMPOSE_PROJECT_NAME="signin-stack-$$"
    dc() { docker compose -f examples/stack/compose.yaml "$@"; }
    cleanup() {
        status=$?
        if [ "$status" -ne 0 ]; then dc --profile test logs --no-color --tail 40 || true; fi
        dc --profile test down -v --timeout 5 >/dev/null 2>&1 || true
        docker image rm ${SESSION_IMAGE:-} ${ECHO_IMAGE:-} ${SIGNIN_IMAGE:-} ko.local/session{,-echo,-signin}:stack-$$ >/dev/null 2>&1 || true
    }
    trap cleanup EXIT
    # ko puts each image into the local Docker daemon and prints its name (.ko.yaml).
    img() { KO_DOCKER_REPO=ko.local ko build --local --base-import-paths --sbom=none --tags "stack-$$" --platform "linux/$arch" "$1"; }
    export SESSION_IMAGE ECHO_IMAGE SIGNIN_IMAGE
    SESSION_IMAGE=$(img ./cmd/session)
    ECHO_IMAGE=$(img ./conformance/echo/session-echo)
    SIGNIN_IMAGE=$(img ./cmd/session-signin)
    built=$(date +%s)
    dc --profile test pull -q --policy missing
    pulled=$(date +%s)
    dc up -d --wait --wait-timeout 300 gateway browser
    up=$(date +%s)
    flags=(--ca /tls/cert.pem)
    echo "== check"
    dc --profile test run --rm test check --config /etc/signin/signin.yaml --browser http://127.0.0.1:9222 "${flags[@]}"
    echo "== check of a page that forgets the header: it must fail"
    code=0
    out=$(dc --profile test run --rm test check --config /etc/signin/forgot.yaml --browser http://127.0.0.1:9222 "${flags[@]}") || code=$?
    echo "$out"
    if [ "$code" != 1 ] || ! grep -q '^FAIL    browser-click' <<<"$out"; then echo "the missing header was not caught (exit $code)" >&2; exit 1; fi
    echo "== smoke, login, token"
    dc --profile test run --rm test smoke "${flags[@]}" --api /api/x https://app.localhost:8443
    dc --profile test run --rm test login --config /etc/signin/signin.yaml "${flags[@]}" --out /tmp/state.json
    dc --profile test run --rm test token --config /etc/signin/signin.yaml "${flags[@]}" >/dev/null
    echo "== no way out"
    [ "$(docker network inspect "${COMPOSE_PROJECT_NAME}_closed" --format '{{{{.Internal}}')" = true ]
    for url in https://kms.eu-west-1.amazonaws.com https://1.1.1.1; do
        if dc exec -T probe curl -s -o /dev/null --max-time 5 "$url"; then echo "the stack reached $url" >&2; exit 1; fi
        echo "not reached: $url"
    done
    end=$(date +%s)
    summary="build $((built - began)) s, pull $((pulled - built)) s, start to healthy $((up - pulled)) s, checks $((end - up)) s, total $((end - began)) s"
    echo "test-stack: $summary"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "Sign-in stack: $summary" >>"$GITHUB_STEP_SUMMARY"; fi

# A registry on the loopback that keeps in DIR the images of public.ecr.aws that SET needs (lambda or dynamodb), for CI
# (hack/public-ecr-cache.sh). It prints the PUBLIC_ECR that makes the recipes use it, and stays until it is removed.
public-ecr-cache set dir:
    REGISTRY_IMAGE="{{ registry_image }}" bash hack/public-ecr-cache.sh start "{{ set }}" "{{ dir }}"

# The zips of the Lambda functions (docs/lambda.md), for each architecture in OUT/<arch> (OUT is dist/lambda): session.zip, the function
# (the binary and lambda/bootstrap), and web-adapter.zip, the layer of the sign-in function (the Lambda Web Adapter from the
# image that lambda/web-adapter.image pins). The third zip, the configuration layer, is build-lambda-config. With
# adapter=no only session.zip is made, and no image is pulled: what a release attaches (hack/release-assets.sh).
build-lambda version arches="arm64 amd64" out="dist/lambda" adapter="yes":
    #!/usr/bin/env bash
    set -euo pipefail
    [[ "{{ version }}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "build-lambda: {{ version }} is not a semantic version" >&2; exit 1; }
    root=$(cd "{{ invocation_directory() }}" && realpath -m "{{ out }}")
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    for arch in {{ arches }}; do
        out="$root/$arch"
        adapter=$(awk -v arch="$arch" '$1 == arch { print $2 }' lambda/web-adapter.image)
        [ -n "$adapter" ] || { echo "build-lambda: lambda/web-adapter.image has no image for $arch" >&2; exit 1; }
        adapter="{{ public_ecr }}/${adapter#public.ecr.aws/}"
        task="$work/$arch/task" layer="$work/$arch/layer"
        mkdir -p "$out" "$task" "$layer/extensions"
        rm -f "$out/session.zip" "$out/web-adapter.zip"
        CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version={{ version }}" -o "$task/session" ./cmd/session
        install -m 0755 lambda/bootstrap "$task/bootstrap"
        if [ "{{ adapter }}" = yes ]; then
            docker pull -q --platform "linux/$arch" "$adapter" >/dev/null
            id=$(docker create --platform "linux/$arch" "$adapter" /lambda-adapter)
            docker cp "$id:/lambda-adapter" "$layer/extensions/lambda-adapter"
            docker rm "$id" >/dev/null
        fi
        # One time stamp and no extra attributes, so that the same tree makes the same zip.
        find "$work/$arch" -exec env TZ=UTC touch -t 202001010000 {} +
        (cd "$task" && TZ=UTC zip -q -X "$out/session.zip" bootstrap session)
        if [ "{{ adapter }}" = yes ]; then
            (cd "$layer" && TZ=UTC zip -q -X "$out/web-adapter.zip" extensions/lambda-adapter)
        fi
        ls -l "$out"
    done

# The configuration layer of both functions (decision 0012): the documents of DIR (the site file site.jws, or site-NAME.jws,
# the policy document and any error page), which the functions find in /opt/session, in OUT. The site files are validated first.
build-lambda-config dir out="dist/lambda/config.zip":
    #!/usr/bin/env bash
    set -euo pipefail
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    mkdir "$work/session"
    dir=$(cd "{{ invocation_directory() }}" && realpath "{{ dir }}")
    cp "$dir"/* "$work/session/"
    sites=()
    for f in "$work"/session/site*.jws; do sites+=(--site "$f"); done
    go run ./cmd/session check "${sites[@]}"
    out=$(cd "{{ invocation_directory() }}" && realpath -m "{{ out }}")
    mkdir -p "$(dirname "$out")"
    rm -f "$out"
    chmod -R u=rwX,go=rX "$work/session"
    find "$work" -exec env TZ=UTC touch -t 202001010000 {} +
    (cd "$work" && TZ=UTC zip -q -X -r "$out" session)

# The Lambda functions in AWS's runtime interface emulator (docs/lambda.md): the zips of this tree, unpacked as Lambda lays
# them out, with their settings from lambda/functions.json, on DynamoDB Local, a test Keycloak and session's KMS double. The
# test signs a person in through the sign-in function, asks the authorizer in both API Gateway shapes, and signs out; then, in
# each data key mode, `session serve` in a plain container and the authorizer on one table and one set of keys. All
# containers on the host network, listening on the loopback, removed at the end. The functions run under the refusal of
# PR_SET_DUMPABLE that AWS Lambda gives. No AWS account: it does not prove that the functions run on AWS Lambda.
test-lambda:
    #!/usr/bin/env bash
    set -euo pipefail
    arch=$(go env GOARCH)
    work=$(mktemp -d "${TMPDIR:-/tmp}/session-lambda.XXXXXX")
    ids=()
    cleanup() {
        status=$?
        if [ "$status" -ne 0 ]; then for c in "${ids[@]}"; do echo "== $c"; docker logs "$c" 2>&1 | tail -40; done; fi
        for c in "${ids[@]}"; do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
        rm -rf "$work"
    }
    trap cleanup EXIT
    # Every port here, up to base+18, stays below 32768, where Linux's ports of outgoing connections begin: one of those on a
    # function's port ends its start, and the emulator then answers with an empty body.
    base=$((20000 + RANDOM % 12000))
    kc=$base mport=$((base + 1)) ddb=$((base + 2)) kms=$((base + 3)) gw=$((base + 4))
    signin=$((base + 5)) signinapi=$((base + 6)) authz=$((base + 7)) authzapi=$((base + 8)) app=$((base + 9)) admin=$((base + 10))
    just_() { {{ just_executable() }} --justfile "{{ justfile() }}" "$@"; }

    just_ build-lambda 0.0.0-dev "$arch" "$work/zips"
    mkdir -p "$work/config" "$work/task" "$work/opt-signin" "$work/opt-authz"
    cat > "$work/config/site.jws" <<EOF
    site: app
    host: app.example.test
    issuers:
      - id: local
        label: Local Keycloak
        issuer: http://127.0.0.1:$kc/realms/lambda
        client: { id: session-app, auth: private_key_jwt }
        scopes: [openid, profile, email]
    session: { idle: 30m, max: 8h }
    policy: { document: policy-bundle }
    routes:
      - match: { prefix: /api/ }
        mode: identity-header
        audience: product
      - match: { prefix: / }
        mode: session
    EOF
    cp examples/stack/config/session/policy-bundle.jws "$work/config/"
    just_ build-lambda-config "$work/config" "$work/config.zip"
    # What each function is, from lambda/functions.json: its runtime, handler, zip, layers and environment.
    def() { jq -er --arg f "$1" ".functions[\$f].$2" lambda/functions.json; }
    runtime=$(jq -er .runtime lambda/functions.json)
    [[ "{{ lambda_image }}" == *"/provided:${runtime#provided.}@"* ]] || { echo "test-lambda: the emulator image is not of the runtime $runtime" >&2; exit 1; }
    [ "$(def signin zip)" = "$(def authorizer zip)" ] || { echo "test-lambda: the functions are of one zip" >&2; exit 1; }
    unzip -q "$work/zips/$arch/$(def signin zip)" -d "$work/task"
    # A function's layers, one over the other in /opt, in the order of lambda/functions.json.
    for f in signin authorizer; do
        dir="$work/opt-signin"; [ "$f" = signin ] || dir="$work/opt-authz"
        for l in $(jq -r --arg f "$f" '.functions[$f].layers[]' lambda/functions.json); do
            zip="$work/zips/$arch/$l"; [ "$l" != config.zip ] || zip="$work/config.zip"
            unzip -q "$zip" -d "$dir"
        done
    done
    # The emulator alone accepts PR_SET_DUMPABLE, which AWS Lambda refuses (decision 0066). Both functions are started through
    # lambda/testdata/refusedumpable, a seccomp filter that makes the kernel refuse it with the same EPERM.
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$work/refusedumpable" ./lambda/testdata/refusedumpable
    chmod -R go+rX "$work"
    allow=--allow-memory-read-by-same-user
    ! grep -q -- "$allow" lambda/functions.json || { echo "test-lambda: lambda/functions.json must not turn $allow on" >&2; exit 1; }

    password=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
    docker pull -q {{ lambda_image }} >/dev/null
    ids+=("$(docker run -d --network host -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$password" \
      {{ keycloak_image }} start-dev --http-host=127.0.0.1 --http-port="$kc" --http-management-port="$mport")")
    ids+=("$(docker run -d -p "127.0.0.1:$ddb:8000" {{ dynamodb_image }} -jar DynamoDBLocal.jar -inMemory -sharedDb)")
    up=""
    for _ in $(seq 1 180); do
        if curl -sf -o /dev/null "http://127.0.0.1:$kc/realms/master/.well-known/openid-configuration" &&
            curl -s -o /dev/null "http://127.0.0.1:$ddb"; then up=1; break; fi
        sleep 1
    done
    [ -n "$up" ] || { echo "Keycloak or DynamoDB Local did not come up" >&2; exit 1; }
    sed "s/127.0.0.1:8000/127.0.0.1:$ddb/" examples/stack/table.sh | sh

    # Dummy credentials, and a dead default endpoint for any AWS client that was not given one: nothing reaches AWS.
    aws_env=(-e AWS_ACCESS_KEY_ID=local -e AWS_SECRET_ACCESS_KEY=local -e AWS_REGION=eu-west-1 -e AWS_EC2_METADATA_DISABLED=true
      -e AWS_ENDPOINT_URL=http://127.0.0.1:1 -e AWS_CONFIG_FILE=/dev/null -e AWS_SHARED_CREDENTIALS_FILE=/dev/null)
    # A function's user is not root and its file system is read only, apart from /tmp. session needs to lock its memory, or a
    # host with no swap; a Lambda execution environment has no swap, which a container cannot show, so the limit is lifted.
    like_lambda=(--network host --user 993:990 --ulimit memlock=-1:-1 --read-only --tmpfs /tmp)
    endpoints="--dynamodb-endpoint http://127.0.0.1:$ddb --kms-endpoint http://127.0.0.1:$kms"
    # The definitions' flags, with the audit records on stdout in place of the queue, which has no emulator here.
    flags() { jq -r --arg f "$1" '.functions[$f].environment.SESSION_FLAGS' lambda/functions.json | sed 's/--audit-sqs [^ ]*/--audit-stdout/'; }
    function_env() { jq -r --arg f "$1" '.functions[$f].environment | del(.SESSION_FLAGS) | to_entries[] | "-e\n\(.key)=\(.value)"' lambda/functions.json; }

    mintflags="$(flags authorizer | sed 's/--audit-stdout//') $endpoints"
    printf '#!/usr/bin/env bash\nexec docker run --rm %s --entrypoint /var/task/session -v %q:/var/task:ro -v %q:/opt:ro %q mint %s\n' \
      "$(printf '%q ' "${like_lambda[@]}" "${aws_env[@]}")" "$work/task" "$work/opt-authz" "{{ lambda_image }}" "$mintflags" > "$work/mint.sh"
    chmod +x "$work/mint.sh"

    refused=(-v "$work/refusedumpable:/refusedumpable:ro" --entrypoint /refusedumpable)
    # Without the flag neither function starts, and says which flag accepts it. No emulator: the bootstrap ends before the runtime.
    for f in signin authorizer; do
        if out=$(timeout 60 docker run --rm "${like_lambda[@]}" "${aws_env[@]}" "${refused[@]}" \
            -e AWS_LAMBDA_RUNTIME_API=127.0.0.1:1 -e _HANDLER="$(def $f handler)" -e SESSION_FLAGS="$(flags $f) $endpoints" \
            -v "$work/task:/var/task:ro" -v "$work/opt-signin:/opt:ro" {{ lambda_image }} /var/task/bootstrap 2>&1); then
            echo "test-lambda: the $f function started without $allow: $out" >&2; exit 1
        fi
        grep -q -- "harden: dumpable: .*$allow accepts that" <<<"$out" || { echo "test-lambda: $f without $allow: $out" >&2; exit 1; }
    done

    # The sign-in function, then the authorizer, both with the flag, which a deployment adds to SESSION_FLAGS (docs/lambda.md).
    # The adapter's ports are moved: every container shares the host's network.
    mapfile -t signin_env < <(function_env signin)
    # A function's memory and timeout, from lambda/functions.json: the container's memory limit, and what the emulator says.
    limits() { printf '%s\n' --memory "$(def "$1" memory_mb)m" -e "AWS_LAMBDA_FUNCTION_MEMORY_SIZE=$(def "$1" memory_mb)" -e "AWS_LAMBDA_FUNCTION_TIMEOUT=$(def "$1" timeout_seconds)"; }
    mapfile -t signin_limits < <(limits signin)
    mapfile -t authz_limits < <(limits authorizer)
    ids+=("$(docker run -d "${like_lambda[@]}" "${aws_env[@]}" "${signin_env[@]}" "${signin_limits[@]}" \
      -e AWS_LWA_PORT="$app" -e AWS_LWA_READINESS_CHECK_PORT="$admin" \
      -e SESSION_FLAGS="$(flags signin) $endpoints $allow --listen 127.0.0.1:$app --admin 127.0.0.1:$admin" \
      -v "$work/task:/var/task:ro" -v "$work/opt-signin:/opt:ro" "${refused[@]}" {{ lambda_image }} /usr/local/bin/aws-lambda-rie \
      --runtime-interface-emulator-address "127.0.0.1:$signin" --runtime-api-address "127.0.0.1:$signinapi" \
      /var/task/bootstrap "$(def signin handler)")")
    ids+=("$(docker run -d "${like_lambda[@]}" "${aws_env[@]}" "${authz_limits[@]}" -e SESSION_FLAGS="$(flags authorizer) $endpoints $allow" \
      -v "$work/task:/var/task:ro" -v "$work/opt-authz:/opt:ro" "${refused[@]}" {{ lambda_image }} /usr/local/bin/aws-lambda-rie \
      --runtime-interface-emulator-address "127.0.0.1:$authz" --runtime-api-address "127.0.0.1:$authzapi" \
      /var/task/bootstrap "$(def authorizer handler)")")
    functions=("${ids[@]: -2}")

    # The other shape: `session serve` in a plain container and the authorizer in the emulator, on one table and one set of keys,
    # once in each data key mode. Each has a table, a realm, a site file and an authorizer of its own. The test starts serve.
    shared="$work/shared.json" shared_authorizers=()
    n=11
    for mode in wrapped under-root; do
        sport=$((base + n)) sadmin=$((base + n + 1)) aport=$((base + n + 2)) aapi=$((base + n + 3)) n=$((n + 4))
        name="session-lambda-$$-serve-$mode"
        sed "s/127.0.0.1:8000/127.0.0.1:$ddb/; s/\"session\"/\"session-$mode\"/g" examples/stack/table.sh | sh
        cp -r "$work/config" "$work/config-$mode"
        sed -i "s|/realms/lambda\$|/realms/lambda-$mode|" "$work/config-$mode/site.jws"
        just_ build-lambda-config "$work/config-$mode" "$work/config-$mode.zip"
        unzip -q "$work/config-$mode.zip" -d "$work/opt-$mode"
        chmod -R go+rX "$work"
        modeflags="$(flags authorizer | sed "s/--dynamodb-table session/--dynamodb-table session-$mode/") $endpoints"
        [ "$mode" = wrapped ] || modeflags="$(sed 's/ --key wrapping=awskms//' <<<"$modeflags") --data-keys under-root"
        grep -q -- "--dynamodb-table session-$mode" <<<"$modeflags" || { echo "test-lambda: the table's flag was not replaced" >&2; exit 1; }
        run_session="$(printf '%q ' "${like_lambda[@]}" "${aws_env[@]}") --entrypoint /var/task/session -v $(printf %q "$work/task"):/var/task:ro -v $(printf %q "$work/opt-$mode"):/opt:ro {{ lambda_image }}"
        printf '#!/usr/bin/env bash\nexec docker run --rm %s mint %s\n' "$run_session" "$(sed 's/--audit-stdout//' <<<"$modeflags")" > "$work/mint-$mode.sh"
        # Its arguments are the options of `docker run` for this run.
        printf '#!/usr/bin/env bash\nexec docker run "$@" %s serve %s --check-grpc= --listen 127.0.0.1:%s --admin 127.0.0.1:%s\n' \
          "$run_session" "$modeflags" "$sport" "$sadmin" > "$work/serve-$mode.sh"
        chmod +x "$work/mint-$mode.sh" "$work/serve-$mode.sh"
        ids+=("$name")
        a=$(docker run -d "${like_lambda[@]}" "${aws_env[@]}" "${authz_limits[@]}" -e SESSION_FLAGS="$modeflags $allow" \
          -v "$work/task:/var/task:ro" -v "$work/opt-$mode:/opt:ro" "${refused[@]}" {{ lambda_image }} /usr/local/bin/aws-lambda-rie \
          --runtime-interface-emulator-address "127.0.0.1:$aport" --runtime-api-address "127.0.0.1:$aapi" \
          /var/task/bootstrap "$(def authorizer handler)")
        ids+=("$a") shared_authorizers+=("$a")
        jq -n --arg mode "$mode" --arg name "$name" --arg mint "$work/mint-$mode.sh" --arg serve "$work/serve-$mode.sh" \
          --arg url "http://127.0.0.1:$sport" --arg admin "http://127.0.0.1:$sadmin" \
          --arg authorizer "http://127.0.0.1:$aport/2015-03-31/functions/function/invocations" \
          '{mode: $mode, name: $name, mint: $mint, serve: $serve, url: $url, admin: $admin, authorizer: $authorizer}' >> "$shared"
    done

    SESSION_TEST_LAMBDA_SHARED="$shared" SESSION_TEST_KEYCLOAK="http://127.0.0.1:$kc" SESSION_TEST_KEYCLOAK_ADMIN_PASSWORD="$password" \
    SESSION_TEST_LAMBDA_SIGNIN="http://127.0.0.1:$signin/2015-03-31/functions/function/invocations" \
    SESSION_TEST_LAMBDA_AUTHORIZER="http://127.0.0.1:$authz/2015-03-31/functions/function/invocations" \
    SESSION_TEST_LAMBDA_SIGNIN_CONTAINER="${functions[0]}" SESSION_TEST_LAMBDA_AUTHORIZER_CONTAINER="${functions[1]}" \
    SESSION_TEST_LAMBDA_MINT="$work/mint.sh" SESSION_TEST_LAMBDA_GATEWAY="127.0.0.1:$gw" SESSION_TEST_LAMBDA_KMS="127.0.0.1:$kms" \
      go test -count=1 -v ./lambda/ 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0
    # Both started without the one step, and their start line says so.
    for c in "${functions[@]}" "${shared_authorizers[@]}"; do
        line=$(docker logs "$c" 2>&1 | grep '"process hardened"') || { echo "no hardening line in $c" >&2; exit 1; }
        echo "$line"
        grep -q '"missing":\["dumpable"\]' <<<"$line" || { echo "test-lambda: $c does not report the missing step" >&2; exit 1; }
    done

# The unit tests: no container, no network. The store is the in-process test double. Verbose, so that a skip shows its reason.
test:
    go test -race -count=1 -v ./... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0

# The core's store tests again on atoom's store/dynamodb driver, against DynamoDB Local in a container that is removed at the end.
test-dynamodb:
    #!/usr/bin/env bash
    set -euo pipefail
    name="session-test-ddb-$$"
    port=$((20000 + RANDOM % 12000))
    docker run -d --rm --name "$name" -p "127.0.0.1:$port:8000" {{ dynamodb_image }} -jar DynamoDBLocal.jar -inMemory -sharedDb >/dev/null
    trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
    for _ in $(seq 1 60); do
        curl -s -o /dev/null "http://127.0.0.1:$port" && break
        sleep 0.5
    done
    SESSION_TEST_DYNAMODB="http://127.0.0.1:$port" go test -count=1 -v ./core/... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/ && !/WARN refused method=Transact code=aborted/' ; test "${PIPESTATUS[0]}" -eq 0

# The store PostgreSQL linked into the process (decision 0064): the core's store tests and then the conformance suite on atoom's
# store/postgres driver, against a PostgreSQL server in a container that is removed at the end. The server listens on the loopback
# only and asks no password.
test-postgres:
    #!/usr/bin/env bash
    set -euo pipefail
    name="session-test-pg-$$"
    port=$((20000 + RANDOM % 12000))
    docker run -d --rm --name "$name" -p "127.0.0.1:$port:5432" -e POSTGRES_HOST_AUTH_METHOD=trust {{ postgres_image }} >/dev/null
    trap 'docker rm -f -v "$name" >/dev/null 2>&1 || true' EXIT
    up=""
    for _ in $(seq 1 120); do
        # Over TCP: the image's first start runs a server on the socket only, and then starts again.
        if docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres; then up=1; break; fi
        sleep 0.5
    done
    if [ -z "$up" ]; then docker logs "$name" 2>&1 | tail -40; exit 1; fi
    export SESSION_TEST_POSTGRES="host=127.0.0.1 port=$port user=postgres dbname=postgres sslmode=disable"
    go test -count=1 -v ./core/... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/ && !/WARN refused method=Transact code=aborted/' ; test "${PIPESTATUS[0]}" -eq 0
    {{ just_executable() }} --justfile "{{ justfile() }}" test-conformance

# The audit switch --audit-nats (atoom's Go transport/nats in the process) against a NATS server with JetStream in a container that
# asks for a random token and is removed at the end. The test makes its stream, as a deployment would, and session only publishes.
test-nats:
    #!/usr/bin/env bash
    set -euo pipefail
    name="session-test-nats-$$"
    port=$((20000 + RANDOM % 12000))
    token=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
    docker run -d --rm --name "$name" -p "127.0.0.1:$port:4222" {{ nats_image }} -js --auth "$token" >/dev/null
    trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
    up=""
    for _ in $(seq 1 60); do
        if docker logs "$name" 2>&1 | grep -q "Server is ready"; then up=1; break; fi
        sleep 0.5
    done
    if [ -z "$up" ]; then docker logs "$name" 2>&1 | tail -40; exit 1; fi
    SESSION_TEST_NATS="nats://127.0.0.1:$port" SESSION_TEST_NATS_TOKEN="$token" \
      go test -count=1 -v -run '^(TestTheSignInRecordLandsOnceOnNATS|TestARecordWhoseAnswerIsLostLandsOnceOnNATS)$' ./cmd/session/ 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0

# The sign-in handler against a test Keycloak in a container (host network, a free port, a random admin password), removed at the
# end. The tests make their own realms through the admin API.
test-keycloak:
    #!/usr/bin/env bash
    set -euo pipefail
    name="session-test-kc-$$"
    port=$((20000 + RANDOM % 12000))
    mport=$((port + 1))
    password=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
    docker run -d --rm --name "$name" --network host \
      -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$password" \
      {{ keycloak_image }} start-dev --http-host=127.0.0.1 --http-port="$port" --http-management-port="$mport" >/dev/null
    trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
    up=""
    for _ in $(seq 1 180); do
        if curl -sf -o /dev/null "http://127.0.0.1:$port/realms/master/.well-known/openid-configuration"; then up=1; break; fi
        sleep 1
    done
    if [ -z "$up" ]; then docker logs "$name" 2>&1 | tail -40; exit 1; fi
    SESSION_TEST_KEYCLOAK="http://127.0.0.1:$port" SESSION_TEST_KEYCLOAK_ADMIN_PASSWORD="$password" \
      go test -count=1 -v ./internal/signin/... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0

# The sign-in handler against sluis v1 (decision 0033) in a container on the host network: the test writes sluis's configuration
# and a policy with the client's public key, starts the container on a free port and removes it at the end. Against a checkout of
# sluis instead: SESSION_TEST_SLUIS_V1_BIN=<sluis binary> go test -run '^TestTheSignInAgainstSluisV1$' ./internal/signin/
test-sluis-v1:
    #!/usr/bin/env bash
    set -euo pipefail
    image='{{ sluis_v1_image }}'
    if [ "$image" = PLACEHOLDER ]; then
        echo "::warning::test-sluis-v1 skipped: sluis_v1_image is a placeholder until a sluis release has private_key_jwt (decision 0033)"
        exit 0
    fi
    SESSION_TEST_SLUIS_V1_IMAGE="$image" go test -count=1 -v -run '^TestTheSignInAgainstSluisV1$' ./internal/signin/ 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0

# The Envoy adapters through a real Envoy (examples/envoy/envoy.yaml, both modes) in a container on the host network. The test
# starts the container on free ports and removes it at the end.
test-envoy:
    docker pull -q {{ envoy_image }} >/dev/null
    SESSION_TEST_ENVOY_IMAGE="{{ envoy_image }}" go test -count=1 -v ./internal/envoy/... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0

# The nginx adapter through a real nginx (examples/nginx/nginx.conf) in a container on the host network. The test starts the
# container on a free port and removes it at the end.
test-nginx:
    docker pull -q {{ nginx_image }} >/dev/null
    SESSION_TEST_NGINX_IMAGE="{{ nginx_image }}" go test -count=1 -v ./internal/nginx/... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0

# The conformance suite (conformance/): the same browser scenarios through every host, Envoy over gRPC, Envoy over HTTP and
# nginx, each running its example as it is, in a real headless browser (Chromium's headless shell, driven by chromedp) against
# a test Keycloak. Keycloak and the browser run for the whole suite, and the hosts' containers one at a time; all on the host
# network, all removed at the end.
test-conformance:
    #!/usr/bin/env bash
    set -euo pipefail
    docker pull -q {{ envoy_image }} >/dev/null
    docker pull -q {{ nginx_image }} >/dev/null
    docker pull -q {{ browser_image }} >/dev/null
    name="session-test-kc-$$"
    port=$((20000 + RANDOM % 12000))
    mport=$((port + 1))
    password=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
    docker run -d --rm --name "$name" --network host \
      -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$password" \
      {{ keycloak_image }} start-dev --http-host=127.0.0.1 --http-port="$port" --http-management-port="$mport" >/dev/null
    trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
    up=""
    for _ in $(seq 1 180); do
        if curl -sf -o /dev/null "http://127.0.0.1:$port/realms/master/.well-known/openid-configuration"; then up=1; break; fi
        sleep 1
    done
    if [ -z "$up" ]; then docker logs "$name" 2>&1 | tail -40; exit 1; fi
    SESSION_TEST_KEYCLOAK="http://127.0.0.1:$port" SESSION_TEST_KEYCLOAK_ADMIN_PASSWORD="$password" \
      SESSION_TEST_ENVOY_IMAGE="{{ envoy_image }}" SESSION_TEST_NGINX_IMAGE="{{ nginx_image }}" SESSION_TEST_BROWSER_IMAGE="{{ browser_image }}" \
      go test -count=1 -v ./conformance/... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0

# The relying-party test plans of the OpenID Foundation conformance suite against session (conformance/oidf, decision 0056): the
# suite's own server and its MongoDB run in containers on the host network, listening on the loopback only, and are removed at the
# end. The test is the TLS front of the server. About four minutes once the images are there. A local run is not a certification.
test-oidf:
    #!/usr/bin/env bash
    set -euo pipefail
    docker pull -q {{ oidf_image }} >/dev/null
    docker pull -q {{ oidf_mongo_image }} >/dev/null
    name="session-test-oidf-$$"
    base=$((20000 + RANDOM % 12000))
    db=$base front=$((base + 1)) server=$((base + 2))
    trap 'docker rm -f "$name-db" "$name" >/dev/null 2>&1 || true' EXIT
    docker run -d --rm --name "$name-db" --network host {{ oidf_mongo_image }} --bind_ip 127.0.0.1 --port "$db" >/dev/null
    # Dev mode: the server's API takes no token, so it listens on the loopback alone. The sign-in providers it asks for are
    # names it never calls.
    docker run -d --rm --name "$name" --network host \
      -e BASE_URL="https://127.0.0.1:$front" -e BASE_MTLS_URL="https://127.0.0.1:$front" -e SPRING_PROFILES_ACTIVE=dev -e MONGODB_HOST=127.0.0.1 \
      -e OIDC_GOOGLE_CLIENTID=unused -e OIDC_GOOGLE_SECRET=unused -e OIDC_GITLAB_CLIENTID=unused -e OIDC_GITLAB_SECRET=unused \
      -e JAVA_EXTRA_ARGS="-Dspring.mongodb.uri=mongodb://127.0.0.1:$db/test_suite -Dserver.port=$server -Dserver.address=127.0.0.1" \
      {{ oidf_image }} >/dev/null
    up=""
    for _ in $(seq 1 180); do
        if curl -s -m 5 -o /dev/null "http://127.0.0.1:$server/api/plan/available"; then up=1; break; fi
        sleep 1
    done
    if [ -z "$up" ]; then docker logs "$name" 2>&1 | tail -40; exit 1; fi
    SESSION_TEST_OIDF_SERVER="http://127.0.0.1:$server" SESSION_TEST_OIDF_PORT="$front" \
      go test -count=1 -timeout 20m -v ./conformance/oidf/ 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^PASS$/ && !/INFO key made/' ; test "${PIPESTATUS[0]}" -eq 0

# The root at a key service (cmd/session/key_service_test.go): the built program atoom-key-service on the key socket of
# `session mint` and of `session serve`, each with its own token and rights, against a stand-in of the service in the test (atoom's
# seal block over TLS, with faults). No container. The program locks its memory: the host has no swap, or an unlimited memlock;
# `just test` skips the test on a host that has neither.
test-key-service:
    SESSION_TEST_KEY_SERVICE=required go test -count=1 -v -run '^TestSessionWithItsRootAtAKeyService$' ./cmd/session 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^PASS$/ && !/INFO / && !/^\{/' ; test "${PIPESTATUS[0]}" -eq 0

# The one root in OpenBao (docs/choose-installation.md, "The root in OpenBao"): the built binary on PostgreSQL, with its data keys under the root, over atoom's
# OpenBao key driver for `serve` and another for `mint`, against a real OpenBao. Everything runs in containers, the binary too,
# which locks its memory. hack/openbao-root.sh makes the keys, policies and tokens. Not part of `check`: CI runs it for what it
# tests (openbao.yaml) and it gates no merge.
test-openbao-root:
    OPENBAO_IMAGE="{{ openbao_image }}" KEY_OPENBAO_IMAGE="{{ atoom_key_openbao_image }}" POSTGRES_IMAGE="{{ postgres_image }}" \
      bash hack/openbao-root.sh

# The off-node proof of the tier-0 core-node shape (decision 0044): session on drivers that are processes of their own, reached over
# UNIX sockets with --store-socket and --key-socket. A three-node rqlite cluster, atoom's store-rqlite thin main in front of one
# follower, atoom's store-postgres thin main in front of a PostgreSQL server, and atoom's key-software thin main twice over one state
# directory with the lab root (--lab-root: development and tests only): the service's declares `session purposes --root-for serve` (decrypt
# only) of the installations, the minter's `--root-for mint` (encrypt only). All in containers on a bridge network, run as the host's
# own uid so that atoom's socket guard admits session (its default is the uid of the server). Then, against them: the conformance
# suite (the stands' store and keys are those drivers; every scenario runs), the real session binary on rqlite beside a second replica,
# which measures its resident memory and the latency of a check and kills the rqlite leader under load, and the binary on PostgreSQL:
# a sign-in, a protected request, and the database stopped and started (TestSessionOnPostgres). No card, no PIN, no hardware.
# The figures go to $SESSION_TEST_REPORT_OUT when set (the CI job puts them on its summary), and always to the log.
test-socket-drivers:
    #!/usr/bin/env bash
    set -euo pipefail
    work=$(mktemp -d "${TMPDIR:-/tmp}/session-sock.XXXXXX")
    net="session-sock-$$"
    me="$(id -u):$(id -g)"
    cleanup() {
        for c in $(docker ps -aq --filter "label=session-test=$net"); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
        docker network rm "$net" >/dev/null 2>&1 || true
        rm -rf "$work"
    }
    trap cleanup EXIT
    mkdir -p "$work/run" "$work/keys"
    chmod 700 "$work/keys"
    for i in {{ atoom_store_rqlite_image }} {{ atoom_key_software_image }} {{ rqlite_image }} {{ atoom_store_postgres_image }} {{ postgres_image }}; do
        docker pull -q "$i" >/dev/null
    done
    CGO_ENABLED=0 go build -o "$work/session" ./cmd/session
    # One service key driver, three installations (the conformance suite's, `test`, and the binary's two, `bench` on rqlite and `pg` on
    # PostgreSQL): the wrapping key and the root of each are its own purposes, so that they share the driver and not a key.
    "$work/session" purposes --installation test --site docs --site wiki > "$work/purposes-test.json"
    "$work/session" purposes --installation bench --site bench --root-for serve > "$work/purposes-bench.json"
    "$work/session" purposes --installation pg --site docs --root-for serve > "$work/purposes-pg.json"
    jq -s '{purposes: (map(.purposes) | add)}' "$work/purposes-test.json" "$work/purposes-bench.json" "$work/purposes-pg.json" > "$work/purposes.json"
    "$work/session" purposes --installation bench --site bench --root-for mint > "$work/mint-bench.json"
    "$work/session" purposes --installation pg --site docs --root-for mint > "$work/mint-pg.json"
    jq -s '{purposes: (map(.purposes) | add)}' "$work/mint-bench.json" "$work/mint-pg.json" > "$work/purposes-mint.json"
    # A driver never makes a root: each is made once, before the drivers that read it start.
    for root in $(jq -r '.purposes[].name' "$work/purposes-mint.json"); do
        docker run --rm --label "session-test=$net" --network none --user "$me" --ulimit memlock=-1:-1 -v "$work/keys:/var/lib/atoom-keys" \
          -v "$work/purposes-mint.json:/etc/atoom/purposes.json:ro" \
          {{ atoom_key_software_image }} root-version --state-dir /var/lib/atoom-keys --purposes /etc/atoom/purposes.json --purpose "$root" >/dev/null
    done
    docker network create "$net" >/dev/null
    # The cluster: three voters, as on the core nodes. Nothing reaches rqlite from the host: its probes run inside its containers.
    for n in n1 n2 n3; do
        docker run -d --rm --label "session-test=$net" --name "$net-$n" --network "$net" --network-alias "$n" --hostname "$n" \
          {{ rqlite_image }} -bootstrap-expect 3 -join n1:4002,n2:4002,n3:4002 >/dev/null
    done
    rq() { local n=$1; shift; docker exec "$net-$n" wget -q -T 3 -O - "http://127.0.0.1:4001/$1" 2>/dev/null; }
    leader=""
    for _ in $(seq 1 120); do
        ok=1
        for n in n1 n2 n3; do rq "$n" readyz >/dev/null || ok=""; done
        if [ -n "$ok" ]; then leader=$(rq n1 status | jq -r '.store.leader.node_id // empty'); [ -n "$leader" ] && break; fi
        sleep 1
    done
    [ -n "$leader" ] || { for n in n1 n2 n3; do docker logs --tail 20 "$net-$n" 2>&1; done; echo "the rqlite cluster did not form" >&2; exit 1; }
    # session's node is a follower: the cluster's leader is the one to kill.
    node=n1; [ "$leader" != n1 ] || node=n2
    echo "rqlite: three voters, the leader is $leader, the store driver is on $node"
    docker run -d --rm --label "session-test=$net" --name "$net-store" --network "$net" --user "$me" -v "$work/run:/run/atoom" \
      {{ atoom_store_rqlite_image }} serve --socket /run/atoom/store.sock --rqlite-url "http://$node:4001" --namespace durable >/dev/null
    # The key driver hardens its process and locks its memory (atoom's record 0049): without the limit it does not start on a host with swap.
    keydriver() { # NAME SOCKET PURPOSES-FILE
        docker run -d --rm --label "session-test=$net" --name "$net-$1" --network none --user "$me" --ulimit memlock=-1:-1 -v "$work/run:/run/atoom" \
          -v "$work/keys:/var/lib/atoom-keys" -v "$work/$3:/etc/atoom/purposes.json:ro" \
          {{ atoom_key_software_image }} serve --lab-root --socket "/run/atoom/$2" --state-dir /var/lib/atoom-keys --purposes /etc/atoom/purposes.json >/dev/null
    }
    keydriver key key.sock purposes.json
    keydriver mint mint.sock purposes-mint.json
    # PostgreSQL keeps its data in its container, which is stopped and started by the test, so it is not --rm. Bridge networks and the
    # loopback (for the store linked into the binary) reach it, so it asks no password.
    pgport=$((20000 + RANDOM % 12000))
    docker run -d --label "session-test=$net" --name "$net-pg" -p "127.0.0.1:$pgport:5432" -e POSTGRES_HOST_AUTH_METHOD=trust \
      {{ postgres_image }} >/dev/null
    # On the default network, where its published port answers on every host, and on the test's network as pg, for the store driver.
    docker network connect --alias pg "$net" "$net-pg"
    docker run -d --rm --label "session-test=$net" --name "$net-pgstore" --network "$net" --user "$me" -v "$work/run:/run/atoom" \
      {{ atoom_store_postgres_image }} serve --socket /run/atoom/pg.sock --dsn "host=pg user=postgres dbname=postgres sslmode=disable" >/dev/null
    up() { for s in store pg key mint; do [ -S "$work/run/$s.sock" ] || return 1; done; }
    for _ in $(seq 1 120); do up && break; sleep 0.5; done
    if ! up; then
        for c in store key mint pg pgstore; do echo "== $c"; docker logs "$net-$c" 2>&1 | tail -20; done; echo "a driver did not come up" >&2; exit 1
    fi
    printf '#!/usr/bin/env bash\ndocker stop %q >/dev/null\n' "$net-pg" > "$work/stop-pg.sh"
    printf '#!/usr/bin/env bash\ndocker start %q >/dev/null\n' "$net-pg" > "$work/start-pg.sh"
    chmod +x "$work/stop-pg.sh" "$work/start-pg.sh"
    # The command the test runs to kill the leader (SIGKILL, as a power cut is), asked of the store driver's own node.
    cat > "$work/kill-leader.sh" <<EOF
    #!/usr/bin/env bash
    set -euo pipefail
    leader=\$(docker exec "$net-$node" wget -q -T 3 -O - http://127.0.0.1:4001/status | jq -r '.store.leader.node_id')
    [ "\$leader" != "$node" ] || { echo "the leader is the store driver's own node" >&2; exit 1; }
    docker kill "$net-\$leader" >/dev/null
    echo "node \$leader"
    EOF
    chmod +x "$work/kill-leader.sh"
    export SESSION_TEST_STORE_SOCKET="$work/run/store.sock" SESSION_TEST_KEY_SOCKET="$work/run/key.sock"
    # The conformance suite on the drivers: the stands' store and keys are the sockets (conformance/drivers_test.go).
    {{ just_executable() }} --justfile "{{ justfile() }}" test-conformance
    # The binary and a second replica: the figures, and the leader's death. The report is the file of the run.
    report="$work/report.md"
    : > "$report"
    SESSION_TEST_SESSION_BIN="$work/session" SESSION_TEST_KILL_LEADER="$work/kill-leader.sh" SESSION_TEST_REPORT="$report" \
    SESSION_TEST_MINT_SOCKET="$work/run/mint.sock" SESSION_TEST_PG_STORE_SOCKET="$work/run/pg.sock" \
    SESSION_TEST_PG_STOP="$work/stop-pg.sh" SESSION_TEST_PG_START="$work/start-pg.sh" \
    SESSION_TEST_PG_DSN="host=127.0.0.1 port=$pgport user=postgres dbname=postgres sslmode=disable" \
      go test -count=1 -timeout 15m -v -run '^(TestSessionOnSocketDrivers|TestSessionOnPostgres)$' ./cmd/session/ 2>&1 \
      | awk '!/^[{]/ && !/^20[0-9][0-9]\//' ; test "${PIPESTATUS[0]}" -eq 0
    echo; echo "figures of the off-node proof:"; cat "$report"
    if [ -n "${SESSION_TEST_REPORT_OUT:-}" ]; then cp "$report" "$SESSION_TEST_REPORT_OUT"; fi

# Settings are KEY=VALUE arguments, each one becoming SESSION_REMOTE_<KEY>:
#   just test-remote HOST=docs.devel.example.com ISSUER=corp IDP=mimic HINT=alice
# ISSUER is the id of the site file's issuer to sign in through (decision 0034): needed when the site file has several.
# Keys: HOST (required), ISSUER, SITE_FILE, IDP, HINT, EMAIL, CA, RESOLVE, PROXY, MIMIC, MIMIC_TOKEN_FILE, USERNAME, AUDIT; SKIP
# is go test's -skip. A
# token or a password goes in the environment (SESSION_REMOTE_MIMIC_TOKEN, SESSION_REMOTE_PASSWORD), never on the command line.
# The conformance scenarios that can run against a deployed site (decision 0029, conformance/remote/README.md), in the pinned
# headless browser, which is removed at the end.
[positional-arguments]
test-remote *settings:
    #!/usr/bin/env bash
    set -euo pipefail
    for kv in "$@"; do
        key=${kv%%=*}
        case "$key" in
            HOST|ISSUER|SITE_FILE|IDP|HINT|EMAIL|CA|RESOLVE|PROXY|MIMIC|MIMIC_TOKEN_FILE|USERNAME|AUDIT|SKIP) ;;
            *) echo "test-remote: unknown setting $key (see the recipe's comment)" >&2; exit 2 ;;
        esac
        [ "$kv" != "$key" ] || { echo "test-remote: $kv is not KEY=VALUE" >&2; exit 2; }
        value=${kv#*=}
        case "$key" in SITE_FILE|CA|MIMIC_TOKEN_FILE) value=$(cd "{{ invocation_directory() }}" && realpath "$value") ;; esac
        export "SESSION_REMOTE_$key=$value"
    done
    [ -n "${SESSION_REMOTE_HOST:-}" ] || { echo "test-remote: HOST=... is required" >&2; exit 2; }
    docker pull -q {{ browser_image }} >/dev/null
    SESSION_TEST_BROWSER_IMAGE="{{ browser_image }}" go test -count=1 -timeout 30m -v -run '^TestRemote$' \
      ${SESSION_REMOTE_SKIP:+-skip "$SESSION_REMOTE_SKIP"} ./conformance/ 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0

# Format check, vet and lint of the Go code, and the workflows.
lint:
    #!/usr/bin/env bash
    set -euo pipefail
    unformatted=$(find . -name '*.go' -not -path './spike/*' -not -path './.devbox/*' -not -path '*/node_modules/*' -print0 | xargs -0 gofmt -l)
    if [ -n "$unformatted" ]; then echo "not gofmt'ed:"; echo "$unformatted"; exit 1; fi
    go vet ./...
    golangci-lint run ./...
    actionlint

# The website, built from docs/ into dist/site (site/, site/family/README.md), with the tests of its scripts and every check of the
# built pages except the browser's: a broken link or a lost address fails it.
site:
    cd site && npm ci --ignore-scripts --no-audit --no-fund
    cd site && npm test
    cd site && ASTRO_TELEMETRY_DISABLED=1 npm run build

# The built pages in a real browser (Chrome: CHROME_PATH, else /usr/bin/google-chrome). Run `just site` first.
site-browser-check:
    cd site && node family/scripts/check-browser.mjs

# The website on this machine. A change in docs/ shows after `node family/scripts/prepare.mjs` in site/.
site-serve address="127.0.0.1" port="4321":
    cd site && npm ci --ignore-scripts --no-audit --no-fund
    cd site && node family/scripts/prepare.mjs && ASTRO_TELEMETRY_DISABLED=1 npx --no-install astro dev --host "{{ address }}" --port "{{ port }}"

# The installation shape "one machine, no cluster" (docs/one-machine.md): the systemd units verified, and the files of
# deploy/one-machine run in containers against PostgreSQL, a KMS emulator and nginx. What it does not prove is in the script.
test-one-machine:
    POSTGRES_IMAGE="{{ postgres_image }}" NGINX_IMAGE="{{ nginx_image }}" KMS_IMAGE="{{ local_kms_image }}" CURL_IMAGE="{{ curl_image }}" \
      KEY_SOFTWARE_IMAGE="{{ atoom_key_software_image }}" deploy/one-machine/check.sh

# The same shape with the units under a real systemd, installed on THIS machine: only for a machine that is thrown away (a CI
# runner). The script refuses elsewhere. Not part of `check`.
test-one-machine-systemd:
    NATS_IMAGE="{{ nats_image }}" NGINX_IMAGE="{{ nginx_image }}" KMS_IMAGE="{{ local_kms_image }}" KEYCLOAK_IMAGE="{{ keycloak_image }}" \
      hack/one-machine-systemd.sh

# The two charts in a kind cluster of this run: session-infra makes a PostgreSQL cluster with the CloudNativePG operator, and session,
# built from this tree, runs on it through the loss of a server pod, of the primary, and an uninstall (hack/chart-in-kind.sh).
test-chart-postgres:
    KIND_NODE_IMAGE="{{ kind_node_image }}" REGISTRY_IMAGE="{{ registry_image }}" NGINX_IMAGE="{{ nginx_image }}" CURL_IMAGE="{{ curl_image }}" \
      KEY_SOFTWARE_IMAGE="{{ atoom_key_software_image }}" CNPG_VERSION="{{ cnpg_version }}" CNPG_MANIFEST_SHA256="{{ cnpg_manifest_sha256 }}" \
      CNPG_IMAGE="{{ cnpg_image }}" CNPG_POSTGRES_IMAGE="{{ cnpg_postgres_image }}" hack/chart-in-kind.sh postgres

# The same with a DynamoDB table that ACK's controller makes in DynamoDB Local.
test-chart-dynamodb:
    KIND_NODE_IMAGE="{{ kind_node_image }}" REGISTRY_IMAGE="{{ registry_image }}" NGINX_IMAGE="{{ nginx_image }}" CURL_IMAGE="{{ curl_image }}" \
      KEY_SOFTWARE_IMAGE="{{ atoom_key_software_image }}" ACK_DYNAMODB_CHART="{{ ack_dynamodb_chart }}" ACK_DYNAMODB_IMAGE="{{ ack_dynamodb_image }}" \
      DYNAMODB_IMAGE="{{ dynamodb_image }}" hack/chart-in-kind.sh dynamodb

# The values of examples/kubernetes in a kind cluster of this run (CI: shapes.yaml, not required for a merge). New beside test-chart-*, which prove
# session-infra and the loss of a pod: a person signs in through Envoy at Keycloak, both keys are on a KMS (session's test double), the
# last released chart is upgraded to this tree, and an emptied store comes back (hack/shapes-in-kind.sh says what it does not prove).
# `just test-shapes trial` runs one. Move previous_chart after each release: it is the last released chart, tag and digest. While a
# running installation cannot upgrade from it to this tree directly, set it to "".
previous_chart := "oci://ghcr.io/truvity/charts/session:0.17.1@sha256:f49602b9ec53828c21c7c9721277434b6e4be88f74e7e3e42daaa4a8d0407d93"
test-shapes *shapes:
    KIND_NODE_IMAGE="{{ kind_node_image }}" REGISTRY_IMAGE="{{ registry_image }}" ENVOY_IMAGE="{{ envoy_image }}" CURL_IMAGE="{{ curl_image }}" \
      KEYCLOAK_IMAGE="{{ keycloak_image }}" DYNAMODB_IMAGE="{{ dynamodb_image }}" POSTGRES_IMAGE="{{ postgres_image }}" \
      KEY_SOFTWARE_IMAGE="{{ atoom_key_software_image }}" PREVIOUS_CHART="{{ previous_chart }}" hack/shapes-in-kind.sh {{ shapes }}

# Known vulnerabilities in the dependencies: of the Go code, and of the packages that build the website.
vuln:
    govulncheck ./...
    osv-scanner scan source --lockfile site/package-lock.json
