#!/usr/bin/env bash
# The check of the one-machine shape (docs/one-machine.md). Run it with `just test-one-machine`, which gives it the pinned images.
#
# It proves: the units pass `systemd-analyze verify` and stay under an exposure score; and, in containers, the files of this
# directory as they are: peer authentication of the two service users to PostgreSQL over its socket, the ExecStart lines with their
# environment files, mint before serve, the nginx of examples/nginx in front, the test-only key drivers with a state directory each,
# and the key service form (key-service/): the built atom-key-service against the stand-in of `just test-key-service`, run as a
# program, away and back.
#
# It does not prove: that the units run under systemd (the sandbox, the order and Restart= are never applied here), AWS KMS and its
# key policy (an emulator stands in, which enforces no grant), a real key service, a sign-in (the issuer is two fixed answers;
# `just test-conformance` signs in), the audit transport (--audit-stdout stands in) or Envoy (`just test-envoy`).
set -euo pipefail
: "${POSTGRES_IMAGE:?}" "${NGINX_IMAGE:?}" "${KMS_IMAGE:?}" "${CURL_IMAGE:?}" "${KEY_SOFTWARE_IMAGE:?}"

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/session-one.XXXXXX")
p="session-one-$$"
containers=()
volumes=()
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        for f in "$work"/*.log; do [ -f "$f" ] && { echo "== ${f##*/}"; tail -30 "$f"; }; done
        for c in ${containers[@]+"${containers[@]}"}; do echo "== $c"; docker logs "$c" 2>&1 | tail -20; done
    fi
    for c in ${containers[@]+"${containers[@]}"}; do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
    for v in ${volumes[@]+"${volumes[@]}"}; do docker volume rm "$v" >/dev/null 2>&1 || true; done
    rm -rf "$work"
}
trap cleanup EXIT
say() { echo "test-one-machine: $*"; }
fail() { echo "test-one-machine: FAILED: $*" >&2; exit 1; }

CGO_ENABLED=0 go build -o "$work/session" "$repo/cmd/session"
# The key service form: atom's driver, of the version of go.mod, and the stand-in, which is a test of cmd/session.
(cd "$repo" && CGO_ENABLED=0 go build -o "$work/atoom-key-service" atoom.id/key/service/cmd/service &&
    CGO_ENABLED=0 go test -c -o "$work/standin" ./cmd/session)

# --- The units, on this machine's systemd-analyze. The programs they name are not installed here, so copies name ones that exist.
mkdir "$work/units"
cp -r "$here"/systemd/. "$here"/lab/. "$work/units/"
find "$work/units" -type f -exec sed -i "s#/usr/local/bin/session\b#$work/session#; s#/usr/local/bin/atoom-key-software#$work/session#" {} +
verify() {
    local out
    out=$(cd "$work/units" && systemd-analyze verify --man=no ./session.service ./session-mint.service ./session-mint.timer "$@" 2>&1) || { echo "$out"; fail "systemd-analyze verify"; }
    # verify only warns about a key it does not know: a line about a unit of ours is a failure.
    if grep -E '(^|[/ ])(session(-mint|-lab-keys|-lab-mint-keys)?\.(service|timer)|lab-root\.conf)' <<<"$out"; then fail "systemd-analyze verify warned"; fi
}
mv "$work/units/session.service.d" "$work/dropin-serve"
mv "$work/units/session-mint.service.d" "$work/dropin-mint"
verify
mv "$work/dropin-serve" "$work/units/session.service.d"
mv "$work/dropin-mint" "$work/units/session-mint.service.d"
verify ./session-lab-keys.service ./session-lab-mint-keys.service
# The key service form, with its own drop-ins in place of the lab's.
mkdir "$work/units-ks"
cp -r "$here"/systemd/. "$here"/key-service/session-keys.service "$here"/key-service/session-mint-keys.service \
    "$here"/key-service/session.service.d "$here"/key-service/session-mint.service.d "$work/units-ks/"
find "$work/units-ks" -type f -exec sed -i "s#/usr/local/bin/session\b#$work/session#; s#/usr/local/bin/atoom-key-service#$work/atoom-key-service#" {} +
(cd "$work/units-ks" && systemd-analyze verify --man=no ./session.service ./session-mint.service ./session-keys.service ./session-mint-keys.service) \
    >"$work/verify-ks.log" 2>&1 || fail "systemd-analyze verify, the key service form"
if grep -E '(^|[/ ])(session(-mint)?(-keys)?\.service|key-service\.conf)' "$work/verify-ks.log"; then fail "systemd-analyze verify warned, the key service form"; fi
for u in "$here"/systemd/*.service "$here"/lab/*.service "$here"/key-service/*.service; do
    systemd-analyze security --offline=true --threshold=15 --no-pager "$u" >/dev/null || fail "$(basename "$u") is more exposed than 1.5"
done
say "units verified"

# --- The containers. One network namespace with no way out: everything is on the loopback, as on the one machine.
cat >"$work/kms-seed.yaml" <<'EOF'
# A test root key for the KMS emulator. It protects nothing.
Keys:
  Symmetric:
    Aes:
      - Metadata:
          KeyId: 0f0f0f0f-0000-4000-8000-000000000002
        BackingKeys:
          - 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
Aliases:
  - AliasName: alias/session/app/root
    TargetKeyId: 0f0f0f0f-0000-4000-8000-000000000002
EOF
chmod 755 "$work" && chmod 644 "$work/kms-seed.yaml"
run() { # NAME [docker run arguments]
    local name="$p-$1"
    shift
    containers+=("$name")
    docker run -d --name "$name" "$@" >/dev/null
}
for v in serve-keys mint-keys serve-run mint-run; do volumes+=("$p-$v"); docker volume create "$p-$v" >/dev/null; done
run kms --network none -e PORT=4599 -e KMS_REGION=eu-west-1 -v "$work/kms-seed.yaml:/init/seed.yaml:ro" "$KMS_IMAGE"
net="container:$p-kms"
# The "machine": PostgreSQL and, beside it, the two service users and the files of this directory.
run host --network "$net" --ulimit memlock=-1:-1 -e POSTGRES_HOST_AUTH_METHOD=trust \
    -v "$p-serve-keys:/var/lib/session-lab-keys" -v "$p-mint-keys:/var/lib/session-lab-mint-keys" \
    -v "$p-serve-run:/run/session-lab-keys" -v "$p-mint-run:/run/session-lab-mint-keys" "$POSTGRES_IMAGE"
host="$p-host"
on() { docker exec -i "$host" sh -euc "$1"; }
for _ in $(seq 1 120); do docker exec "$host" pg_isready -q -h 127.0.0.1 -U postgres && break; sleep 0.5; done
docker exec "$host" pg_isready -q -h 127.0.0.1 -U postgres || fail "PostgreSQL did not start"

on 'addgroup -S -g 990 session && adduser -S -D -H -u 990 -G session session
    addgroup -S -g 991 session-mint && adduser -S -D -H -u 991 -G session-mint session-mint'
docker cp "$work/session" "$host:/usr/local/bin/session" >/dev/null
docker exec "$host" mkdir -p /src/deploy
docker cp "$here" "$host:/src/deploy/one-machine" >/dev/null
# The guide's own command blocks, as written. The image has gosu and no runuser.
block() { # NAME
    local text
    # A block indented inside a list keeps its spaces, which sh does not mind.
    text=$(awk -v mark="<!-- check: $1 -->" '{ line = $0; sub(/^ +/, "", line) } line == mark { take = 1; next } take && /^ *```/ { if (inside) exit; inside = 1; next } inside' "$repo/docs/one-machine.md")
    [ -n "$text" ] || fail "docs/one-machine.md has no block $1"
    printf 'set -e\nrunuser() { shift 3; gosu postgres "$@"; }\ncd /src\n%s\n' "$text" | docker exec -i "$host" sh >"$work/block-$1.log" 2>&1 || fail "the guide's block $1"
}
block files
block postgresql

# What the check changes in the environment files: the emulator and its dummy credentials, stdout for the audit records.
on 'sed -i "s#--root-key awskms\"#--root-key awskms --kms-endpoint http://127.0.0.1:4599\"#" /etc/session/common.env
    sed -i "s#--audit-nats .*audit\.session\"#--audit-stdout\"#" /etc/session/serve.env
    sed -i "s#^AWS_ACCESS_KEY_ID=.*#AWS_ACCESS_KEY_ID=local#; s#^AWS_SECRET_ACCESS_KEY=.*#AWS_SECRET_ACCESS_KEY=local#" /etc/session/serve.env /etc/session/mint.env
    printf "AWS_EC2_METADATA_DISABLED=true\n" | tee -a /etc/session/serve.env >>/etc/session/mint.env
    sed -i "s#https://issuer.example.com#http://127.0.0.1:8088#" /etc/session/site/site.jws'
grep -q -- '--audit-stdout' <<<"$(on 'cat /etc/session/serve.env')" || fail "serve.env no longer has the audit line the check replaces"

# The ExecStart line of a unit (the last one of a drop-in wins), run as systemd would: the environment files, then the unit's user,
# with $VARIABLES split at spaces.
exec_line() { grep -h '^ExecStart=.' "$@" | tail -1 | sed 's/^ExecStart=//'; }
command_of() { # USER ENV-FILE LINE
    printf 'set -a; . /etc/session/common.env; . /etc/session/%s; set +a; set -f; exec gosu %s %s' "$2" "$1" "$3"
}
serve_cmd=$(command_of session serve.env "$(exec_line "$here/systemd/session.service")")
mint_cmd=$(command_of session-mint mint.env "$(exec_line "$here/systemd/session-mint.service")")
on 'mkdir -p /var/lib/session/keys && chown session:session /var/lib/session/keys && chmod 700 /var/lib/session/keys'

# The issuer (its discovery document and its pushed authorization request endpoint only), the application, and nginx in front, as examples/nginx/nginx.conf has it.
cat >"$work/fake.conf" <<'EOF'
server {
  listen 127.0.0.1:8088;
  default_type application/json;
  location = /realms/corp-staff/.well-known/openid-configuration {
    return 200 '{"issuer":"http://127.0.0.1:8088/realms/corp-staff","authorization_endpoint":"http://127.0.0.1:8088/authorize","token_endpoint":"http://127.0.0.1:8088/token","pushed_authorization_request_endpoint":"http://127.0.0.1:8088/par","jwks_uri":"http://127.0.0.1:8088/jwks","response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["ES256"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["private_key_jwt"]}';
  }
  location = /par { return 201 '{"request_uri":"urn:ietf:params:oauth:request_uri:one-machine","expires_in":60}'; }
  location = /jwks { return 200 '{"keys":[]}'; }
}
server { listen 127.0.0.1:8090; location / { return 200 'app'; } }
EOF
sed 's/${NGINX_PORT}/8000/; s/${SESSION_CHECK_PORT}/9002/; s/${SESSION_SIGNIN_PORT}/8080/; s/${SITE_PORT}/8090/' "$repo/examples/nginx/nginx.conf" >"$work/nginx.conf"
chmod 644 "$work/fake.conf" "$work/nginx.conf"
run fake --network "$net" -v "$work/fake.conf:/etc/nginx/conf.d/default.conf:ro" "$NGINX_IMAGE"
run front --network "$net" -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" "$NGINX_IMAGE"
run client --network "$net" --entrypoint sleep "$CURL_IMAGE" infinity
client() { docker exec "$p-client" curl -s -m 5 "$@"; }
for _ in $(seq 1 120); do
    client -o /dev/null http://127.0.0.1:4599/ && client -o /dev/null http://127.0.0.1:8088/jwks && break
    sleep 0.5
done

start_serve() { # COMMAND LOG. The command ends in exec, so the recorded process id stays serve's.
    docker exec "$host" sh -c "echo \$\$ >/tmp/serve.pid; $1" >"$2" 2>&1 &
}
healthy() {
    # A serve that waits for its key store pauses up to 19 seconds between its attempts: the limit is well over that.
    for _ in $(seq 1 180); do client -f -o /dev/null http://127.0.0.1:9090/healthz && return 0; sleep 0.5; done
    return 1
}
stop_serve() {
    on 'kill "$(cat /tmp/serve.pid)"'
    for _ in $(seq 1 40); do client -o /dev/null http://127.0.0.1:9090/healthz || return 0; sleep 0.25; done
    fail "session did not stop"
}

# Serve before the first mint does not start (docs/install.md).
if timeout 90 docker exec "$host" sh -c "$serve_cmd" >"$work/early.log" 2>&1; then fail "serve started before the first mint"; fi
grep -q 'session mint' "$work/early.log" || fail "serve before mint failed for another reason"
docker exec "$host" sh -c "$mint_cmd" >"$work/mint.log" 2>&1 || fail "mint"
grep -q '^minted site=app' "$work/mint.log" || fail "mint made nothing"
docker exec "$host" sh -c "$mint_cmd" >"$work/mint2.log" 2>&1 || fail "the second mint"
grep -q '^nothing to mint site=app' "$work/mint2.log" || fail "the second mint made something"
say "mint: made the generations, and nothing the second time"

front() {
    healthy || fail "session is not healthy"
    local headers
    headers=$(client -D - -o /dev/null -H 'Host: app.example.com' -H 'Sec-Fetch-Mode: navigate' -H 'Accept: text/html' http://127.0.0.1:8000/page)
    grep -qi '^location: /_session/' <<<"$headers" || { echo "$headers"; fail "nginx: a navigation without a session is not sent to sign in"; }
    local login
    login=$(grep -i '^location:' <<<"$headers" | tr -d '\r' | awk '{print $2}')
    headers=$(client -D - -o /dev/null -H 'Host: app.example.com' -H 'Sec-Fetch-Mode: navigate' -H 'Accept: text/html' "http://127.0.0.1:8000$login")
    grep -qi '^location: http://127.0.0.1:8088/authorize' <<<"$headers" || { echo "$headers"; fail "sign-in does not go to the issuer"; }
    client -H 'Host: app.example.com' http://127.0.0.1:8000/_session/jwks | grep -q '"kid"' || fail "no key set"
}
start_serve "$serve_cmd" "$work/serve.log"
front
grep -q 'process hardened' "$work/serve.log" || fail "serve did not say that it is hardened"
# `session ring show`, as the guide runs it.
on "$(command_of session serve.env '/usr/local/bin/session ring show $SESSION_FLAGS $SESSION_SERVE_FLAGS')" >"$work/ring.log" 2>&1 || fail "ring show"
grep -q 'active' "$work/ring.log" || fail "ring show has no active key"
# `session data-keys rotate` with the environment files, user and memory lock of docs/key-rotation.md (there is no systemd-run here), beside
# the serve that runs: it has sealed a sign-in, and goes on.
on "$(command_of session serve.env '/usr/local/bin/session data-keys rotate $SESSION_FLAGS $SESSION_SERVE_FLAGS')" >"$work/rotate.log" 2>&1 || { cat "$work/rotate.log"; fail "data-keys rotate"; }
grep -q '^rotated site=app purpose=signin-record generation=2 finished=yes$' "$work/rotate.log" || { cat "$work/rotate.log"; fail "data-keys rotate made no new key"; }
grep -q 'process hardened' "$work/rotate.log" || { cat "$work/rotate.log"; fail "data-keys rotate did not say that it is hardened"; }
front
# `session ring revoke` as the guide runs it, then the next mint replaces the pair.
kid=$(grep identity-header "$work/ring.log" | grep -w active | tail -1 | awk '{print $NF}')
[ -n "$kid" ] || { cat "$work/ring.log"; fail "no kid to revoke"; }
on "$(command_of session serve.env "/usr/local/bin/session ring revoke --purpose identity-header --kid $kid \$SESSION_FLAGS \$SESSION_SERVE_FLAGS")" >"$work/revoke.log" 2>&1 || fail "ring revoke"
docker exec "$host" sh -c "$mint_cmd" >"$work/mint3.log" 2>&1 || fail "mint after a revocation"
grep -q '^minted site=app purpose=identity-header' "$work/mint3.log" || fail "mint did not replace the revoked pair"
stop_serve
say "serve: healthy behind nginx, sends a browser to the issuer, serves its key set, goes on after data-keys rotate; a revoked pair is replaced"

# The guide's end of every session, which is also a lost database: serve does not start again until mint has run.
block end-sessions
if timeout 90 docker exec "$host" sh -c "$serve_cmd" >"$work/lost.log" 2>&1; then fail "serve started on an emptied database"; fi
grep -q 'session mint' "$work/lost.log" || fail "serve on an emptied database failed for another reason"
docker exec "$host" sh -c "$mint_cmd" >"$work/mint4.log" 2>&1 || fail "mint on an emptied database"
start_serve "$serve_cmd" "$work/again.log"
front
stop_serve
say "emptied database: serve waits for mint, and works after it"

# --- The test-only root: two key drivers, each with its own state directory. A schema of its own, so that the rings are new.
on 'mkdir -p /etc/session/lab
    session purposes --site app --root-for serve >/etc/session/lab/purposes-serve.json 2>/dev/null
    session purposes --site app --root-for mint >/etc/session/lab/purposes-mint.json 2>/dev/null
    chmod -R a+rX /etc/session/lab
    chown session:session /var/lib/session-lab-keys /run/session-lab-keys
    chown session-mint:session-mint /var/lib/session-lab-mint-keys /run/session-lab-mint-keys
    chmod 700 /var/lib/session-lab-keys /var/lib/session-lab-mint-keys /run/session-lab-keys /run/session-lab-mint-keys
    sed -i "s#--root-installation#--postgres-schema lab --root-installation#" /etc/session/common.env'
docker cp "$host:/etc/session/lab" "$work/lab" >/dev/null
chmod -R a+rX "$work/lab"
# The guide: the root is made once, in the minter's directory, and copied to the directory of serve's driver.
docker run --rm --network none --user 991:991 --ulimit memlock=-1:-1 -v "$p-mint-keys:/var/lib/session-lab-mint-keys" -v "$work/lab:/etc/session/lab:ro" \
    "$KEY_SOFTWARE_IMAGE" root-version --state-dir /var/lib/session-lab-mint-keys --purposes /etc/session/lab/purposes-mint.json --purpose root-app >/dev/null
on 'install -o session -g session -m 0600 /var/lib/session-lab-mint-keys/root-app.root /var/lib/session-lab-keys/root-app.root'
driver() { # NAME UID VOLUMES DIRECTORY PURPOSES
    run "$1" --network none --user "$2:$2" --ulimit memlock=-1:-1 -v "$p-$3-keys:/var/lib/$4" -v "$p-$3-run:/run/$4" -v "$work/lab:/etc/session/lab:ro" \
        "$KEY_SOFTWARE_IMAGE" serve --lab-root --socket "/run/$4/key.sock" --state-dir "/var/lib/$4" --purposes "/etc/session/lab/$5"
}
driver keys 990 serve session-lab-keys purposes-serve.json
driver mint-keys 991 mint session-lab-mint-keys purposes-mint.json
for _ in $(seq 1 60); do on 'test -S /run/session-lab-keys/key.sock && test -S /run/session-lab-mint-keys/key.sock' && break; sleep 0.5; done

lab_serve=$(command_of session serve.env "$(exec_line "$here/lab/session.service.d/lab-root.conf")")
lab_mint=$(command_of session-mint mint.env "$(exec_line "$here/lab/session-mint.service.d/lab-root.conf")")
docker exec "$host" sh -c "$lab_mint" >"$work/lab-mint.log" 2>&1 || fail "mint on the test-only root"
grep -q '^minted site=app' "$work/lab-mint.log" || fail "mint on the test-only root made nothing"
start_serve "$lab_serve" "$work/lab-serve.log"
front
stop_serve
docker restart "$p-mint-keys" "$p-keys" >/dev/null
sleep 2
for c in mint-keys keys; do
    [ "$(docker inspect -f '{{.State.Running}}' "$p-$c")" = true ] || fail "the key driver $c does not start again on its own directory"
done
# Why there are two directories: the minter's driver does not start on the directory that holds serve's wrapping key.
if docker run --rm --network none --user 990:990 --ulimit memlock=-1:-1 -v "$p-serve-keys:/var/lib/shared" -v "$work/lab:/etc/session/lab:ro" \
    "$KEY_SOFTWARE_IMAGE" check --lab-root --state-dir /var/lib/shared --purposes /etc/session/lab/purposes-mint.json >"$work/shared.log" 2>&1; then
    fail "the minter's driver takes a shared directory: the guide's reason for two directories is wrong"
fi
grep -q 'declared purpose' "$work/shared.log" || fail "the shared directory was refused for another reason"
say "test-only root: two drivers, each restarts on its own directory; the minter's refuses a shared one"

# --- The root and the data keys at a self-hosted key service: the guide's files, the ExecStart lines of its units and drop-ins, the
# stand-in as the service, and nothing of AWS. A schema of its own, so that the rings are new.
ks="$here/key-service"
mkdir "$work/standin-out"
run standin --network "$net" --user "$(id -u):$(id -g)" -e SESSION_TEST_KEY_SERVICE_STANDIN=/out -v "$work/standin-out:/out" \
    -v "$work/standin:/standin:ro" --entrypoint /standin "$POSTGRES_IMAGE" -test.run '^TestKeyServiceStandInProgram$' -test.timeout 0 -test.v
for _ in $(seq 1 60); do [ -s "$work/standin-out/address" ] && break; sleep 0.5; done
[ -s "$work/standin-out/address" ] || fail "the stand-in of the key service did not start"
docker cp "$work/atoom-key-service" "$host:/usr/local/bin/atoom-key-service" >/dev/null
block key-service-files
docker cp "$work/standin-out/ca.pem" "$host:/etc/session/key-service/ca.pem" >/dev/null
on "sed -i 's#^KEY_SERVICE_ADDRESS=.*#KEY_SERVICE_ADDRESS=$(cat "$work/standin-out/address")#
      s#^KEY_SERVICE_SERVER_NAME=.*#KEY_SERVICE_SERVER_NAME=127.0.0.1#
      s#=session-pairs/#=pairs/#; s#=session-data/#=data/#' /etc/session/key-service/key-service.env
    cd /etc/session/key-service
    chmod 644 ca.pem
    printf 'server-token\n' >token-serve; chown session:session token-serve; chmod 400 token-serve
    printf 'minter-token\n' >token-mint; chown session-mint:session-mint token-mint; chmod 400 token-mint
    for r in serve mint; do session purposes --site app --data-keys under-root --root-for \$r 2>/dev/null | diff - purposes-\$r.json; done
    mkdir -p /run/session-keys /run/session-mint-keys
    chown session:session /run/session-keys; chown session-mint:session-mint /run/session-mint-keys
    chmod 700 /run/session-keys /run/session-mint-keys
    sed -i 's#--kms-endpoint http://127.0.0.1:4599##; s#--postgres-schema lab#--postgres-schema keyservice#' /etc/session/common.env
    sed -i '/^AWS_/d' /etc/session/serve.env /etc/session/mint.env"

# The ExecStart line of a driver unit, with the environment file of the units.
driver_cmd() { # USER UNIT
    printf 'set -a; . /etc/session/key-service/key-service.env; set +a; set -f; exec gosu %s %s' "$1" "$(exec_line "$ks/$2")"
}
serve_driver=$(driver_cmd session session-keys.service)
mint_driver=$(driver_cmd session-mint session-mint-keys.service)
start_driver() { # NAME COMMAND
    docker exec "$host" sh -c "echo \$\$ >/tmp/$1.pid; $2" >"$work/$1.log" 2>&1 &
}
listens() { # NAME SOCKET-DIRECTORY USER
    # The log comes through docker and may be behind the socket: wait for both.
    for _ in $(seq 1 60); do
        on "test -S /run/$2/key.sock" 2>/dev/null && grep -q 'process hardened' "$work/$1.log" && break
        sleep 0.5
    done
    [ "$(on "stat -c '%a %U' /run/$2/key.sock")" = "600 $3" ] || { cat "$work/$1.log"; fail "the socket of the driver $1 is not the user's own, mode 0600"; }
    grep -q 'process hardened' "$work/$1.log" || fail "the driver $1 did not say that it is hardened"
}
key_flags='--root-key socket --data-keys under-root --key-socket /run/session-keys/key.sock'
ks_serve=$(command_of session serve.env "$(exec_line "$ks/session.service.d/key-service.conf")")
ks_mint=$(command_of session-mint mint.env "$(exec_line "$ks/session-mint.service.d/key-service.conf")")
ks_ring() { # ARGUMENTS
    on "$(command_of session serve.env "/usr/local/bin/session ring $1 \$SESSION_FLAGS \$SESSION_SERVE_FLAGS $key_flags")"
}

start_driver keys-serve "$serve_driver"
start_driver keys-mint "$mint_driver"
listens keys-serve session-keys session
listens keys-mint session-mint-keys session-mint
docker exec "$host" sh -c "$ks_mint" >"$work/ks-mint.log" 2>&1 || fail "mint at the key service"
grep -q '^minted site=app' "$work/ks-mint.log" || fail "mint at the key service made nothing"
start_serve "$ks_serve" "$work/ks-serve.log"
front
ks_ring show >"$work/ks-ring.log" 2>&1 || fail "ring show at the key service"
grep -q 'active' "$work/ks-ring.log" || fail "ring show at the key service has no active key"
on "$(command_of session serve.env "/usr/local/bin/session data-keys rotate \$SESSION_FLAGS \$SESSION_SERVE_FLAGS $key_flags")" >"$work/ks-rotate.log" 2>&1 || { cat "$work/ks-rotate.log"; fail "data-keys rotate at the key service"; }
grep -q '^rotated site=app purpose=signin-record generation=2 finished=yes$' "$work/ks-rotate.log" || { cat "$work/ks-rotate.log"; fail "data-keys rotate at the key service made no new key"; }
front
say "key service: both drivers listen, mint and serve work at it, ring show, data-keys rotate"

# Away while everything of this form is down: a driver that starts ends with 75 (its unit starts it again), a serve that starts
# without its driver waits for its key store; then back, the drivers are started as their units would, and serve goes on.
wait_for() { # WHAT COMMAND...: the command, tried for up to 30 seconds.
    local what=$1
    shift
    for _ in $(seq 1 120); do "$@" && return 0; sleep 0.25; done
    fail "no $what within 30 seconds"
}
standin_said() { grep -q "stand-in: $1" <<<"$(docker logs "$p-standin" 2>&1)"; }
stop_driver() { # NAME SOCKET-DIRECTORY. The socket and the log go too, so that a later start is not judged by them.
    on "kill \"\$(cat /tmp/$1.pid)\""
    wait_for "end of the driver $1" on "! kill -0 \"\$(cat /tmp/$1.pid)\" 2>/dev/null"
    on "rm -f /run/$2/key.sock"
    rm -f "$work/$1.log"
}
stop_serve
stop_driver keys-serve session-keys
stop_driver keys-mint session-mint-keys
docker kill -s USR1 "$p-standin" >/dev/null
wait_for "stand-in that is away" standin_said away
for d in "$mint_driver" "$serve_driver"; do
    status=0
    timeout 60 docker exec "$host" sh -c "$d" >"$work/away.log" 2>&1 || status=$?
    [ "$status" -eq 75 ] || { cat "$work/away.log"; fail "a driver that starts without the key service ended with $status, not 75"; }
done
start_serve "$ks_serve" "$work/ks-waits.log"
wait_for "serve that says it waits for its key store" grep -qs 'the key store is not available, trying again' "$work/ks-waits.log"
if client -f -o /dev/null http://127.0.0.1:9090/healthz; then fail "serve answered while the key service was away"; fi
docker kill -s USR2 "$p-standin" >/dev/null
wait_for "stand-in that is back" standin_said back
start_driver keys-serve "$serve_driver"
start_driver keys-mint "$mint_driver"
listens keys-serve session-keys session
listens keys-mint session-mint-keys session-mint
front
kid=$(grep identity-header "$work/ks-ring.log" | grep -w active | tail -1 | awk '{print $NF}')
ks_ring "revoke --purpose identity-header --kid $kid" >"$work/ks-revoke.log" 2>&1 || fail "ring revoke at the key service"
docker exec "$host" sh -c "$ks_mint" >"$work/ks-mint2.log" 2>&1 || fail "mint after the key service came back"
grep -q '^minted site=app purpose=identity-header' "$work/ks-mint2.log" || fail "mint after the key service came back made nothing"
stop_serve
say "key service: away, a driver ends with 75 and serve waits; back, both go on"
say "passed"
