#!/usr/bin/env bash
# The root in OpenBao (`just test-openbao-root`): session on PostgreSQL with its one root in the Transit engine of an OpenBao,
# through atoom's OpenBao key driver on the key socket, with the data keys under the root and no cloud. This script starts the
# containers and makes the keys, the policies and the tokens; cmd/session/openbao_root_test.go does the rest and says what is
# proved. Needs docker, curl and jq; the images are the variables below, which the Justfile pins. Everything is removed at the end.
#
# The OpenBao server keeps its data inside its container (so that it can be stopped and started), has no TLS and listens
# on the loopback. It is a test's server and not a way to run one.
set -euo pipefail
: "${OPENBAO_IMAGE:?}" "${KEY_OPENBAO_IMAGE:?}" "${POSTGRES_IMAGE:?}"
cd "$(dirname "$0")/.."

# A UNIX socket path holds about 108 bytes: a short directory.
work=$(mktemp -d /tmp/session-bao.XXXXXX)
label="session-test=bao-$$"
me="$(id -u):$(id -g)"
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        for c in $(docker ps -aq --filter "label=$label"); do
            echo "== $(docker inspect -f '{{.Name}}' "$c")"
            docker logs --tail 20 "$c" 2>&1 || true
        done
    fi
    for c in $(docker ps -aq --filter "label=$label"); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
    rm -rf "$work"
}
trap cleanup EXIT
mkdir -p "$work/run" "$work/tokens" "$work/tmp" "$work/bao"
chmod 700 "$work/tokens"
# The two policies are the two hcl blocks of the page that an operator reads, the server's first and then the minter's, so
# that the test proves what the page says.
page=docs/choose-installation.md
blocks=$(grep -c '^```hcl$' "$page" || true)
[ "$blocks" -eq 2 ] || { echo "openbao-root: $page must have exactly two hcl blocks (the server's and the minter's policy), and has $blocks" >&2; exit 1; }
policy_block() { # N
    awk -v n="$1" '/^```hcl$/ { seen++; inside = 1; next } /^```$/ { inside = 0 } inside && seen == n' "$page"
}
serve_template=$(policy_block 1)
mint_template=$(policy_block 2)
[ -n "$serve_template" ] && [ -n "$mint_template" ] || { echo "openbao-root: an hcl block of $page is empty" >&2; exit 1; }
for i in "$OPENBAO_IMAGE" "$KEY_OPENBAO_IMAGE" "$POSTGRES_IMAGE"; do docker image inspect "$i" >/dev/null 2>&1 || docker pull -q "$i" >/dev/null; done
CGO_ENABLED=0 go build -o "$work/session" ./cmd/session

# Below 32768, where Linux's ports of outgoing connections begin: one of those may hold the port already.
port=$((20000 + RANDOM % 12000))
pgport=$((port + 2)) # port + 1 is the cluster port
address="http://127.0.0.1:$port"
cat >"$work/bao/config.hcl" <<EOF
storage "raft" {
  path    = "/tmp"
  node_id = "n1"
}
listener "tcp" {
  address         = "127.0.0.1:$port"
  cluster_address = "127.0.0.1:$((port + 1))"
  tls_disable     = true
}
api_addr     = "$address"
cluster_addr = "http://127.0.0.1:$((port + 1))"
ui           = false
EOF
chmod 755 "$work/bao" && chmod 644 "$work/bao/config.hcl"
bao_name="session-bao-$$"
docker run -d --name "$bao_name" --label "$label" --network host -v "$work/bao:/etc/bao:ro" \
    --entrypoint bao "$OPENBAO_IMAGE" server -config=/etc/bao/config.hcl >/dev/null
for _ in $(seq 1 100); do curl -s -o /dev/null "$address/v1/sys/health" && break; sleep 0.2; done

# The root token and the unseal key of this throwaway server stay in files of this run.
curl -sf -X PUT -d '{"secret_shares":1,"secret_threshold":1}' "$address/v1/sys/init" >"$work/tokens/init.json"
jq '{key: .keys_base64[0]}' "$work/tokens/init.json" >"$work/tokens/unseal.json"
printf 'X-Vault-Token: %s\n' "$(jq -r .root_token "$work/tokens/init.json")" >"$work/tokens/root-header"
bao() { # METHOD PATH [BODY]
    curl -sS --fail-with-body -H @"$work/tokens/root-header" -X "$1" ${3:+--data "$3"} "$address/v1/$2"
}
curl -sf -X PUT --data @"$work/tokens/unseal.json" "$address/v1/sys/unseal" >/dev/null
for _ in $(seq 1 100); do curl -sf -o /dev/null "$address/v1/sys/health" && break; sleep 0.2; done
bao POST sys/mounts/transit '{"type":"transit"}' >/dev/null

# Two installations, a and b, on one OpenBao. Each has two Transit keys under the driver's default names, atoom-<purpose>:
# atoom-root-<i> (the signing pairs) and atoom-data-root-<i> (the data keys), and the page's policies with NAME replaced.
for i in a b; do
    for key in "atoom-root-$i" "atoom-data-root-$i"; do bao POST "transit/keys/$key" '{"type":"aes256-gcm96"}' >/dev/null; done
    serve_policy=${serve_template//NAME/$i}
    mint_policy=${mint_template//NAME/$i}
    for role in serve mint; do
        var="${role}_policy"
        bao PUT "sys/policies/acl/session-$role-$i" "$(jq -n --arg p "${!var}" '{policy: $p}')" >/dev/null
        (umask 077 && bao POST auth/token/create "{\"policies\":[\"session-$role-$i\"],\"no_default_policy\":true,\"ttl\":\"1h\"}" |
            jq -r .auth.client_token >"$work/tokens/$role-$i")
        "$work/session" purposes --installation "$i" --site docs --data-keys under-root --root-for "$role" \
            >"$work/purposes-$role-$i.json" 2>/dev/null
        # One driver for one process and one installation: a socket, a token and a declaration of its own.
        docker run -d --name "session-bao-$$-key-$role-$i" --label "$label" --network host --user "$me" --ulimit memlock=-1:-1 \
            -v "$work:$work" "$KEY_OPENBAO_IMAGE" serve --socket "$work/run/$role-$i.sock" --address "$address" \
            --token-file "$work/tokens/$role-$i" --purposes "$work/purposes-$role-$i.json" >/dev/null
    done
done

docker run -d --name "session-bao-$$-pg" --label "$label" -p "127.0.0.1:$pgport:5432" -e POSTGRES_HOST_AUTH_METHOD=trust \
    "$POSTGRES_IMAGE" >/dev/null
for _ in $(seq 1 120); do docker exec "session-bao-$$-pg" pg_isready -q -h 127.0.0.1 -U postgres && break; sleep 0.5; done
for s in serve-a mint-a serve-b mint-b; do
    for _ in $(seq 1 100); do [ -S "$work/run/$s.sock" ] && break; sleep 0.1; done
    [ -S "$work/run/$s.sock" ] || { echo "the key driver $s did not come up" >&2; exit 1; }
done

# session runs in a container too: it locks its memory or it does not start (atoom's record 0049), and a host with swap and the
# usual memlock limit does not let it. Any image will do for a static binary. The test's files are under $work, mounted where
# they are.
cat >"$work/session-run" <<EOF
#!/usr/bin/env bash
exec docker run --rm --label "$label" --network host --user "$me" --ulimit memlock=-1:-1 -v "$work:$work" \\
    -e AWS_EC2_METADATA_DISABLED=true --entrypoint "$work/session" "$POSTGRES_IMAGE" "\$@"
EOF
printf '#!/usr/bin/env bash\ndocker stop %q >/dev/null\n' "$bao_name" >"$work/bao-stop"
cat >"$work/bao-start" <<EOF
#!/usr/bin/env bash
set -euo pipefail
docker start "$bao_name" >/dev/null
for _ in \$(seq 1 100); do curl -s -o /dev/null "$address/v1/sys/health" && break; sleep 0.2; done
# A restarted OpenBao is sealed: an operator, or its auto-unseal, opens it.
curl -sf -X PUT --data @"$work/tokens/unseal.json" "$address/v1/sys/unseal" >/dev/null
EOF
printf '#!/usr/bin/env bash\ndocker logs %q 2>&1\n' "session-bao-$$-key-serve-a" >"$work/serve-a-log"
chmod +x "$work/session-run" "$work/bao-stop" "$work/bao-start" "$work/serve-a-log"

TMPDIR="$work/tmp" SESSION_TEST_OPENBAO_DIR="$work" SESSION_TEST_OPENBAO_ADDR="$address" \
    SESSION_TEST_OPENBAO_PG_DSN="host=127.0.0.1 port=$pgport user=postgres dbname=postgres sslmode=disable" \
    go test -count=1 -timeout 10m -v -run '^TestSessionWithItsRootInOpenBao$' ./cmd/session 2>&1 |
    awk '!/^[{]/ && !/^20[0-9][0-9]\// && !/^=== (RUN|PAUSE|CONT|NAME)/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0
