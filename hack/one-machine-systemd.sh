#!/usr/bin/env bash
# The units of the one-machine shape under a real systemd (docs/one-machine.md). Run it with `just test-one-machine-systemd`,
# which gives it the pinned images.
#
# IT CHANGES THE MACHINE IT RUNS ON: users, files in /etc, units in /etc/systemd/system, the PostgreSQL of the machine, a kernel
# setting. It is for a machine that is thrown away afterwards, such as a CI runner, and refuses anywhere else.
#
# It proves, with the files and the marked command blocks of the guide: the units start under systemd with their sandbox; no core
# file, locked memory and no ptrace in the running processes; mint by hand and by its timer; a sign-in at Keycloak, through nginx,
# with the audit record in NATS; a restart keeps the signing keys and the session; a failed mint is visible; and in the key
# service form, that systemd alone brings everything back after the service was away while the units started.
#
# It does not prove: AWS KMS and its key policy (an emulator stands in), a real key service (the stand-in of
# `just test-key-service`), a real boot or power cut (the order of the units at boot is not run), the test-only units of lab/, or
# Envoy.
set -euo pipefail

if { [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; } && [ "${SESSION_DISPOSABLE_MACHINE:-}" != yes ]; then
    echo "one-machine-systemd: this installs users, files and units into THIS machine. Run it only on a machine that is thrown away:" >&2
    echo "one-machine-systemd: a runner of GitHub's own passes; elsewhere set SESSION_DISPOSABLE_MACHINE=yes." >&2
    exit 2
fi
: "${NATS_IMAGE:?}" "${NGINX_IMAGE:?}" "${KMS_IMAGE:?}" "${KEYCLOAK_IMAGE:?}"

say() { echo "== one-machine-systemd [$(date -u +%H:%M:%S)]: $*"; }
ok() { echo "   ok: $*"; }
fail() { echo "one-machine-systemd: FAILED: $*" >&2; exit 1; }

[ "$(ps -o comm= -p 1)" = systemd ] || fail "systemd is not the init of this machine"
for f in /etc/session /var/lib/session /etc/systemd/system/session.service; do
    [ ! -e "$f" ] || fail "$f exists already: this is not a fresh machine"
done

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/session-systemd.XXXXXX")
p="session-systemd-$$"
containers=()
pids=()
cleanup() {
    status=$?
    set +e
    if [ "$status" -ne 0 ]; then
        echo "== systemctl status"; sudo systemctl status --no-pager --full 'session*' 2>&1 | tail -80
        echo "== journalctl -u 'session*'"; sudo journalctl -u 'session*' --no-pager -n 400 2>&1
        for f in "$work"/*.log; do [ -f "$f" ] && { echo "== ${f##*/}"; tail -40 "$f"; }; done
        for c in ${containers[@]+"${containers[@]}"}; do echo "== $c"; docker logs "$c" 2>&1 | tail -30; done
    fi
    sudo systemctl stop session-mint.timer session.service session-keys.service session-mint-keys.service >/dev/null 2>&1
    for pid in ${pids[@]+"${pids[@]}"}; do sudo kill "$pid" >/dev/null 2>&1; done
    for c in ${containers[@]+"${containers[@]}"}; do docker rm -f -v "$c" >/dev/null 2>&1; done
    rm -rf "$work"
}
trap cleanup EXIT

wait_for() { # SECONDS WHAT COMMAND...
    local limit=$1 what=$2 end
    shift 2
    end=$((SECONDS + limit))
    while [ "$SECONDS" -lt "$end" ]; do
        "$@" >/dev/null 2>&1 && return 0
        sleep 1
    done
    fail "no $what within $limit seconds"
}
journal() { sudo journalctl --no-pager -o cat "$@"; }
# In a pipe, grep -q ends early and pipefail then fails the writer: the whole text is read first.
journal_has() { # PATTERN journalctl-arguments
    local pattern=$1 text
    shift
    text=$(journal "$@")
    grep -q -- "$pattern" <<<"$text"
}
prop() { systemctl show -p "$2" --value "$1"; }

# The command block of a document that follows the mark `<!-- check: NAME -->`.
block_text() { # NAME [DOCUMENT]
    local text
    text=$(awk -v mark="<!-- check: $1 -->" '{ line = $0; sub(/^ +/, "", line) } line == mark { take = 1; next } take && /^ *```/ { if (inside) exit; inside = 1; next } inside' "$repo/docs/${2:-one-machine.md}")
    [ -n "$text" ] || fail "docs/${2:-one-machine.md} has no block $1"
    printf '%s\n' "$text"
}
# Run it as the guide says: as root, from the root of the unpacked archive.
run_block() { # NAME [DOCUMENT]
    local text
    text=$(block_text "$1" "${2:-}")
    echo "   \$ (block $1)"
    sed 's/^/   | /' <<<"$text"
    printf 'set -e\ncd %q\n%s\n' "$work/archive" "$text" | sudo bash 2>&1 | tee "$work/block-$1.log" || fail "the block $1"
}

say "build"
(cd "$repo" &&
    CGO_ENABLED=0 go build -o "$work/session" ./cmd/session &&
    CGO_ENABLED=0 go build -o "$work/session-signin" ./cmd/session-signin &&
    CGO_ENABLED=0 go build -o "$work/atoom-key-service" atoom.id/key/service/cmd/service &&
    CGO_ENABLED=0 go test -c -o "$work/standin" ./cmd/session)
# What the one-machine archive of a release holds (.goreleaser.yaml).
mkdir -p "$work/archive/deploy" "$work/archive/docs"
cp -r "$repo/deploy/one-machine" "$work/archive/deploy/"
cp "$repo/docs/one-machine.md" "$work/archive/docs/"
ok "session, session-signin, atoom-key-service (of go.mod) and the stand-in of a key service"
systemctl --version | head -1
swapon --show || true

say "the services around session: PostgreSQL of this machine; NATS, a KMS emulator, Keycloak and nginx in containers"
for port in 4222 4599 8080 8090 8180 8443 9001 9002 9090; do
    [ -z "$(ss -Hltn "sport = :$port")" ] || fail "port $port is taken on this machine"
done
if [ -z "$(pg_lsclusters -h)" ]; then sudo pg_createcluster --start "$(ls /usr/lib/postgresql | sort -n | tail -1)" main; fi
sudo systemctl start postgresql.service
wait_for 60 "PostgreSQL" sudo runuser -u postgres -- pg_isready -q

start_container() { # NAME docker-run-arguments
    local name="$p-$1"
    shift
    containers+=("$name")
    docker run -d --name "$name" --network host "$@" >/dev/null
}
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
# The realm of examples/stack; session's listener is 8080 here, as serve.env has it.
sed 's#127.0.0.1:8081/#127.0.0.1:8080/#g' "$repo/examples/stack/config/realm.json" >"$work/realm.json"
mkdir "$work/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=app.localhost \
    -addext subjectAltName=DNS:app.localhost -keyout "$work/tls/key.pem" -out "$work/tls/cert.pem" 2>/dev/null
# examples/nginx/nginx.conf, on TLS, with an application beside it.
sed 's/listen 127.0.0.1:${NGINX_PORT};/listen 127.0.0.1:8443 ssl; ssl_certificate \/tls\/cert.pem; ssl_certificate_key \/tls\/key.pem;/
     s/${SESSION_CHECK_PORT}/9002/; s/${SESSION_SIGNIN_PORT}/8080/; s/${SITE_PORT}/8090/
     $i\  server { listen 127.0.0.1:8090; location / { return 200 "the app"; } }' "$repo/examples/nginx/nginx.conf" >"$work/nginx.conf"
chmod 755 "$work" "$work/tls"
chmod 644 "$work/kms-seed.yaml" "$work/realm.json" "$work/nginx.conf" "$work"/tls/*.pem
start_container nats "$NATS_IMAGE" -js -a 127.0.0.1
start_container kms -e PORT=4599 -e KMS_REGION=eu-west-1 -v "$work/kms-seed.yaml:/init/seed.yaml:ro" "$KMS_IMAGE"
start_container keycloak -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=local-admin \
    -e "JAVA_OPTS_KC_HEAP=-Xms128m -Xmx512m" -v "$work/realm.json:/opt/keycloak/data/import/realm.json:ro" \
    "$KEYCLOAK_IMAGE" start-dev --import-realm --http-host=127.0.0.1 --http-port=8180 --hostname=http://127.0.0.1:8180
start_container front -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$work/tls:/tls:ro" "$NGINX_IMAGE"

# One request of the JetStream API, over the plain protocol of NATS.
jetstream() { # SUBJECT JSON
    python3 - "$1" "$2" <<'EOF'
import socket, sys
s = socket.create_connection(("127.0.0.1", 4222), 5)
f = s.makefile("rb")
f.readline()
body = sys.argv[2].encode()
s.sendall(b'CONNECT {"verbose":false}\r\nSUB _INBOX.t 1\r\nPUB %s _INBOX.t %d\r\n%s\r\n' % (sys.argv[1].encode(), len(body), body))
while True:
    line = f.readline()
    if not line:
        sys.exit("NATS closed the connection")
    if line.startswith(b"MSG "):
        reply = f.read(int(line.split()[-1])).decode()
        print(reply)
        sys.exit(1 if '"error"' in reply else 0)
EOF
}
wait_for 60 "NATS stream" jetstream '$JS.API.STREAM.CREATE.AUDIT' '{"name":"AUDIT","subjects":["audit.session"],"storage":"memory"}'
ok "PostgreSQL $(ls /usr/lib/postgresql | tr '\n' ' '), a NATS stream AUDIT for audit.session"

say "install, as the guide says"
sudo install -m 0755 -o root -g root "$work/session" /usr/local/bin/session
run_block units
run_block files
run_block postgresql
# What a person edits (the guide): the site and its issuer, the KMS emulator and its dummy credentials.
sudo sed -i 's#^host: .*#host: app.localhost:8443#; s#https://issuer.example.com/realms/corp-staff#http://127.0.0.1:8180/realms/demo#' /etc/session/site/site.jws
sudo sed -i 's#--root-key awskms"#--root-key awskms --kms-endpoint http://127.0.0.1:4599"#' /etc/session/common.env
sudo sed -i 's#^AWS_ACCESS_KEY_ID=.*#AWS_ACCESS_KEY_ID=local#; s#^AWS_SECRET_ACCESS_KEY=.*#AWS_SECRET_ACCESS_KEY=local#; $a AWS_EC2_METADATA_DISABLED=true' \
    /etc/session/serve.env /etc/session/mint.env
/usr/local/bin/session check --site /etc/session/site/site.jws
wait_for 240 "Keycloak realm" curl -sf -m 5 -o /dev/null http://127.0.0.1:8180/realms/demo/.well-known/openid-configuration

units_verified() { # UNIT...
    local out u
    # verify takes files (the drop-ins beside them are read too), security takes the names of the loaded units.
    out=$(sudo systemd-analyze verify --man=no "${@/#/\/etc\/systemd\/system\/}" 2>&1) || { echo "$out"; fail "systemd-analyze verify"; }
    # verify only warns about a key it does not know: a line about a unit of ours is a failure.
    if grep -E '(^|[/ ])(session(-mint)?(-keys)?\.(service|timer)|key-service\.conf)' <<<"$out"; then fail "systemd-analyze verify warned"; fi
    for u in "$@"; do
        case $u in *.timer) continue ;; esac
        out=$(sudo systemd-analyze security --threshold=15 --no-pager "$u" 2>&1) || { echo "$out"; fail "$u is more exposed than 1.5"; }
        echo "   $(grep -i 'overall exposure' <<<"$out")"
    done
}
units_verified session.service session-mint.service session-mint.timer
ok "systemd-analyze verify without a word about our units; exposure at most 1.5"

say "start: mint first, then the timer and serve"
healthy() { curl -sf -m 5 -o /dev/null http://127.0.0.1:9090/healthz; }
run_block start
wait_for 60 "a healthy session" healthy
journal_has '^minted site=app' -u session-mint.service || fail "the first mint made nothing"
# The timer was enabled after its 30 seconds of the boot had passed, so it starts mint at once: nobody else does.
wait_for 60 "run of mint by its timer" journal_has '^nothing to mint site=app' -u session-mint.service
[ -n "$(prop session-mint.timer LastTriggerUSec)" ] || fail "the timer did not trigger"
[ -n "$(prop session-mint.timer NextElapseUSecRealtime)" ] || fail "the timer has no next run"
[ "$(prop session-mint.service Result)" = success ] || fail "the timer's run of mint did not succeed"
journal_has 'process hardened.*"command":"mint".*"memory":"mlocked"' -o cat -u session-mint.service || fail "mint did not lock its memory"
ok "mint made the generations; the timer ran it a second time; serve is healthy"

say "memory protection of the running serve, under the unit's sandbox"
# Yama would refuse a ptrace of another process anyway, and hide what the process does itself: off, on this throwaway machine.
sudo sysctl -q -w kernel.yama.ptrace_scope=0
cat >"$work/ptrace.py" <<'EOF'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
pid = int(sys.argv[1])
if libc.ptrace(16, pid, None, None) != 0:  # PTRACE_ATTACH
    print("ptrace refused:", os.strerror(ctypes.get_errno()))
    sys.exit(1)
os.waitpid(pid, 0x40000000)  # __WALL
libc.ptrace(17, pid, None, None)  # PTRACE_DETACH
print("ptrace attached")
EOF
chmod 644 "$work/ptrace.py"
attach() { sudo -u "$1" /usr/bin/python3 -I "$work/ptrace.py" "$2"; } # USER PID
read_environ() { sudo -u "$1" cat "/proc/$2/environ" >/dev/null 2>&1; }
# The control: an ordinary process of the same user can be read and traced, so a refusal below is the process's own doing.
sudo -u session sh -c "echo \$\$ >/tmp/session-control.pid; exec sleep 600" &
wait_for 10 "control process" sh -c 'sleep 0.5; test -s /tmp/session-control.pid'
control=$(cat /tmp/session-control.pid)
pids+=("$control")
read_environ session "$control" || fail "the control: the user cannot read an ordinary process of its own"
attach session "$control" || fail "the control: the user cannot ptrace an ordinary process of its own"

protected() { # UNIT USER
    local unit=$1 user=$2 pid status limits cg
    pid=$(prop "$unit" MainPID)
    [ "$pid" -gt 0 ] || fail "$unit has no process"
    status=$(sudo cat "/proc/$pid/status")
    limits=$(sudo cat "/proc/$pid/limits")
    field() { awk -v k="$1:" '$1 == k { print $2 }' <<<"$status"; }
    [ "$(field Uid)" = "$(id -u "$user")" ] || fail "$unit does not run as $user"
    [ "$(awk '/^Max core file size/ { print $5, $6 }' <<<"$limits")" = "0 0" ] || fail "$unit may write a core file"
    [ "$(awk '/^Max locked memory/ { print $4, $5 }' <<<"$limits")" = "unlimited unlimited" ] || fail "$unit has a limit of locked memory"
    [ "$(field VmLck)" -gt 0 ] || fail "$unit has no locked memory"
    [ "$(field VmSwap)" = 0 ] || fail "$unit has memory in swap"
    cg=$(sed -n 's/^0:://p' "/proc/$pid/cgroup")
    [ "$(cat "/sys/fs/cgroup$cg/memory.swap.max")" = 0 ] || fail "$unit: its cgroup may swap"
    [ "$(field CapEff)" = 0000000000000000 ] && [ "$(field CapBnd)" = 0000000000000000 ] || fail "$unit has capabilities"
    [ "$(field NoNewPrivs)" = 1 ] || fail "$unit may gain privileges"
    [ "$(field Seccomp)" = 2 ] || fail "$unit has no system call filter"
    sudo awk '$5 == "/" { o = $6 } END { exit (o !~ /^ro(,|$)/) }' "/proc/$pid/mountinfo" || fail "$unit sees a root file system it may write"
    # Not dumpable: the kernel gives its files of /proc to root, and its own user cannot read its memory or attach to it.
    [ "$(sudo stat -c %u "/proc/$pid/environ")" = 0 ] || fail "$unit is dumpable"
    if read_environ "$user" "$pid"; then fail "$user can read the process of $unit"; fi
    if attach "$user" "$pid"; then fail "$user can ptrace the process of $unit"; fi
    ok "$unit (pid $pid): no core file, VmLck $(field VmLck) kB, no swap, no ptrace, not dumpable, no capability, seccomp, read-only root"
}
protected session.service session
journal_has 'process hardened.*"command":"serve".*"memory":"mlocked"' -u session.service || fail "serve does not say that its memory is locked"

say "a check without a cookie, and the key set"
web() { curl -s -m 10 --cacert "$work/tls/cert.pem" --resolve app.localhost:8443:127.0.0.1 "$@"; }
site=https://app.localhost:8443
signed_out() {
    local headers
    headers=$(web -D - -o /dev/null -H 'Sec-Fetch-Mode: navigate' -H 'Accept: text/html' "$site/page")
    grep -q '^HTTP/[0-9.]* 302' <<<"$headers" || { echo "$headers"; fail "a navigation without a cookie is not redirected"; }
    grep -qi '^location: /_session/login' <<<"$headers" || { echo "$headers"; fail "the redirect is not to the sign-in"; }
}
kids() { web -f "$site/_session/jwks" | jq -r '.keys[].kid' | sort; }
signed_out
keys_before=$(kids)
[ -n "$keys_before" ] || fail "/_session/jwks has no key"
ok "302 to /_session/login; /_session/jwks has $(wc -l <<<"$keys_before") keys"

say "a person signs in at Keycloak"
cat >"$work/signin.yaml" <<EOF
site: $site
issuer: http://127.0.0.1:8180/realms/demo
cookie: __Host-app
api: /api/x
identities:
  user: { username: alice, password: local-password }
EOF
sign_in() {
    "$work/session-signin" login --config "$work/signin.yaml" --ca "$work/tls/cert.pem" --resolve 127.0.0.1 --format cookie --out "$work/cookie" ||
        fail "sign-in"
}
signed_in() {
    [ "$(web -H "Cookie: $(cat "$work/cookie")" "$site/page")" = "the app" ] || fail "the session does not reach the app"
}
sign_in
signed_in
records=$(jetstream '$JS.API.STREAM.INFO.AUDIT' '{}' | jq -r '.state.messages')
[ "$records" -gt 0 ] || fail "no audit record in NATS"
ok "signed in, the request reaches the app; $records audit records in the stream"

say "a restart keeps the signing keys and the session"
sudo systemctl restart session.service
wait_for 90 "a healthy session" healthy
[ "$(kids)" = "$keys_before" ] || fail "the key set changed over a restart"
signed_in
ok "the same keys, the same session"
run_block ring-show
grep -q active "$work/block-ring-show.log" || fail "ring show has no active key"
run_block rotate key-rotation.md
grep -q '^rotated site=app purpose=signin-record generation=2 finished=yes' "$work/block-rotate.log" || fail "data-keys rotate made no new key"
signed_in
ok "ring show and data-keys rotate, as the guides run them"

say "a mint that fails is visible, and the next one repairs"
kid=$(grep identity-header "$work/block-ring-show.log" | grep -w active | tail -1 | awk '{print $NF}')
[ -n "$kid" ] || fail "no kid to revoke"
ring() { # ARGUMENTS, then what follows the unit's flags
    sudo sh -c "set -a; . /etc/session/common.env; . /etc/session/serve.env; set +a; set -f
      exec runuser -u session -- /usr/local/bin/session ring $1 \$SESSION_FLAGS \$SESSION_SERVE_FLAGS ${2:-}"
}
ring "revoke --purpose identity-header --kid $kid"
docker stop "$p-kms" >/dev/null
since="@$(date +%s)"
if sudo systemctl start session-mint.service; then fail "mint succeeded without KMS"; fi
[ "$(systemctl is-failed session-mint.service || true)" = failed ] || fail "session-mint.service is not in the state failed"
journal_has '^failed site=app purpose=identity-header' -u session-mint.service --since "$since" || fail "the journal does not say what failed"
docker start "$p-kms" >/dev/null
wait_for 60 "KMS emulator" curl -s -m 2 -o /dev/null http://127.0.0.1:4599/
sudo systemctl start session-mint.service || fail "mint after KMS came back"
journal_has '^minted site=app purpose=identity-header' -u session-mint.service --since "$since" || fail "the revoked pair was not replaced"
ok "failed: unit state failed and a line in the journal; then replaced"

say "the root at a self-hosted key service: the stand-in, and the guide's files (nothing of AWS)"
sudo systemctl stop session-mint.timer session.service
# The guide: a new installation, or an empty store.
run_block end-sessions
mkdir "$work/standin-out"
SESSION_TEST_KEY_SERVICE_STANDIN="$work/standin-out" "$work/standin" -test.run '^TestKeyServiceStandInProgram$' -test.timeout 0 -test.v \
    >"$work/standin.log" 2>&1 &
standin=$!
pids+=("$standin")
wait_for 30 "stand-in of the key service" test -s "$work/standin-out/address"
docker rm -f "$p-kms" >/dev/null
sudo sed -i 's# --kms-endpoint http://127.0.0.1:4599##' /etc/session/common.env
sudo sed -i '/^AWS_/d' /etc/session/serve.env /etc/session/mint.env
sudo install -m 0755 -o root -g root "$work/atoom-key-service" /usr/local/bin/atoom-key-service
run_block key-service-files
cp "$work/standin-out/ca.pem" "$work/archive/ca.pem"
echo server-token >"$work/archive/token-of-the-server"
echo minter-token >"$work/archive/token-of-the-minter"
run_block key-service-secrets
# The guide's "edit key-service.env": the address and the stand-in's names of the scopes.
sudo sed -i "s#^KEY_SERVICE_ADDRESS=.*#KEY_SERVICE_ADDRESS=$(cat "$work/standin-out/address")#
    s#^KEY_SERVICE_SERVER_NAME=.*#KEY_SERVICE_SERVER_NAME=127.0.0.1#
    s#=session-pairs/#=pairs/#; s#=session-data/#=data/#" /etc/session/key-service/key-service.env
for r in serve mint; do
    /usr/local/bin/session purposes --site app --data-keys under-root --root-for "$r" 2>/dev/null |
        diff - "/etc/session/key-service/purposes-$r.json" || fail "purposes-$r.json is not what session purposes prints"
done
# The guide: make something wait for the clock.
waiter=
if systemctl is-active -q chrony.service || systemctl is-active -q chronyd.service; then waiter=chrony-wait.service
elif systemctl is-active -q systemd-timesyncd.service; then waiter=systemd-time-wait-sync.service; fi
echo "   the waiter for the clock: ${waiter:-none, no time service is active}"
# A waiter that does not finish must not stay queued: the drivers would wait behind it for ever.
if [ -n "$waiter" ] && ! timeout 200 sudo systemctl enable --now "$waiter"; then
    echo "   $waiter did not finish: stopped again"
    sudo systemctl disable --now "$waiter" || true
fi
sudo systemctl daemon-reload
units_verified session.service session-mint.service session-keys.service session-mint-keys.service
for u in session-keys.service session-mint-keys.service; do
    grep -qw time-sync.target <<<"$(prop "$u" After)" || fail "$u does not come after time-sync.target"
done

sudo systemctl start session-mint.service || fail "mint at the key service"
sudo systemctl start session.service session-mint.timer
wait_for 120 "a healthy session" healthy
for d in session-keys:session session-mint-keys:session-mint; do
    [ "$(sudo stat -c '%a %U' "/run/${d%:*}/key.sock")" = "600 ${d#*:}" ] || fail "the socket of ${d%:*} is not mode 0600 of ${d#*:}"
    journal_has 'process hardened' -u "${d%:*}.service" || fail "${d%:*} did not say that it is hardened"
    protected "${d%:*}.service" "${d#*:}"
done
protected session.service session
run_block ring-show-key-service
grep -q active "$work/block-ring-show-key-service.log" || fail "ring show at the key service has no active key"
# The keys are new, and Keycloak still holds the old ones: it reads the key set again for a kid it does not know, but not within 10
# seconds of the last time (its minTimeBetweenRequests).
sleep 11
sign_in
signed_in
ok "both drivers, mint, serve, ring show and a sign-in at the key service"

say "the service away while everything starts, as after a power cut; then back, with no hand on systemd"
key_flags='--root-key socket --data-keys under-root --key-socket /run/session-keys/key.sock'
kid=$(grep identity-header "$work/block-ring-show-key-service.log" | grep -w active | tail -1 | awk '{print $NF}')
ring "revoke --purpose identity-header --kid $kid" "$key_flags"
sudo systemctl stop session-mint.timer session.service session-keys.service session-mint-keys.service
sudo systemctl reset-failed 'session*' 2>/dev/null || true
kill -USR1 "$standin"
wait_for 30 "stand-in that is away" grep -q 'stand-in: away' "$work/standin.log"
since="@$(date +%s)"
# At a boot the timer starts mint. A timer that is started a second time does not repeat its OnBootSec run, so mint is started here.
sudo systemctl start --no-block session-mint.timer session-mint.service session.service
for d in session-keys session-mint-keys; do
    wait_for 60 "end of $d with status 75" journal_has 'status=75' -u "$d.service" --since "$since"
    wait_for 60 "second start of $d" journal_has 'Scheduled restart job' -u "$d.service" --since "$since"
done
ok "the drivers end with 75 and are started again"
wait_for 180 "serve that says it waits for its key store" journal_has 'the key store is not available, trying again' -u session.service --since "$since"
wait_for 180 "second run of the failed mint" journal_has 'Scheduled restart job' -u session-mint.service --since "$since"
[ "$(prop session-mint.service ActiveState)" != failed ] || fail "session-mint.service gave up"
if healthy; then fail "serve answers while the key service is away"; fi
code=$(web -o /dev/null -w '%{http_code}' -H "Cookie: $(cat "$work/cookie")" "$site/page")
[ "$code" = 503 ] || fail "nginx answers $code, not 503, without session"
ok "serve waits, mint is run again and is not 'failed', the proxy refuses with 503"
kill -USR2 "$standin"
wait_for 30 "stand-in that is back" grep -q 'stand-in: back' "$work/standin.log"
since="@$(date +%s)"
wait_for 240 "a healthy session" healthy
wait_for 120 "a mint" journal_has '^minted site=app purpose=identity-header' -u session-mint.service --since "$since"
signed_in
ok "drivers, mint and serve came back by themselves; the session of before is still good"

say "passed in $SECONDS seconds"
