#!/usr/bin/env bash
# The two charts, installed for real: charts/session-infra makes the store, charts/session runs on it, in a kind cluster of this run.
# Run it with `just test-chart-postgres` or `just test-chart-dynamodb`, which give it the pinned images.
#
#   chart-in-kind.sh postgres   CloudNativePG makes the cluster: mint, serve, a request, the loss of a server pod and of the primary,
#                               an uninstall that leaves the database, and an install that finds it again
#   chart-in-kind.sh dynamodb   ACK's dynamodb-controller makes the table, in DynamoDB Local: the same requests, and an uninstall that
#                               leaves the table. DynamoDB Local lacks two calls that the controller makes after it made a table
#                               (DescribeContributorInsights, ListTagsOfResource), so there the object never reports that it is
#                               synced, the expiry on `ttl` is not turned on, and an adoption cannot be tried
#
# It does not prove: anything in AWS (no IAM, no KMS, no Pod Identity: the root is in the software key driver, for trials only; STS is
# one fixed answer), a sign-in (the issuer is fixed answers; `just test-conformance` signs in), or several nodes (there is one).
#
# Everything it makes has a name of this run and is removed at the end: the cluster, its network, the registry, the kubeconfig (a file
# of this run; ~/.kube is not touched). CHART_TEST_SUBNET gives the network a range of its own; unset, Docker chooses.
set -euo pipefail
what="${1:-}"
case "$what" in
    postgres) : "${CNPG_VERSION:?}" "${CNPG_MANIFEST_SHA256:?}" "${CNPG_IMAGE:?}" "${CNPG_POSTGRES_IMAGE:?}" ;;
    dynamodb) : "${ACK_DYNAMODB_CHART:?}" "${ACK_DYNAMODB_IMAGE:?}" "${DYNAMODB_IMAGE:?}" ;;
    *) echo "usage: chart-in-kind.sh postgres|dynamodb" >&2; exit 2 ;;
esac
: "${KIND_NODE_IMAGE:?}" "${REGISTRY_IMAGE:?}" "${NGINX_IMAGE:?}" "${CURL_IMAGE:?}" "${KEY_SOFTWARE_IMAGE:?}"

cd "$(dirname "$0")/.."
name="session-chart-$$"
work=$(mktemp -d "${TMPDIR:-/tmp}/$name.XXXXXX")
export KUBECONFIG="$work/kubeconfig"
export KIND_EXPERIMENTAL_DOCKER_NETWORK="$name"
ns=session
began=$(date +%s)

say() { echo "chart-in-kind $what: $(($(date +%s) - began))s: $*"; }
fail() { echo "chart-in-kind $what: FAILED: $*" >&2; exit 1; }
k() { kubectl -n "$ns" "$@"; }
cleanup() {
    status=$?
    if [ "$status" -ne 0 ] && [ -s "$KUBECONFIG" ]; then
        kubectl get pods -A -o wide || true
        k get events --sort-by=.lastTimestamp 2>/dev/null | tail -25 || true
        for pod in $(k get pods -o name 2>/dev/null); do echo "== $pod"; k logs "$pod" --all-containers --tail=15 2>&1 || true; done
        [ "$what" != dynamodb ] || k get tables.dynamodb.services.k8s.aws -o yaml || true
    fi
    kind delete cluster --name "$name" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
    # On a busy machine Docker gives up on the first try to stop a node, and then so does kind.
    for _ in 1 2 3; do
        docker rm -f -v "$name-registry" "$name-control-plane" >/dev/null 2>&1 || true
        [ -n "$(docker ps -aq --filter "name=^$name-")" ] || break
        sleep 5
    done
    [ -z "$(docker ps -aq --filter "name=^$name-")" ] || echo "chart-in-kind $what: containers named $name-... are left, remove them by hand" >&2
    [ -z "${ecr_cache:-}" ] || docker network disconnect "$name" "$ecr_cache" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

# --- The cluster, and beside it a registry with the image of this tree: the chart takes an image by digest alone.
docker network create ${CHART_TEST_SUBNET:+--subnet "$CHART_TEST_SUBNET"} "$name" >/dev/null
docker run -d --name "$name-registry" --network "$name" --network-alias session-registry -p 127.0.0.1::5000 "$REGISTRY_IMAGE" >/dev/null
port=$(docker port "$name-registry" 5000/tcp | head -1 | awk -F: '{print $NF}')
registry() { curl -sf -m 2 -o /dev/null "http://127.0.0.1:$port/v2/"; }
for _ in $(seq 1 20); do registry && break; sleep 0.5; done
registry || fail "this machine does not reach the new Docker network: a VPN may route its addresses. Name a free range, e.g. CHART_TEST_SUBNET=10.213.0.0/24"
KO_DOCKER_REPO="127.0.0.1:$port/session" ko build --bare --sbom=none --platform "linux/$(go env GOARCH)" ./cmd/session >"$work/image" 2>"$work/ko.log" &
build=$!
# etcd does not wait for the disk: nothing here has to survive a crash of the machine, and on a busy disk the API server would stop answering.
cat >"$work/kind.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    kubeadmConfigPatches:
      - |
        kind: ClusterConfiguration
        etcd:
          local:
            extraArgs:
              - name: unsafe-no-fsync
                value: "true"
EOF
kind create cluster --config "$work/kind.yaml" --name "$name" --image "$KIND_NODE_IMAGE" --kubeconfig "$KUBECONFIG" --wait 120s >"$work/kind.log" 2>&1 || { cat "$work/kind.log"; fail "kind"; }
docker exec -i "$name-control-plane" sh -ec 'mkdir -p /etc/containerd/certs.d/session-registry:5000; cat >/etc/containerd/certs.d/session-registry:5000/hosts.toml' <<'EOF'
[host."http://session-registry:5000"]
EOF
# In CI a registry keeps what is pulled from public.ecr.aws (hack/public-ecr-cache.sh; PUBLIC_ECR is its address on the loopback). The
# node asks it first, for the same digest, and public.ecr.aws when it does not answer. The test needs none: without it, all comes from
# public.ecr.aws.
# keep_ecr_cache: forget the registry when it does not answer.
keep_ecr_cache() {
    [ -n "${PUBLIC_ECR:-}" ] || return 0
    if ! curl -sf -m 5 -o /dev/null "http://$PUBLIC_ECR/v2/"; then
        say "WARNING: no registry answers at PUBLIC_ECR, $PUBLIC_ECR: pulling from public.ecr.aws"
        unset PUBLIC_ECR
    fi
}
keep_ecr_cache
if [ -n "${PUBLIC_ECR:-}" ]; then
    ecr_cache=$(docker ps -q --filter "publish=${PUBLIC_ECR##*:}")
    if [ -z "$ecr_cache" ] || ! docker network connect --alias public-ecr-cache "$name" "$ecr_cache"; then
        say "WARNING: the node does not reach the registry at PUBLIC_ECR, $PUBLIC_ECR: pulling from public.ecr.aws"
        unset PUBLIC_ECR
    fi
fi
if [ -n "${PUBLIC_ECR:-}" ]; then
    docker exec -i "$name-control-plane" sh -ec 'mkdir -p /etc/containerd/certs.d/public.ecr.aws; cat >/etc/containerd/certs.d/public.ecr.aws/hosts.toml' <<'EOF'
server = "https://public.ecr.aws"
[host."http://public-ecr-cache:5000"]
capabilities = ["pull", "resolve"]
EOF
fi
wait "$build" || { cat "$work/ko.log"; fail "the image does not build"; }
digest=$(sed 's/.*@//' "$work/image")
say "a cluster of $(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}'), and the image of this tree, $digest"

# --- What stands beside session: an issuer over TLS that only has its discovery document and its pushed authorization requests, a
# client that is allowed to ask session (the proxy's place), and the test-only root of docs/install.md.
kubectl create namespace "$ns" >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=issuer.session.svc -addext subjectAltName=DNS:issuer.session.svc \
    -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
k create secret tls issuer --cert="$work/tls.crt" --key="$work/tls.key" >/dev/null
k create configmap issuer-ca --from-file=ca.crt="$work/tls.crt" >/dev/null
cat >"$work/issuer.conf" <<'EOF'
server {
  listen 8443 ssl;
  ssl_certificate /tls/tls.crt;
  ssl_certificate_key /tls/tls.key;
  default_type application/json;
  location = /.well-known/openid-configuration {
    return 200 '{"issuer":"https://issuer.session.svc","authorization_endpoint":"https://issuer.session.svc/authorize","token_endpoint":"https://issuer.session.svc/token","pushed_authorization_request_endpoint":"https://issuer.session.svc/par","jwks_uri":"https://issuer.session.svc/jwks","response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["ES256"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["private_key_jwt"]}';
  }
  location = /par { return 201 '{"request_uri":"urn:ietf:params:oauth:request_uri:chart","expires_in":60}'; }
  location = /jwks { return 200 '{"keys":[]}'; }
}
# AWS STS, for the start of ACK's controller: who am I?
server {
  listen 8080;
  default_type text/xml;
  location / { return 200 '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::000000000000:user/local</Arn><UserId>local</UserId><Account>000000000000</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>0</RequestId></ResponseMetadata></GetCallerIdentityResponse>'; }
}
EOF
k create configmap issuer --from-file=default.conf="$work/issuer.conf" >/dev/null
for side in serve mint; do
    go run ./cmd/session purposes --site docs --root-for "$side" >"$work/purposes-$side.json" 2>/dev/null
    k create configmap "purposes-$side" --from-file=purposes.json="$work/purposes-$side.json" >/dev/null
done
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: issuer, labels: {app: issuer}}
spec:
  containers:
    - name: nginx
      image: $NGINX_IMAGE
      volumeMounts: [{name: conf, mountPath: /etc/nginx/conf.d}, {name: tls, mountPath: /tls}]
  volumes: [{name: conf, configMap: {name: issuer}}, {name: tls, secret: {secretName: issuer}}]
---
apiVersion: v1
kind: Service
metadata: {name: issuer}
spec: {selector: {app: issuer}, ports: [{name: https, port: 443, targetPort: 8443}, {name: sts, port: 80, targetPort: 8080}]}
---
apiVersion: v1
kind: Pod
metadata: {name: proxy, labels: {app: proxy}}
spec: {containers: [{name: curl, image: "$CURL_IMAGE", command: [sleep, infinity]}], terminationGracePeriodSeconds: 0}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: session-keys}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 64Mi}}}
---
apiVersion: batch/v1
kind: Job
metadata: {name: session-root}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      securityContext: {runAsUser: 65532, runAsGroup: 65532}
      initContainers:
        - name: root
          image: $KEY_SOFTWARE_IMAGE
          args: [root-version, --state-dir, /var/lib/atoom-keys/mint, --purposes, /etc/atoom/purposes.json, --purpose, root-docs]
          volumeMounts: [{name: keys, mountPath: /var/lib/atoom-keys}, {name: purposes, mountPath: /etc/atoom}]
      containers:
        - name: copy
          image: $NGINX_IMAGE
          command: [sh, -ec, "umask 077; mkdir -p /keys/serve; cp /keys/mint/root-docs.root /keys/serve/"]
          volumeMounts: [{name: keys, mountPath: /keys}]
      volumes:
        - {name: keys, persistentVolumeClaim: {claimName: session-keys}}
        - {name: purposes, configMap: {name: purposes-mint}}
EOF

# The values of the chart session that do not depend on the store. The ones that do come from session-infra's own notes.
cat >"$work/session.yaml" <<EOF
images: {session: {registry: "session-registry:5000", repository: session, digest: "$digest"}}
checks: {http: true}
keys:
  rootInstallation: lab/session
  wrapping: socket
  root: {driver: socket}
  socket:
    serveSidecar:
      image: $KEY_SOFTWARE_IMAGE
      args: [serve, --lab-root, --socket, /run/session/key/key.sock, --state-dir, /var/lib/atoom-keys/serve, --purposes, /etc/atoom/purposes.json]
      volumeMounts: [{name: keys, mountPath: /var/lib/atoom-keys}, {name: purposes-serve, mountPath: /etc/atoom}]
    mintSidecar:
      image: $KEY_SOFTWARE_IMAGE
      args: [serve, --lab-root, --socket, /run/session/key/key.sock, --state-dir, /var/lib/atoom-keys/mint, --purposes, /etc/atoom/purposes.json]
      volumeMounts: [{name: keys, mountPath: /var/lib/atoom-keys}, {name: purposes-mint, mountPath: /etc/atoom}]
audit: {transport: stdout}
networkPolicy: {proxyFrom: [{podSelector: {matchLabels: {app: proxy}}}]}
mint: {extraVolumes: [{name: purposes-mint, configMap: {name: purposes-mint}}]}
extraVolumes:
  - {name: keys, persistentVolumeClaim: {claimName: session-keys}}
  - {name: purposes-serve, configMap: {name: purposes-serve}}
  - {name: issuer-ca, configMap: {name: issuer-ca}}
extraVolumeMounts: [{name: issuer-ca, mountPath: /etc/issuer-ca, readOnly: true}]
extraEnv: [{name: SSL_CERT_FILE, value: /etc/issuer-ca/ca.crt}]
config:
  documents:
    site: |
      site: docs
      host: docs.example.com
      issuers:
        - id: corp
          label: Example Corp
          issuer: https://issuer.session.svc
          client: {id: session-docs, auth: private_key_jwt}
          scopes: [openid]
      session: {idle: 30m, max: 8h}
      routes:
        - {match: {prefix: /}, mode: session}
EOF

# install_infra [helm arguments]: session-infra, and the values its notes give for session, in $work/notes.yaml.
install_infra() {
    helm upgrade --install session-infra charts/session-infra -n "$ns" "$@" >"$work/infra.log" 2>&1 || { cat "$work/infra.log"; fail "session-infra does not install"; }
    helm get notes session-infra -n "$ns" | sed -n '/^# session values: begin/,/^# session values: end/p' >"$work/notes.yaml"
    [ -s "$work/notes.yaml" ] || fail "session-infra's notes have no values for session"
}
install_session() {
    helm upgrade --install session charts/session -n "$ns" --values "$work/session.yaml" --values "$work/notes.yaml" "$@" >"$work/session.log" 2>&1 ||
        { cat "$work/session.log"; fail "session does not install"; }
    k rollout status deployment/session --timeout=180s >/dev/null || fail "session is not ready"
}
client() { k exec proxy -- curl -s -m 8 -H 'Host: docs.example.com' -H 'Sec-Fetch-Mode: navigate' -H 'Accept: text/html' "$@"; }
# asks once: a request without a session is sent to sign in, and the sign-in goes to the issuer, which session writes to the store for.
asks() {
    local headers login keys
    headers=$(client -D - -o /dev/null http://session:9002/check/page) || return 1
    login=$(grep -i '^location: */_session/' <<<"$headers" | tr -d '\r' | awk '{print $2}')
    [ -n "$login" ] || return 1
    # No `| grep -q` on a client: grep leaves at the first match, and with pipefail the client's broken pipe would be the answer.
    headers=$(client -D - -o /dev/null "http://session:8080$login") || return 1
    grep -qi '^location: https://issuer.session.svc/authorize' <<<"$headers" || return 1
    keys=$(client http://session:8080/_session/jwks) || return 1
    [[ $keys == *'"kid"'* ]]
}
asked() { # SECONDS WHEN
    local until=$(($(date +%s) + $1))
    until asks; do
        [ "$(date +%s)" -lt "$until" ] || { client -i http://session:9002/check/page; fail "$2: a request without a session does not lead to the issuer"; }
        sleep 1
    done
}
# mint NAME WANT: one more run of the CronJob, and the word its lines start with.
mint() {
    k create job --from=cronjob/session-mint "$1" >/dev/null
    k wait --for=condition=complete --timeout=90s "job/$1" >/dev/null || { k logs "job/$1" -c mint; fail "$1 does not complete"; }
    k logs "job/$1" -c mint >"$work/$1.log"
    grep -q "^$2 site=docs" "$work/$1.log" || { cat "$work/$1.log"; fail "$1 did not say: $2"; }
}
kids() { client http://session:8080/_session/jwks | grep -o '"kid":"[^"]*"' | sort; }

if [ "$what" = postgres ]; then
    curl -sSfL --retry 3 -o "$work/cnpg.yaml" "https://github.com/cloudnative-pg/cloudnative-pg/releases/download/v$CNPG_VERSION/cnpg-$CNPG_VERSION.yaml"
    echo "$CNPG_MANIFEST_SHA256  $work/cnpg.yaml" | sha256sum -c --quiet || fail "the operator's manifest is not the pinned one"
    sed -i "s#ghcr.io/cloudnative-pg/cloudnative-pg:$CNPG_VERSION#$CNPG_IMAGE#" "$work/cnpg.yaml"
    kubectl apply --server-side -f "$work/cnpg.yaml" >/dev/null
    kubectl -n cnpg-system rollout status deployment/cnpg-controller-manager --timeout=120s >/dev/null || fail "the operator is not ready"
    say "the CloudNativePG operator $CNPG_VERSION runs"

    infra=(--set "store.type=postgres,store.postgres.imageName=$CNPG_POSTGRES_IMAGE,store.postgres.storage.size=1Gi")
    # The operator's webhook answers a moment after its Deployment is ready.
    for _ in $(seq 1 30); do
        helm upgrade --install session-infra charts/session-infra -n "$ns" "${infra[@]}" >/dev/null 2>&1 && break
        sleep 1
    done
    install_infra "${infra[@]}"
    db=cluster.postgresql.cnpg.io/session-infra-db
    k wait --for=condition=Ready --timeout=420s "$db" >/dev/null || fail "the PostgreSQL cluster is not ready"
    say "PostgreSQL is ready: $(k get "$db" -o jsonpath='{.status.readyInstances}') instances"

    # verify-full, as docs/install.md has it: the operator's string names no sslmode, and libpq's variables fill what a string leaves out.
    cat >"$work/tls.yaml" <<'EOF'
extraEnv:
  - {name: SSL_CERT_FILE, value: /etc/issuer-ca/ca.crt}
  - {name: PGSSLMODE, value: verify-full}
  - {name: PGSSLROOTCERT, value: /etc/postgres-ca/ca.crt}
extraVolumeMounts:
  - {name: issuer-ca, mountPath: /etc/issuer-ca, readOnly: true}
  - {name: postgres-ca, mountPath: /etc/postgres-ca, readOnly: true}
extraVolumes:
  - {name: keys, persistentVolumeClaim: {claimName: session-keys}}
  - {name: purposes-serve, configMap: {name: purposes-serve}}
  - {name: issuer-ca, configMap: {name: issuer-ca}}
  - {name: postgres-ca, secret: {secretName: session-infra-db-ca, items: [{key: ca.crt, path: ca.crt}]}}
EOF
    session=(--values "$work/tls.yaml")
else
    k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: dynamodb, labels: {app: dynamodb}}
spec: {containers: [{name: dynamodb, image: "$DYNAMODB_IMAGE", args: [-jar, DynamoDBLocal.jar, -sharedDb, -inMemory]}]}
---
apiVersion: v1
kind: Service
metadata: {name: dynamodb}
spec: {selector: {app: dynamodb}, ports: [{port: 8000}]}
---
apiVersion: v1
kind: Secret
metadata: {name: aws-local}
stringData: {credentials: "[default]\naws_access_key_id = local\naws_secret_access_key = local\n"}
EOF
    k wait --for=condition=Ready --timeout=180s pod/dynamodb pod/issuer >/dev/null || fail "DynamoDB Local and the fixed STS answer"
    keep_ecr_cache
    helm install ack-dynamodb "${ACK_DYNAMODB_CHART/public.ecr.aws/${PUBLIC_ECR:-public.ecr.aws}}" ${PUBLIC_ECR:+--plain-http} -n "$ns" --wait --timeout 3m \
        --set "image.tag=${ACK_DYNAMODB_IMAGE#*:}" --set aws.region=eu-west-1 --set aws.credentials.secretName=aws-local \
        --set aws.endpoint_url="http://dynamodb.$ns:8000" --set aws.identity_endpoint_url="http://issuer.$ns" \
        --set aws.allow_unsafe_aws_endpoint_urls=true >"$work/ack.log" 2>&1 || { cat "$work/ack.log"; fail "ACK's controller"; }
    say "ACK's dynamodb-controller runs, with DynamoDB Local for AWS"

    # aws ACTION BODY: one call to DynamoDB Local, which checks no signature.
    aws_local() {
        k exec proxy -- curl -s -m 8 -H 'Content-Type: application/x-amz-json-1.0' -H "X-Amz-Target: DynamoDB_20120810.$1" \
            -H 'Authorization: AWS4-HMAC-SHA256 Credential=local/20260101/eu-west-1/dynamodb/aws4_request, SignedHeaders=host, Signature=0' -d "$2" http://dynamodb:8000/
    }
    infra=(--set store.type=dynamodb,store.dynamodb.create=true,store.dynamodb.table=session,aws.region=eu-west-1,aws.tags.environment=devel)
    table=table.dynamodb.services.k8s.aws/session-infra
    install_infra "${infra[@]}"
    k wait --for=jsonpath='{.status.tableStatus}'=ACTIVE --timeout=90s "$table" >/dev/null || fail "ACK does not make the table"
    aws_local DescribeTable '{"TableName":"session"}' >"$work/table.json"
    jq -e '.Table | .TableStatus == "ACTIVE" and .DeletionProtectionEnabled and .BillingModeSummary.BillingMode == "PAY_PER_REQUEST"
        and ([.KeySchema[] | .AttributeName + .KeyType] == ["pkHASH", "skRANGE"]) and ([.AttributeDefinitions[].AttributeType] == ["B", "B"])' "$work/table.json" >/dev/null ||
        { cat "$work/table.json"; fail "the table is not as the chart says"; }
    say "ACK made the table: two binary keys, pay per request, deletion protection (not checked: the expiry, see the top of this file)"

    cat >"$work/dynamodb.yaml" <<EOF
store: {dynamodb: {endpoint: "http://dynamodb.$ns:8000"}}
extraEnv:
  - {name: SSL_CERT_FILE, value: /etc/issuer-ca/ca.crt}
  - {name: AWS_REGION, value: eu-west-1}
  - {name: AWS_ACCESS_KEY_ID, value: local}
  - {name: AWS_SECRET_ACCESS_KEY, value: local}
EOF
    session=(--values "$work/dynamodb.yaml")
fi

k wait --for=condition=complete --timeout=120s job/session-root >/dev/null || fail "the test-only root"
k wait --for=condition=Ready --timeout=120s pod/proxy pod/issuer >/dev/null || fail "the issuer and the client"

# --- session, on the store and with the values that the notes gave.
install_session "${session[@]}"
asked 30 "after the install"
mint mint-again "nothing to mint"
kids >"$work/kids"
say "session is ready: a request without a session leads to the issuer; a second mint makes nothing"

k delete "$(k get pods -l app.kubernetes.io/component=server -o name | head -1)" --wait=false >/dev/null
asked 5 "while one server pod is replaced"
k rollout status deployment/session --timeout=120s >/dev/null || fail "the lost server pod is not replaced"
say "a server pod was deleted: the other one answered, and it was replaced"

if [ "$what" = postgres ]; then
    primary() { k get "$db" -o jsonpath='{.status.currentPrimary}'; }
    sql() { k exec "$(primary)" -c postgres -- psql -U postgres -tAc "$1" 2>/dev/null; }
    # The server sees that a connection is encrypted, not that the client checked it: a mint with a wrong CA must refuse the server, and
    # PostgreSQL logs the alert that says why.
    k create job --from=cronjob/session-mint wrong-ca --dry-run=client -o json |
        jq '(.spec.template.spec.containers[] | select(.name == "mint") | .env[] | select(.name == "PGSSLROOTCERT") | .value) = "/etc/issuer-ca/ca.crt" | .spec.backoffLimit = 0' |
        k create -f - >/dev/null
    for _ in $(seq 1 120); do
        db_log=$(k logs "$(primary)" -c postgres --tail=500 2>/dev/null) || true
        [[ $db_log != *"alert bad certificate"* ]] || break
        sleep 1
    done
    [[ $db_log == *"alert bad certificate"* ]] || fail "a mint with a wrong CA did not refuse the server: that is not verify-full"
    k delete job wrong-ca >/dev/null
    say "a server of another CA is refused"
    [ "$(sql "select distinct s.ssl from pg_stat_ssl s join pg_stat_activity a using (pid) where a.usename = 'session'")" = t ] || fail "session's connections are not all encrypted"
    [ "$(sql "show synchronous_standby_names" | grep -c '^ANY 1')" = 1 ] || fail "a write does not wait for a replica: $(sql 'show synchronous_standby_names')"
    say "every connection is encrypted, and a write waits for a replica"

    before=$(primary)
    k delete pod "$before" --grace-period=0 --force >/dev/null 2>&1
    lost=$(date +%s)
    for _ in $(seq 1 120); do [ "$(primary)" != "$before" ] && break; sleep 1; done
    [ "$(primary)" != "$before" ] || fail "no replica took over"
    asked 60 "after the primary was lost"
    say "the primary was deleted: $(primary) took over, and session answered again after $(($(date +%s) - lost))s"
    k wait --for=condition=Ready --timeout=120s "$db" >/dev/null || fail "the PostgreSQL cluster does not get whole again"
    mint mint-after "nothing to mint"
    [ "$(kids)" = "$(cat "$work/kids")" ] || fail "the signing pairs are not the same after the failover"
    say "the signing pairs are still there: mint makes nothing"
fi

# --- Uninstall both. What holds data stays, and a new install finds it.
helm uninstall session -n "$ns" --wait >/dev/null
helm uninstall session-infra -n "$ns" --wait >/dev/null
if [ "$what" = postgres ]; then
    k wait --for=condition=Ready --timeout=30s "$db" >/dev/null || fail "the PostgreSQL cluster did not outlive helm uninstall"
    say "both charts are uninstalled: the PostgreSQL cluster still runs"
    install_infra "${infra[@]}"
else
    k get "$table" >/dev/null || fail "the Table did not outlive helm uninstall"
    k delete "$table" --timeout=60s >/dev/null || fail "the Table object cannot be deleted"
    aws_local DescribeTable '{"TableName":"session"}' | jq -e '.Table.TableStatus == "ACTIVE"' >/dev/null || fail "the table in DynamoDB did not outlive its object"
    say "both charts are uninstalled and the Table object is deleted by hand: the table in DynamoDB is still there"
fi
install_session "${session[@]}"
asked 30 "after the second install"
[ "$(kids)" = "$(cat "$work/kids")" ] || fail "the second install does not have the pairs of the first"
say "installed again over what was left: the same signing pairs"
say "passed"
