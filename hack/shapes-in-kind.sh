#!/usr/bin/env bash
# The installation shapes of examples/kubernetes, installed for real, one after the other, in a kind cluster of this run.
# Run it with `just test-shapes`, which gives it the pinned images; `just test-shapes trial` runs one shape.
#
# hack/chart-in-kind.sh, in CI, installs both charts with their operators and loses pods. New here: the examples' own values, a real
# sign-in, the keys on a KMS, the upgrade from the last release, and a store that is lost.
#
# For each shape: the last released chart with the example's values as they are and a small overlay (below, each says what it
# replaces), a sign-in, an upgrade to the chart and the image of this tree, the loss of the whole store and the way back, and an
# uninstall with a look at what is left. The site and the issuer keep the examples' names: the cluster's DNS sends
# docs.example.com to an Envoy (the configuration of examples/stack) and issuer.example.com to a Keycloak, over TLS with a CA of
# this run.
#
# It does not prove: anything in AWS (session's own KMS double holds both keys, DynamoDB Local is the table; no IAM, no roles, no
# region), an audit transport (the records go to stdout), several nodes (there is one), or a PostgreSQL that fails over.
# A run over midnight UTC can fail: the next day's signing pairs are minted then, and the test expects none.
#
# Everything it makes has a name of this run and is removed at the end: the cluster, its network, the registry, the kubeconfig (a
# file of this run; ~/.kube is not touched). SHAPES_KEEP=1 leaves all of it and says how to remove it. SHAPES_SUBNET gives the
# network a range of its own; unset, Docker chooses. SHAPES_LOGS=DIR keeps in DIR the cluster's logs of a run that fails.
set -euo pipefail
: "${KIND_NODE_IMAGE:?}" "${REGISTRY_IMAGE:?}" "${ENVOY_IMAGE:?}" "${CURL_IMAGE:?}" "${KEYCLOAK_IMAGE:?}" "${DYNAMODB_IMAGE:?}" "${POSTGRES_IMAGE:?}" "${KEY_SOFTWARE_IMAGE:?}"
# The release that is upgraded from, OCI reference with digest; empty when it is not compatible with this tree.
previous="${PREVIOUS_CHART-}"
shapes=("$@")
[ "${#shapes[@]}" -gt 0 ] || shapes=(kms-dynamodb kms-postgres trial)

cd "$(dirname "$0")/.."
examples=examples/kubernetes
for shape in "${shapes[@]}"; do
    [ -f "$examples/$shape/values.yaml" ] || { echo "shapes-in-kind.sh: no shape $shape in $examples" >&2; exit 2; }
done
name="session-shapes-$$"
work=$(mktemp -d "${TMPDIR:-/tmp}/$name.XXXXXX")
export KUBECONFIG="$work/kubeconfig"
export KIND_EXPERIMENTAL_DOCKER_NETWORK="$name"
ns=session
began=$(date +%s)
shape=setup
build=""   # the background build's process, and its process group, while it runs

say() { echo "shapes $shape: $(($(date +%s) - began))s: $*"; }
fail() { echo "shapes $shape: FAILED: $*" >&2; exit 1; }
k() { kubectl -n "$ns" "$@"; }
out() { kubectl -n outside "$@"; }
remove() {
    # On a busy machine Docker needs longer to stop the node than one call waits.
    for _ in 1 2 3; do kind delete cluster --name "$name" --kubeconfig "$KUBECONFIG" >"$work/delete.log" 2>&1 && break; done
    docker rm -f -v "$name-registry" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    left=$(docker ps -a --filter "name=^$name-" --format '{{.Names}}'; docker network ls --filter "name=^$name\$" --format 'the network {{.Name}}')
    if [ -n "$left" ]; then cat "$work/delete.log"; echo "shapes-in-kind.sh: not removed:" $left >&2; status=1; fi
    rm -rf "$work"
}
cleanup() {
    status=$?
    if [ -n "$build" ]; then
        kill -- "-$build" 2>/dev/null || true
        wait "$build" 2>/dev/null || true
    fi
    if [ "$status" -ne 0 ] && [ -s "$KUBECONFIG" ]; then
        kubectl get pods -A -o wide || true
        k get events --sort-by=.lastTimestamp 2>/dev/null | tail -25 || true
        for pod in $(k get pods -o name 2>/dev/null); do echo "== $pod"; k logs "$pod" --all-containers --tail=15 2>&1 || true; done
        kubectl -n gateway logs deployment/gateway --tail=10 2>&1 || true
        out logs deployment/keycloak --tail=10 2>&1 || true
    fi
    # The logs alone, not $work: it holds the run's TLS key and passwords.
    if [ "$status" -ne 0 ] && [ -n "${SHAPES_LOGS:-}" ]; then
        mkdir -p "$SHAPES_LOGS" && { cp "$work"/*.log "$SHAPES_LOGS"/ 2>/dev/null || true; }
        kind export logs "$SHAPES_LOGS/cluster" --name "$name" || true
    fi
    if [ -n "${SHAPES_KEEP:-}" ]; then
        echo "kept: KUBECONFIG=$KUBECONFIG; remove it with: kind delete cluster --name $name; docker rm -f -v $name-registry; docker network rm $name; rm -rf $work"
    else
        remove
    fi
    exit "$status"
}
trap cleanup EXIT

# --- The cluster, and beside it a registry with the images of this tree: the chart takes an image by digest alone.
docker network create ${SHAPES_SUBNET:+--subnet "$SHAPES_SUBNET"} "$name" >/dev/null
docker run -d --name "$name-registry" --network "$name" --network-alias session-registry -p 127.0.0.1::5000 "$REGISTRY_IMAGE" >/dev/null
port=$(docker port "$name-registry" 5000/tcp | head -1 | awk -F: '{print $NF}')
registry() { curl -sf -m 2 -o /dev/null "http://127.0.0.1:$port/v2/"; }
for _ in $(seq 1 20); do registry && break; sleep 0.5; done
registry || fail "this machine does not reach the new Docker network: a VPN may route its addresses. Name a free range, e.g. SHAPES_SUBNET=10.213.0.0/24"
set -m   # a process group of its own for the build, so that the cleanup stops the compilers too
{
    for image in ./cmd/session ./internal/kmstest/kms-double; do
        KO_DOCKER_REPO="127.0.0.1:$port/$(basename "$image")" ko build --bare --sbom=none --platform "linux/$(go env GOARCH)" "$image" >"$work/image-$(basename "$image")" || exit 1
    done
    CGO_ENABLED=0 go build -o "$work/signin" ./cmd/session-signin
    go run ./cmd/session purposes --site docs --root-for serve >"$work/purposes-serve.json"
    go run ./cmd/session purposes --site docs --root-for mint >"$work/purposes-mint.json"
} 2>"$work/build.log" &
build=$!
set +m
# etcd does not wait for the disk: this cluster is thrown away, and on a busy disk its writes time out.
cat >"$work/kind.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    etcd: {local: {extraArgs: [{name: unsafe-no-fsync, value: "true"}]}}
EOF
kind create cluster --name "$name" --image "$KIND_NODE_IMAGE" --config "$work/kind.yaml" --kubeconfig "$KUBECONFIG" --wait 180s >"$work/kind.log" 2>&1 || { cat "$work/kind.log"; fail "kind"; }
docker exec -i "$name-control-plane" sh -ec 'mkdir -p /etc/containerd/certs.d/session-registry:5000; cat >/etc/containerd/certs.d/session-registry:5000/hosts.toml' <<'EOF'
[host."http://session-registry:5000"]
EOF
wait "$build" || { cat "$work/build.log"; fail "this tree does not build"; }
build=""
digest() { sed 's/.*@//' "$work/image-$1"; }
say "a cluster of $(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}'), and the image of this tree, $(digest session)"

# --- What stands around session in every shape: the proxy in the namespace the examples name, and outside it an issuer, the KMS
# double and a client. One self-signed certificate is the server's of all of them, and its own CA.
kubectl create namespace gateway >/dev/null
kubectl create namespace outside >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=session-shapes \
    -addext subjectAltName=DNS:docs.example.com,DNS:issuer.example.com,DNS:postgres.outside.svc \
    -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
for where in gateway outside; do kubectl -n "$where" create secret tls tls --cert="$work/tls.crt" --key="$work/tls.key" >/dev/null; done

kubectl -n kube-system get configmap coredns -o jsonpath='{.data.Corefile}' |
    sed 's#^\( *\)ready$#&\n\1rewrite name exact docs.example.com gateway.gateway.svc.cluster.local\n\1rewrite name exact issuer.example.com keycloak.outside.svc.cluster.local#' >"$work/Corefile"
[ "$(grep -c 'rewrite name exact' "$work/Corefile")" = 2 ] || fail "the cluster's DNS configuration has another form"
kubectl -n kube-system create configmap coredns --from-file=Corefile="$work/Corefile" --dry-run=client -o yaml | kubectl apply -f - >/dev/null 2>&1
kubectl -n kube-system rollout restart deployment/coredns >/dev/null

# Envoy as the stack runs it, with the chart's Service for session.
sed 's#address: 127.0.0.1, port_value: 9001#address: session.session.svc.cluster.local, port_value: 9001#
     s#address: 127.0.0.1, port_value: 8081#address: session.session.svc.cluster.local, port_value: 8080#
     s#^    type: STATIC#    type: STRICT_DNS\n    dns_lookup_family: V4_ONLY\n    dns_refresh_rate: 1s#
     s#/tls/cert.pem#/tls/tls.crt#; s#/tls/key.pem#/tls/tls.key#' examples/stack/config/envoy.yaml >"$work/envoy.yaml"
[ "$(grep -c 'session.session.svc' "$work/envoy.yaml")" = 2 ] || fail "examples/stack/config/envoy.yaml has another form"
kubectl -n gateway create configmap envoy --from-file=envoy.yaml="$work/envoy.yaml" >/dev/null

# The stack's realm, with the names of the examples' site file.
jq '.realm = "staff" | .clients = [.clients[0] | .clientId = "session-docs" | .redirectUris = ["https://docs.example.com/_session/callback"]
    | .attributes += {"jwks.url": "https://docs.example.com/_session/jwks", "post.logout.redirect.uris": "https://docs.example.com/",
      "backchannel.logout.url": "https://docs.example.com/_session/backchannel-logout"}]' examples/stack/config/realm.json >"$work/realm.json"
out create configmap realm --from-file=realm.json="$work/realm.json" >/dev/null
cat >"$work/signin.yaml" <<'EOF'
site: https://docs.example.com
issuer: https://issuer.example.com/realms/staff
cookie: __Host-docs
api: /api/x
identities:
  user: {username: alice, password: local-password}
EOF
out create configmap signin --from-file=signin.yaml="$work/signin.yaml" --from-file=ca.crt="$work/tls.crt" >/dev/null

kubectl apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: gateway, namespace: gateway}
spec:
  selector: {matchLabels: {app: gateway}}
  template:
    metadata: {labels: {app: gateway}}
    spec:
      containers:
        - name: envoy
          image: $ENVOY_IMAGE
          command: [envoy, -c, /etc/envoy/envoy.yaml, --log-level, warn, --concurrency, "2"]
          readinessProbe: {tcpSocket: {port: 8443}}
          volumeMounts: [{name: conf, mountPath: /etc/envoy}, {name: tls, mountPath: /tls}]
      volumes: [{name: conf, configMap: {name: envoy}}, {name: tls, secret: {secretName: tls}}]
---
apiVersion: v1
kind: Service
metadata: {name: gateway, namespace: gateway}
spec: {selector: {app: gateway}, ports: [{port: 443, targetPort: 8443}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak, namespace: outside}
spec:
  selector: {matchLabels: {app: keycloak}}
  template:
    metadata: {labels: {app: keycloak}}
    spec:
      containers:
        - name: keycloak
          image: $KEYCLOAK_IMAGE
          args: [start-dev, --import-realm, --health-enabled=true, --hostname=https://issuer.example.com, --https-certificate-file=/tls/tls.crt,
                 --https-certificate-key-file=/tls/tls.key, --truststore-paths=/tls/tls.crt]
          env: [{name: JAVA_OPTS_KC_HEAP, value: "-Xms128m -Xmx512m"}]
          readinessProbe: {httpGet: {path: /realms/staff/.well-known/openid-configuration, port: 8443, scheme: HTTPS}, periodSeconds: 3}
          volumeMounts: [{name: realm, mountPath: /opt/keycloak/data/import}, {name: tls, mountPath: /tls}]
      volumes: [{name: realm, configMap: {name: realm}}, {name: tls, secret: {secretName: tls}}]
---
apiVersion: v1
kind: Service
metadata: {name: keycloak, namespace: outside}
spec: {selector: {app: keycloak}, ports: [{port: 443, targetPort: 8443}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: kms, namespace: outside}
spec:
  selector: {matchLabels: {app: kms}}
  template:
    metadata: {labels: {app: kms}}
    spec:
      containers:
        - name: kms
          image: session-registry:5000/kms-double@$(digest kms-double)
          args: [--root, alias/session/docs/root, --wrapping, alias/session/docs/wrapping]
          readinessProbe: {tcpSocket: {port: 4599}}
---
apiVersion: v1
kind: Service
metadata: {name: kms, namespace: outside}
spec: {selector: {app: kms}, ports: [{port: 4599}]}
---
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: outside}
spec:
  terminationGracePeriodSeconds: 0
  # A name of the examples as it is, first: curl gives up when the DNS of a search domain that the machine has does not answer.
  dnsConfig: {options: [{name: ndots, value: "1"}]}
  containers:
    - {name: curl, image: "$CURL_IMAGE", command: [sleep, infinity], volumeMounts: [{name: signin, mountPath: /etc/signin}]}
  volumes: [{name: signin, configMap: {name: signin}}]
EOF
kubectl -n gateway rollout status deployment/gateway --timeout=180s >/dev/null || fail "Envoy"
out wait --for=condition=Ready --timeout=120s pod/client >/dev/null || fail "the client"
out rollout status deployment/kms --timeout=60s >/dev/null || fail "the KMS double"
out rollout status deployment/keycloak --timeout=300s >/dev/null || fail "Keycloak"
out exec -i client -- sh -c 'cat >/tmp/signin && chmod +x /tmp/signin' <"$work/signin"
say "Envoy, Keycloak and the KMS double are ready"

# --- What a shape needs and its overlay: $work/overlay.yaml.
# The lists of the overlay replace the example's lists, so each repeats what it keeps. $work/values.yaml is the example itself, in the
# trial with the key driver's image filled in as examples/kubernetes/README.md says.
prepare() {
    sed "s#image: KEY_DRIVER_IMAGE#image: $KEY_SOFTWARE_IMAGE#" "$examples/$1/values.yaml" >"$work/values.yaml"
    k create configmap test-ca --from-file=ca.crt="$work/tls.crt" >/dev/null   # the private CA of this run's issuer (docs/install.md)
    case "$1" in
        kms-dynamodb)
            out apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: store}
spec:
  strategy: {type: Recreate}
  selector: {matchLabels: {app: store}}
  template:
    metadata: {labels: {app: store}}
    spec:
      containers:
        - name: dynamodb
          image: $DYNAMODB_IMAGE
          args: [-jar, DynamoDBLocal.jar, -sharedDb, -inMemory]
          readinessProbe: {tcpSocket: {port: 8000}, periodSeconds: 1}
---
apiVersion: v1
kind: Service
metadata: {name: dynamodb}
spec: {selector: {app: store}, ports: [{port: 8000}]}
EOF
            # Replaced: AWS's endpoints and credentials, the CA of the issuer, and the audit queue.
            cat >"$work/overlay.yaml" <<'EOF'
store: {dynamodb: {endpoint: "http://dynamodb.outside.svc:8000"}}
keys: {kmsEndpoint: "http://kms.outside.svc:4599"}
audit: {transport: stdout}
extraEnv:
  - {name: AWS_REGION, value: eu-example-1}
  - {name: AWS_ACCESS_KEY_ID, value: local}
  - {name: AWS_SECRET_ACCESS_KEY, value: local}
  - {name: SSL_CERT_FILE, value: /etc/test-ca/ca.crt}
extraVolumes: [{name: test-ca, configMap: {name: test-ca}}]
extraVolumeMounts: [{name: test-ca, mountPath: /etc/test-ca, readOnly: true}]
EOF
            ;;
        kms-postgres)
            password=$(openssl rand -hex 16)
            out create secret generic postgres --from-literal=password="$password" >/dev/null
            out apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: store}
spec:
  strategy: {type: Recreate}
  selector: {matchLabels: {app: store}}
  template:
    metadata: {labels: {app: store}}
    spec:
      securityContext: {fsGroup: 70}
      containers:
        - name: postgres
          image: $POSTGRES_IMAGE
          args: [-c, ssl=on, -c, ssl_cert_file=/tls/tls.crt, -c, ssl_key_file=/tls/tls.key]
          env:
            - {name: POSTGRES_USER, value: session}
            - {name: POSTGRES_PASSWORD, valueFrom: {secretKeyRef: {name: postgres, key: password}}}
          readinessProbe: {exec: {command: [pg_isready, -q, -h, 127.0.0.1, -U, session]}, periodSeconds: 1}
          volumeMounts: [{name: tls, mountPath: /tls}, {name: data, mountPath: /var/lib/postgresql/data}]
      volumes: [{name: tls, secret: {secretName: tls, defaultMode: 0640}}, {name: data, emptyDir: {}}]
---
apiVersion: v1
kind: Service
metadata: {name: postgres}
spec: {selector: {app: store}, ports: [{port: 5432}]}
EOF
            k create secret generic session-postgres \
                --from-literal=dsn="host=postgres.outside.svc user=session password=$password dbname=session sslmode=verify-full sslrootcert=/etc/postgres-ca/ca.crt" >/dev/null
            k create configmap postgres-ca --from-file=ca.crt="$work/tls.crt" >/dev/null
            # Replaced: KMS's endpoint and the credentials, the CA of the issuer, and the audit stream.
            cat >"$work/overlay.yaml" <<'EOF'
keys: {kmsEndpoint: "http://kms.outside.svc:4599"}
audit: {transport: stdout}
extraEnv:
  - {name: AWS_REGION, value: eu-example-1}
  - {name: AWS_ACCESS_KEY_ID, value: local}
  - {name: AWS_SECRET_ACCESS_KEY, value: local}
  - {name: SSL_CERT_FILE, value: /etc/test-ca/ca.crt}
extraVolumes:
  - {name: postgres-ca, configMap: {name: postgres-ca}}
  - {name: test-ca, configMap: {name: test-ca}}
extraVolumeMounts:
  - {name: postgres-ca, mountPath: /etc/postgres-ca, readOnly: true}
  - {name: test-ca, mountPath: /etc/test-ca, readOnly: true}
EOF
            ;;
        trial)
            # As examples/kubernetes/README.md says it.
            password=$(openssl rand -hex 16)
            k create configmap purposes-serve --from-file=purposes.json="$work/purposes-serve.json" >/dev/null
            k create configmap purposes-mint --from-file=purposes.json="$work/purposes-mint.json" >/dev/null
            k create secret generic session-postgres --from-literal=password="$password" \
                --from-literal=dsn="host=postgres user=session password=$password dbname=session sslmode=disable" >/dev/null
            # The two public images by the digests of the tests.
            sed "s#image: postgres:.*#image: $POSTGRES_IMAGE#" "$examples/trial/postgres.yaml" | k apply -f - >/dev/null
            sed "s#image: busybox:.*#image: $CURL_IMAGE#; s#image: KEY_DRIVER_IMAGE#image: $KEY_SOFTWARE_IMAGE#" "$examples/trial/root.yaml" | k apply -f - >/dev/null
            k wait --for=condition=complete --timeout=120s job/session-root >/dev/null || fail "the test-only root"
            # Added: the CA of the issuer. The two volumes before it are the example's.
            cat >"$work/overlay.yaml" <<'EOF'
extraEnv: [{name: SSL_CERT_FILE, value: /etc/test-ca/ca.crt}]
extraVolumes:
  - {name: keys, persistentVolumeClaim: {claimName: session-keys}}
  - {name: purposes-serve, configMap: {name: purposes-serve}}
  - {name: test-ca, configMap: {name: test-ca}}
extraVolumeMounts: [{name: test-ca, mountPath: /etc/test-ca, readOnly: true}]
EOF
            ;;
    esac
    store_ready
}
# aws_local ACTION BODY: one call to DynamoDB Local, which checks no signature.
aws_local() {
    out exec client -- curl -sS --fail-with-body -m 8 -H 'Content-Type: application/x-amz-json-1.0' -H "X-Amz-Target: DynamoDB_20120810.$1" \
        -H 'Authorization: AWS4-HMAC-SHA256 Credential=local/20000101/eu-example-1/dynamodb/aws4_request, SignedHeaders=host, Signature=0' -d "$2" http://dynamodb:8000/
}
# The store answers; and what the operator makes in it, which on DynamoDB is the table.
store_ready() {
    if [ "$shape" = trial ]; then
        k rollout status deployment/postgres --timeout=120s >/dev/null || fail "PostgreSQL"
        return
    fi
    out rollout status deployment/store --timeout=120s >/dev/null || fail "the store"
    [ "$shape" = kms-dynamodb ] || return 0
    # The port listens before the first answers come. A call that timed out may have made the table.
    for _ in $(seq 1 20); do
        aws_local DescribeTable '{"TableName":"session"}' >/dev/null 2>&1 && break
        aws_local CreateTable '{"TableName":"session","BillingMode":"PAY_PER_REQUEST","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"B"},{"AttributeName":"sk","AttributeType":"B"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"sk","KeyType":"RANGE"}]}' >/dev/null 2>&1 || sleep 1
    done
    aws_local UpdateTimeToLive '{"TableName":"session","TimeToLiveSpecification":{"AttributeName":"ttl","Enabled":true}}' >/dev/null || fail "the table"
}
# The store with everything in it is gone, and an empty one takes its place: both kinds keep their data in the pod.
empty_store() {
    if [ "$shape" = trial ]; then k delete pod -l app=postgres --wait >/dev/null; else out delete pod -l app=store --wait >/dev/null; fi
    store_ready
}

# --- Asking.
client() { out exec client -- curl -s -m 8 --cacert /etc/signin/ca.crt "$@"; }
# page [COOKIE-FILE]: the status of a browser's navigation to the site.
page() { client -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Mode: navigate' -H 'Accept: text/html' ${1:+-H "@$1"} https://docs.example.com/; }
sent_to_sign_in() {
    local to
    to=$(client -o /dev/null -w '%{redirect_url}' -H 'Sec-Fetch-Mode: navigate' -H 'Accept: text/html' ${1:+-H "@$1"} https://docs.example.com/) || return 1
    [[ $to == https://docs.example.com/_session/* ]]
}
kids() { client https://docs.example.com/_session/jwks | grep -o '"kid":"[^"]*"' | sort; }
# sign_in COOKIE-FILE: alice signs in at Keycloak; the file is a header for curl.
sign_in() {
    out exec client -- sh -ec '/tmp/signin login --config /etc/signin/signin.yaml --ca /etc/signin/ca.crt --format cookie --out "$1.raw"
        printf "Cookie: %s" "$(cat "$1.raw")" >"$1"' sh "$1" >"$work/signin.log" 2>&1
}
within() { # SECONDS WHAT COMMAND...
    local until=$(($(date +%s) + $1)) what=$2
    shift 2
    until "$@"; do
        [ "$(date +%s)" -lt "$until" ] || { cat "$work/signin.log" 2>/dev/null || true; fail "$what"; }
        sleep 1
    done
}
opens() { [ "$(page "$1")" = 200 ]; }
# mint JOB WANT: one more run of the CronJob, and the words its lines start with.
mint() {
    k create job --from=cronjob/session-mint "$1" >/dev/null
    k wait --for=condition=complete --timeout=120s "job/$1" >/dev/null || { k logs "job/$1" -c mint; fail "$1 does not complete"; }
    k logs "job/$1" -c mint >"$work/$1.log"
    grep -q "^$2 site=docs" "$work/$1.log" || { cat "$work/$1.log"; fail "$1 did not say: $2"; }
}
ready() { k rollout status deployment/session --timeout=240s >/dev/null || fail "session is not ready $1"; }
# The objects of the namespace that Kubernetes does not make by itself.
objects() {
    k get deployment,job,cronjob,pod,service,serviceaccount,networkpolicy,poddisruptionbudget,configmap,secret,persistentvolumeclaim -o name |
        grep -vE '^(serviceaccount/default|configmap/kube-root-ca.crt|pod/postgres-.*)$' | sort
}
install() { # WHAT CHART [helm arguments]
    local what=$1
    shift
    helm upgrade --install session "$@" -n "$ns" --values "$work/values.yaml" --values "$work/overlay.yaml" >"$work/helm.log" 2>&1 ||
        { cat "$work/helm.log"; fail "$what does not install"; }
    ready "after $what"
}
tree=(charts/session --set "images.session.registry=session-registry:5000,images.session.repository=session,images.session.digest=$(digest session)")

run_shape() {
    kubectl create namespace "$ns" >/dev/null
    prepare "$shape"
    objects >"$work/before"
    if [ -n "$previous" ]; then install "the released chart" "$previous"; else install "the chart" "${tree[@]}"; fi
    within 30 "a request without a session is not sent to sign in" sent_to_sign_in
    within 30 "nobody can sign in" sign_in /tmp/first
    opens /tmp/first || fail "the page does not open with the session"
    kids >"$work/kids" || true
    [ -s "$work/kids" ] || fail "the key set is empty"
    # The proxy's namespace alone reaches session. 28 is curl's timeout: the name was found, and nothing answered.
    code=0
    out exec client -- curl -s -m 4 -o /dev/null http://session.session.svc.cluster.local:8080/_session/jwks 2>/dev/null || code=$?
    [ "$code" = 28 ] || fail "a pod outside the proxy's namespace is not blocked at session's Service: curl ended with $code"
    say "installed ($(k get deployment session -o jsonpath='{.metadata.labels.app\.kubernetes\.io/version}')): signed in, the page opens"

    if [ -n "$previous" ]; then
        install "the chart of this tree" "${tree[@]}"
        within 15 "the session did not outlive the upgrade" opens /tmp/first
        [ "$(kids)" = "$(cat "$work/kids")" ] || fail "the signing pairs changed with the upgrade"
        mint mint-upgraded "nothing to mint"
        say "upgraded to this tree: the session and the signing pairs are the same"
    fi

    # The CronJob runs at minute 17 of each hour. It would mint in the empty store before mint-lost does.
    k patch cronjob session-mint -p '{"spec":{"suspend":true}}' >/dev/null
    empty_store
    say "the store is lost, the servers still run: the page with the old session answers $(page /tmp/first), without one $(page), the key set $(client -o /dev/null -w '%{http_code}' https://docs.example.com/_session/jwks)"
    # The way back of docs/choose-installation.md: stop the servers, an empty store, one mint, start the servers.
    k scale deployment/session --replicas=0 >/dev/null
    k wait --for=delete pod -l app.kubernetes.io/component=server --timeout=90s >/dev/null || fail "the servers do not stop"
    empty_store
    mint mint-lost "minted"
    k scale deployment/session --replicas=2 >/dev/null
    ready "after the store was lost"
    within 30 "a session of the lost store is not sent to sign in" sent_to_sign_in /tmp/first
    within 30 "nobody can sign in after the store was lost" sign_in /tmp/second
    opens /tmp/second || fail "the page does not open with the new session"
    kids >"$work/kids-after" || true
    [ -s "$work/kids-after" ] || fail "the key set is empty after the store was lost"
    [ -z "$(comm -12 "$work/kids-after" "$work/kids")" ] || fail "a signing pair of the lost store is back"
    # A new pod opens what the first ones wrote: the installation is whole again, not only its running processes.
    k rollout restart deployment/session >/dev/null
    ready "on a restart after the store was lost"
    within 15 "the new session did not outlive a restart" opens /tmp/second
    say "after the way back: the old session is sent to sign in, a new sign-in works and outlives a restart, every signing pair is new"

    helm uninstall session -n "$ns" --wait >/dev/null
    for _ in $(seq 1 60); do [ "$(objects)" = "$(cat "$work/before")" ] && break; sleep 1; done
    objects | diff "$work/before" - || fail "the uninstall leaves something of the chart, or takes something that is not its own"
    say "uninstalled: what is left is what was there before it: $(tr '\n' ' ' <"$work/before")"
    kubectl delete namespace "$ns" --wait >/dev/null
    out delete deployment/store service/dynamodb service/postgres secret/postgres --ignore-not-found --wait >/dev/null
}

for shape in "${shapes[@]}"; do
    from=$(date +%s)
    run_shape
    say "passed in $(($(date +%s) - from)) s"
done
shape="${shapes[*]}"
say "passed"
