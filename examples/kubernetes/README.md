# Values for the chart, one directory for each shape

Which one to take: [docs/choose-installation.md](../../docs/choose-installation.md). What each value means: [values.yaml](../../charts/session/values.yaml) of the chart. Every name here is an example.

| Directory | Store | Keys |
| --- | --- | --- |
| [kms-dynamodb](kms-dynamodb/values.yaml) | DynamoDB | AWS KMS |
| [kms-postgres](kms-postgres/values.yaml) | PostgreSQL | AWS KMS |
| [trial](trial/values.yaml) | One PostgreSQL pod that keeps nothing | A file: **for development only** |

The head of each `values.yaml` lists what must exist first. The chart `session-infra` can make the store, the keys and the roles ([install.md](../../docs/install.md#kubernetes-with-the-charts-what-must-exist-first)). Its notes print the values to put in the place of the ones here: another Secret for PostgreSQL, and for its roles the names of the ServiceAccounts without the two `role-arn` annotations. Then, with X.Y.Z a [release](../../CHANGELOG.md):

```sh
helm upgrade --install session oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace session --create-namespace --values values.yaml
```

`just test-shapes` installs all three in a cluster of its own, upgrades them, empties their store and removes them. [hack/shapes-in-kind.sh](../../hack/shapes-in-kind.sh) says what it replaces and what it does not prove.

## Where the data keys lie

The examples keep the default, `wrapped`: the root and a wrapping key. A new installation on AWS KMS can choose `under-root` before its first start, one key fewer to make, pay for and grant. In the values of `kms-dynamodb` or `kms-postgres`:

```yaml
keys:
  dataKeys: under-root
  wrapping: ""          # in place of awskms: there is no wrapping key
```

Make no wrapping key, and give the server's role the rights of `under-root` on the root ([key-rotation.md](../../docs/key-rotation.md#where-the-data-keys-lie)). With the chart `session-infra`, set `session.dataKeys: under-root` there. An installation that holds data [switches with an empty store](../../docs/key-rotation.md#switching-an-installation).

## The trial

It needs no cloud account, but it does need:

- a cluster of one node, Kubernetes 1.30 or newer, without swap;
- an issuer that the cluster reaches over TLS, with [a client for session](../../docs/install.md#register-the-client-at-the-issuer);
- a gateway in the cluster that serves the site's host over TLS and asks session about each request ([Envoy](../../docs/install.md#envoy), [Envoy Gateway](../../docs/install.md#envoy-gateway) or [nginx](../../docs/install.md#nginx)). The values let the namespace `gateway` in.

The audit records are lines in the log of the server: enough for a trial, not for real use. What each step does is in [install.md](../../docs/install.md#a-trial-with-the-software-key-driver).

In the directory `trial`, first fill in the image of the key driver, which is `atoom_key_software_image` in the [Justfile](../../Justfile) of the release that you install:

```sh
sed -i "s#image: KEY_DRIVER_IMAGE#image: $(sed -n 's/^atoom_key_software_image := "\(.*\)"$/\1/p' ../../../Justfile)#" root.yaml values.yaml
```

Then:

```sh
kubectl create namespace session
for side in serve mint; do
  docker run --rm ghcr.io/truvity/session:X.Y.Z purposes --site docs --root-for $side > purposes.json
  kubectl -n session create configmap purposes-$side --from-file=purposes.json
done
kubectl -n session apply -f root.yaml
kubectl -n session wait --for=condition=complete --timeout=3m job/session-root

password=$(openssl rand -hex 16)
kubectl -n session create secret generic session-postgres --from-literal=password="$password" \
  --from-literal=dsn="host=postgres user=session password=$password dbname=session sslmode=disable"
kubectl -n session apply -f postgres.yaml
```

Last, the `helm` command above. To start again from nothing, delete the namespace.
