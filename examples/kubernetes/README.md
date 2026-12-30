# Values for the chart, one directory for each shape

Which one to take: [docs/choose-installation.md](../../docs/choose-installation.md). What each value means: [values.yaml](../../charts/session/values.yaml) of the chart. Every name here is an example.

| Directory | Store | Keys |
| --- | --- | --- |
| [kms-dynamodb](kms-dynamodb/values.yaml) | DynamoDB | AWS KMS |
| [kms-postgres](kms-postgres/values.yaml) | PostgreSQL | AWS KMS |
| [trial](trial/values.yaml) | One PostgreSQL pod that keeps nothing | A file: **for development only** |
| [key-service](key-service/values.yaml) | PostgreSQL | The root at [a self-hosted key service](#a-key-service): **not production ready** |

The head of each `values.yaml` lists what must exist first. The chart `session-infra` can make the store, the keys and the roles ([install.md](../../docs/install.md#kubernetes-with-the-charts-what-must-exist-first)). Its notes print the values to put in the place of the ones here: another Secret for PostgreSQL, and for its roles the names of the ServiceAccounts without the two `role-arn` annotations. Then, with X.Y.Z a [release](../../CHANGELOG.md):

```sh
helm upgrade --install session oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace session --create-namespace --values values.yaml
```

`just test-shapes` installs all three in a cluster of its own, upgrades them, empties their store and removes them. [hack/shapes-in-kind.sh](../../hack/shapes-in-kind.sh) says what it replaces and what it does not prove.

## Where the data keys lie

The three examples above keep the default, `wrapped`: the root and a wrapping key (the [key service](#a-key-service) one takes `under-root`). A new installation on AWS KMS can choose `under-root` before its first start, one key fewer to make, pay for and grant. In the values of `kms-dynamodb` or `kms-postgres`:

```yaml
keys:
  dataKeys: under-root
  wrapping: ""          # in place of awskms: there is no wrapping key
```

Make no wrapping key, and give the server's role the rights of `under-root` on the root ([key-rotation.md](../../docs/key-rotation.md#where-the-data-keys-lie)). With the chart `session-infra`, set `session.dataKeys: under-root` there. An installation that holds data [switches with an empty store](../../docs/key-rotation.md#switching-an-installation).

## A key service

The root stays in a service of your own, and atoom's driver for it, the program `atoom-key-service`, runs as a sidecar beside session in the server's and in the `mint` pods. session needs no new setting: it asks the sidecar over its key socket.

**Not production ready.** It is tested against a stand-in, not against a real service and not in a cluster, nor with a released image of the driver. The example keeps the data keys [under the root](#where-the-data-keys-lie), as a second key of the service: it is for an empty store.

You need:

- a service that offers the seal contract `atoom.seal.v1alpha1` over TLS. This repository ships none. It must not need this installation, its sign-in included, in order to start;
- the image of `atoom-key-service`, of the atoom version of session (`go.mod` of the release), by digest: `sed -i "s#image: KEY_DRIVER_IMAGE#image: NAME@sha256:...#" values.yaml`;
- a way for the service to accept the projected tokens of the two ServiceAccounts, `system:serviceaccount:session:session` and `system:serviceaccount:session:session-mint`, audience `key-service`;
- these rights at the service, and no others. A scope is where the service keeps one of its keys:

| Identity | Seal purpose and scope | Rights |
| --- | --- | --- |
| the server | `session-pairs/docs` | `open` |
| the server | `session-data/docs` | `seal`, `open` |
| `mint` | `session-pairs/docs` | `seal` |

A rule of the service that limits addresses must also allow the sidecar's check at its start, `atoom.key.root.check.v1`, `<root>`. Where the server's sidecar only opens, on the pairs, it shows its right with one refused call at each start.

Then, in the directory `key-service`:

```sh
kubectl create namespace session
kubectl -n session apply -f purposes.yaml   # after the other things that the head of values.yaml lists
helm upgrade --install session oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace session --values values.yaml
```

Another site than `docs` changes the names in `--target`, in the scopes and in [purposes.yaml](key-service/purposes.yaml).

**For `wrapped` instead**, where the data keys lie under a wrapping key that the service does not hold, a file in a claim that whoever reads the claim has: in `values.yaml` set `keys.dataKeys: wrapped`, `keys.wrapping: software` and `keys.software: {existingClaim: session-wrapping-key}` (make the claim first: ReadWriteMany, writable by uid 65532 and not setgid), and take out the `--target` of `data-root-docs`; in `purposes.yaml` take out the line of `data-root-docs`. No right on `session-data/docs` is needed.

When the sidecar cannot start, because the service is away or a right is missing, session says only that the key store is not available. The reason is in the log of the sidecar (`kubectl logs POD -c key`).

**Limits of the service.** The tests measured the calls against a stand-in that allows 60 a minute for each identity. A pod's first start after a mint makes 4 calls and 10 for each site, a later start 4 and 4 for each site; with `wrapped`, 2 and 6, then 2 and 2. A start over the limit waits and succeeds: with 10 sites, about a minute for one pod, but about 2 minutes, which is as long as a start waits, for the example's 2 replicas started together (one identity); keep fewer sites in an installation, or start the replicas one after the other. A run of `mint` on an empty store makes 2 calls and 4 for each site; one that meets the limit can fail for some rings, keeps what it made, and the next run makes the rest.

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
