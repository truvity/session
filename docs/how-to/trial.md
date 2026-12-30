# Try session without a cloud key

Three ways to see session work. **All three are for development only.** For real use, see [Install session on Kubernetes](../install.md).

| Way | You need | What you get |
| --- | --- | --- |
| [The sign-in stack](#the-sign-in-stack) | Docker | A test run of everything, removed at the end |
| [A developer's local run](#a-developers-local-run) | The `session` program and an issuer | session on your computer, with your issuer |
| [A trial in a cluster](#a-trial-with-the-software-key-driver) | A cluster of one node, an issuer, a gateway | session from the chart, with a key in a file |

## The sign-in stack

One command starts Keycloak, session, DynamoDB Local, a KMS emulator, Envoy and a demo page in containers. It signs a test person in, runs the checks and removes it all. You need Docker (Engine 25 or later, Compose v2) and the tools of [devbox.json](../../devbox.json). From the root of the repository:

```sh
just test-stack
```

Result: the checks pass and the command exits 0. What runs, and how a product adds itself: [examples/stack](../../examples/stack/README.md).

## A developer's local run

`session serve --memory-store-loses-everything` needs no database and no `session mint`. It keeps everything in memory, makes its signing pairs itself, and **loses every session and key when it stops**.

### Before you start

- A directory for `--config-dir` with the site file as `site.jws` (plain YAML, nothing is signed), and its policy document if it names one. The issuer of the site file has to answer at the start.
- A directory for `--key-dir`, mode 0700 (the start makes it when its parent exists).
- A [client at the issuer](../install.md#register-the-client-at-the-issuer).

It starts only when nothing shows a real installation:

- `--config-dir` and `--audit-stdout`.
- A root that is the [lab root](../decisions/0065-the-lab-root-on-a-developers-local-run.md) (`--root-key lab`), or on a KMS emulator (`--root-key awskms` with `--kms-endpoint` on the loopback).
- Every listener on a loopback address: `--listen`, `--check-grpc`, `--check-http`, `--check-nginx` and `--admin`. Use a literal address, such as `127.0.0.1` or `[::1]`: a name, `localhost` included, is refused ([decision 0064](../decisions/0064-postgresql-and-a-memory-store-in-the-process.md)). `--listen` and `--check-grpc` listen on every address by default, so give both.
- No Lambda, Kubernetes or ECS variable in the environment (`AWS_LAMBDA_FUNCTION_NAME`, `AWS_LAMBDA_RUNTIME_API`, `KUBERNETES_SERVICE_HOST`, `AWS_EXECUTION_ENV`, `ECS_CONTAINER_METADATA_URI`, `ECS_CONTAINER_METADATA_URI_V4`).

The process is hardened as in a real installation: it locks its memory.

### Run it with the lab root

```sh
session serve --memory-store-loses-everything --config-dir ./config --key-dir ./lab-keys \
  --root-installation local/session --root-key lab \
  --audit-stdout --listen 127.0.0.1:8080 --check-grpc 127.0.0.1:9001
```

The lab root is a key in a file of `--key-dir`, which `serve` makes when there is none. **It is not for real use:** nothing protects the file but its mode.

- Give it **a directory of its own**, never one with a real installation's keys. The start refuses, and writes nothing, unless the directory is absent, empty, or holds this installation's lab root and no file of another run.
- A copy of the directory holds the root and the other keys there. The signing pairs are only in memory, so the copy alone does not sign identity headers. An anchor key in it (`--anchor-client-assertion`) does sign client assertions, while the issuer holds its public key.

### Run it with a KMS emulator

This runs what a real installation runs against AWS KMS. You need:

- An emulator on the loopback with a symmetric key under the alias `alias/session/NAME/root`, `NAME` being `--installation`, or the site's name without it. The [stack's](../../examples/stack/README.md) emulator takes the key and alias from a [seed file](../../examples/stack/config/kms-seed.yaml). Or name your alias with `--root-key awskms:alias/...`.
- A region and credentials for the KMS client, any values for an emulator.

```sh
export AWS_REGION=eu-west-1 AWS_ACCESS_KEY_ID=local AWS_SECRET_ACCESS_KEY=local
session serve --memory-store-loses-everything --config-dir ./config --key-dir ./keys \
  --root-installation local/session --root-key awskms --kms-endpoint http://127.0.0.1:4599 \
  --audit-stdout --listen 127.0.0.1:8080 --check-grpc 127.0.0.1:9001
```

A `--key-dir` that was used with the lab root holds its file, and a start with another root refuses it: use another directory.

## A trial with the software key driver

The software key driver with `--lab-root` keeps the root in a plain file: **whoever can read the volume has the root.** Do not use it for a real installation.

The files are [examples/kubernetes/trial](../../examples/kubernetes/README.md#the-trial): one site, `docs`, in the namespace `session`, with a release named `session` and one PostgreSQL pod that keeps nothing.

### Before you start

- A cluster of one node, Kubernetes 1.30 or newer, without swap.
- An issuer that the cluster reaches over TLS, with a [client for session](../install.md#register-the-client-at-the-issuer).
- A gateway that serves the site's host over TLS and [asks session](../proxies.md). The values let the namespace `gateway` in.
- The repository at the tag of the release that you install. Change the host and the issuer in `values.yaml`.

The audit records are lines in the server's log.

### Steps

Run these in `examples/kubernetes/trial`.

1. Fill in the image of the key driver (`atoom_key_software_image` in the [Justfile](../../Justfile)):

    ```sh
    sed -i "s#image: KEY_DRIVER_IMAGE#image: $(sed -n 's/^atoom_key_software_image := "\(.*\)"$/\1/p' ../../../Justfile)#" root.yaml values.yaml
    ```

2. Make the namespace, and write the purposes of each driver. With several sites or an `--installation`, give `purposes` the same flags as `serve`; the root is then `root-<installation>`, not `root-<site>`.

    ```sh
    kubectl create namespace session
    for side in serve mint; do
      docker run --rm ghcr.io/truvity/session:X.Y.Z purposes --site docs --root-for $side > purposes.json
      kubectl -n session create configmap purposes-$side --from-file=purposes.json
    done
    ```

3. Make the root, once. The Job makes it in the directory of `mint`'s driver and copies it to that of `serve`'s driver. The claim must be writable by uid 65532 and not setgid.

    ```sh
    kubectl -n session apply -f root.yaml
    kubectl -n session wait --for=condition=complete --timeout=3m job/session-root
    ```

4. Start the database:

    ```sh
    password=$(openssl rand -hex 16)
    kubectl -n session create secret generic session-postgres --from-literal=password="$password" \
      --from-literal=dsn="host=postgres user=session password=$password dbname=session sslmode=disable"
    kubectl -n session apply -f postgres.yaml
    ```

5. Install session:

    ```sh
    helm upgrade --install session oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace session --values values.yaml
    ```

Then [check that it worked](../install.md#check-that-it-worked).

### If something goes wrong

| What you see | What to do |
| --- | --- |
| `mint` says `the root layer of the key port did not serve the call`, and pods restart | The root was not made. Do step 3, then [start a mint Job](../install.md#when-the-first-mint-has-failed) |
| The `mint` container only says that its socket is missing | Its key sidecar did not start: `kubectl -n session logs POD -c key` |

To start again from nothing, delete the namespace.

## A build of master

To run a build of `master` in a cluster, install the chart from the git tree and set `images.session.tag` and `images.session.digest` to that image. A chart from git carries no digest of its own.
