# Installing session in front of a site

Not sure which store, key and place to take? Start with [choose-installation.md](choose-installation.md).

For operators: what an installation needs, how each kind of proxy asks session, and what to watch at the first start and at the switch of a live route. The site file is in [design, section 10](design.md#10-site-configuration), with a full example in [examples/site.yaml](../examples/site.yaml). Apps behind session are served by [apps.md](apps.md). One machine without a cluster, with systemd and PostgreSQL: [one-machine.md](one-machine.md).

## What an installation needs

| Need | What | Where to read |
| --- | --- | --- |
| A site file, and a policy document if you want one | Served by `--config-dir DIR` or `--source-appconfig APP/ENV[/PROFILE]` | [design section 10](design.md#10-site-configuration), [policy.md](policy.md) |
| A store, exactly one | `--dynamodb-table NAME`, `--postgres-dsn-file FILE` or `--postgres-dsn-env NAME` ([PostgreSQL](#postgresql)), or `--store-socket PATH` for a store driver in its own process. For a [local run](#a-developers-local-run) only, `--memory-store-loses-everything` | [design section 9](design.md#9-built-on-atoom-ports-blocks-policy-audit) |
| Keys | The wrapping key (`--key`) and the root key that wraps the signing pairs (`--root-installation`, `--root-key`) | [key-rotation.md](key-rotation.md) |
| The signing pairs | Made by `session mint`, run by a scheduler every hour | [key-rotation.md](key-rotation.md#session-mint) |
| An audit transport | One of `--audit-socket`, `--audit-nats`, `--audit-sqs`; `--audit-stdout` for local development | [design section 9](design.md#9-built-on-atoom-ports-blocks-policy-audit) |
| A client at the issuer | Confidential, `private_key_jwt`, PKCE S256, no client secret | below |

The audit writer must have session's catalogue (`session catalogue` makes it), or it quarantines every record of session ([design, Audit](design.md#audit)).

The image runs `session serve` as a non-root user. It needs `RLIMIT_MEMLOCK` unlimited or `CAP_IPC_LOCK`, or a node without swap, because `serve` and `mint` lock their memory and do not start otherwise.

Check the site file before you deploy it: `session check --site site.yaml`.

### PostgreSQL

The connection string is a libpq connection string, keyword/value or URL, in a file (`--postgres-dsn-file`, such as a mounted Secret) or in an environment variable whose **name** you give (`--postgres-dsn-env`). It is read at the start: after a password changes, restart. The libpq variables (`PGHOST`, `PGPASSFILE` and the others) fill what the string leaves out.

- Use `sslmode=verify-full` with `sslrootcert`: without an `sslmode` the client also connects without TLS.
- `pool_max_conns` in the string sets the size of the connection pool.
- `--postgres-schema` names the schema of the tables, `atoom_store` when unset. **One schema for each installation.**
- The start makes the tables when they are absent. `session ring` and `session site erase` never make them.
- A role without the right to make them needs them made before by another role, with the SQL that atoom's `store-postgres schema --schema NAME` prints. That SQL has no grants, so add them:

    ```sql
    GRANT USAGE ON SCHEMA atoom_store TO session;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA atoom_store TO session;
    ```

- The start gives the server one minute to answer and to have its tables, and one connection 10 seconds unless the string has a `connect_timeout`.
- The server must be a primary with `fsync` on.
- session's lines name a failure by its SQLSTATE and leave the server's text out, which may name the user, the database or the host; the server's own log has it.

Give `session mint`, `session ring` and `session site erase` the same flags.

### A developer's local run

`session serve --memory-store-loses-everything` needs no database and no `session mint`: it keeps everything in its memory, makes its signing generations itself, and **loses every session and key when it stops**. It starts only when nothing shows a real installation: `--config-dir`, `--audit-stdout`, a root that is the [lab root](decisions/0065-the-lab-root-on-a-developers-local-run.md) (`--root-key lab`) or on a KMS emulator (`--root-key awskms` with `--kms-endpoint` on the loopback), every listener (`--listen`, `--check-grpc`, `--check-http`, `--check-nginx`, `--admin`) on a loopback address, and no Lambda, Kubernetes or ECS variable in the environment (`AWS_LAMBDA_FUNCTION_NAME`, `AWS_LAMBDA_RUNTIME_API`, `KUBERNETES_SERVICE_HOST`, `AWS_EXECUTION_ENV`, `ECS_CONTAINER_METADATA_URI`, `ECS_CONTAINER_METADATA_URI_V4`). An address is a literal one, such as `127.0.0.1` or `[::1]`: a name, `localhost` included, is refused ([decision 0064](decisions/0064-postgresql-and-a-memory-store-in-the-process.md)). `--listen` and `--check-grpc` listen on every address by default, so give both.

What it needs:

- A directory for `--config-dir` with the site file as `site.jws`, and its policy document if it names one. The issuer of the site file has to answer at the start.
- A directory for `--key-dir`, mode 0700 (the start makes it when its parent exists).
- A root. The simplest is the lab root, `--root-key lab`: a key in a file of `--key-dir`, which `serve` makes when there is none. It is accepted only with `--memory-store-loses-everything`. **It is not for real use:** nothing protects the file but its mode. A copy of the directory holds the root and the other keys there; the signing pairs are only in the memory of the running process, so the copy alone does not sign identity headers. An anchor key in it (`--anchor-client-assertion`) does sign client assertions, for as long as the issuer holds its public key.
- With the lab root, **a directory of its own** for `--key-dir`: never one that holds a real installation's keys. The start refuses, and writes nothing, unless the directory is absent, empty, or holds this installation's lab root and no file that is not this run's.

```
session serve --memory-store-loses-everything --config-dir ./config --key-dir ./lab-keys \
  --root-installation local/session --root-key lab \
  --audit-stdout --listen 127.0.0.1:8080 --check-grpc 127.0.0.1:9001
```

The other way is a KMS emulator, to run what a real installation runs against AWS KMS. It needs:

- An emulator on the loopback that holds a symmetric key under the alias `alias/session/NAME/root`, `NAME` being `--installation`, or the site's name without it. The emulator of [examples/stack](../examples/stack/README.md) takes the key and the alias from a seed file ([kms-seed.yaml](../examples/stack/config/kms-seed.yaml)); name the alias there, or give the one you have with `--root-key awskms:alias/...`.
- A region and credentials for the KMS client, any values for an emulator.

A `--key-dir` that was used with the lab root holds its file, and a start with another root refuses it: use another directory.

```
export AWS_REGION=eu-west-1 AWS_ACCESS_KEY_ID=local AWS_SECRET_ACCESS_KEY=local
session serve --memory-store-loses-everything --config-dir ./config --key-dir ./keys \
  --root-installation local/session --root-key awskms --kms-endpoint http://127.0.0.1:4599 \
  --audit-stdout --listen 127.0.0.1:8080 --check-grpc 127.0.0.1:9001
```

The process is hardened as in a real installation (above).

### The listeners

| Flag | Default | What listens | Who calls it |
| --- | --- | --- | --- |
| `--listen` | `:8080` | The sign-in paths under `/_session/` | Browsers, through the proxy; the issuer (back-channel logout) |
| `--check-grpc` | `:9001` | Envoy `ext_authz` over gRPC | Envoy |
| `--check-http` | off | Envoy `ext_authz` over HTTP, path prefix `/check` | Envoy |
| `--check-nginx` | off | nginx `auth_request`, paths `/auth` and `/error-page` | nginx |
| `--admin` | `127.0.0.1:9090` | `/healthz` and `/metrics` | Probes and the metrics scraper |

`--admin` listens on loopback only unless you set it. A probe or a scraper that comes from outside the pod needs `--admin :9090`. `/healthz` answers 200 while at least one site is served; with several sites, watch `session_site_up` for each. The metrics, and sending them, the log and traces to an OpenTelemetry collector: [telemetry.md](telemetry.md).

`/healthz` does not answer before the start is complete, and a start can wait up to 2 minutes for its key store ([key-rotation.md](key-rotation.md#when-the-key-store-is-not-available)). In manifests of your own, give the container a startup probe that allows at least 145 seconds, as the chart's does (every 5 seconds, 30 failures). That is enough in the ordinary case and no bound: slow reads of the policy or of the issuers come on top, and then the kubelet restarts the service, which begins its wait again. Allow more with many sites or slow issuers. A liveness probe alone would restart the service each time it waits.

Only the proxy should reach the check listeners. Only the proxy should reach the app: a caller that reaches the app directly is not checked.

### Register the client at the issuer

- Redirect URI: `https://<host>/_session/callback`.
- Post-logout redirect URI: `https://<host>/`, or what `signin.post_logout_redirect` says.
- Back-channel logout URI: `https://<host>/_session/backchannel-logout`.
- Client authentication: signed JWT, with the key set at `https://<host>/_session/jwks`. The issuer must be able to read that address. An issuer that cannot read a key set by URL needs `--anchor-client-assertion` ([key-rotation.md](key-rotation.md)).

## The first start: mint first

A new site has no signing pair until `session mint` has run once. `session serve` started before that **does not start**: it exits with an error that names the site and the purpose and says to run `session mint`. An installation of several sites does not start when any one of its served sites has no active generation.

So the order is:

1. The store, the keys and their grants.
2. Run `session mint` once, and see it exit 0 with a `minted` or `nothing to mint` line for each site and purpose.
3. Start `session serve`.
4. Keep `mint` scheduled hourly.

Start `serve` on the UTC day of the first `mint` ([key-rotation.md](key-rotation.md#moving-to-proven-wraps-and-entries) says what to do when it was later).

**An installation that holds data of an earlier release** does not upgrade on the defaults: it moves in stages, with `--wraps` and `--entries`, or `keys.wraps` and `keys.entries` of the chart ([the move](key-rotation.md#moving-to-proven-wraps-and-entries)). With the chart, stage A is a `helm upgrade` with `keys.wraps: first-form` and `keys.entries: unproven`. For stage B, suspend the CronJob and stop the service with `replicaCount: 0` in the values (a manual scale is reverted under GitOps); then upgrade with `keys.wraps: proven`, `keys.entries: unproven` and the replicas back, run one `mint` Job, and resume the CronJob.

Where the server and the minting job are applied together, the server fails and restarts until the first mint has run. With the chart you start no job by hand: it runs `mint` as a Job at install (`mint.firstRun`). Start one only when that Job failed ([When the first mint has failed](#when-the-first-mint-has-failed)). In manifests of your own, do not wait for the next hourly run: start the job by hand.

## Kubernetes with the charts: what must exist first

The chart `session` takes the names of things that exist: a store, a root key, a wrapping key (none with [`keys.dataKeys: under-root`](#data-keys-under-the-root)), and on AWS a role for each of its two ServiceAccounts. A second chart, `charts/session-infra`, can make them ([decision 0069](decisions/0069-a-chart-for-what-session-needs-around-it.md)). It is published beside the first as `oci://ghcr.io/truvity/charts/session-infra`, since v0.13.0. The two do not depend on each other.

| Switch | What it makes | The operator that must run in the cluster |
| --- | --- | --- |
| `store.type: postgres` | A PostgreSQL cluster and its Secret | [CloudNativePG](https://cloudnative-pg.io) |
| `store.type: dynamodb` with `store.dynamodb.create` | The table | [ACK](https://aws-controllers-k8s.github.io/community/), `dynamodb-controller` |
| `aws.roles.create` | The two roles and their EKS Pod Identity associations | ACK, `iam-controller` and `eks-controller`; the EKS Pod Identity agent |
| `aws.keys.create` | The two KMS keys and their aliases | ACK, `kms-controller` |

Everything is off by default, and any subset works: what this chart does not make, you name (`store.dynamodb.table`, `aws.keys.root.key`, `aws.keys.wrapping.key`), by name or ARN, a key also by its alias. **Why keep the roles and the keys outside: whoever controls this chart's ACK controller could change who may use the root key.** [charts/testdata/session-infra](../charts/testdata/session-infra) has an example of each combination, and [values.yaml](../charts/session-infra/values.yaml) says what each value is.

Install it first. Its notes print the values to add to those of `session` (`helm get notes session-infra -n session` shows them again). In the commands, replace `X.Y.Z` with a version from the [releases](https://github.com/truvity/session/releases).

### On AWS: KMS and DynamoDB

```yaml
# infra.yaml
session:
  installation: docs                      # session's `installation`, or the name of its one site
  rootInstallation: devel/example-session-internal   # session's keys.rootInstallation, character for character
store: {type: dynamodb, dynamodb: {create: true, table: session}}
aws:
  region: eu-example-1
  accountId: "000000000000"               # quoted
  clusterName: example                    # the EKS cluster
  roles: {create: true}
  keys: {create: true}
```

```sh
helm upgrade --install session-infra oci://ghcr.io/truvity/charts/session-infra --version X.Y.Z --namespace session --create-namespace --values infra.yaml
kubectl -n session wait --for=condition=ACK.ResourceSynced --timeout=10m tables.dynamodb.services.k8s.aws,keys.kms.services.k8s.aws,aliases.kms.services.k8s.aws,roles.iam.services.k8s.aws,podidentityassociations.eks.services.k8s.aws --all
helm upgrade --install session oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace session --values values.yaml
```

with this in `values.yaml`, beside the site file, the audit transport and the proxy ([below](#kubernetes-with-the-chart)):

```yaml
store: {type: dynamodb, dynamodb: {table: session}}
keys: {rootInstallation: devel/example-session-internal, wrapping: awskms, root: {driver: awskms}}
extraEnv: [{name: AWS_REGION, value: eu-example-1}]
```

These three lines are not a complete file. A complete one is [the example for DynamoDB and KMS](../examples/kubernetes/kms-dynamodb/values.yaml): put your names in it. `keys.rootInstallation` must be the same string as in `infra.yaml`. With `aws.roles.create`, leave out its `serviceAccount` and `mint` blocks, because Pod Identity gives the roles.

- **The audit queue.** With `audit.transport: sqs` and the roles of this chart, set `aws.roles.server.auditQueueArn` in `infra.yaml` to the ARN of the queue. The server's role then has `sqs:SendMessage` on it. Without that right every sign-in is answered 503.
- **Helm replaces a list, it does not join two.** When your values already have an `extraEnv` (`SSL_CERT_FILE`, or `PGSSLMODE` and `PGSSLROOTCERT` for PostgreSQL), add the `AWS_REGION` entry to that list. The notes' values as a second `--values` file would drop yours without a word, and with it `verify-full`.
- A pod gets its role when it starts: pods that were there before the associations need a `kubectl rollout restart`. A new alias can take KMS up to five minutes to honour in a policy, and until then the calls are refused.
- **The key policy.** Without `aws.keys.root.policy` a key gets KMS's default policy: the account's IAM decides, and the two roles' own policies are enough. A key with a stricter policy, made here or elsewhere, must itself allow the two roles the calls of [key-rotation.md](key-rotation.md#what-the-deployment-provides). To take a policy back, write KMS's default policy out: ACK ignores a policy that was emptied and leaves the last one in force.
- **Several installations may share a pair of keys.** The encryption context separates them on the root. Nothing separates them on the wrapping key. The chart `session` finds the wrapping key by its alias alone, so a shared one needs one more alias for each installation, `alias/session/<installation>/wrapping`. The root can be named instead: `keys.root.key`.
- **Try the roles without a key.** With `aws.keys.create: false` the roles name the root that you give. For a trial that shall reach no key, set `aws.keys.root.key` to a key ID that does not exist (`00000000-0000-0000-0000-000000000000`) and `aws.keys.wrapping.enabled: false`. IAM does not check that a key exists, and the roles then open no key. Their other rights stay, and `session` cannot work with such a root.
- An admission policy of your cluster may ask for a prefix in the names of objects, also in an association's `roleRef`. `fullnameOverride` sets the first part of the objects' names, not the names in AWS; use your name where this guide's commands say `session-infra`. Set it before the first install, because a new name makes new objects.
- The roles do not cover an anchor client assertion (`--anchor-client-assertion`) or a site file in AppConfig: add a policy with `aws.roles.server.policyArns` and `aws.roles.minter.policyArns`. **Never give one role a policy that has the other one's call on the root.**

### Data keys under the root

With `under-root` the installation needs the root only: one key fewer to make, pay for and grant ([where the data keys lie](key-rotation.md#where-the-data-keys-lie)). Say it in both charts, before the first start:

```yaml
# infra.yaml, beside the rest
session: {dataKeys: under-root}
```

```yaml
# values.yaml of session: no keys.wrapping
keys: {dataKeys: under-root, rootInstallation: devel/example-session-internal, root: {driver: awskms}}
```

`session-infra` then makes no wrapping key and asks for none, and the server's role may also make and open data keys under the root; a permissions boundary on that role, if it has one, must allow these calls too. A wrapping key that `session-infra` made stays.

An installation that holds data switches with an empty store, in this order ([the whole procedure](key-rotation.md#switching-an-installation)):

1. Upgrade both charts, still `wrapped`.
2. Stop `serve` and the authorizer, suspend `mint`, and wait for a run that is under way.
3. Upgrade `session-infra` with `under-root`, and wait until the roles are updated.
4. Empty the store.
5. Upgrade `session` with `keys.dataKeys: under-root`. An upgrade sets the replicas back, so not before the store is empty, or with `replicaCount: 0`.
6. Run `mint`, then start `serve`.

The way back is the same with `wrapped`, with `helm upgrade` and not `helm rollback`: Helm 3 cannot take the kept wrapping key back in a rollback.

### Without AWS: PostgreSQL

```yaml
# infra.yaml
store:
  type: postgres
  postgres:
    storage: {size: 5Gi, storageClass: ""}
```

```sh
helm upgrade --install session-infra oci://ghcr.io/truvity/charts/session-infra --version X.Y.Z --namespace session --create-namespace --values infra.yaml
kubectl -n session wait --for=condition=Ready --timeout=10m cluster.postgresql.cnpg.io/session-infra-db
```

and for `session`:

```yaml
store: {type: postgres, postgres: {existingSecret: session-infra-db-app, key: uri}}
```

**PostgreSQL holds the store, not the keys.** An installation without AWS still needs a root key: on AWS KMS after all, or in a key driver over a socket (`keys.root.driver: socket`), for which [no driver safe for production is tested yet](choose-installation.md#not-supported-yet). The software key driver of [the trial below](#a-trial-with-the-software-key-driver) is for trials only. To put the root at a self-hosted key service there is [an example](../examples/kubernetes/README.md#a-key-service), **not production ready**: tested against a stand-in; the `wrapped` and the `under-root` form each ran once, with one site and two replicas, against a real key service in a test cluster.

- **TLS.** The operator's connection string names no `sslmode`. The connection is then encrypted, because the operator's servers offer TLS, but session does not check who answers, and would go on in clear text with a server that offers none. For `verify-full` add the operator's CA (`ca.crt` alone: the same Secret holds the CA's private key) to `extraVolumes`, `extraVolumeMounts` and `extraEnv`, beside what is there:

    ```yaml
    extraVolumes: [{name: postgres-ca, secret: {secretName: session-infra-db-ca, items: [{key: ca.crt, path: ca.crt}]}}]
    extraVolumeMounts: [{name: postgres-ca, mountPath: /etc/postgres-ca, readOnly: true}]
    extraEnv: [{name: PGSSLMODE, value: verify-full}, {name: PGSSLROOTCERT, value: /etc/postgres-ca/ca.crt}]
    ```

    session reads the CA when it starts, and the operator renews it in the last 7 of its 90 days. **With `verify-full`, restart session twice a week** (`kubectl -n session rollout restart deployment/session`), because a weekly restart can miss those 7 days by an hour. Or give the operator a longer `EXPIRING_CHECK_THRESHOLD`, such as 30 days, and restart every week. A pod that has only the old CA cannot open a new connection once that one has ended.

- **Three instances, and a write waits for one replica** (`store.postgres.durability: required`). A sign-out that is answered and then lost in a failover would bring the session back, so only a replica that has every answered write takes over. With three instances the loss of one stops nothing. With two, writes stop until the second one is back; `preferred` goes on without it and may lose the last writes. One instance is for trials, with `durability: none`.
- Put the instances on different nodes: `store.postgres.podAntiAffinity: required`.

### What stays after an uninstall

`helm uninstall` removes the roles and their associations, and leaves everything that holds data or a key: the table, the keys, their aliases and the PostgreSQL cluster. Installing again with the same release name and namespace takes the objects back. There is no backup: when a store is lost, everybody signs in again and `session mint` makes new pairs ([stop the servers first](choose-installation.md#when-the-store-is-lost)), and a restored copy would bring back sessions that were signed out.

**Argo CD** takes Helm's `helm.sh/resource-policy: keep` as "do not delete with the application" only, and would still prune an object that is no longer rendered: after a change of `store.type`, of `clusterName` or of the release name. For the PostgreSQL cluster that means its volumes. The same objects therefore carry `argocd.argoproj.io/sync-options: Prune=false,Delete=false`. Argo CD then shows a left object as out of sync until you remove it by hand.

When an ACK object is gone all the same, its AWS resource is still there (`deletion-policy: retain`), but ACK does not take it back by itself. The next sync makes a new `Table` object, which ACK refuses until `store.dynamodb.adopt: true`. **A new `Key` object makes a new key**, and its `Alias` is refused, because the old key still has that name: turn `aws.keys.create` off and name the old keys, or adopt them as below.

To remove them by hand, for good:

| What | How |
| --- | --- |
| The PostgreSQL cluster | `kubectl -n session delete cluster.postgresql.cnpg.io/session-infra-db`: this deletes its volumes too |
| The table | Delete the `Table` object, which leaves the table in AWS (ACK's `deletion-policy: retain`). Then `aws dynamodb update-table --table-name session --no-deletion-protection-enabled` and `aws dynamodb delete-table --table-name session`. Or let ACK delete it, **with all its data**. While the chart is still installed, upgrade with `store.dynamodb.deletionProtection: false`, and wait until `aws dynamodb describe-table --table-name session --query Table.DeletionProtectionEnabled` prints `false`. Then `helm uninstall session-infra -n session`, `kubectl -n session annotate tables.dynamodb.services.k8s.aws/session-infra services.k8s.aws/deletion-policy=delete --overwrite`, and `kubectl -n session delete tables.dynamodb.services.k8s.aws/session-infra` |
| A key | Delete the `Alias` and `Key` objects, which leaves both in AWS. Then `aws kms delete-alias` and `aws kms schedule-key-deletion` (7 to 30 days). Without the root no signing pair opens; without the wrapping key no session does |

To take over what exists in AWS:

- A table: `store.dynamodb.adopt: true` with its name. ACK then changes it to what the chart says, and it must have the chart's keys: `pk` and `sk`, both binary.
- A key: name it in `aws.keys` and leave it where it is. To have ACK manage it, apply an object of your own, outside the chart, with ACK's [adoption annotations](https://aws-controllers-k8s.github.io/docs/guides/adoption/): `services.k8s.aws/adoption-policy: adopt`, `services.k8s.aws/adoption-fields: '{"keyID": "..."}'` and `services.k8s.aws/deletion-policy: retain`.

## Kubernetes with the chart

The chart is published with each [release](https://github.com/truvity/session/releases) since v0.11.0, as `oci://ghcr.io/truvity/charts/session`. It carries the digest of its image.

```sh
helm upgrade --install session oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace session --values values.yaml
```

It installs the service (two replicas), `session mint` as a CronJob every hour and as a Job at install, two ServiceAccounts (one that serves, one that makes keys), NetworkPolicies and a PodDisruptionBudget. It installs no store, database, key service, issuer or audit writer, and makes no cloud key, role or table. It makes no route and no policy of your gateway: you route `/_session/` to its Service and point the proxy's check at it.

You must say: `store.type`, `keys.rootInstallation`, `keys.wrapping` (not with [`keys.dataKeys: under-root`](#data-keys-under-the-root)), `keys.root.driver`, `audit.transport`, a source of the site file (`config.*`) and who the proxy is (`networkPolicy.proxyFrom`). [charts/testdata](../charts/testdata) holds the inputs of the chart's render tests for DynamoDB, PostgreSQL and drivers over sockets. Its driver images and arguments are placeholders that do not run; for a working set of sidecars see [the trial below](#a-trial-with-the-software-key-driver). [values.yaml](../charts/session/values.yaml) says what each value is. A misspelled value fails the install.

- The nodes need no swap: `serve` and `mint` lock their memory, and the chart adds no capability.
- Kubernetes 1.30 or newer (native sidecars, and the wait before a stop).
- The server and `mint` must have two different ServiceAccounts. `mint.extraEnv`, `mint.extraVolumes` and `mint.extraVolumeMounts` add to the minter's pods only.
- A change in a Secret or in a ConfigMap of your own does not restart the pods: `kubectl rollout restart`.
- With `keys.wrapping: software`, every replica must mount the same claim: make it `ReadWriteMany`, and prepare it before the install (writable by uid 65532, not setgid). The chart adds no step that prepares it, and refuses an `fsGroup` with it.
- After `session ring revoke`, make a new pair at once: `kubectl -n session create job --from=cronjob/session-mint mint-now`. Until then sign-in and the identity header answer 503.

A store, key or audit driver as a sidecar (`store.type: socket`, `keys.*: socket`, `audit.transport: socket`) is a container you describe, its image by digest, sharing a volume for the socket with session. The store sidecar has a default image; a key sidecar and the audit sidecar have none. You always give the arguments of the store and key drivers. The pod runs as uid 65532; a driver that runs as another user needs `--allow-uid 65532` or `--socket-gid`. **The driver's atoom version must be session's** (the version of the atoom modules in [go.mod](../go.mod)): before atoom 1.0 nothing but the key and seal contracts is promised to stay compatible.

The rqlite store driver, the default image, needs its server and namespace beside the socket:

```yaml
store:
  type: socket
  socket:
    sidecar:
      args: [serve, --socket, /run/session/store/store.sock, --rqlite-url, "http://rqlite:4001", --namespace, durable]
```

A key driver that keeps keys in files needs state that all replicas share. **The driver of `serve` and the driver of `mint` must each have a state directory of its own**, on one volume or two: a driver does not start on a directory that holds a key of a purpose it does not declare. The pod has no `fsGroup` by default: with one, volumes are setgid, which atoom 0.41.0's file key driver refuses. A claim for key files must be writable by uid 65532.

To run a build of `master`, install from the git tree and set `images.session.tag` and `images.session.digest` to that image.

### A trial with the software key driver

**Development only.** The software key driver with `--lab-root` keeps the root in a plain file: whoever can read the volume has the root. Do not use it for a real installation.

The same as files that run, with a database: [examples/kubernetes/trial](../examples/kubernetes/README.md#the-trial). The example is one site, `docs`, in the namespace `session`, with a release named `session`. The root is made by hand, before the first install: without it `mint` fails with `the root layer of the key port did not serve the call`, and the pods restart in a loop.

**1. The purposes of each driver.** `session purposes` writes them. The image runs `session`, so it can be run from there:

```sh
docker run --rm ghcr.io/truvity/session:X.Y.Z purposes --site docs --root-for serve > purposes-serve.json
docker run --rm ghcr.io/truvity/session:X.Y.Z purposes --site docs --root-for mint > purposes-mint.json
kubectl create namespace session
kubectl -n session create configmap purposes-serve --from-file=purposes.json=purposes-serve.json
kubectl -n session create configmap purposes-mint --from-file=purposes.json=purposes-mint.json
```

With several sites, or an `--installation`, give the same flags here as `serve` has; the root is then `root-<installation>`, not `root-<site>`.

**2. The volume and the root.** The root is made once, in the directory of `mint`'s driver, and copied to the directory of `serve`'s driver. Save this as `root.yaml`, put the key driver's image (`atoom_key_software_image` in the [Justfile](../Justfile)) where it says `KEY_DRIVER_IMAGE`, and apply it with `kubectl -n session apply -f root.yaml`:

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: session-keys}
spec:
  accessModes: [ReadWriteOnce]   # ReadWriteMany when the pods run on more than one node
  resources: {requests: {storage: 64Mi}}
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
          image: KEY_DRIVER_IMAGE
          args: [root-version, --state-dir, /var/lib/atoom-keys/mint, --purposes, /etc/atoom/purposes.json, --purpose, root-docs]
          volumeMounts: [{name: keys, mountPath: /var/lib/atoom-keys}, {name: purposes, mountPath: /etc/atoom}]
      containers:
        - name: copy
          image: busybox:1.37
          command: [sh, -ec, "umask 077; mkdir -p /keys/serve; cp /keys/mint/root-docs.root /keys/serve/"]
          volumeMounts: [{name: keys, mountPath: /keys}]
      volumes:
        - {name: keys, persistentVolumeClaim: {claimName: session-keys}}
        - {name: purposes, configMap: {name: purposes-mint}}
```

Wait for it (`kubectl -n session wait --for=condition=complete job/session-root`). Run it once: it is not part of an upgrade. The claim has to be writable by uid 65532 and not setgid; prepare it first when your storage class does not give that.

**3. The values.** Add them to the site file, the store and the rest of your values. `KEY_DRIVER_IMAGE` is the same image as above:

```yaml
keys:
  rootInstallation: lab/session
  wrapping: socket
  root: {driver: socket}
  socket:
    serveSidecar:
      image: KEY_DRIVER_IMAGE
      args: [serve, --lab-root, --socket, /run/session/key/key.sock, --state-dir, /var/lib/atoom-keys/serve, --purposes, /etc/atoom/purposes.json]
      volumeMounts: [{name: keys, mountPath: /var/lib/atoom-keys}, {name: purposes-serve, mountPath: /etc/atoom}]
    mintSidecar:
      image: KEY_DRIVER_IMAGE
      args: [serve, --lab-root, --socket, /run/session/key/key.sock, --state-dir, /var/lib/atoom-keys/mint, --purposes, /etc/atoom/purposes.json]
      volumeMounts: [{name: keys, mountPath: /var/lib/atoom-keys}, {name: purposes-mint, mountPath: /etc/atoom}]
audit: {transport: stdout}   # development only: it reaches no audit writer
extraVolumes:
  - {name: keys, persistentVolumeClaim: {claimName: session-keys}}
  - {name: purposes-serve, configMap: {name: purposes-serve}}
mint:
  extraVolumes:              # the mint pods only
    - {name: purposes-mint, configMap: {name: purposes-mint}}
```

A `mint` container that only says its socket is missing means its key sidecar did not start: read the sidecar's log (`kubectl logs POD -c key`).

### An issuer with a private CA

`serve` reads the issuer over TLS. For a CA of your own, mount it from a ConfigMap (here `issuer-ca`, with the key `ca.crt`) and name it in `SSL_CERT_FILE`. Add these to `extraVolumes` beside what is there:

```yaml
extraVolumes:
  - {name: issuer-ca, configMap: {name: issuer-ca}}
extraVolumeMounts: [{name: issuer-ca, mountPath: /etc/issuer-ca, readOnly: true}]
extraEnv: [{name: SSL_CERT_FILE, value: /etc/issuer-ca/ca.crt}]
```

### When the first mint has failed

The Job that runs `mint` at install is made again only when its pods' spec or the documents change. A `helm upgrade` that changes neither does not run it again. After you have fixed the cause, start one from the CronJob:

```sh
kubectl -n session create job --from=cronjob/session-mint mint-now
```

## Monitoring

`serve` has `/metrics` on its admin port, 9090. The chart can make the scrape and the alerts, as a PodMonitor and a PrometheusRule of the Prometheus Operator (`monitoring.coreos.com/v1`). Both are off by default, and the cluster must have the operator's definitions before they are turned on:

```yaml
monitoring:
  podMonitor: {enabled: true, labels: {release: prometheus}}   # the label your Prometheus selects by, when it has one
  rules: {enabled: true, labels: {release: prometheus}}
networkPolicy:
  metricsFrom: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}}]   # where your Prometheus runs
```

- With the chart's NetworkPolicy on, the scrape gets through only from `networkPolicy.metricsFrom`; the chart refuses the PodMonitor without it.
- With a scrape of your own, leave the PodMonitor off and give the label `job` of its series in `monitoring.rules.job`. The series need the label `namespace` too. Scrape at least once a minute; with the alerts on, the chart refuses a `monitoring.podMonitor.interval` of more.
- **The alert on `mint` needs kube-state-metrics**, with the label `namespace` of its series being the CronJob's. `mint` runs and ends, so nothing scrapes it. Without kube-state-metrics set `monitoring.rules.mint.enabled: false`, or the alert fires all the time, and watch the CronJob in another way. [SessionSigningPairsEnding](#sessionsigningpairsending) reads the servers and stays on, but it comes later.
- **Of the failed sign-ins, the alerts see those of a call to the issuer only** (`outcome="issuer"`, which includes a client assertion that session cannot sign), when none succeeds ([SessionSignInFailing](#sessionsigninfailing)). `session_signins_total` counts all of them by outcome and reason ([telemetry.md](telemetry.md#metrics)), and the log of `serve` has a line `sign-in path refused` with the step and the reason. A sign-in from outside, on a schedule, is the check that sees them all (`session-signin check`).
- **Two kinds of 503 are not in `session_checks_total`.** The requests over a site's `siteMaxInflight` are answered `site_busy` ([SessionSiteBusy](#sessionsitebusy)). The requests of a site that is not served are counted in `session_site_unavailable_total`; [SessionSiteNotServed](#sessionsitenotserved) fires for the site.
- A rollout whose new servers do not start leaves the old ones serving, and no alert of session fires. The alerts on Deployments that come with most Prometheus installations show it.

What to do when an alert fires. The logs are `kubectl -n session logs -l app.kubernetes.io/instance=session,app.kubernetes.io/component=server` (`component=mint` for `mint`).

The commands on this page are for a release `session` in the namespace `session`. The chart names its objects after the release when the release name contains `session`, and `RELEASE-session` otherwise; `helm get notes RELEASE -n NAMESPACE` prints commands with the real names.

### SessionDown

Critical. No series of a server for 5 minutes. Look at the pods first. A server that restarts says why in the last lines of its log; ``run `session mint` first`` means that a ring has no pair for today ([SessionMintNotSucceeding](#sessionmintnotsucceeding)). When the pods are ready, the scrape is what fails: look at the target in Prometheus, at `networkPolicy.metricsFrom`, and at the labels by which your Prometheus selects PodMonitors.

### SessionSiteNotServed

Critical, for an installation of several sites. For 10 minutes a server has run without serving one of them (`session_site_up` is 0). It answers that site's requests with 503, or with 404 `no_site` when it could not read the site file and so does not know the host. The line `site not served` in the log of that server's start says what is wrong with the site. A site is loaded at the start, so restart the servers after the repair. A server that can serve no site at all does not start: that is [SessionDown](#sessiondown) when no other server runs.

### SessionCheckUnavailable

Critical. More than `monitoring.rules.unavailablePercent` of a site's checks are answered 503: counted over 5 minutes, or over 20 minutes when they have at least 3 failures, with one in each half. The second is for a site with few requests. On such a site the alert is sure only from about one failing check in 6 minutes; fewer can go unseen, and a sign-in from outside sees those. A check whose caller went away before the answer has the reason `gone` and does not count, so that a client cannot set off the alert. **So the proxy's timeout for a check must be longer than session's own** ([Envoy](#envoy)): with a shorter one, a store that hangs shows as `gone`, and this alert is quiet. The label `reason` says where to look:

| `reason` | What failed |
| --- | --- |
| `store` | The session store: a read failed or took longer than `storeTimeout`. Or the session's record does not open |
| `key_store` | The key store: a data key could not be made or opened, because the wrapping key (`keys.wrapping`), or with `keys.dataKeys: under-root` the root, did not answer or refused the server. Open keys stay in memory for 15 minutes, so this begins up to 15 minutes after the key store went away, and ends by itself when it is back. Look at the key service or KMS, and at the log of the key sidecar |
| `identity` | The signing of the identity header. The log line `a signing pair of the ring cannot be opened` means that the root key refused the server: the key policy, the role, or `keys.rootInstallation`. Without that line, look whether today's pair is there: `session ring show` ([key-rotation.md](key-rotation.md#session-ring)), and [SessionMintNotSucceeding](#sessionmintnotsucceeding) |
| `exchange` | The exchange of the token: the issuer does not answer, the client assertion cannot be signed (then as for `identity`), or the store fails when the cached token is read or the lock of the exchange is written ([SessionStoreWriteFailed](#sessionstorewritefailed)). On a site without `refresh_every_route` also what `refresh` says, for the refresh before an exchange. An issuer that answers and refuses is a 403, `session_checks_total{outcome="deny",reason="exchange_refused"}`, and has no alert of its own: it is also how a person without the right to an API is refused. A refusal of session itself does: [SessionIssuerRefusesClient](#sessionissuerrefusesclient) |
| `refresh` | The refresh of the sign-in, on a site with `refresh_every_route`: the issuer does not answer or refuses the client, the client assertion cannot be signed (then as for `identity`), or the store does not take the lock of the refresh |
| `bearer` | The issuer's keys cannot be read, to verify a bearer token |
| `policy` | The site's policy document cannot be evaluated |

Without a sign-in, a client cannot make a check fail by what it sends, only by sending so much that the store or the issuer no longer keeps up; the 503s are then real, for everybody.

### SessionSigningPairsEnding

Critical. For 15 minutes a server has seen less than `22 - monitoring.rules.mint.maxAgeHours` hours (16 by default, and never less than 1) left until the last signing pair of a ring ends, or no pair at all. Runs of `mint` that are less than `maxAgeHours` apart always leave more. **So `maxAgeHours` must be longer than the time between two runs of `mint`, also with `monitoring.rules.mint.enabled: false`** and when you run `mint` in another way; else this alert fires without a fault. It needs no kube-state-metrics, and it also sees a `mint` that succeeds and makes no pair for this ring. Look as for [SessionMintNotSucceeding](#sessionmintnotsucceeding). If `mint` is fine, look for the WARN line `ring reconcile` of a server, which means that it cannot read the ring. A site that any replica does not serve is not watched by this alert, on the other replicas too; [SessionSiteNotServed](#sessionsitenotserved) fires then.

### SessionSignInFailing

Warning. At least 3 sign-ins of a site failed with `outcome="issuer"` within about 10 minutes, and none succeeded in 15. The log of `serve` has a line `sign-in path refused` for each: `step=par` with `reason="status N"` for the pushed authorization request (`status 0` is no answer), `step=callback` with `reason=token` for the redemption of the code.

The fault is not always the issuer's. session signs a client assertion before each of the two calls, and when it cannot, the sign-in is counted the same way: a signing pair has ended, or the root key refuses the server. Look for the ERROR line `a signing pair of the ring cannot be opened` and at `session ring show` ([key-rotation.md](key-rotation.md#session-ring)). Otherwise look whether the issuer answers, whether the server reaches it, and whether the issuer accepts the client and its signature (the key set it reads from `/_session/jwks`).

On a site where nobody signed in during that time it can come from one client that sends bad codes. Then `session_signins_total` with `outcome="issuer"` rises for `reason="token"` alone, the proxy's access log shows the callbacks of one client, and a sign-in of your own (`session-signin check`) succeeds, which it does not with a real fault.

### SessionIssuerRefusesClient

Critical. The issuer answered at least 3 token exchanges of a site within about 10 minutes with `invalid_client`. The issuer gives that code for the client itself, for its signature, and also for the audience of a route that it does not know or has disabled. The log of `serve` does not tell them apart; the audit records of `session.token-exchange` do, by their audience. When only one audience fails and others succeed, look at that audience at the issuer and at the route that names it. When all fail, look at the client's registration, at the key set the issuer reads or the key registered there, and at whether the issuer can fetch `/_session/jwks`.

It counts token exchanges only. A client that the issuer refuses at the pushed authorization request or at the redemption of the code shows in [SessionSignInFailing](#sessionsigninfailing), when no sign-in succeeds. One refused at a refresh shows in [SessionCheckUnavailable](#sessioncheckunavailable) with the reason `refresh` or `exchange`.

### SessionSiteBusy

Warning. For 10 minutes more than `monitoring.rules.unavailablePercent` of a site's requests have been over `siteMaxInflight`. Look whether checks have become slow (the store or the issuer, `session_check_duration_buckets_total`), or whether there are more requests than usual, also from one client. Then repair what is slow, stop the flood at the proxy, or add replicas or raise the cap.

### SessionMintNotSucceeding

Critical. The CronJob of `mint` has had no successful run for `monitoring.rules.mint.maxAgeHours`, or kube-state-metrics has no series of it. Pairs are made a day ahead, so the last ones end between 23 and 47 hours after the last successful run: with the default of 6 hours, there are at least 16 hours left. After that sign-in and every request that needs a signature fail, and a server that restarts does not start.

Read the log of the last Job: a line `failed site=... purpose=...` names the ring and the error. After the repair run `mint` by hand, as in [When the first mint has failed](#when-the-first-mint-has-failed). **The success of that Job ends the alert, also when the CronJob itself is still suspended or broken**: a Job made from a CronJob counts as its run. So look at the CronJob too: that it is not suspended (`kubectl -n session get cronjob session-mint`), and that its next run by the schedule succeeds. Otherwise the alert comes back only after `maxAgeHours`.

### SessionAuditDropped

Critical. session could not send at least one audit record in the last 15 minutes, and does not send it again. What that means depends on the record:

- The record of a sign-in: the sign-in was refused with 503, so nothing happened without a record. While no record can be sent, nobody can sign in.
- Any other record, such as of a logout, a refused request or a change of a signing key: what it is about has happened, and the record is lost. The next record that gets through carries the number of those lost since the process started.

Look at the transport (the NATS stream and its credentials, the queue, or the socket's driver), and at the sealing key (`keys.wrapping`): without it the pseudonym in the record cannot be made. A single one can also be a transport that was slow once: session waits 1 second for it (inside a token exchange, at most what is left of the exchange's time), and 10 seconds for the record of a sign-in. A caller that goes away loses no record. Refused requests make records without a sign-in, so a flood of them can overload a slow transport; the records are then really lost.

### SessionStoreWriteFailed

Critical. For 15 minutes the store has answered the check's reads, and more than 2% of the checks, refused requests, bearer callers and callers that went away not counted, have failed to write to it. Look at the store's capacity and at the right of the server's identity to write.

When the store refuses every write:

- Nobody can sign in, and a person's own logout is answered 503 and does not end the session. session goes on with it, and with a logout that the issuer sends, for up to 2 minutes; one that it gives up is an ERROR line and counts in `session_logout_unfinished_total`.
- A route with `mode: exchange` answers 503 with the reason `exchange` as soon as the cached token ends, because the lock of an exchange is a write. The refresh of `refresh_every_route` needs that lock too (`refresh`).
- People who are signed in are signed out at the site's `idle` limit although they are active. Until then their requests to the other routes pass, and so do public routes.

When only the write of an exchanged token fails, requests pass, and the token is exchanged again for every request.

**The alert can end without a repair**: when the last session has ended, no check writes any more. Check that a sign-in works. The alert needs 3 failures in 10 minutes, so on a site with fewer it does not fire. Nor does it where more than about 98% of the checks are for public routes: they write nothing, and `session_checks_total` does not tell them from the checks of a session. A single write that takes longer than `storeTimeout` counts as a failure too; the 2% are there for that. A caller that goes away does not count: its write is finished without it.

### SessionLogoutRevocationFailed

Warning. More than 2 logouts in 6 hours could not revoke the refresh token at the issuer. The sessions did end. Look at the issuer's revocation endpoint, and whether it accepts the client.

### SessionLogoutUnfinished

Warning. session gave up a sign-out before the sessions had ended: one that the issuer sent ([decision 0072](decisions/0072-session-finishes-the-issuers-logout-itself.md)) or a person's own ([decision 0074](decisions/0074-session-finishes-the-persons-logout-too.md)). The person's session may go on until its idle or maximum limit, or until a refresh that the issuer refuses. The ERROR line says which and why, `back-channel logout: ...` or `person's logout: ...` (`given up`, or `too many are running`); repair the store first. The line never names the person. For the issuer's, where the session must end now, ask the issuer to send the logout again; a person who signed out was answered 503 and can sign out again. But where the store had applied the delete and never confirmed it, that second sign-out finds no session and is answered 200, and nothing records the logout or revokes the refresh token at the issuer. The alert ends by itself after an hour. A logout that a server gives up while it stops is usually not scraped any more: only its ERROR line is left.

### SessionItemsSkipped

Warning. A server left out items of the store. The WARN line `item skipped` names each: the site, the purpose, and the kid or the generation. [After the move](key-rotation.md#moving-to-proven-wraps-and-entries) says which kids are expected and what to do with the others. An installation that has moved sets `monitoring.rules.skippedRingEntries` to their number, for the site that has the most, and lowers it as they go; an installation that started on the defaults leaves it at 0. Skipped wraps (`kind="wrap"`) are never expected. A server counts a skipped ring entry once an hour and a skipped wrap up to 4 times an hour, so for wraps the number in the alert is higher than the number of wraps. A server that has just started is watched from about an hour after its start.

### SessionMoveUnfinished

Warning. For 3 days `keys.wraps` or `keys.entries` has not been on its default. Go through the remaining stages of [the move](key-rotation.md#moving-to-proven-wraps-and-entries).

## Envoy

The configuration the tests run is [examples/envoy/envoy.yaml](../examples/envoy/envoy.yaml), with both modes. What every site needs from it:

- `normalize_path`, `merge_slashes` and `path_with_escaped_slashes_action: REJECT_REQUEST`, so the check sees the path the router uses;
- a route for `/_session/` with `ext_authz` disabled, and one for `/.well-known/oauth-protected-resource` and every path under it when a route takes a bearer ([an AI agent calling your site](agents.md));
- `failure_mode_allow: false` and `status_on_error: ServiceUnavailable`;
- `allowed_headers`: `cookie`, `authorization`, `accept`, `sec-fetch-mode`, `sec-fetch-site`, `origin`, `x-requested-with`;
- a check timeout longer than session's store timeout plus its exchange timeout (1.5 s + 2 s by default; the example has 4 s). With a store that reads in time and is slow to write, a check can take one store timeout more, for the write of the idle time, at most once a minute for each session, or of the lock of an exchange;
- an access log that does not print `cookie` or `authorization`.

## Envoy Gateway

[examples/envoy-gateway/site.yaml](../examples/envoy-gateway/site.yaml) states the same rules in Envoy Gateway's API. It has not been run in CI, so check it against your Envoy Gateway version. It is three things: an `HTTPRoute` for `/_session/` with no `SecurityPolicy`, the app's `HTTPRoute` with a `SecurityPolicy` that has `extAuth` (`failOpen: false`, `headersToExtAuth`), and a `ClientTrafficPolicy` for the path rules.

Coming from Envoy Gateway's `oidc` filter, generate these from your policy: [migrating-from-envoy-gateway-oidc.md](migrating-from-envoy-gateway-oidc.md).

### Changing the policy of a live route leaves it unchecked for a while

**Adding or replacing the `SecurityPolicy` of a route that is serving traffic can let requests reach the backend with no check for up to about 60 seconds on each gateway pod.** Envoy Gateway puts the filter of a policy on the listener and turns it on for each route. A connection that was open before the change keeps the old listener configuration until it is drained, but follows the new routes, which name a filter it does not have. New connections are checked. A deny-by-default policy on the listener does not close this. This was observed on a running gateway; the drain time is the gateway's setting, so measure it on yours.

The closed order, for an app that may be unavailable for a few minutes:

1. Take the backend away: scale the app to zero, or point the route at nothing.
2. Apply the new policy. Run `session mint` first if the site is new.
3. Send requests without a session, marked so you can find them in the logs, until every gateway pod answers them with session's refusal.
4. Wait longer than the drain time (90 seconds for a 60 second drain), and send them again.
5. Bring the backend back.

A rollback has the same window, so it takes the same order. An app that cannot be unavailable must accept the window or keep its own authentication until the switch is over. No way to switch with the app up has been proven here.

## nginx

The configuration the tests run is [examples/nginx/nginx.conf](../examples/nginx/nginx.conf). Start `session serve` with `--check-nginx`. Copy the whole of it: the path check of `$session_bad_path`, `X-Original-URI` and `X-Original-Method`, `Host $http_host`, every header session owns set on every request (so that a browser's own copy never reaches the app), and `@session_answer`, which turns session's 401 with markers into the redirect or the refusal. A check that cannot be reached is a 503.

A controller that only lets you name an auth URL (such as an ingress annotation) is not enough on its own: without `@session_answer` a navigation gets a bare 401 and no redirect to sign in.

One difference from Envoy: only the first `Set-Cookie` of the check's answer reaches the browser.

## Other proxies

session speaks three protocols: Envoy `ext_authz` (gRPC and HTTP), nginx `auth_request`, and an API Gateway Lambda authorizer. It works with any proxy that speaks `ext_authz`. It has no adapter for other forward-auth conventions, such as Traefik's `forwardAuth` or Caddy's `forward_auth`, which send the original request in other headers.

session is not a reverse proxy: it answers "may this request pass?" and never carries the app's traffic.

The Lambda authorizer (`session authorizer`, with `session serve` behind the Lambda Web Adapter for `/_session/`) has code and tests and has not run in a real account. It serves one site and takes no bearer routes.

## Several sites, and the signing keys

Several sites of one installation: [sites.md](sites.md). Rotation, revocation and the move from the old key slots: [key-rotation.md](key-rotation.md). There is no rotation to run by hand: every day has its own pair.
