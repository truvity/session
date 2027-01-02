# Install session on Kubernetes

At the end, session runs in your cluster, your proxy asks it about each request, and a person can sign in. The path below uses AWS: DynamoDB for the store and AWS KMS for the keys.

For production, session needs AWS KMS today, wherever it runs. [PostgreSQL can replace DynamoDB](#without-aws-postgresql), not KMS.

**Sign-ins need a queue for security records.** When the queue does not take a record, session refuses the sign-in with 503. The service starts and looks healthy all the same.

A sign-in waits only until the queue has the record. It does not wait for a reader. You still need an audit writer, which reads the records from the queue and keeps them: without one, nobody stores them. session does not ship a writer. [truvity/audit](https://github.com/truvity/audit) is one. To read from SQS it needs atoom's SQS driver beside it. You bring the queue and the writer.

**No combination with a writer has been tested**, on AWS or elsewhere in this repository's tests. The SQS transport that this page uses is [not tested](explanation/how-it-is-tested.md#what-is-not-tested). The NATS transport is tested, without a writer (`just test-nats`).

The queue on AWS is an SQS **FIFO** queue: its URL ends in `.fifo`, and session refuses another. session sends the message group and the deduplication id itself. The visibility timeout, the redrive policy and the encryption are your choice. The server needs `sqs:SendMessage` on it. If you encrypt the queue with a KMS key of your own, the server also needs `kms:GenerateDataKey` and `kms:Decrypt` on that key, and `session-infra` does not grant them: without them every sign-in is answered 503. Other transports: [one machine](one-machine.md#audit).

The charts are published with each release. The tests run them in a small cluster with emulators, **not on AWS** ([how it is tested](explanation/how-it-is-tested.md)). AWS Lambda is a planned test: it [has not run there](lambda.md). Other shapes and their state: [Choose an installation](choose-installation.md).

## The words of this page

| Word | Meaning |
| --- | --- |
| Site | One website behind your proxy, with its own host name |
| Site file | A YAML file that says the site's host, its issuer and its routes |
| Issuer | Your sign-in server (an OpenID Connect provider) |
| Store | The database for sessions and wrapped signing pairs |
| Root key | The key that wraps the signing pairs. Who can use it can sign as your site |
| Wrapping key | The second key, which protects the data keys that seal the store |
| Signing pair | A key pair that signs for one day. `session mint` makes it ahead of time |
| Ring | The signing pairs of one site for one purpose |
| Installation name | A short name in the key aliases. With one site it is the site's name |
| Root string | A string that every call on the root key carries. The root key's policy pins it |

## What an installation needs

Every shape needs a [site file](#write-the-site-file), a [client at an issuer](#register-the-client-at-the-issuer), one store, a root key and a wrapping key, an audit transport with a writer, and a [proxy](proxies.md). The issuer must accept a client with a key (`private_key_jwt`). Tested with Keycloak 26.8, and by hand with [sluis](https://sluis.id) version 1, another OpenID Connect issuer ([how it is tested](explanation/how-it-is-tested.md#sluis-version-1)). Other shapes: [One machine](one-machine.md), [AWS Lambda](lambda.md).

## Kubernetes with the charts: what must exist first

The chart `session` installs the service. It takes the names of things that exist. A second chart, `session-infra`, can make the table, the keys and the roles. Check the cluster before you start:

| Need | How to check |
| --- | --- |
| Kubernetes 1.30 or newer | `kubectl version` |
| Nodes without swap, because session locks its memory (or an unlimited memory lock limit) | `swapon --show` on a node prints nothing |
| Helm 3.8 or newer, which reads OCI charts | `helm version` |
| An EKS cluster with the Pod Identity agent (for the roles of `session-infra`) | `kubectl -n kube-system get daemonset eks-pod-identity-agent` |
| The [ACK](https://aws-controllers-k8s.github.io/community/) controllers `dynamodb`, `iam`, `eks` and `kms` (for `session-infra`) | `kubectl get crd tables.dynamodb.services.k8s.aws roles.iam.services.k8s.aws podidentityassociations.eks.services.k8s.aws keys.kms.services.k8s.aws aliases.kms.services.k8s.aws` |
| An SQS FIFO queue for security records, and its writer | `aws sqs get-queue-url --queue-name audit.fifo` |

You also need an issuer where you may register a client, and the address of your app behind the proxy.

## Steps

1. [Choose the release and the names](#choose-the-release-and-the-names).
2. [Write the site file](#write-the-site-file).
3. [Register the client at the issuer](#register-the-client-at-the-issuer).
4. [On AWS: KMS and DynamoDB](#on-aws-kms-and-dynamodb).
5. [Kubernetes with the chart](#kubernetes-with-the-chart).
6. [The first start: mint first](#the-first-start-mint-first).
7. [Connect the proxy](#connect-the-proxy).

All names are examples: the namespace and the releases `session` and `session-infra`, the site `docs`, the host `docs.example.com`. Keep the release name `session`, so that the commands fit.

The chart names its objects after the release when the release name contains `session`, and `RELEASE-session` otherwise. `helm get notes RELEASE -n NAMESPACE` prints commands with the real names.

### Choose the release and the names

Take the newest version from the [releases](https://github.com/truvity/session/releases), without the `v`. The commands write it as `X.Y.Z`. Read the [changelog](../CHANGELOG.md): below 1.0 a new minor version can break an installation.

Choose two names once:

| Name | Value on this page | Where it goes |
| --- | --- | --- |
| Installation name | `docs` | `site:` in the site file; `session.installation` for `session-infra`; the key aliases `alias/session/docs/root` and `alias/session/docs/wrapping` |
| Root string | `devel/example-session-docs` | `keys.rootInstallation` for `session`, `session.rootInstallation` for `session-infra` |

The root string must be the same everywhere, character for character. A signing pair made under one string does not open under another. The custom form is `<env>/<vendor>-session-<customer>`; session accepts any printable ASCII without a space.

Result: a version number and two names, written down.

#### Check where a release comes from

Releases after 0.17.1 carry a build provenance attestation for each image (`session`, `session-echo`, `session-signin`) and each chart (`charts/session`, `charts/session-infra`). Check them with the [GitHub CLI](https://cli.github.com/), signed in (`gh auth login`). The images and charts are public, so no `docker login` is needed. An image:

```sh
gh attestation verify oci://ghcr.io/truvity/session:X.Y.Z --repo truvity/session --signer-workflow truvity/ci-workflows/.github/workflows/sign-images.yaml --source-ref refs/tags/vX.Y.Z
```

A chart:

```sh
gh attestation verify oci://ghcr.io/truvity/charts/session:X.Y.Z --repo truvity/session --signer-workflow truvity/ci-workflows/.github/workflows/sign-images.yaml --source-ref refs/tags/vX.Y.Z
```

The signer is a shared workflow in [truvity/ci-workflows](https://github.com/truvity/ci-workflows), so the command names it. A success shows that a run of `truvity/session` for the tag `vX.Y.Z` had this digest signed as part of its release, not that the program has no faults. For a chart, the digest is the one the registry held at `X.Y.Z` right after the push. With `@sha256:…` in place of `:X.Y.Z`, the command checks the digest you run.

### Write the site file

Start from the text under `config.documents.site`, at the end of [the example settings file](../examples/kubernetes/kms-dynamodb/values.yaml): the file that [step 5](#kubernetes-with-the-chart) shows whole. Save that text, without its indent, as `site.yaml`. Set your host, your issuer and your client id. Set `site:` in the site file to your installation name: with one site, the chart `session` looks for the keys under that name (`alias/session/<site>/root` and `/wrapping`). All settings are in [Settings of a site](site-settings.md), with a full [example](../examples/site.yaml). Then check the file with the program in the image:

```sh
docker run --rm -v "$PWD:/site:ro" ghcr.io/truvity/session:X.Y.Z check --site /site/site.yaml
```

Result:

```text
site file ok
```

Two settings need a test of the issuer first, on a site that uses groups: `session.refresh_every_route` (refresh the sign-in token when it ends, on every route with a session) and an exchange route (a route of mode `exchange`, which gives your app a token made for one API). [Test the issuer](site-settings.md#test-an-issuer-before-a-refresh-counts) before you switch either on.

### Register the client at the issuer

Make a confidential client with these values:

| Setting | Value |
| --- | --- |
| Client id | `session-docs`, or the `client.id` of your site file |
| Redirect URI | `https://docs.example.com/_session/callback` |
| Post-logout redirect URI | `https://docs.example.com/`, or what `signin.post_logout_redirect` says |
| Back-channel logout URI | `https://docs.example.com/_session/backchannel-logout`: the issuer tells session here, not through the browser, that a person signed out |
| Client authentication | Signed JWT, with the key set at `https://docs.example.com/_session/jwks` |

The issuer must be able to read the key set address. An issuer that cannot read a key set by URL needs an [anchor key](key-rotation.md#the-flags) (`--anchor-client-assertion`): one fixed key for the client assertion, which the issuer holds itself.

session uses pushed authorization requests (PAR): it sends the sign-in request to the issuer itself, not through the browser. For an issuer without them, set `par: unavailable` under `client` in the site file.

Result: the issuer knows the client. It cannot read the key set yet, and that is fine.

### On AWS: KMS and DynamoDB

`session-infra` makes the table, the two keys and two roles: one role serves, one makes the signing pairs. Put your values in `infra.yaml`:

```yaml
# infra.yaml
session:
  installation: docs
  rootInstallation: devel/example-session-docs
store: {type: dynamodb, dynamodb: {create: true, table: session}}
aws:
  region: eu-example-1
  accountId: "000000000000"   # quoted
  clusterName: example        # the EKS cluster
  roles:
    create: true
    server: {auditQueueArn: "arn:aws:sqs:eu-example-1:000000000000:audit.fifo"}
  keys: {create: true}
```

`auditQueueArn` gives the server the right to send to your queue. **Without that right every sign-in is answered 503.**

```sh
helm upgrade --install session-infra oci://ghcr.io/truvity/charts/session-infra --version X.Y.Z --namespace session --create-namespace --values infra.yaml
kubectl -n session wait --for=condition=ACK.ResourceSynced --timeout=10m tables.dynamodb.services.k8s.aws,keys.kms.services.k8s.aws,aliases.kms.services.k8s.aws,roles.iam.services.k8s.aws,podidentityassociations.eks.services.k8s.aws --all
helm get notes session-infra -n session
```

Result: each object prints `condition met`, and the notes print the values that the chart `session` needs. A new key alias can take KMS up to five minutes to honour in a policy.

#### The key policy

Without `aws.keys.root.policy` a key gets KMS's default policy: the account's IAM decides, and the two roles' own policies are enough. A stricter policy must itself allow the two roles the calls of [what the deployment provides](key-rotation.md#what-the-deployment-provides). To take a policy back, write KMS's default policy out: ACK ignores an emptied one.

#### Other choices of `session-infra`

Every switch is off by default, and any subset works ([its values](reference/chart-values.md#the-chart-session-infra)).

- **A table or a key that exists:** turn `create` off and name it. The chart `session` finds the wrapping key by its alias alone: give it `alias/session/docs/wrapping`.
- **Why keep the keys and roles outside the chart:** whoever controls the chart's ACK controller could change who may use the root key.
- **Several installations on one pair of keys:** the root string separates them on the root. Nothing separates them on the wrapping key.
- **AppConfig or an anchor key:** add a policy with `aws.roles.server.policyArns` and `aws.roles.minter.policyArns`. **Never give one role a policy with the other role's call on the root.**
- **Roles without a real key, for a trial:** `aws.keys.create: false`, a root key ID that does not exist (`00000000-0000-0000-0000-000000000000`) and `aws.keys.wrapping.enabled: false`.
- **A required prefix in object names:** `fullnameOverride`, before the first install. AWS names do not change. Use your name where the commands say `session-infra`.

Without the ACK controllers, make the table (binary keys `pk` and `sk`, time to live on `ttl`), the two keys (see the head of the settings file below) and two roles yourself. This command prints the exact policies of the roles:

```sh
helm template session-infra oci://ghcr.io/truvity/charts/session-infra --version X.Y.Z --namespace session --values infra.yaml
```

### What the audit writer must be told

These are the rules of the [truvity/audit](https://github.com/truvity/audit) writer. The examples use the scope `production`, which is `--audit-scope production` (the chart's `audit.scope`). Unset, the scope is `local`.

| In the writer | For session |
| --- | --- |
| The project, and so the log | `session`, a project of its own. The writer takes a record only when `metadata.product.name` is the name of its project, so session's records are refused in the log of another product, and listing `session` in that log's `products` does not change this. Give session a queue or stream of its own |
| The scope (`--scope`, and the `AuditLog`) | The same as session's `--audit-scope`: `production`. It is 1 to 64 letters, digits, `.`, `_` and `-`, starting with a letter or digit; session and the chart refuse another one |
| The emitter of session's messages | `session@production`, the `actor.user.uid` of every record. With `--audit-nats` and `--audit-sqs` session sends this name itself. With `--audit-socket` the driver beside session names the emitter: start atoom's `transport-spool` with `--emitter session@production` |
| `--workload-emitters` | Nothing for session. It writes no record whose actor is a verified workload caller, and no gate's refusal: the actor is always `session@production` |

### Kubernetes with the chart

First give your audit writer session's catalogue. Without it, the writer quarantines every record of session.

```sh
docker run --rm ghcr.io/truvity/session:X.Y.Z catalogue --release X.Y.Z > audit-catalogue.json
```

Put the file, unchanged, in your writer's source as the document `audit-catalogue`. atoom's file driver reads this document from the file `audit-catalogue.jws`, although it holds plain JSON. Do it again before an upgrade that changes the catalogue's actions or schemas. An audit writer older than 0.31.0 also refuses a record whose release is newer than the catalogue's: with such a writer, do it before each upgrade ([design, Audit](design.md#audit)).

This is one complete settings file, [the example for DynamoDB and KMS](../examples/kubernetes/kms-dynamodb/values.yaml). Save it as `values.yaml`:

<!-- example: examples/kubernetes/kms-dynamodb/values.yaml -->

```yaml
# session on Kubernetes, with DynamoDB for the store and AWS KMS for both keys. `just test-shapes` installs this file.
# Every name here is an example: change the region, the account, the queue, the roles, the site and the proxy's namespace.
#
# Make these first, by hand or with the chart session-infra (docs/install.md, docs/key-rotation.md):
#   the table `session`: keys pk and sk, both binary; time to live on the attribute ttl
#   the root key, alias/session/docs/root (symmetric), and the wrapping key, alias/session/docs/wrapping (ECC_NIST_P384, KEY_AGREEMENT)
#   two roles: one that serves, one that makes the signing pairs, each with its own rights on the keys
#   the queue, and the audit writer that reads it
store:
  type: dynamodb
  dynamodb: {table: session}

keys:
  # Exactly the string that the root key's policy pins.
  rootInstallation: devel/example-session-docs
  wrapping: awskms
  root: {driver: awskms}

audit:
  transport: sqs
  sqs: {queueUrl: "https://sqs.eu-example-1.amazonaws.com/000000000000/audit.fifo"}

extraEnv:
  - {name: AWS_REGION, value: eu-example-1}

serviceAccount:
  annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::000000000000:role/session-serve"}
mint:
  serviceAccount:
    annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::000000000000:role/session-mint"}

networkPolicy:
  proxyFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: gateway}}

config:
  documents:
    site: |
      site: docs
      host: docs.example.com
      issuers:
        - id: corp
          label: Example Corp
          issuer: https://issuer.example.com/realms/staff
          client: {id: session-docs, auth: private_key_jwt}
          scopes: [openid]
      session: {idle: 30m, max: 8h}
      routes:
        - {match: {prefix: /}, mode: session}
```

Change these:

| Setting | Your value |
| --- | --- |
| `keys.rootInstallation` | Your root string |
| `audit.sqs.queueUrl`, `AWS_REGION` | Your queue and region |
| `serviceAccount`, `mint` | With the roles of `session-infra`, **delete both blocks**: Pod Identity gives the roles. With roles of your own, put their ARNs |
| `networkPolicy.proxyFrom` | The namespace where your proxy's pods run |
| `config.documents.site` | The text of your checked `site.yaml` |

```sh
helm upgrade --install session oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace session --create-namespace --values values.yaml
```

Result: Helm prints notes with the commands for your names (`helm get notes session -n session` shows them again).

The published chart carries the digest of its image, and runs it as a non-root user. It installs two replicas, `session mint` as a CronJob every hour and as a Job at install, two ServiceAccounts, NetworkPolicies, a Service and a PodDisruptionBudget. It makes no route and no gateway policy, and no cloud key, role, table or queue.

Three rules of the chart:

- A misspelled value fails the install. Every value, with its type and default: [the chart values](reference/chart-values.md).
- The server and `mint` must have two different ServiceAccounts. `mint.extraEnv`, `mint.extraVolumes` and `mint.extraVolumeMounts` add to the minter's pods only.
- **Helm replaces a list, it does not join two.** When your values already have an `extraEnv` (`SSL_CERT_FILE`, or `PGSSLMODE` and `PGSSLROOTCERT`), add `AWS_REGION` to that list. The notes' values as a second `--values` file would drop yours without a word, and with it `verify-full`.

### The first start: mint first

A new site has no signing pair until `session mint` has run once. `session serve` **does not start** without one.

**This is the normal first start:** the server pods exit and restart until the first mint Job is complete. Their log says ``run `session mint` first``. The chart starts that Job itself (`mint.firstRun`), so **you start no job by hand**.

```sh
kubectl -n session wait --for=condition=complete --timeout=10m job -l app.kubernetes.io/instance=session,app.kubernetes.io/component=mint
kubectl -n session logs -l app.kubernetes.io/instance=session,app.kubernetes.io/component=mint --tail=50
kubectl -n session rollout status deployment/session --timeout=10m
```

Result: the log has a `minted` or `nothing to mint` line for each ring, and the last command says that the deployment is rolled out:

```text
minted site=docs purpose=identity-header generation=... kid=... state=pre_published request_id=...
minted site=docs purpose=client-assertion generation=... kid=... state=pre_published request_id=...
```

Keep the CronJob running every hour. Without new pairs, sign-in stops within two days.

### Connect the proxy

The proxy reaches the Service `session.session.svc`: port 8080 for the paths under `/_session/`, port 9001 for Envoy's check over gRPC. Route `/_session/` to session, and point the check of all other requests at it. Follow [Connect your proxy](proxies.md).

> **Warning:** adding or replacing the check on a route that serves traffic can let requests reach the app **with no check** for up to about 60 seconds. [Take the app offline first](proxies.md#changing-the-policy-of-a-live-route-leaves-it-unchecked-for-a-while).

Result: a browser that opens `https://docs.example.com/` is sent to your issuer.

## Check that it worked

1. The pods: two `session` pods are ready, and the mint pod is completed.

    ```sh
    kubectl -n session get pods
    ```

2. The server serves the site. Run the first command in one terminal, the second one in another. The result is `ok`.

    ```sh
    kubectl -n session port-forward deploy/session 9090
    ```

    ```sh
    curl http://127.0.0.1:9090/healthz
    ```

3. The keys. Take the `session ring show` command from `helm get notes session -n session`, and run it. Each ring has one line with `yes` under `SIGNS`.

4. The proxy, signed out. This needs no identity:

    ```sh
    docker run --rm ghcr.io/truvity/session-signin:X.Y.Z smoke https://docs.example.com
    ```

    Result: a `PASS` line for each check, and `0 failed`.

5. A sign-in. Open `https://docs.example.com/` in a browser and sign in. Your app appears. `https://docs.example.com/_session/whoami` answers with who you are.

6. The security record. Your audit writer has a `session.sign-in` record for that sign-in, not in quarantine.

## If something goes wrong

The server's log:

```sh
kubectl -n session logs -l app.kubernetes.io/instance=session,app.kubernetes.io/component=server
```

| What you see | Cause and what to do |
| --- | --- |
| `helm` says that a value `is required` | A value of the [settings file](#kubernetes-with-the-chart) is missing |
| Pods restart for more than a few minutes, with ``run `session mint` first`` | The first mint did not succeed. See [below](#when-the-first-mint-has-failed) |
| `mint` succeeded, but `serve` could not start until a later UTC day, and still does not start | With `serve` stopped, run the command that it names, once ([a new installation](key-rotation.md#moving-to-proven-wraps-and-entries)) |
| `mint` log: `failed site=... purpose=...` with access denied | Compare the root string in both charts and in the key policy. A new alias needs up to five minutes. Pods that were there before the Pod Identity associations need `kubectl -n session rollout restart deployment/session` |
| Log: `the key store is not available` | KMS or the role does not answer yet. The start [waits up to 2 minutes](key-rotation.md#when-the-key-store-is-not-available), then restarts |
| Every sign-in answers 503, log `sign-in path refused`, reason `audit` | The queue does not take records: check `audit.sqs.queueUrl`, `auditQueueArn` and the queue |
| Sign-ins work, but your writer has no records | The writer lacks the [catalogue](#kubernetes-with-the-chart), or does not read the queue |
| Sign-in fails with step `par` | The issuer refuses or does not answer. Check that it can read `/_session/jwks`, and that it has PAR (or set `par: unavailable`) |
| The log says that the issuer's certificate is unknown | See [an issuer with a private CA](#an-issuer-with-a-private-ca) |
| The proxy gets no answer from session | `networkPolicy.proxyFrom` does not name the proxy's namespace |
| You changed a Secret, or a ConfigMap of your own, and nothing happens | It does not restart the pods: `kubectl -n session rollout restart deployment/session` |
| You ran `session ring revoke` | Make a new pair at once, with the command below. Until then sign-in and the identity header answer 503 |

### When the first mint has failed

The Job that runs `mint` at install is made again only when its pods' spec or the documents change. A `helm upgrade` that changes neither does not run it again. After you have fixed the cause, start one from the CronJob:

```sh
kubectl -n session create job --from=cronjob/session-mint mint-now
```

## Other choices

<a id="without-aws-postgresql"></a>

### PostgreSQL in place of DynamoDB

PostgreSQL holds the store, **not the keys**. You still need a root key: on AWS KMS, or in a key driver over a socket. [No driver safe for production is tested yet](choose-installation.md#not-supported-yet). A [self-hosted key service](../examples/kubernetes/README.md#a-key-service), a service of your own that keeps the root, is **not production ready**. The software key driver of the [trial](how-to/development.md#a-trial-with-the-software-key-driver) is for trials only.

`session-infra` can make the database with [CloudNativePG](https://cloudnative-pg.io). The difference from the AWS files:

```yaml
# infra.yaml, in place of the store block
store:
  type: postgres
  postgres:
    storage: {size: 5Gi, storageClass: ""}
```

```yaml
# values.yaml, in place of the store block
store: {type: postgres, postgres: {existingSecret: session-infra-db-app, key: uri}}
```

Take `tables.dynamodb.services.k8s.aws` out of the wait of step 4, and wait for the database too:

```sh
kubectl -n session wait --for=condition=Ready --timeout=10m cluster.postgresql.cnpg.io/session-infra-db
```

A complete file for a database of your own is [the example for PostgreSQL and KMS](../examples/kubernetes/kms-postgres/values.yaml).

- **TLS.** The operator's connection string has no `sslmode`. The connection is encrypted, but session does not check who answers, and would use clear text with a server that offers no TLS. For `verify-full` add the operator's CA. Use `ca.crt` alone: the same Secret holds the CA's private key.

    ```yaml
    extraVolumes: [{name: postgres-ca, secret: {secretName: session-infra-db-ca, items: [{key: ca.crt, path: ca.crt}]}}]
    extraVolumeMounts: [{name: postgres-ca, mountPath: /etc/postgres-ca, readOnly: true}]
    extraEnv:
      - {name: AWS_REGION, value: eu-example-1}
      - {name: PGSSLMODE, value: verify-full}
      - {name: PGSSLROOTCERT, value: /etc/postgres-ca/ca.crt}
    ```

    Helm replaces a list, it does not join two: keep `AWS_REGION` and your other entries in this `extraEnv`.

    session reads the CA at its start, and the operator renews it in the last 7 of its 90 days. **With `verify-full`, restart session twice a week** (`kubectl -n session rollout restart deployment/session`): a weekly restart can miss those days. Or give the operator a longer `EXPIRING_CHECK_THRESHOLD`, such as 30 days, and restart every week.

- **Three instances, and a write waits for one replica** (`store.postgres.durability: required`), so that a failover does not bring a signed-out session back. With three, the loss of one stops nothing. With two, writes stop until the second is back; `preferred` goes on and may lose the last writes. One instance is for trials, with `durability: none`.
- Put the instances on different nodes: `store.postgres.podAntiAffinity: required`.

### PostgreSQL

For a database of your own, the Secret holds a libpq connection string. Use `sslmode=verify-full`: without an `sslmode` the client also connects without TLS. The schema, the grants and the timeouts: [the connection string and the tables](one-machine.md#postgresql-the-connection-string-and-the-tables).

### Data keys under the root

With `under-root` the installation needs the root only: one key fewer to make, pay for and grant ([where the data keys lie](key-rotation.md#where-the-data-keys-lie)). Say it in both charts, before the first start:

```yaml
# infra.yaml, inside session
session: {installation: docs, rootInstallation: devel/example-session-docs, dataKeys: under-root}
```

```yaml
# values.yaml: no wrapping key
keys: {dataKeys: under-root, wrapping: "", rootInstallation: devel/example-session-docs, root: {driver: awskms}}
```

`session-infra` then makes no wrapping key. The server's role may also make and open data keys under the root; a permissions boundary on it must allow these calls too. A wrapping key that exists stays. An installation that holds data switches with an empty store: [the whole procedure](key-rotation.md#switching-an-installation).

### An issuer with a private CA

`serve` reads the issuer over TLS. For a CA of your own, mount it from a ConfigMap (here `issuer-ca`, key `ca.crt`). Add these entries to the lists you have:

```yaml
extraVolumes:
  - {name: issuer-ca, configMap: {name: issuer-ca}}
extraVolumeMounts: [{name: issuer-ca, mountPath: /etc/issuer-ca, readOnly: true}]
extraEnv:
  - {name: AWS_REGION, value: eu-example-1}
  - {name: SSL_CERT_FILE, value: /etc/issuer-ca/ca.crt}
```

### Drivers as sidecars

A store, key or audit driver can run beside session in the pod (`store.type: socket`, `keys.*: socket`, `audit.transport: socket`). You describe the container, with its image by digest; it shares a volume for the socket. The store sidecar has a default image, the rqlite store driver. It needs its server and namespace:

```yaml
store:
  type: socket
  socket:
    sidecar:
      args: [serve, --socket, /run/session/store/store.sock, --rqlite-url, "http://rqlite:4001", --namespace, durable]
```

The rules for users, volumes and `fsGroup` stand beside each setting in [values.yaml](../charts/session/values.yaml). Three more:

- **The driver's atoom version is session's** ([go.mod](../go.mod)). atoom is the library of session's stores and keys.
- The drivers of `serve` and of `mint` each have **a state directory of their own**. A driver does not start on a directory with a key of a purpose it does not declare.
- With `keys.wrapping: software`, every replica mounts the same claim, prepared before the install. The chart adds no step that prepares it.

A set of sidecars that runs is in the [trial](how-to/development.md).

### Manifests of your own, and several sites

Without the chart, keep this order: store and keys, `session mint` once, `session serve` on the same UTC day ([why](key-rotation.md#moving-to-proven-wraps-and-entries)), then `mint` hourly. The [ports and probes](proxies.md#the-service-and-its-ports) are on the proxy page. To change from such manifests to the chart while people stay signed in: [Move an installation to the chart](how-to/move-to-the-chart.md).

Several sites: [Sites](sites.md). One site without signing pairs stops the start of the whole installation. There is no rotation of signing keys to run by hand ([keys](key-rotation.md)). New data keys are made by hand only [when release notes or an alert ask for it](key-rotation.md#rotating-the-data-keys). To remove session: [Uninstall](how-to/uninstall.md).

<a id="envoy"></a><a id="envoy-gateway"></a><a id="changing-the-policy-of-a-live-route-leaves-it-unchecked-for-a-while"></a><a id="nginx"></a><a id="a-developers-local-run"></a><a id="a-trial-with-the-software-key-driver"></a><a id="what-stays-after-an-uninstall"></a>

## Related pages

- [Connect your proxy](proxies.md): Envoy, Envoy Gateway, nginx, and the warning about a live route.
- [Run session for development](how-to/development.md): a run on your computer, and a trial in a cluster.
- [Uninstall](how-to/uninstall.md): `helm uninstall` leaves the table, the keys and the database.

## Monitoring

[Monitoring](monitoring.md) says how to turn on the scrape and the alerts, and where to look by symptom. Each alert has a runbook, a page that says what to do. The alerts of released charts link to the entries below.

### SessionDown

Critical. No server of session has been scraped for 5 minutes.

Runbook: [SessionDown](how-to/alerts/sessiondown.md).

### SessionSiteNotServed

Critical. A server has run for 10 minutes without serving one site of the installation.

Runbook: [SessionSiteNotServed](how-to/alerts/sessionsitenotserved.md).

### SessionCheckUnavailable

Critical. More than a small share of a site's checks are answered 503.

Runbook: [SessionCheckUnavailable](how-to/alerts/sessioncheckunavailable.md).

### SessionSigningPairsEnding

Critical. A site is about to have no signing key, and then sign-in and signed requests fail.

Runbook: [SessionSigningPairsEnding](how-to/alerts/sessionsigningpairsending.md).

### SessionSignInFailing

Warning. Sign-ins of a site fail at a call to the issuer, and none succeeds.

Runbook: [SessionSignInFailing](how-to/alerts/sessionsigninfailing.md).

### SessionIssuerRefusesClient

Critical. The issuer answers token exchanges of a site with `invalid_client`.

Runbook: [SessionIssuerRefusesClient](how-to/alerts/sessionissuerrefusesclient.md).

### SessionSiteBusy

Warning. Requests of a site are refused over its cap `siteMaxInflight`.

Runbook: [SessionSiteBusy](how-to/alerts/sessionsitebusy.md).

### SessionMintNotSucceeding

Critical. The CronJob of `mint`, which makes the signing keys, has not succeeded for too long.

Runbook: [SessionMintNotSucceeding](how-to/alerts/sessionmintnotsucceeding.md).

### SessionAuditDropped

Critical. session could not send an audit record, and while it cannot, nobody can sign in.

Runbook: [SessionAuditDropped](how-to/alerts/sessionauditdropped.md).

### SessionStoreWriteFailed

Critical. session cannot write to its store, so people cannot sign in or out.

Runbook: [SessionStoreWriteFailed](how-to/alerts/sessionstorewritefailed.md).

### SessionDataKeyMissing

Critical. A data key is gone from the store, so people cannot sign in. First find out why, before any repair.

Runbook: [SessionDataKeyMissing](how-to/alerts/sessiondatakeymissing.md).

### SessionLogoutRevocationFailed

Warning. Logouts ended the sessions but could not revoke the refresh token at the issuer.

Runbook: [SessionLogoutRevocationFailed](how-to/alerts/sessionlogoutrevocationfailed.md).

### SessionLogoutUnfinished

Warning. session gave up a sign-out before the sessions had ended.

Runbook: [SessionLogoutUnfinished](how-to/alerts/sessionlogoutunfinished.md).

### SessionItemsSkipped

Warning. A server left out items of the store because they do not check out.

Runbook: [SessionItemsSkipped](how-to/alerts/sessionitemsskipped.md).

### SessionMoveUnfinished

Warning. An installation has run for 3 days in a stage of a move of its key formats.

Runbook: [SessionMoveUnfinished](how-to/alerts/sessionmoveunfinished.md).

## Sources

The charts `charts/session` and `charts/session-infra` and the commands `cmd/session` and `cmd/session-signin`. No installation on AWS was run for this page. Checked against the repository: 2026-12-30, without the section Monitoring.
