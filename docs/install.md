# Install session on Kubernetes

At the end, session runs in your cluster, your proxy asks it about each request, and a person can sign in. The path below uses AWS: DynamoDB for the store and AWS KMS for the keys. [Without AWS](#without-aws-postgresql), the store can be PostgreSQL.

**Sign-ins need a queue for security records and a writer that reads it.** You bring both. When the queue does not take a record, session refuses the sign-in with 503. The service starts and looks healthy all the same.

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

Every shape needs a [site file](#write-the-site-file), a [client at an issuer](#register-the-client-at-the-issuer), one store, a root key and a wrapping key, an audit transport with a writer, and a [proxy](proxies.md). The issuer must accept a client with a key (`private_key_jwt`); session is tested with Keycloak. Other shapes: [One machine](one-machine.md), [AWS Lambda](lambda.md).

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

### Choose the release and the names

Take the newest version from the [releases](https://github.com/truvity/session/releases), without the `v`. The commands write it as `X.Y.Z`. Read the [changelog](../CHANGELOG.md): below 1.0 a new minor version can break an installation.

Choose two names once:

| Name | Value on this page | Where it goes |
| --- | --- | --- |
| Installation name | `docs` | `site:` in the site file; `session.installation` for `session-infra`; the key aliases `alias/session/docs/root` and `alias/session/docs/wrapping` |
| Root string | `devel/example-session-docs` | `keys.rootInstallation` for `session`, `session.rootInstallation` for `session-infra` |

The root string must be the same everywhere, character for character. A signing pair made under one string does not open under another. The custom form is `<env>/<vendor>-session-<customer>`; session accepts any printable ASCII without a space.

Result: a version number and two names, written down.

### Write the site file

Copy the text under `config.documents.site` from the [settings file](#kubernetes-with-the-chart) below into `site.yaml`. Set your host, your issuer and your client id. Set `site:` in the site file to your installation name: with one site, the chart `session` looks for the keys under that name (`alias/session/<site>/root` and `/wrapping`). All settings are in [design, section 10](design.md#10-site-configuration), with a full [example](../examples/site.yaml). Then check the file with the program in the image:

```sh
docker run --rm -v "$PWD:/site:ro" ghcr.io/truvity/session:X.Y.Z check --site /site/site.yaml
```

Result:

```text
site file ok
```

### Register the client at the issuer

Make a confidential client with these values:

| Setting | Value |
| --- | --- |
| Client id | `session-docs`, or the `client.id` of your site file |
| Redirect URI | `https://docs.example.com/_session/callback` |
| Post-logout redirect URI | `https://docs.example.com/`, or what `signin.post_logout_redirect` says |
| Back-channel logout URI | `https://docs.example.com/_session/backchannel-logout` |
| Client authentication | Signed JWT, with the key set at `https://docs.example.com/_session/jwks` |

The issuer must be able to read the key set address. An issuer that cannot read a key set by URL needs an [anchor key](key-rotation.md#the-flags) (`--anchor-client-assertion`).

session uses pushed authorization requests (PAR). For an issuer without them, set `par: unavailable` under `client` in the site file.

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

### Kubernetes with the chart

First give your audit writer session's catalogue. Without it, the writer quarantines every record of session.

```sh
docker run --rm ghcr.io/truvity/session:X.Y.Z catalogue --release X.Y.Z > audit-catalogue.json
```

Put the file, unchanged, in your writer's source as the document `audit-catalogue`. Do it again before each upgrade ([design, Audit](design.md#audit)).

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

> **Warning:** adding or replacing the check on a route that serves traffic can let requests reach the app **with no check** for up to about 60 seconds. Read [the closed order](proxies.md#changing-the-policy-of-a-live-route-leaves-it-unchecked-for-a-while) first.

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

### Without AWS: PostgreSQL

PostgreSQL holds the store, **not the keys**. You still need a root key: on AWS KMS, or in a key driver over a socket. [No driver safe for production is tested yet](choose-installation.md#not-supported-yet). A [self-hosted key service](../examples/kubernetes/README.md#a-key-service) is **not production ready**. The software key driver of the [trial](how-to/trial.md#a-trial-with-the-software-key-driver) is for trials only.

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

A set of sidecars that runs is in the [trial](how-to/trial.md).

### Manifests of your own, and several sites

Without the chart, keep this order: store and keys, `session mint` once, `session serve` on the same UTC day ([why](key-rotation.md#moving-to-proven-wraps-and-entries)), then `mint` hourly. The [ports and probes](proxies.md#the-service-and-its-ports) are on the proxy page.

Several sites: [Sites](sites.md). One site without signing pairs stops the start of the whole installation. There is no key rotation to run by hand ([keys](key-rotation.md)). To remove session: [Uninstall](how-to/uninstall.md).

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

The rules for Envoy are now in [Connect your proxy](proxies.md#envoy). The check timeout must be longer than session's store timeout plus its exchange timeout.

## Envoy Gateway

The Envoy Gateway objects are now in [Connect your proxy](proxies.md#envoy-gateway).

### Changing the policy of a live route leaves it unchecked for a while

A change of the check on a route that serves traffic can let requests through unchecked. Read [the whole warning and the closed order](proxies.md#changing-the-policy-of-a-live-route-leaves-it-unchecked-for-a-while).

## nginx

The nginx configuration is now in [Connect your proxy](proxies.md#nginx).

## A developer's local run

The run with the memory store is now in [Try it](how-to/trial.md#a-developers-local-run).

## A trial with the software key driver

The trial in a cluster, for development only, is now in [Try it](how-to/trial.md#a-trial-with-the-software-key-driver).

## What stays after an uninstall

`helm uninstall` leaves the table, the keys and the database. See [Uninstall](how-to/uninstall.md#what-stays-after-an-uninstall).

## Sources

The charts `charts/session` and `charts/session-infra` and the commands `cmd/session` and `cmd/session-signin`. No installation on AWS was run for this page. Checked against the repository: 2026-12-30, without the section Monitoring.
