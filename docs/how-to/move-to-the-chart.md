# Move an installation from your own manifests to the chart

At the end, the pods of the chart `session` serve your sites, your own manifests are gone, and the people who were signed in still are. The chart is installed beside what runs, under another release name. Both use the same store and the same keys. Traffic moves in one step, and you can move it back.

**Tried once, on a test cluster only.** On a one-node [kind](https://kind.sigs.k8s.io) cluster, with Envoy in front, the gRPC check and the way of the Service's selector, about 8,600 requests of a signed-in session were sent during the install, the move, going back, the second move and the removal. All were answered, and the sessions stayed. **Not tried:** DynamoDB and KMS of AWS, ServiceAccounts bound to a cloud identity, a gateway controller, the way of the gateway's backend, several nodes, a GitOps tool, a real audit queue or stream. Nobody has moved a real installation yet, so move a test installation of yours first.

## When it applies

- You run `session serve` and `session mint` in Kubernetes from manifests or a template of your own.
- Your store is one that the chart takes: DynamoDB, PostgreSQL, or a store driver over a socket.
- Two sets of pods can use your keys at once. With `keys.wrapping: software`, both mount the same claim.

The chart cannot take your objects over: a Deployment's selector cannot be changed, and Helm refuses an object that it did not make. So the names differ. The examples use the namespace `session`, your objects named `session`, and the release `session-chart`.

## Before you start

1. **Run the chart's version first.** Bring your own manifests to the image of the chart you will install, and let that settle. The chart passes flags of its own version.
2. **Write down what runs:** the arguments of your `serve` and `mint` containers, your Service with its `selector` and `targetPort`, and the selectors of your NetworkPolicies, PodDisruptionBudget and monitors.
3. **Sign in** in a browser, and keep that browser open. This is the session that must survive.

## Keep these equal

The new pods read what the old ones wrote only when these are the same. Take each from the arguments that you wrote down.

| Chart value | Flag | When it differs |
| --- | --- | --- |
| `store.dynamodb.table`, and `AWS_REGION` in `extraEnv`; or the database of `store.postgres.existingSecret` and `store.postgres.schema` | `--dynamodb-table`, `--postgres-dsn-file`, `--postgres-schema` | The new pods see another store. An empty one has no signing pair, so `serve` does not start. After a `mint` on it, it starts, knows no session and publishes other keys |
| `store.socket.sidecar.args` | the store driver's own | As above |
| `keys.dataKeys` | `--data-keys` | The chart's default is `wrapped`. When your data keys lie under the root, say `under-root`, and set `keys.wrapping: ""`. A wrong mode stops the start of `serve`, with `the store does not agree with the flags of this process` |
| `keys.wrapping`, and a `wrapping` entry of `keys.extra` | `--key wrapping=...` | With another wrapping key the data keys of the store do not open. Requests that need one answer 503 |
| the other entries of `keys.extra`, such as `client-assertion-a` of a site | `--key` | The key of that slot is taken from elsewhere. The client assertion is then signed with another key than your issuer knows, or the start fails |
| `checks.grpc`, `checks.http`, `checks.nginx` | `--check-grpc`, `--check-http`, `--check-nginx` | The chart turns on **only the gRPC check**. A proxy that uses the HTTP or the nginx check loses every check at the switch |
| `store.dynamodb.endpoint` | `--dynamodb-endpoint` | The new pods ask another DynamoDB, with the effects of another table |
| `keys.rootInstallation` | `--root-installation` | It is in the encryption context of every call on the root. Pairs do not open, and a key policy that pins it refuses the calls. Under the root, `serve` and `mint` also refuse the store's marker |
| `keys.root.driver`, `keys.root.key` | `--root-key` | The new pods do not open the pairs. A minter on a wrong root can do damage: see [below](#a-minter-on-a-wrong-root) |
| `keys.kmsAliasPrefix`, `keys.kmsEndpoint` | `--kms-alias-prefix`, `--kms-endpoint` | Keys named by alias are not found, or are other keys, with the effects above |
| `installation` | `--installation` | The aliases of both keys carry it, and with wrapped data keys so does every data key. They do not open |
| `sites` | `--site` | The site's name starts its items in the store and names its cookie. Another name means no pairs, and nobody is signed in |
| `keys.anchorClientAssertion` | `--anchor-client-assertion` | The client assertion is signed with another key than your issuer knows, so sign-ins fail, or the start fails on a key that is missing |
| `keys.overlapKeys` | `--overlap-key` | `/_session/jwks` lacks a retired public key that an issuer or an app may still need |
| `keys.revokedKids` | `--revoked-kid` | A key that you refuse by this flag is accepted by the new pods |
| `keys.wraps`, `keys.entries` | `--wraps`, `--entries` | The chart passes `proven` for both, which are the program's own defaults. Set them only when your manifests do |
| `audit.scope` | `--audit-scope` | The records go under another scope in your audit log. session decides nothing by it |
| `audit.nats.*`, `audit.sqs.queueUrl`, `audit.socket.*` | `--audit-*` | When the queue or stream does not take a record, sign-ins answer 503. Another stream that takes it receives records that your writer may not read |
| `config.documents`, `config.existingConfigMap` or `config.appConfig` | the site files and the policy | The site file says the host, the issuers, the client, the lifetimes and the routes. A session of an issuer whose address changed is not accepted. Another policy decides otherwise |
| `extraEnv`, `extraArgs`, `actorToken` | what you set | Whatever you set there, such as a CA, `PGSSLMODE` or a delegated exchange |

## Write the values

Add these to the settings of your installation:

```yaml
nameOverride: session-chart      # always: see "Keep the old selectors off the new pods"
serviceAccount:
  create: false
  name: session                  # your server's ServiceAccount
mint:
  firstRun: false                # the pairs are there; no Job at install
  serviceAccount:
    create: false
    name: session-mint           # your minter's ServiceAccount
```

Keep your ServiceAccounts, so that the cloud identity bound to their names stays. Some settings of your own have a value in the chart ([the chart values](../reference/chart-values.md)):

| You have | Value |
| --- | --- |
| A projected ServiceAccount token as the NATS token | `audit.nats.serviceAccountToken` (only the server mounts it) |
| Different egress for the server and the minter | `networkPolicy.egress.serverRules`, `.mintRules` |
| DNS only to some addresses | `networkPolicy.egress.dnsCIDRs` |
| Other figures of the minter's CronJob | `mint.backoffLimit`, `.timeZone`, `.startingDeadlineSeconds` |
| `maxUnavailable` in the budget | `podDisruptionBudget.maxUnavailable` |
| A label on every object | `commonLabels` |

Render the chart, and compare the `args` of its Deployment and CronJob with what you wrote down, one by one:

```sh
helm template session-chart oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace session --values values.yaml
```

## Keep the old selectors off the new pods

**Always set `nameOverride`.** Without it the chart's pods carry `app.kubernetes.io/name: session`, and a selector of your own that is only that label takes them too: your Service sends them traffic before you have checked them, and with a numeric `targetPort` it also sends requests to each running `mint` pod, where nothing listens; your PodDisruptionBudget and the chart's both cover them, so evictions are refused; your NetworkPolicies apply to them. With `nameOverride: session-chart` none of this happens, and traffic moves only when you move it. Keep it for good: a selector cannot be changed later.

Look for objects **outside** your manifests that name session's pods by their labels, such as an ingress NetworkPolicy of the database, of NATS or of the issuer. Let them accept `app.kubernetes.io/name: session-chart` too, before you install.

## Install beside what runs

```sh
helm install session-chart oci://ghcr.io/truvity/charts/session --version X.Y.Z --namespace session --values values.yaml
kubectl -n session rollout status deployment/session-chart --timeout=10m
```

The chart's NetworkPolicies, `session-chart-server` and `session-chart-mint`, select only the chart's pods. Yours keep protecting the old pods. **Do not remove a policy of yours while a pod that it covers runs.** The chart's policy lets in `networkPolicy.proxyFrom` and `networkPolicy.metricsFrom` and nobody else.

Check the new pods before they get traffic:

1. The log, which is JSON, has `"served":true` for each site, and no warning `a data key of a sign-in is not opened at the start`.

    ```sh
    kubectl -n session logs -l app.kubernetes.io/instance=session-chart,app.kubernetes.io/component=server --tail=-1 | grep -E '"served":|not opened at the start'
    ```

2. `session ring show` lists the same kids in a new pod as in an old one. `helm get notes session-chart -n session` prints the command for a new pod. In an old pod, give it the store, key and audit flags of your `serve` container. With those of `mint` it stops with `an audit transport is required`.
3. The chart's minter runs:

    ```sh
    kubectl -n session create job --from=cronjob/session-chart-mint mint-check
    kubectl -n session wait --for=condition=complete --timeout=10m job/mint-check
    kubectl -n session logs job/mint-check
    ```

## The minters

Both CronJobs may run at the same time. A ring is written only when it has not changed since it was read, and the minter that comes second finds the pair there and writes nothing. This is not tried on real DynamoDB.

**Suspend your own CronJob only after the chart's minter has succeeded once:**

```sh
kubectl -n session patch cronjob session-mint -p '{"spec":{"suspend":true}}'
```

A run that says `nothing to mint` shows that the minter reaches the store. It does **not** show that it may make a pair under the root. Keep your CronJob, suspended, until the chart's minter has made one, at most a day later. The Job that made it is gone after about three hours (the CronJob keeps three successful Jobs), so the next day compare the kids that `session ring show` lists with those of today: a new kid is the chart's minter's. Or look for its `minted` line in the logs that you collect.

### A minter on a wrong root

A minter does not open a pair. So a minter with a wrong root key, when it comes first for a day, fills that day with a pair that no server can open, the old ones too. **Compare the values before you install.** The repair is to revoke that kid with `session ring revoke`, and then to run `session mint` with the right values ([revoking a key](../key-rotation.md)).

## Move the traffic

Do it when the checks above passed. Choose one way.

**Change the selector of your Service** (the gateway is not touched). The selector and each `targetPort` change in **one** command, so that no moment has the one without the other. The chart's port names are `http` (8080), `check-grpc` (9001), `check-http` (9002), `check-nginx` (9003) and `admin` (9090).

```sh
kubectl -n session patch service session --type=json -p='[
  {"op":"test","path":"/spec/ports/0/port","value":8080},
  {"op":"test","path":"/spec/ports/1/port","value":9001},
  {"op":"replace","path":"/spec/selector","value":{"app.kubernetes.io/name":"session-chart","app.kubernetes.io/instance":"session-chart","app.kubernetes.io/component":"server"}},
  {"op":"add","path":"/spec/ports/0/targetPort","value":"http"},
  {"op":"add","path":"/spec/ports/1/targetPort","value":"check-grpc"}
]'
```

The example is for a Service whose first port is 8080 and whose second is 9001. Look at yours, and write one line for each of its ports. A `test` that does not hold fails the whole command, and nothing changes. Your Service then stays as the front, as an object of yours.

**Or change the gateway's backend in place** to the Service `session-chart`. When a `ReferenceGrant` names the Service, change it first, so that it allows the new one. Then change the route of `/_session/` and the check of your policy. **Never delete or recreate the policy of a live route.** Replacing it leaves the route [unchecked for a while](../proxies.md#changing-the-policy-of-a-live-route-leaves-it-unchecked-for-a-while). Whether a change of its backend alone does the same is not tested: if the app must not be open, take the closed order of that section.

A GitOps tool puts a change by hand back. Make these changes in the source of your manifests.

## Check that it worked

**While an old pod runs, a page that still works proves nothing about the new pods.** Envoy keeps its gRPC connection to an old pod after the Service has changed: in the trial the new pods got no check for over a minute, until the old pods stopped. So stop the old pods first, and then look:

1. Scale your Deployment to zero, and wait until its last pod is gone. Keep the Deployment: it is your way back.

    ```sh
    kubectl -n session scale deployment/session --replicas=0
    ```

2. In the browser that signed in before, reload the site. You are still signed in, and `https://docs.example.com/_session/whoami` answers with who you are.
3. The new pods get the checks: `session_checks_total` on their `/metrics` grows. One of them may get all of them, for the same reason.
4. Sign out and in again. Your audit writer has the record.

When one of these fails, [go back](#go-back).

## Remove the old objects

Keep the ServiceAccounts, the Secrets, the store and the keys, and your Service when it is the front. A GitOps tool that prunes would delete what you only stop rendering: mark these to be kept first.

1. Let your monitoring watch the new pods, before anything is removed. A monitor of yours that selects the old pods finds nothing any more, and then an alert or a dashboard is empty without a word. Turn on the chart's own ([Monitoring](../monitoring.md)) or change the selector of yours, and look for `session_checks_total` of the new pods. The scraper must be in `networkPolicy.metricsFrom`. An alert of yours that names the old `job` follows.
2. Delete your Deployment, which has no pods any more, and your PodDisruptionBudget.
3. Delete your NetworkPolicies.
4. When the chart's minter has made a pair ([how to see it](#the-minters)), delete your CronJob.
5. Delete your old ConfigMap of the site files, unless the chart uses it (`config.existingConfigMap`).

## Go back

Before you remove anything:

1. Give your CronJob `suspend: false`, and see one run succeed.
2. Scale your Deployment up again if you scaled it down, and wait until it is ready.
3. Set your Service's selector and each `targetPort`, or the gateway's backend, back to what you wrote down. For a Service whose selector was `app.kubernetes.io/name: session`, with the target ports `http` and `grpc`:

    ```sh
    kubectl -n session patch service session --type=json -p='[
      {"op":"test","path":"/spec/ports/0/port","value":8080},
      {"op":"test","path":"/spec/ports/1/port","value":9001},
      {"op":"replace","path":"/spec/selector","value":{"app.kubernetes.io/name":"session"}},
      {"op":"add","path":"/spec/ports/0/targetPort","value":"http"},
      {"op":"add","path":"/spec/ports/1/targetPort","value":"grpc"}
    ]'
    ```

4. Reload the site. For the same reason as above, the proxy may stay on a new pod until that pod stops.
5. `helm uninstall session-chart -n session`. It does not remove your ServiceAccounts, the store or the keys.

Sessions made through the chart's pods stay, because the store is the same. After you have removed your objects, going back means applying your manifests again, and then the same steps.
