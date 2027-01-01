# SessionCheckUnavailable

Critical. Part or all of a site's requests are answered 503, so people cannot use the site. Do the steps now. The label `reason` of the alert says where to look. Do not restart the servers, unless the page for the reason `rotate` tells you to. [Go to the steps](#4-steps).

## 1. Purpose

At the end, checks of the site are answered again. A **check** is the question that your proxy asks session for each request.

The alert says that more than `monitoring.rules.unavailablePercent` (1 by default) of the site's checks are answered 503. It counts over 5 minutes, or over 20 minutes for a site with few requests. Checks whose caller went away (`reason="gone"`) are not counted. On a quiet site the alert is sure only from about one failing check in 6 minutes.

## 2. Preconditions

- The chart `session` made the installation.
- You may read pods and logs, forward a port, and run a command in a server pod.
- You can look at the store, at the key service or KMS, and at the issuer, or reach the people who can. The **issuer** is your sign-in service (OIDC).
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| A restart throws away opened keys, which a server keeps in memory for 15 minutes. A new server must reach the key store at once | Pods that do not start, and more 503 than before |
| A store outage shows late, and a key store outage up to 15 minutes late | The fault began before the alert |
| A proxy timeout shorter than session's own hides a hanging store as `gone` | The alert is quiet, and `session_checks_total` with `reason="gone"` rises |
| A client cannot make checks fail by what it sends without a sign-in, only by flooding | 503 for everybody, at high traffic |

## 4. Steps

### Step 1: Confirm the reason

Take `site` and `reason` from the alert. To read the counters of one server, forward a port in one terminal:

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
```

And in a second:

```sh
curl -s http://127.0.0.1:9090/metrics | grep 'session_checks_total.*outcome="unavailable"'
```

Sample output:

```text
session_checks_total{site="docs",outcome="unavailable",reason="store"} 418
session_checks_total{site="docs",outcome="unavailable",reason="key_store"} 0
```

The counters start at 0 when a server starts, and each server has its own. Run the command again after a minute to see which one rises.

Read the log of all servers too:

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=30m --tail=1000 --prefix
```

A failed check writes no log line of its own. These steps only read.

### Step 2: Act by reason

#### store

The session store failed a read, or took longer than `storeTimeout`, or a session's record does not open. Find the store type: `helm -n NAMESPACE get values RELEASE` shows `store.type`. Look at the store's health, capacity, throttling and network path. With `dynamodb`, look at the table and at the server's right to read it. With `postgres`, look at the database and its connections.

A store that was only away needs no more than that. A store that was emptied, replaced or restored from a copy does not repair itself: follow [when the store is lost](../backup-and-restore.md#after-a-lost-store).

Up to 0.14.1, `store` also means that the key store failed (read `key_store` below), or that a data key is gone from the store (`rotate` below). Up to 0.14.1 there is no `session data-keys rotate`: for a data key that is gone, upgrade to a release that has the command, then follow [SessionDataKeyMissing](sessiondatakeymissing.md).

#### key_store

A **data key**, which protects the stored data, could not be made or opened. The wrapping key, or with `keys.dataKeys: under-root` the root key, did not answer or refused the server. Look at the key service or KMS. With a key driver, look at its sidecar: `kubectl -n NAMESPACE logs POD -c key`. An ERROR line starting `a data key cannot be` means a refusal: check the key policy, the role, and `keys.rootInstallation`. It ends by itself when the key store answers again.

#### rotate

The store and the key store answer, but the newest data key that the server has used is gone from the store. It does not end by itself. Follow [SessionDataKeyMissing](sessiondatakeymissing.md), also when that alert does not fire: it needs a refused sign-in. First find out why the key is gone, and rotate nothing before that.

#### identity

The identity header could not be signed. Run:

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --tail=1000 | grep 'a signing pair of the ring cannot be opened'
```

With that line, the root key refused the server: check the key policy, the role and `keys.rootInstallation`. Without it, look whether today's pair exists: follow [SessionSigningPairsEnding](sessionsigningpairsending.md), step 4.

#### exchange

session could not exchange the sign-in token for an API token. Possible causes are that the issuer does not answer, or answers 429 or a 5xx, which the discovery document does not show, that the sign-in token has ended and could not be refreshed (an ended token is not exchanged), that session cannot sign its client assertion (then as `identity`), or that the store fails. Check that the issuer answers (from your machine):

```sh
curl -sS -o /dev/null -w '%{http_code}\n' ISSUER/.well-known/openid-configuration
```

`ISSUER` is the site file's `issuer`. Expect `200`. Your machine's network path is not the pod's: also look at the egress rules. If the store fails on writes, see [SessionStoreWriteFailed](sessionstorewritefailed.md). If the issuer refuses the client, see [SessionIssuerRefusesClient](sessionissuerrefusesclient.md). A refusal of one person is a 403, not this alert. Without `session.refresh_every_route`, a refresh before an exchange that the issuer refuses, other than with `invalid_grant`, also shows as `exchange`.

#### refresh

Only on a site with `session.refresh_every_route`. The issuer does not answer or fails for a while (429 or a 5xx) and the old access token has ended, or it refuses the client at the refresh, or session cannot sign the client assertion (then as `identity`), or the store does not take the refresh lock. Check the issuer as above, then the store.

#### bearer

session cannot read the issuer's keys to verify a bearer token. Check that the issuer and its key set answer, and the egress rules.

#### policy

The policy document in force cannot be evaluated for a request. A WARN line `policy document` is not the cause: it is a document that was not taken, and the old one stays in force. Find the last line that was applied:

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --tail=-1 --prefix | grep '"msg":"policy document"' | grep '"result":"applied"'
```

Its `digest` names the document in force. Publish the document that was in force before it again.

### Step 3: Undo a recent change

If the 503 began with a change of yours, take it back:

```sh
helm -n NAMESPACE history RELEASE
helm -n NAMESPACE rollback RELEASE REVISION
```

Do not roll back across a change of `keys.wraps`, `keys.entries` or `keys.dataKeys`: see [signing keys](../../key-rotation.md). Roll forward again with `helm upgrade` if the rollback does not help, with [a values file that holds all current values](sessionsitebusy.md#step-3-add-room).

## 5. Afterwards

- The alert ends when the share of 503 is under the limit again.
- Sign in once and open a page of the site.
- If the store refused writes, see [SessionStoreWriteFailed](sessionstorewritefailed.md): people may have been signed out.
- If audit records were dropped during the outage, see [SessionAuditDropped](sessionauditdropped.md).

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the check](../../../core/check.go), [metrics](../../telemetry.md#metrics).
