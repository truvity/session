# SessionLogoutUnfinished

Warning. session gave up a sign-out before the sessions had ended, so a person who signed out, or whom the issuer signed out, may still be signed in. It can wait until morning, unless the sign-out was for a security reason, such as a disabled account. Then act now. [Go to the steps](#4-steps).

## 1. Purpose

At the end, the cause is repaired and, where needed, the sign-out has happened.

There are two kinds of sign-out. The **back-channel logout** is sent by the issuer, your sign-in service, to session. A **person's logout** is their own request to session. session tries each for up to 2 minutes.

The session may then go on until its idle or maximum limit, or until a refresh that the issuer refuses.

## 2. Preconditions

- The chart `session` made the installation.
- You may read pods and logs, and you can look at the session store.
- You can reach the issuer's administrator.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| The line never names the person | No way to find the person from session's log |
| session has no command to end one session | Only the issuer, or an emptied store, which ends every session |
| Where the store applied the delete but never confirmed it, a second sign-out finds no session and answers 200 | No logout record, and the refresh token is not revoked at the issuer |
| A server that stops while it gives up is usually not scraped | Only its ERROR line remains |

## 4. Steps

### Step 1: Read why

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=2h --tail=2000 --prefix | grep -E "back-channel logout|person's logout"
```

Sample output:

```text
{"time":"2027-01-12T03:02:11Z","level":"ERROR","msg":"back-channel logout: given up","issuer":"https://issuer.example.com","sessions_ended":false,"tries":14,"error":"EXAMPLE"}
{"time":"2027-01-12T03:05:02Z","level":"ERROR","msg":"person's logout: given up","step":"delete","reason":"store","timeout":true,"try":14}
```

| Line | Meaning |
| --- | --- |
| `back-channel logout: given up` | The issuer's logout did not finish. `sessions_ended` says whether the sessions had ended |
| `person's logout: given up` | A person's logout did not finish. `reason` is `store` or `key_store` |
| `... too many are running, this one is not done` | Many logouts were waiting at once, so this one was refused. Often the store is slow |
| `person's logout: not done, the session could not be read` | The session could not be read. The person was answered 503 and can sign out again |
| `... panic` | A fault in session. Keep the `stack` field and report it |

This step only reads.

### Step 2: Repair the store

Find the store type with `helm -n NAMESPACE get values RELEASE` (`store.type`). Then look at its health and capacity, at its right to write and delete, and at the network path. With `dynamodb`, the server needs `dynamodb:DeleteItem`, `dynamodb:PutItem` and `dynamodb:Query`. With `reason` `key_store`, look at the key service or KMS instead. Up to 0.14.1, `store` also covers the key store: look at both.

A change of rights or capacity is rolled back the way you made it. Do not restart the servers to repair a store: a restart does not make the store answer.

### Step 3: Finish the sign-out, where it must end now

- **The issuer's logout:** ask the issuer's administrator to send the logout again.
- **A person's own logout:** they were answered 503 and can sign out again.
- **A disabled account:** disable it at the issuer. On a site with `refresh_every_route`, access ends when the sign-in token ends. Otherwise it ends at the next refresh the issuer refuses, or at the session's limits.

A sign-out cannot be rolled back. It is what was asked for.

### Step 4: Check

Wait for a logout that you can follow, and see that no ERROR line appears. To count:

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
curl -s http://127.0.0.1:9090/metrics | grep session_logout_unfinished_total
```

`NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise. Run the second command in another terminal. The number must not rise.

## 5. Afterwards

- The alert ends by itself after an hour without a new give-up.
- If the sign-out was a security matter, record that a session may have lived on, and for how long. The site file's `session.idle` and `session.max` give the upper limit.
- If the store failed writes too, see [SessionStoreWriteFailed](sessionstorewritefailed.md).

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [decision 0072](../../decisions/0072-session-finishes-the-issuers-logout-itself.md), [decision 0074](../../decisions/0074-session-finishes-the-persons-logout-too.md).
