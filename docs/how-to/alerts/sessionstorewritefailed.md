# SessionStoreWriteFailed

Critical. session reads its store but cannot write to it. People may be unable to sign in or out, and are signed out at the idle limit although they are active. Act now. [Go to the steps](#4-steps).

## 1. Purpose

At the end, writes to the session store succeed again.

The **store** keeps sessions: DynamoDB, PostgreSQL, or a driver over a socket (`store.type`). The alert says that for 15 minutes more than 2% of the checks of a site failed to write to it. A **check** is your proxy's question for each request. Refused requests, bearer callers and callers that went away are not counted.

When every write is refused:

- Nobody can sign in. A person's logout answers 503 and does not end the session.
- Logouts that the issuer sends fail too. session tries for 2 minutes and then gives up, so a person disabled at the issuer can stay signed in.
- A route with `mode: exchange` answers 503 (reason `exchange`) once its cached token ends.
- With `refresh_every_route`, every route with a session answers 503 (reason `refresh`) once the sign-in token is due.
- People are signed out at the `idle` limit. Until then their other requests pass, unless the line above applies, and public routes pass.

[SessionDataKeyMissing](sessiondatakeymissing.md) can fire together with this alert: then follow that page first, because the store itself may be healthy.

## 2. Preconditions

- The chart `session` made the installation.
- You may read logs and forward a port.
- You can look at the store and its access rights.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| The alert can end without a repair, when the last session ended and no check writes | Quiet, but sign-in fails |
| It needs 3 failures in 10 minutes | A quiet site gets no alert although writes fail |
| It stays silent when more than about 98% of the checks are of public routes, which write nothing | No alert on a busy public site |
| A single write slower than `storeTimeout` counts as a failure | A few failures at a busy store |
| A restart does not make the store accept writes | Nothing better |

## 4. Steps

### Step 1: Confirm

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
```

In a second terminal:

```sh
curl -s http://127.0.0.1:9090/metrics | grep -E 'session_idle_refresh_failed_total|session_exchange_cache_write_failed_total'
```

Sample output:

```text
session_idle_refresh_failed_total{site="docs"} 212
session_exchange_cache_write_failed_total{site="docs"} 4
```

Rising numbers mean that writes still fail. Each server counts from its own start. Also try a sign-in of your own: it needs a write.

This step only reads.

### Step 2: Look at the store

`helm -n NAMESPACE get values RELEASE` shows `store.type` and, with DynamoDB, `store.dynamodb.table`.

| Store | Look at |
| --- | --- |
| `dynamodb` | The table is active and not throttled. The server's role allows `dynamodb:PutItem`, `dynamodb:DeleteItem` and `dynamodb:ConditionCheckItem`, and the key policy of the table allows it, if you set one |
| `postgres` | The disk is not full, the database is not read-only (for example after a failover), and the user may insert, update and delete. With durability `required` and two instances, writes stop while the second one is away |
| `socket` | The driver's log: `kubectl -n NAMESPACE logs POD -c store`, then the database behind it |

For DynamoDB, one quick check (needs the AWS CLI):

```sh
aws dynamodb describe-table --table-name TABLE --query Table.TableStatus
```

Sample output:

```text
"ACTIVE"
```

The command only reads.

### Step 3: Repair

Correct the right, the capacity, the disk or the failover, at the store. Undo a change that began it the way you made it. For a chart change, use `helm -n NAMESPACE rollback RELEASE REVISION`, not across a change of `keys.wraps`, `keys.entries` or `keys.dataKeys`.

Do not empty the store to repair a write: that ends every session and removes the signing pairs. Only a store that was already emptied, replaced or restored from a copy is different: follow [when the store is lost](../../choose-installation.md#when-the-store-is-lost).

### Step 4: Check

Sign in, then sign out. Run step 1 again: the numbers must stop rising.

## 5. Afterwards

- The alert ends about 10 minutes after the last failure, or without a repair (first trap). The check in step 4 is the proof.
- People signed out at the idle limit must sign in again.
- A logout that was given up shows in [SessionLogoutUnfinished](sessionlogoutunfinished.md).

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the rights](../../../charts/session-infra/templates/roles.yaml), [the install guide](../../install.md#without-aws-postgresql).
