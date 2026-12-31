# Back up session, and come back after a loss

For operators. **Do not back up the store or restore an old copy.**

## What to back up

| Thing | What is in it | Lost, then what | Back it up? |
| --- | --- | --- | --- |
| Sessions, sign-ins, cached tokens, logout marks | In the store | Everybody signs in again | No |
| Signing pairs and revocations | In the store, wrapped under the root | `session mint` makes new pairs | No |
| Data keys, the pseudonym keys among them | In the store | New ones are made. See [old audit records](#old-audit-records) | No |
| Root key | AWS KMS, key service, OpenBao, or a file (development only) | [No pair opens](#after-a-lost-root-key) | Protect from deletion. Back up a key service or OpenBao by its own means |
| Wrapping key (none under `--data-keys under-root`) | AWS KMS or a software key file | No session opens: empty the store | Not the file: losing it costs a sign-in |
| Anchor key (`--anchor-client-assertion` sites) | AWS KMS | New key, registered at the issuer | Protect from deletion |
| Site files, policy, start-up settings | Chart values, files or AppConfig | `serve` cannot run as before | **Yes.** `--root-installation` exactly: a pair made under one string does not open under another. `--revoked-kid` too |
| Audit records | Not in session: at your audit writer, or queued until written | session cannot remake them | **Yes**, at the writer |

### Old audit records

Records name a person by a pseudonym made with that month's key. Without the key they keep it, but the person gets a new one afterwards. No session command turns a person into a pseudonym or back.

## Why an old copy is worse than an empty store

session does not check its store's age. An empty store refuses everybody; an old one is believed.

| In the old copy | What session does |
| --- | --- |
| A session ended since | Accepts it if its last recorded use is under `session.idle` old, then until `session.max`. After a back-channel logout the browser still has the cookie. A token refresh refused with `invalid_grant` ends it |
| A signing pair revoked since | Back in its earlier state until its day ends. A `--revoked-kid` stays refused |
| Without the data key of a later rotation | A server that used it answers 503, reason `rotate`. After a restart the old key seals again |
| Without the `jti` of a later logout token | Takes the token again until it expires. It ends the sessions of its `sid`, or of its subject those begun up to a minute after its `iat` |
| A sign-in state used since | Takes it again within its 10 minutes, if the binding cookie and the code are accepted |
| Without a later logout mark | Does not refuse a sign-in then under way |

If somebody restored a copy, empty the store ([how to tell](alerts/sessiondatakeymissing.md#step-2-find-out-why-the-key-is-gone)).

## After a lost store

Keep this order, even if session seems to recover by itself: the next `serve` to start would refuse with `no data key is made for a ring that is in use` (ignore the `--entries unproven` run that its log suggests).

1. Stop every `serve`, authorizer and `mint` schedule. Wait for a running `mint`.
2. Empty the store, again if `serve` or `mint` already ran on the new one.
3. Run `session mint` once.
4. Start `serve` on the same UTC day, then the schedule.

Kubernetes, release and namespace `session` (under GitOps, set `replicaCount: 0` in the values instead of scaling):

```sh
k() { kubectl -n session "$@"; }
k patch cronjob session-mint -p '{"spec":{"suspend":true}}'
k scale deployment/session --replicas=0
k wait --for=delete pod -l app.kubernetes.io/component=server --timeout=90s
# now empty the store
k create job --from=cronjob/session-mint mint-now
k wait --for=condition=complete job/mint-now --timeout=120s
k scale deployment/session --replicas=2
k patch cronjob session-mint -p '{"spec":{"suspend":false}}'
```

| Shape | How to stop, empty and start |
| --- | --- |
| DynamoDB | Delete the table and make it again: binary keys `pk` and `sk`, expiry on `ttl`. A `session-infra` table has [deletion protection](../install.md#what-stays-after-an-uninstall) |
| PostgreSQL | On the primary: `DROP SCHEMA atoom_store CASCADE` (your `--postgres-schema`). `mint` makes the tables |
| One machine | `systemctl stop session-mint.timer session.service`; make a lost role and database again; `runuser -u postgres -- psql -d session -qc 'DROP SCHEMA atoom_store CASCADE'`; `systemctl start session-mint.service session.service session-mint.timer` |
| AWS Lambda | Reserved concurrency 0 on both functions, and back |
| Trials | In a cluster, delete the `postgres` pod. On your computer, start again: no `mint` |

**What people notice:** an outage while `serve` is stopped, then a new sign-in for everybody. Issuers and apps that read `/_session/jwks` follow the new pairs; Keycloak does so at most once in 10 seconds, and answers 502 until then.

**Check:** `/healthz`; [`session ring show`](../key-rotation.md#session-ring) has an `active` pair; one sign-in and one sign-out.

## After a lost root key

A KMS key waiting for deletion is not lost: `aws kms cancel-key-deletion`, then `aws kms enable-key`. A gone root opens no pair, and with `under-root` no data key.

1. Stop every `serve`, authorizer and `mint`.
2. Make a new root with the [rights and encryption context](../key-rotation.md#what-the-deployment-provides) of the old one, under the same alias, or name it with `--root-key`.
3. Empty the store, or `mint` leaves today's pairs, which no longer open.
4. Run `session mint` once, start `serve` the same UTC day, and check.

## Tested, and not

| Test | Runs on | What it does |
| --- | --- | --- |
| [`just test-shapes`](../../hack/shapes-in-kind.sh): weekly and on some pull requests; gates no merge | One-node kind: DynamoDB Local or PostgreSQL, a KMS double or software key driver | Empties the store, takes the four steps, signs in: old session refused, new kids |
| `just test-one-machine` (CI) | Containers, PostgreSQL | Drops the schema and wrapping key file; `serve` starts only after `mint`. No sign-in |
| `just test-one-machine-systemd` (CI) | A CI runner's systemd | Empties the database, then signs in with a stand-in key service |

**Nobody has tried:** real AWS or Lambda; a real key service or OpenBao; a lost root; a lost wrapping key alone; restoring an old copy; GitOps or ACK remaking the table or key.
