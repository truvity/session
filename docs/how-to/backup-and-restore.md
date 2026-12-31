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
| Anchor key (`--anchor-client-assertion` sites) | AWS KMS, or a software key file [beside the wrapping key](../one-machine.md#what-does-not-work-in-this-form) | New key, registered at the issuer | Protect from deletion. **Keep a copy of a file** |
| Site files, policy, start-up settings | Chart values, files or AppConfig | `serve` cannot run as before | **Yes.** `--root-installation` exactly: a pair made under one string does not open under another. `--revoked-kid` too |
| Audit records | Not in session: at your audit writer, or queued until written | session cannot remake them | **Yes**, at the writer |

### Old audit records

Records name a person by a pseudonym from that month's key. Without it the person gets a new one. No session command turns a person into a pseudonym or back.

## Why an old copy is worse than an empty store

session believes an old store: it does not check its age.

| In the old copy | What session does |
| --- | --- |
| A session ended since | Accepts it if its last recorded use is under `session.idle` old, and while it stays in use, until `session.max`. After a back-channel logout the browser may still have the cookie. A token refresh refused with `invalid_grant` ends it |
| A signing pair revoked since | Back in its earlier state until its day ends. A `--revoked-kid` stays refused |
| Without the data key of a later rotation | A server that used it answers 503, reason `rotate`. After a restart the old key seals again |
| Without the `jti` record of a later logout token | Takes the token again until it expires. It ends the sessions of its `sid`; without a `sid`, those of its subject begun up to a minute after its `iat` |
| A sign-in state used since | Takes it once more within 10 minutes of its start, only with a kept copy of the binding cookie and a code the issuer accepts |
| Without the record of a later logout | No longer refuses a sign-in that was under way at that logout |

If somebody restored a copy, empty the store ([how to tell](alerts/sessiondatakeymissing.md#step-2-find-out-why-the-key-is-gone)).

## After a lost store

Keep this order, even if session seems to recover by itself. Otherwise the next `serve` that starts refuses with `no data key is made for a ring that is in use` (ignore the `--entries unproven` run that its log suggests).

1. Stop every `serve`, authorizer and `mint` schedule. Wait for a running `mint`.
2. Empty the store, again if `serve` or `mint` already ran on the new one.
3. Run `session mint` once.
4. Start `serve`, then the schedule. Do this on the same UTC day as step 3: a later `mint` retires that day's pairs, and a first `serve` after it refuses. If it does refuse, go back to step 2.

Kubernetes, release `session`. Under another release name the Deployment and the CronJob are named differently: `kubectl -n session get deployment,cronjob` shows them, so put those names in the commands. Under GitOps, set `replicaCount: 0` instead of scaling. Stop:

```sh
k() { kubectl -n session "$@"; }
k patch cronjob session-mint -p '{"spec":{"suspend":true}}' &&
k scale deployment/session --replicas=0 &&
k wait --for=delete pod -l app.kubernetes.io/component=server --timeout=90s &&
running=$(k get pods -l app.kubernetes.io/component=mint --field-selector=status.phase!=Succeeded,status.phase!=Failed -o name) &&
[ -z "$running" ] && echo stopped || echo 'NOT stopped: look, and run again'
```

Empty the store. Then start:

```sh
k delete job mint-now --ignore-not-found &&
k create job --from=cronjob/session-mint mint-now &&
k wait --for=condition=complete job/mint-now --timeout=120s &&
k scale deployment/session --replicas=2 &&   # your replicaCount
k patch cronjob session-mint -p '{"spec":{"suspend":false}}'
```

| Shape | How to stop, empty and start |
| --- | --- |
| DynamoDB | Delete the table and make it again, with the tool that made it: binary keys `pk` and `sk`, expiry on `ttl`. A `session-infra` table has [deletion protection](../install.md#what-stays-after-an-uninstall) |
| PostgreSQL | On the primary: `DROP SCHEMA IF EXISTS atoom_store CASCADE`; it drops the grants too. Put your `--postgres-schema` for `atoom_store`, and the role of `serve` for `session`. A role that may create them gets the tables from `mint`. Otherwise [make them with `store-postgres schema`](../one-machine.md#postgresql-the-connection-string-and-the-tables), then `GRANT USAGE ON SCHEMA atoom_store TO session; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA atoom_store TO session;` |
| One machine | Make a lost [role and database](../one-machine.md#install) again. Then `systemctl stop session-mint.timer session-mint.service session.service && runuser -u postgres -- psql -d session -qc 'DROP SCHEMA IF EXISTS atoom_store CASCADE' && systemctl start session-mint.service && systemctl start session.service session-mint.timer` |
| AWS Lambda | Reserved concurrency 0 on both functions; empty the DynamoDB table as above; run `mint` where you run it; give the concurrency back. Not tested |
| Trials | In a cluster, delete the `postgres` pod. On your computer, start again: no `mint` |

**What people notice:** an outage, then a new sign-in for everybody. Readers of `/_session/jwks` follow the new pairs: apps may keep old keys for 5 minutes, and Keycloak rereads at most once in 10 seconds, answering 502 until then.

**Check:** `/healthz`; [`session ring show`](../key-rotation.md#session-ring) has an `active` pair; one sign-in and one sign-out.

## After a lost root key

**The root is not lost** (nor a wrapping key) if it is disabled or denied, OpenBao or the key service is sealed or unreachable, it waits for deletion (`aws kms cancel-key-deletion`, `aws kms enable-key`), or its backup can restore it. Repair that and touch nothing else. Only if the key cannot come back:

1. Stop every `serve`, authorizer and `mint`.
2. Make a new root with the [rights and encryption context](../key-rotation.md#what-the-deployment-provides) of the old one, under the same alias, or name it with `--root-key`.
3. Empty the store, or `mint` leaves today's pairs, which no longer open.
4. Run `session mint` once, start `serve` the same UTC day, and check.

## Tested, and not

| Test | Runs on | What it does |
| --- | --- | --- |
| [`just test-shapes`](../../hack/shapes-in-kind.sh): weekly and on some pull requests; gates no merge | One-node kind: DynamoDB Local or PostgreSQL, a KMS double or software key driver | Empties the store, takes the four steps, signs in: old session refused, new key ids |
| `just test-one-machine` (CI) | Containers, PostgreSQL | Drops the schema and wrapping key file; `serve` starts only after `mint`. No sign-in |
| `just test-one-machine-systemd` (CI) | A CI runner's systemd | Empties the database, then signs in with a stand-in key service |

**Not tried:** real AWS or Lambda, a real key service or OpenBao, a lost root or wrapping key alone, an old copy, GitOps or ACK.
