# SessionDataKeyMissing

Critical. A key that session needs to store new sessions is gone from its store, and people cannot sign in (503). Act now, but **first find out why the key is gone**: the wrong repair can bring back sessions that were signed out. [Go to the steps](#4-steps).

## 1. Purpose

At the end, people can sign in again, and the store holds nothing old that was put back.

A **data key** seals what session writes to its **store** (DynamoDB, PostgreSQL, or a driver over a socket). The store holds the data keys too, wrapped. The alert says that a server answered a sign-in with 503 for the reason `rotate`. That server has used a newer data key than the newest one in the store. It then seals nothing new for that purpose. What was sealed under an older key still opens.

One refused sign-in is enough for the alert. The refusal does not end by itself, unless the missing item comes back.

When the purpose is `session-record`, people who are signed in notice it too:

- Active people are signed out at the site's `idle` limit, because session cannot write that they were there.
- A sign-in token that ends is not renewed. Such a request is a 503 with the reason `rotate`. The refresh token is not used, so it still works after the repair.

## 2. Preconditions

- The chart `session` made the installation. On one machine, take the commands from [signing keys](../../key-rotation.md#rotating-the-data-keys).
- You may read logs, restart the Deployment, and run a command in a server pod.
- You can ask the people who run the store what they did to it.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| After an older copy of the store was put back, a restart or a rotation seems to repair it | Sign-in works, but sessions that were signed out and signing keys that were revoked are valid again |
| A rotation before the restart is too early: the command does not know which key a running server has used | `finished=yes`, and servers still answer 503 |
| One old server is left after the restart | Some sign-ins work, others are 503 |
| The alert ends about 15 minutes after the last refused sign-in, also without a repair | Quiet at night, and 503 in the morning |

## 4. Steps

### Step 1: Confirm

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=1h --tail=-1 --prefix | grep 'the newest data key is gone from the store'
```

Sample output, shortened:

```text
[pod/session-7c9d8b5f4-4kq2m/session] {"time":"2027-01-12T03:02:11Z","level":"ERROR","msg":"the newest data key is gone from the store, and this server answers 503 ...","site":"docs","purpose":"session-record","reason":"rotate"}
```

| You see | Do this |
| --- | --- |
| A line in the last 10 minutes | Note the site, the purpose and the first time. Go to step 2 |
| Only older lines | A server writes the line at most once in 10 minutes for each site and purpose, and only when it needs the key. Go to step 2, also when a sign-in of your own works: an older copy of the store can be behind it |
| No line | Look further back, or in your log system. The alert names the site |

This step only reads.

### Step 2: Find out why the key is gone

Ask the people who run the store: was it restored, copied, moved, or switched to another server shortly before the first line? Then look yourself.

For DynamoDB (needs the AWS CLI):

```sh
aws dynamodb describe-table --table-name TABLE --query 'Table.[CreationDateTime,RestoreSummary]'
```

Sample output of a table that was restored:

```text
[
    "2027-01-12T02:41:07.112000+00:00",
    {
        "SourceTableArn": "arn:aws:dynamodb:eu-example-1:000000000000:table/session",
        "RestoreDateTime": "2027-01-11T02:00:00+00:00",
        "RestoreInProgress": false
    }
]
```

For a table that was never restored, the second value is `null`, and the first is the day of the installation. A restored table keeps its `RestoreSummary` for ever, so look at the time: only a table that was made shortly before the first log line, and was not emptied since, is the cause. For PostgreSQL, look for a restore from a backup, and for a failover to a server that lacked the last writes.

The signing keys show an older copy too. Run `session ring show`: take the whole command from `helm get notes RELEASE -n NAMESPACE`, under "The signing keys, from inside a server pod". Then read what `mint` made. The cluster keeps only the last few runs, about 3 hours: search the last two days in your log system. Finding nothing here proves nothing.

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=mint --tail=-1 | grep '^minted'
```

Sample output:

```text
minted site=docs purpose=identity-header generation=20438 kid=EXAMPLE state=pre_published request_id=EXAMPLE
```

| What you find | The case | Do this |
| --- | --- | --- |
| The table was restored, or the database went back to an earlier state, shortly before the first log line | **An older copy** | Step 3 |
| A key that you revoked is `active` or `pre_published` again in `session ring show` | **An older copy** | Step 3 |
| `mint` made the same generation of one purpose twice, and nobody revoked a key between | **An older copy** | Step 3 |
| Somebody, or a clean-up job, deleted items, and the rest of the store is current | **One item is missing** | Step 4 |
| The deleted item is back already, and step 1 shows no new line | **The item came back** | Step 5. There is nothing to repair |
| You cannot tell | Treat it as an older copy | Step 3 |

This step only reads.

### Step 3: An older copy was put back: empty the store

**Do not rotate, and do not only restart.** The copy holds sessions that were signed out and signing keys that were revoked. An empty store is the only safe way back.

Everybody must sign in again, and this cannot be undone. Follow the four steps of [when the store is lost](../../choose-installation.md#when-the-store-is-lost), in their order: stop every server, empty the store, run `session mint` once, start the servers. Then go to step 5.

### Step 4: One item is missing: restart all servers, then rotate once

Restart the servers. This is a rolling restart, so people who are signed in go on:

```sh
kubectl -n NAMESPACE rollout restart deploy/NAME
kubectl -n NAMESPACE rollout status deploy/NAME --timeout=10m
kubectl -n NAMESPACE get pods -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server
```

Sample output of the last command:

```text
NAME                      READY   STATUS    RESTARTS   AGE
session-6f5b9c7d8-2xk9p   1/1     Running   0          58s
session-6f5b9c7d8-w7n4t   1/1     Running   0          31s
```

| You see | Do this |
| --- | --- |
| Only new pods | Sign-in works again. Go on |
| A pod that is `Terminating`, or an old one | Wait until it is gone. It still knows the missing key |
| New pods do not become ready | The old ones go on. Follow [SessionDown](sessiondown.md), step 2 |

Then make new data keys, **once**. Take the command of `session ring show` from `helm get notes RELEASE -n NAMESPACE`, and write `session data-keys rotate` in place of `session ring show`:

```sh
kubectl -n NAMESPACE exec deploy/NAME -c session -- session data-keys rotate ... </dev/null
```

Sample output:

```text
rotated site=docs purpose=session-record generation=3 finished=yes
rotated site=docs purpose=signin-record generation=3 finished=yes
nothing to rotate site=docs purpose=exchanged: it has no data key yet
```

| The line says | Do this |
| --- | --- |
| `finished=yes`, or `nothing to rotate` for a purpose | Done |
| `not finished ... run the command again` | Run the same command again. That is safe |
| `failed ...` | Repair what the line names, and run it again |
| `nothing was rotated`, for the site of the alert | The flags are not those of the server. Take them from the notes again |
| `nothing was rotated`, for a site that nobody has used yet | Nothing. The other sites are done |

[Rotating the data keys](../../key-rotation.md#rotating-the-data-keys) explains every line. The command signs nobody out, and there is nothing to roll back. **Never put the missing item back after it**, also not from a backup.

### Step 5: Check

Sign in, open a page, and sign out. Run step 1 again after 15 minutes: no new line may appear.

## 5. Afterwards

- The alert ends about 15 minutes after the last refused sign-in. The sign-in of step 5 is the proof.
- People who were signed out at the idle limit must sign in again.
- [SessionStoreWriteFailed](sessionstorewritefailed.md) and [SessionCheckUnavailable](sessioncheckunavailable.md) (reason `rotate`) can fire together with this alert. They end with the same repair.
- Stop what removed the key: a clean-up job, or a restore. Only session deletes from its store, and the store [needs no backup](../../choose-installation.md#when-the-store-is-lost).

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the log line](../../../cmd/session/stage.go), [the command](../../../cmd/session/datakeysrotate.go), [the decision](../../decisions/0077-an-operator-rotates-the-data-keys.md).
