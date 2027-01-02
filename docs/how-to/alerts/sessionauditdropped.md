# SessionAuditDropped

Critical. session could not send at least one audit record. While it cannot send, nobody can sign in, and records of other events are lost for good. Act now. A single lost record while sign-ins work can wait until morning. [Go to the steps](#4-steps).

## 1. Purpose

At the end, audit records reach your audit writer again.

An **audit record** is what session sends for each security event: a sign-in, a logout, a refused request, a change of a signing key. The **transport** carries it to the writer: `nats`, `sqs`, `socket`, or `stdout` for development (`audit.transport` in the values).

| The record of | What happened |
| --- | --- |
| A sign-in | The sign-in was refused with 503. Nothing happened without a record |
| Anything else | It happened, and the record is lost. The next record that arrives carries the number lost since the process started |

With `nats`, session keeps nothing to send later: a record that failed because there was no connection does not arrive when the connection is back. One that had already left when the connection ended, or when the time ran out, may be stored all the same: then a record counted as lost is there, or one says that a sign-in succeeded although it was refused with 503.

## 2. Preconditions

- The chart `session` made the installation.
- You may read pods and logs and forward a port.
- You can look at the transport and the audit writer.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| A restart forgets the count of lost records. The alert does not end at once, because the old pod's increase stays in the 15-minute window, but it can end later without a repair | The alert goes, records are still lost |
| A server starts even when the transport is not there, so `/healthz` answers | Healthy pods, and every sign-in refused |
| Without the wrapping key, the pseudonym in a record cannot be made | Records fail while the transport is healthy |
| Refused requests make records without a sign-in, so a flood can overload a slow transport | Lost records at high traffic |

## 4. Steps

### Step 1: See whether it goes on

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
```

In a second terminal:

```sh
curl -s http://127.0.0.1:9090/metrics | grep -E 'session_audit_dropped_total|session_audit_disconnected'
```

Sample output:

```text
session_audit_dropped_total{site="docs"} 14
session_audit_disconnected 1
```

Run it again after a minute. A rising number means that records are still lost. `session_audit_disconnected 1` means that this server has no connection to NATS now. Each pod has its own numbers. Then look for the lines of lost records, of refused sign-ins and of the connection:

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=30m --tail=1000 | grep -E '"reason":"audit"|audit record|audit connection|NATS failed'
```

Sample output:

```text
{"time":"2027-01-12T03:02:10Z","level":"WARN","msg":"the audit connection to NATS is not up, session goes on trying","reason":"refused","tries":1}
{"time":"2027-01-12T03:02:11Z","level":"INFO","msg":"sign-in path refused","step":"callback","reason":"audit","status":503,"code":"unavailable"}
{"time":"2027-01-12T03:04:00Z","level":"ERROR","msg":"an audit record is lost","site":"docs","event":"back-channel-logout","step":"transport","code":"deadline_exceeded","records":1}
{"time":"2027-01-12T03:05:00Z","level":"ERROR","msg":"the audit record of a signing key's change is lost","site":"docs","purpose":"identity-header","kid":"EXAMPLE","change":"joined","state":"pre_published","code":"unavailable"}
```

| Line | What it says |
| --- | --- |
| `an audit record is lost` | At most one a minute for each site and `event`. `records` is how many were lost since the last such line. `step` is `transport`, or `pseudonym` when the key store or the session store did not give the key for the person's pseudonym in time: then look there and not at the transport |
| `the audit connection to NATS is not up, session goes on trying` | At most one a minute. `refused`: the server does not accept the credentials. `unreachable`: no connection, or no complete one |
| `the audit connection to NATS ended, session connects again`, then `... is back` | Normal when `away_ms` is small. With `reason` `expired` the token of the connection had reached its end, which happens again and again where tokens are renewed. Connections that last under 10 seconds have these lines at most once a minute |
| `a fault on the audit connection to NATS` | At most one a minute for each `reason`. `permission`: the credentials may not publish to `audit.nats.subject`, or not receive the answer. `other`: any other fault, of the server or of session's own side, such as a write that failed. Look at the lines after it: when the connection comes back, there is nothing to do |
| `NATS failed`, then `NATS works again` | A record that was sent on a connection that stayed up failed, with the call and the error; and the first that was sent after it. One line for a run of failures. A record that waited for a connection, or was on its way when one ended, has no such line when its time runs out: a best-effort one has `an audit record is lost`, and a sign-in is refused with 503 |
| `the audit connection to NATS is closed for good` | session does not connect again. Restart this pod |

These steps only read.

### Step 2: Check the transport

`helm -n NAMESPACE get values RELEASE` shows `audit.transport`.

| Transport | Look at |
| --- | --- |
| `nats` | The NATS server answers, a JetStream stream captures `audit.nats.subject`, and the credentials of `audit.nats.credsSecret` or `tokenSecret` are accepted. session creates no stream |
| `sqs` | The queue `audit.sqs.queueUrl` exists, and the server's role may `sqs:SendMessage` to it. With the chart `session-infra`, set `aws.roles.server.auditQueueArn` |
| `socket` | The sidecar: `kubectl -n NAMESPACE logs POD -c audit`, and the writer behind it |

Then look at the egress rules of the network policy, and at the writer's own health.

This step only reads.

### Step 3: Repair

Correct the transport, the rights, or the writer. If the value was wrong, change it with `helm upgrade` and [a values file that holds all current values](sessionsitebusy.md#step-3-add-room). Roll back with `helm -n NAMESPACE rollback RELEASE REVISION`, not across a change of `keys.wraps`, `keys.entries` or `keys.dataKeys`.

If the transport was only slow once, there is nothing to repair. session waits about 1 second for a best-effort record and 10 seconds for a sign-in's.

### Step 4: Check

Sign in once, and see the record arrive at the writer. The counter must stop rising.

## 5. Afterwards

- The alert ends 15 minutes after the last lost record.
- Note the time span of the outage. The records of that span, except sign-ins, are missing for good.
- Tell the people who own the audit log. They may need to reconstruct from the issuer's log and the proxy's access log.

## How the connection to NATS behaves

Background for `--audit-nats`. You do not need it for the steps.

**The connection ends regularly**: a NATS server closes it when the token that opened it expires.

- session waits at most 0.2 seconds before the first attempt to connect again (longer when the connection had lasted under 10 seconds), and then at growing and random distances of at most 4 seconds. The time away is that wait and the time to connect.
- It reads the credentials' file at each attempt, and never gives up, also when the server refuses the credentials.
- A record that was on its way when the connection ended is sent again with the same message id: a stream keeps one of the two when the second comes within its duplicate window, and after that the writer drops the second by its id.
- While there is no connection, a record is not handed to the NATS library: session holds it and sends it as soon as the connection is up. So a reconnect within the record's time, 1 second for a best-effort record and 10 for a sign-in's, loses nothing. When the connection is away for longer, a best-effort record is counted as lost after its second, and a sign-in is refused with 503 after its 10 seconds. **Neither arrives later.** Only a record that had left before that, whose answer did not come, may be stored: so the count of lost records is an upper limit.
- Before the first connection of a process nothing is published: a record waits for the connection, a best-effort one for its second, and so does the answer to its check.
- What is on the way to a server that died without closing the connection is noticed only by the pings of the connection, after minutes.

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the design of audit](../../design.md#audit), [the emitter](../../../internal/audit/audit.go).
