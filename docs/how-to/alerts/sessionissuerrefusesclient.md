# SessionIssuerRefusesClient

Critical. The issuer, your sign-in service, answers token exchanges with `invalid_client`. People who are signed in may get no access to the parts of the site that need an API token. Act now. [Go to the steps](#4-steps).

## 1. Purpose

At the end, the issuer accepts session's token exchanges again.

A **token exchange** (RFC 8693) swaps a person's sign-in token for a token for one API. The alert says that at least 3 exchanges of a site got `invalid_client` within about 10 minutes. The issuer gives that code for the client itself, for its signature, and for the audience of a route that it does not know or has disabled.

## 2. Preconditions

- The chart `session` made the installation.
- You may read pods and logs and forward a port.
- You can read session's audit records and the issuer's configuration, or reach the people who can. An **audit record** is what session sends to your audit writer for each security event.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise. `HOST` is the site's host.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| The log of the server does not tell the causes apart | Only the audit records name the audience |
| This alert counts exchanges only | A refused sign-in shows in [SessionSignInFailing](sessionsigninfailing.md), a refused refresh in [SessionCheckUnavailable](sessioncheckunavailable.md) |
| A restart of session does not change what the issuer accepts | Same error after it |
| Readers keep the key set for up to 300 seconds | A new key is not seen at once |

## 4. Steps

### Step 1: See that it goes on

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
```

In a second terminal:

```sh
curl -s http://127.0.0.1:9090/metrics | grep 'session_exchange_refused_total.*invalid_client'
```

Sample output:

```text
session_exchange_refused_total{site="docs",code="invalid_client"} 27
```

Each server counts for itself from its start. A number that still rises means the refusals go on. This step only reads.

### Step 2: One audience, or all

In your audit records, look for the action `session.token-exchange` with a failure outcome. Group them by the audience.

| What fails | Likely cause | Where to look |
| --- | --- | --- |
| One audience, others succeed | The issuer does not know the audience, or has disabled it | The audience at the issuer, and the route of the site file that names it |
| All audiences | The issuer refuses the client or its signature | Step 3 |

This step only reads.

### Step 3: Check the client

1. The client is registered at the issuer under the id of `client.id` in the site file, with `private_key_jwt`. Its registration and addresses are in [the install guide](../../install.md#register-the-client-at-the-issuer). Token exchange must be allowed for it.
2. The issuer can fetch session's keys, or has them registered:

    ```sh
    curl -sS https://HOST/_session/jwks
    ```

    Expect a JSON document with `keys`. An issuer that reads this address must reach it, through its own network.

3. The key that signs is in that document. Run `session ring show` (the whole command is in `helm get notes RELEASE -n NAMESPACE`). The `KID` of the `client-assertion` line with `yes` under `SIGNS` must be among the `kid` values of the document. An issuer with a registered copy of the keys needs the new one.

Sample `ring show` output:

```text
PURPOSE           SLOT  GENERATION  STATE   SINCE                 SIGNS  KID
client-assertion  -     20437       active  2027-01-12T00:00:00Z  yes    EXAMPLE
```

This step only reads.

### Step 4: Repair

Correct what step 2 and 3 found, at the issuer or in the site file. To change the site file, use `helm upgrade` with [a values file that holds all current values](sessionsitebusy.md#step-3-add-room), or update your ConfigMap and restart:

```sh
kubectl -n NAMESPACE rollout restart deploy/NAME
```

Restart only for a change of the site file, not to repair the refusal. Roll back a chart change with `helm -n NAMESPACE rollback RELEASE REVISION`, not across a change of `keys.wraps`, `keys.entries` or `keys.dataKeys`. Roll back a change at the issuer as its administrator would.

## 5. Afterwards

- The alert ends about 15 minutes after the last refusal.
- Open a page that needs an API token, signed in as a person who may use it.
- Tell the issuer's owner what changed, if it was a change at the issuer.

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [token exchange](../../design.md#7-per-api-tokens-rfc-8693), [metrics](../../telemetry.md#metrics).
