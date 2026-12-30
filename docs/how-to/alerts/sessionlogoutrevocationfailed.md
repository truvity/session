# SessionLogoutRevocationFailed

Warning. Logouts ended the sessions, but session could not revoke the refresh tokens at the issuer, your sign-in service. Nobody is stopped from using the site. It can wait until morning. [Go to the steps](#4-steps).

## 1. Purpose

At the end, a logout revokes the refresh token again.

A **refresh token** lets session get new tokens for a person. At a logout, session asks the issuer to revoke it (RFC 7009). The alert says that more than 2 logouts of a site failed to do so in 6 hours. Until the token ends at the issuer, it stays valid there. session no longer holds it for an ended session.

## 2. Preconditions

- The chart `session` made the installation.
- You may read logs, and you can reach the issuer's administrator.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| The lines are at level INFO, not ERROR | A search for errors finds nothing |
| session makes one attempt, and does not try again later | Failed tokens stay at the issuer |
| An issuer with no revocation endpoint is not counted | No alert, and nothing is revoked |
| The window is 6 hours | The alert stays for hours after the repair |

## 4. Steps

### Step 1: Read why

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=6h --tail=5000 | grep 'the refresh token'
```

Sample output:

```text
{"time":"2027-01-12T03:02:11Z","level":"INFO","msg":"logout: the refresh token could not be revoked","error":"EXAMPLE"}
{"time":"2027-01-12T03:09:40Z","level":"INFO","msg":"logout: the issuer refused to revoke the refresh token","status":401}
```

| Line | Meaning |
| --- | --- |
| `could not be revoked` | No answer from the issuer: network, egress rules, or a time limit (`exchangeTimeout`). The `error` field says which |
| `refused to revoke`, `status` 401 or 403 | The issuer does not accept the client or its signature, or does not let it revoke |
| `refused to revoke`, `status` 5xx | A fault at the issuer |

This step only reads.

### Step 2: Look at the issuer

Find the revocation endpoint in the issuer's discovery document:

```sh
curl -sS ISSUER/.well-known/openid-configuration | grep -o '"revocation_endpoint":"[^"]*"'
```

`ISSUER` is the `issuer` of the site file. Sample output:

```text
"revocation_endpoint":"https://issuer.example.com/realms/staff/protocol/openid-connect/revoke"
```

With `status` 401 or 403, ask the administrator whether the client may revoke, and whether it authenticates with `private_key_jwt`. Also check that the issuer can read session's keys at `https://HOST/_session/jwks`, where `HOST` is the site's host.

This step only reads.

### Step 3: Repair

Change the issuer's setting, or the egress rule, that step 1 pointed to. If you raise `exchangeTimeout`, change it in [a values file that holds all current values](sessionsitebusy.md#step-3-add-room) and run `helm upgrade`. The proxy's check timeout must stay longer (see [Envoy](../../install.md#envoy)).

Roll back the same way: restore the earlier value, or `helm -n NAMESPACE rollback RELEASE REVISION`, not across a change of `keys.wraps`, `keys.entries` or `keys.dataKeys`.

### Step 4: Check

Sign in and sign out. Step 1 must show no new line.

## 5. Afterwards

- The alert ends by itself once 6 hours hold 2 failures or fewer.
- If the tokens of the failed logouts matter, ask the issuer's administrator to end the sessions of those people, or to revoke their tokens. session's log does not name the people.

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the revocation](../../../internal/signin/signin.go), [logout](../../design.md#8-logout).
