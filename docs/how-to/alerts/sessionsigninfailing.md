# SessionSignInFailing

Warning. New sign-ins of a site fail at the call to the issuer, your sign-in service. People who are signed in are usually not affected, but when session cannot sign, routes with an identity header or a token exchange can answer 503. Try one sign-in now. If yours fails too, nobody new can get in: repair it now. If yours works, it can wait until morning. [Go to the steps](#4-steps).

## 1. Purpose

At the end, a sign-in of the site works again.

The alert says that at least 3 sign-ins failed with `outcome="issuer"` in about 10 minutes, and none succeeded in 15. A sign-in has two calls to the issuer: the **pushed authorization request** (PAR), which starts it, and the redemption of the code, which ends it. session signs a **client assertion** (a signed proof of who it is) before each call.

## 2. Preconditions

- The chart `session` made the installation.
- You may read pods and logs, and run a command in a server pod.
- You can reach the issuer's configuration or its administrator.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise. `HOST` is the site's host.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| The fault is not always the issuer's: session cannot sign its assertion | `a signing pair of the ring cannot be opened` in the log |
| On a quiet site, one client with bad codes can set the alert off | Only `reason="token"` rises, and your own sign-in works |
| A restart loses no sessions but does not repair the issuer, and a new server needs a signing pair and a key store to start | Pods that do not start |

## 4. Steps

### Step 1: Sign in yourself

Open `https://HOST/` in a private window and sign in. If it works, read step 2 to find the odd client, and repair nothing in a hurry. From outside and by schedule, `session-signin check` does this test with a test identity.

Roll back: none.

### Step 2: Read the failed sign-ins

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=30m --tail=1000 | grep 'sign-in path refused'
```

Sample output:

```text
{"time":"2027-01-12T03:02:11Z","level":"INFO","msg":"sign-in path refused","step":"par","reason":"status 0","status":502}
{"time":"2027-01-12T03:02:40Z","level":"INFO","msg":"sign-in path refused","step":"callback","reason":"token","status":502}
```

| `step` and `reason` | Meaning |
| --- | --- |
| `par`, `status 0` | The issuer did not answer the pushed authorization request |
| `par`, `status N` | The issuer answered with HTTP status N, for example 401 when it refuses the client |
| `callback`, `token` | The redemption of the code failed |

This step only reads.

### Step 3: Check that session can sign

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --since=30m --tail=1000 | grep 'a signing pair of the ring cannot be opened'
```

With a line, the root key refuses the server: check the key policy, the role, and `keys.rootInstallation`. Without one, run `session ring show`. Take the whole command from `helm get notes RELEASE -n NAMESPACE`. A ring `client-assertion` must have a line with `yes` under `SIGNS`. If it has none, follow [SessionSigningPairsEnding](sessionsigningpairsending.md).

This step only reads.

### Step 4: Check the issuer

1. Does it answer?

    ```sh
    curl -sS -o /dev/null -w '%{http_code}\n' ISSUER/.well-known/openid-configuration
    ```

    `ISSUER` is the `issuer` of the site file. Expect `200`. Your network path differs from the pod's, so also check the egress rules of the cluster.

2. Can it read session's keys?

    ```sh
    curl -sS https://HOST/_session/jwks
    ```

    Expect a JSON document with `keys`. An issuer that reads this address must reach it.

3. Is the client still registered as in [the install guide](../../install.md#register-the-client-at-the-issuer): its id, its `private_key_jwt` authentication, and its redirect addresses? Does the issuer still offer PAR? A recent change at the issuer is a likely cause.

Undo a change at the issuer as its administrator would. For a change of session's values, use `helm -n NAMESPACE rollback RELEASE REVISION`, but not across a change of `keys.wraps`, `keys.entries` or `keys.dataKeys`.

### Step 5: One client with bad codes

If your sign-in works, look which sign-ins fail:

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
curl -s http://127.0.0.1:9090/metrics | grep 'session_signins_total.*outcome="issuer"'
```

Run the second command in another terminal. Only `reason="token"` rising, with callbacks from one client in your proxy's access log, means one client. Block it at the proxy if it matters.

Roll back: remove the block.

## 5. Afterwards

- The alert ends after a sign-in succeeds.
- Related: [SessionIssuerRefusesClient](sessionissuerrefusesclient.md) for token exchanges, [SessionCheckUnavailable](sessioncheckunavailable.md) for refreshes.
- Sign-ins that fail for other reasons (`store`, `key_store`, `rotate`, `audit`) do not fire this alert. `rotate` has its own, [SessionDataKeyMissing](sessiondatakeymissing.md). See [the symptoms](../../monitoring.md#by-symptom).

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [the sign-in](../../../internal/signin/signin.go), [metrics](../../telemetry.md#metrics).
