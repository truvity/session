# Put sign-in in front of a small internal service

For an admin page, a dashboard or a small tool that has no product behind it. At the end, people sign in at your provider, the browser holds one session cookie and no token, your service reads the person's groups from a signed header, and a sign-out at the provider ends access within minutes.

| You need | How session gives it |
| --- | --- |
| One cookie | `__Host-<site>` holds a random session id. A sign-in also sets a short-lived cookie that it clears at the end |
| No token in the browser | The tokens stay on the server. Your service gets none either |
| Access ends after a sign-out at the provider | [Two mechanisms](#how-fast-access-ends): set up both |
| Roles from a groups claim | `groups` of the ID token is in the identity header of each request |

## Before you start

- An installation of session with its store, root key and audit writer ([choose one](../choose-installation.md)). One installation serves [several sites](../sites.md).
- A gateway that [asks session](../proxies.md) about each request to your service, and routes `/_session/` to session.
- A provider that puts `groups`, a list of names, into the ID token.

## Steps

1. [Register a client](../install.md#register-the-client-at-the-issuer) at the provider, **with the back-channel logout URI**.
2. At the provider, give that client's access tokens a short lifetime, such as 5 minutes. Do not add `offline_access` to the scopes: such a refresh token is meant to outlive a sign-out.
3. Write the site file, and check it with `session check --site site.yaml`:

    ```yaml
    site: tools
    host: tools.example.com
    issuers:
      - id: corp
        label: Example Corp
        issuer: https://issuer.example.com/realms/staff
        client: { id: session-tools, auth: private_key_jwt }
        scopes: [openid, profile, email]
    session:
      idle: 30m
      max: 8h
      refresh_every_route: true   # off by default
    routes:
      - match: { prefix: / }
        mode: identity-header
    ```

4. In your service, verify `X-Session-Identity` on every request ([all the checks](../apps.md#the-identity-header)). This is all the sign-in code you write. With [go-oidc](https://github.com/coreos/go-oidc):

    ```go
    // Package auth reads the identity header of session.
    package auth

    import (
        "context"
        "errors"
        "net/http"
        "sync"
        "time"

        "github.com/coreos/go-oidc/v3/oidc"
        "github.com/go-jose/go-jose/v4"
    )

    const site = "https://tools.example.com" // from configuration, never from the request

    var (
        mu       sync.Mutex
        verifier *oidc.IDTokenVerifier
        made     time.Time
    )

    // keys returns a verifier whose key set is at most 5 minutes old, the max-age of /_session/jwks.
    // It also reads the set again when it meets a new kid.
    func keys() *oidc.IDTokenVerifier {
        mu.Lock()
        defer mu.Unlock()
        if time.Since(made) >= 5*time.Minute {
            set := oidc.NewRemoteKeySet(context.Background(), site+"/_session/jwks")
            verifier = oidc.NewVerifier(site, set, &oidc.Config{ClientID: site, SupportedSigningAlgs: []string{"ES256"}})
            made = time.Now()
        }
        return verifier
    }

    // Person is who is asking.
    type Person struct {
        IDP     string   `json:"idp"`
        Subject string   `json:"sub"`
        Groups  []string `json:"groups"`
    }

    // Who verifies the header of a request. On an error, refuse the request.
    func Who(r *http.Request) (p Person, err error) {
        raw := r.Header.Get("X-Session-Identity")
        jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
        if err != nil {
            return p, err
        }
        if jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType] != "session-identity+jwt" {
            return p, errors.New("not an identity header")
        }
        token, err := keys().Verify(r.Context(), raw) // signature, iss, aud, exp
        if err != nil {
            return p, err
        }
        return p, token.Claims(&p)
    }
    ```

A `POST`, `PUT` or `DELETE` from your pages needs `X-Requested-With: XMLHttpRequest`. For a plain HTML form, see [the CSRF rule of a route](../site-settings.md#the-csrf-rule-of-a-route). For a sign-out button, link to `/_session/signout`.

## How fast access ends

| After a sign-out at the provider | Access ends |
| --- | --- |
| The provider sends a back-channel logout that reaches session | At the next request |
| It does not, and `refresh_every_route: true` | When the access token is due: at most its lifetime less 30 seconds. With 5 minutes, 4 minutes 30 seconds |
| It does not, and the setting is off (the default) | When the session ends: after `idle` (30 minutes) without use, and for a session in use up to `max` (8 hours) |

- The second row holds only if the provider then refuses the refresh token (`invalid_grant`). session needs a refresh token and `expires_in` from it ([record 0061](../decisions/0061-a-site-may-refresh-the-sign-in-on-every-route.md)).
- While the provider does not answer a refresh that is due, session answers 503, not allow.
- A request that already runs, a stream or a WebSocket included, is not checked again.
- **The groups are those of the sign-in.** A refresh does not change them. To apply a removal from a group at once, end the person's sessions at the provider, with a back-channel logout.

## Check that it worked

1. Open the site and sign in. The browser has the cookie `__Host-tools` and no token.
2. Sign out at the provider, not on the site. Reload: you must sign in again.
3. To test the second row alone, take the back-channel logout URI off the client and repeat. Wait for the access token to end before you reload.

## What session does not do here

- It has no user database and no passwords. Your provider knows the people.
- It has no roles of its own. It passes on `groups`, and your service decides what a group may do. To close a whole route to other groups, use a [policy](../policy.md).
- It does no billing, plans or quotas.
