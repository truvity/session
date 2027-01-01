# Put sign-in in front of a small internal service

For an admin page, a dashboard or a small tool that has no product behind it. At the end, people sign in at your provider, the browser holds one session cookie and no access or refresh token, your service reads the person's groups from a signed header, and a sign-out at the provider ends access within minutes.

| You need | How session gives it |
| --- | --- |
| One cookie | `__Host-<site>` holds a random session id. A sign-in also sets a short-lived cookie that it clears at the end |
| No access or refresh token in the browser | They stay on the server, and your service gets none. The ID token passes through the browser at sign-out, as `id_token_hint` |
| Access ends after a sign-out at the provider | [Two mechanisms](#how-fast-access-ends): set up both |
| Roles from a groups claim | `groups` of the ID token is in the identity header of each request |

## Before you start

- An installation of session with its store, root key and audit writer ([choose one](../choose-installation.md)). One installation serves [several sites](../sites.md).
- A gateway that [asks session](../proxies.md) about each request to your service, and routes `/_session/` to session.
- A provider that puts `groups`, a list of names, into the ID token.
- The provider reaches the back-channel logout URI (without it, the first row of [the table](#how-fast-access-ends) does not apply) and `https://tools.example.com/_session/jwks` (or it holds an [anchor key](../key-rotation.md#the-flags)). Your service reaches the key set address too.

## Steps

1. [Register a client](../install.md#register-the-client-at-the-issuer) at the provider, **with the back-channel logout URI**. Use `tools.example.com` and `session-tools` where that page has `docs`. For a provider without PAR, set `par: unavailable` under `client`.
2. At the provider, give that client's access tokens a short lifetime, such as 5 minutes. session needs a refresh token that stops working at the sign-out:
    - Keycloak gives one without `offline_access`. Do not add it there: an offline token outlives a sign-out.
    - Okta, Microsoft Entra ID and sluis version 1 give a refresh token only with `offline_access`: add it, and run [check 3](#check-that-it-worked).
    - With no refresh token at all, leave `refresh_every_route` off, or the session ends with the first access token.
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
        "fmt"
        "net/http"
        "sync"
        "time"

        "github.com/coreos/go-oidc/v3/oidc"
        "github.com/go-jose/go-jose/v4"
    )

    const site = "https://tools.example.com" // from configuration, never from the request

    var (
        client   = &http.Client{Timeout: 10 * time.Second} // bounds the fetch of the key set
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
            ctx := oidc.ClientContext(context.Background(), client)
            set := oidc.NewRemoteKeySet(ctx, site+"/_session/jwks")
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

    // Admin is a handler. Decide by p.Groups, and know a person by p.IDP and p.Subject together.
    func Admin(w http.ResponseWriter, r *http.Request) {
        p, err := Who(r)
        if err != nil {
            http.Error(w, "unauthorized", http.StatusUnauthorized)
            return
        }
        fmt.Fprintf(w, "%s of %s, in %v\n", p.Subject, p.IDP, p.Groups)
    }
    ```

Every request with a method other than `GET`, `HEAD` or `OPTIONS` needs `X-Requested-With: XMLHttpRequest`. For a plain HTML form, see [the CSRF rule of a route](../site-settings.md#the-csrf-rule-of-a-route). `/_session/signout` is a page with one button that signs out: link to it.

## How fast access ends

| After a sign-out at the provider | Access ends |
| --- | --- |
| The provider sends a back-channel logout that reaches session | At the next request |
| It does not, and `refresh_every_route: true` | When the access token is due: at most its lifetime less 30 seconds. With 5 minutes, 4 minutes 30 seconds |
| It does not, and the setting is off (the default) | When the session ends: after `idle` (30 minutes) without use, and for a session in use up to `max` (8 hours) |

- The second row holds only if the provider then refuses the refresh token (`invalid_grant`). [Microsoft Entra ID documents](https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens#token-revocation) that a single sign-out leaves the refresh token of a confidential client alive: do not count on this row there.
- While the provider fails a refresh that is due (429, a 5xx or no answer), session lets requests pass on the old access token until that token ends, at most 30 seconds later (for a token with no named lifetime, the end that [0061](../decisions/0061-a-site-may-refresh-the-sign-in-on-every-route.md) assumes), and then answers 503, not allow ([0083](../decisions/0083-a-temporary-failure-of-a-refresh.md)).
- A request that already runs, a stream or a WebSocket included, is not checked again.
- **A removal from a group counts at the next refresh**: with `refresh_every_route: true`, at most the access token's lifetime less 30 seconds later. It needs a provider that answers a refresh with a new ID token that holds the current `groups`. With no new ID token the groups of the sign-in stay. They stay too when session does not take the new ID token (another `aud` or `azp`, an `iat` more than 5 minutes off, keys that could not be fetched): the audit then shows a failed refresh with the reason `id_token`. A token that differs in `auth_time` alone has the same record, and its groups are taken. A new ID token without `groups` means no groups, so check that your provider puts the claim into it also at a refresh, [with these steps](../site-settings.md#test-an-issuer-before-a-refresh-counts). With the setting off, a site like this one never refreshes, and the groups are those of the sign-in. To apply a removal at once, end the person's sessions at the provider, with a back-channel logout.

## Check that it worked

1. Open the site and sign in. The browser has the cookie `__Host-tools`, and no access or refresh token.
2. Sign out at the provider, not on the site. Reload: you must sign in again.
3. To test the second row alone, take the back-channel logout URI off the client, sign in and sign out at the provider. Wait 5 minutes (the lifetime of step 2), reload, then put the back-channel URI back.

## What session does not do here

It has no user database, passwords, billing, plans or quotas. It has no roles of its own: it passes on `groups`, and your service decides what a group may do. To close a whole route to other groups, use a [policy](../policy.md).
