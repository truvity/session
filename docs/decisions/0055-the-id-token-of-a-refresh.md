# 0055. The ID token of a refresh is checked, and one of another person ends the session

Status: proposed
Date: 2026-12-24

This record adds to the refresh of [0005](0005-tokens-per-api-and-issuers.md) and [0016](0016-exchange-client-and-identity-header.md). Their rules about when a refresh ends the session stay.

## Context

A refresh may answer with a new ID token. session stored it unchecked and later sent it to the issuer's end-session as `id_token_hint`. OpenID Connect Core section 12.2 says what such a token must hold. A refresh also rotates the refresh token at many issuers, so the answer cannot be thrown away without a cost: the old refresh token no longer works, and an issuer that sees it again may end the whole sign-in.

## Decision

- **A new ID token is stored only when it passes all of these.** The issuer's own verifier accepts its signature, `iss`, `aud` for the site's client and `exp`. Its `sub` is there. `iss`, `sub`, `aud` and `azp` are those of the ID token that the session holds. `iat` is there and within five minutes of now. `auth_time`, when both this token and the sign-in have one, is that of the sign-in.
- **The groups of a token that is stored replace the session's**, and so do those of one whose `auth_time` alone differs, which is not stored ([0082](0082-the-groups-follow-the-id-token-of-a-refresh.md)).
- **A token that names another person ends the session.** That is a `sub` or an `iss` other than the session's, whether or not the signature verifies. The access token and the refresh token of the same answer are dropped with it. The audit reason is `id_token_subject`.
- **Any other failure drops the ID token alone.** The session keeps the old one and takes the new access and refresh tokens. The audit reason is `id_token`. Those tokens came from the token endpoint in an answer to a request that session authenticated, and they do not depend on the ID token.
- **A refresh without an ID token keeps the old one**, as the standard allows. It records nothing.
- **The exchange client verifies, the core compares.** The check runs in the authorizer too, which has no sign-in handler. The client makes its verifier from the discovery document it already reads. The check of one token is bounded by a second, so that the new tokens are still written.

## Consequences

- An `id_token_hint` is always a token that was checked.
- A session whose ID token is refused goes on. It shows in the audit as a failed refresh of a session that did not end.
- A failed fetch of the issuer's keys looks the same as a bad signature: the old ID token stays, and the next refresh tries again.
- The session that is ended for another person leaves the answer's refresh token unrevoked at the issuer.
- A caller of `core` with its own `Issuer` sets `Refreshed.IDTokenVerified`. Without it, no new ID token is taken.

## Roads not taken

| Road | Why not |
| --- | --- |
| Drop the whole answer when the ID token fails | With rotation the session ends at its next refresh, and a fault of the issuer's keys would sign everybody out |
| End the session on every failure | The same, at once |
| Keep the session and the tokens when `sub` differs | The access token may be another person's, and it would be exchanged for this one |
