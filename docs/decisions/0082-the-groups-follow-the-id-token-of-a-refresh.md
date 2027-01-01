# 0082. The groups follow the ID token of a refresh

Status: proposed
Date: 2027-01-01

Adds to [0055](0055-the-id-token-of-a-refresh.md) and [0061](0061-a-site-may-refresh-the-sign-in-on-every-route.md). For the groups, it supersedes what [0007](0007-policy.md) and [0016](0016-exchange-client-and-identity-header.md) say of claims cached at sign-in.

## Context

session read the person's claims once, from the ID token of the sign-in. A refresh could bring a new ID token, which was checked and stored, but the policy, the identity header and whoami kept the groups of the sign-in. A person taken out of a group at the issuer kept what the group gave until the session ended.

## Decision

- **The groups of a refreshed ID token that is taken replace the session's.** Taken means that it passed every check of [0055](0055-the-id-token-of-a-refresh.md). Groups that were added, removed, or all of them.
- **A taken ID token with no `groups` claim, or with one that is not a list of strings, means no groups**, as the token of a bearer does. It closes access and never opens it. An issuer may leave the claim out when a person has no group: Keycloak 26.8 does.
- **An `auth_time` that differs alone does not keep the groups back.** When a refreshed ID token passes every other check, its groups replace the session's; the token is not stored, the other claims stay those of the sign-in, and the audit record of the reason `id_token` stays. A person who signs in again at the issuer, in the same single sign-on session, gets another `auth_time` into every later ID token of the first sign-in (Keycloak 26.8 does), and would otherwise keep the old groups until the session ends.
- **An ID token that is absent, or that failed any other check, changes nothing.**
- **It holds for every refresh**, with `session.refresh_every_route` and without. There is no setting.
- **The name, the email, `acr` and `auth_time` stay those of the sign-in.**
- **The groups are stored in the same write as the new tokens**, so that a write tried again on a fresh copy of the session has them, and so has a check that waited for the refresh.
- **The request that refreshes is decided on the new groups.** With `refresh_every_route` the refresh comes before the policy. On an exchange route without it, the policy decides first and the refresh follows on the way to the token; when the groups changed with it, the policy decides again.
- **A signed identity header is reused only for the same groups.**

## Consequences

- A removal from a group counts at the next refresh, and only when the issuer answers a refresh with an ID token that holds the current groups. With `refresh_every_route` the next refresh is due when the access token ends within the skew of 30 seconds. Without it only an exchange route refreshes, and only when it has no cached token; a site with no exchange route never does.
- An issuer that answers a refresh with no ID token leaves the groups of the sign-in.
- An issuer that puts `groups` into the ID token of a sign-in and not into that of a refresh now takes the groups away at the first refresh.
- On an exchange route without `refresh_every_route`, a group that was added does not open that route by itself: the refusal comes before a refresh. It opens after a request that the policy admits has refreshed.
- A request that already runs, a stream included, is not checked again. Neither is a request that was decided before the refresh was stored, such as one that waits for the exchange of another for the same audience.
- A token that was exchanged and cached earlier is served until it ends, to a request that the policy admits on the new groups.
- During a rolling update, a replica of the earlier release that refreshes writes the new tokens with the old groups, until the next refresh by a new one.
- An answer of the authorizer that API Gateway caches lags by its TTL.
- A refusal after a change of groups is the audit record of any refusal by the policy. There is no new action.
- The sign-in does not change: it still refuses an ID token whose `groups` is not a list of strings.

## Roads not taken

| Road | Why not |
| --- | --- |
| Leave the groups of the sign-in | A removal from a group then counts only when the session ends, or when the issuer refuses the refresh or sends a back-channel logout |
| Ask the issuer's userinfo or introspection endpoint | A call of its own, on a path that now has one; not every issuer serves groups there, and the refreshed ID token is already checked |
| Keep the old groups when the claim is missing | A removal from the last group would never be seen at an issuer that leaves an empty claim out |
| A setting for it | Two behaviours to test and to explain, and the one that keeps access after a removal would be chosen by not reading about it |
