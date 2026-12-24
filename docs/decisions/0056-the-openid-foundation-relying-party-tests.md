# 0056. session is tested with the OpenID Foundation's relying-party test plans

Status: proposed
Date: 2026-12-24

This record adds to the testing of [0020](0020-conformance-suite.md).

## Context

session is a relying party. Its sign-in, refresh and logout were tested against Keycloak and sluis v1, which behave well, and against doubles that this repository wrote. The OpenID Foundation publishes a conformance suite whose client test plans play the issuer and send hostile answers as well as good ones: an independent reading of the same standards. Its server is open source, with images per release.

## Decision

- **`just test-oidf` runs the suite's own server**, release v5.3.6 with MongoDB, both pinned by digest, on the loopback. It is a CI job of its own.
- **The test (`conformance/oidf`) is a Go program, not a browser.** The suite's authorization endpoint answers with a redirect at once, so nothing needs a person or a page. The browser's behaviour stays with `conformance/`.
- **Each module is judged on session's side**, by what it did (the person, the refusal's reason word, the session after a refresh or a logout), and then on the suite's verdict. The verdict alone says little: a module that expects the client to stop passes when nothing more arrives.
- **Every module of a chosen plan is either run or listed with why not**, so that a newer suite cannot add one that nobody looked at.

| Plan | What runs | What does not |
| --- | --- | --- |
| `oidcc-client-test-plan`, code flow, `private_key_jwt`, static client | The sign-in; the ID token's `iss`, `aud`, `sub`, `iat`, `nonce`, signature and `alg` none; keys without a `kid` and after a rotation; a discovery document of another issuer | The userinfo modules (session never calls userinfo); WebFinger; `client_secret_basic`; the module that ends at the first read of discovery, which session reads twice |
| `oidcc-client-refreshtoken-test-plan` | The three refresh modules ([0055](0055-the-id-token-of-a-refresh.md)) | |
| `oidcc-client-back-channel-logout-rp-basic` | All eight | |
| `oidcc-client-rp-initiated-logout-rp-basic` | All three; the suite skips the two about `state` | |
| `fapi2-security-profile-final-client-test-plan` | Over PAR: a wrong or missing `iss` or `state` on the authorization response, and another issuer's discovery document | Everything that reaches the token endpoint: it wants a sender-constrained token (DPoP or mTLS), which session does not do |

The plans left out: the certification profile for basic clients (it fixes `client_secret_basic` and needs userinfo), the config and dynamic registration profiles, front-channel logout, implicit, hybrid and `form_post`.

Two things the test does that a deployment does not: the suite's token answers carry no `expires_in`, so the refresh modules add `expires_in: 1` to them, and each module's client is configured with session's public keys as a value instead of a `jwks_uri`.

## One difference from the standard

The module `oidcc-client-test-rp-backchannel-rpinitlogout-wrong-alg` sends a logout token signed by a key of the issuer's key set, with an algorithm the issuer advertises (ES256), for a client whose ID tokens are signed with another (RS256). session takes it; the suite wants a `400`. Back-Channel Logout 1.0 section 2.6 has the token's `alg` checked as an ID token's, which OpenID Connect Core section 3.1.3.7 says SHOULD be RS256 or the algorithm the client registered. session registers none and takes any asymmetric algorithm that the discovery document names; `none` and the symmetric ones are refused. Making such a token needs a private key of the issuer, which could as well sign with the other algorithm. The test expects the suite's failure. Closing the difference needs a site setting that names the algorithm, which is a change of the site file.

## Consequences

- The `check` job pulls about 2 GB more in its new job and the plans take about two minutes on a developer's machine once the images are there.
- A new release of the suite is a deliberate bump of the digests; a new module fails the test until somebody has read it.
- **This is not a certification.** The OpenID Foundation accepts results only from its own hosted suite, and session does not meet the basic client profile.
