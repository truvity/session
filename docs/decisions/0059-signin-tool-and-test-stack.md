# 0059. A sign-in tool and a test stack on one machine

Status: proposed
Date: 2026-12-24

## Context

Every product behind session wants to test that a person can sign in, do one thing and sign out, on each pull request. Testing against a shared deployment does not give that: a pull request has no address there, and a job that runs proposed code should not act as anybody there. Each product writing its own sign-in test copies the same few hundred lines, and a test that sets the CSRF header itself passes while the product's page fails without it.

session needs a KMS root key and a DynamoDB table to start. The file and software key drivers hold no root.

## Decision

- **`signin`, a second command in this repository** (`cmd/signin`, `internal/signintool`), released as its own image beside session's from the next release. It depends on session's public contract only: the paths under `/_session/`, the CSRF header and the cookie. `check` runs one standard list and answers `PASS`, `FAIL` or `BLOCKED` for each check; `smoke` runs the signed-out checks of any site; `login` and `token` hand a test identity's session or access token to another tool.
- **One real click.** `check` drives a headless Chromium through the DevTools protocol, clicks one button of the product's own page and fails when the call it makes is refused.
- **The site's answers are not trusted with a secret.** The product file names the issuer and the session cookie. A password, a code or a token goes to the issuer's origin only, over `https` or on the loopback, in the tool and in the browser; every path of the file stays on the site; a session file is written new, mode 0600.
- **A pass needs its opposite.** A bearer route also answers 401 without a token and with a tampered one; a session is seen alive before it is expected dead; the click is judged by the call the product file names.
- **Logs are public.** The tool prints no query or fragment of an address, no token, cookie, password or response body.
- **A stack on one machine** (`examples/stack`): Keycloak with a small hand-written realm, session as it is, DynamoDB Local, Envoy and a demo product, on a network with no route out. `just test-stack` runs it, in CI too.
- **The root is on a KMS emulator, in tests only.** local-kms (MIT) answers `DescribeKey`, `GenerateDataKeyPairWithoutPlaintext` and `Decrypt` with the encryption context bound, which is what session asks of the root. The keys are dummies in the repository. No deployment uses it, and session has no mode for it: it is reached by `--kms-endpoint`, which already exists.
- **Identities are behind one interface.** Today a password at Keycloak's login form. Another kind of identity is another implementation; until then it is reported `BLOCKED`.

## Consequences

- The tool changes with session's contract in the same pull request.
- The stack proves the contract between proxy, session, issuer and product. It proves nothing about a deployment's key policy, access rights, DNS, certificates or realm: a short check against the deployed site is still needed.
- One more third-party image is a test dependency, pinned by digest.

## Roads not taken

- **A test mode of session with a root key in a file.** It adds a way to run session without a key service to the program that real sites run. The emulator needs no change of session.
- **A realm generated from a deployment's configuration.** It would bring private configuration into a public repository. A product that needs it brings its own realm file.
- **A browser inside the tool's image.** It makes the image large and couples its release to the browser's. The browser is a container of its own.
