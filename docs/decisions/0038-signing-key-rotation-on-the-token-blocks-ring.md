# 0038. Signing-key rotation on the token block's ring: which purposes, the figures, the switches, and the issuer with an inline key

Status: accepted, 2026-11-30 (owner decision Q11 A: session adopts atoom's rotation ring next; the owner's answers to R1 to R8 (Q15): R1 A, R2 B, R3 and R4 as proposed, R5 A, R6 A, R7 A, R8 B); suspended in part by [0050](0050-an-interim-with-no-spare-signing-slot.md) for an interim (a spare slot may be left unbound); the two slots, the scheduled rotation and the flags of the slots are superseded by [0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md) (proposed), which the unreleased changes build; the figures of R3 (`Lead`, `Retain`, `CacheMaxAge`, `TokenLifetime`) and R7 (`session ring`) stay
Date: 2026-11-30

Carries out what [0019](0019-signing-keys-on-aws-kms.md) decided and [0025](0025-first-version-for-the-first-sites.md) timed: before the first site that rotates a signing key, the JWKS also publishes the previous key of a purpose for a while. [0022](0022-atoom-token-block.md) and [0032](0032-atoom-0.8.0-transports-and-the-appconfig-source.md) left it to atoom's rotation ring of the `token` block (atoom's step B8b). It closes design section 17, question 6. It is written against atoom 0.12.0, which session runs since [0037](0037-atoom-0.12.0.md), and changes no code.

## Context

### What session signs today

- **Two signing purposes** on the token block ([0022](0022-atoom-token-block.md)), each ES256 with the key port's `key_id` as kid (on KMS, the key ARN, `#` and the SHA-256 of the public key):
  - `client-assertion`: the `private_key_jwt` assertion (S3), 60 seconds of life and a new `jti` each time, read by the issuer. **One key for the site**, shared by every issuer of the site file ([0034](0034-several-issuers-per-site.md)).
  - `identity-header`: the identity header, `DefaultIdentityLifetime` (60 seconds; the site file does not change it), reused in the process for half its life (30 seconds), read by apps.
- **`/_session/jwks`** is the token block's `KeySet` of both purposes, client assertion first, with `Cache-Control: max-age=300`.
- **The keys** are on AWS KMS at a deployed site ([0019](0019-signing-keys-on-aws-kms.md), `--key PURPOSE=awskms[:KEY]`), one KMS key per purpose under `alias/<prefix>/<purpose>`, made by the deployment, read once by its ARN at start. A rotation is a new key and a restart, and the JWKS then publishes the new key only.
- **The store** is session's own (`store/dynamodb` at a deployed site, one table per site): sessions under `s/`, tombstones under `t/`, sign-in transactions under `x/`, claimed names under `o/`, the seal block's wraps under `seal/`.
- **The issuers read the client assertion's key two ways.** Keycloak reads the site's `/_session/jwks` by URL (the deployment declares the client with that JWKS URL) and fetches it again when an assertion names a kid it does not hold (at most once every 10 seconds by default). sluis v1 holds the key **inline** in its policy ([0033](0033-sluis-v1-as-an-issuer.md) decision 4): one to four keys in the client's `jwks`, with no fetch. A new key is unknown to sluis v1 until the deployment adds it to sluis's policy and sluis takes the new policy.

### What atoom 0.12.0 gives

The rotation ring came in atoom 0.8.0 ([atoom record 0024](https://github.com/truvity/atoom/blob/v0.12.0/docs/decisions/0024-the-rotation-ring-of-the-token-block.md)). `blocks/token` has not changed since: atoom 0.9.0 to 0.12.0 list no change to it. The drivers session links (`key/awskms`, `key/software`, `store/dynamodb`) gained only `Options.Logger` in 0.10.0. So what follows holds for 0.8.0 and 0.12.0 alike.

- **`Purpose.Ring`** turns the ring on for one purpose. A purpose without it is as before.
- **Slots.** `Ring.Slots` are seal signing purposes that hold the purpose's keys on this node. None may be the purpose's own name. With no slots the purpose's own name is the one slot. `Ring.Current` is the slot whose key is to sign. Only the current slot's key joins the ring.
- **States.** A key moves one way: `pre_published` (published, does not sign), `active` (signs, verifies), `retiring` (published, verifies, does not sign) and `dropped` (a tombstone). `revoked` is reachable from any state and is final. A dropped or revoked key that a driver presents again never joins.
- **Timing.** The host gives `CacheMaxAge` (the longest time a copy of the published key set may be cached) and `TokenLifetime` (the longest life of a token, with the skew). `token.New` refuses `Lead < CacheMaxAge` and `Retain < TokenLifetime`, and there are no defaults.
- **Switches.** `Bootstrap` lets a node's first key sign at once while the ring is young. `Overlap` is how long a node's earlier active key still signs after its newer key became active. `AtOnce` lets a new key of the current slot sign at once when the node holds no other active key in another slot. `Confirm` holds activation until `ConfirmPublished`, and cannot go with `AtOnce`. Whatever the switches, a key joins `active` when no key of the ring is active (the shortcut).
- **Where it lives.** One item of the store port for each ring purpose, `Options.RingPrefix` (default `token-ring/`) plus the purpose's name. It is read linearizably at every call that needs it (`Sign`, `KeySet`, `Verify`, `Ring`) and written with the version guard. A ring that cannot be read refuses the call (`unavailable`, reason `ring`).
- **Node.** `Options.Node` names the holder of the keys in the slots. Replicas that share a key share a node. Each node moves only its own keys through joining, activation and retirement. Drops and revocations are any instance's.
- **Calls.** `Reconcile` applies the rules now, for a host's loop. `Revoke(purpose, kid)` revokes a key at once and for good. `ConfirmPublished(purpose, kids, at)` is the host's statement that every published copy has the keys. `Ring` reads the ring. The block reports each change to the host's `Observe` as a fact `token.ring` (joined, activated, retired, dropped, forgotten, revoked, confirmed).

Two facts outside atoom bound the choices:

- **An asymmetric KMS key cannot be rotated in place.** AWS KMS's automatic and on-demand rotation are for symmetric encryption keys only. atoom's key port has no versions either (atoom record 0024, roads not taken). So every rotation is **a new KMS key**, with a new ARN and a new kid. The only question is how the deployment names it.
- **`key/awskms` reads a key once, by its ARN.** A re-pointed alias reaches a replica only at its restart, so every rotation is also a restart. What the ring adds is that the restart no longer drops the previous key from the JWKS, and, with two slots, that the new key is published before it signs.

## Decision

Each choice has the recommendation in bold. The sections after the table say what each one means for the code and the deployment.

| | Question | Options | Recommended |
| --- | --- | --- | --- |
| R1 | Which purposes get a ring | A: `client-assertion` and `identity-header`, one ring each, for the site (not per issuer). B: `identity-header` only; the client assertion stays a restart. C: a `client-assertion` ring per issuer | **A** |
| R2 | Slots | A: one slot and `AtOnce`: a restart onto a new key signs at once, and the previous key stays published for `Retain`. B: two slots `<purpose>-a` and `<purpose>-b`, no `AtOnce`: the new key is bound to the spare slot, made current, published for `Lead` while the old key still signs, then signs | **B** |
| R3 | The figures | The table under "R3" below | **As tabled** |
| R4 | The switches | `Bootstrap` 0, `Overlap` 10 minutes, `AtOnce` off (on with R2 A), `Confirm` off (on with R5 B) | **As listed** |
| R5 | An issuer that holds the key inline (sluis v1) | A: pre-registration: the deployment adds the spare slot's public key to the issuer before the slot becomes current. B: `Confirm`: session does not sign with a new key until it is told the issuer has it. C: sluis v1 learns `jwks_uri`, pointed at a new client-assertion-only JWKS of session. D: no ring rotation of the client assertion on such a site until sluis v2 | **A** |
| R6 | What drives the ring, and the JWKS | A: a `Reconcile` loop every 60 seconds in `session serve`, the rules on every call, and `/_session/jwks` from an in-process copy at most 10 seconds old. B: the same with no copy (two linearizable reads for every JWKS request). C: no loop, the rules on every call only | **A** |
| R7 | Revocation as an operator's act | A: a subcommand `session ring revoke`, beside `session ring show`, run in the session container with the serve flags. B: a POST on the admin listener. C: a signed revocation document read through the source port | **A** |
| R8 | How often a key rotates | A: on need only. B: once on the development environment before the first site relies on it, then every year and on need. C: every 90 days | **B** |

Decided here unless the owner objects (no real alternative is left, see "Roads not taken"): the node is the installation, `session/<site>`; the rings live in session's own store under `token-ring/`; the wrapping key gets no ring; each ring change is one audit record of a new action `signing-key`.

### R1. The purposes

- **`client-assertion`: a ring.** One key for the site, as today, whatever the number of issuers. The issuers that read the JWKS by URL (Keycloak) take a new key with no change of theirs. An issuer that holds the key inline needs the key before it signs (R5).
- **`identity-header`: a ring.** Its readers are apps, which cache `/_session/jwks`. This is the purpose whose restart rotation breaks today (0019): an app that fetches the new JWKS loses the old key while it still holds headers signed by it, and an app with a cached JWKS meets a kid it does not know.
- **`wrapping`: no ring.** It is the seal block's key-agreement key, not a token purpose; its rotation is the seal block's `Rotate` and `Rewrap` ([0021](0021-atoom-policy-loader-and-seal-block.md), still open there).
- **The JWKS** is not a purpose. `/_session/jwks` stays one document: the token block's `KeySet` of both rings, which lists every `pre_published`, `active` and `retiring` key of each, with its kid. The path, the order (client assertion first) and `max-age=300` do not change.

**Why A over C.** A key per issuer would double the keys and the slots, and an inline-key issuer would still need each of its keys registered. It brings nothing until two issuers of one site need different rotation days.

### R2. Slots

**B, two slots.** Each ring purpose has the slots `<purpose>-a` and `<purpose>-b`, both bound at every start. `--signing-slot PURPOSE=a|b` (default `a`) names `Ring.Current`. A scheduled rotation is:

1. The deployment binds the spare slot to a new KMS key, and registers its public key at any inline-key issuer (R5).
2. The deployment restarts session with the spare slot current. The new key joins `pre_published` and appears in `/_session/jwks`. The old slot's key, still `active`, signs meanwhile. `AtOnce` is off, and the node holds an active key in another slot anyway.
3. After `Lead`, the new key becomes `active` at the first call or `Reconcile` that sees it. The old key retires after `Overlap`, and is dropped after `Retain`.
4. Once the old key is dropped, the deployment may take it out of inline-key issuers and disable it. Its slot is the spare one for the next rotation.

No reader ever meets a kid it could not have fetched, and no token outlives its key in the JWKS.

**A, one slot, `AtOnce`,** is what atoom record 0024 calls session's "now". The slot keeps the purpose's own name, so the KMS alias is unchanged. A rotation re-points the alias to a new key and restarts. The new key signs at once (`AtOnce`, no other slot), and the old key stays published for `Retain`. That fixes the first half of 0019's break. The second half stays: an app whose cached JWKS predates the new key refuses its headers until it fetches again, for up to `CacheMaxAge`, unless it fetches on an unknown kid. Keycloak fetches on an unknown kid, so the client assertion is safe at a Keycloak site. An inline-key issuer needs the new key registered before the restart.

| Option | Pros | Cons |
| --- | --- | --- |
| A: one slot, `AtOnce` | One KMS key per purpose, as now; no new flag; the alias is unchanged | An app with a cached JWKS refuses the new headers for up to `CacheMaxAge` unless it fetches on an unknown kid; a compromise has a gap (below) |
| **B: two slots** | No break at any reader; a standing second key makes the response to a compromise immediate (below) | Two KMS keys per signing purpose (four for the site); `--key` names slots, not purposes (breaking start-up flags); a rotation waits `Lead` before the new key signs |

**A compromise** under B: restart with the spare slot current, then `session ring revoke` the compromised kid. The revocation leaves no key active, so the shortcut makes the new key `active` at once. There is no gap and no wait for `Lead`. Revoking first and restarting second also works, with a gap until the restart in which nothing signs (the identity header and sign-in answer 503). Under A a compromise is a revocation and a restart onto a new key, with that gap and the app break above.

### R3. The figures

| Figure | `client-assertion` | `identity-header` | Reasoning |
| --- | --- | --- | --- |
| `TokenLifetime` | 2 minutes | 2 minutes | Both tokens live 60 seconds (`exp` of the assertion; `DefaultIdentityLifetime`), plus 60 seconds of clock skew at the reader. The header's 30-second reuse is inside its 60 seconds |
| `CacheMaxAge` | 6 minutes | 11 minutes | The JWKS's `max-age=300`, plus 60 seconds of skew. For the identity header, also an edge copy that honours `max-age`, if a cache stands in front of the site (another 300 seconds): an app may read the JWKS through the site's public host. Keycloak fetches sooner, on an unknown kid. An inline-key issuer is not a cache: R5 covers it |
| `Lead` | 10 minutes | 15 minutes | At least `CacheMaxAge`, rounded up. Used only by a rotation that pre-publishes (R2 B); with R2 A it is still required by `token.New` |
| `Retain` | 10 minutes | 10 minutes | At least `TokenLifetime`, with margin for a slow reader. A retired key costs nothing but a line of the JWKS |
| `Overlap` | 10 minutes | 10 minutes | A rolling restart of two replicas takes about a minute; 10 minutes is the default progress deadline of a Kubernetes rollout, so a replica that has not restarted keeps signing until the rollout has failed or ended |

The figures are constants in session's code, not flags or site-file fields, as the identity header's lifetime is. A site that changes `max-age` or the header's lifetime changes them in the same change. A test holds them to their inputs (`CacheMaxAge` at least `max-age` plus the skew, `TokenLifetime` at least the longest lifetime plus the skew).

### R4. The switches, and restart against scheduled rotation

- **`Bootstrap` 0 (off).** session has one node per installation (below), so a first deploy is a single node, and the shortcut makes its first key active. The window is for several nodes that start together, as sluis's boards do.
- **`Overlap` 10 minutes.** It only lets the earlier key of the node sign longer, during a rolling restart. A key that must stop at once is revoked instead.
- **`AtOnce` off** with R2 B, where a node holds two slots and the new key waits for `Lead`. It is on with R2 A, where it is what makes a one-slot restart sign at once.
- **`Confirm` off,** unless the owner takes R5 B for the client assertion of an inline-key site.

How each kind of rotation behaves:

| Rotation | R2 A (one slot, `AtOnce`) | R2 B (two slots) |
| --- | --- | --- |
| Scheduled (a planned key change) | New key, alias re-pointed, rolling restart: the new key signs at once on each restarted replica; the old key signs on the others for at most `Overlap`, then retires; it leaves the JWKS after `Retain`. Readers with a cached JWKS may refuse new tokens for up to `CacheMaxAge` | New key in the spare slot, rolling restart with that slot current: the new key is published for `Lead` while the old key signs, then signs; the old retires after `Overlap` and leaves after `Retain`. No reader breaks |
| Restart with no key change (a crash, a deploy, a scale-up) | The key is found in the ring, `active`: nothing changes | The same |
| First start on a store with no ring (the migration) | The current key joins `active` by the shortcut | The current slot's key joins `active` by the shortcut. The spare slot's key does not join until its slot is current |
| Compromise | Revoke, then restart onto a new key: a gap until the restart, and the app break | Restart onto the spare slot, then revoke: no gap |

There is no rotation that session starts by itself. session never makes a key (0019). A rotation is the deployment's act: a new key and a restart, at the cadence of R8.

### R5. An issuer that holds the key inline (sluis v1)

The ring's `pre_published` state means "in the JWKS, not yet signing". For Keycloak that is enough: it reads the JWKS by URL, and fetches it again on an unknown kid. sluis v1 never reads the JWKS. A key is published to it only when the deployment puts the key into the client's inline `jwks` and sluis takes that policy. sluis v1 takes one to four keys there, so two keys of a site fit, with room for a third during a change.

| Option | Pros | Cons |
| --- | --- | --- |
| **A: pre-registration.** The deployment registers each slot's key at the issuer as soon as the slot is bound, so the issuer always holds both slots' keys (the current and the spare). A rotation (R2 B step 1) adds the new spare key to sluis's policy before the restart that makes the slot current. After the old key is dropped, the deployment removes it. session's ring is the same at every site | No change to sluis v1, and nothing in session that only one kind of issuer needs; the compromise path of R2 is immediate at a sluis site too, because the spare key is already registered | Two changes of the issuer's policy per rotation, made by the deployment and not checked by session: a slot made current before sluis holds its key fails every assertion (sign-in, refresh, revocation) until sluis takes the policy, as a restart does today |
| B: `Confirm` on the `client-assertion` ring of a site that has an inline-key issuer. A new key waits `pre_published` until `session ring confirm --purpose client-assertion --kid KID` states that the issuer holds it, then `Lead` more | session itself refuses to sign with a key the issuer has not been said to hold; the order is enforced, not documented | `Confirm` excludes `AtOnce`, and under `Confirm` even the first key and a replacement after a compromise wait for a confirmation, so the migration and an emergency need a person; a second command; Keycloak issuers of the same site wait for nothing they need |
| C: sluis v1 learns `jwks_uri` with a fetch on an unknown kid, pointed at a new session path that publishes only the client assertion's keys (`/_session/jwks/client-assertion`) | A rotation then needs no change at sluis, as at Keycloak | A sluis v1 change and release for a version that sluis v2 replaces; sluis then fetches from every site at sign-in, a new outbound call and a new failure mode; 0033 rejected `jwks_uri` for the first site |
| D: no ring rotation of the client assertion at a site with an inline-key issuer until sluis v2; a rotation there is a restart and a policy change in one window, with the short break of 0019 | Nothing to build or run | The break this record exists to remove stays at the first site, which is a sluis v1 site |

**A is recommended.** It needs nothing new from sluis or session, keeps one ring configuration for every site, and makes the order a step of the deployment's procedure, done once per bound slot. B is the fallback if the owner wants session to enforce the order. It can be added later to the same ring, at the cost above. The identity header is not affected by R5: apps read `/_session/jwks`.

### R6. What drives the ring

- **The rules run at every call that reads the ring.** A `Sign` or a `KeySet` already activates, retires and drops what is due. Nothing new is needed for a busy site.
- **A loop for an idle site.** `session serve` runs `Reconcile` of both rings every 60 seconds, with up to 10 seconds of jitter, as one of its runners (beside the policy loader's). An idle site then drops a retired key on time, and activates a pre-published key without waiting for the next sign-in. A failed `Reconcile` is logged and retried at the next tick: a ring that cannot be read already fails every signature closed. `session authorizer` (Lambda) runs no loop, because a frozen function has no clock: its calls apply the rules, and the sign-in function's own calls do the rest.
- **The JWKS from a short copy.** `KeySet` of a ring purpose is a linearizable read of each ring, so every request to the public `/_session/jwks` would cost two strongly consistent reads. session keeps the served bytes for at most 10 seconds in the process. A revocation then leaves the served JWKS within 10 seconds, against the 300 of every reader's copy. `Sign` and `Verify` still read the ring at every call, so a revoked key stops signing at once on every instance.

| Option | Pros | Cons |
| --- | --- | --- |
| **A: the loop, the rules on every call, a 10-second copy of the JWKS** | An idle ring moves on time; the public path costs no store read for most requests | A revoked key may be served for 10 seconds more |
| B: the loop, no copy | The JWKS is always the ring | Two strongly consistent reads for each unauthenticated request to the JWKS |
| C: no loop | Nothing to run | An idle site keeps a retired key published past `Retain`, and a pre-published key waits for traffic |

### R7. Revocation as an operator's act

**A: `session ring`,** a subcommand with the same start-up flags as `serve` (the site, the store, `--key`, `--signing-slot`, the audit switch):

- `session ring show` prints each ring: kid, slot, state, since when, and which kid this node signs with.
- `session ring revoke --purpose PURPOSE --kid KID` revokes one key. It refuses a purpose with no ring and a kid that is not one. It also records a kid the ring does not yet hold, so that a key named before it was seen never joins.
- `session ring confirm --purpose PURPOSE --kid KID [--at TIME]` exists only with R5 B.

It runs where the serve process runs, with the same role, so it needs no new right and no network listener: in the session container, or as a one-off job of the same image and service account.

| Option | Pros | Cons |
| --- | --- | --- |
| **A: a subcommand** | No listener; the same flags and role as the service; testable in CI like `session catalogue` | The operator needs a shell in the container or a job with the serve flags |
| B: a POST on the admin listener (`127.0.0.1:9090`) | Uses the running process | An unauthenticated write on a port that today serves only `/metrics` and `/healthz`; anything in the pod could revoke |
| C: a signed revocation document through the source port, as the policy bundle | Declarative, in the deployment's history, reviewed like any change | A revocation waits for a publication and a reload; a new document kind and loader for a rare act |

### R8. How often a key rotates

| Option | Pros | Cons |
| --- | --- | --- |
| A: on need only (a compromise, a lost key) | No work while nothing happens | The procedure is never run until it is needed in a hurry |
| **B: once on the development environment before the first site relies on it, then every year and on need** | The procedure, the figures and the issuer registration are proven once under no pressure, then kept alive | One planned rotation a year per site, with two issuer policy changes at an inline-key site |
| C: every 90 days | Shorter exposure of a key that leaked unnoticed | Four rotations a year for keys that never leave KMS; at an inline-key site, eight policy changes a year |

### The node and the store (decided here)

- **`Options.Node` is the installation, `session/<site>`,** the same name the seal block's wraps already use. It is a constant, not a flag. Every replica of a site shares the site's KMS keys, so the replicas are one node: a restarted replica's new key retires the earlier key of the node after `Overlap`, whichever replica added it. A node per pod would make every replica's identical key "another node's", and no replica could retire a key another one added.
- **The rings are items of session's own store,** under atoom's default prefix `token-ring/`: `token-ring/client-assertion` and `token-ring/identity-header`, beside `s/`, `t/`, `x/`, `o/` and `seal/`. On AWS this is the site's DynamoDB table, which is durable. The store driver's actions already cover what the ring needs (a consistent `GetItem` and `TransactWriteItems`), so the role needs no new right. A ring lost with its table makes the current keys join again by the shortcut. The previous keys are then missing from the JWKS, which is today's restart and no worse.
- **The cost** is one strongly consistent read of the ring for each signature: about two a minute per session and audience for the identity header (its reuse), and one per call to the issuer for the client assertion. That is in the order of the session read every check already makes.

### Audit

Each change of a ring is one security-audit record, reported through the token block's `Observe` by the one instance whose write made the change (the version guard). A new action `signing-key` is added to session's table: OCSF API Activity, activity "Other" named "Key Ring", outcome success. Its product object carries `site`, `purpose`, `kid`, `change` (`joined`, `activated`, `retired`, `dropped`, `forgotten`, `revoked` or `confirmed`), `state` and `reason` (`shortcut` when a key skipped its lead), and never a subject. `session ring revoke` emits through the same audit switch, so a revocation is recorded by the command that made it. `Observe` runs on the path of a signature, so the record is handed to the emitter without waiting, with the best-effort rule of every record but a sign-in. The catalogue grows by one action (`just catalogue`). Within a major version the table only grows, so the catalogue of the release covers the older ones ([0036](0036-atoom-0.9.0-and-the-audit-catalogue.md)).

### KMS, and what the deployment makes

Every rotation is a new KMS key (Context), so the KMS question is only how the deployment names the keys:

| Subject | With R2 B (recommended) | With R2 A |
| --- | --- | --- |
| Keys per site | `client-assertion-a`, `client-assertion-b`, `identity-header-a`, `identity-header-b` (`ECC_NIST_P256`, `SIGN_VERIFY`), and `wrapping` as before | `client-assertion`, `identity-header` and `wrapping`, as now, plus the previous key of a purpose kept enabled during a rotation |
| Aliases | `alias/<prefix>/<slot>`; session finds each slot by its alias, as it finds a purpose now | `alias/<prefix>/<purpose>`, re-pointed to the new key at a rotation |
| A rotation | A new key replaces the spare slot's key under its alias; the replaced key is disabled once dropped from the ring, then scheduled for deletion | A new key, the alias re-pointed, the old key kept enabled until the rollout and `Overlap` are over, then disabled and scheduled for deletion |
| session's role | `kms:DescribeKey`, `kms:GetPublicKey` and `kms:Sign` on every bound slot's key | The same three on the current and the previous key |
| Settings | `--key <slot>=awskms` for each slot, `--signing-slot PURPOSE=a\|b` | No new setting |

The deployment's change is the same either way in kind, and B's is larger:

- It makes the keys of both slots of each signing purpose, grants session's role the three actions on them, and gives the deployment a way to replace one slot's key (a generation per slot) and to set the current slot per purpose.
- **The existing key gets the second alias `<purpose>-a`** before the release with rings is deployed. A KMS key may have several aliases, and the kid is made from the key ARN, not the alias, so the kid does not change and no issuer or app sees a change at the migration.
- At a site with an inline-key issuer (sluis v1), the client's `jwks` in sluis's policy lists the keys of both `client-assertion` slots (R5 A), and changes at each rotation: the new key in before the restart, the old one out after `Retain`.
- At a Keycloak site the client keeps reading `/_session/jwks` by URL, and nothing at Keycloak changes, at the migration or at a rotation.

### What changes in session

Nothing below is built by this record; it is the change the owner's answers start.

- **`internal/signin`.** `TokenPurposes()` gives each purpose its `Ring`, with the slots, the current slot from the setting, the figures of R3 and the switches of R4. `Purposes()` declares the four slot names to the key drivers in place of the two purpose names. `Signer.JWK`, which expects one key and is used by tests, returns the key the ring signs with.
- **`internal/sealer`.** `Options` takes the token block's store client (`token.Options.Items`, the store session already opens), the node `session/<site>`, and an `Observe` that hands ring facts to audit. The seal block's rules allow `Sign` and `PublicKey` under the slot names, still nothing else.
- **`cmd/session`.** `--key` takes slot names (`client-assertion-a`, ...), and refuses the bare purpose names with a message that names the slots (breaking, start-up). New: `--signing-slot PURPOSE=a|b` (default `a`), the `Reconcile` runner, the 10-second copy of the JWKS, and the subcommand `session ring`.
- **`internal/audit`.** The action `signing-key`, and the committed catalogue made again.
- **The core.** Unchanged: the identity header is signed through the same signer, and `/_session/jwks` is served by the sign-in handler.
- **The version.** Before 1.0 a breaking change raises the minor version: the release with rings is 0.3.0 or later.

### The migration, with no gap

1. The deployment adds the alias `<purpose>-a` to each existing signing key, makes the `-b` keys, grants the role on them, and at an inline-key issuer adds the `-b` key of `client-assertion` to the client's `jwks` (R5 A). Nothing serving changes: the running release still finds its keys by the purpose aliases.
2. The release with rings is deployed with `--key <slot>=awskms` for the four slots and slot `a` current. The first replica that signs finds no ring item; its current key, the same KMS key as before, joins `active` by the shortcut. Its kid is the kid issuers and apps already hold, and the JWKS lists the same keys. Replicas of the old release keep signing with the same key during the rolling restart, so there is no moment without a key and no kid that a reader does not know.
3. After the rollout, the deployment may remove the bare purpose aliases.
4. The first scheduled rotation (R8 B) runs on the development environment, through R2's steps, with the remote conformance run before and after it.

### Tests to add

- **Unit, on the store double with a clock the test moves:** the figures against their inputs (R3); a migration onto an empty ring keeps the kid and the JWKS; a rotation to the spare slot publishes the new key for `Lead` while the old key signs, then signs with the new key, keeps the old key in the JWKS for `Retain` and then drops it; an identity header signed by the old key verifies against the JWKS until it expires; two instances of one node on one store through a rolling restart (the old instance signs until `Overlap`); `session ring revoke` takes the key out of `/_session/jwks` (within the copy's 10 seconds) and out of `Sign` at once, and the switch-then-revoke path of a compromise leaves no gap; a ring that cannot be read answers 503 on the identity header and fails the sign-in closed; one `signing-key` audit record per change, checked against its schema.
- **Against Keycloak:** a client declared with session's JWKS URL (today's test declares the key inline) signs in, exchanges and refreshes across a rotation of `client-assertion`, with no failed token request.
- **Against sluis v1:** a client whose inline `jwks` holds both slots' keys signs in and refreshes across a rotation; a slot made current whose key sluis does not hold is refused at sluis's token endpoint, which is the case R5 A's procedure prevents.
- **The conformance suite:** a scenario that rotates both purposes between two sign-ins through each host, and checks that the identity header the backend received before the rotation still verifies against the JWKS fetched after it.
- **The remote runner:** unchanged. It cannot restart a deployed site, so the rotation on the development environment (R8 B) is run by an operator, with the remote run before and after.

## Consequences

- A rotation stops breaking apps and issuers. The previous key stays in `/_session/jwks` until every token it signed has expired. With R2 B the new key is published before it signs.
- Every signature and every key set costs a linearizable read of a ring; a ring that cannot be read fails the signature closed, like a store that cannot be read fails the check.
- With R2 B a site has four signing keys on KMS instead of two, and `--key` names slots: a breaking change of the start-up flags, made once at the migration.
- At a sluis v1 site each rotation is also two changes of sluis's policy (R5 A), until sluis v2 or R5 C.
- Revocation exists for the first time: a key can be taken out of the JWKS and out of signing at once, by an operator, with an audit record.
- Design section 17, question 6, is answered once the owner picks R1 to R8.

## Roads not taken

| Road | Why not |
| --- | --- |
| Handing the previous key to `KeySet` as a host key (`HostKey`), the road 0022 kept open | A second, weaker copy of the ring in session's code, with no states, no revocation and no shared item between replicas; atoom record 0024 answers 0019's question with the ring |
| Key versions on the key port, or KMS key rotation | atoom record 0024 rejected versions on the port; AWS KMS does not rotate asymmetric keys |
| A node per pod | Replicas share a key, so a pod could not retire a key another pod added; atoom's rule is one node per shared key |
| A ring for the wrapping key | Not a token purpose; the seal block's `Rotate` and `Rewrap` are its rotation (0021) |
| A client-assertion key per issuer (R1 C) | Twice the keys and slots, and an inline-key issuer still needs each of them registered |
| session making the next key itself, on a timer | session never makes a key (0019); the key policy and the cadence are the deployment's |
| A snapshot of the ring for `Sign` | atoom rejected it: a revocation would reach other instances late. Only the served JWKS bytes are kept for 10 seconds (R6), and readers cache them for 300 anyway |
| The figures as flags or site-file fields | Each figure follows from a lifetime in code and the JWKS's `max-age`; a separate knob could fall out of step with them, which `token.New` would catch only at the lower bound |
| `Bootstrap` above 0 | session runs one node per site, so the shortcut covers a first deploy |
| A separate JWKS path for the client assertion, now | Only option R5 C needs it; one document keeps the path issuers and apps already use |

## Open

- The owner's answers to R1 to R8.
- Whether the readers of the identity header at the first sites fetch the JWKS again on an unknown kid. It decides how much R2 A would break there, and does not matter under R2 B.
