# 0052. session moves to wrapped signing rings under one root key per installation

Status: proposed, 2026-12-17 (the maintainer accepts on the pull request). Supersedes [0050](0050-an-interim-with-no-spare-signing-slot.md) once built, and supersedes the two slots, the scheduled rotation and the `--key` and `--signing-slot` flags of [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) for the two signing purposes
Date: 2026-12-17

Says how session moves to the key scheme that [0050](0050-an-interim-with-no-spare-signing-slot.md) promised "a separate record" for: one symmetric root key for each installation, with the signing pairs of the client assertion and the identity header made daily, wrapped under the root and opened in memory. It is written against atoom 0.20.0, which session pins in the same release as its first step (hardening); the rest is planned and is not built by this record. "Open:" marks a question nobody has decided.

## Context

Since [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) each site has two signing purposes, `client-assertion` and `identity-header`, and each purpose has a ring of two slots, `a` and `b`, each slot a KMS key that the deployment makes (`alias/<prefix>/<purpose>-a`, `-b`). A rotation is a deployment's act: a key in the spare slot and a restart. Every signature is a KMS call. The number of KMS keys is four for each site. [0050](0050-an-interim-with-no-spare-signing-slot.md) let a deployment leave the spare slot unbound (`--key SLOT=none`) because making the spare keys is the work the scheme below makes unneeded.

atoom has accepted that scheme, in three records (accepted 2026-12-16) and released it as 0.19.0 and 0.20.0:

- [0048](https://github.com/truvity/atoom/blob/master/docs/decisions/0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md): a root layer of the key port. A symmetric root key never leaves its store (a KMS key, for a deployment on AWS); `Encrypt`, `Decrypt`, `GenerateDataKey` and `GenerateDataKeyPairWithoutPlaintext` work under an encryption context of exactly five fields (`domain`, `installation`, `scope`, `purpose`, `generation`).
- [0049](https://github.com/truvity/atoom/blob/master/docs/decisions/0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md): a short list of anchor purposes whose keys never leave a store; a split of the root into a minter (makes) and a server (opens); and the process hardening of a process that holds opened keys (`common/harden`: not dumpable, no core file, no debug endpoint, memory out of swap). A process that cannot take the steps does not start. It names a web-session service's client assertion and identity header as working purposes, not anchors.
- [0050](https://github.com/truvity/atoom/blob/master/docs/decisions/0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md): a working signing pair is wrapped under the root. The token block's ring mints one pair for each generation (a day) ahead of its time, keeps it as a blob in the ring's own item, and signs through the seal block's `SignWrapped`, which opens the pair in memory. The kid is the pair's thumbprint.

The atoom record numbers above are atoom's. The records of this repository with the same numbers are different ones.

## Decision

### The scheme

For each site, the two signing purposes become **wrapped rings**: a ring declared with atoom's `Ring.Wrapped`, whose purpose has `class: working`, the algorithm ES256, the kid the thumbprint of the key (RFC 7638), and the interval of a generation one day. The pair's encryption context is `{domain: token, installation, scope, purpose, generation}`: the installation is the installation of session (`--installation`), the scope is the site, the purpose is `client-assertion` or `identity-header`. A token lives 60 seconds, far inside one generation. The wrapping key of the seal block (`wrapping`, an ECDH key for the data keys that seal sessions and records) is not touched by this record (see Open).

The root is one symmetric KMS key for each installation. It is a custody key: the deployment makes it in a unit of its own, with the key policy of atoom's record 0049, and its creation, policy and deletion each need the owner's approval.

### Two workloads: `session mint` and `session serve`

| | `session mint` (new) | `session serve` |
| --- | --- | --- |
| Role of atoom's ring | `RoleMinter` | `RoleServer` |
| What it does | Makes the pair of the next generation ahead of its time, writes it into the ring's item in the store, and moves the ring's states (`pre_published`, `active`, `retiring`, `dropped`) by atoom's `Reconcile` | Signs. Reads the ring, hands the active pair's blob to the seal block's `SignWrapped`, checks the signature, answers the JWKS |
| The root | `kms:GenerateDataKeyPairWithoutPlaintext` on the installation's root, and nothing else on it (no `Decrypt`, no `Encrypt`, no `GenerateDataKey`) | `kms:Decrypt` on the root, which the seal block's `SignWrapped` uses, with the key policy's conditions on the encryption context. Never `Encrypt`, never a generate call |
| The store | Writes the ring items | Reads the ring items. It writes them only for what the ring does as a server (a revocation) |
| Listeners | None that take a request. A probe and `/metrics` only | The sign-in paths, the checks, `/metrics` |
| Hardening | atoom's `common/harden`; no start without it | The same |

`serve` never mints: no process that takes a request from the network holds the permission to make a key. `mint` runs as a workload of its own, with a role of its own and no inbound traffic; the deployment makes its key-policy statement and its role separate from `serve`'s. `mint` makes each generation ahead by at least the ring's lead and the host's own margin, so a `mint` that is down for a day does not stop signing; an alert on "the next generation is not minted" is the deployment's. The ring's items, the states, the lead and the retain time are atoom's, and the figures of [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) R3 (`TokenLifetime`, `CacheMaxAge`, `Lead`, `Retain`) stay session's constants where they still apply.

### The seal rules

The seal block of session runs in the process of `serve`, and the token server is its only caller for signing. Its rules admit the operations `sign_wrapped` and `revoke_wrapped` **only for the in-process token server**, and admit them for no other caller. atoom is clear that this is the host's rule: a holder of a blob could otherwise sign around the token block, and a revocation held in the block's memory does not outlive a restart. The data-key purposes keep the rules they have.

### Hardening

`session serve` and `session mint` call atoom's `harden.Process` after the flags are parsed and before anything is read (the site file, a key, the store), and **refuse to start** when a step fails. There is no flag that skips a step. `serve` registers the hook of a swap loss and stops serving when it fires, so that the app closes and the seal block forgets its opened pairs; the process then exits with status 70. A host that has swap needs `RLIMIT_MEMLOCK` unlimited or `CAP_IPC_LOCK`, or no swap at all. This part is built by the release that carries this record (step 1 of the plan below), because it protects the process whatever the keys are.

### What is retired

- The four KMS keys of each site (`client-assertion-a`, `-b`, `identity-header-a`, `-b`) and their aliases. First the deployment disables them and then schedules their deletion, each step with the owner's approval, and neither starts until the wrapped rings serve every site.
- The slots `a` and `b` and the flags that name them: `--key` for these four, and `--signing-slot`. `--key wrapping=...` stays.
- The scheduled rotation of two slots and the compromise path of 0038 R4 that restarts onto the spare slot. A rotation is a generation made by `mint`, and a compromise is `session ring revoke` (which tells the seal block's `RevokeWrapped`); the next signature already uses the next pair.
- `--key SLOT=none` of [0050](0050-an-interim-with-no-spare-signing-slot.md), with the record. An old flag is an unknown flag, as `--site-publisher` is after [0051](0051-no-configuration-is-signed.md): a deployment that still passes it must not believe it is honoured.
- The rule that a start with a login issuer binds four signing keys, and the migration step that makes the `-b` keys.

### Until this record is built

The two purposes stay on the slots of 0038 and 0050 as in v0.4.0. They are declared `class: anchor` to atoom's token block, which every purpose must declare since atoom 0.19.0: an anchor purpose signs with a key of the key port in its slot, which is what they do, and it refuses a wrapped-pair ring, which they do not have. The move to `class: working` is part of this record's code.

## Consequences

- **The migration, in this order.** (1) The deployment makes the root and the two roles and their key policy (the owner's approval, a security review). (2) `session mint` starts, and makes the first generations; they are `pre_published` for the lead. (3) `serve` of the release that carries the code is deployed, with the wrapped rings. A start of `serve` before step 2 finds no pair and signs nothing.
- **The ring items are new.** The wrapped rings use another `RingPrefix` than the slot rings: atoom refuses a wrapped ring whose item still holds a slot key, `pre_published` or `active`. The old `token-ring/...` items stay in the store, unread, until a later cleanup.
- **Sessions survive.** A person's session is a record in the store, found by the cookie's sealed id, and the seal block's wrapping key and data keys are not changed. Nothing about a session depends on a signing key. What the switch changes is the key that signs the next identity header and the next client assertion, both of 60 seconds.
- **The identity header and the client assertion during the switch.** The key set that `/_session/jwks` serves lists, for one overlap, the old slot keys (as atoom's host keys, public keys only, read from KMS once at the start) and the new ring's keys, `pre_published` and then `active`. The overlap is at least `TokenLifetime` plus `CacheMaxAge` of the purpose after the last token an old key signed (11 minutes for the identity header with the figures of 0038 R3), and the deployment drops the old keys with the next release: `serve` is deployed without them, and the KMS keys follow as above. The new key is published for the lead before it signs, so a reader that fetched the JWKS during the lead has it.
- **The rollout has a mixed window.** While old (v0.4.0) and new replicas run together, a new replica lists both old and new keys, and an old replica lists the old keys only and does not read the new rings. A reader that gets the JWKS from an old replica and a token from a new one meets an unknown kid. Keycloak fetches again on an unknown kid, and an app that does not may refuse an identity header until its cache ends (`CacheMaxAge`). The deployment keeps the window short (a surge, not a slow rolling restart). Open: whether a bridge release is worth it (see Open).
- **An issuer that holds the client assertion's key inline cannot follow a daily key.** The ring publishes a new key every day, and a deployment that registers the key at an issuer by hand (sluis v1, [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) R5) cannot do that daily. A site with such an issuer needs an issuer that reads the JWKS by URL before it moves. Open: whether such a site keeps one anchor key for the client assertion alone.
- **Cost and ceiling.** A signature is made in memory: no KMS call for each token, no rate ceiling, and the number of KMS keys for signing is one root for each installation, not four for each site. The KMS calls that remain are one `GenerateDataKeyPairWithoutPlaintext` for each site, purpose and day, and one `Decrypt` for each pair for each replica for each opening (the pair is cached for at most the generation's window).
- **What is given up, honestly.** A dump of the process, or a leaked `Decrypt` permission, can forge a site's tokens until the next generation or a revocation. A KMS signing key could not be copied out. atoom's owner accepted that for working keys, and the hardening above is its condition. A revocation is held in the seal block's memory: a restart forgets it, and the token block tells the seal block again at the first call that reads the ring, so the window of exposure is what the generation's window and that first call bound.
- **A deployment must run Linux and take the hardening.** `serve` and `mint` refuse to start on another platform, and where the memory cannot be locked and swap is on. `session serve` behind the Lambda Web Adapter is the shape to check (see Open).
- **Breaking.** The flags, the KMS keys, the roles, the workloads and the ring items change. Each part has its own entry in `CHANGELOG.md` with what the deployment must do; the first is the hardening of `serve`.
- **The plan.** Step 1, this release: atoom 0.20.0 and the hardening of `serve`. Step 2: `session mint`, the wrapped rings, the seal rules and the retirement of the slots, in one release, with the migration guide in [key-rotation.md](../key-rotation.md). Step 3: the owner approves the disabling and the deletion of the old KMS keys, deployment by deployment.

## Roads not taken

| Road | Why not |
| --- | --- |
| Keep the slots and make the `-b` keys (what [0050](0050-an-interim-with-no-spare-signing-slot.md) refused) | Four KMS keys for each site, a KMS call for each signature, a rotation that is a manual step with a restart: the cost atoom's scheme removes |
| Let `serve` mint, on a timer, with a lease | One process, no second workload, but the process that takes requests would hold the permission to make a key; atoom's role split is the point of the scheme |
| Keep the two purposes as anchor purposes, with one KMS key for each | atoom's 0049 names them working purposes; an anchor refuses a wrapped ring, so the cost stays. It is the state of v0.4.0 and the state until this record is built |
| Switch with no overlap: drop the old keys at the first start of the new release | An app that cached the JWKS would refuse every header until its cache ends |
| Reuse the slot ring's item for the wrapped ring | atoom refuses a wrapped ring whose item holds a slot key; it needs another `RingPrefix` or a revocation of the slot keys, which would stop the old replicas |
| Keep `--key SLOT=none` as a flag that does nothing | A deployment that still passes it believes its keys are bound as before; an unknown flag stops the start |
| A switch that lets a host start without hardening, for development | atoom's `Process` has no such switch, and takes no argument; a development host that is not Linux does not run `serve`, it uses the tests |
| One role for both `mint` and `serve` | It would give the process that takes requests the generate call |

## Open

- Whether the wrapping key of the seal block (`wrapping`, ECDH P-384) also moves under the root. This record leaves it as it is.
- The scope of the encryption context: the site's name is proposed; the installation's name must then be unique in the deployment's root policy.
- The figures: `MintAhead`, the lead and the overlap of the wrapped rings, how often `Reconcile` runs in `mint`, and the overlap of the old keys in the JWKS during the switch.
- The shape of `session mint`: one pass that a scheduler runs, or a loop; its probe and its alert for a generation that is not minted ahead; and whether it writes an audit record for a minted pair (the catalogue would gain an action).
- How the seal rules tell the in-process token server from another caller of the seal block in the same process.
- Whether the release needs a bridge: a release that lists the new rings in the JWKS and still signs with the slots, deployed before the switch, so that old and new replicas never disagree about the JWKS.
- What a site with an issuer that holds the client assertion's key inline does (above).
- Whether `session serve` behind the Lambda Web Adapter can take the hardening: the memory step needs `CAP_IPC_LOCK` or a high `RLIMIT_MEMLOCK`, or no swap, and a Lambda function has neither of the first two. `session authorizer` builds the same blocks (it signs the identity header too) and is not hardened by this record: with the wrapped rings it would open pairs, so it must be decided with the Lambda question, before the step that retires the slots. A command that only reads or changes the rings for an operator (`session ring`, `session site erase`) is short-lived and is not hardened either.
- The deployment's asks: `swapoff` on the CI runner of the socket-drivers job (the real `session serve` binary runs there), and the pins of atoom's images in the `Justfile` (0.15.0) to 0.20.0.
