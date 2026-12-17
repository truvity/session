# Signing keys: slots, rotation and revocation

For operators of a deployment. What session needs for its signing keys, how a deployment moves a running site onto the rotation ring, how it rotates a key, and how it revokes one. The reasoning is in decision record [0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md); the design is in [design.md](design.md#keys-and-sealing).

## What the deployment provides per site

session signs two kinds of token, each with its own keys: the `private_key_jwt` client assertion it sends to the issuer (`client-assertion`), and the identity header it sends to apps (`identity-header`). Each of them has a rotation ring with two key slots, `a` and `b`. session never makes a key: the deployment makes them, holds their key policy and gives session's role the right to use them.

| KMS key (alias) | Key spec and usage | session's role needs |
| --- | --- | --- |
| `alias/<prefix>/client-assertion-a` | `ECC_NIST_P256`, `SIGN_VERIFY` | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:Sign` |
| `alias/<prefix>/client-assertion-b` | `ECC_NIST_P256`, `SIGN_VERIFY` | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:Sign` |
| `alias/<prefix>/identity-header-a` | `ECC_NIST_P256`, `SIGN_VERIFY` | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:Sign` |
| `alias/<prefix>/identity-header-b` | `ECC_NIST_P256`, `SIGN_VERIFY` | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:Sign` |
| `alias/<prefix>/wrapping` (when the wrapping key is on KMS) | `ECC_NIST_P384`, `KEY_AGREEMENT` | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:DeriveSharedSecret` |

`<prefix>` is `--kms-alias-prefix`, `session/<site>` by default. A slot may name its key instead of using the alias: `--key client-assertion-b=awskms:<key ID, key ARN or alias name>`. A site with a login issuer binds every slot at every start, so all four signing keys must exist and be enabled, or the start fails, unless the spare slot of a purpose is left unbound on purpose with `--key client-assertion-b=none` or `--key identity-header-b=none` (an interim, [below](#a-site-with-no-spare-slot-interim)). A site declares only the purposes it uses: a site whose issuers are all verify-only (`login: false`) has no client assertion and no ring for one, so it declares no `client-assertion` slot, needs only its two `identity-header` keys, and has no `client-assertion` key to make, name or grant ([record 0040's amendment](decisions/0040-bearer-callers-beside-browsers.md#amendment-of-2026-12-08-verify-only-issuers-the-audience-list-and-what-is-on-master); the owner's decision of 2026-12-08). An installation whose sites are all verify-only therefore needs no `--key client-assertion-a=awskms` or `-b`; a deployment that still passes them keeps starting, because a `--key client-assertion-a|b` that no site uses is ignored, with one info line. Beside a login site such a value is the login site's. A `--key SITE/client-assertion-a=...` that names a verify-only site is refused. Every slot a site does declare still needs a driver choice: a slot with no `--key` is on the software driver and then needs `--key-dir`. The wrapping key has no ring.

The rings are items of session's own store, `token-ring/client-assertion` and `token-ring/identity-header`, beside the sessions and the seal block's wraps. The store driver's existing rights cover them.

### The flags

```text
session serve ... \
  --key client-assertion-a=awskms --key client-assertion-b=awskms \
  --key identity-header-a=awskms --key identity-header-b=awskms \
  --key wrapping=awskms \
  --signing-slot client-assertion=a --signing-slot identity-header=a
```

- `--key SLOT=DRIVER[:KEY]` names a slot (`client-assertion-a`, `client-assertion-b`, `identity-header-a`, `identity-header-b`) or `wrapping`; the client assertion's slots only exist for a site with a login issuer. The bare purpose names `client-assertion` and `identity-header` are refused at start, with a message that names their slots. A slot not named is on the key file in `--key-dir` (local runs and tests).
- `--key SLOT=none` for a `-b` slot leaves the spare slot unbound (an interim, [below](#a-site-with-no-spare-slot-interim)).
- `--signing-slot PURPOSE=a|b` names the current slot of a ring: the slot whose key is to sign. A purpose not named is on `a`.
- The same flags are given to every replica of the site, to the Lambda authorizer, and to `session ring`.

The Lambda authorizer reads and moves the rings at its calls but runs no loop: a frozen function has no clock. `session serve` runs the loop.

## The figures

Constants in session's code, not settings. A key is published for `Lead` before it signs, keeps signing for `Overlap` after a newer key of the site became active (the replicas of a rolling restart that have not restarted yet), and stays in `/_session/jwks` for `Retain` after it stops signing.

| Figure | `client-assertion` | `identity-header` |
| --- | --- | --- |
| `Lead` (published before it signs) | 10 minutes | 15 minutes |
| `Overlap` (the old key still signs) | 10 minutes | 10 minutes |
| `Retain` (published after it stops signing) | 10 minutes | 10 minutes |
| `CacheMaxAge` (the longest a reader's copy of the JWKS may live) | 6 minutes | 11 minutes |
| `TokenLifetime` (with the skew) | 2 minutes | 2 minutes |

`/_session/jwks` keeps `Cache-Control: max-age=300`. session serves it from a copy at most 10 seconds old, and runs the rules of the rings every 60 seconds (with up to 10 seconds of jitter) as well as at every signature.

## Moving a running site onto the ring

Done once, with no gap: no reader meets a kid it does not know, and nothing is signed by a key a reader has not seen. The kid is made from the key ARN, not the alias, so the existing keys keep their kids.

1. **Before the release with rings is deployed**, with the running release untouched:
   1. Add the alias `alias/<prefix>/<purpose>-a` to each existing signing key (`client-assertion` and `identity-header`). A KMS key may have several aliases.
   2. Make the keys of the `b` slots, `alias/<prefix>/client-assertion-b` and `alias/<prefix>/identity-header-b`, and grant session's role the three actions on them.
   3. At an issuer that holds the client assertion's key inline (sluis v1), add the public key of `client-assertion-b` to the client's `jwks` beside the existing key, and let the issuer take the new policy. An issuer that reads `/_session/jwks` by URL (Keycloak) needs nothing.
2. **Deploy the release with rings** with `--key <slot>=awskms` for the four slots and slot `a` current. The first replica that signs finds no ring in the store; its current key, the same KMS key as before, becomes active at once (the shortcut), with the kid issuers and apps already hold. Replicas of the old release keep signing with the same key during the rolling restart.
3. **After the rollout**, the bare purpose aliases (`alias/<prefix>/<purpose>`) may be removed.
4. Check with `session ring show` (below): each ring has one key, slot `a`, `active`, signed with by this node.

## A scheduled rotation

A rotation is the deployment's act: a new key in the spare slot and a restart with that slot current. session never makes a key and never rotates by itself. The first scheduled rotation runs on the development environment before the first site relies on one, with the remote conformance run (`just test-remote`) before and after it; after that, once a year and on need.

Say slot `a` is current and `b` is the spare.

1. **Bind the spare slot to a new key.** Make a new KMS key and point `alias/<prefix>/<purpose>-b` at it (or name it in `--key <purpose>-b=awskms:KEY`). Grant session's role the three actions on it. The key it replaces, if any, was dropped from the ring at the previous rotation.
2. **At an inline-key issuer, register the new key first** (client assertion only). Add the new public key of `client-assertion-b` to the client's inline `jwks` and let the issuer take the policy **before** the next step. The issuer then holds both slots' keys. A slot made current before the issuer holds its key fails every sign-in, refresh and revocation at that issuer until it does: session does not check this step.
3. **Restart with the spare slot current**: `--signing-slot <purpose>=b`, a rolling restart. The new key joins the ring `pre_published` and appears in `/_session/jwks`; the old key still signs.
4. **Wait.** After `Lead` the new key becomes active and signs; the old key keeps signing on replicas that have not restarted for at most `Overlap`, then retires; it leaves `/_session/jwks` after `Retain`. For the identity header that is about 35 minutes from the restart, for the client assertion about 30. `session ring show` shows each step.
5. **After the old key is dropped** (its state is `dropped` in `session ring show`):
   - at an inline-key issuer, remove the old key of `client-assertion` from the client's `jwks`;
   - disable the old KMS key, then schedule it for deletion.
   Slot `a` is now the spare for the next rotation.

Both purposes may rotate in the same restart, or one at a time. A restart with no key change (a crash, a deploy, a scale-up) changes nothing in the rings.

## A compromise

1. Restart with the spare slot current (`--signing-slot <purpose>=b`). The spare key is already registered at an inline-key issuer (step 2 above was done when the slot was bound), so it can sign at once.
2. Revoke the compromised kid: `session ring revoke --purpose <purpose> --kid <kid>`. No key of the ring is active then, so the spare key becomes active at once at the next signature or `Reconcile`, without waiting for `Lead`. There is no gap.

Revoking first and restarting second also works, with a gap until the restart in which nothing of that purpose signs: the identity header and the sign-in answer 503.

A revocation is final: the key is out of signing at once on every replica (the ring is read at every signature) and out of the served `/_session/jwks` within 10 seconds. Readers' copies of the JWKS may hold it for up to `max-age` (300 seconds). Afterwards, bind a new key to the revoked key's slot, as in a scheduled rotation, and remove the revoked key from an inline-key issuer.

## A site with no spare slot (interim)

[Record 0050](decisions/0050-an-interim-with-no-spare-signing-slot.md) suspends, for an interim, the rule that both slots of a signing purpose are bound at every start. A deployment that has one key for each purpose, bound to the slot `a`, leaves the spare slot unbound on purpose, until the key scheme that replaces the per-slot keys is in:

```text
session serve ... \
  --key client-assertion-a=awskms --key client-assertion-b=none \
  --key identity-header-a=awskms --key identity-header-b=none \
  --key wrapping=awskms
```

- `--key [SITE/]PURPOSE-b=none` is for the slot `b` of a signing purpose only. `client-assertion-a=none`, `identity-header-a=none` and `wrapping=none` are refused at start, and so is `--signing-slot PURPOSE=b` for a purpose whose `b` is `none` (`no spare slot: bind PURPOSE-b to rotate`). A slot that no `--key` names is still bound, and its key must exist, so a flag forgotten still fails the start.
- A slot left `none` is declared to no key driver and is never offered to the ring. The ring of that purpose has the one slot `a`; the other purpose, and every site that binds both slots, are as above. The start logs one warning for each purpose that has no spare.
- **There is no rotation.** The scheduled rotation, and the restart onto the spare slot, need a spare key. The key of the slot `a` stays until the new key scheme replaces it, or until it is revoked.
- **A revocation stops signing.** `session ring revoke` works, and `session ring show` says under its table which purposes have no spare. After a revocation no key of that purpose is active, and the revoked key never joins again: the identity header and the sign-in answer 503 (for the client assertion: no sign-in, no refresh) until a key is bound again. Bind a new key to the slot `a` (a new KMS key under its alias, or a new `--key` key), at an inline-key issuer register it first, and restart; the new key becomes active at the next signature.
- To have a rotation again, make the `-b` key, bind the slot and remove the `none` value. Nothing else changes.

The release that moves to the new key scheme removes `none`, or keeps it refused.

## `session ring`

Run it where `session serve` runs, with the same image, role and flags (the site source, the store, `--key`, `--signing-slot`, the audit switch): in the session container, or as a one-off job of the same image and service account. It needs no listener and no new right. The serve-only flags (`--listen`, `--check-grpc`, `--check-http`, `--check-nginx`, `--admin`) are accepted and ignored. Give it the same `--signing-slot` as the running service: its start brings the rings in line with this node's slots, as a replica's start does.

- `session ring show [flags]` prints each ring: the purpose, the slot, the state, since when (UTC), whether this node signs with the key, and the kid. A ring whose node holds no active key says so: nothing of that purpose signs.
- `session ring revoke --purpose PURPOSE --kid KID [flags]` revokes one key, at once and for good. It refuses a purpose without a ring and a kid that is not one. A kid the ring does not hold yet is recorded too, so that key never joins.

Each change of a ring, whichever instance or command made it, is one security-audit record of the action `session.signing-key` (API Activity, activity "Key Ring"): the site, the purpose, the kid, the change (`joined`, `activated`, `retired`, `dropped`, `forgotten`, `revoked`), the state after it, and `reason: shortcut` when a key skipped its lead. `session ring revoke` sends its record through the audit switch before it exits.

## Several sites in one installation

With `--site` (decision record 0039) the keys and rings are each site's own. What changes from the one-site text above:

- The key port's purposes, and so the names in `session ring show`, are `<purpose>-<site>-<slot>`. On KMS the alias of a slot is `alias/<prefix>/<site>/<slot>` (`alias/session/docs/client-assertion-a` with the default prefix `session`, which is the alias a one-site installation had), and the wrapping key's is `alias/<prefix>/<installation>/wrapping`: one wrapping key for the installation, one pair of ring keys for each site and purpose. A deployment makes `4 x sites + 1` keys for sites that all have a login issuer; a site whose issuers are all verify-only needs only its two `identity-header` keys (`2 x sites + 1` for such sites), and has no `client-assertion` key (see above).
- `--key [SITE/]SLOT=DRIVER[:KEY]` and `--signing-slot [SITE/]PURPOSE=a|b`: with `SITE/` it is that site's, without it it is that slot or purpose of every site. A `:KEY` needs `SITE/` when the installation has several sites, because a key is one site's. Rotating `docs` alone is `--signing-slot docs/client-assertion=b --signing-slot docs/identity-header=b`; the other sites' slots do not move.
- The rings are items under `<site>/token-ring/`, and the node is `session/<site>`: a site's rotation, revocation and audit records touch that site only.
- `session ring show` prints the rings of every site; `--ring-site NAME` names one. `session ring revoke` needs `--ring-site` when the installation has several sites, because a revocation touches one site's ring.
- A key directory of the software driver keeps the slots as files named by the key port's purposes, `client-assertion-<site>-a` and so on; a key directory of an earlier release does not match, and new keys are made for the sites' slots.
- A site that leaves the installation is offboarded with `session site erase` ([sites.md](sites.md#offboarding-a-site)), which leaves its four signing keys to the deployment: schedule their deletion once the issuers no longer trust their kids. A site that is promoted keeps them (sites.md, promotion).
- The wrapping key's purpose in the key port is `wrapping-<installation>` (decision record 0044), named by `--installation` (without it, the one site's name): a software key directory keeps it as the file of that name, and a key driver over a socket declares it (`session purposes --installation NAME --site ...`), so that two installations on one driver have a key each. The alias above and the `--key wrapping=...` slot are the same as before.

## Keys on a card

Proposed by [record 0045](decisions/0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md), not built. On a node that holds a card of its own, session's signing keys are not on the card: the identity-header and client-assertion keys are software keys, made once for the installation and sealed to every node's card, and they keep the slots, the figures and the scheduled rotation above. The card holds one key for session, the recipient key `wrapping-<installation>`. Keys on a card change on events only (a node is added or removed, a card is lost or replaced), never on a schedule.

## Local runs

On the key file driver (`--key-dir`) the slots are files of their own, `client-assertion-a`, `client-assertion-b` and so on, made at the first start. A key directory of an earlier release keeps its keys under the purpose names, which the release with rings does not read: it makes new keys for the slots.
