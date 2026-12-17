# 0050. An interim: a signing purpose with no spare slot (`--key SLOT=none`), until the root key scheme

Status: proposed, 2026-12-16 (the maintainer accepts on the pull request). Superseded by [0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md) (proposed 2026-12-17): the root key scheme this record waits for. The code that builds 0052 retires the slots and `--key SLOT=none` (an unknown value is refused); until that release is tagged, the text below describes the last tagged release
Date: 2026-12-16

An interim that suspends, in part, the two-slot rule of [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) for login sites. A site may leave the spare slot `b` of a signing purpose unbound, on an explicit setting, until the key scheme that replaces the per-slot keys is in. It adds one value of `--key` and changes nothing for a deployment that binds all four slots. It ends with the release that moves to the root scheme.

## Context

[0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) (R2 B) gives each signing purpose two slots, `a` and `b`, and session 0.3.0 binds both at every start of a site with a login issuer: all four signing keys must exist and be enabled, or the start fails ([key-rotation.md](../key-rotation.md)). The second slot is what makes a rotation publish the new key before it signs, and what makes the answer to a compromise immediate.

A deployment that has one key for each purpose, bound to the slot `a`, cannot start on 0.3.0 without making two more keys for each site. Those keys would be made for a short life. A different scheme is accepted in atoom's records [0048](https://github.com/truvity/atoom/blob/master/docs/decisions/0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md), [0049](https://github.com/truvity/atoom/blob/master/docs/decisions/0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md) and [0050](https://github.com/truvity/atoom/blob/master/docs/decisions/0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md) (accepted 2026-12-16): one symmetric root key for each installation, with signing pairs that are minted daily, wrapped under the root and opened in memory. In that scheme a signing key is not a key of the key port bound to a slot, so the per-slot keys, the slots and the scheduled rotation of two slots go. A separate record will say how session moves to it.

Until then the choice for such a deployment is to make the spare keys now, or to run with one key and say so.

## Decision

A spare slot may be left unbound, explicitly. This suspends one rule of 0038, for the sites and purposes that say so, until the end below.

### The setting

`--key [SITE/]PURPOSE-b=none`, for example `--key client-assertion-b=none` or `--key docs/identity-header-b=none`. It is the form of `--key` that already names a slot and takes `SITE/` and its precedence: one value for every site that has the purpose, and a value of the site's own wins over it. It is explicit, so a flag that is forgotten still fails the start, as 0038 has it: a slot that no value names is bound, and its key must exist.

| Rule | |
| --- | --- |
| Only the slot `b` of a signing purpose (`client-assertion-b`, `identity-header-b`) may be `none` | The slot `a` is the one a ring starts with. `client-assertion-a=none` and `identity-header-a=none` are refused at start |
| The current slot must be bound | `--signing-slot PURPOSE=b` with `PURPOSE-b` left `none` is refused, with the message `no spare slot: bind PURPOSE-b to rotate` |
| The wrapping key can never be `none` | The seal block cannot run without it. `wrapping=none` is refused |
| `none` takes no key | `none:KEY` is refused |
| A site declares only the purposes it uses | `none` for `client-assertion-b` is for a site with a login issuer; a `SITE/` value for a verify-only site is refused, as for any key of a purpose it does not use ([0040](0040-bearer-callers-beside-browsers.md)) |

### The ring

A slot left `none` is declared to no key driver, so nothing asks a driver for its key, and it is never offered to the ring as a key. The ring of that purpose is declared to atoom's token block with the slot `a` alone: `Ring.Slots` holds one slot and `Ring.Current` is that slot. atoom's block takes a ring of one slot (`Slots` is a list, and its checks need only that each slot is a purpose name, named once, and that `Current` is one of them). Its figures, states and the item in the store are as in 0038; a first key joins `active` by the shortcut, and a restart onto the same key changes nothing.

### What the commands do

- **Start.** One warning line for each purpose of each site that has no spare slot, `ring has no spare slot`, with the site, the purpose and the unbound slot.
- **`session ring show`** prints each ring as before, and under the table says, for each purpose with no spare, `PURPOSE: no spare slot: bind PURPOSE-b to rotate`. It has no rotation to refuse; the refusal of a rotation is the one of `--signing-slot` above.
- **`session ring revoke`** still works: a revocation is the act the interim must keep. After it, the command says that the purpose signs nothing until a key is bound again.

### What is suspended

For a purpose whose spare slot is `none`:

- 0038 R2 B's rule that both slots are bound at every start.
- The scheduled rotation and its restart onto the spare slot (R2, R4, and "A scheduled rotation" in [key-rotation.md](../key-rotation.md)).
- The compromise path of 0038 that restarts onto the spare slot and then revokes (the "no gap" row of R4). With no spare, a revocation leaves the purpose with no signing key.
- The migration step that makes the `-b` keys (and, at an issuer that holds the key inline, registers the `-b` key).

Not suspended: the figures, the key states, the `/_session/jwks` document and its copy, the node and the store, the audit record `signing-key`, the `Reconcile` loop, `session ring revoke`, and every site that binds all four slots.

### The end

The release that moves to the root scheme removes `none`, or keeps it refused: a signing key is then no key of the key port in a slot, so there is no slot to leave unbound. A deployment that wants a rotation before then binds the `-b` key and drops the setting; nothing else changes for it.

## Consequences

- **No rotation, and no swap to the slot `b`,** for a purpose that sets `none`. A key stays until the root scheme replaces it, or until it is revoked.
- **A revocation stops signing.** With no spare, no key of the purpose is active after a revoke, and a revoked key never joins again. The identity header and the sign-in answer 503 (the client assertion's purpose: no sign-in, no refresh) until a key is bound again: a new key made under the alias of the slot `a` (a new kid joins `active` at the next signature, by the shortcut) and a restart. For the identity header that is the break 0038 R2 B removed.
- **A new key is a restart** and, at an issuer that holds the client assertion's key inline, a change of the issuer's policy first (as in 0038 R5). With one slot there is one key to register.
- **Not breaking.** A deployment that names all four slots behaves as before. The one new value of `--key` is refused where it does not apply. The audit catalogue and the store layout do not change.
- **A defect found on the way, fixed here.** `session ring show` and `session ring revoke` stopped on a nil pointer at v0.3.0: the command read the site file and did not give it to the code that mounts the blocks. The one-line fix is in the same change, because the new text of `show` cannot be tested without it.
- The key files, KMS aliases and `session purposes` of a deployment that uses `none` are those of the slots `a` and the wrapping key. `session purposes` still declares the `b` purposes of every login site, so a card driver that is given its declaration would still need a slot for them; the interim does not change it (see Open).

## Known gaps of the interim deployment

*Both gaps below are closed by [0051](0051-no-configuration-is-signed.md), which removes the signature on a policy bundle: there is no bundle to scope to an installation by a claim, and no sequence floor to persist. What replaces them is the delivery path (see 0051).*

These belong to the deployment this record serves, not to the setting. They are named here because the deployment runs as it is until a gate below is met.

- **A signed policy bundle does not name its installation.** The protected header of a signed bundle names its kind, and not the installation it is for. Within one environment a bundle signed for one site therefore also verifies at another. Until a claim in the header is checked, each bundle's policies are scoped to their own site, and checking the claim is a gate before any production bundle.
- **The bundle's sequence floor is kept in memory only.** After a restart, an older validly signed bundle for the same site is accepted. A persisted floor is a gate before any production bundle.

## Roads not taken

| Road | Why not |
| --- | --- |
| A new flag, such as `--no-spare PURPOSE` | It says what `--key PURPOSE-b=none` already says, and `--key` has the `SITE/` form and its precedence. A second flag would need its own |
| Leave an unnamed `-b` slot unbound, with no setting | A forgotten flag, or a key that was never made, would start a site that cannot rotate, and nobody chose it. 0038's start that fails is a check worth keeping; `none` is the explicit choice |
| Bind the slot `b` to the same key as the slot `a` | The ring would hold one kid in two slots, and a swap to `b` in a compromise would sign with the compromised key. A spare that is not one is worse than none |
| Make the keys of the slots `b` now | It is the work the root scheme makes unneeded, for each site and each purpose, with a policy change at an issuer that holds the key inline |
| Let the slot `a` be `none` as well | A ring starts with it; a site with no signing key at all is not a state to start in |
| Declare the ring with two slots and mark `b` disabled | atoom's token block reads the public key of every slot at its start and asks for a key for each. A ring that names a slot it cannot read does not start. The one-slot ring needs nothing from atoom |
| Wait for the root scheme | The deployment cannot start on 0.3.0 until then |

## Open

- Whether the release that moves to the root scheme removes `none` or keeps it refused. Either ends the interim; the maintainer decides with the record that moves to the scheme.
- Whether `session purposes` should leave out the `b` purposes of a purpose that sets `none`, for a card driver. It is not needed by a deployment on KMS or on software keys, and the interim does not change it.
