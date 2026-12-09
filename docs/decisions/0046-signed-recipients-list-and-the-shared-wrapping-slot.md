# 0046. The signed recipients list, automatic re-wrap, and one wrapping slot shared with sluis

Status: proposed, 2026-12-09 (the owner's answers of 2026-12-08 to the points that [0045](0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) left open; pending maintainer review, as 0045 is. Rules 3, 4 and 5 below were set by the architecture review and confirmed by the owner on 2026-12-09; the owner also decided the cache, the delivery of the list and the audit row on 2026-12-09, decisions 7 and 8 and the Consequences)
Date: 2026-12-09

[0045](0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) decided that the working keys are made in software and sealed to the card of every node, and it left four points open: the format and the signer of the recipients list, the removal of one recipient, the sealed-key driver, and the rotation of the wrapping key. The owner has now answered the first, and asked for the rules around it: who signs, what a node does when the list changes, and what a node does when it cannot verify one. The owner also answered a question that 0045 did not ask: on a machine with one card, do session and sluis each have a slot, or do they share one. This record writes those answers down. It changes no code. Paths are cited as in 0045.

## Context

- 0045, case 1, says the recipients list is security-critical: whoever can change it gets a wrap of every data key, and so every working key and every session. It says the list "must be a signed document or a file under the operator's control, not a plain item of the store", and leaves the format and the signer open.
- 0045, case 2, removes a lost card by hand: atoom had no call to remove one recipient, so an operator deleted the wrap items. atoom now has one: `Rewrap` takes `remove_unlisted` ([atoom pull request 174](https://github.com/truvity/atoom/pull/174)), which adds wraps for recipients that lack one and removes the wraps of recipients that are not listed.
- 0045, "Roads not taken", refused to share sluis's card driver, because the driver scopes nothing by caller ([0044](0044-store-and-keys-over-a-socket.md)). On a self-hosted machine with one YubiKey the owner chose to share it (decision 6 below), so that road is now taken, and the reason it was refused becomes the accepted risk.

## Decision

The owner decided on 2026-12-08, and on 2026-12-09 confirmed decisions 3, 4 and 5, which the architecture review had set as requirements, as written, and decided 7 and 8.

### 1. The recipients list is a signed document

The list names the cards a node seals working keys to. Every node verifies it before it acts on it. It is **never a node-authored file and never an item of the store**: the writers of both (every node, and whoever reaches the table or the disk) must not be able to add a recipient. It ships inside the signed site file or policy bundle the node already reads (decision 8), and the node acts on nothing that has not verified. The one node-local copy that decision 7 allows is a cache of a signed document, re-verified at every start; it is not a list the node wrote.

| Part | Choice |
| --- | --- |
| Form | JSON in canonical form, [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS) |
| Signature | detached, ECDSA P-384 over the SHA-384 digest of the canonical bytes, DER-encoded |
| Fields, at least | `installation`; `version` (an unsigned integer); `issued_at` (RFC 3339, UTC); `recipients[]`, each with the node's name, the card's serial, the slot, the P-384 public key as base64 SPKI, and its SHA-256 fingerprint (of the SPKI DER bytes) |

A node refuses a list whose `installation` is not its own. The fingerprint is a check and a way for an operator to read the list, not a second source of truth: the node derives it from the key and refuses a list where the two differ.

### 2. The signer is an operator card, with a backup card

- The list is signed by a **dedicated operator card**, and a **backup card**, each with its own key in PIV slot 9c. Both are kept offline and are never inserted in a node.
- A PIV key made on a card cannot be copied, so the backup card holds its own key and not a copy of the first.
- Every node **pins both operator public keys** in its configuration and accepts a list signed by either.
- "The operator" is the role that holds the two cards. No person is named here; the deployment says who is the operator, and where the backup is kept apart from the first.
- **A lost operator card** is replaced like this. The surviving card still signs, and nodes still pin both keys, so lists keep verifying. The operator makes a new card and its key, and the pinned set changes: the lost key comes out and the new one goes in. That change is a **new node configuration**, an explicit operator step on every node; no list can make it, since a list is verified against the pinned set and cannot change the set. Until the configuration is rolled out, the lost card's key is still pinned: if the card may have been read together with its PIN, the operator rolls the configuration out at once, and nodes keep the last good list meanwhile (decision 5). If both cards are lost, no new list can be signed; every node keeps its last good list until the operator rolls out a configuration that pins two new keys, and the first list those sign has a version above the highest that the nodes accepted (decision 3).

### 3. The version only goes up

A node persists the highest list version it has accepted. It refuses a list with a lower version, and it refuses a list with the same version and different canonical bytes. The same version with the same bytes is the list it already has, and is not an event. The reason is a replay: an old list that still verifies would otherwise put a removed card, or a lost one, back among the recipients.

### 4. Re-wrap is automatic on a list change

When a node verifies a list with a higher version than the last it accepted, it:

1. adds wraps for the recipients that are new, and removes the wraps of the recipients that are no longer listed, by atoom's `Rewrap` with `remove_unlisted` (atoom pull request 174);
2. writes an audit record of the change (the old and the new version, and the recipients added and removed, by name and fingerprint; no key material);
3. raises an alert, every time, whatever the change was.

This replaces the operator's `Rewrap` of [0045](0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) case 1, and the manual deletion of case 2, step 4. The rotation of the data keys that case 2 asks for after a lost card is not replaced: removing the wrap stops new openings by that card, but a copy of the store taken before still opens the older generations (0045, "What stays exposed").

### 5. A list that cannot be verified keeps the last good one

If a node cannot verify a list (the signature is bad, the signer is not pinned, the version is lower, the same version has other bytes, or the document does not parse), it keeps using the last good list and **raises an alert**. It **never runs unsealed** and **never falls back to software keys** to get around a list it does not trust. A node that has never accepted a list, and has no verified cached copy (decision 7), has nothing to keep and does not start; that follows from "never unsealed".

### 6. session and sluis share one wrapping slot

On a self-hosted machine with one YubiKey, session and sluis share **one card, one atoom driver, one socket and the same slot 9d**. The driver has no per-caller scoping: every caller the socket admits may use every purpose it declares ([0044](0044-store-and-keys-over-a-socket.md)). The risk this takes is stated in its own section, [Accepted risk](#accepted-risk).

Alternatives considered and not taken:

- **(A) The same card and driver, with separate slots and a per-caller allow list.** Needs a per-caller scope on atoom's key server first.
- **(B) The same slot, with a per-caller key derivation in the driver.** The driver would need a new feature; it has none today.
- **(D) A separate card per product.** Safest; not taken, since the machine has one card.

### 7. A node keeps a verified cache of the last good signed list

The owner decided on 2026-12-09 (Q10): a node keeps a cached copy of the last good **signed** list, the document bytes and the signature (and the signer, if it is recorded), and re-verifies it against the pinned operator keys at every start. So a node starts even when the list's source is unreachable.

- The copy is a cache, never a trust source. It is accepted only if it verifies against the pinned operator keys **and** its version and digest equal the persisted last-accepted version and digest. A copy that fails either check is not used.
- A node that has a cache which does not verify or does not match refuses to start, and raises an alert. It never starts unsealed (decision 5).
- A list from the source with a higher version wins over the cache, by decisions 3 and 4.
- The cache is written to a temporary file, synced and renamed, with mode 0600, next to the persisted version.

**This refines decision 1 of this record** ("never a node-local file", as first written) in one narrow sense: a verified cache of a signed document is allowed; a list authored by the node is not. A writer of the cache can at most make the node refuse to start (a denial of service) or restore a copy that already verified; it cannot add a recipient, since the copy is checked against the pinned keys and against the persisted version and digest.

### 8. The list ships in the signed site file or policy bundle

The owner decided on 2026-12-09 (Q11): the list ships **inside the existing signed site file / policy bundle**. There is no new delivery channel. Taking the list out of the bundle is the work of the sealed-key driver's wiring into `cmd/session` (part 2).

#### What this changes in 0045

[0045](0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) D2 said a card "holds one key for session: an ECDH-P384 recipient key for each node, `wrapping-<installation>`", and its Roads not taken refused to share sluis's driver. Read with this record:

- The **purpose name** stays `wrapping-<installation>` ([0044](0044-store-and-keys-over-a-socket.md)); `session purposes` declares it as before. What changes is the slot behind it: with a card on a shared machine, it is slot 9d, the same as the slot behind sluis's wrapping purpose. The card then holds **one** ECDH-P384 key at 9d for both products, not one for session alone. "One key per node's card" in D2 is still true; "for session" is not.
- The recipients list names that key once for each node. A wrap that session makes for a card, and one that sluis makes for it, are wraps to the same public key.
- The card's rate is shared. A card does about 6 ECDH P-384 a second and serves one conversation at a time (0045, Context); the figures in 0045 for session alone (about six in 15 minutes for each site and node) now share the card with sluis's own calls. The count of the other product is not known here.
- 0045's road "Sharing sluis's card driver" is taken, and its reason stays true: the driver scopes nothing by caller. That is the accepted risk below.

0045 carries a dated note of this, as it did for 0040; its text is not rewritten.

## Accepted risk

The trust boundary is the machine plus the card. A compromise of either product exposes both.

Stated plainly: a compromise of session, of sluis, or of anything that can reach the driver's socket, can ask the card to unwrap the other product's working keys, because there is one key at slot 9d and the driver does not tell callers apart. The socket guard admits users, not products. This is the price of one card and one slot, and the owner accepts it for a self-hosted machine with one YubiKey. It does not apply to a deployment that has a card for each product (D), or a driver that scopes by caller (A). A lost card, in 0045's sense, is lost for both products at once.

## Consequences

### What the sealed-key driver (`internal/sealedkeys`) must implement

- Read the recipients list from its source; verify it, in this order, before it acts: the JCS bytes against a detached signature by either pinned operator key; `installation`; the fingerprint of each recipient against its SPKI; the version against the persisted one (decision 3).
- Persist the highest accepted version, and write it only after the re-wrap of decision 4 has completed. A node that stops in between redoes the re-wrap on its next start; `Rewrap` is idempotent.
- On a new higher version, run `Rewrap` with `remove_unlisted` for each site's seal block, write the audit record and raise the alert. The audit catalogue row for the re-wrap event ([0036](0036-atoom-0.9.0-and-the-audit-catalogue.md)) is added in the driver's part 2, the wiring into `cmd/session`, under that change's deployment review (the owner's decision of 2026-12-09, Q12); the part 1 driver does not add it.
- Keep a cache of the last good signed list as decision 7 says: write it with the version and digest after the re-wrap, start from it when the source is unreachable, and refuse to start when it does not verify or does not match.
- On any list it cannot verify, keep the last good list in use, raise the alert and make no change to the wraps. Never fall back to software keys, and never start unsealed.
- Read the two pinned operator public keys from the node's configuration, and accept the signature of either. A configuration with no pinned key is an error.
- Allow `OpRewrap` to this path only: session's rules refuse `Rewrap` today (0045, case 1), and the request path stays refused.
- `session purposes` declares `wrapping-<installation>` with the PIV slot 9d when the card is shared, as the card driver needs a slot for every purpose.

### What operators do

- Keep the operator card and the backup card offline and apart, and never put either in a node.
- Sign a new list with a higher version for every change of the recipients: a node added, a node removed, a card lost or replaced. Publish it where the nodes read signed documents. They re-wrap by themselves; no `Rewrap` is run by hand.
- Read the alert and the audit record for every change, and check it is the change that was signed.
- After a lost node card, also rotate the data keys and the ring's working keys as 0045 case 2 steps 2 and 3 say.
- Replace a lost operator card by a new node configuration rolled out to every node, as decision 2 says.
- On a machine where sluis shares the card, treat the machine and the card as one trust boundary for both products.

## Not decided here

- **The exact on-disk location of the persisted version and the cached list** on a node, and their format. Decisions 3 and 7 say a node persists them; where is for the sealed-key driver's change.
- **The alert routing:** who is told, by what channel, and at what severity. Decisions 4 and 5 say an alert is raised each time.
- **The copy procedure of the core nodes' software key set** ([0045](0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) case 4): it is a separate document.

## Records this one amends

- [0045](0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md): closes its first open point (the recipients list, its format and signer) and its second (the recipient removal now exists in atoom); case 1 and case 2, step 4, are automatic; D2 and the road "Sharing sluis's card driver" are read as decision 6 says. A dated note in 0045 points here.
- The sluis and atoom slot documentation is amended separately: sluis's own record of who uses its key socket (it said sluis is the sole user) and atoom's slot plan wording ("a card of its own") no longer hold on a shared machine.

## Roads not taken

| Road | Why not |
| --- | --- |
| The list as a node-local file or an item of the store | The writers of both could add a recipient, and with it get every key |
| One operator card only | One lost or damaged card would stop every change of the list |
| A backup card holding a copy of the key | A PIV key made on a card cannot be copied; the backup has its own key, and both are pinned |
| A list signed by a node, or by a recipient | A compromised node could add its own card |
| Falling back to software keys on a list that does not verify | It would make the check of the list a way to turn the card off |
| Running unsealed on a list that does not verify | Same, and it would open the sessions to a forged list |
| Separate slots, a per-caller derivation, or a card for each product | Decision 6, A, B and D |
