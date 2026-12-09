# 0045. Keys on a card: working keys made in software and sealed to every node's card

Status: proposed, 2026-12-08 (the owner's direction of 2026-12-08, for the nodes that hold a card of their own; the points under "Open" wait for the code owner and for atoom)
Date: 2026-12-08

[0044](0044-store-and-keys-over-a-socket.md) left one point open: the slot plan of a card. Its first answer, two slots of each signing purpose for each site on the card, does not hold up against the rate of a card, and it does not work for more than one node. This record decides what lives on a card and what does not, and what an operator does when a node comes, goes or loses its card. It changes no code. Paths are cited at session commit `4f23837` and at atoom commit [`64474610`](https://github.com/truvity/atoom/tree/64474610a2073df35e6938b2f9365995e5ecc95b) (master of 2026-12-08), as `path:line`; atoom's paths are under that commit.

## Context

Measured, or read from the code, on 2026-12-08.

### What session keeps on its key port

- One `wrapping-<installation>` key (ECDH-P384) for the installation ([0044](0044-store-and-keys-over-a-socket.md)).
- For each site, the signing slots `identity-header-<site>-a` and `-b` (ES256), and, for a site with a login issuer only, `client-assertion-<site>-a` and `-b` ([0038](0038-signing-key-rotation-on-the-token-blocks-ring.md), [0039](0039-several-sites-as-tenants-of-one-installation.md); `internal/signin/assertion.go:110-129`). That is four signing keys for a login site and two for a verify-only site, since a site declares only the purposes it uses ([0039](0039-several-sites-as-tenants-of-one-installation.md), the note of 2026-12-08 under D6; [0040's amendment](0040-bearer-callers-beside-browsers.md#amendment-of-2026-12-08-verify-only-issuers-the-audience-list-and-what-is-on-master)). [0044](0044-store-and-keys-over-a-socket.md) says "five purposes for each site"; that is a slip (see the note there).

### What a card can do, and what a busy site asks of it

| Figure | Value | Source |
| --- | --- | --- |
| ES256 on a YubiKey 5 Nano, firmware 5.8.0 | about 81 ms (p50 80.9 ms with piv-go), about 12 a second | atoom `key/yubikeypiv/docs/research/yubikey-piv-speed-and-sharing-2026-11-13.md`, measured 2026-10-30 and 2026-11-02 |
| P-384 signature through atoom's card driver | 161 to 166 ms (median of 50 on each of three boards, 2026-11-04), about 6 a second; ECDH P-384 is close to it (143 to 145 ms on the raw card) | the same page |
| Calls at once | The driver admits four, signs them one at a time and refuses the rest as busy; more callers do not raise the total rate | the same page; `key/yubikeypiv/yubikeypiv.go:172` (`mu`, "one conversation with the card at a time") |
| Signatures of the identity header on a busy site | 20 to 33 a second (calculation below) | `core/identity.go:21-26,97-111` |

The identity header is signed for each session and route audience, reused for 30 seconds of its 60 (`DefaultIdentityLifetime`, `core/rules.go:37-38`; [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) R3). A worked example: 50 requests a second over about 1000 active sessions, one audience each. Each session then sees a request every 20 seconds, so a header expires and is signed again about once in 30 + 20 = 50 seconds: 1000 / 50 = 20 signatures a second. If every session were asked within every 30 seconds, it would be 1000 / 30 = 33 a second. Both figures are above the 12 a second of the card, and a P-384 key is 6 a second. The card cannot sign the identity header of a busy site.

### Why keys born on each node's card do not work

- session passes no `Recipients` to the seal block (`internal/sealer/sealer.go:237`), so every data key is wrapped for this instance's wrapping key alone ([0021](0021-atoom-policy-loader-and-seal-block.md), "Replicas"). With a wrapping key born on each card, a data key that node 1 makes has no wrap for node 2, and node 2 gets `unavailable`, reason `wrap`, until a `Rewrap` writes one (`blocks/seal/datakeys.go:131-181`, `blocks/seal/docs/seal-block.md:72`).
- A signing key born on each card differs on each node. The ring has one node per site, `session/<site>`, which the replicas share because they share a key (`internal/sealer/sealer.go:179-181`; [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md), line 165). Two different keys under one node break the ring; a node for each pod is a road [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md) rejects.
- On KMS the one key is the same for every replica, and so are its `key_id` and kid. A key made in software once, and given to every node, behaves the same way (`blocks/token/options.go:207-209`, `blocks/token/ring.go:85-92`: the ring finds a key by its `key_id`, then by its kid).

### What atoom already has for several cards

atoom's decision [0040](https://github.com/truvity/atoom/blob/64474610a2073df35e6938b2f9365995e5ecc95b/docs/decisions/0040-one-wrap-method-for-the-seal-block.md) says that on a board the recipient is the card's key-agreement slot, one wrap per card, a data key made by one node is wrapped for every card of the recipients' list at once, and a new card gets its wraps from a node that opens the keys, by `Rewrap`. That is `Options.Recipients` (`blocks/seal/options.go:122-125,172`) and `Rewrap` (`blocks/seal/block.go:562-573`, `blocks/seal/datakeys.go:365-422`). `blocks/seal/seal_test.go:205-257` shows the case: a recipient added later gets its wrap from a `Rewrap` of an instance that opens the key, and not before.

## Decision

The owner decided the direction on 2026-12-08.

- **D1. Signing keys never live on a card.** The working keys, the identity-header and client-assertion ES256 keys, are made in software once for the installation and sealed, to every node's card, as a multi-recipient value of the seal block. Each node unwraps them with its own card at its start and signs in memory. The same key on every node behaves like KMS for the ring: the same `key_id` and kid, one node `session/<site>`.
- **D2. A card holds one key for session:** an ECDH-P384 recipient key for each node, `wrapping-<installation>`. The data keys, and with them the sealed working keys, are wrapped to every node's recipient key through the seal block's `Options.Recipients`.
- **D3. Keys on a card change on events only,** never on a schedule: a node is added, a node is removed, a card is lost or replaced. The software working keys keep the scheduled rotation of two slots, `a` and `b` ([key-rotation.md](../key-rotation.md)).
- **D4. The core nodes, while they are a test shape,** hold software keys only, with no card. It is one key set, shared by all three nodes (case 4 below).

What this means in the code. The working keys are sealed values: each is a PKCS#8 key under a seal purpose of its own and the site's scope, kept as an item of session's store, opened by each node at start. The key port session gives the token block is then a driver of session's own that holds those keys in memory (`internal/sealedkeys`, see "Open"), not atoom's card driver. The card is asked for an ECDH once for each data key and each cache life of 15 minutes, as KMS is ([0039](0039-several-sites-as-tenants-of-one-installation.md) D6 counts six data-key purposes for each site and node, so about six ECDH in 15 minutes for each site, and one more for the working keys: about a second of card time, a calculation from the figures above), and never on the request path.

### The four cases

#### 1. Adding a node

1. The operator reads the new card's recipient public key (the `PublicKey` of `wrapping-<installation>`; the card is provisioned before it is installed) and adds it to the recipients list.
2. A node that already opens the keys runs `Rewrap` (`blocks/seal/block.go:562-573`): every data key it opens is wrapped for each recipient that lacks a wrap (`blocks/seal/datakeys.go:365-422`; the test is `blocks/seal/seal_test.go:205-257`). It is run for each site, because each site has a seal block of its own and a prefix of its own, `<site>/seal/` (`internal/sealer/sealer.go:170`).
3. The new node starts and opens its own wraps.

Who runs it: an operator, through a session admin command on an existing node. session must first allow `OpRewrap` to that command: its rules refuse `Rotate`, `Erase`, `Rewrap` and `MarkCompromised` today (`internal/sealer/sealer.go:93-96,115`), and `session site erase` already gets rules of its own for `Erase` (`internal/sealer/sealer.go:152`). The same command shape serves `Rewrap`. It is not reachable from the request path.

**The recipients list is security-critical.** Whoever can change it gets a wrap of every data key, and so every working key and every session. It must be a signed document or a file under the operator's control, not a plain item of the store, which the store's writers (every node, and whoever reaches the table) could change. The format and the signer are open (see "Open").

#### 2. Removing a node, or a lost card

The remaining cards still unwrap: each node opens only its own wrap (`blocks/seal/datakeys.go:131-181`), so a removed node costs the others nothing.

The rule for a **lost card** (or a card that may have been read): the working signing keys rotate at once, and the data keys are made again without the lost card.

1. Take the lost card's public key out of the recipients list.
2. `Rotate` the data keys to a new generation. The new generation is wrapped for the remaining recipients only. The older generations keep opening while their wraps exist (`blocks/seal/docs/seal-block.md:89`).
3. Make the ring's spare slot, `b`, a new key and seal it under the new generation, so that no wrap for the lost card is on it. A spare made before the loss was sealed while the lost card was a recipient and must not be used. Restart with `b` current and `session ring revoke` the old key, as in [the compromise procedure](../key-rotation.md#a-compromise). Then make slot `a` a new key too, as the new spare.
4. Delete the old wraps for the lost card from the store. Today atoom has no call to remove one recipient: it has `Erase` of a whole scope (`blocks/seal/datakeys.go:345-360`) and nothing smaller. So the deletion is manual (an operator deletes the items `<site>/seal/wrap/<scope>/<purpose>/<generation>/<recipient>` of that recipient) until atoom adds a call (see "Open").
5. A node that holds a data key in its cache keeps it, and keeps sealing under the old generation, for up to 15 minutes (`blocks/seal/docs/seal-block.md:91,118`), until its entry ends or its next `Rewrap` (which drops keys whose wrap is gone). The operator runs `Rewrap` on each node after the deletion, or waits.

What stays exposed, and is said here and not hidden: a copy of the store taken before step 4, with the lost card and its PIN, still opens the old generations, so the sessions sealed under them (8 hours at most) and the old working keys. The old working keys are revoked at step 3 for that reason; the sessions end by themselves. session refuses `Rotate` and `Rewrap` today, so this needs the admin commands of case 1 and the same for `Rotate`.

#### 3. The minimum number of cards at start

A node needs only its own card, present, with a wrap for it: `openOwn` reads this instance's wrap and opens it (`blocks/seal/datakeys.go:131-181`). There is no quorum, and no other card is read at start. A node whose card is absent does not start; the others are not affected.

The first ever start makes the keys wrapped for every listed recipient (`blocks/seal/docs/seal-block.md:70`: a key is made only when this instance is among the recipients, and each wrap needs only the recipient's public key). So the recipients list must name the public keys of all the nodes before the first start. The other cards need not be present, only listed. A node that is not listed when the first key is made gets its wrap later, as in case 1.

#### 4. The software key set of the three core nodes (D4)

The set is the signing slots of every site and the wrapping key: with no card, the wrapping key is a software key too, the same on all three nodes, so the data keys are wrapped for one recipient and `Recipients` stays nil.

- **The hazard.** `seal.New` calls `Ensure` for every signing key of its purposes at its start (`blocks/seal/block.go:103-107`), and `Ensure` makes a key where there is none. On an empty key directory each of the three nodes would make its own keys, and the ring would break: two different keys under one node, and a data key that the others cannot open. The first start of three nodes in a row is exactly that case.
- **The procedure.** The key set is made once: by the first start of node 1, or offline by the operator. Its key directory is then copied to nodes 2 and 3 before their first start. The copy keeps the modes, 0700 for the directory and 0600 for each file, and the owner is the user of the key driver's process on that node: the driver refuses a directory or file with another mode or another owner (`key/software/internal/keystore/keystore.go:479-482`, `key/software/docs/software-store.md:26-40`). Check the copy with the driver's `software check` on each node, which reads and writes nothing, and compare `session ring show` on the three nodes: the same kid for each slot.
- **The copy is a deployment step,** named as a START row when it happens, with the names of the nodes and the directories. No key material is ever put in chat, tickets or the repository, and no copy is left behind.

## Consequences

- The card does one thing, one ECDH for each data key and cache life. The request path calls no card, so the rate of the card does not bound the site. A card of one key also answers [0041](0041-session-as-the-single-login-component.md)'s open point on how many sites fit one card: it is no longer a function of the sites.
- The sites add working keys in software, not slots on a card. The four-slots-for-each-site plan of the cards ([design.md, section 3](../design.md#installation-shapes)) is not needed for session.
- A node compromise leaks the plaintext working keys in its memory. That is the residual risk, and the reason the working keys keep the scheduled rotation (D3).
- A node needs its card at each start (and the PIN, [0041](0041-session-as-the-single-login-component.md) A6), as for any card key.
- Rewrap and Rotate become reachable from session, through an admin command, and `session ring revoke` is joined by commands that make a slot's key again.

## Records this one amends

- [0021](0021-atoom-policy-loader-and-seal-block.md): the road "a list of recipients for the data keys" is taken for the shape with cards, and its need of a signed list and a `Rewrap` job is the case 1 above. The rule that `Rewrap` is refused on the core's client stays for the request path.
- [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md): where a slot's key may be held. The ring, its figures and its node do not change.
- [0044](0044-store-and-keys-over-a-socket.md): its open point, the slot plan of a card, is answered by D2.

## Roads not taken

| Road | Why not |
| --- | --- |
| Signing keys on the card | The rate: 20 to 33 signatures a second asked, 12 given (ES256) or 6 (P-384); and the keys of each card differ, so several nodes cannot share a ring |
| A second YubiKey for each core node | The owner decided that a core node has no card of its own for session |
| Sharing sluis's card driver | It scopes nothing by caller: every admitted uid may use every declared purpose ([0044](0044-store-and-keys-over-a-socket.md), line 19). A per-uid scope on atoom's key server would have to come first |
| Per-node keys with a ring node for each node | [0038](0038-signing-key-rotation-on-the-token-blocks-ring.md), line 165, rejects a node for each pod; every issuer that holds a key inline would also need every node's key registered |

## Open

- The recipients list: its format and who signs it (a signed document of the kind that the policy loader reads, or a file of the operator's under the deployment's review).
- atoom's recipient removal: a call that deletes the wraps of one recipient (an optional atoom pull request). Until then case 2, step 4, is manual.
- The sealed-key driver: `internal/sealedkeys` in session, about 350 to 500 lines, with two seal blocks, so that the block that seals the working keys does not `Ensure` the signing keys at its construction. It must create a key with a conditional create, so that two nodes that start together keep one key, and it must be able to make a slot's key again on an operator's command. Whether to promote it to atoom later.
- The rotation of the wrapping key: session refuses `Rotate` and `Rewrap` today ([0021](0021-atoom-policy-loader-and-seal-block.md), "Open").
- The residual risk above: plaintext working keys in the memory of every node.

- **Note of 2026-12-09 ([0046](0046-signed-recipients-list-and-the-shared-wrapping-slot.md)).** The owner answered the first two open points. The recipients list is a signed document (JCS, a detached ECDSA P-384 signature of an operator card, with a backup card), never a node-local file or an item of the store; a node re-wraps by itself when it verifies a higher version, with atoom's `Rewrap` and `remove_unlisted`, so case 1 needs no operator `Rewrap` and case 2, step 4, needs no manual deletion; a list that does not verify keeps the last good one. On a machine with one card that session shares with sluis, the card holds one ECDH-P384 key at slot 9d for both products: D2's purpose name `wrapping-<installation>` is unchanged, but the key behind it is not "for session" alone, and the road "Sharing sluis's card driver" is taken, with its reason accepted as a risk. The text above is not rewritten; where it and 0046 differ, 0046 is the decision.
