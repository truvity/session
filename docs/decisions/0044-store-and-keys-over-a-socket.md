# 0044. The store and the keys over a socket: the switches of the tier-0 core-node shape

Status: proposed, 2026-12-08 (the first step of the core-node shape of the record on session as the single login component; it amends [0006](0006-built-on-atoom.md) by reference, as that record says)
Date: 2026-12-08

[0006](0006-built-on-atoom.md) says every driver runs in the session process, on an in-memory transport. The core-node shape (a small arm64 board, a YubiKey-held key, an rqlite store, systemd) cannot: atoom's rqlite store is a Rust program, and the card driver holds the card for one process. atoom already serves each driver over a UNIX socket with ConnectRPC, through a thin main, and session calls every port through the generated client either way. This record adds the two switches that make session a client of such a driver, and the proof of them that needs no card.

## Decision

| Subject | Choice |
| --- | --- |
| The store | `--store-socket PATH`: the item port's client dials the socket of a store driver that runs apart (atoom's `store-rqlite serve --socket`). Exactly one of `--dynamodb-table` and `--store-socket`; the table is required only without the socket; `--dynamodb-endpoint` belongs to the table |
| The keys | `--key-socket PATH`: every key slot that `--key` does not name is held by the key driver on the socket (atoom's `key/software` or `key/yubikeypiv` thin main). `--key SLOT=socket` names one slot, to mix drivers; the socket driver takes no `:KEY`. `--key-dir` stays for the slots left on the software driver in the process |
| The slots | session is a second client of a key driver and asks for its own purposes by name: the four signing slots of each site (`client-assertion-<site>-a`/`-b`, `identity-header-<site>-a`/`-b`) and the installation's `wrapping-<installation>`. `session purposes [--installation NAME] --site NAME ... [--slot PURPOSE=HH ...]` writes the declaration, the JSON file the driver's `--purposes` takes, with the PIV slot of each purpose when `--slot` gives it (the card driver needs one for every purpose) |
| The proof | `just test-socket-drivers`, a CI job: a three-voter rqlite cluster, atoom's store-rqlite and key-software images, all in containers; the conformance suite on them; the real `session` binary beside a second replica, with the figures below |

## What atoom's key server does about slots

A key driver serves only the purposes its host declared, refuses every other with the reason `purpose`, and scopes nothing by caller: the socket guard admits uids, and every admitted uid may use every declared purpose. "Own slots" is therefore a matter of names. session's names are its own (the site is in each), so two clients of one driver do not collide as long as each declares different ones. The one name that was not session's own was the wrapping key's: `wrapping`, in every installation. Two session installations on one driver would have shared a wrapping key, and a driver that another client already had a `wrapping` purpose on would have been shared with it. So the wrapping key's purpose is installation-scoped: `wrapping-<installation>`, with the installation named by `--installation` (the name that already makes the seal block's `session/<installation>` and the KMS alias `alias/<prefix>/<installation>/wrapping`). `session purposes` takes the same `--installation` and declares `wrapping-<installation>`; one driver may hold the purposes of several installations, and each starts only with its own. This record asks nothing of atoom's key server (`seal.Options.WrappingPurpose` names the purpose).

What does not change: the KMS alias, the `--key wrapping=...` slot (it names the installation's wrapping key, whatever its purpose is called), and the site file. What does: the name of the wrapping key in a key driver. Without `--installation` the installation is the one site's name, as [0039](0039-several-sites-as-tenants-of-one-installation.md) D11 takes it for an installation of one site, so such an installation's wrapping purpose is `wrapping-<site>`: no flag changes, the KMS alias is the one it had, and a software key directory of an earlier release gets a new wrapping key, as it gets new signing keys under D11 (local runs and tests only; the sessions end at that roll anyway). A key driver over a socket must declare the new name: run `session purposes` again.

## Consequences

- The start dials the key socket (the seal block ensures the wrapping key and every site's current signing keys), so a key driver that is not up is a failed start, as an unreachable KMS is. The store socket is dialled at the first call, which the seal block makes at start as well; after that a driver that goes away is an unavailable call, and the check answers 503, never an allow ([0011](0011-host-adapter-rules.md)). The client dials again at the next call.
- The audit transport is still its own switch ([0024](0024-audit-transport-is-an-explicit-switch.md)); the source is still `--config-dir` or `--source-appconfig`.
- The Lambda functions keep `--dynamodb-table`; the authorizer does not use a socket driver.
- Changes in the files that are a contract with the deployments: `cmd/session/main.go` (two flags, `--dynamodb-table` no longer unconditional, the `purposes` command) and `internal/atoomx`. Nothing in the site file, the audit catalogue, the store layout or the wire changes. A deployment that does not use the flags changes nothing.

## What is not here

A run on a core node, the card driver (`key/yubikeypiv`) with a real card, an unattended PIN, TLS and authentication on rqlite, a unit with memory limits, an ingress. The off-node proof uses the software key driver for the card and no PIN. This is a test shape.

## Roads not taken

| Road | Why not |
| --- | --- |
| A flag for each driver of each port (`--store rqlite`, `--key yubikey`) | The socket is the contract: atoom's driver registry is unbuilt, and a socket needs no knowledge of the driver behind it |
| Link atoom's Go key drivers into session for the card | One card has one holder, and the sluis installation holds it; session is a second client of that driver (the record on session as the single login component, not yet merged) |
| Leave the wrapping purpose as `wrapping`, and give each installation its own driver instance | Two installations, or session and another client, on one card or one key driver is the case the socket is for; the name is cheap to scope now, before any deployment has a key under it |
| Keep the plain `wrapping` when there is no `--installation` | Two names for one key, and an installation of one site would collide with another one on the same driver, the case the change is for; the installation of one site is named by its site, as D11 has it |

## Open

- The slot plan of a card: the signing purposes of each site and the slots the other client of the driver already uses. Corrected 2026-12-08: this line said "five purposes for each site", which is wrong. The code declares four signing purposes for each site (`identity-header-<site>-a` and `-b`, `client-assertion-<site>-a` and `-b`; two for a verify-only site, since a site declares only the purposes it uses) and one wrapping purpose, `wrapping-<installation>`, for each installation, not for each site. [0045](0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md) proposes that the signing keys are not on a card at all.
- The shape's limits of availability (the figures of the pull request that adds this record are of one cluster in containers, not of a board).
