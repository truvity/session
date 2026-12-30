# 0073. Data keys may lie under the root, and the root may be at a key service

Status: proposed (the deployment's review is open)
Date: 2026-12-30

The setting `--data-keys`, its guard, the charts' values, and the key service's example and test are built. The key service shape is not production ready.

## Context

An installation needs two keys in its key store: the root, which wraps the signing pairs, and the wrapping key, a key agreement key that wraps the data keys. An anchored site has a signing key besides, which this record does not change.

atoom 0.41.0 lets a host keep its data keys as blobs under a root (`DataKeysUnderRoot`, atoom's record 0099). It also has a key driver that asks a service over the network for the root layer (`key/service`, atoom's record 0083). Nothing sealed with data keys of one kind opens with the other.

## Decision

| Subject | Choice |
| --- | --- |
| Setting | `--data-keys wrapped\|under-root`, one for the installation; `keys.dataKeys` in the chart `session`, `session.dataKeys` in `session-infra`. The default, `wrapped`, is what session does today |
| Why `under-root` | One key fewer to make, pay for and grant |
| The data root | The purpose `data-root-<installation>`, with `data_key` and `decrypt`. `--root-key` picks its driver and key as for `root-<installation>`: there is no second key setting. On AWS KMS the two are one key. A driver that keeps a key or a scope for each name keeps two, and no key agreement key |
| Context | Under the root, every context names the installation of `--root-installation`. Data keys have the domain `seal`, signing pairs `token` |
| Flags that do not fit | `under-root` refuses `--key wrapping=...` and `--wraps first-form` |
| Switch | No data is moved. It is for an empty installation, or one whose sessions may be lost: stop, empty the store, set, mint, start |
| Guard | A marker item `<site>/data-keys`, below |
| Key service | atoom's `atoom-key-service` runs as a sidecar on the existing key socket (`--root-key socket --key-socket`). session links no new driver and holds no sign-in of the service |
| Scopes at the service | The signing pairs and the data keys each have their own scope. The server has no `seal` on the scope of the pairs |
| Chart for the key service | Example values, with the sidecar as a whole container and its image as `KEY_DRIVER_IMAGE`. No block of values of its own |
| State of the key service shape | It ships tested against a stand-in of the service, labelled "not production ready" until an installation has proven it |
| Waiting | [0070](0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md) applies. `GenerateDataKey` joins the watched calls |

### The guard

1. Only `serve` and `authorizer` with `under-root` write the marker, with a create-if-absent write. It names the mode and the installation of `--root-installation`.
2. A `wrapped` `serve`, `authorizer`, `ring` or `mint` reads the marker of each site. A site that has one is not served, or not minted for, with an ERROR line; the other sites go on. When no site is left, the start fails. It writes nothing.
3. An `under-root` `serve` or `authorizer` first looks at every site for wraps under `<site>/seal/wrap/`, `<site>/seal/wrap2/` and `<site>/seal-wrapped/wrap2/`. When there is one, or a site cannot be looked at, the start fails and no marker is written. Else it writes the marker of each site. A marker that is there must name the same mode and installation, or the start fails: a server with another `--root-installation` would make data keys that the others cannot open.
4. An `under-root` `mint` or `ring` only reads the marker, and refuses one that names another installation. `ring` also refuses a site without a marker, so that a command that looks cannot take an empty store. `mint` goes on there, because it runs before the first start; it has no right to query.

`session site erase` checks nothing. It removes the data keys of both kinds, and the marker with the site.

The guard has limits:

- An older version of session does not know the marker. It writes wrapped keys into an `under-root` store, and the next `under-root` start refuses.
- Two processes of different modes that start at the same instant on an empty store can both pass. The next start of either refuses.
- A running process does not look again.
- A first `mint` with a wrong `--root-installation`, before any server has started, makes pairs that the right server cannot open. They are revoked, or the store is emptied.
- Two installations that share the root key and `--root-installation` are not told apart. Their data keys would open for each other, so they must not share both.

## Consequences

- A new installation that chooses `under-root` needs no wrapping key.
- The server gets one more right on the root: to make a data key (`kms:GenerateDataKey` for the domain `seal`). It still cannot make a signing pair.
- A switch loses all that the store holds: sessions, sign-ins in progress, cached tokens, tombstones, signing pairs and their revocations. Pseudonyms in audit records are new from then on. Keys in the key store, site files and the clients at the issuers stay.
- Going back is the same switch the other way, while the wrapping key still exists.
- Without the root, sessions stop after at most 15 minutes, as they do today without the wrapping key.
- atoom's block does not call the data root at its start. A missing right on it shows at the first call that needs a data key.
- An installation on a key service needs no cloud and no key file in the cluster, except for an anchored site.
- With the sidecar, a right that the service refuses at the sidecar's start shows in session as a key store that is not available. The sidecar's log has the reason.

## Roads not taken

| Road | Why not |
| --- | --- |
| Make `under-root` the default | Every existing installation would lose its sessions at an upgrade |
| Move the data over | atoom reads nothing of the other kind, and sessions are short-lived |
| A second KMS key for the data keys | It would be two keys again |
| Link the key service driver into session | More flags and code in session for what the socket already does. It can be added later beside the sidecar |
| A block of chart values for the key service | A new contract of the chart, for what example values show |
| Hold the key service shape back until a real service has run it | It can be tested in CI now, and the label says what is not proven |
| The mode in the site file | It is one for the installation and goes with rights. A site file is for one site and can change while the service runs |
