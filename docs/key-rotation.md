# Signing keys: the root, the daily rings, rotation and revocation

For operators of a deployment. What session needs for its signing keys, how `session mint` makes them, how a deployment moves a running site off the slots of earlier releases, how it revokes a key, and [how it rotates the data keys](#rotating-the-data-keys). The reasoning is in decision record [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md) (it supersedes [0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md) and [0050](decisions/0050-an-interim-with-no-spare-signing-slot.md) for the two signing purposes); the design is in [design.md](design.md#keys-and-sealing).

## What the deployment provides

session signs two kinds of token: the `private_key_jwt` client assertion it sends to the issuer (`client-assertion`; a site whose issuers are all verify-only, where nobody signs in and only programs with a token call, has none) and the identity header it sends to apps (`identity-header`). Each is a **wrapped ring** of one site: a signing pair for every day, made ahead of time by `session mint`, wrapped under the installation's **root key**, and opened in memory by `session serve` only to sign. session never makes a KMS key: the deployment makes the root and holds its key policy.

| KMS key | Key spec and usage | `session mint` needs | `session serve`, `authorizer`, `ring` need |
| --- | --- | --- | --- |
| root, `alias/<prefix>/<installation>/root` | symmetric, `ENCRYPT_DECRYPT` | `kms:GenerateDataKeyPairWithoutPlaintext`, and `kms:DescribeKey` to find it | `kms:Decrypt`, and `kms:DescribeKey` to find it |
| wrapping, `alias/<prefix>/<installation>/wrapping` (when the wrapping key is on KMS) | `ECC_NIST_P384`, `KEY_AGREEMENT` | none | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:DeriveSharedSecret` |
| anchor client assertion, `alias/<prefix>/<site>/client-assertion-a` (only for a site named by `--anchor-client-assertion`) | `ECC_NIST_P256`, `SIGN_VERIFY` | none | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:Sign` |

The table is for data keys in the default mode, `wrapped`. With `--data-keys under-root` ([below](#where-the-data-keys-lie)) there is no wrapping key, the data keys lie under the root too, and `serve`, `authorizer` and `ring` also need `kms:GenerateDataKey` on it, for the domain `seal`, and `kms:Decrypt` for the domain `seal` beside `token`. `mint` needs what the table says.

`<prefix>` is `--kms-alias-prefix` (`session` by default) and `<installation>` is `--installation`, the local name. A key may be named instead of found by its alias: `--root-key awskms:KEY` (a key ID, key ARN or alias name), `--key wrapping=awskms:KEY`.

### The root's encryption context

Every call on the root carries an encryption context of exactly five fields, and no other: `domain` (`token`), `installation`, `scope` (the site's name), `purpose` (`client-assertion` or `identity-header`) and `generation` (the number of the day's pair). The **`installation` is the string given by `--root-installation`, used exactly as given**: there is no default and it is never derived from `--installation` or a site. The custom is the form `<env>/<vendor>-session-<customer>` (for example `test/example-session-acme`); session accepts any printable ASCII of 1 to 1024 characters without a space. Choose it once: a pair made under one string does not open under another. It must equal the string that the root's key policy pins in its conditions on the context, or every call is refused. `serve`, `mint`, `authorizer` and `ring` refuse to start without `--root-installation` and `--root-key`.

With `--data-keys under-root` the root is used for the data keys as well. Their calls have the domain `seal`, the same five field names and the same `installation`; `purpose`, `scope` and `generation` are the data key's. `serve`, the authorizer and `ring` make them (`GenerateDataKey`) and open them (`Decrypt`); `session site erase` then needs `--root-installation` and `--root-key` too, and calls nothing on the root. With a key driver over `--key-socket`, the data keys are under a second purpose, the data root `data-root-<installation>`, beside `root-<installation>`; on AWS KMS both are the one key.

The root is a custody key of the deployment: its creation, key policy and deletion are the owner's decisions. The key policy gives `mint`'s role the one call `GenerateDataKeyPairWithoutPlaintext` and `serve`'s role the one call `Decrypt`, each under the context above, and both `DescribeKey`, which KMS knows no context for; session's drivers declare the same split (`mint` holds the root encrypt-only, the others decrypt-only), so a policy that is wider is not used. Under `under-root` the key policy also gives `serve`'s role `GenerateDataKey` and `Decrypt` for the domain `seal`.

## The flags

What each flag of the keys does for the rotation. Every flag, with its value and default: [the command line](reference/cli.md).

```text
session mint  ... --installation <name> --root-installation <env>/<vendor>-session-<customer> --root-key awskms --key wrapping=awskms
session serve ... --installation <name> --root-installation <env>/<vendor>-session-<customer> --root-key awskms --key wrapping=awskms
```

- `--root-installation STRING` is the installation of the root's encryption context (above).
- `--root-key awskms|awskms:KEY|socket` is the driver of the root. `awskms` is the key under `alias/<prefix>/<installation>/root`; `socket` is a key driver over `--key-socket` that declares the root purpose (`session purposes --root-for mint|serve` lists it). `lab` is atoom's lab root in `--key-dir`, accepted only with `--memory-store-loses-everything` ([0065](decisions/0065-the-lab-root-on-a-developers-local-run.md)). `software` is refused: the software driver inside session holds no root. atoom's `key/software` thin main holds one with `--lab-root`, for development and tests only.
- `--key wrapping=...` is as before. The four slots `client-assertion-a|b` and `identity-header-a|b` are retired for the wrapped rings: `--key identity-header-a=...` and `--key SLOT=none` for a retired slot are refused, and the message says the slot is retired. `--signing-slot` is not a flag any more: it is refused as an unknown flag. The one slot left is `client-assertion-a` of an **anchor** site (below).
- `--anchor-client-assertion SITE` (repeatable) keeps one key of the key port for the client assertion of a site whose issuer holds the key inline (sluis v1). That key never rotates. It is a named exception: it ends when the issuer can read a key set (the flag is then dropped and the site moves onto the wrapped ring). The identity header of the site is wrapped like every site's.
- `--overlap-key [SITE/]PURPOSE=awskms:KEY` publishes the public key of a retired slot of a site for the switch, as a key that signs nothing (below).
- `--wraps proven|first-form` is the form of wrap of the data keys. `proven` is the default, and what a new installation uses. `first-form` is only for the [move](#moving-to-proven-wraps-and-entries) of an installation that holds data of an earlier release.
- `--entries proven|unproven` says which entries of the signing rings are accepted. `proven` is the default. `unproven` is only for the move. `--entries proven` needs `--wraps proven`.
- `--revoked-kid KID` (repeatable) is a kid that is always refused: it is not published, not verified and not signed with.

- `--data-keys wrapped|under-root` says where the data keys lie ([below](#where-the-data-keys-lie)). `wrapped` is the default.

The same flags are given to every replica, to the Lambda authorizer, to `session mint`, to `session ring`, to `session data-keys rotate` and to `session site erase`. `mint` accepts and ignores the listener flags of `serve`. With the chart, `--wraps`, `--entries` and `--revoked-kid` are the values `keys.wraps`, `keys.entries` and `keys.revokedKids`.

## Where the data keys lie

session seals what it keeps in the store, and makes its keyed hashes, with data keys. The start-up setting `--data-keys` says where they lie ([decision 0073](decisions/0073-data-keys-under-the-root-and-a-key-service.md), proposed):

| Mode | Keys in the key store | For |
| --- | --- | --- |
| `wrapped` (the default) | the root and the wrapping key | every installation, unchanged |
| `under-root` | the root only: one key fewer to make, pay for and grant | an empty installation, or one whose sessions may be lost |

An anchored site has its signing key in both modes. In the charts it is `keys.dataKeys` (`session`) and `session.dataKeys` (`session-infra`) ([install.md](install.md#data-keys-under-the-root)).

With `under-root`, `--key wrapping=...` and `--wraps first-form` are refused, and every context under the root, the data keys' too, names the installation of `--root-installation`. **Two installations must not share both the root key and `--root-installation`:** their data keys would be interchangeable.

Every process of an installation has the same mode. Under the root, `serve` and the authorizer write an item `<site>/data-keys` that names the mode and `--root-installation`, and every process reads it at its start:

| Process | What it does |
| --- | --- |
| `serve`, `authorizer`, `under-root` | Look at every site before they write the item of any. A site that cannot be looked at, that holds wrapped data keys, or whose item names another `--root-installation`, ends the whole start |
| `ring`, `data-keys rotate`, `under-root` | Does not write the item. Stops at a site without the item (start `serve` first), or with another `--root-installation` |
| `mint`, `under-root` | Writes nothing. A site without the item is minted for, since `mint` runs before the first start. Another `--root-installation` ends the run |
| all of them, `wrapped` | A site that has the item is not served, not minted for and not rotated, with an ERROR line; the other sites go on. When no site is left, the start fails |

A version of session older than this setting does not know the item. A running process does not look again.

### AWS KMS

| Process | `wrapped` | `under-root` |
| --- | --- | --- |
| `serve`, `authorizer`, `ring`, `data-keys rotate` | root: `kms:DescribeKey`, `kms:Decrypt` (domain `token`). Wrapping key: `kms:DescribeKey`, `kms:GetPublicKey`, `kms:DeriveSharedSecret` | root: `kms:DescribeKey`, `kms:Decrypt` (domains `token` and `seal`), `kms:GenerateDataKey` (domain `seal`). No wrapping key |
| `mint` | root: `kms:DescribeKey`, `kms:GenerateDataKeyPairWithoutPlaintext` (domain `token`) | the same |
| `site erase` | wrapping key: `kms:DescribeKey`, `kms:GetPublicKey` | none |

Under the root, each statement keeps the condition on `kms:EncryptionContext:installation` and the five context keys. A statement for the domain `seal` does not list purposes or scopes: they are several, and a later version may add one. Nobody needs `kms:Encrypt`. The rights of an anchored site's signing key are unchanged.

### A key driver over a socket

The driver holds what `session purposes --data-keys ... --root-for serve|mint` declares. Under the root `--root-for` is required.

| Driver of | `wrapped` | `under-root` |
| --- | --- | --- |
| `serve`, `authorizer`, `ring`, `data-keys rotate`, `site erase` | `wrapping-<installation>`: `agree`. `root-<installation>`: `decrypt` | `root-<installation>`: `decrypt`. `data-root-<installation>`: `data_key`, `decrypt` |
| `mint` | `root-<installation>`: `encrypt` | the same |

atoom's software driver keeps a file for each root name, so `data-root-<installation>` is a second file beside the root's. It does not start on a directory that holds a key it did not declare: the minter's directory has the root's file only, and the server's has both, with the same root's file.

### The rights on the store

No new right. Every process reads the item `<site>/data-keys` with the right it reads other items with; under the root `serve` and the authorizer also write it.

### Switching an installation

A switch moves no data: the store is emptied. **Lost:** every session, sign-ins in progress, cached tokens, tombstones, the signing pairs and their revocations; pseudonyms in audit records are new from then on. Kept: the keys in the key store, site files, the clients at the issuers. An empty installation needs steps 5 to 7 alone.

1. Upgrade to a version that has `--data-keys`, still `wrapped`: an ordinary rolling update.
2. Give the server's role **and the root's key policy** the new rights and take none away: `kms:GenerateDataKey` and `kms:Decrypt` for the domain `seal` on the root; a permissions boundary on the role, if it has one, must allow them too. A key policy that pins the domain `token` refuses them whatever the role allows.
3. Stop every `serve` and authorizer (scale to zero; on Lambda, reserved concurrency 0), stop `mint`'s schedule and wait for a run that is under way.
4. Empty the store, as when [the store is lost](how-to/backup-and-restore.md#after-a-lost-store).
5. Set `--data-keys under-root` on every process and remove `--key wrapping=...`. Give your own key drivers the new purposes.
6. Run `session mint` once.
7. Start `serve` and the authorizer on the same UTC day, and start the schedule again.
8. Check: `/healthz`, `session ring show`, one sign-in, one sign-out.
9. When you no longer want to go back, remove the rights on the wrapping key, then delete the key.

**With the charts** `session` and `session-infra`, which replaces the server's rights in one upgrade instead of adding to them:

1. Upgrade both charts, still `wrapped`. If you give the root a key policy of your own (`aws.keys.root.policy`), let it allow the new rights now.
2. Stop every `serve` and authorizer, suspend the `mint` CronJob and wait for a run that is under way.
3. Upgrade `session-infra` with `session.dataKeys: under-root`, and wait until the roles are updated.
4. Empty the store.
5. Upgrade `session` with `keys.dataKeys: under-root` and `keys.wrapping: ""`. An upgrade sets the replicas back, so do it only when the store is empty, or with `replicaCount: 0`.
6. Go on with step 6 above.

Going back with the charts is the same order with `wrapped` and the earlier `keys.wrapping`, by `helm upgrade` and not by `helm rollback`: Helm 3 cannot take back the wrapping key that it kept.

**Going back** to `wrapped`, while the wrapping key still exists:

1. Stop every `serve` and authorizer and `mint`'s schedule.
2. Empty the store.
3. Set `--data-keys wrapped` (or remove the flag) and `--key wrapping=...`, with the purposes of `wrapped` for your own key drivers.
4. Run `session mint` once, start `serve` the same UTC day, start the schedule, and check.

An earlier version of session also needs an empty store first: it cannot read data keys under the root, and it does not look at the item. A change of `--root-installation` under `under-root` is a switch too: empty the store.

A missing `kms:GenerateDataKey` ends the first start of `serve` on an empty store, with the ERROR line `a data key cannot be made: the root refused the GenerateDataKey`. On a store that has data, it shows with that line at the first request that needs a new data key.

## Moving to proven wraps and entries

Version 0.12.0 moves to atoom 0.38.0, a security fix: please update. It is **breaking**. An installation that holds data of an earlier release moves once, in three stages ([decision 0068](decisions/0068-atoom-0.38.0-and-the-stages-of-the-move.md)). A new installation starts on the defaults and has nothing to do here.

Until the move is complete, the update is not fully in effect. Do not leave an installation in an earlier stage longer than the stage asks.

| Stage | Flags | How to change over |
| --- | --- | --- |
| A | `--wraps first-form --entries unproven` | with the upgrade, as a rolling update |
| B | `--wraps proven --entries unproven` | with a short stop |
| C | `--wraps proven --entries proven` (the defaults) | at least 10 minutes after B, as a rolling update |

Go through the stages in this order. Do not combine B and C: each ring needs a run in stage B first. On the defaults, `serve`, the authorizer and `ring` refuse a site whose store has data keys of the first form and none of a proven wrap, and say so; with several sites, one such site stops the whole start of `serve`. `mint` has no such check. An installation whose store holds rings and no session data yet goes through the stages too.

While either flag is not on its default, every start of `serve`, the authorizer, `mint` and `ring` logs a warning, `the move is not finished`, and `/metrics` of `serve` has `session_move_unfinished 1`.

**Before stage A**

- The roles of `serve` and of the authorizer must be able to write the items under `<site>/seal-wrapped/` and `<site>/token-ring-wrapped/`. There is no new KMS key and no new IAM action.
- KMS is called more often: two `kms:DeriveSharedSecret` for each data key that is opened, one more data key for each signing ring (two for a site with sign-in, one for a site that only verifies), and a root `kms:Decrypt` for each pair that a process meets for the first time. Tell whoever watches the KMS call counts.
- If the policy of the wrapping key has conditions on `kms:DeriveSharedSecret`, run stage A in a test installation first.

**Stage A.** Set the two flags in the same change that upgrades: on `serve`, `mint`, the authorizer and every place that runs `ring` or `site erase`. Wait until no process of an earlier release runs anywhere (replicas, the mint schedule, Lambda versions and aliases). Stay in this stage about two days, the whole life of a signing pair. Going back to the earlier release is safe in this stage.

**Stage B.** Pick the time: everybody signs in again once, a sign-in under way fails once, and pseudonyms in audit records are new from then on. On the first day of a month no link between pseudonyms of one month is lost. If stage A ran for less than two days, change after 00:15 UTC.

1. Write down the revoked kids that `session ring show` lists, and give each as `--revoked-kid` from now on.
2. Stop `mint`'s schedule and stop every `serve` and authorizer (scale to zero; on Lambda, reserved concurrency 0). Processes of stage A and stage B must not run side by side.
3. Set `--wraps proven --entries unproven` everywhere.
4. Run `session mint` once, start `serve` and the authorizer, and start the schedule again. Every site needs this start, also one without traffic: it makes the site's first data key of a proven wrap, which the defaults look for.
5. Check: `session ring show` has the day's pair `active` and signed with, `/_session/jwks` lists it, a sign-in works and an app accepts the identity header.

**Stage C.** Wait at least 10 minutes. Then, still in stage B, run `session ring show` and keep the kids that it lists as `dropped`. Set `--entries proven` (or remove both flags).

**With the chart**, the flags are `keys.wraps` and `keys.entries`. Stage A is a `helm upgrade` with `keys.wraps: first-form` and `keys.entries: unproven`. For stage B, suspend the CronJob and stop the service with `replicaCount: 0` in the values (a manual scale is reverted under GitOps). Then upgrade with `keys.wraps: proven`, `keys.entries: unproven` and the replicas back, run one `mint` Job, and resume the CronJob.

**After the move**, `session_items_skipped_total` on `/metrics` and the WARN line `item skipped` count and name what a process leaves out. The kids that `ring show` listed as `dropped` in stage B are expected there, for up to about 256 days (a ring keeps 256 such entries, one a day); each is counted and logged at most once an hour in a process, and again after a start. The line names the `state` that the entry says of itself, `dropped` for these; nothing proves that word, so go by the kid. A site of `--anchor-client-assertion` has no such limit in days for its anchor ring. Do not revoke them. A pair that was made and retired while no `serve` ran is reported the same way: its kid is in a `minted` line of `mint`. Look into any other kid before you go on.

**A new installation or a new site** starts on the defaults: run `session mint`, and start `serve` the same UTC day. When the first start of `serve` comes on a later UTC day, with `mint` running meanwhile, it does not start and says what to run: with `serve` stopped, run `session ring show --ring-site SITE` once with `--wraps proven --entries unproven` added to its flags, then start `serve` on the defaults. Nothing in the store is removed by hand.

**Going back after stage B** is possible with `--wraps first-form --entries unproven` and a stop as in stage B: sessions made since stage B are not found, and sessions from before it are found again until their limits. A session that ended during stage B, by a sign-out or a back-channel logout, works again after going back, and a session made in stage B or C is found again after going forward, also when it was ended meanwhile: end such sessions at the issuer. Never run an earlier release after stage B. Going forward again is stage B and then C, as before, **never straight to the defaults**: the start does not refuse that, and sessions and revocations can be lost. Sessions made after going back are not found once you go forward. Give the revoked kids as `--revoked-kid` here too. Data that is no longer read leaves the store when its time to live ends.

## `session mint`

`session mint` makes the generations that are missing, once, and exits. It is run by a scheduler (a CronJob, a timer), as a workload of its own with a role of its own and no inbound traffic. It hardens the process like `serve` (below) and refuses to start without it.

- A **generation** is one day (UTC), made ahead of its time: `MintAhead` is 23 hours, so the next day's pair exists from 01:00 of the day before. The first run at midday makes two generations (today's and tomorrow's); a run at half past midnight makes one.
- The minter must run at least every 22 hours 45 minutes (`MintAhead` less the lead); **run it every hour**. A run that finds nothing to make calls no KMS key and exits 0.
- It prints one line for each pair it makes, `minted site=docs purpose=identity-header generation=20438 kid=... state=pre_published request_id=...`, and for each ring with nothing to make, `nothing to mint site=docs purpose=identity-header`. The same lines are logged at INFO, with the generation, purpose, site and kid as fields. `request_id` is the KMS request id of the `GenerateDataKeyPairWithoutPlaintext` call that made the pair, the same as CloudTrail's `requestID`, so a line joins the event one to one; for a root on a key driver over a socket (`--root-key socket`) session cannot see it and says `unavailable`. It writes no audit record: a record needs the pseudonym key of the seal block, which the minter does not hold. Alert on the age of the last successful run.
- It makes **one attempt for each ring that is due** (a ring is a site and a purpose) and never retries in a run; the KMS client's own retries are off, so a line is one request. A ring that fails is said, `failed site=docs purpose=identity-header generation=20438 request_id=...: <error>` (and logged at ERROR), the other rings go on, and the command **exits non-zero** with an error that names every ring that failed (or a site that cannot be minted: the site file, the root, the store). The next run of the scheduler is the retry.
- In steady state it makes at most one `GenerateDataKeyPairWithoutPlaintext` for each site, purpose and day, and none in a run that finds nothing due.

The new generation joins the key set `pre_published`, signs from its start, and the old key stays in the key set for `Retain` (10 minutes) after it stops signing. `serve` reads the ring at every signature, so it needs no restart for a new generation. A start of `serve` that finds a ring with no active generation **does not start**: it exits non-zero with an error that names the site and the purpose and says to run `session mint` first. Run `mint` before `serve`. When the root refuses to open a generation, `serve` logs at ERROR the site, purpose and generation, with the kind of refusal (`invalid_ciphertext`, `access_denied`, `refused`).

## When the key store is not available

**At the start of `serve`** ([0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)). `serve` waits for a key store that is away for a short time: a cloud KMS that throttles or is not reached, a self-hosted key service that is still sealed, a card that is busy or locked.

- It tries again after 1, 2, 4, 8 and then every 15 seconds, each pause longer by up to a quarter at random, until 2 minutes after the start began. One call gets 10 seconds.
- While it waits it logs a warning at each pause, `the key store is not available, trying again`, with the site, the call, the purpose and the kind (`unavailable`, `no answer in time`, `connection lost`, `busy`, `locked`). It listens on nothing, so `/healthz` does not answer yet.
- At the limit it exits non-zero, with all its sites, and names the site and the kind. The platform starts it again.
- **A refusal is final at once**: an access denial, a key that is not there or is disabled, a value that does not open. So is a failure that session cannot tell from a refusal, such as a 502 of a proxy in front of the KMS. A credentials service (STS, the instance metadata) that is not reached is waited for like the KMS; one that denies the role is a refusal.
- **Calls.** A start makes at most 12 attempts, for all its sites together, and each has at most one failed call. With `awskms` the AWS SDK sends one failed call up to 3 times, so CloudTrail can show 36 failed requests. An attempt also repeats the calls that succeed for the site that waits: 9 to 11 for a site with both keys on KMS, 2 to 6 of them `Decrypt`.
- A start opens the pair of the day of each ring, one `Decrypt` for each, also when nobody signs in that hour.

**After the wait, the data keys of a sign-in** ([0079](decisions/0079-a-start-opens-the-data-keys-of-a-sign-in.md)). Before it listens, `serve` also opens the data keys that a sign-in uses, of each site that people sign in at, five keys side by side. For each such site that is, with wrapped data keys (the default), 10 `DeriveSharedSecret`, or 5 where there are no data keys yet; with the data keys under the root, 5 `Decrypt`, or 10 where there are none yet. This is best effort and takes at most 5 seconds for all sites together. A failure is the warning `a data key of a sign-in is not opened at the start`; the service starts, and the sign-in that needs the key opens it.

`session mint` does not wait for the key store: it makes its one attempt, as above. `session ring`, `session data-keys rotate`, `session site erase` and the start on AWS Lambda do not wait either.

**The socket of a key driver is another thing** ([0076](decisions/0076-the-minter-waits-for-its-socket-and-key-store-is-a-word.md)). With `--root-key socket`, `mint` waits until the driver beside it listens, at most 30 seconds. That is a wait for a process in the same pod, not a retry of a call at the key store: nothing is sent, and the run still makes one attempt for each ring.

**While `serve` runs** it does not wait. A data key is made or opened at its first use, and opened again after its 15 minutes in memory, so the key store gets calls while session serves, beside those of a start. Data keys and pairs that are open stay in memory for up to 15 minutes. So without the key store a sign-in that needs a key that is not in memory answers 503 at once: after 15 minutes, or sooner for the pair of a new day (00:00 UTC), the pseudonym key of a new month, a new data key after a rotation, and every signature of a site on an anchor key. Within 15 minutes signed-in people get 503 too. All of it recovers by itself when the store is back, and nothing has to be restarted. A `mint` job that gave up does not: the next run of the schedule does its work. The log and the counters name a data key that cannot be made or opened `key_store`. A signing pair that cannot be opened keeps its reasons: `identity`, `exchange` or `refresh`, and at sign-in the failed step at the issuer (`par` or `token`).

## The figures

Constants in session's code, not settings.

| Figure | Value |
| --- | --- |
| Interval of a generation | 1 day |
| `MintAhead` | 23 hours |
| `Lead` (published before it signs) | 10 minutes for the client assertion, 15 for the identity header |
| `Retain` (published after it stops signing) | 10 minutes |
| `CacheMaxAge` (the longest a reader's copy of the JWKS may live) | 6 minutes for the client assertion, 11 for the identity header |
| `TokenLifetime` (with the skew) | 2 minutes |

`/_session/jwks` keeps `Cache-Control: max-age=300`. session serves it from a copy at most 10 seconds old. `serve` reconciles the rings every 60 seconds (with up to 10 seconds of jitter).

## Moving a running site off the slots

Done once. The wrapped rings use another ring prefix (`<site>/token-ring-wrapped/`) than the slot rings (`<site>/token-ring/`), which stay in the store unread.

1. **The deployment makes the root** with its key policy, which pins the string of `--root-installation`, the role of `mint` and the role of `serve`. Whoever is responsible for the key approves it.
2. **Run `session mint` once**, with the new flags. It makes the first generations. The first run of an installation is a **custody step**: it needs an approval that names the installation's root key, per the operator's custody process, and nobody runs it before that.
3. **Gate: the mint succeeded for every site and purpose.** It exited 0, and its output has a `minted` or a `nothing to mint` line for each site and purpose and no `failed` line. Do not roll `serve` while one ring is missing (`serve` would refuse to start, but the gate is yours).
4. **Roll `session serve`** with the new flags and, for the switch, the old keys named as overlap keys: `--overlap-key client-assertion=awskms:<old key>` and `--overlap-key identity-header=awskms:<old key>` for each site (with `SITE/` when there are several sites; not for the client assertion of an anchor site). Do it as a surge, not a slow rolling restart: a replica of the old release lists only the old keys. The JWKS then lists the new ring's keys and the old slot keys, the old ones as keys that sign nothing; the old keys are public keys, read from KMS once at the start. There is no fallback signing with an old key: a replica that cannot open a wrapped pair signs nothing.
   At an inline-key issuer (sluis v1), the site keeps its anchor key: name it with `--anchor-client-assertion SITE`, bind it with `--key SITE/client-assertion-a=awskms:<old key>`, and nothing changes at the issuer.
5. **After the overlap** (at least `TokenLifetime` plus `CacheMaxAge` of the purpose after the last token an old key signed: 13 minutes for the identity header), deploy `serve` without `--overlap-key`. The deployment then disables the old KMS keys and, once whoever is responsible for them approves, schedules their deletion.

Check with `session ring show` (below): each ring has the day's key, `active`, signed with by this node.

## A rotation

There is none to do. Every day's generation is another pair, made by `mint` and signing from its start; no key is made by hand, no restart is needed and no issuer is told, because an issuer that reads `/_session/jwks` by URL (Keycloak) follows the key set. The anchor client assertion of a site on `--anchor-client-assertion` does not rotate; changing it is a new KMS key, a new registration at the inline-key issuer, and a restart.

## A compromise

A leak of a pair means a dump of the process or a leaked `Decrypt` permission on the root, and can forge a site's tokens until the next generation or a revocation. Do the steps in this order.

1. **Close the access first.** Deactivate a leaked access key, revoke the sessions of a leaked role, or correct the key policy of the root and the roles. The new pair is wrapped under the same root, so whoever still has the access opens it too. A dump of the process also holds its credentials, so do this for a dump too.
2. `session ring revoke --ring-site SITE --purpose <purpose> --kid <kid>`, for each pair that may have leaked: with a leaked permission, every kid that `ring show` lists, the ones not yet active too. The revoked pair stops signing at once on every replica (the ring is read at every signature) and leaves the served key set within 10 seconds; the purpose then answers `unavailable: not_active` and the identity header and the sign-in answer 503.
3. **`session mint`** at once. It replaces the revoked pair under the same generation, and the new pair is active at once, with no wait for the lead.

Readers' copies of the JWKS may hold the revoked key for up to `max-age` (300 seconds). A revocation of the anchor key's kid is the same command; it is followed by a new KMS key for the slot and a registration at the issuer.

## A store put back from an older copy

Do not run on such a copy: [empty the store](how-to/backup-and-restore.md#why-an-old-copy-is-worse-than-an-empty-store). First see to the revocations. In a copy that is older than a revocation the revoked signing key is active again, and it would sign.

1. Give every kid that was ever revoked as `--revoked-kid` (with the chart, `keys.revokedKids`) to every process and command, before any of them starts on the copy.
2. Run `session ring revoke` for each of them, with its site and purpose.

Without a complete list of those kids, every slot needs a new key: empty the store and run `session mint`, [in this order](how-to/backup-and-restore.md#after-a-lost-store), and give a site on an anchor key a new KMS key, registered at its issuer.

## Rotating the data keys

`session data-keys rotate` makes a new data key for everything that the sites seal: sessions, sign-ins and cached tokens ([decision 0077](decisions/0077-an-operator-rotates-the-data-keys.md)). New values use the new key. What is sealed already still opens, so nobody is signed out and no server is stopped. A server that runs takes the new key within 15 minutes.

**When.** Not on a schedule: atoom changes a data key by itself before it reaches its limit of use. Run it in two cases:

- **After an update whose release notes ask for it**, such as the one to atoom 0.42.0.
  1. Update every process of the installation in one go: every replica of `serve`, the authorizer, `mint`, the drivers, and every place that runs a command by hand. **An ordinary rolling update counts as one go.** Nothing is stopped first, and old and new servers open what the other has sealed. Do not stop half way.
  2. Wait until the last old server is gone. Rotate nothing before that.
  3. Run the command once, with the new version, and look at `finished`.
- **When a server says that the newest data key is gone from the store**: the ERROR line of that name, and the reason `rotate` for its 503s ([SessionDataKeyMissing](how-to/alerts/sessiondatakeymissing.md) has every step). The order matters:
  1. **Look why the key is missing.** If an older copy of the store was put back, **do not rotate**: that copy also brings back sessions that were signed out and signing pairs that were revoked. [See to the revocations](#a-store-put-back-from-an-older-copy), then empty the store, [in this order](how-to/backup-and-restore.md#after-a-lost-store). If only the item is missing and it comes back now, the refusal ends by itself.
  2. **Otherwise restart all servers**: a rolling restart of `serve` and the authorizer. Wait until the last old one is gone. The refusal ends here.
  3. **Then run the command once.** It is a process of its own and does not know which key a running server has used, so before the restart it is too early.
  4. **Never put the old item back** after that.

**Going back a version after a rotation works**: 0.14.1 opened what 0.15.0 had sealed under the new key, and signed nobody out (tried with one site, on emulators). When you go forward again, run the command once more after the last old server is gone.

An installation that starts on a new, empty store has nothing to rotate. That is also the other way through an update: with an empty store everybody signs in again. Stop every server first, [in this order](how-to/backup-and-restore.md#after-a-lost-store).

**When a new, empty store is the only way.** When the WARN line `a data key is not used for new values`, with the reason `passed_over`, names `session-key` or `lookup-key` after an update, do not rotate: start on a new, empty store.

**On Kubernetes**, for a release `session` in the namespace `session`:

```
kubectl -n session rollout restart deploy/session     # only when a server refuses; an update restarts them by itself
kubectl -n session rollout status deploy/session
kubectl -n session get pods -l app.kubernetes.io/instance=session,app.kubernetes.io/component=server   # until no old pod is left, also none that is Terminating
helm get notes session -n session                     # has the command of `session ring show` with your flags
kubectl -n session exec deploy/session -c session -- session data-keys rotate <those flags> </dev/null
```

**On one machine** ([one-machine.md](one-machine.md)), after `systemctl restart session.service`:

<!-- check: rotate -->
```
systemd-run --wait --pipe --collect -p User=session -p LimitMEMLOCK=infinity -p MemorySwapMax=0 \
  -p EnvironmentFile=/etc/session/common.env -p EnvironmentFile=/etc/session/serve.env \
  /usr/local/bin/session data-keys rotate '$SESSION_FLAGS' '$SESSION_SERVE_FLAGS'
```

Keep the single quotes: systemd reads the two variables from the files and splits them at spaces, as in the unit. With the root at a key service, add the three flags of the drop-in, as for [`session ring show`](one-machine.md#check-it). **On AWS Lambda** no function runs it: run the binary with the flags and the rights of the sign-in function.

**It needs the memory lock of `serve`** ([Hardening](#hardening)), and does not start without. `kubectl exec` has the limits and the swap setting of the container, so it works where `serve` starts. On one machine a login shell has a small limit for locked memory (often 8 MB). There `runuser`, as for `session ring show`, is refused on a machine with swap, so use the command above.

It takes the flags of `serve` and ignores the listeners' and the audit's. `--rotate-site NAME` names one site; without it every site is rotated. `--time-limit` is 5 minutes. It prints one line for each site and purpose:

```
rotated site=docs purpose=session-record generation=2 finished=yes
rotated site=docs purpose=signin-record generation=2 finished=yes
nothing to rotate site=docs purpose=exchanged: it has no data key yet
left as they are: the keys of session-key and lookup-key: they find a session in the store, and new ones would sign everybody out
```

| Line | What it means |
| --- | --- |
| `rotated ... finished=yes` | Done. No generation in the store stands near above the new one |
| `... far_above=N` | A generation far above the new one, named only when there is one. It is passed over: it is not used for new values, and what was sealed under it still opens. There is nothing to do, and running the command again does not change it |
| `nothing to rotate` | The site has never sealed anything of this purpose. No key is made. When a site has only such lines, the command ends with an error (below) |
| `not finished ... above=N` | The new key is made and is used, but the store has a generation near above it. Run the command again: each run makes the next number, and the line is finished when it has passed `N`. With `above=unknown` the store did not answer the last question; run it again too |
| `failed` | The line says why; the other lines went on. Repair that and run the command again. A failure in the middle can have made the new key: that does no harm |

What is near and what is far is atoom's rule: the section "Which generation is the current one" of `docs/seal-block.md` in the module `atoom.id/blocks/seal`, in the version of [go.mod](../go.mod).

The command ends with an error when a line failed or is not finished. **Running it again is safe**: it makes one more key for each line and nothing else.

It also ends with an error, `nothing was rotated`, when a site has no data key at all. Then one of two things is true: the site has never sealed anything, and there is nothing to do; or the command looked in the wrong place. Compare its flags with those of the running `serve`: `--wraps`, `--entries`, `--data-keys`, `--installation`, and the table or the database.

**What it leaves alone.**

- The keys of `session-key` and `lookup-key`. They make the names under which the store finds a session, and a session for a sign-out of the issuer. With a new key there, no server would find a session that exists. The only way to new ones is an empty store.
- The key of `ring-entry`, which proves the entries of the signing rings. It is always the first one.
- The key of the pseudonyms in audit records, which changes by itself every month, and the signing keys, which change every day (above).

**When the only key of `session-key` or `lookup-key` is lost from the store, no server refuses.** A new one is made without a word, and sessions are no longer found. With `lookup-key` alone, sessions work, but a sign-out of the issuer misses the older ones. The way out is a new, empty store.

**Rights.** Those of `serve`, and none that `serve` does not have ([AWS KMS](#aws-kms), [a key driver over a socket](#a-key-driver-over-a-socket)). The role of `mint` cannot run it. It writes no audit record: the catalogue has no action for it. Its log lines are `data key rotated` and `data key not rotated`.

## Hardening

`serve`, `mint`, `authorizer` and `data-keys rotate` call atoom's `common/harden` after their flags are parsed and before they read anything, and do not start when a step fails: not dumpable, no core file, no debug endpoint, memory out of swap (`mlockall`, or no swap at all). No step is skipped. One refusal can be accepted: on AWS Lambda, `serve` and `authorizer` go on without "not dumpable" with `--allow-memory-read-by-same-user`, and every extension of the function can then read the process ([0066](decisions/0066-on-lambda-the-one-refused-hardening-step-may-be-accepted.md), [lambda.md](lambda.md)). The process needs `RLIMIT_MEMLOCK` unlimited or `CAP_IPC_LOCK`, or a node without swap. When swap appears at run time, `serve` stops (exit 70). `ring` and `site erase` open no pair and are not hardened. session has not been run on real AWS Lambda.

## `session ring`

Run it where `session serve` runs, with the same image, role and flags: in the session container, or as a one-off job of the same image and service account. It needs no listener. The serve-only flags (`--listen`, `--check-grpc`, `--check-http`, `--check-nginx`, `--admin`) are accepted and ignored. It needs `--root-installation` and `--root-key`, because it builds the same token block as `serve`.

- `session ring show [flags]` prints each ring: the purpose, the slot (`-` for a wrapped pair and for a revoked key), the generation, the state, since when (UTC), whether this node signs with the key, and the kid. A ring whose node holds no active key says so: nothing of that purpose signs.
- `session ring revoke --purpose PURPOSE --kid KID [flags]` revokes one key, at once and for good. It refuses a purpose without a ring and a kid that is not one. A kid the ring does not hold yet is recorded too, so that key never joins; a ring keeps at most 256 of these and then refuses another (`resource_exhausted`, reason `ring`). A revoked wrapped pair leaves the ring, with the change `forgotten`, 5 seconds after its generation ends.

With `--entries proven`, `ring show` lists the entries that the ring accepts, and the log names the kid of any other (`item skipped`). What to expect there after the move is in [the move](#moving-to-proven-wraps-and-entries).

Each change of a ring, whichever instance or command made it, is one security-audit record of the action `session.signing-key` (API Activity, activity "Key Ring"): the site, the purpose, the kid, the change (`joined`, `activated`, `retired`, `dropped`, `forgotten`, `revoked`; the schema also has `confirmed`, which session does not cause), and the state after it. `session ring revoke` sends its record through the audit switch before it exits. A pair that `session mint` makes is not audited (above).

## Several sites in one installation

With `--site` (decision record 0039) the rings are each site's own, and the scope of the root's context is the site's name.

- The rings are items under `<site>/token-ring-wrapped/`, and the node is `session/<site>`: a site's revocation and audit records touch that site only.
- `--anchor-client-assertion SITE` and `--overlap-key SITE/PURPOSE=...` name a site; a `:KEY` needs `SITE/` when the installation has several sites, because a key is one site's.
- `session ring show` prints the rings of every site; `--ring-site NAME` names one. `session ring revoke` needs `--ring-site` when the installation has several sites.
- `--root-installation` is the installation's, one for all its sites. The wrapping key's purpose in the key port is `wrapping-<installation>` (decision record 0044).
- A site that leaves the installation is offboarded with `session site erase` ([sites.md](sites.md#offboarding-a-site)). Its wrapped pairs are blobs in the store, not KMS keys: they go with its rings. An anchor key of the site is left to the deployment: schedule its deletion once the issuer no longer trusts its kid.

## Keys on a card

Proposed by [record 0045](decisions/0045-keys-on-a-card-working-keys-sealed-to-every-nodes-card.md), not built, and written for the slots of 0038. Record 0052 changes the working keys it names: the signing keys are wrapped pairs under a root, so a node's key driver must hold one. atoom's software driver holds a root only as its lab root, which is for development and lab hosts.

## Local runs

On the key file driver (`--key-dir`) the wrapping key and an anchor key are files of their own, made at the first start. A developer's local run of `session serve` on the store in memory may keep the root in `--key-dir` too, with atoom's lab root (`--root-key lab`, not for real use; [0065](decisions/0065-the-lab-root-on-a-developers-local-run.md)). Otherwise the software driver inside session holds no root, so a local run uses AWS KMS, or a `key/software` driver of its own with `--lab-root` over `--key-socket`, as `just test-socket-drivers` does. `just test` runs the whole scheme over an in-process KMS (`internal/kmstest`).
