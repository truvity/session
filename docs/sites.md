# Sites in an installation: adding, signing, moving and offboarding

For operators of a deployment. How an installation that serves several sites as tenants is run: how a site file is signed and pinned, how a site is added, promoted to an installation of its own, offboarded, and how an installation deployed before several sites moves to the layout. The reasoning is in decision record [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md) (D9 and D11 are the procedures below); the flags are in [design.md](design.md#several-sites-in-one-installation); the signing keys are in [key-rotation.md](key-rotation.md).

An installation is one `session serve` and its replicas, one table, one wrapping key and one role. It serves the sites that `--site NAME` names, each behind its own host. Everything a site keeps is under `<site>/` in the store and under the seal scope `<site>`; that is what makes a site one prefix to move, copy or delete.

## Adding a site

A site is added by the deployment and a restart: its keys, its role's grants on them and its key-port slots are start-up settings.

1. Make the site's signing keys (`alias/<prefix>/<site>/client-assertion-a`, `-b`, `identity-header-a`, `-b`) and grant the role on them ([key-rotation.md](key-rotation.md)). A site with a login issuer needs all four at start. A site declares only the key purposes it uses: a site whose issuers are all verify-only (`login: false`) makes no client assertion, so it declares no client-assertion slot and needs only its two identity-header keys ([record 0040's amendment](decisions/0040-bearer-callers-beside-browsers.md#amendment-of-2026-12-08-verify-only-issuers-the-audience-list-and-what-is-on-master)). An installation whose sites are all verify-only therefore passes no `--key client-assertion-a=awskms` or `-b` (a value that no site uses is ignored, with one info line, so an existing deployment keeps starting); the slots a site does declare still need a driver choice, and a slot with no `--key` is on the software driver and needs `--key-dir`. For a key driver over a socket, `session purposes --site-file` reads the site files and declares only the purposes the sites use (without it, all four of each `--site`). The wrapping key is the installation's and does not change.
2. Write the site file, and, when the installation pins a publisher, sign it ([below](#the-signed-site-file)). Check it with the others: `session check --site site-docs --site site-wiki --site-publisher KID=FILE` finds a host or a name used twice before a start refuses both sites.
3. Put the document `site-NAME` where the source port serves it (`site-NAME.jws` under `--config-dir`, or the AppConfig profile `site-NAME`), and add `--site NAME` to the flags.
4. Register the site's client at its issuers, with `https://<host>/_session/callback` and `https://<host>/_session/backchannel-logout`.
5. Route the site's host to session at the Gateway, `/_session/*` and `/.well-known/oauth-protected-resource` included, with no rewrite of the host.
6. Restart. `session_site_up{site="NAME"}` is 1 when the site is served; a site that is not served answers 503 `site_unavailable` on its host, and the others are not touched.

## The signed site file

By default a site file is the YAML, read from the installation's source, whose access is the deployment's. An installation that serves the sites of several publishers pins their keys, so that a site file written outside the publisher's pipeline is refused as a policy bundle is ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md), T3 B).

**The format.** The document is atoom's signed document, the one the policy bundle is: a JWS in the general JSON serialisation, signed with ES384 (P-384), with the protected header `{"alg":"ES384","kid":"<kid>","seq":<n>,"kind":"SessionSite"}`. Its payload is the site file's YAML, byte for byte. The kind is `SessionSite`, so a signed policy bundle is never read as a site file nor the other way round. `seq` is the publisher's counter; session verifies the signature and logs the `kid`, `seq` and the SHA-384 of the payload at the start. The site file is read at the start only, so `seq` is not compared with an earlier one. session does not sign: the publisher's pipeline does, as it signs the bundle ([policy.md](policy.md)).

**Pinning.** `--site-publisher [SITE/]KID=FILE`, repeatable. `FILE` is the publisher's P-384 public key in PEM (`PUBLIC KEY`, the form of `policy.verify_key.public_key`); `KID` is the kid its signatures name.

| Flag | Pins |
| --- | --- |
| `--site-publisher ops-1=ops.pem` | The key for every site that has no key of its own |
| `--site-publisher docs/partner-1=partner.pem` | The key for the site `docs` alone; `docs` is then verified under its own keys and not the shared ones |
| Several keys for one scope | Any of them verifies: a publisher moves from one key to the next with both pinned for a while |

**What is refused.** Once any `--site-publisher` is given, no site file is read unsigned. A site whose file is not a signed document, is signed by a key that is not pinned for it (or by another kid), has a payload changed after the signature, or is of another kind is **not served**: its host answers 404 `no_site` (nothing of a refused file is read, not even its host, so a forged file cannot take another site's host), the reason is in the log, `session_site_up{site}` is 0, and the other sites serve. A site that no flag pins a key for, when others have one, is refused too, so that one site left out of the pins is not read unsigned beside the others. The start fails only when no site can be served.

**The migration.** Without `--site-publisher` a site file is the YAML, as before: an installation that has not pinned a publisher keeps working. To move one:

1. Have the publisher's pipeline sign every site file as `SessionSite`, and check the signed files: `session check --site site-docs --site site-wiki --site-publisher KID=FILE` verifies each and validates its payload.
2. Put the signed documents where the unsigned files were, and add `--site-publisher` to the flags in the same change. Restart. Change the two together: a signed document with no key pinned is refused with a message that names the flag, and an unsigned file is refused once a key is pinned.
3. Rotating the publisher's key: pin the new key beside the old one, restart, sign with the new key, restart, drop the old one.

`session check` and `session ring` take the same flag. `session site erase` reads no site file and ignores it.

## Moving an installation deployed before several sites

An installation that was deployed with one site and no `--site` moves to the layout of 0039 (D11) at the release that builds it, **with no data carried over**.

- Nothing to do in KMS: with the default prefix, `--installation` defaulting to the site's name and the slots' aliases `alias/session/<site>/<slot>`, every key is found under today's alias. The kids, the JWKS and the issuers' registrations do not change. A deployment that sets `--kms-alias-prefix` names `alias/X/<site>/<slot>` instead of `alias/X/<slot>`: make the aliases, or name the keys with `--key SITE/SLOT=awskms:KEY`.
- The live sessions end once, because the new store keys and the seal scope have nothing in them: people sign in again. Sessions live 8 hours at most.
- The rings start empty under `<site>/token-ring/` and the current keys join by the shortcut: deploy outside a rotation, at least `Retain` after the last one.
- Tombstones and claimed `jti` start empty: a back-channel logout replayed across the release would be taken once more, and would find no session to end.
- The pseudonyms of the site change from that day: the audit log shows the same person under a new pseudonym.
- The items under the old prefixes (`s/`, `t/`, `x/`, `o/`, `seal/`, `token-ring/`) expire by their TTLs, or the deployment deletes them.

## Offboarding a site

A site leaves an installation when its contract ends, or when it is promoted to an installation of its own (the next section, whose last step is this one). The offboarding is a cryptographic erasure and then a deletion, and `session site erase` does both, in that order:

1. `Erase` of the site's seal scope: every data key of the site, every purpose, generation and recipient, is deleted from the store. What the site sealed (sessions, sign-in transactions, cached tokens) can no longer be opened, whoever still holds a copy of the table, a backup or an export of it. Another replica that still serves the site stops opening within the cache's life, 15 minutes, which is why the site must not be served any more.
2. The deletion of every item under `<site>/` (the sessions and their pointers, tombstones, sign-in transactions, claimed `jti`, the seal block's wraps and the rings). It deletes only keys that begin with the site's name and a slash: `docs/` is not `docs2/` nor `docs-extra/`.

**Before.** Take the site out of the installation, and let every replica restart:

1. Remove `--site NAME` from the flags, the document `site-NAME` from the source, and the site's route from the Gateway (or move it, if the site is promoted).
2. Restart every replica, and wait until none of the old ones runs. `session_site_up{site="NAME"}` disappears from the metrics.

**The command.** `session site erase` takes the flags of `session serve` of the installation **after** the site left it (the same `--dynamodb-table` or `--store-socket`, `--installation`, `--key wrapping=...`, `--key-dir`, audit switch and `--site` for the sites that stay), and `--erase-site NAME`. It runs where the service runs, with its role, so it needs no new right.

```text
session site erase --erase-site docs --installation vendor --site wiki \
  --dynamodb-table sessions --key wrapping=awskms --audit-nats ...
```

It is a **dry run** until `--confirm NAME`, the site's name typed again, is given. The dry run reads the store only (it makes no key call and needs no audit switch), prints how many items the site holds by kind, and changes nothing:

```text
site docs: 412 items under docs/ in the table sessions
  logout-jti   3
  seal         6
  sessions     371
  sign-ins     29
  token-rings  2
  tombstones   1
dry run: nothing was changed. To erase the site, give the same flags with --confirm docs
```

Run it again with `--confirm docs` to erase. It then needs the wrapping key and one audit switch, which it checks before the first delete, and it writes one audit record of the action `site-erase` (the site's name, no person; see the catalogue) and waits until the transport has it. If the record is not accepted the command fails and says that the site **is** erased.

**It refuses**, and changes nothing, when:

- `--erase-site` is one of the `--site`: the installation still serves it;
- the installation has no `--site` and its document `site` still names the site: it is the one site that installation serves;
- `--confirm` is not the site's name, or there is no audit switch with `--confirm`;
- the wrapping key cannot be used (a seal scope cannot be erased without it).

**It fails, and says so**, when items are still under `<site>/` after the deletion: something still writes there, a replica that still serves the site. Stop it and run the command again; the command is safe to repeat, and a run that finds nothing succeeds.

**What it leaves**, which is the deployment's: the site's four KMS signing keys (schedule their deletion once the issuers no longer trust their kids), the site file and the bundle in the source, the site's clients at its issuers, its route and its host's certificate. The wrapping key is the installation's and stays.

## Promoting a site to an installation of its own

A site is promoted when it needs a boundary one installation cannot give (its own wrapping key, role, table, account or audit tenant), when its load or failures would hurt its siblings, or when it runs on another shape; nothing else promotes it (0039, D9). The demotion of a site into a shared installation is the same procedure the other way.

1. **Make the new installation**: its table, its wrapping key and its role, with the site's file and bundle. Grant the new role on the site's **existing** signing keys: their aliases are the site's, so the kids stay and no issuer changes. A move to another AWS account needs new signing keys: Keycloak takes them from the JWKS URL, and an issuer that holds keys inline (sluis v1) needs them registered first ([0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md), R5 A). Start it with the site, and check `session_site_up` there before the route moves.
2. **Move the site's route** from the old installation's session to the new one, at the Gateway. The site's sessions end, because their data keys are bound to the old installation: people sign in again. **Do not do it during a rotation of the site's keys**: the new store has no ring, so the current keys join again by the shortcut and earlier keys are no longer published, as 0038 says of a lost ring.
3. **Offboard it from the old installation**: restart the old installation without the site's `--site`, then run `session site erase` there ([above](#offboarding-a-site)): the dry run first, then `--confirm`. Do not remove the signing keys: the new installation uses them.

The pseudonyms of the site change at a promotion (a new data key of the month): the audit log shows the same person under a new pseudonym from that day.

## What to look at

| What you see | What it is |
| --- | --- |
| 404 `no_site` on a host | No site has that host: a host that is not any site's, a site whose file was refused (a signature, a name or host used twice that left no host to answer on), or a missing document |
| 503 `site_unavailable` on a host | The site is named and its file was read, but it is not served: its bundle, a key or an issuer failed. The reason is in the log of the start |
| `session_site_up{site="NAME"} 0` | Alert on this; the label names the site |
| `no publisher key is pinned for this site` in the log of the start | The installation pins keys, and none is for this site: pin one, or the key without `SITE/` |
| `signed document, and no publisher key is pinned` | A signed site file and no `--site-publisher`: pin the publisher |
