# Sites in an installation: adding, moving and offboarding

For operators of a deployment. How an installation that serves several sites as tenants is run: how a site file is delivered, how a site is added, promoted to an installation of its own, offboarded, and how an installation deployed before several sites moves to the layout. The reasoning is in decision record [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md) (D9 and D11 are the procedures below); the flags are in [design.md](design.md#several-sites-in-one-installation); the signing keys are in [key-rotation.md](key-rotation.md).

An installation is one `session serve` and its replicas, one table, one wrapping key and one role. It serves the sites that `--site NAME` names, each behind its own host. Everything a site keeps is under `<site>/` in the store and under the seal scope `<site>`; that is what makes a site one prefix to move, copy or delete.

## Adding a site

A site is added by the deployment and a restart: its keys, its role's grants on them and its key-port slots are start-up settings.

1. Make the site's signing keys (`alias/<prefix>/<site>/client-assertion-a`, `-b`, `identity-header-a`, `-b`) and grant the role on them ([key-rotation.md](key-rotation.md)). A site with a login issuer needs all four at start. A site declares only the key purposes it uses: a site whose issuers are all verify-only (`login: false`) makes no client assertion, so it declares no client-assertion slot and needs only its two identity-header keys ([record 0040's amendment](decisions/0040-bearer-callers-beside-browsers.md#amendment-of-2026-12-08-verify-only-issuers-the-audience-list-and-what-is-on-master)). An installation whose sites are all verify-only therefore passes no `--key client-assertion-a=awskms` or `-b` (a value that no site uses is ignored, with one info line, so an existing deployment keeps starting); the slots a site does declare still need a driver choice, and a slot with no `--key` is on the software driver and needs `--key-dir`. For a key driver over a socket, `session purposes --site-file` reads the site files and declares only the purposes the sites use (without it, all four of each `--site`). The wrapping key is the installation's and does not change.
2. Write the site file, as plain YAML ([below](#the-site-file-is-plain-yaml)). Check it with the others: `session check --site site-docs --site site-wiki` finds a host or a name used twice before a start refuses both sites.
3. Put the document `site-NAME` where the source port serves it (`site-NAME.jws` under `--config-dir`, or the AppConfig profile `site-NAME`), and add `--site NAME` to the flags.
4. Register the site's client at its issuers, with `https://<host>/_session/callback` and `https://<host>/_session/backchannel-logout`.
5. Route the site's host to session at the Gateway, `/_session/*` and `/.well-known/oauth-protected-resource` included, with no rewrite of the host.
6. Restart. `session_site_up{site="NAME"}` is 1 when the site is served; a site that is not served answers 503 `site_unavailable` on its host, and the others are not touched.

## The site file is plain YAML

Nothing session loads is signed ([0051](decisions/0051-no-configuration-is-signed.md)): not the site file, not the policy document ([policy.md](policy.md)), not the audit catalogue. A site file is the YAML, read from the installation's source as it is. What makes it trustworthy is how it gets there:

- **Who may write the source.** The site files are reviewed in a repository, and the source (the `--config-dir` directory, the AppConfig application, the ConfigMap or the bucket behind them) is writable by the deployment's pipeline and nobody else. A site file names the host a site answers on and the issuers that may sign people in, so write access to it is write access to who may reach what. Keep it as narrow as the keys of a site.
- **Who reads it.** session reads the source with the identity of its own process. Give that identity the documents of its installation only, so that one installation does not read the files of another.

`session check --site site-docs --site site-wiki` validates the files and finds a host or a name used twice before a start refuses both sites.

**What is refused.** A document that is a signed one (a JSON object with `payload` and `signatures`, whoever signed it) is not read: the site is **not served**, with the message `site files are plain YAML; signed site files were removed`. Its host answers 404 `no_site` (nothing of a refused file is read, not even its host), the reason is in the log, `session_site_up{site}` is 0, and the other sites serve. The start fails only when no site can be served. `session check` and `session purposes --site-file` refuse it with the same message.

**The migration, for a deployment that signed its site files:**

1. Publish the YAML itself under the document name `site-NAME`: the payload of the signed document, decoded (the `payload` member is base64url).
2. Drop `--site-publisher` from every command line of the installation: it is not a flag any more, and a start that still passes it fails at once, so no deployment keeps believing its site files are verified.
3. Remove the publisher's key and the signing step of the pipeline once the plain files are in the source.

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

Run it again with `--confirm docs` to erase. It then needs the wrapping key and one audit switch, which it checks before the first delete, and it writes one audit record of the action `session.site-erase` (the site's name, no person; see the catalogue) and waits until the transport has it. If the record is not accepted the command fails and says that the site **is** erased.

**It refuses**, and changes nothing, when:

- `--erase-site` is one of the `--site`: the installation still serves it;
- the installation has no `--site` and its document `site` still names the site: it is the one site that installation serves;
- `--confirm` is not the site's name, or there is no audit switch with `--confirm`;
- the wrapping key cannot be used (a seal scope cannot be erased without it).

**It fails, and says so**, when items are still under `<site>/` after the deletion: something still writes there, a replica that still serves the site. Stop it and run the command again; the command is safe to repeat, and a run that finds nothing succeeds.

**What it leaves**, which is the deployment's: the site's four KMS signing keys (schedule their deletion once the issuers no longer trust their kids), the site file and the policy document in the source, the site's clients at its issuers, its route and its host's certificate. The wrapping key is the installation's and stays.

## Promoting a site to an installation of its own

A site is promoted when it needs a boundary one installation cannot give (its own wrapping key, role, table, account or audit tenant), when its load or failures would hurt its siblings, or when it runs on another shape; nothing else promotes it (0039, D9). The demotion of a site into a shared installation is the same procedure the other way.

1. **Make the new installation**: its table, its wrapping key and its role, with the site's file and policy document. Grant the new role on the site's **existing** signing keys: their aliases are the site's, so the kids stay and no issuer changes. A move to another AWS account needs new signing keys: Keycloak takes them from the JWKS URL, and an issuer that holds keys inline (sluis v1) needs them registered first ([0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md), R5 A). Start it with the site, and check `session_site_up` there before the route moves.
2. **Move the site's route** from the old installation's session to the new one, at the Gateway. The site's sessions end, because their data keys are bound to the old installation: people sign in again. **Do not do it during a rotation of the site's keys**: the new store has no ring, so the current keys join again by the shortcut and earlier keys are no longer published, as 0038 says of a lost ring.
3. **Offboard it from the old installation**: restart the old installation without the site's `--site`, then run `session site erase` there ([above](#offboarding-a-site)): the dry run first, then `--confirm`. Do not remove the signing keys: the new installation uses them.

The pseudonyms of the site change at a promotion (a new data key of the month): the audit log shows the same person under a new pseudonym from that day.

## What to look at

| What you see | What it is |
| --- | --- |
| 404 `no_site` on a host | No site has that host: a host that is not any site's, a site whose file was refused (a signed document, a name or host used twice that left no host to answer on), or a missing document |
| 503 `site_unavailable` on a host | The site is named and its file was read, but it is not served: its policy document, a key or an issuer failed. The reason is in the log of the start |
| `session_site_up{site="NAME"} 0` | Alert on this; the label names the site |
| `site files are plain YAML; signed site files were removed` in the log of the start | The document is a signed one: publish the YAML itself ([above](#the-site-file-is-plain-yaml)) |
| `policy.bundle and policy.verify_key: removed` | The site file still names a signed bundle: name the plain document with `policy.document` ([policy.md](policy.md)) |
