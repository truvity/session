# Sites in an installation: adding, moving and offboarding

For operators of a deployment. How an installation that serves several sites is run: how a site file is delivered, how a site is added, promoted to an installation of its own, offboarded, and how an installation deployed before several sites moves to the layout. The reasoning is in decision record [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md); the signing keys are in [key-rotation.md](key-rotation.md).

**What goes into a site file** (issuers, lifetimes, routes) is on [Settings of a site](site-settings.md).

An installation is one `session serve` and its replicas, one table, one wrapping key and one role. It serves several sites, each behind its own host. Everything a site keeps is under `<site>/` in the store. Its data is sealed with data keys of its own, filed under the name `<site>` (the **seal scope**). So a site is one prefix to move, copy or delete.

## How one installation serves several sites

One `session serve` may serve several sites as tenants (decision record [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md), adopted by 0041). `--site NAME` names a site, repeatable: its site file is the document `site-NAME` (the file `site-NAME.jws` under `--config-dir`, or the AppConfig profile `site-NAME` with `--source-appconfig APP/ENV`). `--installation NAME` names the installation: it is required with two or more sites, and with one it is the site's name. Without `--site` the installation is the one site of the document `site`, answering whatever host arrives.

- **Host routing.** The host the proxy routed on (`:authority` in Envoy's gRPC mode, `Host` in its HTTP mode, `$http_host` in nginx) is lower-cased and a port 443 is dropped. Then it is compared exactly with each site file's `host`: no wildcard, no suffix, no other port. A host no site has is a 404 on every path: `{"error":"no_site"}` from the check, a plain 404 from the sign-in paths. A site that is named and not served answers 503 `site_unavailable` on its host, never an allow.
- **Each site alone.** A site file that does not parse or is a signed document, a policy document that cannot be had or is not valid, a key that cannot be bound or a ring that cannot start leave that site unserved and the others serving. Two sites naming one host, or one name, are both unserved. The start fails only when no site can be served. `session check --site FILE`, repeated, validates the files of an installation together, so that the duplicates are found before a start.
- **Keys.** The key port's purposes are `<purpose>-<site>-<slot>` (`client-assertion-docs-a`); a dot is refused by the port and by KMS, so the site joins with a dash. The wrapping key's purpose is `wrapping-<installation>`. On KMS the alias is `alias/<prefix>/<site>/<slot>`, the wrapping key's `alias/<prefix>/<installation>/wrapping` and the root's `alias/<prefix>/<installation>/root`; `--kms-alias-prefix` defaults to `session`. Of the slots only `client-assertion-a` of an anchor site remains (record 0052). `--key [SITE/]SLOT=DRIVER[:KEY]` takes a site, and one without `SITE/` is for that slot of every site. A `:KEY` needs `SITE/` when there are several sites, because a key is one site's.
- **Sealing and the store.** The seal block is one for each site, with the seal scope `<site>` over the installation `session/<installation>`, its wraps under `<site>/seal/`. The token block's node is `session/<site>` and its rings are under `<site>/token-ring-wrapped/`. Every key session writes starts with `<site>/` (`<site>/s/<mac>` for a session). So a site's records, sign-in transactions, pointers, cached tokens and rings cannot be read, found or ended by another site. The table and the store driver are shared and need no new right.
- **Per site.** A site has its own issuers and client ids, its own policy document, its own routes and lifetimes, its own `/_session/jwks` (its keys only), its own cookie name, and its own protected resource metadata at its own host (404 on a site with no bearer route). Each site has its own audit pipeline and its metrics carry `site="..."`.
- **The site file is plain YAML.** Nothing session loads is signed ([below](#the-site-file-is-plain-yaml)). `--site-publisher`, the opt-in signed site file of 0039, is removed.
- **Offboarding.** `session site erase --erase-site NAME` deletes the wraps of the site's seal scope and then every item under `<site>/`; it is a dry run until `--confirm NAME` ([below](#offboarding-a-site)).
- **Limits.** `--site-max-inflight N` caps the checks in flight of each site; one over it gets 503 `site_busy` for its own requests only. `session ring show` prints the rings of every site, or of the `--ring-site` one; `session ring revoke` needs it when the installation has several. `session data-keys rotate` takes every site, or the `--rotate-site` one.
- **Proxies.** Envoy needs nothing new (one virtual host, `domains: ["*"]`, and the check carries the host). nginx uses `$http_host`, which keeps the port, in the locations that reach session, and sets it on the error-page location too. The conformance suite's `TestSites` runs one installation with two hosts through all three hosts: the 404 of a host no site has, each site's sign-in at its own issuer, its own key set, the metadata of the one site with a bearer route, and that route's bearer.

The migration of an installation of one site is in [its own section](#moving-an-installation-deployed-before-several-sites): the store layout and the seal scope change, so live sessions end once.

## Two sites with the chart

The values of the chart `session` for the sites `docs` and `wiki`, on AWS. It is the file of [the install page](install.md#kubernetes-with-the-chart) with `installation`, `sites` and two site documents. It is for the roles of `session-infra`; with roles of your own, add `serviceAccount` and `mint` as on that page.

<!-- example: two sites -->

```yaml
installation: docs   # names the root and wrapping keys
sites: [docs, wiki]

store:
  type: dynamodb
  dynamodb: {table: session}

keys:
  rootInstallation: devel/example-session-docs
  wrapping: awskms
  root: {driver: awskms}

audit:
  transport: sqs
  sqs: {queueUrl: "https://sqs.eu-example-1.amazonaws.com/000000000000/audit.fifo"}

extraEnv:
  - {name: AWS_REGION, value: eu-example-1}

networkPolicy:
  proxyFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: gateway}}

config:
  documents:
    site-docs: |
      site: docs
      host: docs.example.com
      issuers:
        - id: corp
          label: Example Corp
          issuer: https://issuer.example.com/realms/staff
          client: {id: session-docs, auth: private_key_jwt}
          scopes: [openid]
      session: {idle: 30m, max: 8h}
      routes:
        - {match: {prefix: /}, mode: session}
    site-wiki: |
      site: wiki
      host: wiki.example.com
      issuers:
        - id: corp
          label: Example Corp
          issuer: https://issuer.example.com/realms/staff
          client: {id: session-wiki, auth: private_key_jwt}
          scopes: [openid]
      session: {idle: 30m, max: 8h}
      routes:
        - {match: {prefix: /}, mode: session}
```

What else changes:

| Where | What to do |
| --- | --- |
| `session-infra` | Nothing, when `session.installation` is the same as `installation` above. The table, the two KMS keys and the two roles are one set for all sites. A root key policy that lists the sites needs the new site's name |
| The issuer | **One client for each site**: an installation never shares a client between two sites. Each client has the addresses of its own host ([register the client](install.md#register-the-client-at-the-issuer)) |
| The proxy | Route both hosts to their apps and to session ([connect your proxy](proxies.md)) |

**If you come from an installation with one site, do not change the name of the installation**, because its keys are named after it. Keep `installation` as it is. If it is not set, set it to the name of the present site. Keep that site's name in `sites`, and rename its document from `config.documents.site` to `site-NAME`.

`session mint` needs no run by hand: `helm upgrade` starts a mint Job for the new list of sites. The new server pods restart until it has finished, and the old pods serve until the new ones are ready.

## Adding a site

A site is added by the deployment and a restart: its keys, the rights of its roles on them and its flags are read at start.

With the chart, add the site's name to `sites` and its document to `config.documents`, register its client, route its host, and run `helm upgrade` (above). The steps below are for installations without the chart.

1. Make no signing key: the site's signing pairs are made by `session mint` under the installation's root ([key-rotation.md](key-rotation.md), record [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)), and **`mint` has to run before the restart**: with the new `--site` in the flags of `mint` and the site file in the source, run it by hand. A `serve` that names a site with no active generation does not start, and that stops the restart of the whole installation, not of the new site alone. A site declares only the rings it uses: a site whose issuers are all verify-only (`login: false`) makes no client assertion and has the one ring of the identity header ([record 0040's amendment](decisions/0040-bearer-callers-beside-browsers.md#amendment-of-2026-12-08-verify-only-issuers-the-audience-list-and-what-is-on-master)). The root's key policy keys its conditions on the encryption context, whose `scope` is the site's name: add nothing for a new site unless the policy lists the scopes. A site whose issuer cannot read a key set by URL, and holds the client's public key itself (an [anchor key](key-rotation.md#the-flags)), is named by `--anchor-client-assertion` and needs its key `alias/<prefix>/<site>/client-assertion-a` (a key with no `--key` flag is on the software driver and needs `--key-dir`). For a key driver over a socket, `session purposes --site-file` reads the site files and declares only the purposes the sites use. The wrapping key is the installation's and does not change.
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

An installation that was deployed with one site and no `--site` moves to the layout of [0039](decisions/0039-several-sites-as-tenants-of-one-installation.md) with v0.3.0 or later, **with no data carried over**.

- Nothing to do in KMS for the wrapping key and an anchor key: with the default prefix, `--installation` defaulting to the site's name and the aliases `alias/session/<site>/<slot>`, every key is found under today's alias. A deployment that sets `--kms-alias-prefix` names `alias/X/<site>/<slot>` instead of `alias/X/<slot>`: make the aliases, or name the keys with `--key SITE/SLOT=awskms:KEY`. The root (`--root-installation`, `--root-key`) is needed in either shape.
- The live sessions end once, because the new store keys and the seal scope have nothing in them: people sign in again. Sessions live 8 hours at most by default (`session.max`).
- The rings start empty under `<site>/token-ring-wrapped/`: run `session mint` before the service starts (it makes the first generations), and an anchor site's client assertion joins by the shortcut.
- Tombstones and claimed `jti` start empty: a back-channel logout replayed across the release would be taken once more, and would find no session to end.
- The pseudonyms of the site change from that day: the audit log shows the same person under a new pseudonym.
- The items under the old prefixes (`s/`, `t/`, `x/`, `o/`, `seal/`, `token-ring/`) expire by their TTLs, or the deployment deletes them.

## Offboarding a site

A site leaves an installation when its contract ends, or when it is promoted to an installation of its own (the next section, whose last step is this one). The offboarding is a cryptographic erasure and then a deletion, and `session site erase` does both, in that order:

1. `Erase` of the site's seal scope: every data key of the site, every purpose, generation and recipient, is deleted from the store. What the site sealed (sessions, sign-in transactions, cached tokens) can no longer be opened with what the store holds. **A copy of the store made before the erasure still has the data keys, wrapped:** a backup, an export, point-in-time recovery, a WAL archive, a replica that lags, a disk snapshot. Whoever has such a copy and may also use the wrapping key, or the root with `--data-keys under-root`, can open it. So let these copies expire, or delete those that hold only session's store: a backup of a shared database holds other programs' data too. The chart `session-infra` makes none, and [none is needed](how-to/backup-and-restore.md). A replica that still serves the site keeps the erased key in its cache for up to 15 minutes. It goes on opening with it, and it also goes on sealing: nobody can open that later, also when the site comes back. That is why no replica may serve the site any more.
2. The deletion of every item under `<site>/` (the sessions and their pointers, tombstones, sign-in transactions, claimed `jti`, the seal block's wraps and the rings). It deletes only keys that begin with the site's name and a slash: `docs/` is not `docs2/` nor `docs-extra/`.

**Before.** Take the site out of the installation, and let every replica restart:

1. Remove `--site NAME` from the flags, the document `site-NAME` from the source, and the site's route from the Gateway (or move it, if the site is promoted).
2. Restart every replica, and wait until none of the old ones runs. `session_site_up{site="NAME"}` disappears from the metrics.

**The command.** `session site erase` takes the flags of `session serve` of the installation **after** the site left it (the same store flag: `--dynamodb-table`, `--postgres-dsn-file`, `--postgres-dsn-env` or `--store-socket`; `--installation`, `--key wrapping=...`, `--key-dir`, `--wraps` and `--entries` when the installation sets them, audit switch and `--site` for the sites that stay), and `--erase-site NAME`. It runs where the service runs, with its role, so it needs no new right.

```text
session site erase --erase-site docs --installation example --site wiki \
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

**What it leaves**, which is the deployment's: the anchor key of a site named by `--anchor-client-assertion` (schedule its deletion once the issuer no longer trusts its kid; the other signing pairs are items in the store and go with it), the site file and the policy document in the source, the site's clients at its issuers, its route and its host's certificate. The wrapping key is the installation's and stays.

## Promoting a site to an installation of its own

A site is promoted when it needs a boundary one installation cannot give (its own wrapping key, role, table, account or audit tenant), when its load or failures would hurt its siblings, or when it runs on another shape; nothing else promotes it ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md)). The demotion of a site into a shared installation is the same procedure the other way.

1. **Make the new installation**: its table, its wrapping key and its role, with the site's file and policy document. Give it the installation's root (its own, or the old one if the key policy allows the new role and `--root-installation`; the pairs are wrapped under the root and its context, so a new root cannot open the old pairs: run `session mint` for the new installation) and, for an anchor site, grant the new role on the site's **existing** anchor key: its alias is the site's, so the kid stays and no issuer changes. A move to another AWS account needs a new anchor key: an issuer that holds the public key itself needs it registered first ([0038](decisions/0038-signing-key-rotation-on-the-token-blocks-ring.md)); Keycloak reads the new ring's keys from the JWKS URL. Start it with the site, and check `session_site_up` there before the route moves.
2. **Move the site's route** from the old installation's session to the new one, at the Gateway. The site's sessions end, because their data keys are bound to the old installation: people sign in again. The new store has its own rings, so the old installation's signing pairs are no longer published: an issuer must read the key set again before it accepts the new client assertion.
3. **Offboard it from the old installation**: restart the old installation without the site's `--site`, then run `session site erase` there ([above](#offboarding-a-site)): the dry run first, then `--confirm`. Do not remove an anchor key: the new installation uses it.

The pseudonyms of the site change at a promotion (a new data key of the month): the audit log shows the same person under a new pseudonym from that day.

## What to look at

| What you see | What it is |
| --- | --- |
| 404 `no_site` on a host | No site has that host: a host that is not any site's, a site whose file was refused (a signed document, a name or host used twice that left no host to answer on), or a missing document |
| 503 `site_unavailable` on a host | The site is named and its file was read, but it is not served: its policy document, a key or an issuer failed. The reason is in the log of the start. A key store that is only away for a short time does not cause this: the whole start [waits for it](key-rotation.md#when-the-key-store-is-not-available) |
| `session_site_up{site="NAME"} 0` | Alert on this; the label names the site |
| `site files are plain YAML; signed site files were removed` in the log of the start | The document is a signed one: publish the YAML itself ([above](#the-site-file-is-plain-yaml)) |
| `policy.bundle and policy.verify_key: removed` | The site file still names a signed bundle: name the plain document with `policy.document` ([policy.md](policy.md)) |
