# One machine, no cluster

For operators: session as a systemd service on one Linux machine, with PostgreSQL on the same machine and nginx or Envoy in front. The files are in [deploy/one-machine](../deploy/one-machine). What every installation needs, whatever its shape, is in [install.md](install.md); the other shapes are in [choose-installation.md](choose-installation.md).

```
browser ── https ──> nginx or Envoy ──> your app
                          │
                          ├── /_session/, the check ──> session.service ──> PostgreSQL (UNIX socket)
                          │                                                      ^
                          └                     session-mint.timer ── session-mint.service
```

## Choose the root first

session signs with daily key pairs that are wrapped under one **root key** ([key-rotation.md](key-rotation.md)). Where that key lives is the one thing this shape cannot settle on the machine alone yet.

| Root | Flags | For production | What it needs |
| --- | --- | --- | --- |
| AWS KMS | `--root-key awskms` | yes | An AWS account, the KMS key with its policy, two identities, and a network path to KMS |
| [A self-hosted key service](#the-root-at-a-self-hosted-key-service) | `--root-key socket --data-keys under-root --key-socket PATH` | **not production ready** | A key service of your own on another machine, atoom's `key/service` driver, and an identity token from a file that you provide |
| Lab root over a key socket | `--root-key socket --key-socket PATH` | **no, test machines only** | atoom's `key/software` driver with `--lab-root`: the root is a plain file, as easy to copy as any other |
| A root sealed on disk and opened at start by a key service on this machine | none | **planned, not available** | It is not built and has no date |

**There is no production choice for a machine without a cloud today.** Do not run the lab root in production: whoever copies the disk, a backup or a snapshot of the machine can sign identity headers and client assertions as your site. With a self-hosted key service the root is not on the disk, but the token that opens it to you is. The planned sealed root has a limit to know in advance: a key service on the same machine with a software key would not protect against theft of the whole disk.

The rest of this guide is the AWS KMS root, but for [the self-hosted key service](#the-root-at-a-self-hosted-key-service) and the [test machine](#a-test-machine-without-aws) at the end.

## What you need

- A Linux machine with systemd and PostgreSQL. The unit files are written for systemd 250 or newer.
- For the [key service form](#the-root-at-a-self-hosted-key-service), read that section in place of the AWS KMS line below. It needs a release **after 0.14.1**: the archives up to 0.14.1 lack the files of `key-service/`, and `session mint` of those releases does not wait for the socket of its driver.
- **The one-machine archive of a [release](https://github.com/truvity/session/releases)**, `session-one-machine_<version>_linux_<arch>.tar.gz`: the binary and the files below. Install the binary as `/usr/local/bin/session`, owned by root, mode 0755. The archives up to 0.12.0 lack one file, [sysusers.conf](../deploy/one-machine/sysusers.conf): take it from the repository. Check the archive first: `sha256sum -c --ignore-missing SHA256SUMS`.
- An issuer with a confidential client for session, `private_key_jwt`, PKCE S256 and pushed authorization requests ([install.md](install.md#register-the-client-at-the-issuer)). An issuer without pushed authorization requests needs `client.par: unavailable` in the site file.
- In AWS KMS, the root under `alias/session/<site>/root` (with `--installation NAME`, `alias/session/NAME/root`), and two identities: one that may only make pairs under it (`mint`), one that may only open them (`serve`). The files as shipped hold an access key for each (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`), which belongs to an IAM user. The key spec, the calls and the encryption context are in [key-rotation.md](key-rotation.md#what-the-deployment-provides).
- A TLS certificate for the site, and a place for the audit records.

## The files

| File | Installed as | What it is |
| --- | --- | --- |
| [systemd/session.service](../deploy/one-machine/systemd/session.service) | `/etc/systemd/system/` | `session serve` as the user `session` |
| [systemd/session-mint.service](../deploy/one-machine/systemd/session-mint.service), [.timer](../deploy/one-machine/systemd/session-mint.timer) | `/etc/systemd/system/` | `session mint` as the user `session-mint`, 30 seconds after boot and every hour |
| [sysusers.conf](../deploy/one-machine/sysusers.conf) | `/etc/sysusers.d/session.conf` | The two users |
| [etc/session/common.env](../deploy/one-machine/etc/session/common.env) | `/etc/session/`, 0644 | The flags both commands share. No secret |
| [etc/session/serve.env](../deploy/one-machine/etc/session/serve.env), [mint.env](../deploy/one-machine/etc/session/mint.env) | `/etc/session/`, 0600 root | The listeners and audit flags of `serve`, and each command's own AWS identity |
| [etc/session/postgres.dsn](../deploy/one-machine/etc/session/postgres.dsn) | `/etc/session/`, 0644 | The connection string: the UNIX socket, no password |
| [etc/session/site/site.jws](../deploy/one-machine/etc/session/site/site.jws) | `/etc/session/site/`, 0644 | The site file (plain YAML; every key of it is in [examples/site.yaml](../examples/site.yaml)) |
| `/var/lib/session/keys` | made by systemd, 0700 `session` | The software key driver of `serve`: the wrapping key |

`session mint` opens no key file, so it has no state directory.

## Install

All commands run as root, from the root of the unpacked archive.

The users and the units:

<!-- check: units -->
```
install -D -m 0644 deploy/one-machine/sysusers.conf /etc/sysusers.d/session.conf
systemd-sysusers
install -m 0644 deploy/one-machine/systemd/session.service deploy/one-machine/systemd/session-mint.service \
  deploy/one-machine/systemd/session-mint.timer /etc/systemd/system/
systemctl daemon-reload
```

The configuration:

<!-- check: files -->
```
install -d -m 0755 /etc/session /etc/session/site
install -m 0644 deploy/one-machine/etc/session/common.env deploy/one-machine/etc/session/postgres.dsn /etc/session/
install -m 0600 deploy/one-machine/etc/session/serve.env deploy/one-machine/etc/session/mint.env /etc/session/
install -m 0644 deploy/one-machine/etc/session/site/site.jws /etc/session/site/
```

PostgreSQL. Both service users are the one database role `session`, by peer authentication over the socket:

<!-- check: postgresql -->
```
runuser -u postgres -- createuser session
runuser -u postgres -- createdb -O session session
hba=$(runuser -u postgres -- psql -Atc 'show hba_file')
ident=$(runuser -u postgres -- psql -Atc 'show ident_file')
cat deploy/one-machine/postgresql/pg_ident.conf >>"$ident"
new=$(mktemp) && cat deploy/one-machine/postgresql/pg_hba.conf "$hba" >"$new" && cat "$new" >"$hba" && rm "$new"
runuser -u postgres -- psql -qc 'select pg_reload_conf()'
```

`session` makes its tables at the first start. Leave `fsync` on.

### What the two users share

The two OS users keep the AWS identities apart. They do **not** keep the database apart: both are the one role `session`, which owns every table. A compromised `session-mint` cannot open the sealed session records (it has no wrapping key, and its identity may not decrypt), but it can change everything `session` stores. Protect `session-mint` and the database as well as `serve`: treat write access to the database as control of the whole installation.

Then edit:

- `/etc/session/site/site.jws`: your site, host and issuer. Check it with `session check --site /etc/session/site/site.jws`.
- `/etc/session/common.env`: `--root-installation`, exactly as your KMS key policy pins it.
- `/etc/session/serve.env` and `mint.env`: the region and the two identities, and in `serve.env` your [audit transport](#audit), before anyone signs in.

## Audit

session does not store its security-audit records. `serve` sends each one to a transport, and an audit writer ([truvity/audit](https://github.com/truvity/audit)) reads them from it and keeps them. Neither is part of this shape: you run them, on this machine or elsewhere. `session mint` sends none.

| In `serve.env` | What you have to run |
| --- | --- |
| `--audit-nats URL --audit-nats-stream AUDIT --audit-nats-subject audit.session` (the file as it comes) | A NATS server with JetStream, a stream that captures the subject (session creates none), and the writer as its consumer. On the loopback, require a token (`--audit-nats-token-file`), or every local user can publish records |
| `--audit-socket DIR/emit.sock` | atoom's `transport-spool` driver in front of the writer |
| `--audit-sqs QUEUE_URL` | An SQS FIFO queue that `serve`'s identity may send to, and the writer as its consumer |
| `--audit-stdout` | Nothing. The records are lines in the journal, no writer gets them: for development and tests |

**Without a working transport nobody can sign in, and nothing at the start says so.** `serve` starts with no NATS server at the address and `/healthz` answers 200. Then:

- **every sign-in is answered 503** and no session is made: a sign-in completes only after its record is accepted;
- every other record (sign-out, back-channel logout, a refused request, a token exchange, a failed refresh, a bearer, a key change) is sent once, with at most a second of waiting, and **is lost** when that fails. The request goes on as if it had been recorded. Nothing is queued in session.

Watch `session_audit_dropped_total` on `http://127.0.0.1:9090/metrics`, and after the first start sign in once and see the record arrive at the writer. A later record that gets through carries the number lost since the process started; a restart forgets it.

To send the metrics and the log to an OpenTelemetry collector, put its `OTEL_*` variables into `/etc/session/common.env` ([telemetry.md](telemetry.md)). A collector on the same machine may be `http://127.0.0.1:4318`.

## Start: mint first

<!-- check: start -->
```
systemctl start session-mint.service; journalctl -u session-mint.service -n 20
systemctl enable --now session-mint.timer session.service
curl -f --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:9090/healthz
```

The first mint makes the first signing pairs under the root key. It prints a `minted` line for each ring. `serve` does not start before it has run, and says so. It also does not start while the issuer or the database does not answer; systemd tries again every 10 seconds.

A machine that holds data of an earlier release moves in stages ([the move](key-rotation.md#moving-to-proven-wraps-and-entries)): the flags go into `SESSION_FLAGS` in `/etc/session/common.env`, which both units read. For stage B, stop `session-mint.timer` and `session.service`, change the flags, start `session-mint.service` once, then `session.service` and the timer.

The timer runs `mint` 30 seconds after a boot and then on every hour, with no random delay. Watch the age of the last successful mint: a minter that fails for a day leaves `serve` with nothing to sign with.

To see the rings, run `session ring show` as `serve` runs:

<!-- check: ring-show -->
```
sh -c 'set -a; . /etc/session/common.env; . /etc/session/serve.env; set +a; set -f
  exec runuser -u session -- /usr/local/bin/session ring show $SESSION_FLAGS $SESSION_SERVE_FLAGS'
```

`session data-keys rotate` makes new data keys, after an update whose release notes ask for it: install the new binary, restart `session.service`, then run the command once. It locks its memory as `serve` does, so run it with `systemd-run`, as in [key-rotation.md](key-rotation.md#rotating-the-data-keys), and not with `runuser`.

## In front: nginx or Envoy

session is not a reverse proxy. The proxy ends TLS, sends `/_session/` to session, asks it before every other request, and only then calls your app. Keep the listeners of session and of the app on the loopback. Every local user of the machine can reach the loopback, so give no account on it to anyone who must not reach the app unchecked.

- **nginx**: copy [examples/nginx/nginx.conf](../examples/nginx/nginx.conf) whole. Fill in `SESSION_CHECK_PORT=9002`, `SESSION_SIGNIN_PORT=8080` and your app's `SITE_PORT`; make the server listen on your public address with `ssl` and your certificate. Read [install.md](install.md#nginx).
- **Envoy**: [examples/envoy/envoy.yaml](../examples/envoy/envoy.yaml), with session's gRPC check at `127.0.0.1:9001` and the sign-in paths at `127.0.0.1:8080`. Read [install.md](install.md#envoy). Remove `--check-nginx` from `serve.env`.

With nginx, set `--check-grpc=` in `serve.env` in place of `--check-grpc 127.0.0.1:9001`.

## Losing the database

The database holds the sessions **and the signing rings**. If it is lost or emptied, everybody is signed out, and `serve` signs nothing and cannot start until new generations are made. Stop `serve` first ([the order](choose-installation.md#when-the-store-is-lost)):

```
systemctl stop session.service
```

Make the role and the database again (above). When `serve` or `mint` has already run on the new database (the timer starts `mint` every hour), empty it: `runuser -u postgres -- psql -d session -qc 'DROP SCHEMA atoom_store CASCADE'`. Then, both on the same UTC day:

```
systemctl start session-mint.service
systemctl start session.service
```

## A stolen disk, or a copy of it

With the AWS KMS root, a disk, a backup or a snapshot of the machine holds:

- the two AWS identities in `serve.env` and `mint.env`. The root key itself never leaves KMS;
- the database, with the sessions and the wrapped signing pairs;
- the **wrapping key**, a file in `/var/lib/session/keys`, which opens what the database seals. To keep no key on the disk, make an `ECC_NIST_P384` key agreement key under `alias/session/<site>/wrapping` (with `--installation NAME`, `alias/session/NAME/wrapping`), add `--key wrapping=awskms` to `SESSION_SERVE_FLAGS`, and give `serve`'s identity the calls of [key-rotation.md](key-rotation.md#what-the-deployment-provides).

**Until you revoke the two AWS identities, the thief can unwrap the signing pairs** in the copy, and sign as your site. A pair that was unwrapped stays usable as long as your key set publishes it, so all of these steps are needed, in this order:

1. Deactivate both identities at AWS, make new ones and put them in `serve.env` and `mint.env`.
2. Revoke **every** kid that `ring show` lists, the ones not yet active too, then mint ([key-rotation.md](key-rotation.md#a-compromise)). For each kid:

    ```
    sh -c 'set -a; . /etc/session/common.env; . /etc/session/serve.env; set +a; set -f
      exec runuser -u session -- /usr/local/bin/session ring revoke --purpose "$1" --kid "$2" $SESSION_FLAGS $SESSION_SERVE_FLAGS' \
      revoke identity-header KID
    ```

    and the same with `client-assertion`. Then `systemctl start session-mint.service`.

3. End every session. There is no command for that, so stop `serve`, drop session's tables and the wrapping key file, mint and start. This removes the rings too, and `mint` makes new pairs:

    ```
    systemctl stop session.service
    ```

    <!-- check: end-sessions -->
    ```
    runuser -u postgres -- psql -d session -qc 'DROP SCHEMA atoom_store CASCADE'
    rm -f /var/lib/session/keys/*.p8
    ```

    ```
    systemctl start session-mint.service
    systemctl start session.service
    ```

4. End the sessions at your issuer as well: the copy holds their tokens, sealed under a key the thief may have.

Apps and issuers may keep a copy of the key set for 5 minutes (`max-age`).

## PostgreSQL: the connection string and the tables

For every installation on PostgreSQL, on one machine or in a cluster.

The connection string is a libpq connection string, keyword/value or URL, in a file (`--postgres-dsn-file`, such as a mounted Secret) or in an environment variable whose **name** you give (`--postgres-dsn-env`). It is read at the start: after a password changes, restart. The libpq variables (`PGHOST`, `PGPASSFILE` and the others) fill what the string leaves out.

- Use `sslmode=verify-full` with `sslrootcert`: without an `sslmode` the client also connects without TLS.
- `pool_max_conns` in the string sets the size of the connection pool.
- `--postgres-schema` names the schema of the tables, `atoom_store` when unset (`store.postgres.schema` in the chart). **One schema for each installation.**
- The server must be a primary with `fsync` on.
- The start gives the server one minute to answer and to have its tables, and one connection 10 seconds unless the string has a `connect_timeout`.
- The start makes the tables when they are absent. `session ring`, `session data-keys rotate` and `session site erase` never make them.
- A role without the right to make them needs them made before by another role, with the SQL that atoom's `store-postgres schema --schema NAME` prints. That SQL has no grants, so add them:

    ```sql
    GRANT USAGE ON SCHEMA atoom_store TO session;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA atoom_store TO session;
    ```

- session's lines name a failure by its SQLSTATE and leave the server's text out, which may name the user, the database or the host. The server's own log has it.

Give `session mint`, `session ring`, `session data-keys rotate` and `session site erase` the same flags.

## Hardening

The units run without capabilities, with a read-only system, a system call filter and no swap (`MemorySwapMax=0`), and lock their memory (`LimitMEMLOCK=infinity`), which `serve`, `mint` and `data-keys rotate` require. Do not add `ProcSubset=pid`: the process reads `/proc` to see that no swap can take its memory. If you give the unit of `serve` a memory limit (`MemoryMax=`), `serve` sets Go's memory limit to 75 % of it at its start; a `GOMEMLIMIT` of your own wins. High CPU and slow answers with memory near that limit mean that it is too small: raise `MemoryMax=`.

## The root at a self-hosted key service

**Not production ready.** The root and the data keys stay in a key service of your own, on another machine, and this machine needs no cloud. atoom's driver for it, the program `atoom-key-service`, runs twice beside session, each time as a unit of its own, and proves who the caller is with an identity token from **a file that you provide**. How the machine gets that token, and renews it, is not solved here. Why it is not production ready:

- the token is a plain file, and whoever copies the disk has it ([below](#a-thief-of-the-disk-while-the-token-is-a-plain-file));
- the driver is tested against a stand-in of a key service, not against a real one on this shape;
- no release holds the driver's program for this shape.

It is for a new installation, or one whose sessions may be lost: the data keys lie under the root ([where the data keys lie](key-rotation.md#where-the-data-keys-lie)), and an installation that holds data [switches with an empty store](key-rotation.md#switching-an-installation).

### What the key service must do

It offers atoom's seal contract `atoom.seal.v1alpha1` over TLS, and it needs neither this machine nor this installation in order to start. It gives these rights and no others, to two callers. A scope is where the service keeps one of its keys; the names are examples for the site `app`:

| Caller | Seal purpose and scope | Rights |
| --- | --- | --- |
| the server (`session serve`) | `session-pairs/app` | `open` |
| the server | `session-data/app` | `seal`, `open` |
| the minter (`session mint`) | `session-pairs/app` | `seal` |

A rule of the service that limits addresses must also allow the driver's check at its start, `atoom.key.root.check.v1`, `<root>`. The server's driver shows its right to open the pairs with one refused call at each start.

### The files of this form

All are in [deploy/one-machine/key-service](../deploy/one-machine/key-service), beside the files [above](#the-files), which you install too.

| File | Installed as | What it is |
| --- | --- | --- |
| [session-keys.service](../deploy/one-machine/key-service/session-keys.service) | `/etc/systemd/system/` | The key driver of `serve`, as the user `session`. Its socket is `/run/session-keys/key.sock`, mode 0600 |
| [session-mint-keys.service](../deploy/one-machine/key-service/session-mint-keys.service) | `/etc/systemd/system/` | The key driver of `mint`, as the user `session-mint`, `/run/session-mint-keys/key.sock` |
| [session.service.d/key-service.conf](../deploy/one-machine/key-service/session.service.d/key-service.conf) | `/etc/systemd/system/session.service.d/`, as `zz-key-service.conf` | `--root-key socket --data-keys under-root --key-socket`, and the order after the driver |
| [session-mint.service.d/key-service.conf](../deploy/one-machine/key-service/session-mint.service.d/key-service.conf) | `/etc/systemd/system/session-mint.service.d/`, as `zz-key-service.conf` | The same for `mint`, and a new run a minute after a run that failed |
| [key-service.env](../deploy/one-machine/key-service/key-service.env) | `/etc/session/key-service/`, 0644 | The service's address, certificate name and CA, the targets, and where the two tokens are. No secret |
| [purposes-serve.json](../deploy/one-machine/key-service/purposes-serve.json), [purposes-mint.json](../deploy/one-machine/key-service/purposes-mint.json) | `/etc/session/key-service/`, 0644 | What each driver holds, the roots only: the output of `session purposes --site app --data-keys under-root --root-for serve`, and `mint` |
| `ca.pem` (yours) | `/etc/session/key-service/`, 0644 | The authority of the service's certificate |
| `token-serve`, `token-mint` (yours) | `/etc/session/key-service/`, 0400, each owned by its one user | The identity token of each caller. **Secret** |

The minter is run again after a failure because the service may be locked for hours, and the hourly timer alone would leave an hour between tries. This keeps the rule of one attempt for each ring ([decision 0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)): each run is a new run that makes one attempt and ends, and systemd is the scheduler that starts it, as the chart's `mint` job is started again by its `backoffLimit`.

### Install this form

Follow [Install](#install) first (the AWS lines of `serve.env` and `mint.env` are not needed: delete them, and keep your audit transport), with a release after 0.14.1. Then put the program `atoom-key-service` in `/usr/local/bin`, owned by root, mode 0755. session does not ship it: build it in a clone of your release, `CGO_ENABLED=0 go build -o atoom-key-service atoom.id/key/service/cmd/service`, which takes the atoom version of [go.mod](../go.mod).

**On a machine where you tried the [test root](#a-test-machine-without-aws) before**, remove its two drop-ins first. The drop-ins of this form are installed as `zz-key-service.conf`, so that their `ExecStart` wins over that of a `lab-root.conf`, but a `lab-root.conf` that stays still requires the test drivers:

```
rm -f /etc/systemd/system/session.service.d/lab-root.conf /etc/systemd/system/session-mint.service.d/lab-root.conf
systemctl daemon-reload
systemctl stop session-lab-keys.service session-lab-mint-keys.service
```

<!-- check: key-service-files -->
```
install -d -m 0755 /etc/systemd/system /etc/session/key-service
install -m 0644 deploy/one-machine/key-service/session-keys.service deploy/one-machine/key-service/session-mint-keys.service /etc/systemd/system/
install -D -m 0644 deploy/one-machine/key-service/session.service.d/key-service.conf /etc/systemd/system/session.service.d/zz-key-service.conf
install -D -m 0644 deploy/one-machine/key-service/session-mint.service.d/key-service.conf /etc/systemd/system/session-mint.service.d/zz-key-service.conf
install -m 0644 deploy/one-machine/key-service/key-service.env deploy/one-machine/key-service/purposes-serve.json deploy/one-machine/key-service/purposes-mint.json /etc/session/key-service/
```

Then, with your CA and the two tokens:

<!-- check: key-service-secrets -->
```
install -m 0644 ca.pem /etc/session/key-service/ca.pem
install -m 0400 -o session -g session token-of-the-server /etc/session/key-service/token-serve
install -m 0400 -o session-mint -g session-mint token-of-the-minter /etc/session/key-service/token-mint
systemctl daemon-reload
```

Make something wait for the clock. Which unit does it depends on what keeps the time on the machine:

```
systemctl is-active chrony.service chronyd.service systemd-timesyncd.service
systemctl list-unit-files chrony-wait.service systemd-time-wait-sync.service
```

Then enable the one that belongs to the active service; it is disabled by default:

```
systemctl enable --now chrony-wait.service              # chrony
systemctl enable --now systemd-time-wait-sync.service   # systemd-timesyncd
```

- Edit `/etc/session/key-service/key-service.env`. For another site than `app`, change the roots and scopes there and in the two purposes files (with several sites, the roots have the installation's name).
- Renew a token by writing the new one beside the old file, with the same owner and mode, and renaming it over. The drivers need no restart.
- After a change of `key-service.env` or of a purposes file, or with a new driver binary, restart both drivers: `systemctl restart session-keys.service session-mint-keys.service`. A restart of `session.service` does not restart them.
- The drivers and the mint timer wait for `time-sync.target`, which means something only when one of the units above waits for the clock. A token carries times, and a board without a clock battery starts with a wrong one. With a waiter and no reachable time server the drivers and the mint timer do not start: with `systemd-time-wait-sync.service` for as long as no server answers; `chrony-wait.service`, as Ubuntu ships it, gives up after 3 minutes, and then they start with the clock as it is.

Then [mint first](#start-mint-first): the drivers start with the units that need them.

### Check it

- `journalctl -u session-keys -u session-mint-keys`: each driver says `process hardened` and keeps running. A refused right, a wrong name or a missing file is said here, and only here: session says that the key store is not available.
- `ls -l /run/session-keys/key.sock /run/session-mint-keys/key.sock`: mode `srw-------`, each owned by its user. A socket appears only after its driver has checked its rights at the service.
- The rings. Every command that you run by hand takes the three flags of the drop-in:

    <!-- check: ring-show-key-service -->
    ```
    sh -c 'set -a; . /etc/session/common.env; . /etc/session/serve.env; set +a; set -f
      exec runuser -u session -- /usr/local/bin/session ring show $SESSION_FLAGS $SESSION_SERVE_FLAGS --root-key socket --data-keys under-root --key-socket /run/session-keys/key.sock'
    ```

- Sign in once.

### After a power cut

Nothing needs a person on this machine. The order is: the network, the clock in sync, PostgreSQL, the drivers, `mint` (30 seconds after the boot), `serve`. The key service may be back much later, for example while it waits for a person to unlock it. Nothing gives up:

| While the service is away or locked | What happens |
| --- | --- |
| Each driver | Ends with the status 75 and is started again every 10 seconds, with no limit. It has no socket |
| `session-mint.service` | A run waits 30 seconds for its driver (a release after 0.14.1), fails, and is run again a minute later |
| `session.service` | A start waits up to 2 minutes for the key store, ends, and is started again after 10 seconds |
| Your proxy | Refuses every request that needs session: nothing is let through unchecked |

When the service is back, the drivers listen within 10 seconds and `serve` answers at its next start. It can sign with the pairs that earlier runs of `mint` made, for less than a day; after a longer outage it needs one successful `mint`, which comes within a minute and a half.

### An outage while it runs

What is open in memory stays for up to 15 minutes. A sign-in that needs a key that is not in memory answers 503 at once. For 15 minutes after a start of `serve` there is none, but only after a start without the warning `a data key of a sign-in is not opened at the start`, not across a new UTC day or month, and never on a site with an anchor key ([the exceptions](key-rotation.md#when-the-key-store-is-not-available)). Within 15 minutes signed-in people get 503 too ([key-rotation.md](key-rotation.md#when-the-key-store-is-not-available)). Everything recovers by itself when the service is back, and nothing has to be restarted. The log and the counters say `key_store`. A `mint` that fails is in a restart loop, not in the state `failed`: watch the age of the last successful mint, not only failed units.

### A thief of the disk, while the token is a plain file

A disk, a backup or a snapshot of the machine holds the two tokens, the address and CA of the service, and the database. With them the thief, **for as long as a token is accepted** (and without end if what renews it is on the disk too):

- calls the service as the server from any machine that reaches it, opens the signing pairs of the copy, **signs as your site**, and reads the sessions with the tokens of your issuer in them;
- calls it as the minter, and seals pairs of their own under the root. Those count only in a store that the thief can write.

The root itself never leaves the service, and there is no wrapping key file. Nothing on this machine protects the tokens: **this is why the form is not production ready.** Full disk encryption narrows the theft of the disk to whoever can boot the machine. It does **not** protect a backup or a snapshot taken from the running machine: in those, the token files and the database are readable. After a theft:

1. Revoke both identities at the key service, and provide new tokens.
2. Revoke every kid that `ring show` lists and mint, as [for the AWS root](#a-stolen-disk-or-a-copy-of-it), with the three flags.
3. End every session: stop `serve`, `runuser -u postgres -- psql -d session -qc 'DROP SCHEMA atoom_store CASCADE'`, mint, start.
4. End the sessions at your issuer.

### What does not work in this form

A site with `--anchor-client-assertion` (a client assertion on one key that never rotates) does not work as the files are: the key service driver holds roots only, and with the anchor key on the key socket the site is not served (`the key store does not serve the purpose`). Naming the anchor key onto the software driver inside `serve` (`--key client-assertion-a=software`, with the flag `--anchor-client-assertion` in `common.env`) lets `serve` start, when `/var/lib/session/keys` holds no wrapping key from before. That makes the anchor key a file on this disk, one more thing that a thief takes. Both were tried once by hand, without a sign-in; `just test-one-machine` tests neither.

## A test machine without AWS

**For testing only.** atoom's `key/software` driver with `--lab-root` holds the root in a plain file. The units and the drop-ins are in [deploy/one-machine/lab](../deploy/one-machine/lab). session does not ship that program: install your build of it as `/usr/local/bin/atoom-key-software`, of the atoom version in [go.mod](../go.mod).

`serve` and `mint` each have a key driver of their own, **with a state directory of its own**:

| Driver | User | State directory | It holds |
| --- | --- | --- | --- |
| `session-lab-keys.service` | `session` | `/var/lib/session-lab-keys` | the root, decrypt only, and the wrapping key |
| `session-lab-mint-keys.service` | `session-mint` | `/var/lib/session-lab-mint-keys` | the root, encrypt only |

One shared directory does not work: a driver does not start on a directory that holds a key of a purpose it does not declare, so once `serve`'s driver has made its wrapping key there, the minter's driver cannot start again.

On a machine that had the [key service form](#the-root-at-a-self-hosted-key-service), remove the `zz-key-service.conf` of `session.service.d` and of `session-mint.service.d` first: they sort after `lab-root.conf` and win.

The root is made once and copied to the second directory (`app` is the site's name):

```
install -m 0644 deploy/one-machine/lab/session-lab-keys.service deploy/one-machine/lab/session-lab-mint-keys.service /etc/systemd/system/
install -D -m 0644 deploy/one-machine/lab/session.service.d/lab-root.conf /etc/systemd/system/session.service.d/lab-root.conf
install -D -m 0644 deploy/one-machine/lab/session-mint.service.d/lab-root.conf /etc/systemd/system/session-mint.service.d/lab-root.conf
install -d -m 0755 /etc/session/lab
session purposes --site app --root-for serve >/etc/session/lab/purposes-serve.json
session purposes --site app --root-for mint >/etc/session/lab/purposes-mint.json
install -d -m 0700 -o session-mint -g session-mint /var/lib/session-lab-mint-keys
install -d -m 0700 -o session -g session /var/lib/session-lab-keys
systemd-run --wait --pipe -p User=session-mint -p LimitMEMLOCK=infinity /usr/local/bin/atoom-key-software root-version \
  --state-dir /var/lib/session-lab-mint-keys --purposes /etc/session/lab/purposes-mint.json --purpose root-app
install -m 0600 -o session -g session /var/lib/session-lab-mint-keys/root-app.root /var/lib/session-lab-keys/
systemctl daemon-reload
systemctl start session-lab-keys.service session-lab-mint-keys.service
```

Then [mint first](#start-mint-first).

## What is checked

Two jobs of CI. `just test-one-machine`:

- `systemd-analyze verify` of the units and drop-ins, and an exposure score of at most 1.5 (`systemd-analyze security --offline`);
- in containers: the command blocks above that install the files (of both forms), set up PostgreSQL and empty the database after a theft, as written; peer authentication for both users; the `ExecStart` lines with the environment files; `serve` refusing to start before the first mint; `mint`, `serve`, `ring show`, `ring revoke` and `data-keys rotate`; `serve` refusing to start on an emptied database until the next mint; a browser's request through the nginx example sent to the issuer; and the two key drivers of the test machine;
- the [key service form](#the-root-at-a-self-hosted-key-service), with the built `atoom-key-service` against a stand-in of a key service (the one of `just test-key-service`), no AWS setting: the `ExecStart` lines of both drivers and both drop-ins, the sockets' mode and owner, `mint`, `serve`, `ring show`, `ring revoke` and `data-keys rotate`; then the service away (a driver that starts ends with the status 75, a `serve` that starts waits) and back.

`just test-one-machine-systemd` ([the script](../hack/one-machine-systemd.sh)) installs the files on a CI runner itself, with its systemd and its PostgreSQL, and runs the units. A NATS server, a KMS emulator, Keycloak and nginx run beside them:

- `systemd-analyze verify` and `systemd-analyze security` of the installed units;
- the command blocks above that install, start, show the rings and empty the database, and `data-keys rotate` with `systemd-run`, as written;
- in the running `serve` and key drivers: no core file, locked memory, no swap, not dumpable, no ptrace by their own user, no capability, a system call filter, a read-only root file system;
- `mint` by hand and by its timer; a mint that fails leaves the unit `failed` and a line in the journal;
- a person signs in at Keycloak through nginx, and the audit record arrives in NATS; a restart keeps the signing keys and the session;
- the key service form: the service away while the drivers, `mint` and `serve` start, then back, with systemd alone bringing everything up again.

They do **not** check:

- a real boot or a power cut: the order of the units at a boot is not run, nor a restart of `session.service` after a failure;
- a real key service, its rules or its tokens;
- AWS KMS, its key policy, or `--key wrapping=awskms`: an emulator holds the root;
- an audit writer behind NATS, or Envoy with these files;
- the units of the [test machine](#a-test-machine-without-aws) under systemd;
- the other command blocks, among them those for a lost database, the revoke after a theft and the wait for the clock.

Try the first start on a test machine before you rely on it, and look at `journalctl -u session -u session-mint` for a refusal by the sandbox.
