# One machine, no cluster

For operators: session as a systemd service on one Linux machine, with PostgreSQL on the same machine and nginx or Envoy in front. The files are in [deploy/one-machine](../deploy/one-machine). What every installation needs, whatever its shape, is in [install.md](install.md).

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
| Lab root over a key socket | `--root-key socket --key-socket PATH` | **no, test machines only** | atoom's `key/software` driver with `--lab-root`: the root is a plain file, as easy to copy as any other |
| A root sealed on disk and opened at start by a key service | none | **planned, not available** | It is not built and has no date |

**There is no production choice for a machine without a cloud today.** Do not run the lab root in production: whoever copies the disk, a backup or a snapshot of the machine can sign identity headers and client assertions as your site. The planned sealed root has a limit to know in advance: a key service on the same machine with a software key would not protect against theft of the whole disk.

The rest of this guide is the AWS KMS root. The [test machine](#a-test-machine-without-aws) is at the end.

## What you need

- A Linux machine with systemd and PostgreSQL. The unit files are written for systemd 250 or newer.
- **A build of session from source.** PostgreSQL inside the process is not in a release yet (`--postgres-dsn-file`, [CHANGELOG](../CHANGELOG.md) "Unreleased"), so the images up to 0.9.0 do not have it:

  ```
  CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=0.9.0-dev" -o session ./cmd/session
  ```

  Install it as `/usr/local/bin/session`, owned by root, mode 0755.
- An issuer with a confidential client for session, `private_key_jwt`, PKCE S256 and pushed authorization requests ([install.md](install.md#register-the-client-at-the-issuer)). An issuer without pushed authorization requests needs `client.par: unavailable` in the site file.
- In AWS KMS, the root under `alias/session/<site>/root`, and two identities: one that may only make pairs under it (`mint`), one that may only open them (`serve`). The key spec, the calls and the encryption context are in [key-rotation.md](key-rotation.md#what-the-deployment-provides).
- A TLS certificate for the site, and a place for the audit records.

## The files

| File | Installed as | What it is |
| --- | --- | --- |
| [systemd/session.service](../deploy/one-machine/systemd/session.service) | `/etc/systemd/system/` | `session serve` as the user `session` |
| [systemd/session-mint.service](../deploy/one-machine/systemd/session-mint.service), [.timer](../deploy/one-machine/systemd/session-mint.timer) | `/etc/systemd/system/` | `session mint` as the user `session-mint`, at boot and every hour |
| [sysusers.conf](../deploy/one-machine/sysusers.conf) | `/etc/sysusers.d/session.conf` | The two users |
| [etc/session/common.env](../deploy/one-machine/etc/session/common.env) | `/etc/session/`, 0644 | The flags both commands share. No secret |
| [etc/session/serve.env](../deploy/one-machine/etc/session/serve.env), [mint.env](../deploy/one-machine/etc/session/mint.env) | `/etc/session/`, 0600 root | The listeners and audit flags of `serve`, and each command's own AWS identity |
| [etc/session/postgres.dsn](../deploy/one-machine/etc/session/postgres.dsn) | `/etc/session/`, 0644 | The connection string: the UNIX socket, no password |
| [etc/session/site/site.jws](../deploy/one-machine/etc/session/site/site.jws) | `/etc/session/site/`, 0644 | The site file (plain YAML; every key of it is in [examples/site.yaml](../examples/site.yaml)) |
| `/var/lib/session/keys` | made by systemd, 0700 `session` | The software key driver of `serve`: the wrapping key |

`session mint` opens no key file, so it has no state directory.

## Install

All commands run as root, from the root of this repository.

The users and the units:

```
install -m 0644 deploy/one-machine/sysusers.conf /etc/sysusers.d/session.conf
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
cat deploy/one-machine/postgresql/pg_hba.conf "$hba" >/tmp/pg_hba.new
cat /tmp/pg_hba.new >"$hba"
rm /tmp/pg_hba.new
runuser -u postgres -- psql -qc 'select pg_reload_conf()'
```

`session` makes its tables at the first start. Leave `fsync` on.

Then edit:

- `/etc/session/site/site.jws`: your site, host and issuer. Check it with `session check --site /etc/session/site/site.jws`.
- `/etc/session/common.env`: `--root-installation`, exactly as your KMS key policy pins it.
- `/etc/session/serve.env` and `mint.env`: the region and the two identities, and in `serve.env` your audit transport.

## Start: mint first

```
systemctl start session-mint.service && journalctl -u session-mint.service -n 20
systemctl enable --now session-mint.timer session.service
curl -f http://127.0.0.1:9090/healthz
```

The first mint of an installation is a custody step ([key-rotation.md](key-rotation.md#moving-a-running-site-off-the-slots)). It prints a `minted` line for each ring. `serve` does not start before it has run, and says so. It also does not start while the issuer or the database does not answer; systemd tries again every 10 seconds.

Watch the age of the last successful mint: a minter that fails for a day leaves `serve` with nothing to sign with.

To see the rings, run `session ring show` as `serve` runs:

```
sh -c 'set -a; . /etc/session/common.env; . /etc/session/serve.env; set +a; set -f
  exec runuser -u session -- /usr/local/bin/session ring show $SESSION_FLAGS $SESSION_SERVE_FLAGS'
```

## In front: nginx or Envoy

session is not a reverse proxy. The proxy ends TLS, sends `/_session/` to session, asks it before every other request, and only then calls your app. Keep the listeners of session and of the app on the loopback. Every local user of the machine can reach the loopback, so give no account on it to anyone who must not reach the app unchecked.

- **nginx**: copy [examples/nginx/nginx.conf](../examples/nginx/nginx.conf) whole. Fill in `SESSION_CHECK_PORT=9002`, `SESSION_SIGNIN_PORT=8080` and your app's `SITE_PORT`; make the server listen on your public address with `ssl` and your certificate. Read [install.md](install.md#nginx).
- **Envoy**: [examples/envoy/envoy.yaml](../examples/envoy/envoy.yaml), with session's gRPC check at `127.0.0.1:9001` and the sign-in paths at `127.0.0.1:8080`. Read [install.md](install.md#envoy). Remove `--check-nginx` from `serve.env`.

With nginx, set `--check-grpc=` in `serve.env` in place of `--check-grpc 127.0.0.1:9001`.

## What stays on the disk

With the AWS KMS root, a copy of the disk holds:

- the two AWS identities in `serve.env` and `mint.env`. Revoke them at AWS if the machine or a copy is lost. The root key itself never leaves KMS;
- the **wrapping key**, a file in `/var/lib/session/keys`, and the database it protects. To keep no key on the disk, make an `ECC_NIST_P384` key agreement key under `alias/session/<site>/wrapping`, add `--key wrapping=awskms` to `SESSION_SERVE_FLAGS`, and give `serve`'s identity the calls of [key-rotation.md](key-rotation.md#what-the-deployment-provides).

The database holds sessions, which are short-lived. Losing it or the wrapping key signs everybody out.

## Hardening

The units run without capabilities, with a read-only system, a system call filter and no swap (`MemorySwapMax=0`), and lock their memory (`LimitMEMLOCK=infinity`), which `serve` and `mint` require. Do not add `ProcSubset=pid`: the process reads `/proc` to see that no swap can take its memory.

## A test machine without AWS

**For testing only.** atoom's `key/software` driver with `--lab-root` holds the root in a plain file. The units and the drop-ins are in [deploy/one-machine/lab](../deploy/one-machine/lab). session does not ship that program: install your build of it as `/usr/local/bin/atoom-key-software`, of the atoom version in [go.mod](../go.mod).

`serve` and `mint` each have a key driver of their own, **with a state directory of its own**:

| Driver | User | State directory | It holds |
| --- | --- | --- | --- |
| `session-lab-keys.service` | `session` | `/var/lib/session-lab-keys` | the root, decrypt only, and the wrapping key |
| `session-lab-mint-keys.service` | `session-mint` | `/var/lib/session-lab-mint-keys` | the root, encrypt only |

One shared directory does not work: a driver does not start on a directory that holds a key of a purpose it does not declare, so once `serve`'s driver has made its wrapping key there, the minter's driver cannot start again.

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

`just test-one-machine`, a job of CI:

- `systemd-analyze verify` of the units and drop-ins, and an exposure score of at most 1.5 (`systemd-analyze security --offline`);
- in containers: the two marked command blocks above, as written; peer authentication for both users; the `ExecStart` lines with the environment files; `serve` refusing to start before the first mint; `mint`, `serve` and `ring show`; a browser's request through the nginx example sent to the issuer; and the two key drivers of the test machine.

It does **not** check:

- the units running under systemd: no sandbox setting of them has been applied to a running session by CI;
- AWS KMS, its key policy, or `--key wrapping=awskms`: an emulator holds the root;
- a sign-in against a real issuer (`just test-conformance` does that, not with these files), an audit writer, or Envoy with these files;
- the command blocks that are not marked, `systemd-sysusers` and `systemd-run` among them.

Try the first start on a test machine before you rely on it, and look at `journalctl -u session -u session-mint` for a refusal by the sandbox.
