# 0064. PostgreSQL, and for a developer's local run a memory store, linked into the process

Status: proposed. Adds to [0006](0006-built-on-atoom.md) and [0044](0044-store-and-keys-over-a-socket.md); supersedes neither. It changes nothing about the keys or where the root may live.

## Context

The only store linked into session is DynamoDB. A deployment without AWS's database had to run a store driver as a process of its own and reach it with `--store-socket`, and a developer had to run DynamoDB Local or such a driver. atoom 0.37.0 has both a PostgreSQL store (`store/postgres`) and a memory store (`store/memory`) as Go libraries.

The [design](../design.md) said that a memory store exists for tests only and refuses to start in production mode. session has no production mode, and no setting that marks an installation as a development one.

## Decision

1. **Exactly one store.** `--dynamodb-table`, `--store-socket`, `--postgres-dsn-file`, `--postgres-dsn-env` or `--memory-store-loses-everything`. None, or two, refuses the start. The first two are unchanged.
2. **PostgreSQL** is atoom's `store/postgres` in the process. The connection string is a libpq string read from a file (`--postgres-dsn-file FILE`) or from an environment variable that is named (`--postgres-dsn-env NAME`). It is never a flag value, and no log line or error of session holds a part of it: errors keep the SQLSTATE and lose the server's and the client library's text, because these name the user, the database and the host. `--postgres-schema` names the schema, `atoom_store` when unset; installations that share a database each have their own. The start makes the tables when they are absent (a role without that right needs them made before), gives the server one minute in all to answer and to have the tables, and runs the sweeper of expired items. `session ring` and `session site erase` make no tables.
3. **The memory store** is atoom's `store/memory`, for a developer's local run of `session serve`. The other commands refuse it, because each is a process of its own and would see an empty store. The start logs a warning in capitals.
4. **It is refused wherever a real installation shows.** There is no mark of a development installation, so each mark of a real one refuses: a Lambda function, a Kubernetes pod or an ECS or Fargate task (`AWS_LAMBDA_FUNCTION_NAME`, `AWS_LAMBDA_RUNTIME_API`, `KUBERNETES_SERVICE_HOST`, `AWS_EXECUTION_ENV`, `ECS_CONTAINER_METADATA_URI`, `ECS_CONTAINER_METADATA_URI_V4`); `--source-appconfig`; an audit transport other than `--audit-stdout`; a root that is not on a KMS emulator on this machine (`--root-key awskms` with a loopback `--kms-endpoint`); and any listener that is not on the loopback. An address is a literal loopback IP: a name is not resolved, `localhost` included.
5. **With the memory store, `serve` makes the signing generations itself**, at the start and then every hour, because no `session mint` can write into its memory. A site that fails does not stop the others, as in [0039](0039-several-sites-as-tenants-of-one-installation.md). It is the minter of [0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md) as it is, with a key client of its own that may only make pairs; the serving side still only decrypts. This joins in one process what 0052 keeps in two, and only behind the refusals of point 4.

## Consequences

- session runs without AWS's database and without a store driver process. The keys are as before: the root is still on AWS KMS or on a key driver over a socket.
- A local run needs a KMS emulator on the loopback. A root over a socket is refused with the memory store: a key driver declares the root with one operation, and the one process needs both.
- A local run in a container that publishes its ports is refused, because it listens beyond the loopback. Host networking works.
- The process is hardened as before, so a developer's machine needs what [installing](../install.md) says about the memory lock.
- The binary and the image grow by the PostgreSQL client and the two drivers.
- `just test-postgres` runs the core's store tests and the conformance suite on the PostgreSQL store, and `just test-socket-drivers` runs the binary on it beside the store over a socket.

## Roads not taken

- **The connection string as a flag**, as atoom's thin main takes `--dsn`: a command line is visible in process lists and manifests.
- **Choosing PostgreSQL by the libpq variables alone** (`PGHOST` and the others): a store would be chosen by what happens to be in the environment. The variables still fill what the string leaves out.
- **A "development mode" switch** that unlocks the memory store: a second switch in a manifest is as easy to copy as the first.
