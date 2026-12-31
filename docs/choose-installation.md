# Choosing an installation

For a new operator: which parts to put together, what each combination needs, and how far it is tested. The steps are in [install.md](install.md), [lambda.md](lambda.md) and [one-machine.md](one-machine.md).

## Two choices, then a place

The two choices do not depend on each other.

**1. The store** holds the sessions and the wrapped signing pairs: the key pairs that session signs with, new ones every day, encrypted under the root key.

| | Take it when |
| --- | --- |
| DynamoDB | You run in AWS. There is no server to look after |
| PostgreSQL | You have a PostgreSQL to use, or no AWS. It must be a primary with `fsync` on ([install.md](install.md#postgresql)) |

**2. The root key** wraps the signing pairs. Who can use it can sign as your site.

| | Take it when |
| --- | --- |
| AWS KMS | Always, for production today. The key never leaves KMS. It works with either store, and from outside AWS too. There, give `serve` and `mint` separate credentials: the chart's top-level `extraEnv` goes to both, so credentials in it would give both the same identity |
| A key driver over a socket | You have a driver, a process of its own beside session, that keeps a root safely. session is tested with three drivers of atoom (the library that session's stores and keys are built on): the software key driver, which is **for development** (its root is a plain file), the key service driver, for a self-hosted key service, **not production ready**, and the OpenBao driver, for [a root in OpenBao](#the-root-in-openbao), **not production ready** |

There is a second key, the wrapping key, which protects the data in the store. It goes on KMS beside the root, or in a file ([key-rotation.md](key-rotation.md#what-the-deployment-provides)). A new installation can do without it: with `--data-keys under-root` (`keys.dataKeys` in the chart) the data is protected under the root, one key fewer to make, pay for and grant ([where the data keys lie](key-rotation.md#where-the-data-keys-lie)).

**Then the place:** Kubernetes when you have a cluster, one Linux machine with systemd when you do not, or your own computer for a trial. Lambda is there to try, not to rely on.

## The shapes

A **shape** is one way to put together a place, a store and a root key. The first table says how far each shape is tested and what it needs. The second says what it uses and where the steps are.

Every shape also needs a gateway that asks session about each request, a client at your issuer and, for real use, an audit transport with a writer behind it: without a working transport every sign-in is answered 503 ([what an installation needs](install.md#what-an-installation-needs)).

The states below: **released** means a published version that you can install. **In test** means it runs, but not yet for work you depend on. **Planned test** means the real run has not happened.

| Shape | State | You need |
| --- | --- | --- |
| Kubernetes on AWS | **Released.** Our tests run against emulators of AWS, not against AWS itself | Kubernetes 1.30, nodes without swap; a table, two keys and two roles, [which a second chart can make](install.md#on-aws-kms-and-dynamodb) |
| Kubernetes with PostgreSQL | **In test:** PostgreSQL tested in CI, KMS with emulators only | The same, with a database for the table, [which the second chart can make too](install.md#without-aws-postgresql) |
| Kubernetes with a key driver of yours | **In test, not production ready.** The sockets are tested in CI, with the software key driver | A driver that holds the root, a second one for `mint` |
| Kubernetes with a self-hosted key service | **In test, not production ready.** Tested against a stand-in; the `wrapped` and the `under-root` form each ran once, with one site and two replicas, against a real key service in a test cluster | A service that offers atoom's seal contract, and the image of atoom's driver for it |
| One machine | **In test:** PostgreSQL and the systemd units tested in CI, KMS with an emulator only | Linux with systemd 250, PostgreSQL, a network path to KMS |
| One machine with a self-hosted key service | **In test, not production ready.** Tested in CI against a stand-in, under systemd and in containers. Never run against a real service in this shape | Linux with systemd 250, PostgreSQL, a key service on another machine, an identity token from a file that you provide |
| PostgreSQL with the root in OpenBao | **In test, not production ready.** Tested in containers on one machine, against a real OpenBao without TLS; never with the chart or under systemd | PostgreSQL, an OpenBao with Transit, two key drivers, an empty installation |
| AWS Lambda | **Planned test, not production ready:** it has run in an emulator of AWS Lambda, not on AWS Lambda itself | An API Gateway, a scheduler that runs `session mint` |
| Trial in a cluster | **In test, for development only** | One node, an issuer |
| Trial on your computer | **In test, for development only** | An issuer |
| Trial with everything in it | **In test, for development only.** Tested in CI | Docker |

What each shape uses, and where to install it:

| Shape | Store and root key | Install |
| --- | --- | --- |
| Kubernetes on AWS | DynamoDB; AWS KMS | The chart, [kms-dynamodb](../examples/kubernetes/kms-dynamodb/values.yaml) |
| Kubernetes with PostgreSQL | PostgreSQL; AWS KMS | The chart, [kms-postgres](../examples/kubernetes/kms-postgres/values.yaml) |
| Kubernetes with a key driver of yours | Either store, or a store driver over a socket; a root over a socket | The chart, [sidecars](install.md#kubernetes-with-the-chart) |
| Kubernetes with a self-hosted key service | Either store; the root at the service | The chart, [key-service](../examples/kubernetes/README.md#a-key-service) |
| One machine | PostgreSQL; AWS KMS | [one-machine.md](one-machine.md) |
| One machine with a self-hosted key service | PostgreSQL; the root at the service | [one-machine.md](one-machine.md#the-root-at-a-self-hosted-key-service) |
| PostgreSQL with the root in OpenBao | PostgreSQL; the root in OpenBao, `--data-keys under-root` | [The root in OpenBao](#the-root-in-openbao) |
| AWS Lambda | DynamoDB; AWS KMS | [lambda.md](lambda.md) |
| Trial in a cluster | One PostgreSQL pod; a root in a file | The chart, [trial](../examples/kubernetes/README.md#the-trial) |
| Trial on your computer | Memory; a root in a file | [`session serve`](install.md#a-developers-local-run) |
| Trial with everything in it | DynamoDB Local; an emulator of KMS | [examples/stack](../examples/stack/README.md) |

What the state rests on:

- **No test here runs against AWS.** CI uses DynamoDB Local and emulators of KMS. They check no signature, role or key policy, so try your roles and key policies in a test installation first.
- **CI installs the chart in a cluster of one node**, on a PostgreSQL cluster and on DynamoDB Local that the second chart, `session-infra`, asked for. The root is the software key driver there. AWS roles, keys and policies are checked as documents only.
- **`just test-shapes` does not gate a merge.** CI runs it for a pull request that changes what it tests, and once a week. It installs the three chart examples, signs a person in at Keycloak, upgrades from the last release, empties the store and uninstalls. On top of the examples' values it sets the endpoints and credentials of the emulators (DynamoDB Local and session's own KMS emulator), the certificate authority of its issuer, the audit records on stdout, and the images of the tests.
- The audit transport is yours to try as well: NATS is tested in CI, SQS is not, and no example is tested with either.

## When the store is lost

The store has no backup to restore, and needs none. **Do not restore an old copy:** it brings back sessions that were signed out and signing pairs that were revoked. The way back is an empty store:

- everybody signs in again;
- `session mint` makes new signing pairs. The issuer and your apps follow them by themselves when they read `/_session/jwks`. Keycloak reads it again when it meets a new key, but not within 10 seconds of the last time: a sign-in before that is refused (502), and works after it;
- pseudonyms in audit records are new from then on.

The root and the wrapping key are not in the store, and stay as they are. Without the root no pair can be opened, and without the wrapping key no session: then empty the store too.

**Do it in this order, also when session seems to work again by itself:**

1. Stop every `serve` (and Lambda authorizer).
2. Make the store empty, again if `serve` or `mint` has already run on the new one.
3. Run `session mint` once.
4. Start `serve`, on the same UTC day.

A `serve` that keeps running when its store is replaced signs people in again after the next `mint`. But the next process that starts, at an upgrade or when a node goes, refuses with `no data key is made for a ring that is in use`. The log then also names a run of `session ring show` with `--entries unproven`: that is for other cases. After a lost store, follow the four steps.

| Shape | Stop and start | An empty store |
| --- | --- | --- |
| Kubernetes | `replicaCount: 0` in the values and back, or `kubectl scale`; `mint` with `kubectl create job --from=cronjob/session-mint mint-now` | DynamoDB: delete the table and make it again, with the expiry on `ttl`; a table of `session-infra` has [deletion protection](install.md#what-stays-after-an-uninstall). PostgreSQL: `DROP SCHEMA atoom_store CASCADE` on the primary; `mint` makes the tables |
| One machine | [Losing the database](one-machine.md#losing-the-database) | the same page |
| AWS Lambda | Reserved concurrency 0 on both functions and back; `mint` where you run it | As DynamoDB above. Not tested |
| Trial in a cluster | As Kubernetes | Delete the `postgres` pod |
| Trial on your computer | Start it again: the memory store is lost at every stop, and it needs no `mint` | |

`just test-shapes` takes the four steps for the three chart examples and signs a person in again. `just test-one-machine`, a job of CI, stops `serve`, empties the database and deletes the wrapping key (AWS KMS form): `serve` then does not start, and after `mint` it does. It signs nobody in. `just test-one-machine-systemd` signs a person in under systemd, but does not sign in again after an emptied database in that form.

## The root in OpenBao

**Not production ready.** An installation needs no AWS and one kind of key when its data keys lie under the root (`--data-keys under-root`, [where the data keys lie](key-rotation.md#where-the-data-keys-lie)) and the root is in the Transit engine of an OpenBao. atoom's OpenBao key driver (`atoom-key-openbao`, at the atoom version that session is built with) runs beside session and offers it the root over `--key-socket`. The driver's README, in atoom's module `key/openbao`, has its flags and its sign-in.

**What is tested**, by `just test-openbao-root` (a CI job that gates no merge): the built binary on PostgreSQL over OpenBao 2.7.4 and the driver 0.43.0, everything in containers on one machine. `mint`, `serve`, a sign-in at a test issuer that checks the client assertion against `/_session/jwks`, a check with its identity header, a restart, `data-keys rotate`, `ring show`, OpenBao stopped and started again, and the two policies below, which the test takes from this page. Two installations on one OpenBao: each mints and serves once, and the second one is refused the first one's data.

**What is not tested:** TLS to OpenBao, a sign-in of the driver with a JWT (`--jwt-file`), a token that is renewed or replaced, a cluster of OpenBao and its failover, a rotation of a Transit key, a restart of the key driver, a start while OpenBao is sealed, `serve` giving up after two minutes, `ring revoke`, the chart, systemd, a real identity provider, several sites, an OpenBao that stays away until the keys in memory expire, and load.

The flags of every process of the installation, beside the store and the site:

```sh
--installation NAME --root-installation ENV/VENDOR-session-CUSTOMER --root-key socket --data-keys under-root --key-socket PATH
```

**Two key drivers, each with a socket, a token and a declaration of its own:** one for `session mint` and one for `session serve`, `ring` and `data-keys rotate`. `session purposes --installation NAME --site SITE --data-keys under-root --root-for mint` (or `serve`) writes the declaration that the driver's `--purposes` takes.

**Two Transit keys for each installation**, made by the operator under the driver's default names, of the type `aes256-gcm96`: `atoom-root-NAME` wraps the signing pairs and `atoom-data-root-NAME` the data keys. The driver never makes a key.

```sh
bao secrets enable transit
bao write -f transit/keys/atoom-root-NAME      type=aes256-gcm96
bao write -f transit/keys/atoom-data-root-NAME type=aes256-gcm96
```

The policy of the **server**:

```hcl
path "transit/keys/atoom-root-NAME"                   { capabilities = ["read"] }
path "transit/decrypt/atoom-root-NAME"                { capabilities = ["update"] }
path "transit/keys/atoom-data-root-NAME"              { capabilities = ["read"] }
path "transit/datakey/plaintext/atoom-data-root-NAME" { capabilities = ["update"] }
path "transit/decrypt/atoom-data-root-NAME"           { capabilities = ["update"] }
```

The policy of the **minter**:

```hcl
path "transit/keys/atoom-root-NAME"    { capabilities = ["read"] }
path "transit/encrypt/atoom-root-NAME" { capabilities = ["update"] }
```

Give each token its own policy and nothing else, not the `default` policy, and never `create` on `transit/encrypt/*`: with it, OpenBao makes a missing key when somebody encrypts under its name.

**The driver's token ends, and the driver does not renew it.**

- With `--token-file` the driver reads the file at each request and does nothing else with the token. With these policies, and without the `default` policy, the token cannot renew itself either: something outside (an OpenBao agent, a job) has to put a new token into the file before the old one ends. After that, every call is refused.
- With `--jwt-file` and `--role` the driver logs in itself: again after two thirds of the lease, and at the next call after OpenBao has refused one with 403. It reads the JWT file at each login, and never renews a token.

The test uses `--token-file` with tokens of one hour that nothing replaces. `--jwt-file` is not tested.

**Who keeps what apart:**

- **The server from minting, the minter from reading:** the OpenBao policies. Each driver and session refuse the other process's work too, from the declaration, but that guards against a mistake and not against whoever holds the token.
- **One installation from another:** its own two keys and the policies that name them. The context of each blob (the installation of `--root-installation`, the site, the purpose) is bound as `associated_data`, so a blob does not open under another name. But the caller chooses it and **these policies do not look at it**: two installations that share a key are not kept apart. Do not share one key between the pairs and the data keys either: a minter could then write a data key that it knows.

**The minter's driver sees each new signing pair.** Transit makes no pair that it hands out wrapped, so the driver makes the pair in its own process and encrypts the private key with `encrypt`; `session mint` itself never sees it. AWS KMS makes the pair inside KMS.

**While OpenBao is away,** keys in memory go on for up to 15 minutes. A start of `serve` opens the signing pairs and the data keys that a sign-in uses, so for 15 minutes after a start a sign-in works too ([0079](decisions/0079-a-start-opens-the-data-keys-of-a-sign-in.md)). That holds only after a start without the warning `a data key of a sign-in is not opened at the start`, not across a new UTC day or month, and never on a site with an anchor key ([the exceptions](key-rotation.md#when-the-key-store-is-not-available)). A key that is not in memory is a 503. `mint` fails when it has a pair to make; a `serve` that starts tries again for two minutes and serves nothing until it has its keys ([0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)). The key driver itself does not start while OpenBao is sealed or unreachable: what runs it must start it again. OpenBao's storage holds the only copy of the Transit keys, which it does not give out, so back it up: without them the store can only be emptied.

## Not supported yet

- **OpenBao as the only key store with wrapped data keys (the default mode).** It has no operation for the wrapping key, which is a key agreement (ECDH on P-384). With the data keys under the root there is no wrapping key: see [the root in OpenBao](#the-root-in-openbao).
- **One machine without a cloud KMS, safe for production.** On such a machine something that opens the root is a plain file today: the root itself, or the token or identity token for OpenBao or a self-hosted key service ([one-machine.md](one-machine.md#choose-the-root-first)).
- **A self-hosted key service, safe for production.** atoom's driver for one is tested with session against a stand-in; how it ran against a real service is in the table above (Kubernetes with a self-hosted key service). Whether a service keeps its keys in hardware is the service's matter, and nothing here tests it.
