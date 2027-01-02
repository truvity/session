# Choosing an installation

For a new operator: which parts to put together, what each combination needs, and how far it is tested.

**Most people: Kubernetes, with DynamoDB and AWS KMS.** Follow [Install session on Kubernetes](install.md). Without Kubernetes, take [one machine](one-machine.md), with PostgreSQL and AWS KMS. It is **in test**, not yet for work you depend on.

Four words used here (more in [the words of the install page](install.md#the-words-of-this-page)):

- **Shape:** one way to put together a place, a store and a root key.
- **Root key:** the key that wraps (encrypts) the keys that session signs with.
- **Wrapping key:** a second key, which protects the data in the store.
- **Driver:** a program of its own beside session that does one job for it, such as holding the root.

The other steps are in [session on AWS Lambda](lambda.md) and [One machine, no cluster](one-machine.md).

## Two choices, then a place

The two choices do not depend on each other.

**1. The store** holds the sessions and the wrapped signing pairs: the key pairs that session signs with, new ones every day, encrypted under the root key.

| | Take it when |
| --- | --- |
| DynamoDB | You run in AWS. There is no server to look after |
| PostgreSQL | You have a PostgreSQL to use, or no AWS. It must be a primary with `fsync` on ([PostgreSQL on the install page](install.md#postgresql)) |

**2. The root key** wraps the signing pairs. Who can use it can sign as your site.

| | Take it when |
| --- | --- |
| AWS KMS | Always, for production today. The key never leaves KMS. It works with either store, and from outside AWS too. There, give `serve` and `mint` separate credentials: the chart's top-level `extraEnv` goes to both, so credentials in it would give both the same identity |
| A key driver over a socket | You have a driver that keeps a root safely. session is tested with [three drivers](#the-three-key-drivers), and none is ready for production |

<a id="the-three-key-drivers"></a>The three drivers are from atoom, the library that session's stores and keys are built on:

- the software key driver, **for development**: its root is a plain file;
- the key service driver, for a self-hosted key service (a service of your own that keeps the root), **not production ready**;
- the OpenBao driver, for [a root in OpenBao](#the-root-in-openbao), **not production ready**.

There is a second key, the wrapping key. It goes on KMS beside the root, or in a file ([what the deployment provides](key-rotation.md#what-the-deployment-provides)). A new installation can do without it. With `--data-keys under-root` (`keys.dataKeys` in the chart) the root protects the data too: one key fewer to make, pay for and grant ([where the data keys lie](key-rotation.md#where-the-data-keys-lie)).

**Then the place:** Kubernetes when you have a cluster, one Linux machine with systemd when you do not, or your own computer for a trial. Lambda is there to try, not to rely on.

## The shapes

The first table says how far each shape is tested and what it needs. The second says what it uses and where the steps are.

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
| One machine | PostgreSQL; AWS KMS | [One machine, no cluster](one-machine.md) |
| One machine with a self-hosted key service | PostgreSQL; the root at the service | [The root at a key service](one-machine.md#the-root-at-a-self-hosted-key-service) |
| PostgreSQL with the root in OpenBao | PostgreSQL; the root in OpenBao, `--data-keys under-root` | [The root in OpenBao](#the-root-in-openbao) |
| AWS Lambda | DynamoDB; AWS KMS | [session on AWS Lambda](lambda.md) |
| Trial in a cluster | One PostgreSQL pod; a root in a file | The chart, [trial](../examples/kubernetes/README.md#the-trial) |
| Trial on your computer | Memory; a root in a file | [`session serve`](install.md#a-developers-local-run) |
| Trial with everything in it | DynamoDB Local; an emulator of KMS | [examples/stack](../examples/stack/README.md) |

What the state rests on:

- **No test here runs against AWS.** CI uses DynamoDB Local and emulators of KMS. They check no signature, role or key policy, so try your roles and key policies in a test installation first.
- **CI installs the chart in a cluster of one node**, on a PostgreSQL cluster and on DynamoDB Local that the second chart, `session-infra`, asked for. The root is the software key driver there. AWS roles, keys and policies are checked as documents only.
- **`just test-shapes` does not gate a merge.** CI runs it for a pull request that changes what it tests, and once a week. It installs the three chart examples, signs a person in at Keycloak, upgrades from the last release, empties the store and uninstalls. It changes some of the examples' values: the endpoints and credentials of the emulators (DynamoDB Local and session's own KMS emulator), the certificate authority of its issuer, audit records on stdout, and the images of the tests.
- The audit transport is yours to try as well: NATS is tested in CI, SQS is not, and no example is tested with either.

## When the store is lost

The store needs no backup, and an old copy must not be restored: stop every server, start on an empty store after one `session mint`, and everybody signs in again. The steps for each shape, and what is tested: [Back up session, and come back after a loss](how-to/backup-and-restore.md#after-a-lost-store).

## The root in OpenBao

**Not production ready.** With the root in the Transit engine of an OpenBao, an installation needs no AWS. It needs one kind of key, because its data keys lie under the root (`--data-keys under-root`, [where the data keys lie](key-rotation.md#where-the-data-keys-lie)). atoom's OpenBao key driver (`atoom-key-openbao`, at the atoom version that session is built with) runs beside session and offers it the root over `--key-socket`. The driver's README, in atoom's module `key/openbao`, has its flags and its sign-in.

**What is tested**, by `just test-openbao-root` (a CI job that gates no merge): the built binary on PostgreSQL over OpenBao 2.7.4 and the driver 0.46.0, everything in containers on one machine. `mint`, `serve`, a sign-in at a test issuer that checks the client assertion against `/_session/jwks`, a check with its identity header, a restart, `data-keys rotate`, `ring show`, OpenBao stopped and started again, and the two policies below, which the test takes from this page. Two installations on one OpenBao: each mints and serves once, and the second one is refused the first one's data.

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

**While OpenBao is away,** keys in memory go on for up to 15 minutes. A start of `serve` opens the signing pairs and the data keys that a sign-in uses, so for 15 minutes after a start a sign-in works too. That holds only after a start without the warning `a data key of a sign-in is not opened at the start`, not across a new UTC day or month, and never on a site with an anchor key, a fixed key for the issuer ([the exceptions](key-rotation.md#when-the-key-store-is-not-available)). A key that is not in memory is a 503. `mint` fails when it has a pair to make; a `serve` that starts tries again for two minutes and serves nothing until it has its keys. The key driver itself does not start while OpenBao is sealed or unreachable: what runs it must start it again. OpenBao's storage holds the only copy of the Transit keys, which it does not give out, so back it up: without them the store can only be emptied.

## Not supported yet

- **OpenBao as the only key store with wrapped data keys (the default mode).** It has no operation for the wrapping key, which is a key agreement (ECDH on P-384). With the data keys under the root there is no wrapping key: see [the root in OpenBao](#the-root-in-openbao).
- **One machine without a cloud KMS, safe for production.** On such a machine something that opens the root is a plain file today: the root itself, or the token or identity token for OpenBao or a self-hosted key service ([choose the root first](one-machine.md#choose-the-root-first)).
- **A self-hosted key service, safe for production.** atoom's driver for one is tested with session against a stand-in; how it ran against a real service is in the table above (Kubernetes with a self-hosted key service). Whether a service keeps its keys in hardware is the service's matter, and nothing here tests it.
