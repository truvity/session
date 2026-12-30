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
| A key driver over a socket | You have a driver, a process of its own beside session, that keeps a root safely. session is tested with two drivers of atoom (the library that session's stores and keys are built on): the software key driver, which is **for development** (its root is a plain file), and the key service driver, for a self-hosted key service, **not production ready** |

There is a second key, the wrapping key, which protects the data in the store. It goes on KMS beside the root, or in a file ([key-rotation.md](key-rotation.md#what-the-deployment-provides)). A new installation can do without it: with `--data-keys under-root` (`keys.dataKeys` in the chart) the data is protected under the root, one key fewer to make, pay for and grant ([where the data keys lie](key-rotation.md#where-the-data-keys-lie)).

**Then the place:** Kubernetes when you have a cluster, one Linux machine with systemd when you do not, or your own computer for a trial. Lambda is there to try, not to rely on.

## The shapes

A **shape** is one way to put together a place, a store and a root key. The first table says how far each shape is tested and what it needs. The second says what it uses and where the steps are.

Every shape also needs a gateway that asks session about each request, a client at your issuer and, for real use, an audit transport with a writer behind it: without a working transport every sign-in is answered 503 ([what an installation needs](install.md#what-an-installation-needs)).

| Shape | State | You need |
| --- | --- | --- |
| Kubernetes on AWS | **Tested with emulators only** | Kubernetes 1.30, nodes without swap; a table, two keys and two roles, [which a second chart can make](install.md#on-aws-kms-and-dynamodb) |
| Kubernetes with PostgreSQL | **PostgreSQL tested in CI, KMS with emulators only** | The same, with a database for the table, [which the second chart can make too](install.md#without-aws-postgresql) |
| Kubernetes with a key driver of yours | **Not production ready.** The sockets are tested in CI, with the software key driver | A driver that holds the root, a second one for `mint` |
| Kubernetes with a self-hosted key service | **Not production ready.** Tested against a stand-in; the `wrapped` and the `under-root` form each ran once, with one site and two replicas, against a real key service in a test cluster | A service that offers atoom's seal contract, and the image of atoom's driver for it |
| One machine | **PostgreSQL and the systemd units tested in CI, KMS with an emulator only** | Linux with systemd 250, PostgreSQL, a network path to KMS |
| One machine with a self-hosted key service | **Not production ready.** Tested in CI against a stand-in, under systemd and in containers. Never run against a real service in this shape | Linux with systemd 250, PostgreSQL, a key service on another machine, an identity token from a file that you provide |
| AWS Lambda | **Not production ready.** Tested with emulators only, never run on AWS Lambda | An API Gateway, a scheduler that runs `session mint` |
| Trial in a cluster | **For development only** | One node, an issuer |
| Trial on your computer | **For development only** | An issuer |
| Trial with everything in it | **For development only**, tested in CI | Docker |

What each shape uses, and where to install it:

| Shape | Store and root key | Install |
| --- | --- | --- |
| Kubernetes on AWS | DynamoDB; AWS KMS | The chart, [kms-dynamodb](../examples/kubernetes/kms-dynamodb/values.yaml) |
| Kubernetes with PostgreSQL | PostgreSQL; AWS KMS | The chart, [kms-postgres](../examples/kubernetes/kms-postgres/values.yaml) |
| Kubernetes with a key driver of yours | Either store, or a store driver over a socket; a root over a socket | The chart, [sidecars](install.md#kubernetes-with-the-chart) |
| Kubernetes with a self-hosted key service | Either store; the root at the service | The chart, [key-service](../examples/kubernetes/README.md#a-key-service) |
| One machine | PostgreSQL; AWS KMS | [one-machine.md](one-machine.md) |
| One machine with a self-hosted key service | PostgreSQL; the root at the service | [one-machine.md](one-machine.md#the-root-at-a-self-hosted-key-service) |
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
- `session mint` makes new signing pairs. The issuer and your apps follow them by themselves when they read `/_session/jwks`. Keycloak reads it again when it meets a new key, but not within 10 seconds of the last time: a sign-in just after the start can be refused once, and works a moment later;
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

## Not supported yet

- **OpenBao as the only key store.** It has no operation for the wrapping key, which is a key agreement (ECDH on P-384).
- **One machine without a cloud KMS, safe for production.** On such a machine something that opens the root is a plain file today: the root itself, or the identity token for a self-hosted key service ([one-machine.md](one-machine.md#choose-the-root-first)).
- **A self-hosted key service, safe for production.** atoom's driver for one is tested with session against a stand-in; how it ran against a real service is in the table above (Kubernetes with a self-hosted key service). Whether a service keeps its keys in hardware is the service's matter, and nothing here tests it.
