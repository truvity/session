# 0069. A second chart for what session needs around it

Status: proposed
Date: 2026-12-30

Adds to [0067](0067-goreleaser-ko-and-a-chart.md), whose chart makes no store, no key and no role. That stays. Uses the store of [0064](0064-postgresql-and-a-memory-store-in-the-process.md) and the root key and the split of the two workloads of [0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md).

## Context

The chart `session` takes the **name** of a table, of a Secret and of a key. Somebody has to make them first, and until now that meant a separate infrastructure program. Kubernetes has operators that make the same things from objects in the cluster: ACK (AWS Controllers for Kubernetes) for DynamoDB, IAM, EKS and KMS, and CloudNativePG for PostgreSQL.

## Decision

`charts/session-infra` makes them. The two charts do not depend on each other: session-infra's notes print the values to give to `session`.

| Subject | Choice |
| --- | --- |
| What is made | `store.type: dynamodb`, `postgres` or `none`, and for AWS three switches: the table (`store.dynamodb.create`), the roles (`aws.roles.create`), the keys (`aws.keys.create`). All are off by default, every subset is an installation, and an install that would make nothing is refused |
| The table | An ACK `Table`: `pk` and `sk`, both binary, pay per request, the expiry on `ttl`, no index (the layout of atoom's `store/dynamodb`); deletion protection on by default |
| PostgreSQL | A CloudNativePG `Cluster` of **three** instances with its own database and owner. session reads the connection string from the operator's Secret `<cluster>-app`, key `uri` |
| A write to PostgreSQL | Is answered when one replica has it too, and only a replica that has every such write takes over (`synchronous`: `any 1`, `dataDurability: required`, `failoverQuorum`). A sign-out that is lost in a failover would bring a signed-out session back. With two instances a lost one stops all writes; with three it stops nothing |
| The roles | Two IAM `Role`s and two `PodIdentityAssociation`s, for the server and for the minter. The rights are the calls of the code (below) |
| The keys | An ACK `Key` for the root (symmetric, yearly rotation on), one for the wrapping key (P-384, key agreement), and the aliases that session looks for. The wrapping key is in a file and a block of values of its own, because a later release is expected to need the root alone |
| Keys and a table made elsewhere | Named by ARN or by name; keys by alias too. Several installations may share a pair of keys |
| `helm uninstall` | Leaves the table, the keys, their aliases and the PostgreSQL cluster: Helm's `resource-policy: keep` on each, and ACK's `deletion-policy: retain`, so that deleting the object by hand leaves the AWS resource. The roles and associations go |
| Argo CD | Prunes none of those objects: it reads Helm's `keep` as `Delete=false` alone, so each also carries `Prune=false,Delete=false`. Without it a changed `store.type`, cluster name or release name would delete PostgreSQL with its volumes. An ACK object that is gone all the same leaves its AWS resource, which ACK then takes back only by adoption |
| Backups | None, for either store: a store that is lost means that everybody signs in again and `session mint` makes new pairs |

### The rights of the two roles

| | Server | Minter |
| --- | --- | --- |
| The table | `GetItem`, `BatchGetItem`, `Query`, `PutItem`, `DeleteItem`, `ConditionCheckItem` | `GetItem`, `BatchGetItem`, `PutItem` |
| The root | `Decrypt` with the installation's encryption context; `DescribeKey` | `GenerateDataKeyPairWithoutPlaintext` with the same context; `DescribeKey` |
| The wrapping key | `DescribeKey`, `GetPublicKey`, `DeriveSharedSecret` | nothing |
| The audit queue, if there is one | `SendMessage` | nothing |

- The condition pins `domain`, `installation` (`keys.rootInstallation`, character for character) and `purpose`, and allows no field but the five that session sends. It is what separates two installations on one root.
- KMS has no encryption context for `DescribeKey`, `GetPublicKey` and `DeriveSharedSecret`. **A shared wrapping key is therefore not separated between installations by these policies.**
- An IAM statement cannot name an alias as its resource. A key given by its alias, and a key made here, whose id is not known when the chart renders, become "the keys of this account and region that carry this alias" (`kms:ResourceAliases`). Whoever may move the alias then moves the right with it. A key given by its ARN has no such door.
- Each role can be taken only by its ServiceAccount, in its namespace, of its EKS cluster.

## Consequences

- **Whoever controls ACK controls AWS through it.** Anyone who may write ACK objects in the cluster can change who may use the root. An operator who does not want that makes the roles and the keys with another program and lets this chart make the table alone, or nothing in AWS.
- PostgreSQL holds the store and no key: an installation without AWS still needs a root key, from a key driver over a socket.
- The versions of the operators are the ones whose schemas are in `charts/testdata/crds`. ACK's objects are `v1alpha1`.
- CI proves the PostgreSQL shape in a cluster, and that ACK makes the table and session runs on it, with DynamoDB Local in the place of AWS. DynamoDB Local lacks calls that ACK makes after that, so the expiry on `ttl` and the adoption of a table are not proven. The roles, the keys and the policies are checked as documents only: no test here runs against AWS.

## Roads not taken

| Road | Why not |
| --- | --- |
| Put all of it into the chart `session` | An uninstall or a change of the service must not come near its data and keys, and most deployments make them elsewhere |
| Make session-infra a dependency of `session` | The same, and Helm would install both in one step, though the operators need minutes |
| One switch for everything in AWS | The rights over the root are often another team's than the table |
| Read the names with `lookup`, or pass them through a shared ConfigMap | A render would depend on the cluster, which breaks a render in CI and in a GitOps tool |
| Two PostgreSQL instances by default | With a write that waits for a replica, one lost instance stops sign-in |
| `dataDurability: preferred` by default | It stops waiting when no replica is there, just when a lost write is most likely |
| Backups of the store | A restored store is an old one: it would bring back sessions that were signed out |
| Point-in-time recovery of the table | The same |
| IAM roles for ServiceAccounts (IRSA) | It needs the cluster's OIDC provider in the trust policy and an annotation in the other chart. Pod Identity needs neither. A role made elsewhere may use it |
| Adopting an existing KMS key into the chart | ACK's `Key` brings the policy, the tags and the rotation of the key in line and nothing else. Any other difference is silently not applied, so the object would describe a key that is not there. Name the key instead |
| Crossplane, or a Terraform module | A second engine to run or a program outside the cluster, which is what this chart is meant to save |
