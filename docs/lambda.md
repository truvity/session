# session on AWS Lambda

The packaging of the two functions behind an API Gateway: the zips, their settings and a test in AWS's runtime interface emulator. The design is in decisions [0012](decisions/0012-lambda.md), [0014](decisions/0014-authorizer-native-go-handler.md) and [0030](decisions/0030-lambda-handlers-step-5-choices.md).

## Not proven on AWS Lambda

**`session` has not been run on real AWS Lambda.** It is packaged and tested in AWS's runtime interface emulator only.

## The hardening, and the flag it needs on Lambda

`session serve` and `session authorizer` harden their process before they read anything (atoom's `common/harden`, [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)), and a failed step ends the start. atoom's documentation of the package records a measurement on Lambda (arm64, `provided.al2023`): `prctl(PR_SET_DUMPABLE)` is refused with `EPERM`. Without a setting, both functions therefore refuse to start there.

`--allow-memory-read-by-same-user` accepts that one refusal ([0066](decisions/0066-on-lambda-the-one-refused-hardening-step-may-be-accepted.md)). It is off by default, and `lambda/functions.json` does not set it. To turn it on, add it to `SESSION_FLAGS` of both functions:

```json
"SESSION_FLAGS": "--config-dir /opt/session ... --allow-memory-read-by-same-user"
```

Every step is still tried. The flag accepts only the step `dumpable`, only with `EPERM`, and only on Lambda; the core limit, the debug endpoints and the memory out of swap stay required. The start line is then a warning with `"missing":["dumpable"]`.

**What you accept with it: every other process in the function, every extension included, can read the opened keys** — and the rest of what `session` has in memory while it serves, the tokens and cookies of requests among it. An extension also has the function's execution role ([AWS Lambda's extensions documentation](https://docs.aws.amazon.com/lambda/latest/dg/lambda-extensions.html)), so it can make the KMS and store calls itself: KMS keeps key material from being copied, not from being used. What controls this is the list of layers together with a role that has the least privilege: give each function only the calls `session` makes, on its own keys, table and queue. So:

- **The function carries only the extensions `session` itself names.** That is one: the Lambda Web Adapter 1.1.0, in the sign-in function, taken from the image that [`lambda/web-adapter.image`](../lambda/web-adapter.image) pins by digest (its checksum):

    | Architecture | Image digest (`public.ecr.aws/awsguru/aws-lambda-adapter`) |
    | --- | --- |
    | `arm64` | `sha256:98d6d1dc9ad3f18c6af7baaa397fb033a57d82f5bffb58ff33bef1c2e1f4f0fe` |
    | `amd64` | `sha256:9d6b29a45b14a4a70f88d53c68b6d5bab1b22d75baca733958fee59308c509b8` |

    The authorizer has no extension.

- **No monitoring agent, tracing layer or other extension is added later**, by hand or by account-wide tooling. `session` cannot see or prevent one: control the functions' layers where you control the account.
- **The flag is meant for short-lived keys that are made again**, such as the daily signing pairs that `session mint` makes. Keep the root and the wrapping key on KMS (`--root-key awskms`, `--key wrapping=awskms`), where they never enter the process. When the step was refused and accepted, a start with any key slot on the software driver, named or by default, is refused. A driver over `--key-socket` is a process of its own that `session` cannot judge: do not put a long-lived software key behind it.

## What the emulator shows

The emulator is an ordinary container, where `PR_SET_DUMPABLE` works. `just test-lambda` therefore starts both functions under a seccomp filter that makes the kernel refuse it with `EPERM` (`lambda/testdata/refusedumpable`): without the flag neither starts, with it both serve, and their start lines name the missing step. A green run says that the zips, the settings, the Web Adapter, the handlers and this one refusal fit together. It does not say what else Lambda refuses.

## The zips

```sh
just build-lambda 1.2.3                  # dist/lambda/{arm64,amd64}/session.zip and web-adapter.zip
just build-lambda-config path/to/dir     # dist/lambda/config.zip: the site file, the policy document, any error page
```

A [release](https://github.com/truvity/session/releases) has `session.zip` for each architecture, as `session-lambda_<version>_linux_<arch>.zip`. The other two are not in a release: build them from the tag you run.

| Zip | What is in it | Function |
| --- | --- | --- |
| `session.zip` | The binary and [`lambda/bootstrap`](../lambda/bootstrap) | Both |
| `web-adapter.zip` | A layer: the Lambda Web Adapter as an extension, from the image [`lambda/web-adapter.image`](../lambda/web-adapter.image) pins | Sign-in only |
| `config.zip` | A layer: the documents, at `/opt/session` | Both |

A site file or policy document may instead come from AWS AppConfig: give `--source-appconfig APP/ENV/PROFILE` in place of `--config-dir`, and leave the configuration layer out.

## The functions

[`lambda/functions.json`](../lambda/functions.json) has the runtime (`provided.al2023`) and each function's handler, zip, layers and environment. `just test-lambda` reads all of them from it, and refuses an emulator image of another runtime. The handler names the command (`serve`, `authorizer`), and `SESSION_FLAGS` holds its flags, split at blanks; a value with a blank makes the start fail, because `serve` and `authorizer` refuse anything after their flags. The values there are examples: the table, the root's installation and the queue are the deployment's.

| Setting | On Lambda |
| --- | --- |
| Store | `--dynamodb-table` |
| Keys | `--root-key awskms` and `--key wrapping=awskms`: both on KMS. A software key would live in one execution environment only |
| Audit | `--audit-sqs` with a FIFO queue: a function has no spool sidecar |
| Sites | One ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md)) |
| Architecture | `arm64` or `amd64`, the same as the zip |

Behind the API (the HTTP API is the default, [0030](decisions/0030-lambda-handlers-step-5-choices.md)):

- `/_session/{proxy+}` goes to the sign-in function, a proxy integration on payload 2.0, with no authorizer.
- Every other route has the authorizer function, a `REQUEST` authorizer with simple responses, the `Cookie` header as identity source and a cache of 0 seconds.
- The integration behind the authorizer maps the context to headers, by the table below ([0030](decisions/0030-lambda-handlers-step-5-choices.md#the-context-and-the-integrations-parameter-mapping)). Without it a browser's own `X-Session-Identity` reaches the site.
- Routes with bearer callers, and `email_header`, are refused by the authorizer: use Envoy or nginx.

Map all three headers on every route behind the authorizer. Every key is present on every allow, empty when the route sets nothing, so the mapping overwrites what a browser sent.

| Header to the site | REST API integration request | HTTP API parameter mapping |
| --- | --- | --- |
| The token of an `exchange` route | `integration.request.header.Authorization` = `context.authorizer.authorization` | `overwrite:header.x-session-token` = `$context.authorizer.authorization` |
| The identity header | `integration.request.header.X-Session-Identity` = `context.authorizer.identity` | `overwrite:header.x-session-identity` = `$context.authorizer.identity` |
| `Cookie`, without session's cookies | `integration.request.header.Cookie` = `context.authorizer.cookie` | `overwrite:header.cookie` = `$context.authorizer.cookie` |

The HTTP API reserves `Authorization`, so the token goes in `X-Session-Token` there, as `Bearer <token>`. **Behind the HTTP API your site must read only `X-Session-Token`, and behind the REST API only `Authorization`:** a browser can send the other one itself. The mapping is not yet tried on a real API Gateway, so check in yours that the three mapped headers do not arrive when a browser sends them.

## Memory and timeout

`lambda/functions.json` says both for each function, as `memory_mb` and `timeout_seconds`. Lambda's own defaults, 128 MB and 3 seconds, do not suit.

| Function | Memory | Timeout |
| --- | --- | --- |
| `authorizer` | 512 MB | 8 s |
| `signin` | 512 MB | 25 s |

**None of the figures is measured on AWS Lambda.** They are a first setting; the first run on an account measures the cold start and the checks, and changes them.

- **Memory.** Lambda gives processor time in proportion to memory, one vCPU at [1,769 MB](https://docs.aws.amazon.com/lambda/latest/dg/configuration-memory.html). At 128 MB a function has under a tenth of one, and a cold start has a Go binary to start, TLS connections to the store and KMS to open, and keys to open. 512 MB is under a third of a vCPU. session needs far less memory than that.
- **The authorizer's timeout.** An HTTP API waits [10 seconds](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-quotas.html) for a Lambda authorizer and then answers an error. 8 seconds lets the function end first, so that the failure is in its own log. A check takes far less: a store call is bounded by `--store-timeout` (1.5 s), the wait for the audit record of a key's change by 1.5 s. The [init phase](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtime-environment.html) of a cold start has a limit of its own, 10 seconds, and is waited for by the same caller; the opening of the signing pairs there is given at most 5 seconds of it.
- **The sign-in function** calls the issuer and works on a back-channel logout for a while after it answered, so it has more.

## The roles

Each function has a role of its own, or both have the same: their rights are those of `session serve`, which the chart `session-infra` gives a `serve` in a cluster ([`roles.yaml`](../charts/session-infra/templates/roles.yaml)). **The authorizer needs no less than `serve`**: it reads and touches sessions, deletes one whose refresh the issuer refused, opens pairs and data keys, moves a ring's states, lists the store at its start (the looks at earlier data), and sends audit records. A test holds the statements below to the chart's, so the two cannot drift apart. The names are examples: the table, the queue and the two keys are the deployment's, and a key named by its alias has the conditions that the chart renders for one.

**The audit queue follows the role.** Give both functions one role and one queue, or give each function a role and a queue of its own, with its URL in `--audit-sqs` of that function's `SESSION_FLAGS`. Either way each queue has one sender identity, so whoever reads the records can tie a queue to one sender. The statements below and `lambda/functions.json` show the first; for the second, the `Audit` statement of each role names that function's queue, and each queue needs a writer that reads it.

`--data-keys wrapped`, the default:

<!-- rights: wrapped -->

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "Table", "Effect": "Allow", "Resource": "arn:aws:dynamodb:eu-west-1:111122223333:table/session",
     "Action": ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:ConditionCheckItem"]},
    {"Sid": "OpenPairs", "Effect": "Allow", "Action": ["kms:Decrypt"],
     "Resource": "arn:aws:kms:eu-west-1:111122223333:key/11111111-1111-4111-8111-111111111111",
     "Condition": {
       "StringEquals": {"kms:EncryptionContext:domain": "token", "kms:EncryptionContext:installation": "example/session",
                        "kms:EncryptionContext:purpose": ["client-assertion", "identity-header"]},
       "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["domain", "installation", "scope", "purpose", "generation"]}}},
    {"Sid": "FindTheRoot", "Effect": "Allow", "Action": ["kms:DescribeKey"],
     "Resource": "arn:aws:kms:eu-west-1:111122223333:key/11111111-1111-4111-8111-111111111111"},
    {"Sid": "WrapDataKeys", "Effect": "Allow", "Action": ["kms:DescribeKey", "kms:GetPublicKey", "kms:DeriveSharedSecret"],
     "Resource": "arn:aws:kms:eu-west-1:111122223333:key/22222222-2222-4222-8222-222222222222"},
    {"Sid": "Audit", "Effect": "Allow", "Resource": "arn:aws:sqs:eu-west-1:111122223333:session-audit.fifo", "Action": ["sqs:SendMessage"]}
  ]
}
```

`--data-keys under-root`, with no wrapping key:

<!-- rights: under-root -->

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "Table", "Effect": "Allow", "Resource": "arn:aws:dynamodb:eu-west-1:111122223333:table/session",
     "Action": ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:ConditionCheckItem"]},
    {"Sid": "OpenPairs", "Effect": "Allow", "Action": ["kms:Decrypt"],
     "Resource": "arn:aws:kms:eu-west-1:111122223333:key/11111111-1111-4111-8111-111111111111",
     "Condition": {
       "StringEquals": {"kms:EncryptionContext:domain": "token", "kms:EncryptionContext:installation": "example/session",
                        "kms:EncryptionContext:purpose": ["client-assertion", "identity-header"]},
       "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["domain", "installation", "scope", "purpose", "generation"]}}},
    {"Sid": "FindTheRoot", "Effect": "Allow", "Action": ["kms:DescribeKey"],
     "Resource": "arn:aws:kms:eu-west-1:111122223333:key/11111111-1111-4111-8111-111111111111"},
    {"Sid": "DataKeys", "Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
     "Resource": "arn:aws:kms:eu-west-1:111122223333:key/11111111-1111-4111-8111-111111111111",
     "Condition": {
       "StringEquals": {"kms:EncryptionContext:domain": "seal", "kms:EncryptionContext:installation": "example/session"},
       "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["domain", "installation", "scope", "purpose", "generation"]},
       "Null": {"kms:EncryptionContext:scope": "false", "kms:EncryptionContext:purpose": "false", "kms:EncryptionContext:generation": "false"}}},
    {"Sid": "Audit", "Effect": "Allow", "Resource": "arn:aws:sqs:eu-west-1:111122223333:session-audit.fifo", "Action": ["sqs:SendMessage"]}
  ]
}
```

Beside them:

- **Who may take the role** is Lambda, not EKS Pod Identity as in the chart's roles: the trust policy names the service `lambda.amazonaws.com` and nothing else, and allows it `sts:AssumeRole`. It does not say which function takes the role: that is decided by who has `iam:PassRole` on the role, when a function is made or changed.
- **The function's log**: `logs:CreateLogStream` and `logs:PutLogEvents` on its own log group, as AWS's `AWSLambdaBasicExecutionRole` gives.
- **Not covered**, as in the chart: an anchor client assertion (`kms:Sign`), `--overlap-key` (`kms:GetPublicKey` of the retired keys), and documents from AppConfig.
- **A permissions boundary.** When the account requires one on every role (in the chart, `aws.roles.permissionsBoundary`), the boundary must allow every action above and the log's two. A boundary that lacks one looks in the log like a refusal of the role.
- **The root's key policy.** KMS's default policy leaves the decision to IAM, and the role is enough. A stricter policy must itself allow the role, with the same conditions. A policy that pins the domain `token` refuses the data keys under the root, whatever the role allows. The block below is for one role, the authorizer's: the policy names the role of each function that has its own (both ARNs in `Principal`, or the statements once for each). The statements to add, for `under-root`; `wrapped` has the first two, and a strict policy of the wrapping key allows the three calls of `WrapDataKeys`:

<!-- key-policy: under-root -->

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "OpenPairs", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/session-authorizer"},
     "Action": ["kms:Decrypt"], "Resource": "*",
     "Condition": {
       "StringEquals": {"kms:EncryptionContext:domain": "token", "kms:EncryptionContext:installation": "example/session",
                        "kms:EncryptionContext:purpose": ["client-assertion", "identity-header"]},
       "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["domain", "installation", "scope", "purpose", "generation"]}}},
    {"Sid": "FindTheRoot", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/session-authorizer"},
     "Action": ["kms:DescribeKey"], "Resource": "*"},
    {"Sid": "DataKeys", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/session-authorizer"},
     "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
     "Condition": {
       "StringEquals": {"kms:EncryptionContext:domain": "seal", "kms:EncryptionContext:installation": "example/session"},
       "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["domain", "installation", "scope", "purpose", "generation"]},
       "Null": {"kms:EncryptionContext:scope": "false", "kms:EncryptionContext:purpose": "false", "kms:EncryptionContext:generation": "false"}}}
  ]
}
```

## A function that was frozen

Lambda freezes an execution environment between requests, and the monotonic clock of a Go process need not count that time ([0075](decisions/0075-the-authorizer-on-lambda-before-a-first-run.md)). On Lambda session therefore times what it keeps by the wall clock: the reuse of an identity header, the JWKS and the issuer's keys, and the opened data keys, opened pairs and remembered proofs of atoom's seal and token blocks.

**The policy document.** The refresh from AppConfig is a timer of session's own policy engine, which stands still with the function. So the authorizer also looks before each check: when the time that AppConfig named has passed since the last read, the frozen time counted, it reads the document first and decides by what it read ([0078](decisions/0078-the-authorizer-reads-a-due-policy-before-it-decides.md)). The check waits for that at most 1.5 s. A document that cannot be read in that time, or is refused, leaves the one in force, as any failed read does. After a read that did not reach the document, a check does not try again for 30 seconds or the named time, whichever is longer; the timer is not bound by this. If the function froze in the middle of a read of the timer, each check waits up to 1.5 s and decides by the document in force until that read ends. A document in the configuration layer does not change.

Timers still run on the monotonic clock, those of atoom among them:

- **The sweeper of opened keys** in atoom's seal block runs on a timer too, so a key that has expired can stay in the memory longer. It is not used: every use compares its expiry with the wall clock.

The authorizer also opens the day's signing pair at its cold start, so that the first request makes no call on the root. It is best effort: a key store that is away, a refusal or a call that does not answer within 5 seconds is a warning for that site, the start goes on, and the request that needs the pair tries again. (The load of a site, before it, reads the rings and can call the root itself, as it did before.) And a request that changed a signing key's ring waits, at most 1.5 seconds, for the audit record of the change, which `serve` sends after its answer.

## What a deployment still has to supply

- **The stages of the move**, when the installation holds data of an earlier release ([key-rotation.md](key-rotation.md#moving-to-proven-wraps-and-entries)): `--wraps` and `--entries` go into `SESSION_FLAGS` of both functions and into the flags of `mint`. The authorizer's role writes to the store as `serve`'s does, under `<site>/seal-wrapped/` and `<site>/token-ring-wrapped/`.
- **`session mint` on a schedule.** The signing keys are made by `session mint` ([key-rotation.md](key-rotation.md)). It is a command that runs once and ends, not a Lambda handler, and no zip here runs it: run the binary on a scheduler of your own, with its own role.
- **The table, the keys, the queue, the roles and the API.** There is no CloudFormation or other template here; [the roles' rights](#the-roles) are above.
- **The sign-in function between invocations.** Lambda freezes an execution environment, so the timers of `session serve` (the policy refresh and the rings' reconcile, every 60 seconds) run only while a request is served. The authorizer runs no reconcile. How a ring behaves in a function with no timer has not been tested.
- **The data keys at a cold start of the sign-in function.** It is `session serve`, so it opens the data keys that a sign-in uses before it listens, at most 5 seconds and best effort ([0079](decisions/0079-a-start-opens-the-data-keys-of-a-sign-in.md)). A slow cold start can so pass Lambda's 10 s limit of the init phase, and Lambda then starts the init again inside the invocation. Not measured on AWS Lambda.
- **A key store that is not available at a cold start.** The functions do not wait for it: a site whose load needs it is not served, a start with no site to serve fails, and Lambda starts the function again ([0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)). Elsewhere `session serve` waits up to 2 minutes.
- **Monitoring.** On Lambda session sends no telemetry, also when the address of a collector is set, and says so once at its start; nothing scrapes `/metrics` there ([telemetry.md](telemetry.md#on-aws-lambda)). What is left is the log in CloudWatch and AWS's own metrics of the functions, the table, the keys and the queue.

## The test

`just test-lambda` builds the zips, unpacks them into two containers of AWS's `provided:al2023` image as Lambda lays them out, and runs them as a user that is not root on a read-only file system. Beside them: DynamoDB Local, a test Keycloak, and in the test itself session's KMS double over HTTP and a small HTTP API. It runs `session mint`, signs a person in through the sign-in function behind the Web Adapter, asks the authorizer for the HTTP API's and the REST API's event, signs out and asks again. Then, once with each of `--data-keys wrapped` and `under-root`, it runs the shape of a first run: `session serve` as a plain container and the authorizer on one table and one set of keys, with a sign-in and a logout at `serve` and the checks at the authorizer. The functions run with the memory limit and are told the timeout of `lambda/functions.json`. It needs `zip`, `unzip` and a container runtime.

What differs from Lambda: whatever else its sandbox refuses (only `PR_SET_DUMPABLE` is imitated, above); the memory lock, which the containers may take and a Lambda function may not (there the process needs the host to have no swap); no API Gateway, so no parameter mapping and no authorizer cache; no IAM; audit on stdout in place of SQS. The real-account checks are `spike/scripts/aws-check.sh` and the open points of [0030](decisions/0030-lambda-handlers-step-5-choices.md).
