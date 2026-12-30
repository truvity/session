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
- The integration behind the authorizer maps the context to headers, by the table of 0030. Without it a browser's own `X-Session-Identity` reaches the site.
- Routes with bearer callers, and `email_header`, are refused by the authorizer: use Envoy or nginx.

## What a deployment still has to supply

- **The stages of the move**, when the installation holds data of an earlier release ([key-rotation.md](key-rotation.md#moving-to-proven-wraps-and-entries)): `--wraps` and `--entries` go into `SESSION_FLAGS` of both functions and into the flags of `mint`. The authorizer's role writes to the store as `serve`'s does, under `<site>/seal-wrapped/` and `<site>/token-ring-wrapped/`.
- **`session mint` on a schedule.** The signing keys are made by `session mint` ([key-rotation.md](key-rotation.md)). It is a command that runs once and ends, not a Lambda handler, and no zip here runs it: run the binary on a scheduler of your own, with its own role.
- **The table, the keys, the queue, the roles and the API.** There is no CloudFormation or other template here.
- **The sign-in function between invocations.** Lambda freezes an execution environment, so the timers of `session serve` (the policy refresh and the rings' reconcile, every 60 seconds) run only while a request is served. The authorizer runs no reconcile. How a ring behaves in a function with no timer has not been tested.
- **A key store that is not available at a cold start.** The functions do not wait for it: the start fails, and Lambda starts the function again ([0070](decisions/0070-a-start-waits-for-a-key-store-that-is-temporarily-not-available.md)). Elsewhere `session serve` waits up to 2 minutes.
- **Monitoring.** On Lambda session sends no telemetry, also when the address of a collector is set, and says so once at its start; nothing scrapes `/metrics` there ([telemetry.md](telemetry.md#on-aws-lambda)). What is left is the log in CloudWatch and AWS's own metrics of the functions, the table, the keys and the queue.

## The test

`just test-lambda` builds the zips, unpacks them into two containers of AWS's `provided:al2023` image as Lambda lays them out, and runs them as a user that is not root on a read-only file system. Beside them: DynamoDB Local, a test Keycloak, and in the test itself session's KMS double over HTTP and a small HTTP API. It runs `session mint`, signs a person in through the sign-in function behind the Web Adapter, asks the authorizer for the HTTP API's and the REST API's event, signs out and asks again. It needs `zip`, `unzip` and a container runtime.

What differs from Lambda: whatever else its sandbox refuses (only `PR_SET_DUMPABLE` is imitated, above); the memory lock, which the containers may take and a Lambda function may not (there the process needs the host to have no swap); no API Gateway, so no parameter mapping and no authorizer cache; no IAM; audit on stdout in place of SQS. The real-account checks are `spike/scripts/aws-check.sh` and the open points of [0030](decisions/0030-lambda-handlers-step-5-choices.md).
