# session on AWS Lambda

The packaging of the two functions behind an API Gateway: the zips, their settings and a test in AWS's runtime interface emulator. The design is in decisions [0012](decisions/0012-lambda.md), [0014](decisions/0014-authorizer-native-go-handler.md) and [0030](decisions/0030-lambda-handlers-step-5-choices.md).

## Not proven on AWS Lambda: it is expected not to start there

**This packaging has not run in an AWS account, and as it is, `session serve` and `session authorizer` are expected to refuse to start on AWS Lambda.** Both harden their process before they read anything (atoom's `common/harden`, [0052](decisions/0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md)), and a failed step ends the start. atoom's documentation of the package records a measurement on Lambda (arm64, `provided.al2023`): `prctl(PR_SET_DUMPABLE)` is refused with `EPERM`. `session` accepts no missing step.

The emulator does not show this: it is an ordinary container, where the step works. `just test-lambda` prints the start line of both functions, so that the difference stays visible. A green run says that the zips, the settings, the Web Adapter and the handlers fit together, and nothing about the hardening on Lambda.

Whether `session` may run on Lambda without that step is a security decision that has not been taken. Until it is, do not deploy these functions.

## The zips

```sh
just build-lambda 1.2.3                  # dist/lambda/{arm64,amd64}/session.zip and web-adapter.zip
just build-lambda-config path/to/dir     # dist/lambda/config.zip: the site file, the policy document, any error page
```

No release publishes them yet: a deployment builds them from the tag it runs.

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
| Sites | One ([0039](decisions/0039-several-sites-as-tenants-of-one-installation.md), D8) |
| Architecture | `arm64` or `amd64`, the same as the zip |

Behind the API (the HTTP API is the default, [0030](decisions/0030-lambda-handlers-step-5-choices.md)):

- `/_session/{proxy+}` goes to the sign-in function, a proxy integration on payload 2.0, with no authorizer.
- Every other route has the authorizer function, a `REQUEST` authorizer with simple responses, the `Cookie` header as identity source and a cache of 0 seconds.
- The integration behind the authorizer maps the context to headers, by the table of 0030. Without it a browser's own `X-Session-Identity` reaches the site.
- Routes with bearer callers, and `email_header`, are refused by the authorizer: use Envoy or nginx.

## What a deployment still has to supply

- **`session mint` on a schedule.** The signing keys are made by `session mint` ([key-rotation.md](key-rotation.md)). It is a command that runs once and ends, not a Lambda handler, and no zip here runs it: run the binary on a scheduler of your own, with its own role.
- **The table, the keys, the queue, the roles and the API.** There is no CloudFormation or other template here.
- **The sign-in function between invocations.** Lambda freezes an execution environment, so the timers of `session serve` (the policy refresh and the rings' reconcile, every 60 seconds) run only while a request is served. The authorizer runs no reconcile. How a ring behaves in a function with no timer has not been tested.

## The test

`just test-lambda` builds the zips, unpacks them into two containers of AWS's `provided:al2023` image as Lambda lays them out, and runs them as a user that is not root on a read-only file system. Beside them: DynamoDB Local, a test Keycloak, and in the test itself session's KMS double over HTTP and a small HTTP API. It runs `session mint`, signs a person in through the sign-in function behind the Web Adapter, asks the authorizer for the HTTP API's and the REST API's event, signs out and asks again. It needs `zip`, `unzip` and a container runtime.

What differs from Lambda: the hardening (above); the memory lock, which the containers may take and a Lambda function may not (there the process needs the host to have no swap); no API Gateway, so no parameter mapping and no authorizer cache; no IAM; audit on stdout in place of SQS. The real-account checks are `spike/scripts/aws-check.sh` and the open points of [0030](decisions/0030-lambda-handlers-step-5-choices.md).
