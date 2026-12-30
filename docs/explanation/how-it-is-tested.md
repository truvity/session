# How session is tested

This page says what the tests of an installation run, and what they do not prove. The test suite of the protocol is in [design, section 14](../design.md#14-testing). The state of each shape is in [Choose an installation](../choose-installation.md#the-shapes).

**No test here runs against AWS.** The tests use DynamoDB Local and emulators of KMS. They check no signature, role or key policy. Try your roles and key policies in a test installation first.

## What runs

| What | Command | What it covers |
| --- | --- | --- |
| The charts, rendered | `go test ./charts/` | Goldens, the schema, the rights of the AWS roles, the alerts, and the settings file in [the install page](../install.md#kubernetes-with-the-chart) |
| The charts in a small cluster | `just test-chart-postgres`, `just test-chart-dynamodb` | `session-infra` and `session` in a cluster of one node, with a software key driver as the root |
| The three chart examples | `just test-shapes` | Installs them, signs a person in at Keycloak, upgrades from the last release, empties the store and uninstalls |
| Envoy and nginx | `just test-envoy`, `just test-nginx` | [examples/envoy/envoy.yaml](../../examples/envoy/envoy.yaml) with both modes, and [examples/nginx/nginx.conf](../../examples/nginx/nginx.conf) |
| The sign-in stack | `just test-stack` | Everything in containers, with a browser |
| One machine, in containers | `just test-one-machine` | The files of `deploy/one-machine`, in containers |
| One machine, under systemd | `just test-one-machine-systemd` | The units on a CI runner's systemd, with a sign-in. Only on a machine that is thrown away. It does not gate a merge ([what it checks](../one-machine.md#what-is-checked)) |
| Lambda | `just test-lambda` | The packages in AWS's runtime interface emulator. Not on AWS Lambda |

`just test-shapes` does not gate a merge. CI runs it for a pull request that changes what it tests, and once a week. It replaces some settings with those of the emulators: [the script](../../hack/shapes-in-kind.sh) says which, and what it does not prove.

[charts/testdata](../../charts/testdata) holds the inputs of the render tests, also for drivers over sockets. Their driver images and arguments are placeholders that do not run.

## What is not tested

- AWS: real KMS, DynamoDB, IAM and EKS Pod Identity.
- The Envoy Gateway example.
- The SQS audit transport. NATS is tested.
- A switch of the check on a live route with the app up.
- A key service in production: see [the example](../../examples/kubernetes/README.md#a-key-service).
