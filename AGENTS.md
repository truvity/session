# AGENTS.md

The working rules of this repository, for AI agents. People follow the same rules; [CONTRIBUTING.md](CONTRIBUTING.md) has the long form.

## Every task

- The default branch is `master`. Work on a branch, open a pull request against `master`, and do not push to `master`.
- The repository merges by rebase only. Do not merge `master` into a branch; rebase it when it must catch up.
- This repository is public. Write no hostname of a real installation, account id, email, person's name, ticket key or private repository name. Use example names.
- Never print a secret or a token, not in output, logs, commits or pull request text.
- Decisions first: a change of design gets a decision record in [docs/decisions](docs/decisions/README.md) before or with the code. An accepted record is not rewritten; a new record supersedes it.
- A pull request that changes code, flags or the build adds its entry under `Unreleased` in [CHANGELOG.md](CHANGELOG.md), and says there what is breaking. A pull request of documents only does not.
- Wait for the `check` job, fix what it reports, and answer review comments.

## Changes that need the deployment's review

Some files are a contract with the deployments that run session: the deployment's charts, flags, keys and pins follow them. A pull request that changes one of them needs a review by the deployment's maintainers before it merges, and its body says what the deployment must change (a flag to add or rename, a key to make, a site file to rewrite, a pin to move). Everything else needs no such review.

- The site file: its schema and loader, `internal/site/`, and `examples/site.yaml`, docs/site-settings.md.
- The start-up flags and commands: `cmd/session/main.go` (`commonFlags`, `serve`, `authorizer`) and `cmd/session/ring.go`.
- The audit catalogue: `deploy/audit/audit-catalogue.json` and the action table it is made from, `internal/audit/table.go`.
- The images: `.goreleaser.yaml` (names `ghcr.io/truvity/session` and `ghcr.io/truvity/session-echo`, base, user, executable paths) and `.github/workflows/image.yaml` and `release.yaml` (tags `master-<commit>` and `X.Y.Z`).
- The charts: `charts/session/` and `charts/session-infra/` (their values, `values.schema.json` and what they render).
- The formats apps and issuers read: the identity header (`core/identity.go`: the header name, its `typ` and claims), `/_session/whoami`, `/_session/jwks` (`internal/signin/`), the paths under `/_session/` (`core/rules.go`, design section 5.2), and the API Gateway authorizer's context keys (`internal/apigateway/`).
- The keys: the key purposes, slot names and KMS aliases (`internal/signin/assertion.go`, `internal/atoomx/keys.go`, `internal/sealer/`), the rings' figures and store items, and [docs/key-rotation.md](docs/key-rotation.md).
- The policy document the deployment publishes, unsigned: its entities and schema, `internal/policy/` and `examples/policy-bundle.json`.
- The remote runner the deployment runs against its sites: `conformance/remote/` and the `test-remote` recipe in the `Justfile`.
- The release flow: how a version is named and tagged, the `CHANGELOG.md` release entry (the release bot reads it: a breaking change is marked `**Breaking**`), `auto-release.yaml`, `release.yaml` and `image.yaml`.

When unsure whether a change touches a contract, ask for the review.
