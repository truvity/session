# Contributing

Thank you for helping. People and AI agents follow the same rules. [AGENTS.md](AGENTS.md) is their short form.

## Before you start

- Look for an existing issue or pull request first.
- For a bug, open an issue with the steps to reproduce it.
- For a feature or a change of design, open an issue that describes the problem before the solution. A change of design gets a decision record before the code that carries it out.

## How the repository is organised

The [README](README.md#layout) lists the packages. The [design](docs/design.md) puts the parts together; its section 16 says what is built and what is not, and section 17 has the open questions. The [decision records](docs/decisions/README.md) are the source of truth for the design.

## Writing a decision

- A record stands alone: Status and date, Context, Decision, Consequences, Roads not taken. It has the next free number.
- Do not rewrite an accepted record, except to fix a typo or a broken link. To change a decision, write a new record that supersedes it, and move the old one to `docs/decisions/archive/` with a pointer to its successor. When a new record supersedes only part of an old one, the old record stays and its Status line says so.
- Say what is built and what is planned. Where something is open, write `Open:` and name the question. Do not invent a decision.

## Writing documentation

- Plain English, short sentences, the same word for the same thing.
- Links inside the repository are relative. Links to other repositories are absolute GitHub URLs on the default branch.
- `docs/` is also the website: `just site` builds it and fails on a broken link or a lost address, `just site-browser-check` opens the built pages in Chrome, `just site-serve` shows them. A new page needs its line in `docs/.nav.yaml`. How the site is made: [site/family/README.md](site/family/README.md).
- This repository is public. Do not write the hostnames, account ids, emails, people's names or private repository names of any installation. Use example names.

## Pull requests

- One change per branch, against `master`. The repository merges by rebase only: do not merge `master` into a branch; rebase it when it must catch up.
- A pull request that changes code, flags or the build adds its entry under `Unreleased` in [CHANGELOG.md](CHANGELOG.md); a pull request of documents only does not. A breaking change says so in bold and says how a deployment migrates.
- Every pull request runs the `check` job of [ci.yaml](.github/workflows/ci.yaml). It passes when every other job passed: the lints and the catalogue check, the charts and the snapshot, the build and the unit tests, the tests in containers and in a cluster, the conformance suite and the known vulnerabilities. Run it all locally with `devbox run -- just check`.

## Changes that need the deployment's review

session runs in deployments that are kept elsewhere: their charts, start-up flags, KMS keys, issuer clients and image pins follow what this repository publishes. The files below are that contract. A pull request that changes one of them:

1. needs a review by the deployment's maintainers before it merges, and
2. says in its body, under a heading such as "What the deployment must change", what a deployment has to do: a flag to add, rename or drop, a key or alias to make, a site file or policy bundle to rewrite, a catalogue to publish, a pin to move. Write "nothing" when a reviewer could think otherwise, and say why.

A pull request that touches none of them needs no such review.

| Contract | Files and paths | Why the deployment cares |
| --- | --- | --- |
| The site file | `internal/site/` (the schema and its strict loader), `examples/site.yaml`, [settings of a site](docs/site-settings.md) (design section 10) | Every deployed site file is decoded strictly: a key renamed, removed or made required stops a running site at its next start. |
| The start-up flags and commands | `cmd/session/main.go` (`commonFlags`, `serve`, `authorizer`, the commands in the package comment), `cmd/session/ring.go` | The deployment's charts and Lambda definitions pass these flags; a flag renamed or refused fails the start. |
| The audit catalogue | `deploy/audit/audit-catalogue.json` and the action table it is made from, `internal/audit/table.go` (`just catalogue`, `just check-catalogue`) | The deployment signs and publishes the catalogue to the writer of each environment; a new action or field must be published before a release that emits it. |
| The images | `.goreleaser.yaml` (the names `ghcr.io/truvity/session` and `ghcr.io/truvity/session-echo`, the base, the user, the executable paths), `.github/workflows/image.yaml` and `release.yaml` (the tags `master-<commit>` and `X.Y.Z`) | The deployment pins the images by name and digest and runs them as built. |
| The charts | `charts/session/` and `charts/session-infra/` (the values, their schema and what they render) | A deployment's values are decoded strictly, and an upgrade changes its objects. |
| The identity header and the JWKS | `core/identity.go` (the header `X-Session-Identity`, its `typ` `session-identity+jwt`, its claims), `/_session/whoami` and `/_session/jwks` in `internal/signin/`, the `max-age` and key order in `internal/signin/assertion.go` | Apps verify the header against the JWKS and key a person by its claims; issuers fetch the JWKS for the client assertion. |
| The paths and the host adapters | The prefix `/_session/` and its paths (`core/rules.go`, [design section 5.2](docs/design.md#52-paths)); the answers of `internal/envoy/` and `internal/nginx/`; the API Gateway authorizer's context keys in `internal/apigateway/` | The proxy's routes and the integration's parameter mapping are written against them. |
| The keys | The root's purpose and alias (`root-<installation>`, `alias/<prefix>/<installation>/root`), the five fields of its encryption context (`domain`, `installation`, `scope`, `purpose`, `generation`) and the `--root-installation` string, the key purposes and slot names that remain (`client-assertion-a` of an anchor site, `wrapping`, whose purpose in the key port is `wrapping-<installation>`) and their KMS aliases `alias/<prefix>/<slot>` (`internal/signin/assertion.go`, `internal/atoomx/keys.go`, `internal/sealer/`); the rings' figures and their store items `token-ring-wrapped/...`; the flags of `session mint` and the root; [docs/key-rotation.md](docs/key-rotation.md) | The deployment makes the root and its key policy, the roles of `mint` and `serve` (one call each), pins `--root-installation`, runs `session mint` every hour, grants session's role on the other keys, and registers an anchor client assertion's key at an issuer that holds it inline. |
| The policy bundle | `internal/policy/` (the entities and their schema), `examples/policy-bundle.json`, [docs/policy.md](docs/policy.md) | The deployment writes the plain policy documents its sites load (nothing is signed, [0051](docs/decisions/0051-no-configuration-is-signed.md)). |
| The remote runner | `conformance/remote/` and the `test-remote` recipe in the `Justfile` | The deployment runs it against its sites to prove a release. |
| The release flow | How a version is named and tagged (decisions [0025](docs/decisions/0025-first-version-for-the-first-sites.md) and [0067](docs/decisions/0067-goreleaser-ko-and-a-chart.md)), the release entry in `CHANGELOG.md`, `release.yaml`, `image.yaml` | The deployment moves its pins from release to release. |

When unsure whether a change touches a contract, ask for the review.

## Releasing

A release is a pull request titled `chore: release vX.Y.Z` that turns the `Unreleased` section of `CHANGELOG.md` into `vX.Y.Z - <date>`. Before 1.0 a breaking change raises the minor version. A release pull request whose title is `chore: release vX.Y.Z` is tagged when it merges. `release.yaml` publishes the images as `X.Y.Z`, the charts `oci://ghcr.io/truvity/charts/session` and `session-infra`, and a GitHub release, and then signs and attests the images and the charts ([0084](docs/decisions/0084-a-release-attests-its-images-and-charts.md)). A tag is never moved.

The release bot ([auto-release.yaml](.github/workflows/auto-release.yaml), decision [0067](docs/decisions/0067-goreleaser-ko-and-a-chart.md)) also releases without such a pull request: the next patch version, at once after a `fix:` or `security` merge and otherwise on Monday, writing the CHANGELOG heading by a pull request of its own. It holds back while `## Unreleased` marks a change `**Breaking**`, so **always mark a breaking change that way**; release it with `chore: release vX.Y.0`. CI fails a pull request whose title has `!` and whose entry is not marked.

The bot decides before it opens its heading pull request. A change that merges while that pull request is open can end up in the release without the hold having seen it, so do not merge a breaking change then.

**Signing or attesting failed.** When the job `release` of the run is green and only a signing job failed (`sign-images`, `the digests of the charts`, `sign-charts`), repeat that job alone: its "Re-run this job" button, or `gh run rerun --job <job id>` (`gh run view <run id> --json jobs` shows the ids). The jobs that need it run again with it. This publishes nothing but signatures and attestations, and a second run only adds more of them for the same digests. GitHub allows it for 30 days after the run. Repeating changes nothing when the signing fails for a fault in the workflow itself, which a repeat runs again as it is, or when `check images` (of the signing workflow) or `every image is in the list to sign` fails, which judge what an earlier job reported: release the next patch version.

**A release that failed half way**, in the job `release` or before it. Never use "Re-run failed jobs" then: it skips the job that checks that the tag is not in the registry, and would push over what is there. Look at what the run published (the three images, the GitHub release, the charts). If it published nothing, "Re-run all jobs" is safe. If it published anything, that version is burned: leave it, fix the cause on `master` and release the next patch version. "Re-run all jobs" refuses such a tag.

`devbox run -- just snapshot` builds the images and the charts as a release does, into a registry on your machine; `just chart` checks the charts and `just golden` rewrites their committed renders. `just test-chart-postgres` and `just test-chart-dynamodb` install both charts in a kind cluster of their own.

## Licence

By sending a contribution you agree that it is licensed under the [LICENSE](LICENSE) (MIT).
