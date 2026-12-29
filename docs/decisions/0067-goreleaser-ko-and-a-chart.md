# 0067. Images by GoReleaser and ko, and a Helm chart, in the organisation's common shape

Status: proposed (the owner asked for it; the deployment's review is open)
Date: 2026-12-29

Supersedes the build of [0028](0028-the-image.md): the Dockerfiles, `just build-image` and its two jobs. The registry, the image names, the tags, that no tag is moved and that no floating tag exists stay. It also supersedes, of [0025](0025-first-version-for-the-first-sites.md), that the owner approves each tag: the owner allowed automatic release management, as the other products have it. It also answers 0028's open line about a Helm chart.

## Context

The organisation's public products build their images with GoReleaser and ko, package their chart from the digests of that build with `helmctl` (truvity/ocictl), and release through one shared workflow (truvity/ci-workflows, `release-public.yaml`). session built its images with its own workflow and published no chart, so each deployment wrote its own manifests.

## Decision

| Subject | Choice |
| --- | --- |
| The build | `.goreleaser.yaml`: ko builds each command for `linux/amd64` and `linux/arm64`, on `gcr.io/distroless/static-debian12:nonroot` by digest (the base of 0028), user 65532, no `RUN`, no SBOM pushed |
| The names | `ghcr.io/truvity/session`, `session-echo`, `session-signin`, each the name of its command's directory: `cmd/signin` is now `cmd/session-signin` |
| A release, tag `vX.Y.Z` | `release.yaml`: it fails if a tag `X.Y.Z` is in the registry, then the shared workflow pushes the images, makes a GitHub release, and pushes the chart |
| The GitHub release | The executables, `session-one-machine_...` (session with `deploy/one-machine`), the Lambda function's zip for each architecture (not the Web Adapter's layer, another project's executable) and `SHA256SUMS` |
| Who tags | The shared `auto-release.yaml`, as the other products: at once for a `chore: release vX.Y.Z`, `fix:` or `security` merge, otherwise on Monday; the version is the one the CHANGELOG's first heading declares, or the next patch |
| The one rule of session's own | No automatic release while `## Unreleased` marks a change `**Breaking**`: the shared workflow knows no breaking change and would call it a patch |
| A push to `master` | `image.yaml`: `master-<12 of the commit>`, version `0.0.0-master.<the same>`, `session` and `session-echo`; no chart and no GitHub release |
| The chart | `charts/session`: the service and `session mint`, no store, no key service, no route and no gateway policy. Version and `appVersion` are `0.0.0` in git and stamped by the release. The image is taken by digest only, which the release writes into the values; the values schema is strict |
| Where the chart goes | `oci://ghcr.io/truvity/charts/session` |
| On one machine | `just snapshot`: the images and the chart, built as a release builds them, into a registry in a container. CI runs it |

Lambda's zips and the one-machine shape are built from the source as before.

## Consequences

- **The token and the build are in one job now.** 0028 compiled in a job with no token and copied in a job that had one. GoReleaser builds and pushes in one run, and the shared workflow is one job with `packages: write` and `contents: write`. What limits it: `CGO_ENABLED=0` `go build` runs no code of a dependency while it compiles, and ko executes nothing to assemble an image. What remains: a tool of that job (devbox's packages, an action, GoReleaser) holds the token.
- The executables are `/ko-app/<name>`, on the `PATH`, and the image has no default command. See the CHANGELOG.
- ko takes a base image that a local Docker daemon already holds in place of the index its digest names, and then publishes one architecture. `just snapshot` keeps the daemon from GoReleaser and fails unless every image is of both.
- The first release makes the chart's package in the organisation; it is private until someone makes it public, once.
- The `master-...` images are not pruned: a deployment may pin any of them.

## Roads not taken

| Road | Why not |
| --- | --- |
| Keep 0028's two jobs beside the shared workflow | Two builds of one image can differ, and the shared workflow is the shape asked for |
| Split build and push inside one release configuration | GoReleaser's open-source edition does not split them |
| The release bot with no rule for breaking changes | A breaking change would be released as a patch |
| A route or a gateway policy in the chart | They belong to the site |
| The platform's library chart and its composed values schema | session reads a site file and flags, not the platform's configuration file, so the chart has little of the library to use |
