# 0084. A release signs and attests its images and charts

Status: proposed
Date: 2027-01-01

Adds to [0067](0067-goreleaser-ko-and-a-chart.md).

## Context

An installer takes the images and the charts of a release from a public registry. A digest pins what they run, and says nothing about who made it. The shared workflows of truvity/ci-workflows have a second one, `sign-images.yaml`, beside the release workflow: it signs and attests by digest what the caller names.

## Decision

- **Every image and every chart of a release is signed and attested by digest**: `session`, `session-echo`, `session-signin`, `charts/session` and `charts/session-infra`.
- **One signer**: `sign-images.yaml`, pinned by commit, for images and charts. Each gets a cosign keyless signature and a GitHub build provenance attestation, which is also pushed to the registry.
- **The images are those the release workflow reports.** A job fails the run when one of the three is not in that list.
- **The digests of the charts are read from the registry**, at the version of the tag, by a job that may read packages and nothing else. The release workflow reports no chart.
- **Signing is a job of its own after publishing.** `id-token: write` and `attestations: write` are granted to the two signing jobs alone.
- **A failed signing job is repeated alone** ([Releasing](../../CONTRIBUTING.md#releasing)), never the tag.
- **How an installer checks**: `gh attestation verify` with the signer workflow and the tag named ([install](../install.md#check-where-a-release-comes-from)).

## Consequences

- A check that succeeds says that the release workflow of this repository, run for that tag, published that digest. It says nothing about faults in the program.
- The signer is a workflow of another repository, so a check must name it (`--signer-workflow`): `--repo` alone does not accept it.
- A release can be published and not yet attested: the run is then red, and the signing job is repeated.
- The registry holds the signatures and attestations beside the versions.
- The attestation of a chart covers the digest that was found in the registry at that version after the push.
- The images of a push to `master` are not signed.
- No SBOM is pushed, as 0067 says.

## Roads not taken

| Road | Why not |
| --- | --- |
| Sign inside the release workflow's job | A reusable workflow cannot widen what its caller grants, and the job that builds would also hold the signing identity |
| A job of session's own that signs the charts | A second signer, and a second form of the check for an installer |
| One signing job for images and charts | A failure to read a chart's digest would leave the images unsigned until it is repeated |
| A key pair that signs | A secret to keep and to rotate; keyless signing has none |
