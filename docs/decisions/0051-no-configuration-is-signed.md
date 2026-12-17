# 0051. No configuration is signed: a plain policy document, a plain site file, a plain audit catalogue

Status: accepted, 2026-12-17 (the owner's decision of that date; the maintainer confirms on the pull request)
Date: 2026-12-17

The owner decided that no configuration is signed anywhere. This record applies it to what session loads and publishes: the Cedar policy of a site, the site file, and the audit catalogue. It removes the signed parts of [0007](0007-policy.md), [0021](0021-atoom-policy-loader-and-seal-block.md) and [0036](0036-atoom-0.9.0-and-the-audit-catalogue.md) and the opt-in signed site file of [0039](0039-several-sites-as-tenants-of-one-installation.md) (T3 B, adopted by [0041](0041-session-as-the-single-login-component.md)). It is breaking for a deployment that signs a bundle or a site file.

## Context

Three things in session were signed, each in atoom's signed config format (a JWS in the general JSON serialisation, ES384, a protected header with `kid`, `seq` and `kind`):

- the policy bundle, kind `PolicyBundle`, verified under one key that the site file pins (`policy.verify_key`), through atoom's policy loader, which also keeps a `seq` floor in memory;
- the site file, kind `SessionSite`, opt-in: with `--site-publisher [SITE/]KID=FILE` given, no site file was read unsigned;
- the audit catalogue, kind `AuditCatalogue`, which the deployment signed with its publisher key before it gave it to the writer of its environment (the deployment's work in 0036, step 2).

Each signature answered the same question: who wrote this document? The answer cost a publisher key for each of them, a pipeline that signs, a pin to keep in step with the key, and, for the bundle and the site file, a start that fails when any of it is out of step. [0050](0050-an-interim-with-no-spare-signing-slot.md) also named two gaps that the signature left open: a signed bundle does not name the installation it is for, and the `seq` floor is not kept across a restart.

The owner's decision is that the trust in a configuration comes from the way it is delivered, not from a signature on it.

## Decision

### Where trust comes from

A configuration document is as trustworthy as its delivery path:

- **Who may write its source.** The policy and the site file are in a repository that is reviewed before it merges, and they reach the source (a directory, an object store, an AppConfig profile, a ConfigMap) by a pipeline whose identity is the only one allowed to write it: the deployment's IAM policy on the AppConfig application or the bucket, or the orchestrator's RBAC on the ConfigMap or the volume.
- **Who reads it.** session reads the source with the workload identity of its own process, and that identity can read the documents of its own installation and no other. A source that holds the documents of several installations is scoped by that identity, which replaces the claim a signed header could have carried.

session itself checks the shape of what it reads, and nothing about where it came from.

### The policy

| Subject | Choice |
| --- | --- |
| The site file's key | `policy.document`: the name of a plain Cedar bundle document of the source port. `policy.bundle` and `policy.verify_key` are removed |
| The document | A JSON object of a Cedar `schema` and the `policies` by id, which is the payload that atoom's `ParseBundle` reads, with no JWS around it. `cedar-go` has no templates, so `templates` and `links` are refused, as before |
| The loader | session's own, in `internal/policy`: read the document through the source port, atoom's `ParseBundle`, then atoom's `Compile` (every policy checked against the schema in strict mode), then `Decide`. The loading rules of 0007 that are not about the signature stand: compile once and swap atomically; a reload that fails keeps the last good set, and is logged; a cold start with no valid set refuses the site (503 `site_unavailable`); no I/O during a decision |
| Refresh | As the source says it can, as before: a watch (NOTIFY), a poll, or nothing (a Lambda layer). Two reads at least a second apart |
| The digest | The SHA-384 of the bytes of the document, in lower-case hex (96 characters): `PolicyResult.Digest` and the audit field `policy_digest`. For a document whose text is the payload the signed bundle carried, the value is the one it had |
| A signed bundle left in the source | Refused with a message that says it is a signed bundle and that the document is now the plain JSON object |
| A site file that still has `bundle` or `verify_key` | Refused, with a message that says the policy is unsigned now and names `policy.document` (the keys are still decoded so that the message is that one and not "unknown field"; the site file stays strict, `KnownFields(true)`) |

There is no `seq`. A document that is older, or the same document again with another content, is just a document: whatever the source serves last, if it is valid, is in force. The floor of 0050 does not exist any more, and the sequence rule of atoom's loader (step 5) is not used.

### The site file

| Subject | Choice |
| --- | --- |
| The format | Plain YAML, read from the document `site` (or `site-NAME`) of the source, as it was before the signed site file existed |
| `--site-publisher` | Removed from `session serve`, `session authorizer`, `session ring`, `session site erase`, `session check` and `session purposes`. The flag is an unknown flag |
| The kind `SessionSite`, the pins and `site.Open` | Removed, with the verification path in `internal/site` |
| A site file that is a signed document | Refused for its site, with `site files are plain YAML; signed site files were removed` and what to publish instead. The other sites of the installation serve; an installation without `--site` does not start. `session check` and `session purposes --site-file` refuse it too |

### The audit catalogue

| Subject | Choice |
| --- | --- |
| The publication | The catalogue is a plain document: the payload `session catalogue [--release V]` writes, put in the source of the writer that serves session's project, as `audit-catalogue` (the file driver names it `audit-catalogue.jws`, whatever it holds), by the same delivery path as any configuration. Step 2 of 0036, the signature, is gone; steps 1, 3 and 4 stand: make the payload for the release deployed, publish it before the image of that release emits, and one document per project is enough |
| The form | Unchanged: C1 (one item `default` with `release`, `policy`, `table` and `schemas`; amended 2026-12-17 by decision 0036's note: `release`, `policy`, `actions` and `schemas`, no `table`, the actions dotted), C2 (the action names) and C3 (made by `session catalogue`; the committed `deploy/audit/audit-catalogue.json` for the release 0.0.0; `just check-catalogue`). The document is the JSON object itself, not a payload in a signature |
| The writer | A writer that reads `audit-catalogue.jws` as a signed document needs the change to read it plain. That change is the writer's own, outside this repository; until then it will not take the plain catalogue |

### What a deployment does

- A site file with a policy: rename `policy.bundle` to `policy.document`, drop `policy.verify_key`.
- A policy bundle: publish the payload of the signed document as it is (the base64url-decoded `payload` member of the JWS, the JSON object of `schema` and `policies`), under the same name.
- A site file: publish the YAML itself, not a signed document of it. Drop `--site-publisher` from every command line.
- The catalogue: publish the output of `session catalogue` as it is.
- The publisher keys and the pipeline steps that signed these three are no longer needed by session. What stops another party from writing the documents is the source's own access control, which the deployment now carries alone.

## Consequences

- No key is pinned, no key rotates, and no start fails for a signature that is out of step. A site with a policy needs a document in its source.
- **session no longer detects a tampered document.** A document written by anyone who can write the source is loaded if it is valid. The protection is the delivery path (the review of the repository, the identity that may write the source, the identity that reads it), and it is the deployment's to keep. A source that more parties can write than should is now a way to change who may reach a route or which host a site answers on.
- The two gaps of 0050 are closed by removal: there is no signed bundle that fails to name its installation, and no `seq` floor to persist. What a signed header could not say, the identity of the reader does, as above.
- Rollback is not refused any more: an older document replaces a newer one when the source serves it. A change to the policy is reverted by publishing the earlier document, with no `seq` to raise.
- The digest names the bytes served, so two documents with the same policies and different whitespace have different digests. A policy change is as visible in the audit record as before.
- A decision is unchanged. The entities, the schema and the misfit rule of [policy.md](../policy.md) are the same, and so is the 403.
- The code that verified goes: `site.Open`, `Publishers`, `Pin`, `Kind` and the pins, `policy.PublisherFromPEM`, and the signing helpers of `policytest`. The policy engine is session's own instead of a wrapper of atoom's loader; it uses atoom's `ParseBundle`, `Compile` and `Set.Decide`, so the schema rules and the Cedar engine are atoom's. `core` is untouched.
- The tests that held the signature rules (a bundle signed by another key, an older `seq`, a site file signed under a pin) are replaced by tests of the plain rules: a plain document loads, a schema-invalid document is refused, a reload keeps the last good set, the old keys are refused, a signed site file is refused, and the digest is the SHA-384 of the bytes.

## Roads not taken

| Road | Why not |
| --- | --- |
| Keep the signed bundle and the signed site file as an option beside the plain one | The owner decided that no configuration is signed anywhere. Two modes mean two sets of rules to keep tested, and an installation that has the option unset is the one that needs it most |
| Keep the signature on the policy only, since it decides who may reach a route | The same decision applies to it; the policy is delivered like the site file, which is the more sensitive of the two (it names the host a site answers on) |
| Keep atoom's policy loader and give it a verifier that accepts anything | The loader requires at least one publisher and always verifies a document of its signed format; a plain JSON object is not one |
| A digest of the policies, not of the bytes | It would need a canonical form of the document to be stable, and the bytes are what `sha384sum` of the file shows. The value for a payload that is carried over unchanged is the value it had |
| Keep a `seq` in the plain document, as a member | `ParseBundle` refuses a member that is not `schema`, `policies`, `templates` or `links`, and a floor that a document names for itself is a floor its writer sets |
| A mode that accepts a signed site file without verifying it | A signature that is not verified is a wrapper that looks like protection; a clear refusal is better, and the YAML is what the owner of the document publishes |
| Leave `--site-publisher` as a flag that does nothing | A deployment that still passes it believes its site files are verified. An unknown flag stops the start |
| Move the delivery path's checks into session (a check of the file's owner, of the object's version) | They are the source's own and differ for each driver; session reads the port, and the port is not told where the bytes came from |

## Open

- The writer's change to read the catalogue plain (above): outside this repository.
- Whether a source driver should tell the reader who last wrote a document, so that session could log it. atoom's source port carries a version label only.
