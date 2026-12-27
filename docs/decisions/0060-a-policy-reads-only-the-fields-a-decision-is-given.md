# 0060. A policy reads only the fields a decision is given

Status: proposed, 2026-12-27. Adds to the loading rules of [0007](0007-policy.md) and [0051](0051-no-configuration-is-signed.md).

## Context

A policy document carries its own schema, and each policy is validated against that schema. The fields a decision is given are fixed by session ([docs/policy.md](../policy.md)): `issuer`, `email`, `name` and `groups` of the principal, `site` and `mode` of the resource, `path` and `method` of the context.

## Decision

session refuses a policy document, at loading, when a policy reads anything else: an attribute access or a `has` test on another name, on anything but `principal`, `resource` or `context`, or a tag. The refusal names the policy and the field. A field that the schema declares and no policy reads is accepted.

A refused document is treated as every other one: at a cold start the site is refused (503 `site_unavailable`), and a reload keeps the set in force.

## Consequences

- A document that reads another field, which earlier releases loaded, is refused. It has to be changed before the upgrade.
- The list of fields is session's own, beside the schema in `internal/policy`. A new field of a decision is added to both.

## Roads not taken

| Road | Why not |
| --- | --- |
| Refuse every schema that declares another field | Refuses documents that no policy makes use of |
| Replace the document's schema by session's | The document's schema declares the actions a deployment serves |
