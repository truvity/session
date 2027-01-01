# Route policy

Who may reach a route is decided by Cedar, as a library (`cedar-go`, in-process), on every check of a route that needs a session ([0007](decisions/0007-policy.md)). The code is `internal/policy`.

## What a decision reads

Only the session item the check has already read and the route of the site file. No extra read and no call out.

The name and the email are those of the sign-in. The groups are those of the sign-in until a refresh brings a new ID token that session takes ([0055](decisions/0055-the-id-token-of-a-refresh.md)): its `groups` then replace them, and a token without the claim means no groups ([0082](decisions/0082-the-groups-follow-the-id-token-of-a-refresh.md)). So a removal from a group counts at the next refresh, if the issuer sends an ID token with current groups at a refresh; with no such token the groups of the sign-in stay. They stay too when session does not take the ID token (another `aud` or `azp`, an `iat` more than 5 minutes off, keys that could not be fetched), which the audit shows as a failed refresh with the reason `id_token`; one that differs in `auth_time` alone has the same record, and its groups are taken. On a site with exchange routes only, without `refresh_every_route`, a group that was removed and is restored later needs a sign-out and a new sign-in when the policy refuses the person every exchange route in between, because it refuses before any refresh. With [`refresh_every_route`](site-settings.md#the-sign-in-and-the-session) the next refresh is due when the access token ends; without it only an exchange route refreshes. Where a removal must count on every page, set it: without it, a person who opens no exchange route is never refreshed. A request or a stream that already runs is not checked again.

| Cedar | Value |
| --- | --- |
| principal | `User::"<subject>"`, with the attributes `issuer`, `email`, `name` and `groups` (a set of strings), and one parent `Group::"<name>"` for each group |
| action | `Action::"<METHOD>"`: `GET`, `POST`, and so on, as the proxy saw it. The schema declares the actions |
| resource | `Route::"<route name>"`, with the attributes `site` and `mode`. A route's name is its `name` in the site file, else its match (`/api/`) |
| context | `path` (without the query) and `method` |

On a site of several issuers ([0034](decisions/0034-several-issuers-per-site.md)), `issuer` is the identifier of the session's issuer (the ID token's `iss`), so a policy keeps a route to one issuer's people:

```cedar
permit (principal, action, resource == Route::"corp-only") when { principal.issuer == "https://issuer.example.com/realms/corp-staff" };
```

A subject is unique only within its issuer: a policy that names one person (`principal == User::"<subject>"`) tests `principal.issuer` too.

A route that does not need a session (`public`) is never asked about. Without a policy the route table decides alone. A denial is a 403 with `error` `forbidden` and a security-audit event `session.denied` that carries the digest of the policy set. A request that does not fit the bundle's schema (a method it does not declare, say) is a denial too, audited with the reason `misfit`.

## The policy document

The policy is a plain document of the source port, with no signature ([0051](decisions/0051-no-configuration-is-signed.md)): a JSON object of the schema (Cedar schema syntax) and the policies by id, which is the payload shape of atoom's policy bundle without the signed document around it. `cedar-go` has no templates, so a document with templates or links is refused. A document that is still a signed bundle (a JSON object with `payload` and `signatures`) is refused with a message that says so; publish its payload instead.

The schema of the entities above is `internal/policy.Schema`. The example payload, [examples/policy-bundle.json](../examples/policy-bundle.json), carries it:

```cedar
// Everyone with a session may reach every route but the admin pages.
permit (principal, action, resource) unless { resource == Route::"admin" };
// The admin pages are for the group admins.
permit (principal in Group::"admins", action, resource == Route::"admin");
```

The site file names the document:

```yaml
policy:
  document: policy-bundle        # the document policy-bundle next to site (the file driver reads policy-bundle.jws, whatever it holds)
```

`policy.bundle` and `policy.verify_key`, the keys of the signed bundle, are refused with a message that names `policy.document`. Nothing signs the document and no key is pinned: what makes it trustworthy is who may write the source it is read from (the review of its repository, the deployment's IAM or the orchestrator's RBAC on the source) and the identity of the process that reads it. A change of the policy is a change of the document in the source.

## Loading

session's loader (`internal/policy`) keeps the set: it reads the document through the source port, reads it with atoom's `ParseBundle`, compiles it with atoom's `Compile` and decides with the set's `Decide`. The loading rules of 0007 that are not about the signature stand:

- the document is validated against its schema in strict mode, every policy checked against it;
- the set is compiled once and swapped in atomically; a reload that fails keeps the last good set, and is logged; a cold start without a valid set refuses the site (503 `site_unavailable`);
- the loader reads the document again on a change, as the source says it can (a watch, a poll, or never on a Lambda layer), at least a second apart; each reload's outcome is a line in the operational log. On AWS Lambda the authorizer also reads a document that is due before a check ([a function that was frozen](lambda.md#a-function-that-was-frozen));
- there is no `seq`: whatever the source serves last, if it is valid, is in force, so an older document replaces a newer one when the source serves it;
- a decision does no I/O and carries the digest of its set: the SHA-384 of the document's bytes, in lower-case hex, the `policy_digest` of the audit event.
