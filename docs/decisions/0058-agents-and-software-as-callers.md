# 0058. Agents and other software as callers

Status: proposed
Date: 2026-12-24

This record adds to [0040](0040-bearer-callers-beside-browsers.md). It settles two of the points that record leaves open (a path-suffixed metadata document, and a bearer on a route of mode `exchange`) and replaces nothing that was decided there.

## Context

An AI agent, an MCP client or a robot has no browser and keeps no session at session. It already gets in: a route with `callers: bearer` takes the issuer's access token, and a 401 points at the site's protected resource metadata (RFC 9728). Three things are missing.

- A client that follows the MCP authorization rules asks the issuer for a token whose audience is the resource it calls (RFC 8707), such as `https://site.example/mcp`. RFC 9728 section 3.1 puts the metadata of that resource at `/.well-known/oauth-protected-resource/mcp`. session serves one document, for the origin.
- The app behind the route cannot tell an agent that acts for a person from that person's browser: the identity header is the same.
- A route takes a good token of any client that the issuer gave one to.

session needs no code for Client ID Metadata Documents: the issuer fetches the client's document, runs the sign-in and keeps the refresh chain. session holds no session, cookie or refresh for a bearer caller, and this record does not change that.

## Decision

### Metadata for a resource with a path

- A bearer audience that is an `https` URL of the site's own host, as the site file writes it, with a path other than `/`, is served at the well-known path followed by that path. Its `resource` is that URL exactly, a trailing slash included. The path holds unreserved characters and `/` only, has no query, fragment, percent-encoding or dot segment, and is not under `/_session/`.
- No document ever names a resource of another host. An audience that does not fit the rule above (a client id, another site's URL) has no document of its own.
- A route's challenge names the document of the first of its audiences that has one, and the origin's otherwise. The origin's document stays.
- There is no key to switch this on. A site with no such audience behaves as before.
- A route may name `bearer.scopes`. They are advertised as `scopes_supported` in the route's document and as `scope` in its challenge, for a client that has none of its own to ask for. session never reads a token's scope: access is decided by audience, policy and client.

### The calling client

- The identity header of a bearer caller carries `client_id`: the token's `client_id` (RFC 9068), or its `azp` when it has no `client_id`. A browser's header never has it, and an app that does not read it sees no change.
- A route may name `bearer.clients`, exact client ids, at most 64. A good token of another client is a 403 `client_not_allowed`, audited as `session.bearer` with the reason `client`. So is a token that names no client, one whose `client_id` is not a string of 1 to 512 bytes, and one whose `client_id` and `azp` differ.
- `azp` is read only when there is no `client_id`, so a malformed `client_id` never gives way to it.

The list says which client the issuer gave the token to. **It does not authenticate software.** A public client's id can be used by any program that completes a sign-in with it, and sluis says the same of the claim: it is for a record of which software called, not a thing to authorize on. The list narrows what a route takes by mistake; who may call is still the issuer's grant and the site's policy. A robot that exchanged its platform token is named by the client it presented at the exchange, not by the workload: tell robots apart by `sub`.

### Which issuers

A route may name `bearer.issuers`, the ids of the only issuers whose tokens it takes; a token of another is a 401. The metadata of the route's resource lists only those, so a client is not sent to an issuer the route would refuse. Without the key every issuer of the site is taken and listed, as before.

### A bearer on a route of mode `exchange` is a delegated exchange

[0040](0040-bearer-callers-beside-browsers.md) intended the presented token to be the RFC 8693 subject token. sluis refuses a plain exchange of such a token (read in sluis v1.93.0, `internal/issuer/storage.go`: only the client it was issued to may exchange it, a client known by a metadata document cannot, and a token of an agent session is refused). It takes a **delegated** exchange (`internal/issuer/delegation.go`): the person's access token as `subject_token`, with an `actor_token` that is the workload's own platform token, for a target client that names this actor under `delegation`.

- A route says `bearer.delegation: true`. Without it a route of mode `exchange` takes no bearer, and the site file is refused as before.
- `session serve` is started with `--actor-token-file`, the workload's own token, whose audience is the issuer. It is read at every exchange. It is a start-up flag and not a key of the site file, so the site file cannot name a file for session to send somewhere.
- session authenticates as the site's client of the token's issuer, as for a browser's exchange. A token of an issuer nobody signs in at gets a 403.
- The upstream gets the exchanged token or nothing. A refusal is a 403 `exchange_refused`, anything else a 503. session never sends the caller's own token upstream, and never makes a plain exchange of it.
- The exchanged token is kept in the process only, apart from the sessions' cache, under an HMAC (with a key of the process) of the issuer, the audience and the caller's token; one exchange at a time for one key; never served past the caller's token. An answer that lives more than 30 seconds longer than the caller's token, or does not say how long it lives, is refused.
- sluis delegates for persons only. A robot on such a route gets a 403: a robot that needs a token of an audience asks the issuer for it itself.

This gives session something it did not have: with its own workload token it can act for any person whose token it receives, at the clients that name it. What bounds it is the issuer's `delegation` rows, and that session only exchanges a token it has verified for the route's own audience.

## Consequences

- A route whose audience is already a path URL of its own site now challenges with the path's document. **The proxy must route the paths under `/.well-known/oauth-protected-resource/` to session without a check**, or the client's next request fails.
- A site behind sluis needs a `resources` row for each such URL, byte for byte, with `ttl_cap` of 15 minutes or less: sluis gives an agent's access token 30 minutes by default, and session takes at most 15.
- An app behind an `exchange` route can take an agent that acts for a person. The deployment has to give session a workload token and add a `delegation` row on the target client.
- The delegated exchange is tested against a test double and at the wire, not against a running sluis.
- sluis exchanges a robot's workload token for a declared client, never for a resource URL, so a route that robots call lists that client in `bearer.audiences` beside its own URL.
- The `client` of a `session.bearer` audit record can now be up to 512 bytes, as long as a metadata document's URL.

## Roads not taken

| Road | Why not |
| --- | --- |
| A key in the site file that switches the path document on | The audience already says that the resource is a path of this site; a second key could only disagree with it |
| The client id in the identity header of every caller | A browser's client is session itself; the absence of the claim is what keeps apps unchanged |
| Client patterns or wildcards in the list | An exact list says what it takes; a pattern on a URL is easy to get wrong |
| Deciding on the token's scope | The issuer's scopes are not this site's permissions; policy and audience already decide |
| A plain exchange of the caller's token | sluis refuses it for every agent |
| Forwarding the caller's token upstream on an exchange route | One token would be valid beyond the audience it was made for ([0041](0041-session-as-the-single-login-component.md)) |
