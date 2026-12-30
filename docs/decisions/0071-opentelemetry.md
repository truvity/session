# 0071. OpenTelemetry in every build: logs and metrics on, traces off, and nothing sent without an address

Status: proposed (the deployment's review is open)
Date: 2026-12-30

## Context

session had counters on `/metrics`, written by hand, and a log on stderr. An operator could not see how long a check takes, why sign-ins fail, whether the signing rings run dry, or how the store and the key service answer. atoom has a module for the official OpenTelemetry libraries, `atoom.id/otel`, with a hook on the calls of its ports and a filter for log lines.

session holds opened keys, tokens and what it knows of people. So what is added must not carry any of it, and must not tell how long one signature took.

## Decision

| Subject | Choice |
| --- | --- |
| Libraries | The official OpenTelemetry libraries through `atoom.id/otel`, at the version of the other atoom modules. In every build: no build tag, no second image |
| Default | Logs and metrics are on: sent once an address is set. Traces are off until `OTEL_TRACES_EXPORTER=otlp`. **Nothing leaves without an address**; `/metrics` needs none |
| Settings | The standard `OTEL_*` variables, one flag `--otel-allow-plain-http`, and the chart's block `telemetry`. With an address, a wrong value stops the start: a silent hole in the monitoring is found too late, and the libraries drop a wrong sampler, header or interval without a word, so session checks those itself. Without an address nothing is checked: a platform may set the variables in every program |
| A caller that goes away | The word `gone`, apart from failures and refusals, in checks, exchanges and sign-ins, there with the step that it waited for. Only when the call itself was cut off by it: a deadline, an answer of the issuer and a refusal already decided keep their own word. A client can cause it at will, so the alert on checks leaves it out |
| Existing metrics | The names, types, labels and the text of the page stay as they were, byte for byte at its head. session goes on writing its own metrics itself, new ones included; the library's part comes after them. So they depend neither on the library being on nor on its limit of series |
| New metrics | Counted in the core with atomics, read when somebody collects. Labels are the site and words of closed lists, and every such series exists from the start at 0. The list is in [telemetry.md](../telemetry.md#metrics) |
| Durations | Buckets in counters, **without a sum**, as atoom does for the ports of keys: a check can hold one signature, and the difference of two sums is its exact time. No exemplars, no smallest or largest value |
| Logs | stderr is unchanged. The copy that is sent goes through atoom's filter, and session does not widen it: its own fields (`site`, `purpose`, `kid`) are dropped. Messages are constants, held by `sloglint` |
| Spans | Seven names, of sign-in, exchange, refresh, logout and check; the site, the outcome and the reason. The core takes a function of two words, so no other value can get into a span. No span for work with keys. Times are whole milliseconds, rounded outwards |
| Incoming `traceparent` | Never read, and no setting to trust the proxy. The requests come from browsers and the proxies of session pass their headers on; to trust one, an operator would have to remove the header at the edge, and a mistake there lets a stranger choose trace ids and switch recording on. It can come later as a setting of its own |
| `serve` with a collector that is away | A check never waits. The stop waits at most 5 seconds |
| `mint` | Sends once at its end, at most 2 seconds; the result of the run does not depend on it |
| The other commands | `ring`, `site erase` and `check` take the flag where they take the flags of the service, and send nothing |
| AWS Lambda | Off, also with an address, and the start says so in a WARN line. The process is frozen between two requests, so a sender beside the requests is late or loses; to send before each answer would put the collector into the path of every request |
| Debug pages | The libraries register `/debug/vars` when a program loads. No listener serves the default mux, and the hardening replaces it besides. Tests hold both |
| The build tag `grpcnotrace` | Not set. It is safe here and saves 0.1 MB: session links gRPC anyway, for Envoy, and the pages that the tag removes are already taken off by the hardening |

## What it costs

Measured on 2026-12-30, Linux amd64, Go 1.27, on a machine with other load, so the times are rough and the allocations are exact. A check on the store in memory, the least of five runs:

| Check | Before | No address | Sending logs and metrics | Traces too |
| --- | --- | --- | --- | --- |
| A public route | 1.1 µs, 8 allocations | 1.1 µs, 8 | 1.2 µs, 8 | 3.8 µs, 35 |
| With a session | 0.42 ms, 612 | 0.50 ms, 780 | 0.55 ms, 780 | 0.71 ms, 845 |
| With the identity header | 0.84 ms, 614 | 0.50 ms, 782 | 0.57 ms, 781 | 1.10 ms, 848 |

The 168 allocations more come from the library's hook on the calls of the store and the keys, which makes the attributes of the metrics on `/metrics`. session's own spans cost none when traces are off. Without that hook a check is back at 613, and the metrics of the calls of the store and the keys are gone: keeping them is a choice. The row of the identity header shows how rough the times are.

| | Before | Now |
| --- | --- | --- |
| The executable | 41.0 MB | 45.9 MB |
| Resident memory of `serve`, one site | 60 MB | 70 MB; 73 MB sending with traces |
| The page of `/metrics`, one site | 1.4 kB | 47 kB, of which most are the buckets of the port calls |

## Consequences

- Not breaking. An environment that already has an `OTEL_EXPORTER_OTLP_*` address makes session send from this release on, and a wrong `OTEL_*` value then stops the start.
- A proxy whose timeout for a check is shorter than session's own hides a store that hangs: it shows as `gone`, which has no alert.
- A process that holds opened keys now holds an HTTP client of a collector too, when an address is set. What it can send is bounded by the filter, by closed lists and by a test that searches all of it for a person, a cookie, a token and a key id.
- **The spans of the store and of the audit transport have exact times**, and the work with a key happens between two of them. Who can read the traces learns about how long it took. That is a reason for the default, and the documentation says it.
- An operator who wants the fields of a line needs stderr, not the collector.

## Roads not taken

| Road | Why not |
| --- | --- |
| Move the existing counters to the library | Names, order and types would then depend on the library, and `OTEL_SDK_DISABLED` would empty `/metrics` |
| A histogram for the duration of a check | It has a sum |
| Put session's fields on the list of what is sent | The list is atoom's, one for all programs; a way around it in session would be a second filter to review |
| OTLP over gRPC | A second protocol for the same data; collectors take HTTP |
| Flush at the end of each Lambda invocation | Above |
