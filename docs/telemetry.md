# Telemetry: metrics, logs and traces

**Nothing leaves the process unless you set the address of a collector.** Without one, session writes its log to stderr and answers `GET /metrics` on the `--admin` listener, and opens no connection for telemetry.

With an address, `session serve` and `session mint` send to it over OTLP (`http/protobuf`), with the official OpenTelemetry libraries:

| Signal | Without an address | With an address |
| --- | --- | --- |
| Logs | stderr | stderr, unchanged, and a filtered copy to the collector |
| Metrics | `/metrics` of `serve` | `/metrics`, and to the collector |
| Traces | none | none, until `OTEL_TRACES_EXPORTER=otlp` |

The audit records are another thing and go another way: `--audit-*` ([install.md](install.md)). The decision is [0071](decisions/0071-opentelemetry.md).

## Settings

The settings are the standard environment variables, and one flag.

- **With an address, a wrong value stops the start**, for the signals that are sent. The error names the variable and never its value. That holds for the variables in the table and for `OTEL_EXPORTER_OTLP_PROTOCOL`, `OTEL_METRIC_EXPORT_TIMEOUT`, `OTEL_BSP_*` and `OTEL_BLRP_*`; `OTEL_RESOURCE_ATTRIBUTES` goes to the library as it is.
- **Without an address no variable stops the start**, also one that session could not do, such as `OTEL_EXPORTER_OTLP_PROTOCOL=grpc`: a platform may set the same variables in every program. One INFO line then says that nothing is sent.

| Variable | What |
| --- | --- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | The address, e.g. `https://collector.example.com:4318`; `/v1/logs`, `/v1/metrics` and `/v1/traces` are added. `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`, `..._METRICS_ENDPOINT` and `..._TRACES_ENDPOINT` are used as they are |
| `OTEL_LOGS_EXPORTER`, `OTEL_METRICS_EXPORTER` | `otlp` (the default) or `none`. `none` stops the sending; stderr and `/metrics` stay |
| `OTEL_TRACES_EXPORTER` | `otlp` switches traces on. The OpenTelemetry specification has them on by default, session has not |
| `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | Which part of the traces, e.g. `parentbased_traceidratio` and `0.1`. Also `always_on`, `always_off` and `traceidratio`, and the first two with `parentbased_` |
| `OTEL_EXPORTER_OTLP_HEADERS` | Headers of each request, e.g. an API key: `name=value`, with commas between them. Keep it in a secret |
| `OTEL_EXPORTER_OTLP_CERTIFICATE` | A file with the CA of the collector; `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE` and `..._CLIENT_KEY` for mTLS |
| `OTEL_EXPORTER_OTLP_TIMEOUT` | Milliseconds for one request, 10000 by default |
| `OTEL_METRIC_EXPORT_INTERVAL` | Milliseconds between two sendings of the metrics, a number without a unit, 60000 by default |
| `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES` | The service is `session` or `session-mint`, with its version. No host name and no process id is sent unless you name one here |
| `OTEL_SDK_DISABLED` | `true` switches all of it off. `/metrics` then has session's own metrics only |

- `OTEL_EXPORTER_OTLP_PROTOCOL` may only be `http/protobuf`. No proxy is taken from the environment, and no redirect is followed.
- **`http://` goes to a collector on the loopback only.** For a collector in the cluster without TLS give `--otel-allow-plain-http`. Then anybody on the way can read what is sent, the headers included.
- An environment that already has one of the address variables, for example from an operator that injects it, makes session send.

### In the chart

The block `telemetry` sets the same for `serve` and `mint`. Without `telemetry.endpoint` it renders nothing.

```yaml
telemetry:
  endpoint: https://collector.example.com:4318
  traces: true
  sampleRatio: 0.1
  headersSecret: {name: collector-key, key: headers}   # the value: api-key=...
  caConfigMap: {name: collector-ca, key: ca.crt}       # or caSecret
  resourceAttributes: {deployment.environment.name: test}
```

- `logs`, `metrics` and `traces` are separate switches: on, on and off.
- A collector in the cluster without TLS: `endpoint: http://collector.observability:4318` and `allowPlainHttp: true`.
- The chart adds the namespace, the name of the Deployment or CronJob, and the pod's name as `service.instance.id` of the server, so that two replicas are two series. `resourceAttributes` adds to them and wins over them.
- With `networkPolicy.egress.enabled`, `telemetry.egress.to` (NetworkPolicy peers) opens the way to the collector and is required. The rule has the port of the endpoint. A policy sees the port of the collector's pod: when its Service maps another one, set `telemetry.egress.port`.
- A variable of the same name in `extraEnv` or `mint.extraEnv` replaces the chart's.

## What is sent

### Metrics

Every metric below is on `/metrics` and goes to the collector under the same name. `site` is the name of the site. Where the other labels are words of a closed list, each series is there from the start, at 0. No label holds a person, an address, a path, a key id or a free text. The alerts of the chart are in [install.md](install.md#monitoring).

| Metric | Labels | What |
| --- | --- | --- |
| `session_checks_total` | `site`, `outcome`, `reason` | Checks. `unavailable` with the reason `gone` is a check whose caller went away before the answer, below |
| `session_check_duration_buckets_total` | `site`, `outcome` (`allow`, `deny`, `unavailable`), `le` | Checks that took at most `le` seconds |
| `session_login_required_total` | `site`, `cause` | Browser requests answered `login_required` |
| `session_signins_started_total` | `site` | Browsers sent to an issuer |
| `session_signins_total` | `site`, `outcome`, `reason` | Ends of a sign-in, below |
| `session_exchanges_total` | `site`, `outcome` (`ok`, `refused`, `gone`, `error`) | Token exchanges |
| `session_exchange_refused_total` | `site`, `code` | Exchanges that the issuer refused, by the error code of OAuth; one that is not on session's list is `other`. `invalid_client` means that nobody gets a token |
| `session_refreshes_total` | `site`, `outcome` (`ok`, `ended`, `refused`, `error`) | Refreshes. `ended` is a session that the issuer ended |
| `session_ring_last_generation_end_timestamp_seconds` | `site`, `purpose` | When the last signing pair of a ring ends, 0 without one. When it no longer moves, `session mint` does not run |
| `session_pair_open_refused_total` | `site`, `purpose`, `kind` (`invalid_ciphertext`, `access_denied`, `refused`) | Signing pairs that the root key refused to open |
| `session_audit_dropped_total` | `site` | Audit records that the transport did not take. A start that waits for its key store tries again, and a record lost in an attempt that failed is only an `ERROR` line in the log |
| `session_audit_disconnected` | none | 1 while the connection of `--audit-nats` is not up, otherwise 0. The other transports keep no connection of their own, so it is always 0 with them. While it is 1, a sign-in waits for up to 10 seconds, and is refused when the connection is away for longer. It is 1 for a moment at each ordinary reconnect. `/healthz` does not look at it |
| `session_idle_refresh_failed_total`, `session_exchange_cache_write_failed_total` | `site` | Writes of the store that failed and cost no request |
| `session_logout_revocation_failed_total`, `session_logout_skipped_late_total`, `session_logout_iat_ahead_total` | `site` | Logouts |
| `session_logout_unfinished_total` | `site` | Logouts that were given up before the sessions had ended: the issuer's ([decision 0072](decisions/0072-session-finishes-the-issuers-logout-itself.md)) and the person's own ([decision 0074](decisions/0074-session-finishes-the-persons-logout-too.md)) |
| `session_site_up`, `session_move_unfinished` | `site`; none | 1 or 0 |
| `session_items_skipped_total` | `site`, `kind` | Items of the store that a block left out ([key-rotation.md](key-rotation.md)) |
| `session_site_inflight_refused_total`, `session_site_unavailable_total`, `session_no_site_total` | `site`; `site`; none | Requests refused before a check |

The ends of a sign-in, `session_signins_total`:

| `outcome` | `reason` | What |
| --- | --- | --- |
| `ok` | empty | A session was made |
| `issuer` | `par`, `token` | The issuer did not serve the call, or refused session itself: also when it does not accept session's signature |
| `unavailable` | `store`, `key_store`, `rotate`, `audit` | session could not serve it: the session store, the key store (no data key), a data key that is gone from the store, or the audit log. With `audit`, nobody can sign in. `rotate` needs an operator ([SessionDataKeyMissing](how-to/alerts/sessiondatakeymissing.md)) |
| `gone` | `store`, `par`, `token` | The browser, or the proxy in front, went away while session waited: for the store, or for the issuer's answer to that call |
| `refused` | `issuer`, `state`, `binding`, `iss`, `issuer_error`, `code`, `id_token`, `nonce`, `azp`, `logged_out`, `other` | This one browser's sign-in is not good. Some of them are normal. But a sign-in also ends as `id_token` when session needs the issuer's key set and cannot fetch it: after a start, or when the issuer has a new signing key. Watch for a rise of it too, not only for `issuer` |

A sign-in that a person leaves at the issuer has no end: `session_signins_started_total` counts it and `session_signins_total` does not.

**`gone` is a caller that went away before what session waited for had answered.** A few are normal: a person closes the page. It is a word of its own because a client can cause it at will, and it is neither a failure nor a refusal; what was already decided or answered keeps its own word. Two rises mean more:

- `session_signins_total` with `gone` and `par` or `token`: the issuer is slower than people, or the proxy, wait.
- `session_checks_total` with `gone`: the proxy's timeout for a check is shorter than session's own. A store or an issuer that hangs then shows here and not as `store` or `exchange`, and the alert of the chart does not count it. [install.md](install.md#envoy) says how long the timeout must be. A proxy that sends its deadline along, as Envoy does over gRPC, may show as `store` instead.

`session_check_duration_buckets_total` is a counter with the bucket in a label, not a histogram, and has no sum: a check can hold one signature, and a sum read twice would tell its exact time. For a quantile:

```promql
histogram_quantile(0.99, sum by (site, le) (rate(session_check_duration_buckets_total{outcome="allow"}[5m])))
```

The libraries add their own, on `/metrics` and to the collector:

- The calls to the drivers, by `rpc_method` and outcome: `rpc_client_call_duration_seconds` for the store, for the source of the policy (`SourceService/Read`) and for the audit transport (`TransportService/Emit`); `atoom_rpc_duration_buckets_total` and `atoom_rpc_duration_count_total` (again without a sum) for the calls that use a key; and `atoom_rpc_errors_total` and `atoom_rpc_active` for all. At the collector the names have dots: `rpc.client.call.duration`.
- `target_info` on `/metrics`: a series with the service, its version and what `OTEL_RESOURCE_ATTRIBUTES` holds, as labels. Whoever reads `/metrics` reads those.
- Nothing about the requests of browsers, nothing for a site, and nothing about the Go process: no memory, no goroutines. Take those from the platform.

`session mint` has no listener. It sends its metrics, the calls of the store and of the key service, once at its end.

### Logs

stderr has every line, as before. The copy that is sent goes through a filter that session does not widen:

- The message goes as it is. session's messages are constant sentences, and a lint check holds them to it.
- A field goes only when its name is on the list of the library, and its value has the shape that the list says: a number, a duration, a word of a closed list. Of session's fields that is little, mainly `status` and some words of `reason`.
- **Every other field stays on stderr alone:** `site`, `purpose`, `kid`, `host`, the addresses. An error goes as its class, never its text.

So the copy says that something happened and when, and stderr says the rest. Collect stderr too where you need it.

The lines about lost audit records and about the connection to NATS are on [the page of the alert SessionAuditDropped](how-to/alerts/sessionauditdropped.md#step-1-see-whether-it-goes-on).

### Traces

Off by default. When they are on, session makes these spans:

`session.check`, `session.exchange`, `session.refresh`, `session.sign_in.login`, `session.sign_in.callback`, `session.logout`, `session.back_channel_logout`

Each has the site, the outcome and the reason, words of session's own lists, and nothing else. The calls of the store, of the source of the policy and of the audit transport are spans of their own, with the name of the procedure. A store item that is not there is a span with the status `not_found`, marked as an error; that is normal for a request without a session.

- **No span for work with a key.** session's own spans begin and end on a whole millisecond, rounded outwards. **The spans of the store and of the audit transport have exact times**, though, and signing or opening happens in the gaps between them. Who reads the traces can thus learn about how long one such operation took, more closely than from the metrics. That is a reason why traces are off by default; give the traces to people you trust with it.
- **An incoming `traceparent` is ignored.** The requests come from browsers, and a proxy passes their headers on, so a stranger could choose the trace id and have each of their requests recorded. There is no setting to trust the proxy, so session's traces do not join those of the gateway.
- session sends no `traceparent` to an issuer.

## What is never sent

Not in a metric, not in a span, and not in a field of a log line:

- the subject, the name, the email or a group of a person;
- a cookie, a token, a session id, a key, a key id;
- the address of a client, a host, a path or a query;
- the text of an error, or what an issuer answered;
- the exact time of a single signature or key operation in a metric. No exemplar, no smallest or largest value.

A test runs a whole sign-in, a check, an exchange and a logout with all three signals on, and searches everything the collector received for the person, the cookie, the tokens and the key ids.

## When the collector is away

Nothing waits for it and nothing fails:

- **A check never waits.** Sending runs beside the requests. A full queue drops, and stderr has every line anyway.
- **The stop of `serve`** waits at most 5 seconds to send what is left.
- **`mint` sends once at its end**, for at most 2 seconds, and its exit code does not depend on it.
- The log of session says so in a WARN line, at most once a minute, with the kind of the fault and no address.

## On AWS Lambda

**Nothing is sent, also with an address.** Lambda freezes the process between two requests, so what waits to be sent is late or lost, and to send before each answer would make each request wait for the collector. session says once, in a WARN line at the start, that an address is set and not used. The log on stderr reaches CloudWatch as before ([lambda.md](lambda.md)).

## Debug pages

The libraries register `/debug/vars` and two pages of gRPC when a program loads. No listener of session serves them, and the hardening at the start removes them besides.
