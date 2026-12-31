{{- define "session.name" -}}{{ default .Chart.Name .Values.nameOverride | trunc 40 | trimSuffix "-" }}{{- end }}
{{- define "session.fullname" -}}
{{- if .Values.fullnameOverride }}{{ .Values.fullnameOverride | trunc 40 | trimSuffix "-" }}
{{- else if contains (include "session.name" .) .Release.Name }}{{ .Release.Name | trunc 40 | trimSuffix "-" }}
{{- else }}{{ printf "%s-%s" .Release.Name (include "session.name" .) | trunc 40 | trimSuffix "-" }}{{ end }}
{{- end }}
{{- define "session.selector" -}}
app.kubernetes.io/name: {{ include "session.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "session.labels" -}}
{{ include "session.selector" . }}
app.kubernetes.io/version: {{ .Values.images.session.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}
{{/* The labels of an object that takes labels of its own (the PodMonitor, the rules): those of the chart, then commonLabels and
     the object's own, which win over commonLabels. */}}
{{- define "session.labelsAnd" -}}
{{- $v := deepCopy .root.Values }}
{{- $_ := set $v "commonLabels" (dict) }}
{{- include "session.labels" (dict "Values" $v "Chart" .root.Chart "Release" .root.Release) }}
{{- with merge (deepCopy (.own | default dict)) (.root.Values.commonLabels | default dict) }}
{{ toYaml . }}
{{- end }}
{{- end }}
{{- define "session.image" -}}
{{- $i := .Values.images.session }}
{{- $digest := required "images.session.digest is required: the sha256:... of the image (a published chart carries it)" $i.digest }}
{{- $i.registry }}/{{ $i.repository }}@{{ $digest }}
{{- end }}
{{- define "session.saName" -}}
{{- if .Values.serviceAccount.create }}{{ .Values.serviceAccount.name | default (include "session.fullname" .) }}
{{- else }}{{ required "serviceAccount.name is required with serviceAccount.create=false" .Values.serviceAccount.name }}{{ end }}
{{- end }}
{{- define "session.mintSaName" -}}
{{- if .Values.mint.serviceAccount.create }}{{ .Values.mint.serviceAccount.name | default (printf "%s-mint" (include "session.fullname" .)) }}
{{- else }}{{ required "mint.serviceAccount.name is required with mint.serviceAccount.create=false" .Values.mint.serviceAccount.name }}{{ end }}
{{- end }}

{{/* A sidecar's image is required, and by digest. */}}
{{- define "session.byDigest" -}}
{{- if not (regexMatch "@sha256:[0-9a-f]{64}$" (.spec.image | default "")) }}{{ fail (printf "%s is required, by digest (name@sha256:...)" .at) }}{{ end }}
{{- end }}

{{/* Whether the data keys lie under the root (keys.dataKeys): "true" or "false". */}}
{{- define "session.underRoot" -}}{{ eq (toString .Values.keys.dataKeys) "under-root" }}{{- end }}

{{/* A driver does nothing without its arguments, and the chart does not guess them. */}}
{{- define "session.withArgs" -}}
{{- if not .spec.args }}{{ fail (printf "%s is required: the driver's arguments, e.g. [serve, --socket, PATH, ...]" .at) }}{{ end }}
{{- end }}

{{/* "true" when the NATS token is a projected one, else empty. `helm upgrade --reuse-values` from an older chart gives no
     audit.nats.serviceAccountToken at all, and likewise none of the other values that came later: every use of one reads so. */}}
{{- define "session.natsToken" -}}{{ if (.Values.audit.nats.serviceAccountToken | default dict).enabled }}true{{ end }}{{- end }}

{{- define "session.validate" -}}
{{- $v := .Values }}
{{- range $k, $_ := $v.commonLabels }}
{{- if has $k (list "app.kubernetes.io/name" "app.kubernetes.io/instance" "app.kubernetes.io/component" "app.kubernetes.io/version" "app.kubernetes.io/managed-by" "helm.sh/chart") }}{{ fail (printf "commonLabels has %s: the chart sets this label itself" $k) }}{{ end }}
{{- end }}
{{- if and (eq $v.audit.transport "nats") (include "session.natsToken" .) }}
{{- if not $v.audit.nats.serviceAccountToken.audience }}{{ fail "audit.nats.serviceAccountToken.audience is required" }}{{ end }}
{{- if or $v.audit.nats.tokenSecret.name $v.audit.nats.credsSecret.name }}{{ fail "one credential for NATS: audit.nats.serviceAccountToken does not go with tokenSecret or credsSecret" }}{{ end }}
{{- end }}
{{- if eq (include "session.saName" .) (include "session.mintSaName" .) }}{{ fail "serviceAccount.name and mint.serviceAccount.name are the same: the server and the minter need identities of their own" }}{{ end }}
{{- if not (has $v.store.type (list "dynamodb" "postgres" "socket")) }}{{ fail "store.type is required: dynamodb, postgres or socket" }}{{ end }}
{{- if and (eq $v.store.type "dynamodb") (not $v.store.dynamodb.table) }}{{ fail "store.dynamodb.table is required" }}{{ end }}
{{- if eq $v.store.type "postgres" }}
{{- if not $v.store.postgres.existingSecret }}{{ fail "store.postgres.existingSecret is required" }}{{ end }}
{{- end }}
{{- if eq $v.store.type "socket" }}
{{- include "session.byDigest" (dict "at" "store.socket.sidecar.image" "spec" $v.store.socket.sidecar) }}
{{- include "session.withArgs" (dict "at" "store.socket.sidecar.args" "spec" $v.store.socket.sidecar) }}
{{- end }}
{{- if not $v.keys.rootInstallation }}{{ fail "keys.rootInstallation is required" }}{{ end }}
{{- $underRoot := eq (include "session.underRoot" .) "true" }}
{{- if $underRoot }}
{{- if $v.keys.wrapping }}{{ fail "keys.wrapping must be empty with keys.dataKeys=under-root (set wrapping: \"\"): there is no wrapping key, the data keys are under the root that keys.root names" }}{{ end }}
{{- range $v.keys.extra }}{{ if regexMatch "^([^=]*/)?wrapping=" . }}{{ fail (printf "keys.extra has %q: with keys.dataKeys=under-root there is no wrapping key, so take it away" .) }}{{ end }}{{ end }}
{{- range $v.extraArgs }}{{ if regexMatch "^(--?key=)?([^=]*/)?wrapping=" (toString .) }}{{ fail (printf "extraArgs has %q: with keys.dataKeys=under-root there is no wrapping key, so take it away" (toString .)) }}{{ end }}{{ end }}
{{- if eq (toString $v.keys.wraps) "first-form" }}{{ fail "keys.wraps=first-form does not go with keys.dataKeys=under-root: there are no wraps under the root, so leave keys.wraps at proven" }}{{ end }}
{{- end }}
{{- if and (eq (toString $v.keys.wraps) "first-form") (eq (toString $v.keys.entries) "proven") }}{{ fail "keys.wraps=first-form goes with keys.entries=unproven (docs/key-rotation.md)" }}{{ end }}
{{- if and (not $underRoot) (not (has $v.keys.wrapping (list "awskms" "socket" "software"))) }}{{ fail "keys.wrapping is required: awskms, socket or software" }}{{ end }}
{{- if not (has $v.keys.root.driver (list "awskms" "socket")) }}{{ fail "keys.root.driver is required: awskms or socket" }}{{ end }}
{{- if and (eq $v.keys.wrapping "software") (not $v.keys.software.existingClaim) }}{{ fail "keys.wrapping=software needs keys.software.existingClaim: every replica must use the same key files" }}{{ end }}
{{- if eq (include "session.usesKeySocket" .) "true" }}
{{- include "session.byDigest" (dict "at" "keys.socket.serveSidecar.image" "spec" $v.keys.socket.serveSidecar) }}
{{- include "session.withArgs" (dict "at" "keys.socket.serveSidecar.args" "spec" $v.keys.socket.serveSidecar) }}
{{- if eq $v.keys.root.driver "socket" }}
{{- include "session.byDigest" (dict "at" "keys.socket.mintSidecar.image" "spec" $v.keys.socket.mintSidecar) }}
{{- include "session.withArgs" (dict "at" "keys.socket.mintSidecar.args" "spec" $v.keys.socket.mintSidecar) }}
{{- end }}
{{- end }}
{{- if and (eq $v.keys.wrapping "software") (not (kindIs "invalid" $v.fsGroup)) }}{{ fail "keys.wrapping=software cannot have an fsGroup: it makes the key directory setgid, which the key files refuse. Prepare the claim for uid 65532 instead" }}{{ end }}
{{- if contains "@" $v.audit.nats.url }}{{ fail "audit.nats.url must not hold credentials (\"@\"): it becomes an argument of the pod. Use credsSecret or tokenSecret" }}{{ end }}
{{- if not (has $v.audit.transport (list "nats" "sqs" "socket" "stdout")) }}{{ fail "audit.transport is required: nats, sqs, socket or stdout" }}{{ end }}
{{- if and (eq $v.audit.transport "nats") (not (and $v.audit.nats.url $v.audit.nats.stream $v.audit.nats.subject)) }}{{ fail "audit.nats needs url, stream and subject" }}{{ end }}
{{- if and (eq $v.audit.transport "sqs") (not $v.audit.sqs.queueUrl) }}{{ fail "audit.sqs.queueUrl is required" }}{{ end }}
{{- if eq $v.audit.transport "socket" }}{{ include "session.byDigest" (dict "at" "audit.socket.sidecar.image" "spec" $v.audit.socket.sidecar) }}{{ end }}
{{- $src := 0 }}
{{- if $v.config.documents }}{{ $src = add1 $src }}{{ end }}
{{- if $v.config.existingConfigMap }}{{ $src = add1 $src }}{{ end }}
{{- if $v.config.appConfig }}{{ $src = add1 $src }}{{ end }}
{{- if ne (int $src) 1 }}{{ fail "exactly one of config.documents, config.existingConfigMap and config.appConfig" }}{{ end }}
{{- if and (gt (len $v.sites) 1) (not $v.installation) }}{{ fail "installation is required with two or more sites" }}{{ end }}
{{- if $v.config.documents }}
{{- if not $v.sites }}{{ if not (hasKey $v.config.documents "site") }}{{ fail "config.documents.site is required" }}{{ end }}{{ end }}
{{- range $v.sites }}{{ if not (hasKey $v.config.documents (printf "site-%s" .)) }}{{ fail (printf "config.documents.site-%s is required" .) }}{{ end }}{{ end }}
{{- end }}
{{- if not (or $v.checks.grpc $v.checks.http $v.checks.nginx) }}{{ fail "turn on at least one of checks.grpc, checks.http, checks.nginx" }}{{ end }}
{{- if and $v.actorToken.enabled (not $v.actorToken.audience) }}{{ fail "actorToken.audience is required" }}{{ end }}
{{- if and $v.networkPolicy.enabled (not $v.networkPolicy.proxyFrom) }}{{ fail "networkPolicy.proxyFrom is required: the peers of your proxy (or networkPolicy.enabled=false)" }}{{ end }}
{{- if and $v.monitoring.podMonitor.enabled $v.networkPolicy.enabled (not $v.networkPolicy.metricsFrom) }}{{ fail "networkPolicy.metricsFrom is required with monitoring.podMonitor.enabled: the peers of your Prometheus, which the NetworkPolicy would keep from /metrics (or networkPolicy.enabled=false)" }}{{ end }}
{{- if and $v.monitoring.rules.enabled (not (or $v.monitoring.podMonitor.enabled $v.monitoring.rules.job)) }}{{ fail "monitoring.rules.enabled needs monitoring.podMonitor.enabled, or monitoring.rules.job: the label job of the series that your own scrape makes" }}{{ end }}
{{- if and $v.monitoring.rules.enabled $v.monitoring.podMonitor.enabled (not (regexMatch "^(|1m|60s|[1-5]?[0-9]s)$" ($v.monitoring.podMonitor.interval | default ""))) }}{{ fail "monitoring.podMonitor.interval must be 1m or less, in whole seconds, with monitoring.rules.enabled: the alerts read windows of 5 minutes" }}{{ end }}
{{- $t := $v.telemetry }}
{{- if $t.endpoint }}
{{- $local := eq (include "session.telemetryLocal" .) "true" }}
{{- if and (hasPrefix "http://" $t.endpoint) (not $t.allowPlainHttp) (not $local) }}{{ fail "telemetry.endpoint is http://: what is sent could be read on the network. Use https://, or telemetry.allowPlainHttp=true for a collector in the cluster" }}{{ end }}
{{- if and $t.caSecret $t.caConfigMap }}{{ fail "one of telemetry.caSecret and telemetry.caConfigMap" }}{{ end }}
{{- if and (hasPrefix "http://" $t.endpoint) (or $t.caSecret $t.caConfigMap) }}{{ fail "a CA in telemetry goes with an https:// endpoint" }}{{ end }}
{{- if and $v.networkPolicy.enabled $v.networkPolicy.egress.enabled (not $local) (not $t.egress.to) }}{{ fail "telemetry.egress.to is required with networkPolicy.egress.enabled: the peers of the collector" }}{{ end }}
{{- end }}
{{- end }}

{{/* Whether the collector is in the pod itself. */}}
{{- define "session.telemetryLocal" -}}
{{- regexMatch "^https?://(localhost|127\\.0\\.0\\.1|\\[::1\\])(:|/|$)" .Values.telemetry.endpoint }}
{{- end }}

{{/* The environment of the telemetry, a list. It comes after what the installer sets in extraEnv, without the names that are there: a
     name is rendered once, and $(POD_NAME) reads only what stands before it. */}}
{{- define "session.telemetryEnv" -}}
{{- $v := .root.Values }}
{{- $t := $v.telemetry }}
{{- $name := include "session.fullname" .root }}
{{- $attributes := dict "k8s.namespace.name" .root.Release.Namespace }}
{{- if .mint }}{{ $_ := set $attributes "k8s.cronjob.name" (printf "%s-mint" $name) }}
{{- else }}{{ $_ := set $attributes "k8s.deployment.name" $name }}{{ $_ := set $attributes "service.instance.id" "$(POD_NAME)" }}{{ end }}
{{- range $k, $val := $t.resourceAttributes }}{{ $_ := set $attributes $k $val }}{{ end }}
{{- $pairs := list }}
{{- range $k, $val := $attributes }}{{ $pairs = append $pairs (printf "%s=%s" $k $val) }}{{ end }}
{{- if not .mint }}
- name: POD_NAME
  valueFrom: {fieldRef: {fieldPath: metadata.name}}
{{- end }}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ $t.endpoint | quote }}
- name: OTEL_LOGS_EXPORTER
  value: {{ ternary "otlp" "none" $t.logs }}
- name: OTEL_METRICS_EXPORTER
  value: {{ ternary "otlp" "none" $t.metrics }}
- name: OTEL_TRACES_EXPORTER
  value: {{ ternary "otlp" "none" $t.traces }}
{{- if and $t.traces (ne (float64 $t.sampleRatio) 1.0) }}
- name: OTEL_TRACES_SAMPLER
  value: parentbased_traceidratio
- name: OTEL_TRACES_SAMPLER_ARG
  value: {{ $t.sampleRatio | toString | quote }}
{{- end }}
{{- with $t.headersSecret }}
- name: OTEL_EXPORTER_OTLP_HEADERS
  valueFrom: {secretKeyRef: {name: {{ .name }}, key: {{ .key }}}}
{{- end }}
{{- if or $t.caSecret $t.caConfigMap }}
- name: OTEL_EXPORTER_OTLP_CERTIFICATE
  value: /etc/session-telemetry/ca.crt
{{- end }}
- name: OTEL_RESOURCE_ATTRIBUTES
  value: {{ join "," $pairs | quote }}
{{- end }}

{{- define "session.usesKeySocket" -}}
{{- $s := or (eq .Values.keys.wrapping "socket") (eq .Values.keys.root.driver "socket") }}
{{- range .Values.keys.extra }}{{ if hasSuffix "=socket" . }}{{ $s = true }}{{ end }}{{ end }}
{{- $s }}
{{- end }}

{{/* The flags that `serve`, `mint` and `ring` share. */}}
{{- define "session.commonArgs" -}}
{{- $v := .Values }}
{{- if $v.config.appConfig }}
- --source-appconfig={{ $v.config.appConfig }}
{{- else }}
- --config-dir=/etc/session
{{- end }}
{{- if $v.installation }}
- --installation={{ $v.installation }}
{{- end }}
{{- range $v.sites }}
- --site={{ . }}
{{- end }}
{{- if eq $v.store.type "dynamodb" }}
- --dynamodb-table={{ $v.store.dynamodb.table }}
{{- with $v.store.dynamodb.endpoint }}
- --dynamodb-endpoint={{ . }}
{{- end }}
{{- else if eq $v.store.type "postgres" }}
- --postgres-dsn-file=/etc/session-postgres/dsn
{{- with $v.store.postgres.schema }}
- --postgres-schema={{ . }}
{{- end }}
{{- else }}
- --store-socket={{ $v.store.socket.path }}
{{- end }}
- --root-installation={{ $v.keys.rootInstallation }}
- --root-key={{ $v.keys.root.driver }}{{ if and (eq $v.keys.root.driver "awskms") $v.keys.root.key }}:{{ $v.keys.root.key }}{{ end }}
{{- if eq (include "session.underRoot" .) "true" }}
- --data-keys=under-root
{{- else }}
{{- /* With --key-socket, a slot that --key does not name is on the socket, so the wrapping driver is always said. */}}
- --key=wrapping={{ $v.keys.wrapping }}
{{- end }}
{{- range $v.keys.extra }}
- --key={{ . }}
{{- end }}
{{- if eq (include "session.usesKeySocket" .) "true" }}
- --key-socket={{ $v.keys.socket.path }}
{{- end }}
{{- if eq $v.keys.wrapping "software" }}
- --key-dir=/var/lib/session-keys/state
{{- end }}
{{- range $v.keys.anchorClientAssertion }}
- --anchor-client-assertion={{ . }}
{{- end }}
{{- range $v.keys.overlapKeys }}
- --overlap-key={{ . }}
{{- end }}
- --wraps={{ $v.keys.wraps }}
- --entries={{ $v.keys.entries }}
{{- range $v.keys.revokedKids }}
- --revoked-kid={{ . }}
{{- end }}
{{- with $v.keys.kmsAliasPrefix }}
- --kms-alias-prefix={{ . }}
{{- end }}
{{- with $v.keys.kmsEndpoint }}
- --kms-endpoint={{ . }}
{{- end }}
{{- end }}

{{- define "session.auditArgs" -}}
{{- $a := .Values.audit }}
{{- if eq $a.transport "nats" }}
- --audit-nats={{ $a.nats.url }}
- --audit-nats-stream={{ $a.nats.stream }}
- --audit-nats-subject={{ $a.nats.subject }}
{{- with $a.nats.credsSecret.name }}
- --audit-nats-creds=/etc/session-nats/creds/file
{{- end }}
{{- if or $a.nats.tokenSecret.name (include "session.natsToken" .) }}
- --audit-nats-token-file=/etc/session-nats/token/file
{{- end }}
{{- with $a.nats.caSecret.name }}
- --audit-nats-tls-ca=/etc/session-nats/ca/file
{{- end }}
{{- else if eq $a.transport "sqs" }}
- --audit-sqs={{ $a.sqs.queueUrl }}
{{- else if eq $a.transport "socket" }}
- --audit-socket={{ $a.socket.path }}
{{- else }}
- --audit-stdout
{{- end }}
{{- with $a.scope }}
- --audit-scope={{ . }}
{{- end }}
{{- end }}

{{- define "session.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities:
  drop: [ALL]
{{- end }}

{{/* A sidecar as a native one (an init container that restarts), so that a Job ends when its main container does. */}}
{{- define "session.sidecar" -}}
{{- $c := deepCopy .spec }}
{{- $_ := set $c "name" .name }}
{{- $_ := set $c "restartPolicy" "Always" }}
{{- /* The installer's securityContext adds to the hardened one, field by field, capabilities too. */}}
{{- $sc := include "session.containerSecurity" .root | fromYaml }}
{{- range $k, $val := $c.securityContext }}
{{- if eq $k "capabilities" }}
{{- range $ck, $cv := $val }}{{ $_ := set $sc.capabilities $ck $cv }}{{ end }}
{{- else }}{{ $_ := set $sc $k $val }}{{ end }}
{{- end }}
{{- $_ := set $c "securityContext" $sc }}
{{- $_ := set $c "volumeMounts" (append ($c.volumeMounts | default list) (dict "name" .volume "mountPath" (dir .path))) }}
{{- toYaml (list $c) }}
{{- end }}

{{/* The pod of `serve` (mint false) or of `mint` (mint true). */}}
{{- define "session.podSpec" -}}
{{- $root := .root }}
{{- $v := $root.Values }}
{{- $mint := .mint }}
{{- $keySocket := eq (include "session.usesKeySocket" $root) "true" }}
{{- /* A minter opens no key but the root, so it needs a key sidecar only when the root is on the socket. */}}
{{- $keySidecar := and $keySocket (or (not $mint) (eq $v.keys.root.driver "socket")) }}
{{- $telemetryCA := and $v.telemetry.endpoint (or $v.telemetry.caSecret $v.telemetry.caConfigMap) }}
{{- $sa := ternary $v.mint.serviceAccount $v.serviceAccount $mint }}
serviceAccountName: {{ ternary (include "session.mintSaName" $root) (include "session.saName" $root) $mint }}
automountServiceAccountToken: {{ $sa.automountToken }}
enableServiceLinks: false
{{- with $v.imagePullSecrets }}
imagePullSecrets: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $v.priorityClassName }}
priorityClassName: {{ . }}
{{- end }}
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  {{- with $v.fsGroup }}
  fsGroup: {{ int . }}
  {{- end }}
  seccompProfile:
    type: RuntimeDefault
{{- if or (eq $v.store.type "socket") $keySidecar (and (not $mint) (eq $v.audit.transport "socket")) }}
initContainers:
{{- if eq $v.store.type "socket" }}
  {{- include "session.sidecar" (dict "root" $root "name" "store" "volume" "store-socket" "path" $v.store.socket.path "spec" $v.store.socket.sidecar) | nindent 2 }}
{{- end }}
{{- if $keySidecar }}
  {{- include "session.sidecar" (dict "root" $root "name" "key" "volume" "key-socket" "path" $v.keys.socket.path "spec" (ternary $v.keys.socket.mintSidecar $v.keys.socket.serveSidecar $mint)) | nindent 2 }}
{{- end }}
{{- if and (not $mint) (eq $v.audit.transport "socket") }}
  {{- include "session.sidecar" (dict "root" $root "name" "audit" "volume" "audit-socket" "path" $v.audit.socket.path "spec" $v.audit.socket.sidecar) | nindent 2 }}
{{- end }}
{{- end }}
containers:
  - name: {{ ternary "mint" "session" $mint }}
    image: {{ include "session.image" $root | quote }}
    imagePullPolicy: {{ $v.imagePullPolicy }}
    args:
      - {{ ternary "mint" "serve" $mint }}
      {{- include "session.commonArgs" $root | nindent 6 }}
      {{- if and $v.telemetry.endpoint $v.telemetry.allowPlainHttp }}
      - --otel-allow-plain-http
      {{- end }}
      {{- if not $mint }}
      {{- include "session.auditArgs" $root | nindent 6 }}
      - --listen=:8080
      - --admin=:9090
      - --check-grpc={{ if $v.checks.grpc }}:9001{{ end }}
      {{- if $v.checks.http }}
      - --check-http=:9002
      {{- end }}
      {{- if $v.checks.nginx }}
      - --check-nginx=:9003
      {{- end }}
      {{- with $v.storeTimeout }}
      - --store-timeout={{ . }}
      {{- end }}
      {{- with $v.exchangeTimeout }}
      - --exchange-timeout={{ . }}
      {{- end }}
      {{- if $v.siteMaxInflight }}
      - --site-max-inflight={{ int $v.siteMaxInflight }}
      {{- end }}
      {{- if $v.actorToken.enabled }}
      - --actor-token-file=/var/run/session-actor/token
      {{- end }}
      {{- range $v.extraArgs }}
      - {{ . | quote }}
      {{- end }}
      {{- end }}
    {{- $env := concat $v.extraEnv (ternary $v.mint.extraEnv list $mint) }}
    {{- if $v.telemetry.endpoint }}
    {{- $set := list }}{{ range $env }}{{ $set = append $set .name }}{{ end }}
    {{- range include "session.telemetryEnv" (dict "root" $root "mint" $mint) | fromYamlArray }}
    {{- if not (has .name $set) }}{{ $env = append $env . }}{{ end }}
    {{- end }}
    {{- end }}
    {{- with $env }}
    env: {{- toYaml . | nindent 6 }}
    {{- end }}
    securityContext: {{- include "session.containerSecurity" $root | nindent 6 }}
    {{- if not $mint }}
    ports:
      - {name: http, containerPort: 8080}
      {{- if $v.checks.grpc }}
      - {name: check-grpc, containerPort: 9001}
      {{- end }}
      {{- if $v.checks.http }}
      - {name: check-http, containerPort: 9002}
      {{- end }}
      {{- if $v.checks.nginx }}
      - {name: check-nginx, containerPort: 9003}
      {{- end }}
      - {name: admin, containerPort: 9090}
    startupProbe:
      httpGet: {path: /healthz, port: admin}
      periodSeconds: 5
      failureThreshold: 30
    readinessProbe:
      httpGet: {path: /healthz, port: admin}
      periodSeconds: 5
    livenessProbe:
      httpGet: {path: /healthz, port: admin}
      periodSeconds: 10
      failureThreshold: 6
    {{- if $v.preStopSleepSeconds }}
    lifecycle:
      preStop:
        sleep:
          seconds: {{ $v.preStopSleepSeconds }}
    {{- end }}
    {{- end }}
    resources: {{- toYaml (ternary $v.mint.resources $v.resources $mint) | nindent 6 }}
    volumeMounts:
      {{- if not $v.config.appConfig }}
      - {name: config, mountPath: /etc/session, readOnly: true}
      {{- end }}
      {{- if eq $v.store.type "postgres" }}
      - {name: postgres, mountPath: /etc/session-postgres, readOnly: true}
      {{- end }}
      {{- if eq $v.store.type "socket" }}
      - {name: store-socket, mountPath: {{ dir $v.store.socket.path }}}
      {{- end }}
      {{- if $keySidecar }}
      - {name: key-socket, mountPath: {{ dir $v.keys.socket.path }}}
      {{- end }}
      {{- if and (not $mint) (eq $v.keys.wrapping "software") }}
      - {name: software-keys, mountPath: /var/lib/session-keys}
      {{- end }}
      {{- if not $mint }}
      {{- if eq $v.audit.transport "socket" }}
      - {name: audit-socket, mountPath: {{ dir $v.audit.socket.path }}}
      {{- end }}
      {{- if eq $v.audit.transport "nats" }}
      {{- range $n, $s := dict "creds" $v.audit.nats.credsSecret "token" $v.audit.nats.tokenSecret "ca" $v.audit.nats.caSecret }}
      {{- if $s.name }}
      - {name: nats-{{ $n }}, mountPath: /etc/session-nats/{{ $n }}, readOnly: true}
      {{- end }}
      {{- end }}
      {{- if include "session.natsToken" $root }}
      - {name: nats-token, mountPath: /etc/session-nats/token, readOnly: true}
      {{- end }}
      {{- end }}
      {{- if $v.actorToken.enabled }}
      - {name: actor-token, mountPath: /var/run/session-actor, readOnly: true}
      {{- end }}
      {{- end }}
      {{- if $telemetryCA }}
      - {name: telemetry-ca, mountPath: /etc/session-telemetry, readOnly: true}
      {{- end }}
      {{- with concat $v.extraVolumeMounts (ternary $v.mint.extraVolumeMounts list $mint) }}
      {{- toYaml . | nindent 6 }}
      {{- end }}
volumes:
  {{- if not $v.config.appConfig }}
  - name: config
    configMap:
      name: {{ $v.config.existingConfigMap | default (include "session.fullname" $root) }}
  {{- end }}
  {{- if eq $v.store.type "postgres" }}
  - name: postgres
    secret:
      secretName: {{ $v.store.postgres.existingSecret }}
      defaultMode: 0444
      items: [{key: {{ $v.store.postgres.key }}, path: dsn}]
  {{- end }}
  {{- if eq $v.store.type "socket" }}
  - {name: store-socket, emptyDir: {}}
  {{- end }}
  {{- if $keySidecar }}
  - {name: key-socket, emptyDir: {}}
  {{- end }}
  {{- if and (not $mint) (eq $v.keys.wrapping "software") }}
  - name: software-keys
    persistentVolumeClaim:
      claimName: {{ $v.keys.software.existingClaim }}
  {{- end }}
  {{- if not $mint }}
  {{- if eq $v.audit.transport "socket" }}
  - {name: audit-socket, emptyDir: {}}
  {{- end }}
  {{- if eq $v.audit.transport "nats" }}
  {{- range $n, $s := dict "creds" $v.audit.nats.credsSecret "token" $v.audit.nats.tokenSecret "ca" $v.audit.nats.caSecret }}
  {{- if $s.name }}
  - name: nats-{{ $n }}
    secret:
      secretName: {{ $s.name }}
      defaultMode: 0444
      items: [{key: {{ $s.key }}, path: file}]
  {{- end }}
  {{- end }}
  {{- if include "session.natsToken" $root }}
  {{- with $v.audit.nats.serviceAccountToken }}
  - name: nats-token
    projected:
      defaultMode: 0444
      sources:
        - serviceAccountToken:
            audience: {{ .audience | quote }}
            expirationSeconds: {{ .expirationSeconds | default 3600 | int }}
            path: file
  {{- end }}
  {{- end }}
  {{- end }}
  {{- if $v.actorToken.enabled }}
  - name: actor-token
    projected:
      defaultMode: 0444
      sources:
        - serviceAccountToken:
            audience: {{ $v.actorToken.audience | quote }}
            expirationSeconds: {{ int $v.actorToken.expirationSeconds }}
            path: token
  {{- end }}
  {{- end }}
  {{- if $telemetryCA }}
  - name: telemetry-ca
    {{- with $v.telemetry.caSecret }}
    secret:
      secretName: {{ .name }}
      defaultMode: 0444
      items: [{key: {{ .key }}, path: ca.crt}]
    {{- end }}
    {{- with $v.telemetry.caConfigMap }}
    configMap:
      name: {{ .name }}
      defaultMode: 0444
      items: [{key: {{ .key }}, path: ca.crt}]
    {{- end }}
  {{- end }}
  {{- with concat $v.extraVolumes (ternary $v.mint.extraVolumes list $mint) }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
{{- with $v.affinity }}
affinity: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $v.nodeSelector }}
nodeSelector: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $v.tolerations }}
tolerations: {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{- define "session.podMeta" -}}
labels:
  {{- include "session.selector" .root | nindent 2 }}
  app.kubernetes.io/component: {{ .component }}
  {{- with merge (deepCopy (.root.Values.podLabels | default dict)) (.root.Values.commonLabels | default dict) }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
annotations:
  checksum/documents: {{ .root.Values.config.documents | toJson | sha256sum }}
  {{- with .root.Values.podAnnotations }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
{{- end }}
