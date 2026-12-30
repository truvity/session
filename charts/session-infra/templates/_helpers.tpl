{{- define "session-infra.name" -}}{{ default .Chart.Name .Values.nameOverride | trunc 40 | trimSuffix "-" }}{{- end }}
{{- define "session-infra.fullname" -}}
{{- if .Values.fullnameOverride }}{{ .Values.fullnameOverride | trunc 40 | trimSuffix "-" }}
{{- else if contains (include "session-infra.name" .) .Release.Name }}{{ .Release.Name | trunc 40 | trimSuffix "-" }}
{{- else }}{{ printf "%s-%s" .Release.Name (include "session-infra.name" .) | trunc 40 | trimSuffix "-" }}{{ end }}
{{- end }}
{{- define "session-infra.labels" -}}
app.kubernetes.io/name: {{ include "session-infra.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end }}

{{- define "session-infra.namespace" -}}{{ .Values.session.namespace | default .Release.Namespace }}{{- end }}
{{- define "session-infra.pgCluster" -}}{{ .Values.store.postgres.clusterName | default (printf "%s-db" (include "session-infra.fullname" .)) }}{{- end }}

{{/* What this release makes in AWS: "true" or "". */}}
{{- define "session-infra.makesTable" -}}{{ if and (eq .Values.store.type "dynamodb") .Values.store.dynamodb.create }}true{{ end }}{{- end }}
{{- define "session-infra.makesAws" -}}{{ if or (include "session-infra.makesTable" .) .Values.aws.roles.create .Values.aws.keys.create }}true{{ end }}{{- end }}

{{/* Whether session's data keys lie under the root (session.dataKeys): "true" or "false". */}}
{{- define "session-infra.underRoot" -}}{{ eq (toString .Values.session.dataKeys) "under-root" }}{{- end }}

{{/* The alias session looks for (its defaults): root or wrapping. */}}
{{- define "session-infra.alias" -}}
alias/{{ .root.Values.session.kmsAliasPrefix }}/{{ .root.Values.session.installation }}/{{ .slot }}
{{- end }}

{{/* What holds data or a key outlives this release. Helm leaves the object. Argo CD reads Helm's word as Delete=false alone and would
still prune an object that is no longer rendered (another store, another name), so it is told both. */}}
{{- define "session-infra.keepObject" -}}
helm.sh/resource-policy: keep
argocd.argoproj.io/sync-options: Prune=false,Delete=false
{{- end }}
{{/* The same in AWS: ACK leaves the resource when the object is deleted all the same. */}}
{{- define "session-infra.keep" -}}
{{ include "session-infra.keepObject" . }}
services.k8s.aws/deletion-policy: retain
services.k8s.aws/region: {{ .Values.aws.region }}
{{- end }}

{{/* The tags as a list, with the field names the AWS service uses. */}}
{{- define "session-infra.tags" -}}
{{- $out := list }}
{{- range $k, $v := .tags }}{{ $out = append $out (dict $.keyField $k $.valueField $v) }}{{ end }}
{{- toYaml $out }}
{{- end }}

{{/* IAM's limit is 64 characters, and a cut name could be another installation's. */}}
{{- define "session-infra.roleName" -}}
{{- $name := .role.name | default (printf "%s-%s-%s" .root.Values.aws.clusterName (include "session-infra.namespace" .root) .account) }}
{{- if gt (len $name) 64 }}{{ fail (printf "the role name %q is longer than 64 characters: set %s.name" $name .at) }}{{ end }}
{{- $name }}
{{- end }}

{{- define "session-infra.validate" -}}
{{- $v := .Values }}
{{- $d := $v.store.dynamodb }}
{{- $pg := $v.store.postgres }}
{{- $k := $v.aws.keys }}
{{- $underRoot := eq (include "session-infra.underRoot" .) "true" }}
{{- if and $underRoot (or $k.wrapping.key $k.wrapping.policy) }}{{ fail "session.dataKeys=under-root has no wrapping key: leave aws.keys.wrapping.key and aws.keys.wrapping.policy empty (a key that exists stays as it is)" }}{{ end }}
{{- if and $d.create (ne $v.store.type "dynamodb") }}{{ fail "store.dynamodb.create=true needs store.type=dynamodb" }}{{ end }}
{{- if not (or (eq $v.store.type "postgres") (include "session-infra.makesAws" .)) }}{{ fail "nothing to make: set store.type=postgres, or store.type=dynamodb with store.dynamodb.create=true, or aws.roles.create=true, or aws.keys.create=true" }}{{ end }}
{{- if and (eq $v.store.type "dynamodb") (not $d.table) }}{{ fail "store.dynamodb.table is required: the table's name" }}{{ end }}
{{- if and $d.create (hasPrefix "arn:" $d.table) }}{{ fail "store.dynamodb.table must be a name with store.dynamodb.create=true: an ARN is for a table made elsewhere" }}{{ end }}
{{- if hasPrefix "arn:" $d.table }}
{{- $arn := splitList ":" $d.table }}
{{- if and $v.aws.region (ne (index $arn 3) $v.aws.region) }}{{ fail (printf "store.dynamodb.table is in the region %s and aws.region is %s: session calls the table by its name in aws.region, so the role would be for another table" (index $arn 3) $v.aws.region) }}{{ end }}
{{- if and $v.aws.accountId (ne (index $arn 4) $v.aws.accountId) }}{{ fail (printf "store.dynamodb.table is in the account %s and aws.accountId is %s: session calls the table by its name in its own account, so the role would be for another table" (index $arn 4) $v.aws.accountId) }}{{ end }}
{{- end }}
{{- if eq $v.store.type "postgres" }}
{{- if ne (include "session-infra.namespace" .) .Release.Namespace }}{{ fail "session.namespace must be the namespace of this release with store.type=postgres: session reads the Secret that is made here" }}{{ end }}
{{- if and (eq (int $pg.instances) 1) (ne $pg.durability "none") }}{{ fail "store.postgres.instances=1 has no replica to wait for: set store.postgres.durability=none (for trials), or more instances" }}{{ end }}
{{- if gt (len (include "session-infra.pgCluster" .)) 50 }}{{ fail "store.postgres.clusterName is longer than 50 characters" }}{{ end }}
{{- end }}
{{- if and (include "session-infra.makesAws" .) (not $v.aws.region) }}{{ fail "aws.region is required: the region of the table, the keys and the EKS cluster" }}{{ end }}
{{- if $k.create }}
{{- if not $v.session.installation }}{{ fail "session.installation is required with aws.keys.create=true: session's `installation`, or its site's name. The keys' aliases are named after it" }}{{ end }}
{{- if or $k.root.key $k.wrapping.key }}{{ fail "aws.keys.root.key and aws.keys.wrapping.key name keys made elsewhere: leave them empty with aws.keys.create=true" }}{{ end }}
{{- else if or $k.root.policy $k.wrapping.policy }}{{ fail "aws.keys.root.policy and aws.keys.wrapping.policy are for keys made here: set them with aws.keys.create=true only" }}
{{- end }}
{{- if $v.aws.roles.create }}
{{- if not $v.aws.accountId }}{{ fail "aws.accountId is required with aws.roles.create=true: the twelve digits, quoted" }}{{ end }}
{{- if not $v.aws.clusterName }}{{ fail "aws.clusterName is required with aws.roles.create=true: the EKS cluster session runs in" }}{{ end }}
{{- if not $v.session.rootInstallation }}{{ fail "session.rootInstallation is required with aws.roles.create=true: session's keys.rootInstallation, character for character" }}{{ end }}
{{- if or (not $v.session.serviceAccount) (not $v.session.mintServiceAccount) (eq $v.session.serviceAccount $v.session.mintServiceAccount) }}{{ fail "session.serviceAccount and session.mintServiceAccount must be two names: the server and the minter need identities of their own" }}{{ end }}
{{- if not $k.create }}
{{- if not $k.root.key }}{{ fail "aws.keys.root.key is required with aws.roles.create=true and aws.keys.create=false: the ARN or the alias of the root key" }}{{ end }}
{{- if and (not $underRoot) $k.wrapping.enabled (not $k.wrapping.key) }}{{ fail "aws.keys.wrapping.key is required with aws.roles.create=true and aws.keys.create=false: the ARN or the alias of the wrapping key (or aws.keys.wrapping.enabled=false when it is not on KMS)" }}{{ end }}
{{- end }}
{{- end }}
{{- end }}
