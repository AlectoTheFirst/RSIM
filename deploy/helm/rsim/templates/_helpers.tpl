{{- define "rsim.fullname" -}}
{{- .Release.Name -}}
{{- end -}}

{{- define "rsim.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "rsim.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{ include "rsim.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "rsim.roleLabels" -}}
{{ include "rsim.selectorLabels" .root }}
app.kubernetes.io/component: {{ .role }}
{{- if .root.Values.database.release }}
rsim.io/installation: {{ .root.Values.installation | quote }}
rsim.io/zone: {{ .root.Values.zone | quote }}
{{- end }}
{{- end -}}

{{- define "rsim.metadata" -}}
name: {{ .name }}
labels:
  {{- include "rsim.labels" .root | nindent 2 }}
  app.kubernetes.io/component: {{ .role }}
{{- end -}}

{{/* Each job runs under a separate release. The service release never owns a migration. */}}
{{- define "rsim.roles" -}}
{{- $roles := list .Values.operation -}}
{{- if eq .Values.operation "serve" -}}
  {{- $roles = list "api" "audit" -}}
  {{- if .Values.collector }}{{ $roles = append $roles "collector" }}{{ end -}}
  {{- if .Values.webhook }}{{ $roles = append $roles "webhook" }}{{ end -}}
{{- else if eq .Values.operation "collect" -}}
  {{- $roles = list "collector" -}}
{{- else if eq .Values.operation "verify" -}}
  {{- $roles = list "verify-api" "verifier" -}}
{{- end -}}
{{- toJson $roles -}}
{{- end -}}

{{- define "rsim.context" -}}
{{- $root := .root -}}
{{- $grant := index (include "rsim.grants" $root | fromYaml) .role -}}
{{- if $root.Values.installed -}}
  {{/* The production services use scoped control sockets, not shared credentials. */}}
  {{- $_ := set $grant "files" (without $grant.files "seal" "signing" "delivery" "legacy") -}}
  {{- $_ := set $grant "targets" (without $grant.targets "authority" "audit" "legacy") -}}
  {{- if eq .role "collector" -}}
    {{- $_ := set $grant "files" (list "db" "control" "keys" "device-keys") -}}
  {{- else if eq .role "demo-seed" -}}
    {{- $_ := set $grant "files" (append $grant.files "device") -}}
  {{- else if eq .role "git" -}}
    {{- $_ := set $grant "files" (list "db" "control" "keys") -}}
    {{- $_ := set $grant "server" true -}}
  {{- else if eq .role "webhook" -}}
    {{- $_ := set $grant "files" (list "db" "control" "keys" "tls") -}}
  {{- else if eq .role "verify-api" -}}
    {{- $_ := set $grant "server" false -}}
  {{- end -}}
{{- else if $root.Values.pilot -}}
  {{- if has .role (list "collector" "verify-api") -}}
    {{- $_ := set $grant "server" false -}}
  {{- end -}}
  {{/* Pilot roles use their scoped control sockets and file keys. */}}
  {{- $_ := set $grant "files" (without $grant.files "seal" "signing" "delivery") -}}
  {{- if $grant.db -}}
    {{- $_ := set $grant "targets" (list "database") -}}
  {{- end -}}
{{- end -}}
{{- $name := printf "%s-%s" (include "rsim.fullname" $root) .role -}}
{{- $site := printf "%s-%s" $root.Values.installation $root.Values.zone -}}
{{- toJson (dict "role" .role "grant" $grant "name" $name "site" $site) -}}
{{- end -}}

{{- define "rsim.validate" -}}
{{- $v := .Values -}}
{{- if or (gt (len .Release.Name) 48) (contains "." .Release.Name) -}}
  {{- fail "The release name must be a DNS label of at most 48 characters." -}}
{{- end -}}
{{- if and $v.installed (or $v.pilot (not $v.database.release)) -}}
  {{- fail "The installed profile requires its own database release and excludes pilot images." -}}
{{- end -}}
{{- if and (not $v.installed) (or (eq $v.operation "stage") (not $v.authority)) -}}
  {{- fail "Use the installed profile for staging. The compatibility profile requires an authority endpoint." -}}
{{- end -}}
{{- $ops := dict "live" (list "stage" "serve" "api" "audit" "collect" "migrator" "grant-admin" "git" "backup" "prune" "rotation" "demo-seed") "recovery" (list "key-release" "restore" "verify") "conversion" (list "converter") -}}
{{- if and (has $v.operation (list "api" "audit")) (or (not (or $v.installed $v.pilot)) $v.collector $v.webhook) -}}
  {{- fail "Standalone api or audit requires the installed or pilot profile with the other services disabled." -}}
{{- end -}}
{{- if and (eq $v.operation "collect") (or (not (or $v.installed $v.pilot)) $v.collector) -}}
  {{- fail "Use collect with the installed or pilot profile and disable the service collector." -}}
{{- end -}}
{{- if and $v.pilot (or $v.devices $v.git $v.webhook (has $v.operation (list "git" "demo-seed" "prune" "converter"))) -}}
  {{- fail "Use recorded device replies and supported roles only in the isolated pilot." -}}
{{- end -}}
{{- if not (has $v.operation (index $ops $v.zone)) -}}
  {{- fail "The operation requires its own isolation zone." -}}
{{- end -}}
{{- if and (ne $v.zone "live") (or $v.apiProxy $v.callbackProxy $v.audit $v.git $v.webhook $v.collector $v.devices) -}}
  {{- fail "The isolated zone cannot include live destinations or services." -}}
{{- end -}}
{{- if or (and $v.verifyService (ne $v.zone "recovery")) (and $v.legacy (ne $v.zone "conversion")) -}}
  {{- fail "Recovery and conversion need independent endpoints." -}}
{{- end -}}
{{- if and (eq $v.networkPolicy "chart") (has $v.operation (list "serve" "api")) (not $v.apiProxy) -}}
  {{- fail "Set the trusted TLS proxy address." -}}
{{- end -}}
{{- if and (eq $v.networkPolicy "chart") $v.webhook (not $v.callbackProxy) -}}
  {{- fail "Set the trusted callback proxy address." -}}
{{- end -}}
{{- if and (eq $v.operation "verify") (not $v.verifyService) -}}
  {{- fail "Set the private verification service address." -}}
{{- end -}}
{{- if and (eq $v.operation "demo-seed") (ne $v.profile "demo") -}}
  {{- fail "Only the demo profile accepts a synthetic publication." -}}
{{- end -}}
{{- if and (eq $v.profile "demo") (or $v.collector $v.devices $v.git $v.webhook (has $v.operation (list "collect" "git"))) -}}
  {{- fail "The demo profile cannot contact live targets." -}}
{{- end -}}
{{- if and $v.collector (has $v.operation (list "stage" "demo-seed" "rotation" "prune" "migrator" "grant-admin")) -}}
  {{- fail "Stop and fence the collector before maintenance." -}}
{{- end -}}
{{- if $v.database.release -}}
  {{- $db := $v.database -}}
  {{- if or (gt (len $db.release) 48) (not (hasPrefix (printf "%s.%s.svc." $db.release $db.namespace) $db.host)) -}}
    {{- fail "Bind the database certificate host to its private Service and namespace." -}}
  {{- end -}}
{{- end -}}
{{- $addresses := list -}}
{{- $hosts := list -}}
{{- range $target := list "database" "authority" "audit" "git" "legacy" -}}
  {{- with (index $v $target) -}}
    {{- if or (has .address $addresses) (has .host $hosts) -}}
      {{- fail "Each target needs a separate address and server name." -}}
    {{- end -}}
    {{- $addresses = append $addresses .address -}}
    {{- $hosts = append $hosts .host -}}
  {{- end -}}
{{- end -}}
{{- range $peer := list $v.apiProxy $v.callbackProxy $v.verifyService -}}
  {{- if $peer -}}
    {{- if has $peer $addresses }}{{ fail "Use a separate address for each ingress peer." }}{{ end -}}
    {{- $addresses = append $addresses $peer -}}
  {{- end -}}
{{- end -}}
{{- range $v.devices -}}
  {{- if has .address $addresses }}{{ fail "A device cannot share a service address." }}{{ end -}}
{{- end -}}
{{- range $v.evidence -}}
  {{- if regexMatch "^sha256:0+$" . }}{{ fail "Supply the signed evidence digest." }}{{ end -}}
{{- end -}}
{{- $pins := list -}}
{{- range $role := include "rsim.roles" . | fromJsonArray -}}
  {{- $image := index $v.images $role -}}
  {{- if or (not $image) (regexMatch "@sha256:0+$" $image) -}}
    {{- fail (printf "Pin the %s image by digest." $role) -}}
  {{- end -}}
  {{- if $v.installed -}}
    {{- $name := default (printf "rsim-%s" $role) (index (dict "api" "rsim" "collector" "rsim-collect") $role) -}}
    {{- $pin := last (splitList "@" $image) -}}
    {{- if or (not (hasSuffix (printf "/%s" $name) (first (splitList "@" $image)))) (has $pin $pins) -}}
      {{- fail (printf "Use a separate release image for %s." $role) -}}
    {{- end -}}
    {{- $pins = append $pins $pin -}}
  {{- end -}}
  {{- $ctx := include "rsim.context" (dict "root" $ "role" $role) | fromJson -}}
  {{- range $target := $ctx.grant.targets -}}
    {{- if and (ne $target "verify-api") (not (index $v $target)) -}}
      {{- fail (printf "The %s role requires a %s destination." $role $target) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
