{{- define "rsim.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "rsim.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else if contains (include "rsim.name" .) .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "rsim.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "rsim.dataClaim" -}}
{{- default (printf "%s-data" (include "rsim.fullname" .)) .Values.persistence.claimName -}}
{{- end -}}

{{- define "rsim.selectorLabels" -}}
app.kubernetes.io/name: {{ include "rsim.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "rsim.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{ include "rsim.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* An image reference: repository with the digest, else with the tag, else with the app version. */}}
{{- define "rsim.image" -}}
{{- if .digest -}}
{{ .repository }}@{{ .digest }}
{{- else -}}
{{ .repository }}:{{ default .appVersion .tag }}
{{- end -}}
{{- end -}}

{{- define "rsim.secretName" -}}
{{- default (printf "%s-db" (include "rsim.fullname" .)) .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "rsim.postgresHost" -}}
{{ include "rsim.fullname" . }}-postgres
{{- end -}}

{{- define "rsim.storeEnv" -}}
- name: RSIM_STORE_ENVELOPE
  value: /run/rsim-envelope/envelope.cms
- name: RSIM_STORE_PRIVATE_KEY
  value: /run/rsim-private/private.key
{{- end -}}

{{- define "rsim.storeKeyMounts" -}}
- name: snapshot-envelope
  mountPath: /run/rsim-envelope
  readOnly: true
- name: snapshot-private
  mountPath: /run/rsim-private
  readOnly: true
{{- end -}}

{{/* The environment of the inventory database URL. */}}
{{- define "rsim.databaseEnv" -}}
- name: RSIM_DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "rsim.secretName" . }}
      key: postgres-password
- name: RSIM_SECRET_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "rsim.secretName" . }}
      key: secret-key
      optional: true
- name: RSIM_INVENTORY_URL
  value: postgres://{{ .Values.postgres.username }}:$(RSIM_DB_PASSWORD)@{{ include "rsim.postgresHost" . }}:5432/{{ .Values.postgres.database }}
{{- end -}}

{{/* The origins of the server: the ingress host and api.publicOrigins. */}}
{{- define "rsim.publicOrigins" -}}
{{- $o := list -}}
{{- if .Values.ingress.enabled -}}
{{- $o = append $o (printf "%s://%s" (ternary "https" "http" .Values.ingress.tls.enabled) .Values.ingress.host) -}}
{{- end -}}
{{- range .Values.api.publicOrigins -}}
{{- $o = append $o . -}}
{{- end -}}
{{- toJson $o -}}
{{- end -}}

{{/* Both image references belong to the same chart version and publication receipt. */}}
{{- define "rsim.verifyRelease" -}}
{{- $r := .Values.verifiedRelease -}}
{{- $api := .Values.image -}}
{{- $collector := .Values.collector.image -}}
{{- if or (ne (toString $r.schema) "1") (ne $r.tag (printf "v%s" .Chart.Version)) (ne .Chart.AppVersion .Chart.Version) -}}
{{- fail "The selected release must match this chart and application version." -}}
{{- end -}}
{{- if or (not (regexMatch "^[0-9a-f]{40}$" $r.source)) (not (regexMatch "^[0-9a-f]{40}$" $r.tree)) (not (regexMatch "^[0-9a-f]{64}$" $r.chartSha256)) -}}
{{- fail "The release needs a source revision, verified tree and chart checksum." -}}
{{- end -}}
{{- if or (not (regexMatch "^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$" $r.repository)) (ne $r.workflow (printf "%s/.github/workflows/release.yml@refs/tags/%s" $r.repository $r.tag)) -}}
{{- fail "The release workflow must belong to this repository and tag." -}}
{{- end -}}
{{- $repo := printf "ghcr.io/%s/rsim" (lower (first (splitList "/" $r.repository))) -}}
{{- if or (ne $api.repository $repo) (ne $collector.repository (printf "%s-collect" $repo)) $api.tag $collector.tag -}}
{{- fail "Use both repositories from the release with no tag overrides." -}}
{{- end -}}
{{- if or (not (regexMatch "^sha256:[0-9a-f]{64}$" $api.digest)) (not (regexMatch "^sha256:[0-9a-f]{64}$" $collector.digest)) -}}
{{- fail "Both image digests are required." -}}
{{- end -}}
{{- if ne $r.receipt (printf "%s-%s" (trimPrefix "sha256:" $api.digest) (trimPrefix "sha256:" $collector.digest)) -}}
{{- fail "Image digests differ from the publication receipt." -}}
{{- end -}}
{{- if or (hasKey .Values.api.podAnnotations "rsim.dev/revision") (hasKey .Values.api.podAnnotations "rsim.dev/tree") -}}
{{- fail "Release annotations are set by the selected pair." -}}
{{- end -}}
{{- end -}}

{{- define "rsim.validate" -}}
{{- if hasKey .Values "verifiedRelease" -}}
{{- include "rsim.verifyRelease" . -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not .Values.ingress.host) -}}
{{- fail "ingress.enabled needs ingress.host" -}}
{{- end -}}
{{- if and .Values.ingress.enabled .Values.ingress.tls.enabled (not .Values.ingress.tls.secretName) -}}
{{- fail "ingress.tls.enabled needs ingress.tls.secretName" -}}
{{- end -}}
{{- range (include "rsim.publicOrigins" . | fromJsonArray) -}}
{{- if and (hasPrefix "https://" .) (not $.Values.api.trustedProxies) -}}
{{- fail (printf "the https origin %s needs api.trustedProxies: the address of the proxy that ends TLS" .) -}}
{{- end -}}
{{- end -}}
{{- if and (not .Values.secrets.existingSecret) (not .Values.secrets.postgresPassword) -}}
{{- fail "set secrets.existingSecret, or secrets.postgresPassword" -}}
{{- end -}}
{{- end -}}
