{{- define "rsimdb.selector" -}}
app.kubernetes.io/name: rsim-database
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/component: postgres
rsim.io/installation: {{ .Values.installation | quote }}
rsim.io/zone: {{ .Values.zone | quote }}
{{- end -}}

{{- define "rsimdb.metadata" -}}
name: {{ .Release.Name }}
labels: {{- include "rsimdb.selector" . | nindent 2 }}
{{- end -}}

{{- define "rsimdb.validate" -}}
{{- $v := .Values -}}
{{- if or (gt (len .Release.Name) 48) (not (regexMatch "^[a-z][a-z0-9-]*$" .Release.Name)) -}}
  {{- fail "Use a database Service name of at most 48 characters starting with a letter." -}}
{{- end -}}
{{- if and (eq $v.networkPolicy "chart") (not $v.applicationNamespace) -}}
  {{- fail "Set the client namespace for the chart network policy." -}}
{{- end -}}
{{- if eq $v.zone "conversion" -}}
  {{- if $v.authorityAddress }}{{ fail "Do not attach a live authority during conversion." }}{{ end -}}
{{- else if and (eq $v.networkPolicy "chart") (or (not $v.authorityAddress) (eq $v.authorityAddress $v.serviceAddress)) -}}
  {{- fail "Set a separate source address for the independent authority." -}}
{{- end -}}
{{- if regexMatch "@sha256:0+$" $v.image -}}
  {{- fail "Pin the PostgreSQL image by digest." -}}
{{- end -}}
{{- if has $v.database (list "all" "sameuser" "samerole" "samegroup" "replication") -}}
  {{- fail "Use one explicit database name." -}}
{{- end -}}
{{- if and $v.installed (or (eq $v.storage.claim (printf "%s-%s-anchor" $v.installation $v.zone)) (not (contains "/rsim-postgres@sha256:" $v.image))) -}}
  {{- fail "Pin the installed postgres image and keep its verification key off the data claim." -}}
{{- end -}}
{{- range $type := list "profile" "proof" "tls" -}}
  {{- if eq $v.storage.claim (printf "%s-%s-postgres-%s" $v.installation $v.zone $type) -}}
    {{- fail "Use distinct data and control claims." -}}
  {{- end -}}
{{- end -}}
{{- if eq $v.storage.claimUID "00000000-0000-0000-0000-000000000000" -}}
  {{- fail "Bind the pre-provisioned data claim by UID." -}}
{{- end -}}
{{- range $v.evidence -}}
  {{- if regexMatch "^sha256:0+$" . }}{{ fail "Supply the signed evidence digest." }}{{ end -}}
{{- end -}}
{{- if and $v.replacementAudit (ne $v.zone "recovery") -}}
  {{- fail "Replacement audit requires the recovery zone." -}}
{{- end -}}
{{- $roles := dict "live" (list "api" "collector" "audit" "webhook" "migrator" "grant-admin" "backup" "git" "prune" "rotation" "demo-seed") "recovery" (list "restore" "verify-api") "conversion" (list "converter") -}}
{{- range $peer := $v.clients -}}
  {{- if and $v.replacementAudit (eq $peer.role "restore") -}}
    {{- fail "Retire the importer before enabling replacement audit." -}}
  {{- end -}}
  {{- if or (gt (len $peer.release) 48) (not (has $peer.role (index $roles $v.zone))) -}}
    {{- fail "Use only the database clients for this zone." -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "rsimdb.container" -}}
name: {{ ternary "preflight" "postgres" .init }}
image: {{ .root.Values.image | quote }}
imagePullPolicy: IfNotPresent
command: ["/usr/local/bin/rsim-pilot"]
args: [{{ ternary "preflight" "run" .init | quote }}, "--role", "postgres", "--profile", "/etc/rsim/profile.json"]
env:
  {{- with .root.Values.admissionWaitSeconds }}
  - {name: RSIM_ADMISSION_WAIT_SECONDS, value: {{ . | int | quote }}}
  {{- end }}
  - {name: RSIM_INSTALLATION, value: {{ .root.Values.installation | quote }}}
  - {name: RSIM_ZONE, value: {{ .root.Values.zone | quote }}}
  - {name: RSIM_WRITER_EPOCH, value: {{ .root.Values.storage.writerEpoch | int64 | quote }}}
  - name: RSIM_NAMESPACE
    valueFrom: {fieldRef: {fieldPath: metadata.namespace}}
  - {name: RSIM_DATABASE_NAME, value: {{ .root.Values.database | quote }}}
  - {name: RSIM_DATABASE_CLAIM, value: {{ .root.Values.storage.claim | quote }}}
  - {name: RSIM_DATABASE_CLAIM_UID, value: {{ .root.Values.storage.claimUID | quote }}}
  - {name: RSIM_DATABASE_CLASS, value: {{ .root.Values.storage.className | quote }}}
  {{- range $key, $digest := .root.Values.evidence }}
  - {name: RSIM_EVIDENCE_{{ upper $key }}, value: {{ $digest | quote }}}
  {{- end }}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: {drop: ["ALL"]}
resources: {{- toYaml .root.Values.resources | nindent 2 }}
volumeMounts:
  - {name: database, mountPath: /var/lib/postgresql/data, subPath: data, readOnly: {{ .init }}}
  - {name: configuration, mountPath: /etc/rsim-postgres, readOnly: true}
  {{- range $name := list "profile" "proof" }}
  - name: {{ $name }}
    mountPath: {{ ternary "/etc/rsim" "/run/rsim/proof" (eq $name "profile") }}
    readOnly: true
    {{- if $.root.Values.admissionWaitSeconds }}
    subPath: {{ ternary "preflight" "run" $.init }}
    {{- end }}
  {{- end }}
  - {name: tls, mountPath: /run/rsim/tls, readOnly: true}
  {{- if .root.Values.installed }}
  - {name: anchor, mountPath: /usr/local/share/rsim, readOnly: true}
  {{- end }}
{{- if not .init }}
ports:
  - {name: postgres, containerPort: 5432, protocol: TCP}
readinessProbe:
  exec:
    command: ["/usr/local/bin/rsim-pilot", "ready", "--role", "postgres", "--profile", "/etc/rsim/profile.json"]
  periodSeconds: 5
  timeoutSeconds: 3
{{- end }}
{{- end -}}
