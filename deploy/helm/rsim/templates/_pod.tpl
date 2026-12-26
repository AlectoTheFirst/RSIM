{{- define "rsim.container" -}}
{{- $v := .root.Values -}}
{{- $listener := has .role (list "api" "webhook" "verify-api") -}}
name: {{ ternary "preflight" .role .init }}
image: {{ index $v.images .role | quote }}
imagePullPolicy: IfNotPresent
command: ["/usr/local/bin/rsim-pilot"]
args: [{{ ternary "preflight" "run" .init | quote }}, "--role", {{ .role | quote }}, "--profile", "/etc/rsim/profile.json"]
env:
  {{- with $v.admissionWaitSeconds }}
  - name: RSIM_ADMISSION_WAIT_SECONDS
    value: {{ . | int | quote }}
  {{- end }}
  - name: RSIM_INSTALLATION
    value: {{ $v.installation | quote }}
  - name: RSIM_ZONE
    value: {{ $v.zone | quote }}
  - name: RSIM_PROFILE
    value: {{ $v.profile | quote }}
  - name: RSIM_WRITER_EPOCH
    value: {{ $v.storage.writerEpoch | int64 | quote }}
  - name: RSIM_POD_UID
    valueFrom: { fieldRef: { fieldPath: metadata.uid } }
  - name: RSIM_NODE_NAME
    valueFrom: { fieldRef: { fieldPath: spec.nodeName } }
  - name: RSIM_NAMESPACE
    valueFrom: { fieldRef: { fieldPath: metadata.namespace } }
  {{- range $key, $digest := $v.evidence }}
  - name: RSIM_EVIDENCE_{{ upper $key }}
    value: {{ $digest | quote }}
  {{- end }}
  {{- if .grant.db }}
  {{- if $v.database.release }}
  - name: RSIM_INVENTORY_CLIENT_AUTH
    value: required
  {{- end }}
  - name: RSIM_INVENTORY_URL
    value: {{ printf "postgresql://%s@%s:5432/%s?sslmode=require" .grant.db $v.database.host $v.database.name | quote }}
  - name: RSIM_INVENTORY_PASSWORD_FILE
    value: /run/rsim/db/password
  - name: RSIM_INVENTORY_CA_FILE
    value: /run/rsim/db/ca.pem
  {{- end }}
  {{- if eq .role "backup" }}
  - name: PGPASSFILE
    value: /run/rsim/db/dump.pgpass
  {{- end }}
  {{- if has "authority" .grant.targets }}
  - name: RSIM_AUTHORITY_ENDPOINT
    value: {{ printf "%s:%d" $v.authority.host ($v.authority.port | int) | quote }}
  {{- end }}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: ["ALL"] }
resources: {{- toYaml $v.resources | nindent 2 }}
volumeMounts:
  - { name: tmp, mountPath: /tmp }
  {{- range $m := include "rsim.mounts" . | fromJsonArray }}
  - name: {{ $m.name }}
    mountPath: {{ $m.path }}
    {{- if and $v.admissionWaitSeconds (has $m.name (list "profile" "proof")) }}
    subPath: {{ ternary "preflight" "run" $.init }}
    {{- end }}
    readOnly: {{ or $.init $m.ro }}
  {{- end }}
{{- if and $listener (not .init) }}
ports:
  - { name: https, containerPort: 8787, protocol: TCP }
{{- end }}
{{- if and (or .grant.server $listener) (not .init) }}
readinessProbe:
  exec:
    command: ["/usr/local/bin/rsim-pilot", "ready", "--role", {{ .role | quote }}, "--profile", "/etc/rsim/profile.json"]
  periodSeconds: 5
  timeoutSeconds: 2
{{- end }}
{{- end -}}

{{- define "rsim.pod" -}}
{{- $v := .root.Values -}}
metadata:
  labels: {{- include "rsim.roleLabels" . | nindent 4 }}
  annotations:
    rsim.io/deployment: {{ $v.evidence.deployment | quote }}
    rsim.io/writer-epoch: {{ $v.storage.writerEpoch | int64 | quote }}
spec:
  restartPolicy: {{ if .grant.server }}Always{{ else }}Never{{ end }}
  serviceAccountName: {{ .name }}
  automountServiceAccountToken: false
  enableServiceLinks: false
  nodeSelector:
    kubernetes.io/os: linux
    kubernetes.io/hostname: {{ $v.storage.node | quote }}
    rsim.io.node-restriction.kubernetes.io/installation: {{ .site | quote }}
  securityContext:
    runAsNonRoot: true
    runAsUser: {{ .grant.uid }}
    runAsGroup: {{ if .grant.graph }}65532{{ else }}{{ .grant.uid }}{{ end }}
    {{- if and (or $v.pilot $v.installed) (eq .role "key-release") }}
    supplementalGroups: [65532]
    {{- else if and (or $v.pilot $v.installed) (eq .role "restore") }}
    supplementalGroups: [65517]
    {{- end }}
    seccompProfile: { type: RuntimeDefault }
  {{- if and $v.installed (has .role (list "api" "collector" "git")) }}
  dnsPolicy: ClusterFirst
  {{- else }}
  dnsPolicy: None
  dnsConfig:
    nameservers: ["127.0.0.1"]
  {{- end }}
  {{- if .grant.targets }}
  hostAliases:
    {{- range $target := .grant.targets }}
    {{- if eq $target "verify-api" }}
    - ip: {{ $v.verifyService | quote }}
      hostnames: ["verify-api.rsim.invalid"]
    {{- else if ne $target "devices" }}
    {{- $endpoint := index $v $target }}
    - ip: {{ $endpoint.address | quote }}
      hostnames: [{{ $endpoint.host | quote }}]
    {{- end }}
    {{- end }}
  {{- end }}
  initContainers:
    - {{- include "rsim.container" (merge (dict "init" true) .) | nindent 6 }}
  containers:
    - {{- include "rsim.container" (merge (dict "init" false) .) | nindent 6 }}
  volumes:
    - name: tmp
      emptyDir: { medium: Memory, sizeLimit: 32Mi }
    {{- range $m := include "rsim.mounts" . | fromJsonArray }}
    - name: {{ $m.name }}
      persistentVolumeClaim:
        claimName: {{ $m.claim | quote }}
        readOnly: {{ $m.ro }}
    {{- end }}
{{- end -}}
