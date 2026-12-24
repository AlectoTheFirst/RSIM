{{/* The storage controller supplies these claims. Helm never creates or deletes storage. */}}
{{- define "rsim.mounts" -}}
{{- $prefix := printf "%s-%s" .site .role -}}
{{- $mounts := list -}}
{{- range $file := concat (list "profile" "proof") .grant.files -}}
  {{- $path := ternary "/etc/rsim" (printf "/run/rsim/%s" $file) (eq $file "profile") -}}
  {{- $mounts = append $mounts (dict "name" $file "claim" (printf "%s-%s" $prefix $file) "path" $path "ro" true) -}}
{{- end -}}
{{- if .grant.graph -}}
  {{- $mounts = append $mounts (dict "name" "store" "claim" (printf "%s-store" $prefix) "path" "/var/lib/rsim/store" "ro" (eq .grant.graph "read")) -}}
  {{- if eq .grant.graph "write" -}}
    {{- $mounts = append $mounts (dict "name" "fence" "claim" (printf "%s-fence" .site) "path" "/var/lib/rsim/fence" "ro" false) -}}
  {{- end -}}
{{- end -}}
{{- with .grant.archive -}}
  {{- $mounts = append $mounts (dict "name" "archive" "claim" (printf "%s-archive" $.site) "path" "/var/lib/rsim/archive" "ro" (eq . "read")) -}}
{{- end -}}
{{- if eq .role "converter" -}}
  {{- $mounts = append $mounts (dict "name" "source" "claim" (printf "%s-source" $prefix) "path" "/var/lib/rsim/legacy" "ro" true) -}}
{{- end -}}
{{- toJson $mounts -}}
{{- end -}}
