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
{{- if .root.Values.pilot -}}
  {{- if has .role (list "api" "backup") -}}
    {{- $mounts = append $mounts (dict "name" "copy" "claim" (printf "%s-copy" $prefix) "path" "/run/rsim/copy" "ro" (eq .role "backup")) -}}
  {{- end -}}
  {{- if eq .role "rotation" -}}
    {{- $mounts = append $mounts (dict "name" "checkpoints" "claim" (printf "%s-checkpoints" $prefix) "path" "/var/lib/rsim/checkpoints" "ro" false) -}}
  {{- end -}}
  {{- if eq .role "backup" -}}
    {{- $mounts = append $mounts (dict "name" "keys" "claim" (printf "%s-keys" $prefix) "path" "/run/rsim/keys" "ro" true) -}}
  {{- end -}}
  {{- if eq .role "key-release" -}}
    {{- $mounts = append $mounts (dict "name" "recovered" "claim" (printf "%s-recovered" $prefix) "path" "/var/lib/rsim/recovered" "ro" false) -}}
    {{- $mounts = append $mounts (dict "name" "custody" "claim" (printf "%s-custody" $prefix) "path" "/var/lib/rsim/custody" "ro" false) -}}
  {{- end -}}
  {{- range $m := $mounts -}}
    {{- if eq $m.name "handoff" -}}
      {{- $_ := set $m "ro" (ne $.role "key-release") -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- toJson $mounts -}}
{{- end -}}
