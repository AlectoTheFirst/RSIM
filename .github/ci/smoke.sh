#!/usr/bin/env bash
set -euo pipefail

for binary in rsim rsim-api rsim-inventory rsim-collect; do
  target=rsim
  if [[ "$binary" == rsim-collect ]]; then
    target=rsim-collect
  fi
  run=(docker run --rm --network none --read-only --cap-drop ALL
       --security-opt no-new-privileges --entrypoint "/usr/local/bin/$binary" "$target:ci")
  if [[ "$binary" == rsim-api ]]; then
    "${run[@]}" --openapi | cmp - crates/rsim-api/openapi.json
  else
    help=$("${run[@]}" --help)
    grep -Eq "^Usage: $binary( |$)" <<< "$help"
    case "$binary" in
      rsim) verb=path ;;
      rsim-inventory) verb=migrate ;;
      rsim-collect) verb=run ;;
    esac
    grep -Eq "^[[:space:]]+$verb[[:space:]]" <<< "$help"
  fi
done
