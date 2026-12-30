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
    "${run[@]}" --help >/dev/null
  fi
done
