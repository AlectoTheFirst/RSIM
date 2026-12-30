#!/usr/bin/env bash
# Exit 3 only for a missing release. A retry must reproduce every asset.
set -euo pipefail
if ! gh api --include "repos/$GITHUB_REPOSITORY/releases/tags/$TAG" > "$RUNNER_TEMP/release-status"; then
  if head -n 1 "$RUNNER_TEMP/release-status" | grep -Eq '^HTTP/[^ ]+ 404([[:space:]]|$)'; then
    exit 3
  fi
  exit 1
fi

previous=$(mktemp -d "$RUNNER_TEMP/previous.XXXXXXXX")
gh release download "$TAG" --dir "$previous" --pattern 'release.json' --pattern 'rsim-*.tgz' --pattern 'SHA256SUMS' || exit 1
for asset in release.json "rsim-$VERSION.tgz" SHA256SUMS; do
  cmp "$RUNNER_TEMP/dist/$asset" "$previous/$asset"
done
