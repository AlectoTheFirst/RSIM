#!/usr/bin/env bash
set -euo pipefail

# Treat only an absent manifest as a new tag. Fail on authentication and transport errors.
manifest() {
  local data
  if data=$(docker buildx imagetools inspect "$1" --raw 2>"$RUNNER_TEMP/inspect-error"); then
    printf '%s\n' "$data"
  elif ! grep -Eiq 'manifest unknown|: not found|404 Not Found' "$RUNNER_TEMP/inspect-error"; then
    cat "$RUNNER_TEMP/inspect-error" >&2
    return 1
  fi
}

digest_of() {
  local digest
  digest=$(docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}') || return 1
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  echo "$digest"
}

echo '| Image | Commit | Digest |' >> "$GITHUB_STEP_SUMMARY"
echo '|---|---|---|' >> "$GITHUB_STEP_SUMMARY"
owner=$(printf '%s' "$GITHUB_REPOSITORY_OWNER" | tr '[:upper:]' '[:lower:]')
for image in rsim rsim-collect; do
  repo="ghcr.io/$owner/$image"
  sha_ref="$repo:$GITHUB_SHA"
  if [[ -n "$PUBLISHED" ]]; then
    digest="sha256:${PUBLISHED%%-*}"
    if [[ "$image" == rsim-collect ]]; then
      digest="sha256:${PUBLISHED##*-}"
    fi
    actual=$(digest_of "$sha_ref")
    [[ "$actual" == "$digest" ]] || { echo "Commit tag changed for $image" >&2; exit 1; }
  else
    config=$(docker image inspect "$image:ci" --format '{{.Id}}')
    existing=$(manifest "$sha_ref")
    if [[ -z "$existing" ]]; then
      docker tag "$image:ci" "$sha_ref"
      docker image push --platform linux/amd64 "$sha_ref"
    fi
    digest=$(digest_of "$sha_ref")
    docker buildx imagetools inspect "$repo@$digest" --raw |
      jq -e --arg config "$config" '.config.digest == $config' >/dev/null
  fi
  if [[ -n "$TAG" ]]; then
    tag_ref="$repo:$TAG"
    existing=$(manifest "$tag_ref")
    if [[ -z "$existing" ]]; then
      docker buildx imagetools create --prefer-index=false --tag "$tag_ref" "$repo@$digest"
    fi
    actual=$(digest_of "$tag_ref")
    [[ "$actual" == "$digest" ]] || { echo "Release tag mismatch for $image" >&2; exit 1; }
  fi
  echo "${image//-/_}_digest=$digest" >> "$GITHUB_OUTPUT"
  echo "| $image | $sha_ref | $digest |" >> "$GITHUB_STEP_SUMMARY"
  echo "${digest#sha256:}" >> "$RUNNER_TEMP/digests"
done
echo "receipt=$(paste -sd- "$RUNNER_TEMP/digests")" >> "$GITHUB_OUTPUT"
