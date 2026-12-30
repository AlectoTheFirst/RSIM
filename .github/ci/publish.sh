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

require_digest() {
  local actual
  actual=$(digest_of "$1")
  [[ "$actual" == "$2" ]] || { echo "Digest mismatch for $1" >&2; exit 1; }
}

require_config() {
  docker buildx imagetools inspect "$1" --raw |
    jq -e --arg config "$2" '.config.digest == $config' >/dev/null
}

owner=$(printf '%s' "$GITHUB_REPOSITORY_OWNER" | tr '[:upper:]' '[:lower:]')
images=(rsim rsim-collect)
digests=("" "")
configs=("" "")
if [[ -n "$PUBLISHED" ]]; then
  [[ "$PUBLISHED" =~ ^[0-9a-f]{64}-[0-9a-f]{64}$ ]] || exit 1
  digests=("sha256:${PUBLISHED%%-*}" "sha256:${PUBLISHED##*-}")
fi

# Check both repositories before the first write. An existing release
# without a commit tag can only be reused if its config matches the build.
for i in 0 1; do
  image=${images[i]}
  repo="ghcr.io/$owner/$image"
  sha_ref="$repo:$GITHUB_SHA"
  if [[ -n "$PUBLISHED" ]]; then
    require_digest "$sha_ref" "${digests[i]}"
  else
    configs[i]=$(docker image inspect "$image:ci" --format '{{.Id}}')
    existing=$(manifest "$sha_ref")
    if [[ -n "$existing" ]]; then
      digests[i]=$(digest_of "$sha_ref")
      require_config "$repo@${digests[i]}" "${configs[i]}"
    fi
  fi
  if [[ -n "$TAG" ]]; then
    existing=$(manifest "$repo:$TAG")
    if [[ -n "$existing" ]]; then
      if [[ -z "${digests[i]}" ]]; then
        digests[i]=$(digest_of "$repo:$TAG")
        require_config "$repo@${digests[i]}" "${configs[i]}"
      else
        require_digest "$repo:$TAG" "${digests[i]}"
      fi
    fi
  fi
done

# Recheck a missing tag just before creating it. A retry can resume at
# either commit tag or either release tag.
ensure_tag() {
  local ref=$1 source=$2 digest=$3 existing
  existing=$(manifest "$ref")
  if [[ -z "$existing" ]]; then
    docker buildx imagetools create --prefer-index=false --tag "$ref" "$source@$digest"
  fi
  require_digest "$ref" "$digest"
}

for i in 0 1; do
  image=${images[i]}
  repo="ghcr.io/$owner/$image"
  sha_ref="$repo:$GITHUB_SHA"
  if [[ -z "${digests[i]}" ]]; then
    existing=$(manifest "$sha_ref")
    if [[ -z "$existing" ]]; then
      docker tag "$image:ci" "$sha_ref"
      docker image push --platform linux/amd64 "$sha_ref"
    fi
    digests[i]=$(digest_of "$sha_ref")
    require_config "$repo@${digests[i]}" "${configs[i]}"
  elif [[ -z "$PUBLISHED" ]]; then
    ensure_tag "$sha_ref" "$repo" "${digests[i]}"
  fi
done

for i in 0 1; do
  require_digest "ghcr.io/$owner/${images[i]}:$GITHUB_SHA" "${digests[i]}"
done
if [[ -n "$TAG" ]]; then
  for i in 0 1; do
    repo="ghcr.io/$owner/${images[i]}"
    ensure_tag "$repo:$TAG" "$repo" "${digests[i]}"
  done
fi

for i in 0 1; do
  repo="ghcr.io/$owner/${images[i]}"
  require_digest "$repo:$GITHUB_SHA" "${digests[i]}"
  if [[ -n "$TAG" ]]; then
    require_digest "$repo:$TAG" "${digests[i]}"
  fi
done

printf '%s\n' "${digests[@]#sha256:}" > "$RUNNER_TEMP/digests"
echo '| Image | Commit | Digest |' >> "$GITHUB_STEP_SUMMARY"
echo '|---|---|---|' >> "$GITHUB_STEP_SUMMARY"
for i in 0 1; do
  image=${images[i]}
  echo "${image//-/_}_digest=${digests[i]}" >> "$GITHUB_OUTPUT"
  echo "| $image | ghcr.io/$owner/$image:$GITHUB_SHA | ${digests[i]} |" >> "$GITHUB_STEP_SUMMARY"
done
echo "receipt=$(paste -sd- "$RUNNER_TEMP/digests")" >> "$GITHUB_OUTPUT"
