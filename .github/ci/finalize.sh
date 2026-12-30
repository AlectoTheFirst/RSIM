#!/usr/bin/env bash
# Add the protected revision to the tested filesystem without recompiling it.
set -euo pipefail

version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
epoch=$(git log -1 --format=%ct)
for image in rsim rsim-collect; do
  docker image inspect "$image:ci" | jq -e 'length == 1 and (.[0] |
    .Os == "linux" and .Architecture == "amd64" and
    .Config.User == "65532:65532" and (.Config.OnBuild | length) == 0)' >/dev/null
  docker build --network none --pull=false --build-arg "SOURCE_DATE_EPOCH=$epoch" \
    --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
    --label "org.opencontainers.image.revision=$GITHUB_SHA" \
    --label "org.opencontainers.image.version=$version" \
    -t "$image:ci" - <<< "FROM $image:ci"
done
bash .github/ci/smoke.sh
docker image save rsim:ci rsim-collect:ci -o "$RUNNER_TEMP/ready.tar"
