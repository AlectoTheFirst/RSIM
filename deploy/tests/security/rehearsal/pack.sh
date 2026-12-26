#!/usr/bin/env bash
# Cargo invokes the runner in each crate's directory with its exact test binary.
set -euo pipefail
if [[ $1 == --stage ]]; then
  crate=${PWD##*/}
  case "$crate" in
    rsim-api|rsim-inventory) install -m 0555 "$2" "$RSIM_TEST_BUNDLE/${crate#rsim-}" ;;
    *) exit 1 ;;
  esac
  shift
  exec "$@" > /dev/null
fi
out=${1:?new staging directory}
test "${out:0:1}" = /
mkdir -m 755 "$out"
bin="${CARGO_TARGET_DIR:-"$PWD/target"}/debug"
RSIM_TEST_BUNDLE="$out" CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="bash $(realpath "$0") --stage" \
  cargo test --locked -p rsim-api -p rsim-inventory --test integration -- --list
test -x "$out/api"
test -x "$out/inventory"
install -m 0555 "$bin"/{rsim-migrate,rsim-authority,rsim-table-decoder,examples/pilot_estate} "$out/"
install -m 0444 deploy/tests/security/{postgres.sh,rehearsal/run.sh} "$out/"
(cd "$out" && sha256sum ./* > SHA256SUMS)
chmod 0444 "$out/SHA256SUMS"
