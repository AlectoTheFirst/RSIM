#!/usr/bin/env bash
# Cargo can put the test under either deps/ or a content-addressed build
# directory. Exercise the same installation layout in both cases.
set -euo pipefail
: "${RSIM_TEST_TABLE_DECODER:?select the built decoder}"
test -x "$RSIM_TEST_TABLE_DECODER"
test -x "$1"
root=$(mktemp -d)
cleanup() {
  test ! -f "$root/tests/history" || unlink "$root/tests/history"
  test ! -f "$root/rsim-table-decoder" || unlink "$root/rsim-table-decoder"
  rmdir "$root/tests" "$root"
}
mkdir "$root/tests"
trap cleanup EXIT
install -m 0555 "$RSIM_TEST_TABLE_DECODER" "$root/rsim-table-decoder"
install -m 0555 "$1" "$root/tests/history"
shift
"$root/tests/history" "$@"
