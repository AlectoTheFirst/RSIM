#!/usr/bin/env bash
# Use a dedicated test database and output directory for each run.
set -euo pipefail
umask 077
out=${1:?new output directory required}
test ! -e "$out"
test -n "${RSIM_TEST_DATABASE_URL:?synthetic database fixture required}"
tools=$(cd "$(dirname "$0")" && pwd)
target=${CARGO_TARGET_DIR:-"$PWD/target"}
mkdir -p "$target"
df -h "$target"
test "$(df -Pm "$target" | awk 'END{print $4}')" -ge 20480
mkdir -m 700 "$out"
cargo build --locked -p rsim-store --bin rsim-table-decoder
export RSIM_TEST_TABLE_DECODER="$(cd "$target" && pwd)/debug/rsim-table-decoder"
cargo test --locked -p rsim-collect --lib -- protected::tests::capacity::protected_router_estate \
    --ignored --exact --nocapture --test-threads=1 | python3 -B "$tools/capture.py" store "$out/store.json"
cargo test --locked -p rsim-inventory --test integration -- security_capacity::audit_high_water \
    --ignored --exact --nocapture --test-threads=1 | python3 -B "$tools/capture.py" queue "$out/queue.json"
