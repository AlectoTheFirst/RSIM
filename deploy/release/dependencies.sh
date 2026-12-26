#!/usr/bin/env bash
# Resolve the same normal and build features as the Linux release invocation.
set -euo pipefail
export LC_ALL=C CARGO_TERM_COLOR=never
roots=(-p rsim-api -p rsim-inventory -p rsim-store -p rsim-collect -p rsim-client -p rsim-tui -p rsim-convert)
tree=(cargo tree --locked -e normal,build --prefix none)
graph=$("${tree[@]}" "${roots[@]}" --format '{p} features={f}' |
  sed -E 's@ \(/[^)]*/crates/[^)]*\)@@; s/ \(\*\)$//; /^$/d' | sort -u)
test -n "$graph"
if grep -Eq '^rsim-(test-support|topologies) |(^|[=,])test-fixtures(,|$)|^(openssl(-sys)?|ring) v' <<< "$graph"; then
  echo "Unexpected release dependency or feature" >&2
  exit 1
fi
# Check the build-time users of the C compiler helper as well as native TLS.
native=$("${tree[@]}" "${roots[@]}" --depth 1 -i cc | sed -E 's/ \(\*\)$//' | cut -d' ' -f1 | sort -u)
cmake_users=$("${tree[@]}" "${roots[@]}" --depth 1 -i cmake | cut -d' ' -f1 | sort -u)
# blake3 has an unconditional cc build dependency. Its pure feature selects Rust.
if [[ "$native" != $'aws-lc-sys\nblake3\ncc\ncmake' ||
      "$cmake_users" != $'aws-lc-sys\ncmake' ]] ||
   ! grep -Eq '^blake3 v[^ ]+ features=([^,]+,)*pure(,|$)' <<< "$graph"; then
  echo "Inspect the native dependency set before packaging" >&2
  exit 1
fi
client=$("${tree[@]}" -p rsim-client | cut -d' ' -f1 | grep '^rsim-' | sort -u)
if [[ "$client" != $'rsim-client\nrsim-contract' ]]; then
  echo "The installed network client must depend only on the contract within rsim" >&2
  exit 1
fi
printf '%s\n' "$graph"
