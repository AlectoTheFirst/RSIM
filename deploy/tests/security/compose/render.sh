#!/usr/bin/env bash
# Supply the approved engine's two-word Compose command on the CI worker.
# This checks configuration without building images or starting services.
set -euo pipefail
test "$#" -eq 2
test "$2" = compose
cd "$(dirname "$0")/../../../.."
export RSIM_PROJECT=fixture-a
export RSIM_CONTROL_ROOT=/fixture/control
export RSIM_DATA_ROOT=/fixture/data
export RSIM_PRIVATE_ROOT=/fixture/private
export RSIM_PG_REPOSITORY=fixture.invalid/pg
export RSIM_PILOT_REPOSITORY=fixture.invalid/pilot
export RSIM_PG_DIGEST=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export RSIM_PILOT_DIGEST=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
"$@" --env-file /dev/null -f compose.yaml --profile '*' config |
  python3 -B deploy/tests/security/compose/check.py --rendered
if env -u RSIM_PRIVATE_ROOT "$@" --env-file /dev/null -f compose.yaml --profile '*' config >/dev/null 2>&1; then
  echo 'private root required' >&2
  exit 1
fi
echo 'E14 missing_private_root 1 assertion'
