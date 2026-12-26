#!/usr/bin/env bash
# Run only in the disposable fixture container. No credentials enter or leave it.
set -euo pipefail
umask 077
export PATH="/usr/lib/postgresql/17/bin:$PATH"
export RUNNER_TEMP
RUNNER_TEMP=$(mktemp -d /tmp/r.XXXXXXXX)
chmod g-s "$RUNNER_TEMP"
export TMPDIR="$RUNNER_TEMP"
export GITHUB_ENV="$RUNNER_TEMP/fixture"
export RSIM_TEST_DATABASE_URL=postgres://rsim@127.0.0.1:55432/rsim_test
export RSIM_TEST_TABLE_DECODER="$PWD/rsim-table-decoder"
export RSIM_TEST_PILOT_ESTATE="$PWD/pilot_estate"
bash postgres.sh
while IFS='=' read -r name value; do
  case "$name" in
    RSIM_TEST_PGDATA|RSIM_INVENTORY_PASSWORD_FILE|RSIM_INVENTORY_CA_FILE) export "$name=$value" ;;
    *) exit 1 ;;
  esac
done < "$GITHUB_ENV"
trap 'pg_ctl -D "$RSIM_TEST_PGDATA" stop -m fast -w' EXIT
run_case() {
  local log="$RUNNER_TEMP/result"
  "./$1" --ignored --exact --test-threads=1 "$2" "${@:3}" | tee "$log"
  grep -q '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$log"
}
restart_with_pending_event() {
  for ((i=0; i<600; i++)); do
    if test -f "$RUNNER_TEMP/pending"; then
      pg_ctl -D "$RSIM_TEST_PGDATA" restart -w -m fast -l "$RUNNER_TEMP/restart.log"
      touch "$RUNNER_TEMP/restarted"
      return
    fi
    sleep 0.1
  done
  return 1
}
run_case inventory security_b02_e05::installation_roles_and_audit_capacity
run_case inventory identity_repair::sign_out_timings_distinguish_a_blocked_withdrawal --nocapture
restart_with_pending_event &
restart=$!
RSIM_TEST_RESTART_DIR="$RUNNER_TEMP" run_case inventory \
  security_capacity::overdue_delivery_preserves_completions_and_requires_signed_replay --nocapture
wait "$restart"
run_case inventory security_capacity::audit_high_water
run_case inventory audit_idle::event_supersedes_idle_heartbeat
run_case api pilot::client::relogin::stale_cookie_cannot_erase_the_new_login
run_case api pilot::authenticated_cycles --nocapture
