# Recorded estate client

Use `python3 -B deploy/tests/security/pilot/exercise.py` only with the [synthetic estate](../fixtures/estate.json) and authorized fixture identities. Run it outside the API container. Supply an action, `--config` with an absolute private file path and `--digest` with the independently approved lowercase SHA-256 of those exact bytes. Private inputs must have one link, mode 0400 and the effective user as owner. Keep them outside the checkout and all ordinary copies.

Use a separate JSON profile for each step. Include `profile` (`compose` or `helm`), `installation` (`install-a` or `install-b`), `operation` (32 lowercase hex digits) and `history_count` (0 through 3). The first cycle has number 0. Keep the fixture UTC timestamps and source lines.

## Exercise the signed-in API

For `enroll` and `verify` supply the exact HTTPS `origin` without a path, the pinned leaf certificate SHA-256 as lowercase hex in `leaf`, the absolute path to the private PEM trust anchor in `ca`, the account name as `account` and the path to the password file as `password`. Use Unix seconds for the approved `from` and `until` fields. Passwords and enrollment credentials are exact bytes without a trailing newline.

1. Run `enroll` once with `history_count` zero. Include the absolute path of the separate setup credential as `enrollment`. The client checks setup, sign-in and logout. Use the resulting audit record for signed service grants.
2. Once the API has its grants, run `verify` with history count zero to check the empty publication. Run it again with the matching count after each approved job. Keep the count unchanged across a KEK rotation and a cold restart. Use a fresh credential after replacement. Repeat the checks against the restored deployment after normal reads resume.
3. Retain the report privately. Compare the signed-in status and query response digests across each unchanged publication. Each verification checks anonymous denial, the session cookie, the current and previous snapshots, both point queries per retained slot, source lines, rejection of a third older slot when present and denial of the logged-out session. The report contains counts, response commitments and timings. After an identity transition the client allows the API 30 seconds to refresh its read lease. It records every temporary 503 status response and requires a final definitive result. It never retries setup, login, logout or a query. No private response body, cookie or password is printed.

## Prepare a signed verification plan

Use `controls` with a separate private configuration. Include a `replacement` object with the authorized [target](../../../../crates/rsim-inventory/src/recovery/import/handoff.rs), `isolation`, the independent plan `approver` public key, the independent `monitor_key`, `not_before_us` and `expires_us`. Both times are UTC microseconds. The window must end by target expiry. The client fills the fixed queries, expected verdicts, source lines and MTUs from the estate. It never uses the restored API to set expectations.

1. Capture the output privately as the request JSON. Run `rsim-recovery-plan request` with its absolute path. Send the exact binary output to the offline approver. It includes the signing domain. Compare the operation, set, destination, replacement publication, clock window and both expected answers before signing.
2. Run `rsim-recovery-plan assemble` with the request path and the absolute path of the raw 64-byte detached signature. Capture the binary output as `plan.cbor`. The tool authenticates the result using the reader's verification code. Keep the request, detached signature and signed plan in separate 0400 files.
3. Run `rsim-recovery-plan summary` with the same two paths for the plan digest and exact request count. Pin them in the authority and operator profiles. Install matching signed bytes for the reader, verifier and independent witness. Follow the [offline procedure](offline.md).
