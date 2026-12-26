# Offline verification fixtures

The tests use disposable keys, the signed estate in the twin tests and the independent expectations in [estate.json](../../fixtures/estate.json). They run on the isolated Linux worker.

| Test in `rsim-api` | Required fixture | Expected result |
|---|---|---|
| `recovery::tests::restored_history_controls` | The built decoder at `RSIM_TEST_TABLE_DECODER` | Each history from zero to three cycles reopens with the signed publication. Wrong counts, registry revisions, verdicts, source lines and MTUs fail. |
| `recovery::tests::authenticated_restore` | The decoder and a fresh `rsim_verification` database from the role suite | The recovery authority grants six requests. It denies a different target and denies the original token after retirement. The audit journal reopens at the same checkpoint. |

The second test runs once after the role suite on a disposable PostgreSQL 17 cluster. It requires the synthetic `rsim_test` login in `RSIM_TEST_DATABASE_URL` and the test files in `RSIM_INVENTORY_PASSWORD_FILE` and `RSIM_INVENTORY_CA_FILE`. It checks the cluster against `RSIM_TEST_PGDATA`. PostgreSQL 17 `psql` uses the private socket to set a fresh SCRAM verifier for `rsim_authority`. The test disables the login and clears the verifier when it finishes. No other test can use that role concurrently. The fixture reserves both database audit queues to capacity. Its independent journal fills after the final denial. An additional request fails without a response.

The status check identifies the current and previous snapshots. The empty history returns no snapshot for a point request. The one-cycle history serves just the current snapshot. With two or more cycles, the verifier checks both snapshots in turn, including the stable neighboring destination. The third retained snapshot rebuilds internally and returns 410 at the query interface.

## Evidence

`Controls::sign` encodes record 60 with the approved cut and exact query. The query contains the compact JSON object used by the point API, with the topology supplied by the verifier. `Plan::verify` checks the independent signature and derives the single target for `Recovery::approval_message` and `Recovery::reset`.

The test monitor signs record 61 with a fresh challenge and cumulative counters. The test injects every counter and an invalid clock independently. An independent observer must measure RSim activity and retain its signed samples for the complete operation. The fixture checks the protocol only.

`Evidence::digest` commits to record 62, including the set, destination, answers, journal checkpoint and verifier retirement. Only a completed run returns evidence. A failed or interrupted run stays isolated. Reconcile any pending authority change against its database receipt and journal before resuming. A retired verifier cannot repeat a query.
