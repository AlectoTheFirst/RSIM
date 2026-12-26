# Synthetic recovery rehearsal

The test container starts a private PostgreSQL 17 server on loopback with TLS and fresh credentials. It measures 16 sign-outs and holds one session row locked through the withdrawal deadline. Offline repair must withdraw only that session and record one completion.

The audit test sets the age of the last confirmed delivery to 59, 60 and 99 minutes in a dedicated database. PostgreSQL restarts with a pending event. The test checks the original deadline, the reserved interruption record and signed replay. A separate test fills the 1,024-event queue. The API tests use the recorded estate and verify two backups and cold restores.

## Run on a disposable Linux worker

Use an x86-64 worker with the built UI. Build `rsim-table-decoder` and the `pilot_estate` example from the same checkout. From the repository root, run `bash deploy/tests/security/rehearsal/pack.sh "$RSIM_TEST_BUNDLE"` with a new absolute directory outside the checkout. Cargo records the absolute paths of the migration and authority binaries in the tests.

For Compose, follow the rehearsal step in the CI workflow. Mount the bundle read-only at the original absolute path of the Cargo debug directory.

For Helm, build with `CARGO_TARGET_DIR=/work/target`. Install the test chart in a temporary namespace with network policy enforcement. Copy only the bundle contents to `/work/target/debug` in the pod. Create `/work/ready` after the transfer. Require a successful pod exit and all seven test results. Remove the release and the temporary namespace after the run.

The tests share a container and use separate database roles. Installed service isolation, independent custody and peak workload qualification require the [deployment exercises](../pilot/README.md) and [load measurements](../load/README.md).
