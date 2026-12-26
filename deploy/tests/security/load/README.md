# Measure a synthetic installation

Use one approved Linux test environment per deployment. Run from the repository root with a private output directory. Keep evidence outside the checkout. The component measurements establish the cost of the encrypted store and the durable queue. Measuring the service requires a separate run against each installed profile.

## Component measurements

Prepare the disposable TLS database fixture and the verification template from the installation role test. No other workload may use those test roles or write to the database server during measurement. Run `bash deploy/tests/security/load/components.sh "$results/component"`, then `python3 -B deploy/tests/security/load/report.py --component "$results" "$results/component-summary.json"`. A skipped test produces no measurement.

The store test collects five unique MAC rows from each of 10,000 synthetic devices. It repeats the same collection, changes one device, reopens the encrypted graph, reads individual devices across part boundaries and checks every returned MAC. Process peak memory excludes decoder children. Count the whole cgroup during the installed run. A new process opening the same disk does not prove a cold OS cache. The queue job fills a 1,024-event lane with decisions and outcomes, checks the next refusal, reconnects, and drains against independently signed test receipts. It measures table, index and WAL growth with delayed cleanup. The reconnect does not replace the ordinary restart exercise.

## Installed traffic

Run `python3 -B deploy/tests/security/load/workload.py "$settings" "$phase" "$results/$profile/$phase.json"`. Use a separate, owner-only JSON input for each phase. File names must be absolute. Set these fields.

- Set `synthetic` to true only for the test estate. Set `profile` to `compose` or `helm`. Record the 40-character candidate `revision` and SHA-256 digests of the `hardware`, `fixture`, `deployment` and approved `control_build` manifests.
- Supply the exact HTTPS `origin` without a path. Set `ca_file`, `reader_file` and `restricted_file` to private files for the trusted CA and distinct, short-lived test tokens. Use modes 0400 or 0600. Limit both users to read operations. Allow the reader to export only the test table. The restricted account must receive 403 for the selected table.
- Use the approved peak requests per second as `rate`. Set `seconds` and `workers` for the same steady window on both builds. Set `order` to an array of case names. Repeat a name for higher weight. The runner schedules at the offered rate and includes backlog in measured time.
- Set `cases` to an object with `warm`, `path`, `table`, `batch`, `denial`, `export` and `mcp`. Each has a request `body`, numeric `status` and `expected` SHA-256 of the exact independently prepared response bytes. Use getTwin, runPathQuery, queryTable, runBatch, queryTable and exportTable operation bodies, then a tools/call JSON-RPC body. Use the same fixed snapshot. Select terminal delivery and zero retention for the synthetic export. The reader consumes the export slowly. Never record the bodies or credentials in the report.

Measure `control` on an isolated test-only comparison build without durable audit writes. It must preserve authentication, permissions, queries and final checks. Never change durability settings on an installed service. If a reviewed comparison build is unavailable, leave that measurement open. Use the packaged candidate for `durable`, `outage` with the receiver disconnected, and `overlap` while an independent controller performs backup, restore in a fresh destination and rotation. Preserve each signed controller trace. Separately test saturation and a restart with an outstanding tail. Drain, reconcile every receipt and confirm readiness before ending.

## Evidence and bounds

For each profile put its own queue and store measurements, the four phase files and `observations.json` in the matching output subdirectory. Derive observations from the deployment and controller traces. Use exact counters, UTC seconds for fields ending in `_s` and pairs of UTC nanoseconds for `backup_ns`, `restore_ns`, `rotation_ns` and `disconnected_ns`. Use durations for collection, conversion, verification and maintenance delay. Use timestamps for the cut, observation, incident, first authenticated read and exclusive publication. The incident includes custodian response and transport.

The observation record binds the revision and deployment digest. Record event and byte rates at sustained peak, outstanding completions, retry allowance, actual high water, WAL, dead tuples, peak cgroup memory, service headroom, provider calls, full and incremental twin timings, source and retained bytes. See `capacity` and `profile` in `report.py` for the exact counter names and checks. Reserve physical space for an hour plus maintenance delay, outstanding outcomes and retries. Reserve an independent emergency journal for the largest drill and all outstanding completions. A full activity queue must still permit reconciliation.

Run `python3 -B deploy/tests/security/load/report.py "$results" "$results/summary.json"`. Any missing evidence or failed bound stops certification. Review the raw numbers and signed evidence before accepting the report. Record the CPU quota, memory limit, filesystem, database version, exact commands and image digests beside each run.
