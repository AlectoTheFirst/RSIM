# Observe an isolated verification

Run `rsim-recovery-monitor` twice on the same independent Linux host. The admission guard checks the supervisor requests and the running processes. The monitor records connections to six mock services. Both start before the signed verification window opens. Keep their keys, socket directories and retained logs separate from the reader, verifier, witness and restored files.

## Before the attempt

1. Fence the original services, restore the database and retire the restore and key jobs. Confirm the role inventory and deployment approval independently. Keep the primary and recovery authority under their existing supervision. The guard admits only the two verification workloads. Keep the interlock responsible for process deadlines, storage, admission and ordinary role exclusion throughout recovery.
2. Choose a start time within the next five minutes. Allow enough time to start both observers. Sign the [plan](exercise.md#prepare-a-signed-verification-plan) using the monitor public key. Pin the same deployment, plan, grant, boot identity and expiry in the two signed verification profiles. Retain the expected application identities and approved cgroups. A supervisor must run in a PID namespace that can see its client. The guard must see those same PIDs and cgroups.
3. Give every application supervisor for the attempt the guard socket as its controller address and the guard UID as its peer. Keep the actual interlock verification key in the supervisors. Configure the interlock to authenticate the guard as its single forwarding peer for these requests. A valid approval still requires the live interlock signature. Check coverage of all ordinary service starts and previously running processes before proceeding.
4. Configure the six instrumented test destinations in the synthetic installation. Include all mock integration targets. Any connection counts, including a rejected or abandoned connection. Keep other integration paths disabled. Treat incomplete instrumentation or a missing independent service as failed verification.

## Private settings

Each command accepts one absolute settings path. Give its process UID a private 0400 JSON file and private single-link 0400 copies of the input files. Use separate non-root accounts. Each process needs its own empty 0700 retention directory with the approved device and inode. Never reuse a directory or a socket from an earlier attempt.

Both settings files contain `signed_plan` (absolute path), `plan` (digest), `approver` (public key), `key` (absolute path to that process's 32-byte Ed25519 seed), `host_socket`, `retention`, `device` and `inode`. Encode public keys and digests as arrays of 32 bytes. Use array values of 16 bytes for grant and boot IDs. Socket paths are absolute. Give only the named peer group access.

### Admission guard

Run `rsim-recovery-monitor --guard /etc/rsim/guard.json`. Include the following additional fields.

| Fields | Purpose |
|---|---|
| `root`, `deployment` | Profile verification key and the approved deployment digest |
| `reader`, `verifier` | Each has private paths `profile` and `signature`, plus `cgroup`, the SHA-256 of the approved process's cgroup record. Add `preflight_cgroup` when using a separate init container |
| `supervisor_socket`, `supervisor_uid` | The guard listens for application supervisors here |
| `interlock_socket`, `interlock_uid`, `interlock_key` | Existing host controller and independent public key |
| `monitor_uid` | The sole process account permitted to request observations at `host_socket` |

The guard authenticates the two recovery profiles against the approved plan. It checks the peer's process directory and cgroup across launch and attachment. The reader and verifier must be running under different approved cgroups when the guard signs each sample. It forwards the exact counted supervisor request and checks the controller's signature before returning it. Other launches and lease registrations receive no approval and increment the attempt counters. Keep the guard running until both processes exit. Preserve its `admission` file.

### Application monitor

Run `rsim-recovery-monitor --config /etc/rsim/monitor.json`. Include the following additional fields.

| Fields | Purpose |
|---|---|
| `grant`, `boot` | Match the signed reader profile |
| `host_uid`, `host_key` | Guard UID and guard observation public key |
| `socket`, `witness_uid` | Witness's `counter_socket` and the only UID allowed to sample it |
| `receivers` | Six distinct TCP socket addresses keyed by `device`, `identity`, `git`, `webhook`, `audit` and `other` |

Use explicit local test addresses and nonzero ports. The monitor binds every destination before the window opens and discards all connections without reading their content. It authenticates the guard's current counters for the exact witness challenge, adds connection counts and signs the result only when verification can continue. Retain its `activity` file with the signed host reports and cumulative counts. No successful receipt can follow an attempted call, a missing or expired observer, a reused challenge or a changed process identity.

After an interruption keep the evidence and obtain a fresh operation and signed window. Independently confirm application inactivity before and after the batch. [Review the retained witness receipt](exercise.md#compare-a-replacement-with-the-original-installation) with the other evidence.
