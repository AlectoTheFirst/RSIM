# Isolated restore pilot

Run the two Linux jobs on the same node so they can share the handoff socket. A disposable Kubernetes namespace can host the entire exercise. No dedicated server is required. The only payload channel is a local Unix socket. The key job verifies the complete signed set and graph before binding the socket. The importer can commit only a complete stream into the independently approved destination. Neither role starts a reader or a worker.

Start the [independent operator journal](operator.md) before releasing keys. Retain the signed evidence for each completed step.

## Prepare the destination

1. Fence the original installation and verify the replacement host, trusted clock, independent journal, supervisor and software digests. Require an authenticated eligible set from a trusted source. Quarantine any suspect set. Keep operational jobs disabled, disable core dumps and prevent plaintext spooling.
2. Copy the encrypted set, archived publication, signed registry, complete object graph and both bootstrap envelopes to a fresh replacement volume. [Stage a successor](provision.md#sign-a-replacement-publication) under new publication and registry keys. Preserve the source snapshot and inventory and advance both epochs. Neither recovery job needs a signing key.
3. Present the same fenced directory to both jobs on the same host. The device and inode must agree. Keep the directory and its contents immutable throughout verification and import. Provision a separate empty handoff directory for this attempt. Both jobs must see the listed Linux identities in their user namespace.
4. Provision a fresh, isolated PostgreSQL 17 destination with the approved migrations and role grants. Keep the database privileges from [role provisioning](../../../../crates/rsim-inventory/security/roles.sql) intact. Keep operational roles at `NOLOGIN` and grant no login to the key job. Issue separate short-lived credentials for the importer and recovery authority. Grant the non-login schema owner temporary-table use on this isolated database. Keep temporary data on the isolated destination. Authorize one row in `restore_targets` for the expected operation, source, successor, owner, registry, index, primary, writer and epochs. Set expiry no later than the handoff deadline. Do not authorize import into an existing installation.

| Mount | Access |
|---|---|
| `/run/rsim/handoff` | Fresh, private directory owned by 65517:65517, mode 0750. The key job creates `restore.sock` with mode 0660. Restore needs group 65517. |
| `/var/lib/rsim/archive` | Read-only view for key-release UID 65517. Grant read access to ciphertext through the store group. |
| `/var/lib/rsim/store` | Fenced replacement view for restore UID 65527. |
| `/var/lib/rsim/custody` | Independent private writable recovery device and durable consumed-nonce log, mode 0700, only for key-release. |
| `/run/rsim/keys/graph.json` | Read-only graph custody record. Use an owner-only file with mode 0400. |
| `/var/lib/rsim/recovered` | Empty private directory on a separate writable mount. Only the key job runs with this mount. Use UID 65517 and mode 0700. |
| `/run/rsim/approval/release.json` | Read-only signed release evidence for key-release. |
| `/run/rsim/db` | Only for restore. Supply the verified destination CA and its private `rsim_restore` password file. |

## Bind signed profiles

Use the recovery zone, dedicated role, executable digest and fresh supervisor admission for each profile. Include only public pins, references and limits in signed settings. Encode fixed byte arrays as arrays of unsigned integers. Use Unix seconds for expiry.

- Restore settings are the [target fields](../../../../crates/rsim-inventory/src/recovery/import/handoff.rs). The `site` is the 16-byte installation ID. `parent` is the archived descriptor digest. `counter` and `successor` identify the replacement publication. Pin the verified set digest and sequence. Copy `marker`, `length` and `dump` from the `import` object of the [independently verified receipt](receivers.md#backup). An absent or invalid record prevents release. Bind the release nonce and purpose, operation, owner, primary, writer and new epochs. Match the profile writer epoch and keep the deadline inside both profile windows.
- Key-release settings contain the identical `target`, the SHA-256 of the exact graph custody record as `graph_digest`, the replacement [runtime manifest](../../../../crates/rsim-inventory/src/runtime/config.rs) as `successor`, `recovered` and `custody` mount configurations, recovery `recipient`, `recovery` version and `public_key`, set `signing_key`, independent `archive_key` and ordered `custodians`. Each custodian has an `id` and public `key`. Use the provisioned owner or the two distinct enterprise custodians.
- For replacement, supply `replacement.graph_digest` for the exact new graph record at `/run/rsim/keys/replacement.json` and `replacement.mount` for the private read-only provider at `/run/rsim/keys/replacement`. That directory contains only the four newly provisioned roots, owned by the key job. The original `graph.json` and `graph_digest` still authenticate the source. Keep signing keys on their own mounts. The reader and live services use the new provider. A verification-only drill may omit `replacement`.
- Supply `release.json` with the archive receipt signatures `set` and `escrow`, and `signatures` in custodian order over the exact release request from `rsim-recovery-operator request`. The request binds the set opener followed by the Store, registry bootstrap, index bootstrap and content naming roots. Each signature has 64 bytes. The device independently checks the provisioned policy, consumes the nonce and rejects a replay. Retain the graph key versions and bootstrap envelopes under independent custody for each set.

The key job installs only the four authenticated roots in the private recovery directory. The dump key stays in memory. An interrupted or uncertain attempt leaves the destination fenced. Preserve that attempt and require a fresh authorization, nonce and empty destination for another release. Before verification, check the import and project the four versions in the signed successor manifest into the independent reader provider under the reader UID. Use private 0400 files on its read-only mount. The importer and verifier receive no keys. Keep the custody device, release output and old signing keys away from all readers.

## Run and reconcile

Install `rsim-key-release` and `rsim-restore` at `/usr/local/libexec/rsim/key-release` and `/usr/local/libexec/rsim/restore`. Include the approved `/usr/local/bin/rsim-table-decoder` in the key job and `/usr/lib/postgresql/17/bin/pg_restore` in the importer. Verify the images and mount boundaries through the supervisor before admitting either job.

Run each command in its own admitted job. The restore job can wait for the key job until the signed deadline.

```sh
/usr/local/bin/rsim-pilot run --role key-release --profile /etc/rsim/profile.json
/usr/local/bin/rsim-pilot run --role restore --profile /etc/rsim/profile.json
```

Record the transfer and database commit separately. Confirm the exact authority transition and publication before the isolated identity reset. Preserve undelivered audit records. Keep ordinary services fenced until independent verification completes. A drill stops after scoped API verification.

A short stream rolls back the import. For an ambiguous response, reconcile the original operation with the authority history and current head before retrying. Keep the consumed nonce log intact. A new attempt needs a fresh approved nonce, signed profiles and a fresh handoff directory. Never reuse a stale socket or replace a committed destination.

## Verify the restored cut

Keep the original site, normal API, writers, integrations and delivery workers fenced. The verification reader on TCP 8787 authenticates the designated verifier. The reader needs its restored primary and private host sockets. Keep the authority login, independent journal and audit device on the trusted host. The verifier has no database login or graph key.

1. Initialize the recovery authority from the exact committed import on a separate journal mount. Set the recovery namespace to the approved isolation ID. Use a new isolated audit device and a separate pinned Audit key. Prepare the [host settings](../../../../crates/rsim-inventory/src/bin/authority/recovery.rs) with the same target, the SHA-256 of the signed plan and the independent witness key. Leave `account` absent for a drill. The exact request count is 2 for an empty publication, 3 for one cycle, 5 for two cycles or 6 with older history.
2. Start `rsim-recovery-operator serve` and the [independent application activity monitor](monitor.md). Start both observers before the signed window opens. Run `rsim-authority recover` with its private configuration. The operator must retain the wrapped audit key and initial checkpoint before it authorizes the reset. Confirm the reset outcome and quarantined work before starting the API and verifier.
3. Prepare the [signed verification plan](exercise.md#prepare-a-signed-verification-plan) from independently known answers. Mount identical signed bytes as `/run/rsim/control/plan.cbor` for the reader and `/run/rsim/client/plan.cbor` for the verifier. Both endpoint profiles specify an IP socket address, the peer leaf certificate digest, the plan approver key and the signed plan digest. Configure the verifier's server name from the local certificate. Use separate identities with `ca.pem`, `chain.pem` and `key.pem` under the reader's `tls` and verifier's `client` mounts. Each file requires the role UID and mode 0400.
4. Start the witness after the signed reset. Admit `verify-api` as UID 65525 with a read-only graph, no signer, a fresh reader grant, boot identity, authority UID and distinct monitor UID. Admit `verifier` as UID 65524 with the authority UID, distinct witness UID and witness public key. The connection requires mutual TLS 1.3, both leaf pins and ALPN `rsim-verify/2`. The client submits the 32-byte plan digest and a one-use 64-byte credential. The only response is a receipt of the verified cut. Both processes exit after the batch.
5. Confirm that the witness retained the entire batch and the verifier acknowledged the receipt. Record the signed outcome in the independent recovery journal. Stop and fence the drill instance here.

## Reconcile unfinished actions before reset

With the former workers fenced and the imported primary still in recovery, check both audit cursors. Outstanding outcome reservations can survive an otherwise consistent backup. Preserve the cut and all original events. For each affected login, use a fresh, short-lived, verified TLS connection under that service's replacement identity. Start no ordinary worker. Run [the bounded reconciliation script](../../../../crates/rsim-inventory/security/reconcile-restored.sql) with `psql -X -f` in its own process. Supply these `-v` variables from the independently approved import record.

- Set `site`, `primary`, `publication` and `authorization` to the lowercase hex identifiers and digests for the committed replacement, without a prefix.
- Set `epoch` to its recovery epoch, `expires` to the authorization deadline in Unix seconds and `service` to the exact database login.

Retain the reported operation IDs, source epochs, intent flags and positions only after a successful commit. Each batch closes up to 256 old reservations through the existing per-service procedure. It appends an unknown outcome and preserves any earlier release or intent. A lost reply requires rechecking pending operations and retained events. Repeat until the remaining count is zero. Keep uncertain actions quarantined for separate reconciliation. Check that the reserved count is zero and include the appended events in the pending count for the signed reset and in subsequent delivery. Never reset a cursor to bypass a backlog.

## Retain verification evidence

Run `rsim-recovery-witness --config /etc/rsim/witness.json` on the host as a dedicated non-root user. Keep the witness outside both Jobs. Use a fresh retention directory and new sockets for each operation. Set these [fields](../../../../crates/rsim-api/src/bin/rsim-recovery-witness.rs) in the private configuration.

- Set `signed_plan` to an independent copy of the signed plan. Pin its SHA-256 digest in `plan`, its verification key in `approver` and the digest of the signed reset outcome in `reset`. Bind `grant` and `boot` to the approved reader. Use the same byte array format as the role profiles.
- Set `key` to a separate Ed25519 seed file. Pin its public key in `witness`, the authority and the verifier. Use absolute paths and owner-only mode 0400 for the configuration, plan and seed. The witness has no graph key or database login.
- Bind `reader_socket` to the reader's `control/monitor.sock`, `verifier_socket` to the verifier's `client/evidence.sock` and `review_socket` to the private operator channel. Set the reader's `monitor_uid` and the verifier's `witness_uid` to the witness UID. Use private group directories that permit each peer to connect only to its socket.
- Set `operator_uid` and `counter_uid` to separate host identities. Set `counter_socket` to the independent application activity monitor's private socket. The monitor retains its own signing key and measures the entire recovery attempt. Check RSim recovery mode, ordinary API listeners, worker starts and attempted integration calls against the independent supervisor and mock receivers. Include failed calls. No platform reachability or firewall test is required.
- Set `retention` to an independent directory owned by the witness with mode 0700. Pin its `device` and `inode`. The witness creates `receipt` exclusively. Preserve incomplete files for reconciliation. Never truncate a prior attempt.

The witness compares every signed observation to the authority's checkpoints and ordered response digests. It syncs the transcript and receipt before acknowledging retention. It returns the signed verification outcome only after the verifier confirms the receipt digest and the witness syncs the final record. An incomplete transcript, an expired approval or an absent peer leaves the replacement fenced.

After retirement, use the [read-only transcript review](exercise.md#compare-a-replacement-with-the-original-installation) to compare the signed responses with the original installation.

## Private host channels

Use separate private Unix stream sockets with the approved Linux peer UIDs. Each frame has a four-byte big-endian size followed by exactly that many bytes. Use fresh socket directories for every attempt. Keep the authority process on the host that serves the socket paths. The request and response streams for one verification batch must remain connected.

- The verifier requests its credential on `client/credential.sock` with the signed plan digest. Only the reader can connect to `control/recovery.sock`. The authority checks each primary decision and commits the ordered answer digest before retiring the verifier.
- The witness forwards `Challenge::encode` from `control/monitor.sock` to the independent monitor. The monitor returns `Observation::encode` with an Ed25519 signature over `Challenge::message`. Use cumulative counters for the whole isolated operation. Missing counters, a clock reversal, an ordinary API listener or any attempted operational call must prevent success.
- The verifier forwards record 62 to `client/evidence.sock`. The witness acknowledges durable storage with an Ed25519 signature over `rsim.recovery.retained.v2`, a zero byte and the SHA-256 of the receipt. The verifier checks the signature and echoes that digest on the same connection.
- The authority connects to the configured operator socket. The first payload byte selects the action. The [operator exchange](../../../../crates/rsim-inventory/src/bin/authority/recovery.rs) defines the byte order. The operator signs the admission and predecessor, retains the wrapped audit key and supplies the owner's separate reset approval. Forward action 6 unchanged to the witness and relay its signed reply. The request contains the action byte, the reset outcome digest and [record 79](../../../../crates/rsim-inventory/src/installation/recovery/link/batch.rs). Each outcome response contains the observation time in seconds, the 32-byte evidence digests in required order and a 64-byte signature over the bound outcome. Require the previous signed checkpoint at each step. An interrupted or uncertain attempt stays isolated pending reconciliation.

## Replacement only

After the witness confirms retirement, the owner signs the destination-specific permanent account binding. Supply the new password twice through the protected operator channel for binding and an independent sign-in check. The authority verifies that the consumed emergency credential fails. Run the [independent audit receivers and replay worker](receivers.md#audit). The operator must reconcile audit and authority evidence and confirm exclusive control before signing the permanent access outcome.

The owner separately signs activation for this operation, checkpoint, deadline and publication. The operator retains the resulting live authority frame. Initialize the new live journal from that confirmed frame only. Service grants remain revoked. Register the independently acknowledged roots and fresh signers for the replacement writer. Reapprove trust and each integration separately, issue fresh grants, start one authorized collector and verify a new backup through a distinct drill. Keep the incident open until the independent operator records exclusivity, audit gaps, loss and recovery times.
