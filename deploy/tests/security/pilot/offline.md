# Isolated restore pilot

Run the two Linux jobs together on one isolated host. The only payload channel is a local Unix socket. The key job verifies the complete signed set and graph before binding the socket. The importer can commit only a complete stream into the independently approved destination. Neither role starts a reader or a worker.

## Prepare the destination

1. Fence the original installation and verify the replacement host, trusted clock, independent journal, supervisor and software digests. Require an authenticated eligible set from a trusted source. Quarantine any suspect set. Keep both jobs isolated from operational networks and disable core dumps and prevent plaintext spooling.
2. Stage the encrypted set, both signed publication roots and their complete object graphs on a fresh isolated replacement volume. Include the signed registries and bootstrap envelopes identified by the retained runtime manifests. The new descriptor must reference the archived publication directly, preserve snapshot and inventory, and advance both epochs. Provision the signer separately. Neither job needs a signing key.
3. Present the same fenced directory to both jobs on the same host. The device and inode must agree. Keep the directory and its contents immutable throughout verification and import. Provision a separate empty handoff directory for this attempt. Both jobs must see the listed Linux identities in their user namespace.
4. Provision a fresh, isolated PostgreSQL 17 destination with the approved migrations and role grants. Only the restore job may connect to this database from the pair. Grant the non-login schema owner temporary-table use on this isolated database. Keep temporary data on the isolated destination. Authorize one row in `restore_targets` for the expected operation, source, successor, owner, registry, index, primary, writer and epochs. Set expiry no later than the handoff deadline. Do not authorize import into an existing installation.

| Mount | Access |
|---|---|
| `/run/rsim/handoff` | Fresh, private directory owned by 65517:65517, mode 0750. The key job creates `restore.sock` with mode 0660. Restore needs group 65517. |
| `/var/lib/rsim/archive` | Read-only view for key-release UID 65517. Grant read access to ciphertext through the store group. |
| `/var/lib/rsim/store` | Fenced replacement view for restore UID 65527. |
| `/var/lib/rsim/custody` | Independent private writable recovery device and durable consumed-nonce log, mode 0700, only for key-release. |
| `/run/rsim/keys` | Separate read-only pinned graph key mount, mode 0500 or 0700, only for key-release. |
| `/run/rsim/approval/release.json` | Read-only signed release evidence for key-release. |
| `/run/rsim/db` | Only for restore. Supply the verified destination CA and its private `rsim_restore` password file. |

## Bind signed profiles

Use the recovery zone, dedicated role, executable digest and fresh supervisor admission for each profile. Include only public pins, references and limits in signed settings. Encode fixed byte arrays as arrays of unsigned integers. Use Unix seconds for expiry.

- Restore settings are the [target fields](../../../../crates/rsim-inventory/src/recovery/import/handoff.rs). The `site` is the 16-byte installation ID. `parent` is the archived descriptor digest. `counter` and `successor` identify the replacement publication. Pin the verified set digest, set sequence, marker, exact dump length and digest. Bind the release nonce and purpose, operation, owner, primary, writer and new epochs. Match the profile writer epoch and keep the deadline inside both profile windows.
- Key-release settings contain the identical `target`, `source` and `successor` [runtime manifests](../../../../crates/rsim-inventory/src/runtime/config.rs), `keys` and `custody` mount configurations, recovery `recipient`, `recovery` version and `public_key`, set `signing_key`, independent `archive_key` and ordered `custodians`. Each custodian has an `id` and public `key`. Use the provisioned owner or the two distinct enterprise custodians.
- Supply `release.json` with the archive receipt signatures `set` and `escrow`, and `signatures` in custodian order over the exact release request for the package escrow. Each signature has 64 bytes. The device independently checks the provisioned policy, consumes the nonce and rejects a replay. Retain the graph key versions and bootstrap envelopes under independent custody for each set.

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

Keep the original site, normal API, writers, integrations and delivery workers fenced. Use a private recovery network. Admit only the verifier to the isolated reader on TCP 8787. The reader needs its restored primary and private host sockets. Keep the authority login, independent journal and audit device on the trusted host. The verifier has no database login or graph key.

1. Initialize the recovery authority from the exact committed import on a separate journal mount. Set the recovery namespace to the approved isolation ID. Use a new isolated audit device and a separate pinned Audit key. Prepare the [host settings](../../../../crates/rsim-inventory/src/bin/authority/recovery.rs) with the same target, the SHA-256 of the signed plan and the independent witness key. Leave `account` absent for a drill. The exact request count is 2 for an empty publication, 3 for one cycle, 5 for two cycles or 6 with older history.
2. Start the independent operator and monitor. Run `rsim-authority recover` with its private configuration. The operator must retain the wrapped audit key and initial checkpoint before it authorizes the reset. Confirm the reset outcome and quarantined work before starting the API and verifier.
3. Issue a [signed plan](../../../../crates/rsim-api/src/recovery/plan.rs) from independently known answers. Mount identical signed bytes as `/run/rsim/control/plan.cbor` for the reader and `/run/rsim/client/plan.cbor` for the verifier. Both endpoint profiles specify an IP socket address, the peer leaf certificate digest, the plan approver key and the signed plan digest. Configure the verifier's server name from the local certificate. Use separate identities with `ca.pem`, `chain.pem` and `key.pem` under the reader's `tls` and verifier's `client` mounts. Each file requires the role UID and mode 0400.
4. Admit `verify-api` as UID 65525 with a read-only graph, no signer, a fresh reader grant, boot identity, authority UID and distinct monitor UID. Admit `verifier` as UID 65524 with the authority UID, distinct witness UID and witness public key. The connection requires mutual TLS 1.3, both leaf pins and ALPN `rsim-verify/2`. The client submits the 32-byte plan digest and a one-use 64-byte credential. The only response is a receipt of the verified cut. Both processes exit after the batch.
5. The independent witness must validate the signed plan, observed counters, ordered answers, denial evidence, exact audit checkpoint and verifier revocation against the approved release. Record the outcome with `Evidence::record`. Retain the receipt before acknowledging it. Stop and fence the drill instance here.

## Private host channels

Use separate private Unix stream sockets with the approved Linux peer UIDs. Each frame has a four-byte big-endian size followed by exactly that many bytes. Use fresh socket directories for every attempt. Keep the authority process on the host that serves the socket paths. The request and response streams for one verification batch must remain connected.

- The verifier requests its credential on `client/credential.sock` with the signed plan digest. Only the reader can connect to `control/recovery.sock`. The authority checks each primary decision and commits the ordered answer digest before retiring the verifier.
- The independent monitor receives `Challenge::encode` on `control/monitor.sock` and returns `Observation::encode` with an Ed25519 signature over `Challenge::message`. Use cumulative counters for the whole isolated operation. Missing counters, a clock reversal, a public listener or any operational traffic must prevent success.
- The verifier forwards record 62 to `client/evidence.sock`. The witness acknowledges durable storage with an Ed25519 signature over `rsim.recovery.retained.v2`, a zero byte and the SHA-256 of the receipt.
- The authority connects to the configured operator socket. The first payload byte selects the action. The [operator exchange](../../../../crates/rsim-inventory/src/bin/authority/recovery.rs) defines the byte order. The operator signs the admission and predecessor, retains the wrapped audit key and supplies the owner's separate reset approval. Each outcome response contains the observation time in seconds, the 32-byte evidence digests in required order and a 64-byte signature over the bound outcome. Require the previous signed checkpoint at each step. An interrupted or uncertain attempt stays isolated pending reconciliation.

## Replacement only

After the witness confirms retirement, the owner signs the destination-specific permanent account binding. Supply the new password twice through the protected operator channel for binding and an independent sign-in check. The authority verifies that the consumed emergency credential fails. The operator must reconcile audit and authority evidence and confirm exclusive control before signing the permanent access outcome.

The owner separately signs activation for this operation, checkpoint, deadline and publication. The operator retains the resulting live authority frame. Initialize the new live journal from that confirmed frame only. Service grants remain revoked. Reapprove trust and each integration separately, issue fresh grants, start one authorized collector and verify a new backup through a distinct drill. Keep the incident open until the independent operator records exclusivity, audit gaps, loss and recovery times.
