# Independent pilot receivers

Use the host tool `rsim-receive serve --config /etc/rsim/receiver.json`. Run each receiver under a separate non-root account from its sender. Use separate retention directories and signing identities for trust proposals, audit and backup. Keep the receiver files outside all application mounts.

The [receiver settings](../../../../crates/rsim-inventory/src/bin/receiver/mod.rs) use a private regular file with mode 0400. Supply the absolute stream socket path as `socket`, the permitted sender's UID as `peer_uid`, the receiver's 32-byte public verification key as `public`, the absolute path of its private 0400 Ed25519 seed file as `signing_key` and the approved interval as `from` and `until` in UTC seconds. Restrict each socket's group to the intended peer. The receiver checks the peer UID. Only the receiver can write its retention mounts.

## Device trust proposals

Use a one-shot receiver for each proposed pin or policy change. Set `role.kind` to `trust`. Set `role.proposal.mount` to the private retention directory and `role.proposal.stage` to the approved `site`, a fresh 16-byte `operation`, the next trust `revision`, the current `inventory_version` and the digest of the proposed `policy`. The receiver accepts a single request on the collector's `control/trust.sock`. With a private relay, pin the local relay UID on each side.

1. For the staging run, set `trust.receiver` in the signed collector settings to the receiver's `uid`, public key as `public` and the same `operation`. Leave `commit` absent. Use a separate signing identity from the journal.
2. The framed request contains the installation ID, operation, two big-endian u64 versions, policy digest, encrypted reference digest and job target digest. The receiver checks the first five fields. It durably retains the request and a detached Ed25519 signature over `rsim.trust.stage.v1`, a zero byte and the 144-byte request. It returns the framed signature after checking both records. The collector verifies that signature and rechecks its grant.
3. Run `rsim-receive receipt` with the same configuration. Compare the returned `staged` and `target` against the proposed change. Obtain the [two approvals](approvals.md) for the exact target. On the committing run omit `receiver` and supply the matching `commit` object. The receipt alone grants no permission.
4. If acknowledgement is interrupted, read the retained receipt before retrying. A different encrypted reference or target for the same installation and operation is a conflict. Preserve partial records for reconciliation.

## Backup

Set `role.kind` to `backup`. Provide one [set configuration](../../../../crates/rsim-inventory/src/backup/verify/retention.rs) as `role.set`. Use a separate staging directory and empty destination for each set.

- Set `source` to the read-only view of the backup worker's staging directory. Pin its `device` and `inode`. The staging owner writes and the receiver reads ciphertext through the restricted group. Connect the worker's `control/archive.sock` to this receiver.
- Set `destination` to the empty private store and `receipts` to a separate private receipt directory. Supply the approved file and byte limits as `max_files` and `max_bytes`.
- Pin the runtime `manifest`, graph digest `graph`, publication `counter`, set `sequence` and offline descriptor `recovery`. Pin the set signer's public key as `signing_key` inside the set configuration and the independent receiver's public key as `archive_key`.

The receiver verifies the signed publication, registry, set and requested receipt messages. It retains the two bootstrap envelopes, set envelope, signed roots and matched ciphertext and wrap files. The set signer binds the database marker, dump digest and byte length to the installation, sequence, encrypted set digest and archived graph. The receiver verifies that signature and stores the record on the independent receipt device. It checks readback and syncs the destination before signing and retaining both receipts. The worker can record a copy after it verifies the signatures. Eligibility requires a separate authorized restore. Preserve partial destinations for reconciliation.

Run `rsim-receive receipt` with the same configuration to read the verified digest and release evidence from the retained copy. Keep the output on the private operator channel. Copy `import.marker`, `import.dump` and `import.length` into both restore targets. The `release` object provides the two signatures for the [custodian request](operator.md). It contains no custodian approval.

### Confirm a copy after a lost reply

Keep the original staging files, durable pin, receiver destination and both receipt records. Check the original operation, installation, graph, holder, marker and sequence against the independent record and the primary. If the set is already copied, compare the envelope and receipt digests. Stop on any mismatch.

For a matching set still in `copying`, run `rsim-receive confirmation --config` with the original receiver settings file. This reads back the sealed set and returns its signed import commitment and both archive signatures. Keep the output on the private operator channel. Prepare a new signed backup profile with exactly three settings fields.

- Set `confirm` to the original backup settings, with the current endpoint and measured key mount.
- Set `pin` to the original 16-byte backup pin ID from the matching export.
- Set `receipt` to the returned confirmation object.

Run the backup role once under fresh grants. It verifies the original signed envelope, both receipts and the commitment to the current graph. The primary matches the existing pin, holder, sequence and marker in a single transaction. No reader, dump login, new export or archive listener is needed. Verify that only the original row changed to `copied`. Retain the pin through isolated verification.

## Audit

Set `role.kind` to `audit`, `role.site` to the installation ID and `role.mount` to a private 0700 retention directory. The receiver checks the installation, event format, lane position and event ID. A retry of the same event returns the same signed receipt. A changed event, a gap or an unretained heartbeat position stops delivery. Retain the directory across restarts. On the live worker connect `control/delivery.sock` to this receiver.

For a replacement, restore the independent receiver and its history before permanent access. Keep the ordinary worker stopped during isolated verification. Start the following channels for reconciliation after the signed verification outcome.

1. Configure a separate receiver for the authority's recovery journal. In the [authority settings](../../../../crates/rsim-inventory/src/bin/authority/recovery.rs) set `replay.journal` to the relay settings below. Set `replay.queue_socket` and `replay.queue_uid` to the independent queue worker. Omit `replay` for a drill.
2. Run `rsim-recovery-audit --config /etc/rsim/replay.json` under a separate non-root UID. Use the same `target`, its private `socket`, the `authority_uid` and a credential-free TLS `database` endpoint for the `rsim_audit` login. Supply the private paths to its `password` and `ca` files. Set `relay` to the restored audit receiver. The worker waits for the authority's challenge. It verifies the primary against the authorized replacement before each batch and after both lanes drain.
3. For each relay set `endpoint` to the local socket, `uid` to the receiver UID, `sink` to its pinned public key and `batch` to an integer from 1 to 256. The recovery journal and the ordinary queue have separate positions. Each stream requires signed durable receipts.
4. The authority binds the verified outcome, primary, audit checkpoint and two acknowledged lane positions to the reconciliation digest. Confirm the full report independently. For station action 7 use the final 32 bytes of the request as the fourth evidence digest after checking that report. A gap, stale receipt, unresolved reservation, capacity alert or unavailable receiver keeps the installation isolated. The authority replays its final activation entries before sending the live frame.

The replay command does not reclaim any rows. Preserve the journal and signed checkpoints until the separately approved retention action completes.
