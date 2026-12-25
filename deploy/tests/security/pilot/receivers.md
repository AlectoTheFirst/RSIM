# Independent pilot receivers

Use the host tool `rsim-receive serve --config /etc/rsim/receiver.json`. Run each receiver under a separate non-root account from its sender. Use separate retention directories and signing identities for audit and backup. Keep the receiver files outside all application mounts.

The [receiver settings](../../../../crates/rsim-inventory/src/bin/receiver/mod.rs) use a private regular file with mode 0400. Supply the absolute stream socket path as `socket`, the permitted sender's UID as `peer_uid`, the receiver's 32-byte public verification key as `public`, the absolute path of its private 0400 Ed25519 seed file as `signing_key` and the approved interval as `from` and `until` in UTC seconds. Restrict each socket's group to the intended peer. The receiver checks the peer UID. Only the receiver can write its retention mounts.

## Backup

Set `role.kind` to `backup`. Provide one [set configuration](../../../../crates/rsim-inventory/src/backup/verify/retention.rs) as `role.set`. Use a separate staging directory and empty destination for each set.

- Set `source` to the read-only view of the backup worker's staging directory. Pin its `device` and `inode`. The staging owner writes and the receiver reads ciphertext through the restricted group. Connect the worker's `control/archive.sock` to this receiver.
- Set `destination` to the empty private store and `receipts` to a separate private receipt directory. Supply the approved file and byte limits as `max_files` and `max_bytes`.
- Pin the runtime `manifest`, graph digest `graph`, publication `counter`, set `sequence` and offline descriptor `recovery`. Pin the set signer's public key as `signing_key` inside the set configuration and the independent receiver's public key as `archive_key`.

The receiver verifies the signed publication, registry, set and requested receipt messages. It retains the two bootstrap envelopes, set envelope, signed roots and matched ciphertext and wrap files. It checks readback and syncs the destination before signing and retaining both receipts. The worker can record a copy after it verifies the signatures. Eligibility requires a separate authorized restore. Preserve partial destinations for reconciliation.

Run `rsim-receive receipt` with the same configuration to read the verified digest and release evidence from the retained copy. Keep the output private. The `release` object provides the two signatures for the [custodian request](operator.md). It contains no custodian approval.

## Audit

Set `role.kind` to `audit`, `role.site` to the installation ID and `role.mount` to a private 0700 retention directory. The receiver checks the installation, event format, lane position and event ID. A retry of the same event returns the same signed receipt. A changed event, a gap or an unretained heartbeat position stops delivery. Retain the directory across restarts. On the live worker connect `control/delivery.sock` to this receiver.

For a replacement, restore the independent receiver and its history before permanent access. Keep the ordinary worker stopped during isolated verification. Start the following channels for reconciliation after the signed verification outcome.

1. Configure a separate receiver for the authority's recovery journal. In the [authority settings](../../../../crates/rsim-inventory/src/bin/authority/recovery.rs) set `replay.journal` to the relay settings below. Set `replay.queue_socket` and `replay.queue_uid` to the independent queue worker. Omit `replay` for a drill.
2. Run `rsim-recovery-audit --config /etc/rsim/replay.json` under a separate non-root UID. Use the same `target`, its private `socket`, the `authority_uid` and a credential-free TLS `database` endpoint for the `rsim_audit` login. Supply the private paths to its `password` and `ca` files. Set `relay` to the restored audit receiver. The worker waits for the authority's challenge. It verifies the primary against the authorized replacement before each batch and after both lanes drain.
3. For each relay set `endpoint` to the local socket, `uid` to the receiver UID, `sink` to its pinned public key and `batch` to an integer from 1 to 256. The recovery journal and the ordinary queue have separate positions. Each stream requires signed durable receipts.
4. The authority binds the verified outcome, primary, audit checkpoint and two acknowledged lane positions to the reconciliation digest. Confirm the full report independently. For station action 7 use the final 32 bytes of the request as the fourth evidence digest after checking that report. A gap, stale receipt, unresolved reservation, capacity alert or unavailable receiver keeps the installation isolated. The authority replays its final activation entries before sending the live frame.

The replay command does not reclaim any rows. Preserve the journal and signed checkpoints until the separately approved retention action completes.
