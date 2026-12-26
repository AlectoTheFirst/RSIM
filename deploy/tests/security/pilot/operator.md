# Independent recovery journal

Run `rsim-recovery-operator` from the host tools on a dedicated Linux identity. The operator validates the archive receipt and the custodian signatures on each invocation. Only the key job consumes the release nonce and opens the set. Keep the operator's Audit key, journal and retention directory separate from the recovery authority and the restored primary.

## Start and reconcile

Prepare the owner-only [operator settings](../../../../crates/rsim-inventory/src/bin/operator/mod.rs) in an immutable file with mode 0400. Use the same `target`, recipient, approved release and archived set as the [key job](offline.md). Set `recovery_recipient`, `recovery_id`, `recovery_version` and `public_key` to that recovery identity. Set `recipient` and `audit` to the operator's separate Audit identity. Use the same `isolation`, signed plan digest and request count as the authority. Pin the four independent witness public keys and the peer UID for each private socket. The operator public key must match the authority's supervisor key.

Use absolute paths. Mount the encrypted archive read-only. Set `release` to a separate private copy of the signed release evidence. Pin the private `graph` path and `graph_digest` to the [graph custody record](provision.md#sign-a-replacement-publication). Supply the observed path, mount ID, device, inode and owner for each of `keys`, `journal` and `retention`. Use a fresh private directory with mode 0700 for retention. Preserve the exact configuration bytes, wrapped key, signed outcomes and checkpoints outside the restored database. Restrict changes to independent administrators.

Run each command with `--config /etc/rsim/operator.json`. The operator connects only to local sockets. The approval station retains the current checkpoint independently.

To prepare the custodian request, supply the two verified archive signatures and an empty `signatures` list in the release evidence. Run `request` with the operator settings. It authenticates the set receipt and all four archived graph roots, then writes the exact binary message to standard output. Review it against the authorized installation, purpose, operation, set, destination, nonce, deadline and five ordered envelopes. Collect the custodian signatures and install the complete evidence at both private release paths. This command never consumes the nonce or opens the set.

1. Run `initialize` once for a fresh operation. Start no application process until isolation has been confirmed.
2. Run `review` for each of isolation, authentication, inspection and import. The station must receive the signed outcome from the assigned witness. Require separate proof of nonce consumption. The operator checks signatures and ordering. The station must check the evidence behind every digest.
3. Run `serve` after import, then `rsim-authority recover`. The operator accepts one authority session. It retains the wrapped audit key before acknowledging the starting checkpoint. The station verifies the reset report and retains its signed outcome. Pass the resulting input digest to the verification witness.
4. The operator forwards the batch to the independent witness. The first audit checkpoint must match the reset report. A drill ends after the signed verification outcome. For replacement, supply the permanent account approval, password and independent sign-in confirmation on the private channel. After activation, verify the live frame against the authorized successor. Keep the new publisher fenced until the operator retains the signed frame.
5. For replacement only, run `review` after separate integration approvals, exclusive publication, verification of the successor backup and the loss and recovery report.

Run `reconcile` after an interrupted journal update. The operator authenticates the station's last checkpoint and replays the signed outcomes against the encrypted journal. It can finish one signed append that was interrupted before the station confirmed it. The station must reconcile any uncertainty about an external action separately. The command never reissues a credential, repeats a reset or starts a writer. Preserve incomplete records. If a session ended before retirement or activation was confirmed, keep it isolated and require fresh authorization for a new attempt.

## Approval station

Run `rsim-recovery-station serve --config /etc/rsim/station.json` before initialization. Supply a private 0400 [configuration](../../../../crates/rsim-inventory/src/bin/station/mod.rs). Use the same `target`, `isolation`, `plan`, `requests` and `witnesses` as the operator. Pin the SHA-256 of the exact operator settings as `operator_config`. Supply the private path to the operator witness's 32-byte Ed25519 seed as `signing_key`. Give the station its own 0700 `retention` mount. Preserve its files independently. Reopening verifies the signed predecessor of each checkpoint. An incomplete authority session must remain isolated.

Set `operator_socket` to the operator's `station_socket`. Set `console_socket` to a separate private stream socket. Restrict each socket's group to the assigned peer. Pin `operator_uid` and `reviewer_uid` to two distinct non-root accounts. The station uses a third account. Start each process with fresh socket paths or freshly mounted socket directories. Keep the signed operation records intact across restarts.

### Review an action

The reviewer runs `rsim-recovery-station inspect` with `--socket` and `--station-uid` while a request is pending. The command waits up to 90 seconds for a prompt. If the reviewer disconnects during inspection, inspect the pending request again. This keeps the original approval deadline and grants no access. Review the operation, position, input, action and exact request against the independent records. The review for action 10 shows only the operation, isolation ID and checkpoint. The digest covers the complete packet. A request expires after 90 seconds or at operation expiry, whichever comes first.

After verifying the evidence, run `rsim-recovery-station approve` with the same socket and UID, the displayed hex value under `--challenge` and the absolute path of a private binary file under `--reply` when needed. The reviewer owns this 0400 file. Keep passwords in separate temporary credential mounts. An acknowledgement confirms receipt of the review only. Check the operator checkpoint to confirm completion. Withhold approval if a check fails.

| Action | Contents of the reviewer's reply |
|---|---|
| 33, 34, 35 | The full signed outcome from the independent infrastructure or custody witness |
| 36, 5, 7, 40 | The 32-byte digests of the verified evidence, concatenated in the step's required order |
| 1 | The owner's detached signature over the last 32 bytes of the request body |
| 2, 8 | The owner's detached signature over the permanent binding or activation digest |
| 3, 4 | The independently supplied password bytes for binding and authentication, without a newline |
| 9, 10 | Omit `--reply` after verifying the authority state or audit commitment |

For action 7 verify the [reconciliation digest](receivers.md#audit) before approval. The station signs the operator's outcomes after review. Only the independent verifier can confirm step 6. The station requires a valid outcome for every new checkpoint after initialization. An exact retry is safe. A conflicting position, skipped outcome, different signer or expired request stops the operation.

### Station protocol

Use a private stream socket and a separate non-root UID. Frames start with a four-byte big-endian size. The operator opens a fresh connection per request. Each request starts with the SHA-256 of the exact operator configuration, the 16-byte operation ID and an action byte. Bind these values to the independently approved site record. Verify the peer UID. The station must refuse missing evidence and unexpected actions. All timestamps use Unix seconds.

| Action | Request after the action byte | Required reply |
|---|---|---|
| 0 | New 32-byte nonce | Latest checkpoint and input, followed by a signature over the request and both values |
| 11 | Checkpoint and input, followed by the signed outcome unless the position is zero | Signature over the request after durable, monotonic retention |
| 33, 34, 35, 36, 40 | Previous input for isolation, authentication, inspection, import or resumption | Signed outcome from the assigned witness |
| 1, 2, 5, 7, 8, 9, 10 | [Authority request](../../../../crates/rsim-inventory/src/bin/authority/recovery.rs) without its action byte | Exact approval or signed outcome requested by the authority |
| 3, 4 | Permanent binding digest | Password supplied independently for each request through the protected operator channel |

Encode the checkpoint as its eight-byte big-endian position and 32-byte digest. The input is the 32-byte digest for the next step. For actions 0 and 11 prepend `rsim.recovery.checkpoint.v2` and a zero byte to the signed bytes. Use the pinned operator key. Never sign a changed checkpoint at the same position. Allow only an identical retry or the next confirmed position.

For a signed outcome, return the eight-byte big-endian observation time, each required digest in [step order](../../../../crates/rsim-inventory/src/recovery/mod.rs) and a 64-byte Ed25519 signature over `Outcome::message`. The signer checks the previous input, deployment, operation, evidence, current authority and clock before signing. Keep the station's private keys, passwords and all plaintext authentication material outside receipts and logs. Action 6 goes directly to the independent retention witness.
