# Pilot approvals

Run the administrator once for each change. Provisioning uses the installation packet. A signed profile for later changes has only `approval` in its settings. The object contains an authority `endpoint`, the SHA-256 `digest` of the exact request file and a `second` boolean. Keep the profile outside the data volume.

The administrator reads `request.json`, `owner.sig`, `factor` and, for two signers, `second.sig` under `/run/rsim/control`. Project each file separately with mode 0400 and the administrator's UID. The factor holds the current local password without a newline. Keep it out of arguments, environment variables, requests, profiles and logs. A separate authority listener accepts framed requests on `approval.sock`. Restrict both the approval socket and the endpoint for journal challenges to the administrator.

Sign the bytes of `rsim.pilot.approval.v1`, one zero byte and the exact JSON request using Ed25519. The request fields are `head` (SHA-256 of the current authority tuple encoding), `account`, `subject`, `operation`, `issued`, `expires` and `action`. Encode identifiers and digests as arrays of unsigned bytes. Issue times and expiries use Unix seconds. Use a fresh operation and the current head for every approval. Obtain the subject from the enrollment audit record. Never derive it from a login name.

| Action kind | Required evidence |
|---|---|
| `approver` | Owner and second signatures over the named signing identity and its independent subject. Pin the second public key and subject at the authority. This identity has no password authenticator. |
| `register` | Both signatures and an archive receipt for the exact key, version, purpose, recipient, fingerprint and ciphertext. Pin the archive verification key and recovery recipient in the authority's custody settings. |
| `grant` | Owner signature for one service login, instance, purpose and active key version. Each instance needs all required grants before startup. |
| `collect` | Owner signature for the exact job, collection target digest and idempotency digest. Run one collector per approved cycle. |
| `trust` | Both signatures over the target from the [retained proposal](receivers.md#device-trust-proposals). Retain the staged reference digest and pass it to the commit invocation. The payload and wrap stay encrypted in the store. |
| `transfer` | Both signatures over the transfer ID, target digest, independent approver, decision and outcome IDs. Issue this last. A later authorization revision invalidates it. |
| `review` | Both signatures and the configured independent reviewer's signature over the set, receipt, decision, evidence and attempt. A verified restore requires a distinct drill ID. |

Use the [request types and signature inputs](../../../../crates/rsim-inventory/src/installation/approvals.rs) and [transfer target encoding](../../../../crates/rsim-inventory/src/rotation/transfer.rs). Use five-minute windows for jobs and control changes. Grants may last up to 90 days. Resolve any ambiguous commit against the journal and the primary before requesting another operation.

## Interrupted sign-in or logout

If the live authority has a prepared identity change, fence the clients and stop the authority. Preserve the journal and the primary. Under the authority identity, run `rsim-authority reconcile-identity --config` with the same private service configuration, database certificate and password file used for `serve`. The command opens no listeners. It compares the operation, change digest, previous state and exact successor with the primary's committed identity history. Only a match can finalize that entry.

For an interrupted sign-out at the unchanged previous state, the command can complete the original withdrawal. It requires the signed preparation, the same session, the original attempt and its reserved audit outcome. PostgreSQL locks the installation and checks the change again before withdrawing that session. If any check fails, keep the installation fenced. The command never submits another sign-in or issues a session.

After success, restart the authority and compare its signed head with the primary before admitting clients. Reconcile any remaining audit reservations under the owning service. A missing preparation, conflicting history, outstanding emergency denial or unavailable primary leaves the command unsuccessful. Keep the installation fenced and inspect the signed checkpoint before deciding whether a previous attempt already finished.

## Rotation and backup

Register the destination Store key and escrow receipt before granting the maintenance and destination roles. Fence the departing writer, confirm the destination and retain the independent evidence digest. Transfer the writer epoch to rotation. Keep the same snapshot during a key encryption key change. The rotation job stages `manifest-<digest>.json` on its private checkpoint mount. Match the filename to the committed publication and check the new key version before signing replacement profiles. A staged manifest alone cannot authorize a read. Reconcile retained dependencies before approving the transfer back to one collector.

Stop incoming requests and send SIGTERM to the pilot reader. Keep its supervisor and primary available until the process exits. Trust, collection and rotation jobs finish releasing their graph pins before returning. A reader or build that still holds a reference keeps the graph pinned.

If a process stops abruptly, first reconcile any unconfirmed operation against the journal and primary. Prevent new admissions, take the writer lock and prove that all processes for the affected holder have retired. Record the deployment, boot, workload identities, service, holder, graph and exact pin IDs. Keep this evidence independently. A clock deadline alone cannot prove retirement. The original service can then call `public.release_read_pin` for each confirmed abandoned read, build, publish or rotation pin under its own login. Check the primary and journal again before approving the next transfer. Leave backup, migration and unconfirmed pins in place.

Archive delivery records a copy. Apply `integrity_checked` only after complete independent inspection. Apply `restore_verified` only after the witness retains the authenticated offline receipt, the journal checkpoint and proof of retirement. Quarantine a suspect copy. Reviews retain export records and backup pins. The authority must reject a repeated drill ID, altered set or receipt, unapproved signer or skipped review.
