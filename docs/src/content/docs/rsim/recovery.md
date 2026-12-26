---
title: Operations and recovery
description: Maintain access, rotate keys, convert a store and recover a site without live services.
---

## Renew service access

Check the installed release digest, service identity, trusted clock, primary identity and the independent authority position. Inspect the signed profile’s validity period and issuer. Obtain a replacement before the window closes. Roll one reader at a time. Verify a fresh authenticated read, its audit receipt and denial of the previous credential before retiring the old grant. To replace a writer, stop its work first and confirm that it has lost access before transferring the writer identity.

A service lease lasts at most 60 seconds. Renewal requires a new authority and primary check after 30 seconds. On denial, failed renewal or an uncertain clock, stop protected work immediately. Preserve the journal and outstanding reservations. Never extend a lease by copying its file.

## Respond to alarms

| Observation | Operator action |
|---|---|
| A service cannot renew, the authority is unavailable or the primary identity changes | Stop admission. Compare the signed journal head with the primary and the independent checkpoint. Keep the installation closed on any mismatch. |
| A subject loses access or an external identity disappears | Confirm the local denial, failed access with the former session and token, cancellation of queued work and a denial receipt. Verify the last-use deadline of 60 seconds. |
| A backup cut takes over 45 minutes to verify or the newest eligible cut reaches 105 minutes | Investigate the unfinished set. Keep the previous eligible set. A cut age over two hours breaches the recovery objective. |
| The audit receiver stops acknowledging | Record the last confirmed cursor, timestamp and current local positions for both streams. Check the physical backlog and completion reserve. Normal access stops on failed durable commit, exhausted capacity or 60 minutes without confirmation, whichever comes first. |
| The independent recovery journal cannot reserve enough space | Stop recovery before further key release or verification. Restore its independent capacity. |
| A key version, trust record, issuer receipt or approved destination is missing | Keep affected work stopped. Resolve the exact dependency from custody. Record unrecoverable objects and the affected sets if the version cannot be recovered. |

After a receiver outage, authenticate the receiver, replay in order, verify the signed acknowledgments and reconcile the independent recovery stream. Preserve any gap. Reclaim only acknowledged records. Check free space and a fresh durable event before admitting normal work. A site loss may include the whole unconfirmed tail. An installation configured for synchronous offsite confirmation must stop when the receiver disconnects.

If sign-out fails, treat the browser session as active until you confirm its removal. When the authority has a pending identity change, fence the clients and stop the authority. Preserve the journal and the primary. As the authority user, run `rsim-authority reconcile-identity --config` with the service configuration file and the same protected credential files. The command opens no listeners.

A matching committed change needs only journal confirmation. If the primary still shows the previous state, the command can complete only the recorded sign-out. It checks the original attempt, session and audit reservation in one transaction. If the command fails, keep the site closed. After success, compare the signed head with the primary and confirm the audit outcome before resuming service.

If a transition lost its reply, compare the operation ID, predecessor, successor and committed history. Use the authority’s matching reconciliation command only for the recorded transition. Leave an ambiguous transition closed. Never recover a primary by choosing the higher row count or restoring its database alone. If continuity evidence is lost, use the site replacement procedure.

## Key custody and rotation

Keep the release device, approval factors and audit receiver independent of live workloads. The standalone owner holds the offline release credential separately. Enterprise release needs two distinct custodians. Keep a single durable register of consumed approvals across retries. A signature is specific to the installation, set, operation, destination, nonce and expiry.

For routine rotation, freeze new publications and record the pinned parent. Verify destination key versions and archive receipts. Use the rotation job to rewrap generation material. To retire a generation, select a fresh generation in the reviewed job. Include historical checkpoints, unchanged devices and operational trust. Resume only against the same parent and operation. Compare payload IDs and bytes, drain old pins, reopen with destination access alone and independently restore a fresh backup before retiring source grants. Production uses the file provider.

On suspected disclosure, deny the affected identities and stop the workloads. Use a lifecycle survey to trace old and current wraps through retained copies, replicas, pins, rollback sets and archives. Quarantine affected sets and record prior exposure. Replace credentials at their issuers. Rebuild under a new installation with new roots, content names and fresh encryption keys. Mount historical material only in the approved converter. Recheck every translated reference. Make and independently restore a clean replacement set. A routine rewrap cannot revoke a copied key.

Keep retired material in separate recovery custody until a complete survey finds no dependencies. Last-copy removal requires independent restore evidence and a separate explicit decision. No job in this procedure destroys a key.

## Convert a store

1. Rehearse on isolated copies. Inventory every retained cycle, rule, table, owner, scenario revision, suite, integration, credential, saved query and rollback dependency. Record the approved window and space for both stores, staging, backup and restore.
2. Enter maintenance. Stop publishers, integrations and old clients. Verify the encrypted pre-cutover set and hold the source read-only. Create an empty, enrolled destination with fresh recipients. Invalidate old tokens, sessions and transient links.
3. Run only the converter. Mount the signed evidence, reference review and replacement inputs at `/run/rsim/migration`, the source at `/var/lib/rsim/legacy` and the private restart journal at `/var/lib/rsim/migration`. Keep the journal key separate. An interrupted attempt needs the same source, destination, reviewed rules and journal binding. Preserve all originals under restricted custody.
4. Resolve unknown provenance, missing bases, unowned drafts and uncertain requests before approval. Exclude a revision and all affected descendants only with owner evidence. Require a fresh trusted collection for excluded history. Verify the approved Git commit and replacement credentials. Resynchronization is a separate action.
5. Check full and incremental results, paths, sets, routing, scenarios, suites, impact and ownership. Verify all issuer rotations against current denials and trust. Inspect the candidate digest. The owner signs the private order with `rsim-approve-conversion`. Keep the seed on the owner device. Transfer only the order, signature and sealed candidate.
6. Run `rsim-authority advance-conversion` with the import order under maintenance. Confirm the authenticated readers before approving the sole writer. Compare an unchanged cycle with a legitimate change. Release requires a matching, independently restored backup. Keep all clients, ingress, authority, registry, provider, database and store on the same approved deployment.

## Roll back

Stop work, fence the writer and obtain a signed hold. Record the business write position and all issuer changes. The owner signs `rollback.json` with `rsim-approve-conversion assess-rollback`. Run `rsim-authority assess-rollback` with the signed assessment. The command reports a permitted path and leaves service closed.

- Before any new business write, restore only the verified pre-cutover set in isolation. Reconcile current credentials, trust, denials and audit. Reopen only through a compatible authenticated service.
- After a write or an uncertain write position, obtain approved reconciliation or restore a consistent eligible set with an explicit loss record. Keep the service offline if neither is possible.
- After issuer rotation, obtain fresh replacements even if conversion failed. Never restore an old issuer secret from the rollback set.

Keep the original sealed for 14 days by default. Review disposal on day 15 subject to holds, evidence requirements and key dependencies. The review does not delete anything.

## Recover a site

Use an independent operator and an offline copy of the kit. Assume the original identity provider, online key service, database and application hosts are unavailable. A clean Linux runtime can run the replacement workloads. Record UTC times, losses and signed receipts at each stage. The first authenticated read is due within four hours of incident declaration. Exclusive publication is due within eight hours. Measure the data loss interval from the selected cut. Record observation age separately.

1. Authorize the incident or drill. Select the destination and an eligible set using the independent set ledger. Confirm trusted time and fence the former primary, publisher and integration workers. Start the independent approval station, journal, witness and application activity monitor. Ordinary work stays disabled.
2. Authenticate the offline software, installation, set sequence, set digest and recipient inventory. Verify the detached archive signatures and current denials. Verify the request on the release device and consume the approval exactly once. A resumed release needs a fresh approval.
3. Release only the required key versions to the isolated job. Inspect the entire authenticated dump and every referenced object, including unqueried table parts. Check ordering, lengths, signatures, schemas and all parents. A failure keeps the set quarantined.
4. Provision the schema on the fresh primary under the migration identity. Import the verified data-only list into an inert destination with the restricted importer. Stop on the first error. Reject source login assignments, schema code and privileges.
5. Reconcile the independent reset record with the primary. Replace live signing identities and advance the epoch. Disable prior sessions, passwords, tokens, schedules and workers. Quarantine outstanding or ambiguous jobs. Preserve the restored audit backlog.
6. Admit only the recovery reader and a temporary scoped verifier. Compare permitted answers against independent expectations. Verify denial of out-of-scope requests, historical answers and audit persistence. Verify that no collector, webhook or sync job ran. A drill stops here with its signed report.
7. For permanent replacement, establish a new administrator with fresh factors and test local access without federation. Revoke the temporary identity and test denial. Restore the independent receiver, confirm the normal and recovery streams and record any unknown interval. Record a successful permanent sign-in and the new authority position.
8. Approve current trust and each replacement credential. Start one collector and demonstrate exclusive publication. Reapprove each integration separately. Keep uncertain work disabled. Verify the replacement backup by a separate cold restore and record the final receipt.

Run the paired recovery exercises quarterly and after a format, storage or provider change. Keep 30 days of snapshot history by default. Take hourly cuts, retain every verified set for 48 hours, then one daily for 30 days and one monthly for 12 months. Keep audit evidence for at least 12 months. Apply signed holds before any retention action. Never retire the previous eligible set before its successor passes.

### Review a backup

Use **Account security** in a signed-in administrator session. In **Service, backup and access approvals**, enter the complete request as JSON. Use lowercase hexadecimal for identifiers and digests. Take the set number, marker and signed receipts from the independent set ledger. Compare them with the current installation before signing.

For `review_backup`, specify `operation`, `sequence`, `marker`, `envelope`, `receipt`, `evidence`, `decision` and `drill`. Each digest has 64 hexadecimal characters. Record the SHA-256 digest of the independent report as `evidence`. Supply a new 32-character drill identifier for `restore_verified`. Use JSON null for `drill` on other decisions.

1. Choose `integrity_checked` only after a complete inspection of the received copy.
2. Choose `restore_verified` only after the isolated, independently approved drill has completed R6. The same receipt and envelope must match the inspected copy. Keep the drill report and exact set together.
3. Choose `quarantined` if the copy, inspection or later trust check fails. A prior verification record remains in the history. Never use a quarantined set for recovery.

Each review needs the administrator's fresh verification and three separate offline signatures. The authority must have one approval listener with its owner, active second signer and independent reviewer pinned. On each station run `rsim-approve-access` with that station's own seed, independently prepared expected action and the same authority-signed challenge. Set `role` in the station's `expected.json` to `owner`, `second` or `reviewer`. Return only each signature. If the challenge expires, check the current state and request a new review. Never copy a seed to the browser.

### Retain and release pins

Use the same administration form with a fresh owner approval. Keep the signed evidence, including the holder's fence and every applicable hold, outside the installation. Use an authorized database operator's read-only session to compare the recorded marker, holder, pin and current state. Keep the results private.

```sql
SELECT b.set_sequence, b.state, b.hold_until,
       encode(e.marker_digest,'hex') AS marker,
       encode(e.holder_id,'hex') AS holder, encode(e.pin_id,'hex') AS pin,
       encode(b.restore_proof,'hex') AS proof
FROM backup_sets b JOIN backup_exports e USING (installation_id,set_sequence)
WHERE e.pin_id IS NOT NULL ORDER BY b.set_sequence;
```

All five operations require `evidence`, the 64-character digest of the approved disposition or hold record. A release only detaches a backup pin. It leaves independent pins, receipts, copies, keys and review evidence intact. Handle disposal separately.

| Operation | Required fields and checks |
|---|---|
| `hold_backup` | Give `sequence`, `marker` and `until` as a UTC Unix timestamp in seconds. A new hold must extend the previous deadline. |
| `abandon_backup` | Give `sequence`, `marker`, `state`, `holder` and `pin`. Resolve missing acknowledgements first. Use only for an explicitly abandoned attempt that never passed verification. |
| `expire_backup` | Give the same five fields plus the verified replacement's `successor` sequence and `proof` digest. This also applies if a previously verified set was later quarantined. Supply a later verified cut from the same UTC day or month while those periods are protected. |
| `abandon_backup_pin` | For a failed pre-cut attempt only, give `holder`, `pin` and the 64-character `graph` digest from the detached backup entry in `graph_pins`. Any matching export blocks the request. |
| `reclaim_service_pin` | For a crashed reader, builder, publisher or rotation job, supply the exact `service`, `kind`, `graph`, `holder` and `pin`. Fence the retired instance, revoke its grants and drain its leases first. Transfer the active writer separately. Backup and conversion pins are excluded. |

Before releasing a pin, stop the old backup instance, permanently revoke its service grants and allow at least 60 seconds for every issued lease to drain. Do not reuse the identity. Resolve other active holders independently. A protected graph or unexpired hold blocks the release. Check the recorded disposition and next eligible backup before resuming the schedule.
