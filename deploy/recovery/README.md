# Offline recovery kit

Prepare one sealed inventory for each installation, set and destination profile. Work on an isolated copy. Keep the approved inventory hash and the Ed25519 verification key with the independent trust records. Keep the signing device, release device, custodian factors and consumed approval register separate from the kit. The kit contains no private opener, session, token, release seed or server password.

## Assemble the directory

Use a private working directory on a trusted Linux runtime. Provision the verified interpreter, OpenSSL with Ed25519 support, the reviewed verification tool and trusted time independently. Stage regular files with single links and no group or other write permission. Protect the site records before copying them. The verifier checks the inventory and the software packages. The assigned witnesses must separately validate the contents and scope of each site record.

| Location | Required contents |
|---|---|
| Root | Copy `images.lock.json`, `SHA256SUMS` and the matching [targets.json](../release/targets.json) from the approved release. |
| `images` | One uncompressed OCI archive named after each role with the suffix `.oci`. Retain the original manifest digest and all referenced blobs, including the Linux amd64 image. |
| `tools` | The three release archives `rsim-clients-linux-amd64.tar.gz`, `rsim-host-tools-linux-amd64.tar.gz` and `rsim-owner-tools-linux-amd64.tar.gz`. Keep the owner tools on the independent device when using them. |
| `guides` | Copy deployment.md and recovery.md from the product guides. Include operator.md, offline.md, monitor.md, receivers.md, provision.md, approvals.md, copies.md and exercise.md from the [qualification procedures](../tests/security/pilot/). Add the approved site instructions as site.md. |
| `site` | Supply independently sealed records with the base names below and the suffix `.sealed`. Each must match the independent ledger. |

The site records cover these subjects.

- `trust`, `certificates` and `naming` contain approved public verification keys, historic signers, issuer and endpoint pins, certificate chains, service identities and offline name resolution.
- `time`, `receipts` and `denials` bind the trusted time source, set sequence, data cut, verification checkpoint, current revocations, audit positions and known losses.
- `profiles`, `configuration` and `deployment` contain approved workload descriptions, service accounts, role grants, separate destinations, image digests, database schema, capacity limits, role mounts, restart order and the matching Compose or Helm files.
- `approvers` and `dependencies` identify the approval policy, recovery recipients, escrow receipts for every required version, offline release device and emergency contact procedure.
- `expected-answers` records separately approved positive and denied comparisons for the selected cut. `rollback` identifies the isolated pre-cutover set, first-write evidence, issuer changes and the approved recovery point.

## Verify the inventory

Check `SHA256SUMS` against the independent release record. The inventory command compares it with the image lock and all three tool archives. For each role it verifies the Linux amd64 image digest, revision label, service account, entry point and profile command before requesting approval. It reads the archives in place.

Run the following command on the staging host. All paths are absolute. Use UTC seconds for the expiry. The set digest and site ID use lower-case hexadecimal.

```sh
python3 -B kit.py prepare "$kit" "$manifest" --profile "$profile" --site "$site" \
  --sequence "$sequence" --set-digest "$set_digest" --expires "$expiry"
```

Review the exact manifest against the independent release and set ledgers. Have the offline signer sign the exact manifest bytes with Ed25519. Record the approved SHA-256 digest independently. Keep the manifest and raw 64-byte detached signature outside the kit tree. Mount the directory read-only on the destination. Use the independent verifier and the expected digest selected by the operator.

```sh
python3 -B kit.py verify "$kit" "$manifest" --key "$public_pem" \
  --signature "$signature" --expected "$approved_sha256"
```

Stop on a missing file, unexpected artifact, incomplete OCI graph, digest mismatch, untrusted clock, expired signature window or unverified denial record. The inventory command does not start a service or release an opener. Confirm the current independent approval register before any release.

## Run the exercise

1. Record the declared incident time, source cut and latest observation. Validate the [copy boundary](../tests/security/pilot/copies.md) before introducing recovery material.
2. Follow the [independent operator procedure](../tests/security/pilot/operator.md) to start the approval station. Select the drill or replacement destination. Require the number of custodians specified by the installation. Verify the one-use request on the approval device.
3. Execute the [isolated restore](../tests/security/pilot/offline.md). Keep the source sealed. Confirm the importer is stopped before admitting a verifier. Use the [independent monitor](../tests/security/pilot/monitor.md) to measure application activity across the verification window.
4. Verify historical answers and denials against the approved expectations. Reconcile all signed outcomes. A drill stops after the temporary verifier is revoked. For a permanent replacement follow the [return to service procedure](../../docs/src/content/docs/rsim/recovery.md). Record the first authenticated read, first permanent sign-in, exclusive publication and separately verified replacement set.
5. The second operator records any intervention that depended on an original host or an undocumented step. Keep that profile on hold until the kit alone is sufficient. Sign and retain each report separately. Never issue certification from a simulator or an inventory check.

## Alert input

The read-only command `python3 -B alarms.py` consumes one trusted JSON measurement from standard input. Supply UTC seconds for `observed`, `last_activity_receipt`, `last_denial_receipt`, `cut`, `verified`, `next_expiry` and `cut_ready`. The latter is the cut time of a set awaiting verification, or zero. The observation must be at most 30 seconds old.

Supply nonnegative `outstanding`, `free_events`, `event_alert`, `free_bytes`, `byte_alert`, `emergency_free` and `emergency_required`. Set the alert thresholds to the free space remaining at 80% of the certified event and physical byte limits. Supply byte availability after reserving outstanding outcomes. Free events are counted before deducting outstanding completions. Set booleans `primary_current`, `authority_current`, `clock_trusted`, `provider_ready`, `exclusive`, `durable`, `zero_loss`, `receiver_available`, `reconciled`, `test_event` and `readiness` from independent observations and service receipts.

Exit 0 indicates no current alarm, 1 indicates an investigation and 2 indicates a stop or missed objective. The command cannot change admission. Treat an absent, malformed or stale observation as a stop. Follow the corresponding action in the recovery guide. The authority and database remain responsible for denying work.
