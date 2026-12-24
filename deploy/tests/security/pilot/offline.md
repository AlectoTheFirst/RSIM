# Isolated restore pilot

Run the two Linux jobs together on one isolated host. The only payload channel is a local Unix socket. The key job verifies the complete signed set and graph before binding the socket. The importer can commit only a complete stream into the independently approved destination. Neither role starts a reader or a worker.

## Prepare the destination

1. Fence the original installation and verify the replacement host, trusted clock, independent journal, supervisor and software digests. Require an authenticated eligible set from a trusted source. Quarantine any suspect set. Keep both jobs isolated from operational networks and disable core dumps and unencrypted swap.
2. Stage the encrypted set, both signed publication roots and their complete object graphs on a fresh encrypted replacement volume. Include the signed registries and bootstrap envelopes identified by the retained runtime manifests. The new descriptor must reference the archived publication directly, preserve snapshot and inventory, and advance both epochs. Provision the signer separately. Neither job needs a signing key.
3. Present the same fenced directory to both jobs on the same host. The device and inode must agree. Keep the directory and its contents immutable throughout verification and import. Provision a separate empty handoff directory for this attempt. Both jobs must see the listed Linux identities in their user namespace.
4. Provision a fresh, encrypted PostgreSQL 17 destination with the approved migrations and role grants. Only the restore job may connect to this database from the pair. Grant the non-login schema owner temporary-table use on this isolated database. Keep temporary data on the encrypted destination. Authorize one row in `restore_targets` for the expected operation, source, successor, owner, registry, index, primary, writer and epochs. Set expiry no later than the handoff deadline. Do not authorize import into an existing installation.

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
