# Snapshot storage

## Manifest changes

The [manifests](../../../crates/rsim-store/src/manifest.rs) in `rsim-store` have no schema version. Give new fields a `serde(default)` value and omit that value on write. Check that a manifest without the field still reads and serialises to the same bytes. Checkpoints use the hash of those bytes to refer to unchanged device manifests.

Include changes to device metadata in `DeviceManifest::differs`. A change to the device collection time alone leaves the manifest unchanged.

| Device field | Value when omitted |
|---|---|
| `management_address`, `ssh_host_key` | `None` |
| `console_site` | `None` for devices with no API site and older manifests |
| `other_names` | Empty list |
| `ha` | `HaSetting::None` |
| `capture_bgp` | `None`, distinct from an explicit `Off` |

Preserve the host, port, key type and SHA-256 fingerprint in `HostKeyPin`. A device can inherit sections and tables only from the same vendor. API sites must also match the server address and selector. Pass the selector to `Cycle::add_capture_batches` on every scoped update. Rust callers constructing a `DeviceManifest` literal must supply `console_site`. Existing unscoped writers can keep using `Cycle::add`. A removal excludes the device from subsequent snapshots and checkpoints until a new collection adds it again.

## Sections and tables

Preserve the exact [change hash](../../../crates/rsim-store/src/canonical.rs) for historical JSON sections. Remove volatile fields before selecting kept paths. Array selectors use the original indices. A matched array slot with a scalar where a child was expected contributes null. Filter the owned tree in place, sort object keys and stream the two-space representation with its final newline into the keyed hash. For kept paths retain the rounding of the old second decode on floating values. Compare both bytes and hashes with the original projection before changing this path.

Use `SectionEntry::partial()` to detect a partial extract. A usable partial route extract replaces the complete blob in the new snapshot. The nonvolatile section is `Fresh` with a blob and no change hash. The [collector](../../../crates/rsim-collect/src/pipeline.rs) reports the extraction error in `CycleReport::extract_errors`. Limit uncertainty to the affected rows. The [NX-OS tests](../../../crates/rsim-collect/tests/integration/nxos.rs) check a missing next hop, the same prefix in another VRF and recovery after a complete read.

`Store::read_table` returns one batch per device in device order. Keep the filter in `read_table_of` ahead of file reads. Validate each row range against the file and use the schema version in its `TableRef`.

When adding columns to a [table schema](../../../crates/rsim-store/src/table.rs), keep supported formats in `TableSchema::older`. Return `StoreError::SchemaVersion` for an unlisted version. Upgrade supported rows to the current schema with nulls for missing columns. For `routes` version 3, fill `kind` and `active` with nulls on version 1 rows. Fill only `active` on version 2 rows.

## Publication

[`Store::begin`](../../../crates/rsim-store/src/store.rs) requires a timestamp in a later second than the newest snapshot. The collector waits for that second. A storage error while reading a retained blob for a shared table stops publication.

`Cycle::prepare` skips the write when no device changes or leaves, unless `write_unchanged` requests a snapshot or `set_sites` changes the site assignments. Clearing the assignments also counts. The collector requests a snapshot when the inventory version changes on an existing store. A cycle without an inventory database omits `inventory_version`.

Keep the parent check and the atomic replacement of `HEAD` under the `PUBLISH` lock. If the prepared parent differs from `HEAD`, return `StoreError::Conflict` and leave the published snapshot intact.

Each cycle takes a separate shared lock on `LOCK` from `begin` through publication or abandonment. This also protects staged dependencies from pruning on the same store handle. Before advancing `HEAD`, check the parent and dependencies, reopen the staged snapshot and sync the directories that hold its files.

Keep row staging bounded. The writer groups rows in batches targeting 1 MiB and retains up to 8 MiB of row buffers across devices. A larger row forms its own batch. Overflow goes to an encrypted temporary file owned by the cycle. Preserve the section-relative row index across batches, including when a later update replaces a device.

## Readers and pruning

Keep the store free of network code. The reader uses no clock or randomness. `Store::open_read` writes nothing. Read handles cannot prune.

`Store::pinned_snapshot` holds a shared lock on `LOCK` until it locks the selected snapshot. Each copy from `read_handle` retains that pin. If a parent disappears during a read, retry the walk at most twice. When replacing a pinned manifest with a checkpoint, preserve its original inode with a hard link at `pins/<cycle>`.

Group table references by cycle file. Check the version and row bounds before selecting the union of live ranges. Decode each range once and return the device slices in device order. Offline verification checks the entire file.

A writer holds a shared lock on `LOCK`. [Pruning](../../../crates/rsim-store/src/prune.rs) skips the lock upgrade when no older snapshot qualifies. Otherwise, it needs the exclusive lock and returns `StoreError::Conflict` on contention. Restore the shared lock after the attempt.

1. Keep `HEAD`, its ancestors at or after the cutoff and all pinned snapshots.
2. Make the oldest snapshot in the retained chain and each earlier pinned snapshot separate checkpoints before deleting their parents.
3. Delete the remaining snapshot manifests before `HEAD`, oldest first. Then delete unreferenced device manifests, blobs and table files. Preserve table files after `HEAD`.

The collector checks [snapshot retention](../../src/content/docs/rsim/snapshot-management.md#snapshot-retention) after publication, at most once per hour. It uses `history_days` from inventory or 30 days by default. A failed prune counts towards the interval and appears in the cycle report.

## Verification

Run `cargo test --locked -p rsim-store` for the [store tests](../../../crates/rsim-store/tests/store.rs). Check competing publications, interrupted pruning and reads through a pinned handle after checkpoint replacement. The [collector tests](../../../crates/rsim-collect/tests/integration/collect.rs) cover vendor changes, an unreadable retained blob and a removed device returning.

Keep both [key files](../../../crates/rsim-store/src/key_files.rs) outside the data folder. [Offline recovery](../../../crates/rsim-store/src/offline.rs) holds the source lock through publication to a new destination. Verify the backup and staged copy before publishing a restore.

The [verification tests](../../../crates/rsim-store/src/verify.rs) cover detached checkpoints and damaged table segments. The [conversion tests](../../../crates/rsim-store/src/legacy_tests.rs) check that object names and bytes survive conversion.
