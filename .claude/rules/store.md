---
paths:
  - "crates/rsim-store/**"
---

# `rsim-store`

A route section can be `Fresh` without a change hash after a partial extract. The stored blob replaces the previous complete blob. Use the extraction error and the scope of the unread rows when interpreting an incomplete selection.

`rsim-store` holds the format of the snapshot store, the writer and the reader. It has no network code. A device manifest records the host name or the address to which the collector connected (`management_address`) and the pinned SSH host key of the device (`ssh_host_key`, `HostKeyPin`: the host, the port, the key type and the SHA-256 fingerprint `SHA256:<base64>`). An older manifest has neither field and reads as `None`. A new manifest field is optional with `serde(default)`, and the manifests have no schema version. A device manifest also records the other names of the device in the inventory (`other_names`). An older manifest has no field and reads as an empty list. A device manifest also records the HA setting of the device in the inventory (`ha`, `HaSetting`: `none`, `all` or `one`). A manifest with the setting `none` has no field, and an older manifest reads as `none`. `DeviceManifest::differs` covers the 4 fields. A snapshot manifest lists the devices that the snapshot removes and the version of the inventory database that the cycle read (`inventory_version`), which a cycle with no inventory database leaves out; the reader leaves a removed device out of that snapshot and the snapshots after it until a later snapshot lists the device again, and a checkpoint leaves it out. `Cycle::prepare` writes nothing when no device changed and no device is removed, unless `Cycle::write_unchanged` was called. Each snapshot has its own second: `Store::begin` refuses a time in the second of the newest snapshot or before it, and the collector waits for the next second.

`Store::read_table` gives the rows of all devices of a snapshot in 1 table, and `Store::read_table_of` the rows of the devices that a filter takes, with only their table files read. The reader reads a table file of the version of its `TableRef` with the columns of that version (`TableSchema::columns_of`, the current version or a version of `TableSchema::older`) and gives its rows in the schema of the current version, with each column that the older version does not have null (`TableSchema::upgrade`). A version that the table does not list is `StoreError::SchemaVersion`. The table `routes` has version 3, with the columns `kind` and `active` of the next hop. Version 2 has no column `active`, and version 1 has neither column.

`Store::pinned_snapshot` takes a shared lock on `LOCK` while it selects and locks the snapshot. Its read handle and each copy from `Store::read_handle` keep the snapshot lock. A checkpoint replacement keeps a hard link to a held snapshot's original manifest in `pins/<cycle>` for that lock. A reader whose walk meets a deleted parent starts the walk again.

`Store::prune` keeps the newest snapshot, its parents at or after the cutoff and each snapshot that a reader holds. The oldest snapshot in the history and each held snapshot before it become separate checkpoints. The prune deletes the other manifests before the newest snapshot, oldest first. It then deletes each device manifest, blob and table file that no kept snapshot names. A table file of a cycle after `HEAD` stays. A writer holds a shared lock on `LOCK` until the store is dropped. A prune needs the exclusive lock and gives `StoreError::Conflict` if it is busy.

A device inherits sections and table files only from the same vendor. A storage error while reading a retained blob for a table stops publication. Each cycle of the collector removes each device of the newest snapshot that is not in the inventory, and the scheduler then takes a device that comes back as new. After a written snapshot, at most once an hour (`PRUNE_INTERVAL`), the collector prunes the snapshots older than the history: `history_days` of the inventory, else 30 days; a prune error goes in the cycle report and the collector goes on.

## Commands

| Task | Command |
|---|---|
| Snapshot store tests | `cargo test -p rsim-store` |
