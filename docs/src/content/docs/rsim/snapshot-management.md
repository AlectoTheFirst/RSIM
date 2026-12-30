---
title: Snapshot management
description: Snapshot retention, offline conversion, backup and restore.
---

## Snapshot retention

In Inventory, open Collection and retention. Under Snapshot retention, enter a whole number from 1 to 3650 days and select Save. The setting applies to the whole store. The default is 30 days. A collector without a PostgreSQL inventory uses the default.

The collector reads the new value at the next inventory reload. It checks for expired snapshots after writing a snapshot, at most once per hour. It always keeps the newest snapshot and preserves snapshots that readers still hold. Shortening the period can delete existing history at the next cleanup. Increasing it cannot recover deleted snapshots.

A collection in progress keeps its staged files until it publishes a complete snapshot or abandons the cycle. If a scheduled job stops without an outcome, the collector leaves the previous snapshot in place. Manual requests remain pending for the next cycle.

Check the collector logs for pruning errors. A failed cleanup counts towards the hourly limit. The next attempt requires another snapshot write after that interval.

At one published snapshot per minute, 30 days of history can contain 43,200 snapshots. The API keeps the current twin and at most one previous twin in memory. The [snapshot control](/RSIM/rsim/browser-ui/#snapshot-control) lists only these runs. Extending retention does not make older snapshots selectable in the browser.

## Offline conversion

Stop collection and pruning. Use a trusted v0.1.23 data folder with a published snapshot, its original restricted `keys` file and its `store` directory. Only `convert` reads this format. It preserves snapshot numbers, source IDs, scenario references and table bytes. It creates a fresh encryption key and separate key files for the destination.

Choose a new data folder outside the source. Its parent must exist. These examples use the [default key paths](/RSIM/rsim/deployment/#snapshot-keys).

```sh
rsim-collect --data "$HOME/rsim-new" convert --from "$HOME/rsim-old"
rsim-collect --data "$HOME/rsim-new" verify
```

The converter leaves the source untouched. Only snapshot history moves. Keep the collector's trust pins and other configuration separately. If interrupted, keep the source and retry with unused destination and key paths. Never replace a key file to clear an error.

## Back up and restore snapshots

A snapshot backup covers the encrypted history. For a full instance restore, also keep the following items.

- Save the collector's [trust pins](/RSIM/rsim/remote-collection/#ssh-host-keys) from the data folder and the external credential files.
- Back up PostgreSQL for users, inventory, managed credentials and any scenarios or suites stored there. Keep the original `RSIM_SECRET_KEY` separately to open sealed secrets.
- Back up any directories mounted for file-based scenarios and suites.

Stop collection and pruning. Copy the complete encrypted `store/` directory, including `LOCK`, into a backup folder. Keep the envelope and private key in separate recovery locations outside the backup. To restore, recover both files at the configured paths for a **new** destination. For the example below, put them in `$HOME/rsim-restored.snapshot-keys/`.

```sh
rsim-collect --data "$HOME/rsim-restored" restore --from "$HOME/rsim-backup"
rsim-collect --data "$HOME/rsim-restored" verify
```

`restore` checks the backup and the staged copy before publishing. `verify` checks every segment, retained reference and table, including files outside the newest snapshot. A failure stops the operation. Keep readers off the destination until verification succeeds and known queries match.

Switch all readers together and start the collector last. Before the first write, rollback can use the original folder, keys and binaries. After new writes, preserve and reconcile both histories before rollback. Retire legacy copies and staging files only after a successful restore and the rollback window. Apply the site's retention policy to old backups and keep their keys until expiry.
