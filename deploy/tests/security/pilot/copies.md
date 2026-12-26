# Copy inventory for the synthetic estate

Use only the two disposable installations in [estate.json](../fixtures/estate.json). Keep the inventory and the approved SHA-256 digest under separate test custody. Record the inventory during generation. Never infer the expected list from the files under review. Work on frozen ordinary copies. Retain the original bytes and include the unpacked members of release archives and support bundles as separate entries.

Run `python3 -B deploy/tests/security/pilot/copies.py --root "$COPIES" --inventory "$INVENTORY" --digest "$PIN"` for each deployment. Use the absolute root of the test copies. The command reports only the case, profile, operation, approved digests, counts and a fixed refusal label on failure.

The inventory is a JSON object with these fields.

| Field | Expected value |
|---|---|
| `fixture` | `rsim-synthetic-estate-v1` |
| `profile`, `installation` | `helm` or `compose` and `install-a` or `install-b` |
| `set`, `operation` | SHA-256 of the signed set envelope and the 16-byte recovery operation ID, in lowercase hex |
| `ordinary` | One map of relative file names to SHA-256 digests per directory below |
| `private` | Lists of SHA-256 digests of the separately generated synthetic files in each of `application`, `authority`, `custody` and `credentials`. Do not include file contents. |

Use the directories `snapshots`, `postgresql`, `backups`, `replicas`, `deployment`, `release-history`, `cluster`, `control-plane`, `unattended`, `logs`, `temporary` and `support`. Include the PostgreSQL data files as stored, the complete backup set including its signed envelope and all ordinary startup configuration. Only `temporary` and `unattended` may be empty. List both even when empty. Use regular single-link files.

The inventory check rejects a missing, changed or unexpected file, a copy of a declared private file or the fixture's known plaintext marker. This check alone cannot establish confidentiality. Review the generated material and the credential scope independently. Withhold the application keys and approvals and confirm startup and protected reads refuse access. Then use the [authorized restore](offline.md) for the same set and operation. Match its verified cut to the inventory. Check the historical and current answers and the fixture marker under approved test custody. Keep credentials and raw results out of reports.

Run `python3 -B deploy/tests/security/pilot/copies_check.py` for the inventory controls. The Linux case `recovery::copies::ordinary_copy_needs_independent_keys_for_the_same_capture` uses the real encrypted graph, the [decoder fixture](../restore/verification/README.md) and generated test access. It checks copied files and the two approved captures. The inventory runtime case `runtime::config::startup::copied_profile_requires_each_independent_application_key` checks missing or empty key directories and wrong versions using separate file keys.

### Withhold independent access

Build the fixture observer with `cargo build --locked -p rsim-inventory --example pilot_denials`. Keep it outside workload images. Run it as a separate non-root user against the frozen retained set. Give that user an empty 0700 key directory, the installed table decoder and a private copy of the signed graph and envelopes. A 0700 copy directory uses owner-only 0400 files. Keep the four application key files, authority, custody device and release approval unavailable.

Supply a 0400 JSON file with four fields. Use the original `manifest`, approved recovery `target`, absolute retained directory `store` and the measured mount record `empty` (path, mount ID, device, inode and owner). Use the same target and recovery operation as the [authorized restore](offline.md). Pin the SHA-256 of those exact bytes independently. Pass the file's absolute path and lowercase digest as the two arguments.

The observer checks the target window, signatures on the parent publication and registry, both bootstrap envelopes and the set envelope. It requires the startup error for a missing version and separately tests all four missing key versions and the protected reader. It checks expiry again after the attempted read. A malformed graph, empty backup, invalid mount or unexpected successful read fails this check. Retain the report under independent custody and compare its operation, set and parent to the recovery record.
