# Provision file keys

Use the host tool `rsim-provision --config /etc/rsim/provision.json --signature /etc/rsim/provision.sig` for one action. Each identity gets its own files. Install the trusted 32-byte deployment verification key in the read-only path `/usr/local/share/rsim/pilot.pub`. Sign the exact configuration bytes with Ed25519 after prefixing them with `rsim.pilot.provision.v1` and a zero byte. Supply the raw signature. The configuration, signature and archive signing seed must each be a private regular file with one link, mode 0400 and the effective user as owner. Use absolute paths without symlinks.

## Action settings

The configuration contains `deployment`, `from`, `until`, `mount`, `slot` and `job`. Use the 32-byte digest of the signed deployment and its UTC validity interval in seconds. The start is inclusive and the end exclusive. Encode byte strings as arrays of integers. Use distinct accounts and private mounts for offline release, live providers and offsite retention.

The `mount` object gives the path, Linux mount ID, device number, inode and nonzero UID as `path`, `mount_id`, `device`, `inode` and `owner`. Use a directory with mode 0700 owned by the account running this action. The `slot` object binds a 16-byte `site`, a numeric `purpose`, a 16-byte `recipient`, a 32-byte `id` and a positive `version`. The two sides of a deposit use the same slot.

1. On the offline device, set `job.action` to `recovery` and the slot purpose to 16. Supply `job.custodians` in release order. Each entry has a 16-byte `id` and a 32-byte Ed25519 public `key`. Use the standalone owner's key or two distinct enterprise custodians. Keep the device and its nonce register together under independent custody. Capture the public recovery descriptor from standard output and verify it independently before signing either side of a deposit.
2. On the independent archive, set `job.action` to `archive`. Set `job.signing_key` to the separate archive signing seed file. Use a fresh private socket path for this deposit. Start the archive process first. Keep its retention directory outside the installation.
3. On the machine holding the live key mount, set `job.action` to `root`. Use the approved account for this root. Capture the returned JSON record privately. It contains the slot, the recovery descriptor, the fingerprint, the sealed key and the signed receipt. Only the live mount receives the new private key.

For the last two actions, `job.link` holds the verified descriptor as `recovery`, the archive's public identity as `archive` with `id` and `key`, the absolute local stream socket path as `socket` and the expected peer UID as `peer_uid`. The archive creates the socket with mode 0660. Limit its group to the intended peer. For separate machines use the mutually authenticated pilot relays and pin their local UIDs. Keep the live and archive signing keys separate. Both sides check the deployment and exact slot. The archive writes and syncs the deposit and directory before signing. An interrupted or disputed deposit requires reconciliation against the retained file. Never overwrite the version or substitute a new receipt.

## Stage the installation

Set `settings.recovery` in the signed stage profile to the offline descriptor. Set `settings.archive` to the verified archive public key. Assign the complete JSON record from each root action to the corresponding field.

| Field | Purpose | Mount |
|---|---|---|
| store | 1 | keys |
| registry | 2 | keys |
| index | 3 | keys |
| naming | 4 | keys |
| publication | 13 | publisher |
| signer | 14 | registrar |
| external array | 9, 10, 12, 15 | Separate Audit, Backup, authority signing and set signing mounts |

Use the same logical writer recipient for the four graph roots, publication signer and registry signer. Keep their private files on the assigned separate mounts. The reader receives only the four graph roots. Rotation needs both signing grants under one fenced writer epoch.

Stage checks the archive signature, recovery recipient and slot for every record. It also opens each local key and compares its fingerprint. Only the external records reach stage from the other identities. Keep the recovery device and private signing files outside the setup directory. The descriptor's `root` supplies the recovery version for the [key job](offline.md). For any other version use the deposit's `slot.id`, `slot.version` and `fingerprint`.

## Sign a replacement publication

Create a private `graph.json` for the verified cut from the independent kit. Set `source` to its exact runtime manifest, `recovery` to the pinned offline descriptor and `archive_key` to the archive verification key for the deposited roots. Include the four complete signed records in `records` in Store, registry bootstrap, index bootstrap and content naming order. Use the actual version in that cut, including any KEK replacement. Pin the SHA-256 of the exact bytes as `graph_digest` for the signing action, operator and key job.

Prepare fresh publication and registry signing keys through separate deposits. Run the signed `rsim-provision` action `successor` under the offline signing identity. The outer `mount` and `slot` identify the new publication signer. Supply the following fields in `job.profile`.

- Set `graph` to the absolute path of the private custody record and include its `graph_digest`.
- Pin the private replacement store as `root` and the separate registrar mount as `registrar`. Provide the new signers' completed archive records as `publication` and `registry` with their pinned `recovery` and `archive_key`.
- Pin the witnessed source publication digest and counter as `parent` and `source_counter`. Set the new `writer_epoch` and `recovery_epoch` above the source values.

The action authenticates the public descriptor and registry. It signs an unpublished successor that preserves the encrypted references. Capture the output privately. Bind its `parent`, `counter`, `successor`, epochs and new verification keys to the target. Copy its `registry_revision`, `registry_digest` and `index_digest` into the authorized `restore_targets` row. Its `manifest` becomes the key job's successor manifest. The [release and import jobs](offline.md) still have to authenticate the full graph and dump. Only independently approved activation can make the new installation live.
