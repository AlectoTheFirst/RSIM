# Compose qualification

Use a disposable Linux host with independent test custody. The manifest has no default service, image build, database initialization or automatic restart. A missing launcher, credential, backing mount, signed profile, current fence or watchdog must stop startup.

## Inputs

Use a different `RSIM_PROJECT` and different absolute roots per installation. The project name and paths carry no credentials. Supply the preloaded pilot and PostgreSQL 17 image names and their approved 64-digit SHA-256 values separately in `RSIM_PILOT_REPOSITORY`, `RSIM_PILOT_DIGEST`, `RSIM_PG_REPOSITORY` and `RSIM_PG_DIGEST`. Both images must include `/usr/local/bin/rsim-pilot`. The launcher verifies the signed profile and current infrastructure evidence on every `run` and reports readiness through `ready`. Each command takes `--role ROLE --profile /etc/rsim/profile.json`.

Each root has separate `live`, `recovery` and `conversion` trees. Provision only the selected installation and modes. The [bind mount options](https://docs.docker.com/reference/compose-file/container-spec/) disable implicit directory creation.

| Root | Layout per tree |
|---|---|
| `RSIM_CONTROL_ROOT` | Each role gets its signed `profile.json`, its host evidence under `proof/` and only its approved local endpoints under `control/`. |
| `RSIM_PRIVATE_ROOT` | Each database client gets its own `db/ca.pem` and `db/password`. Backup alone gets `db/dump.pgpass` for `postgres:5432:rsim:rsim_dump` with a separate generated password. Each key consumer has only its assigned `keys/`. The verifier gets a short-lived API credential in `client/`. No unattended unlock material belongs here. |
| `RSIM_DATA_ROOT` | Dedicated storage for `postgres/data`, `store`, `archive`, `fence` and the explicitly authorized writer projections under `writers/ROLE/store`. The converter alone reads the isolated `legacy` source. |

Mount private credentials manually outside the data backup boundary. Use mode 0500 or 0700 on each directory and 0400 or 0600 on single-link files owned by the role. The dump file requires 0400. Use the database service name as the certificate SAN in each tree. The PostgreSQL launcher starts the pre-provisioned database `rsim` with `-c config_file=/etc/rsim/postgresql.conf` and verifies the effective settings and [host authentication rules](https://www.postgresql.org/docs/17/auth-pg-hba-conf.html). Require the [server key](https://www.postgresql.org/docs/17/ssl-tcp.html) and certificate under `postgres/tls/`. Reject configuration overrides. Inventory clients use their pinned CA and verified server name. The dump process uses verify-full.

For the signed PostgreSQL role, use UID 999 and no database URL. Under `settings`, set `data_device` and `data_inode` to the data directory's device and inode as seen by PostgreSQL. Pin `configuration` and `access` to the SHA-256 of the mounted `postgresql.conf` and zone-specific HBA file, encoded as arrays of 32 bytes. Omit `cluster` for Compose. Refuse external tablespaces, redirected WAL, standby markers and non-comment overrides in `postgresql.auto.conf`.

## Isolation and restart

The live profile starts the database, API and audit delivery. The host must enforce TLS on the loopback API listener. Explicit profiles start collection, grants, migration, demo seeding, rotation, pruning, Git, webhook or backup work. Do not combine maintenance writers. The `key-release` profile has no network. Use a supervised authenticated local channel to deliver the approved stream to the isolated `restore` executor. The `verify` profile exposes its API only to its test client. Conversion uses a third database. Never launch all profiles together.

[Internal networks](https://docs.docker.com/reference/compose-file/networks/) separate each database client. The independent authority runs on a separate host. The site supplies an authenticated transport to the dedicated authority-facing database network. The host must enforce an allowlist for each role's control endpoints, including device access for collection and the fixed sink for audit. Recovery must have no live endpoints or operational egress. A successful render cannot attest to these controls.

The graph has owner and group 65532, directory mode 0750 and file mode 0440. Give each writer a separately fenced, UID-mapped view of the same storage. Mount only the active writer's projection. Require the same pre-created 0440 `writer.lock` inode on local storage for each writer in one tree. Hold the descriptor for the whole writer lifetime. On interruption, preserve the lock and prior graph until the independent supervisor has isolated the old writer and confirmed exclusive attachment. Reconcile pending work and request a fresh epoch and lease before replacing a writer. After a reboot, authorize application key access manually, revalidate storage, authenticate the new boot and obtain fresh grants. Do not roll back the journal or select a previous database pointer.

## Checks

Run `python3 -B deploy/tests/security/compose/check.py` for source policy and controlled mount, clock and fence failures. It uses Python 3.11 or later and Ruby's standard YAML library. On an isolated Linux worker run `bash deploy/tests/security/compose/tls.sh` for temporary certificates, credential permissions and contention on a held file lock. Run `render.sh` separately with each approved engine executable and its `compose` subcommand as the two arguments. It inspects synthetic configurations only.

On the Linux host, `preflight.py --asset postgres --expected FILE` checks the dedicated mount containing `data/`. For a graph or archive mount use `--asset storage`. Supply boot ID (`boot`), target, mount_id, device, filesystem, writable, uid, gid and numeric POSIX mode from the verified host record. The probe requires a dedicated ext4 or XFS mount with nodev, nosuid and noexec. rsim verifies its application keys and protected data independently of the underlying storage. For `--asset db`, `backup-db` and `tls`, supply the directory `target` and owner `uid`. Only a digest or fixed outcome label is reported.

The probes do not authenticate their caller or grant startup authority. Require independent proof of the profile signature, current mount observations, host firewall, physical exclusion and watchdog. Exercise actual cold boot, suspended writer isolation, endpoint restrictions, protected copies and offline restore on both engines before certification.
