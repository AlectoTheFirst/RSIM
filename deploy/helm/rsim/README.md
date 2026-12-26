# Helm installation

For installed roles merge `installed.yaml` with the approved site values and release digests. Use the matching database release, control grants and independent verification root. The [operator kit](../../recovery/README.md) lists the required offline material. Keep the qualification installation separate from ordinary service.

This chart renders one service release or one explicitly requested operation. The files in `ci/` use reserved addresses and synthetic image digests. They are for offline rendering only. The chart requires Kubernetes 1.29 or later. An absent pilot launcher, a failed check or an unavailable claim blocks startup.

Run the static checks from the repository root with Helm and Ruby.

```sh
ruby deploy/tests/security/helm/check.rb
ruby deploy/tests/security/pilot/check.rb
ruby deploy/tests/security/pilot/services.rb
ruby deploy/tests/security/pilot/claims.rb
ruby deploy/tests/security/pilot/admission.rb
```

The check lints and renders the three profiles and isolated jobs. It checks each pod, network policy and mount against an independent role list. The check cannot measure live storage fencing or certificate validity.

## Start one pilot service

For enrollment or selective recovery, set `pilot: true`, `collector: false` and `webhook: false`. Use `operation: api` and `operation: audit` in separate releases. Match each release name and role in the database client list. Authorize each service independently. Keep the audit worker stopped during isolated verification. The recovery operator uses its own reconciliation channel.

Use `operation: serve` to manage the live services together. Retire the separate releases and their admissions first. Never reuse a profile or proof across processes.

## Site prerequisites

Use a dedicated namespace for each installation and zone. The cluster administrator must restrict pod creation, workload edits, ephemeral containers, exec, attach, port forwarding, Secret access, service account use and claim attachment. Restrict changes to labels, nodes, routes and policies. Reserve deployment access for the reviewed release process. The chart creates no role bindings. Reject grants inherited from the namespace or cluster that exceed the role.

Deploy an isolated PostgreSQL 17 service using the [database chart](../rsim-database/README.md). Set `database.namespace` and `database.release` together. Bind its private Service address and fully qualified certificate name. rsim encrypts protected application data regardless of the volume type. Keep the mutually authenticated authority under independent administration. Both endpoints require local server names and fixed addresses. The pods use those names for certificate verification. The live proxy must keep TLS to the service on port 8787. The platform controls network isolation. Set `networkPolicy: platform` on both releases to omit the optional chart policies and their proxy address inputs. The default `chart` setting preserves the supplied policies. Both settings accept site records without `evidence.network`.

The signed deployment record must bind the site, zone, namespace, role, image, primary, authority, writer epoch, node, boot, volume identities and grants. The site values contain only the reference digests for the deployment, database, storage and admission evidence. The chart checks the shape of the references. The launcher must check the actual records against independent trust roots at startup and after a restart. Refuse missing, expired or conflicting evidence. Include namespace access restrictions, protected node labels, disabled core dumps, protected swap and the result of the last fencing test. Verify same-node and cross-node denial of a second writer before service.

## Mounts

An independent controller supplies all existing claims. An uninstall leaves them in place. Keep application key material under independent custody outside ordinary control-plane backups. Never put keys, passwords, credential files or profiles in Helm values or release history.

- Each role uses claims named `<installation>-<zone>-<role>-<purpose>`. The profile claim contains `/etc/rsim/profile.json`. Read-only private claims mount at `/run/rsim/<purpose>`. The role list in `templates/_grants.tpl` defines the allowed purposes.
- The database claim contains `ca.pem` and `password`. Use regular files owned by the role UID with mode 0400. For the separate database release, also mount the login-specific `client.pem` and `client.key`. Backup requires its own `dump.pem`, `dump.key` and `dump.pgpass`, a separate mode 0400 PostgreSQL password file for `rsim_dump` on the designated database. The backup process uses `rsim_backup` for the cut and its pins.
- Each graph claim projects the same encrypted store at `/var/lib/rsim/store`. Readers receive a read-only projection. Use directory mode 0750, file mode 0440 and GID 65532. The storage controller maps the active writer UID to the graph owner. It must revoke the old writable mapping before issuing another.
- Every writer also requires the same `<installation>-<zone>-fence` claim at `/var/lib/rsim/fence`. Require a CSI driver that enforces ReadWriteOncePod and an independent host fence that blocks stale writers even after a pause or node failure. Refuse a missing or mismatched claim, driver, backing device or writer lease.
- The archive claim is `<installation>-<zone>-archive`. Backup writes sealed sets to the approved immutable destination. Offline key release reads a separately supplied recovery copy. Individual read-only handoff mounts expose an authenticated one-use channel under `/run/rsim/handoff`. Never spool a plaintext dump. The restore job receives verified data without the recovery key.
- The converter has a separate read-only source at `/var/lib/rsim/legacy`. Conversion uses isolated database endpoints, staging storage and credentials.

### Admit each container after creation

Set `admissionWaitSeconds` to an integer from 1 to 120 when the host needs to measure the live mount namespace before signing. On both the profile and proof claims, provide separate `preflight` and `run` directories. Only the matching directory is mounted in each container. Leave the option unset for pre-provisioned profiles with the original claim layout.

For each phase verify the Pod UID, placement, image, boot, process, grants and actual mounts. The init container has read-only views. The service or job gets its own cgroup, mount IDs and approved write access. Issue the corresponding signed profile and private supervisor socket only after all checks pass. Use a fresh proof for every attempt. A preflight approval cannot authorize the subsequent process. Missing evidence, an expired decision or a timeout stops the attempt.

## Operations

Start a fresh installation with explicit `migrator` and `grant-admin` operations under the installation fence. Complete authenticated enrollment before enabling collection. The `serve` operation starts the API and audit delivery. Collector and webhook are separate optional deployments. Only the demo profile accepts the explicit `demo-seed` publication. It cannot reach devices.

Use a separate release and a fresh approval for each job. The jobs have one attempt and a deadline. Use `backup` for an approved cut and `git` for an approved sync. Use the recovery zone for `key-release`, `restore` and `verify` and the conversion zone for `converter`. Verification exposes only the isolated API to its verifier. Reserve the private service address and issue the certificate for `verify-api.rsim.invalid`. Stop and fence the verification deployment after the check.

Before migration, rotation, pruning or failover, stop collection, drain work and fence the old writer at the host and storage controller. Verify detachment and the independent journal before changing the approved node or writer epoch. Reconcile interrupted operations by ID. Start exactly one approved writer and test denial of the old lease before reopening. A Helm rollback cannot restore the database, graph or authority. Keep the installation isolated if the committed state cannot be proved.

## Isolated pilot jobs

Set `pilot: true`, leave `devices` empty and supply only recorded replies on the collector's read-only device claim. Keep `collector: false` on the service release. For each approved cycle, use a fresh release with `operation: collect` and the pinned collector image. Wait for the previous writer to finish and fence it before the next dispatch. API, collector, audit and maintenance pods use private host sockets for the authority and external receivers. Keep collection and integrations disabled during recovery.

With `operation: verify`, both the reader and verifier run as single-attempt Jobs. The reader keeps its readiness probe and private Service. The verifier waits up to 30 seconds for TCP startup within the signed plan window. Once connected, any failure ends the attempt. Confirm both Jobs completed, the verifier was retired and the witness retained the receipt before removing the release.
