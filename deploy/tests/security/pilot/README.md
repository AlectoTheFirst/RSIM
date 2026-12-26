# Isolated pilot admission

Both deployment profiles use the Linux `rsim-pilot` executable. Keep this build isolated. The release service images, role executables and independently administered admission socket must be provisioned before starting a pilot. Do not symlink the legacy API or collector into the role directory.

## Profile

The installed profile mounts an independently pinned 32-byte Ed25519 verification key at `/usr/local/share/rsim/pilot.pub` from an immutable, root-owned source. The isolated pilot image carries its own pinned key at the same path. The control plane mounts `/etc/rsim/profile.json` and the detached 64-byte signature at `/run/rsim/proof/profile.sig`. Sign the bytes of `rsim.pilot.profile.v1` followed by a zero byte and the exact profile bytes. The JSON object contains these fields.

| Field | Value |
|---|---|
| version | Integer 1 |
| role, zone | Selected role and one of live, recovery or conversion |
| installation, writer_epoch | Installation name and positive writer epoch |
| uid, boot_id | Numeric service user and Linux boot ID |
| from, until | Inclusive start and exclusive expiry in UTC seconds |
| deployment | 32-byte SHA-256 digest of the independently approved site record |
| supervisor | Independent 32-byte Ed25519 public key for the host admission service |
| executable | SHA-256 of the approved role executable |
| database | Credential-free PostgreSQL endpoint with required TLS and the role login, or null for a service without database access |
| settings | Role-specific public pins, endpoints, references and limits |

Encode each byte array as a JSON array of unsigned bytes. Profile data must contain no passwords, tokens or private keys. Mount the signed profile read-only and keep it immutable throughout the process lifetime.

## Host supervisor

The role-specific supervisor serves a private stream socket at `/run/rsim/proof/admission.sock`. Each request starts with 66 bytes. The first is version 1. The second selects preflight (1), run (2), readiness (3), attachment (4) or lease registration (5). The next 32 are the SHA-256 of the exact signed profile bytes and the next 32 are a fresh random challenge. On approval, return the 64-byte signature over `rsim.pilot.admit.v1`, one zero byte and the entire request, including any registration fields. On refusal close the connection. The launcher rejects replies after two seconds, including suspended time.

Registration extends the request to 246 bytes. Append the absolute CLOCK_BOOTTIME deadline in nanoseconds (u64), lease ID (16 bytes), instance (16), boot (16), tuple digest (32), key ID (32), key version (u64), purpose (u32), operation (16) and change digest (32). Integers are big endian.

`rsim-supervisor` checks the peer UID and cgroup before requesting an independent host decision. For a separate preflight init container pin its own `preflight_cgroup` digest. All other actions require the workload `cgroup`. The supervisor checks that the process is still in the approved cgroup before returning the signature. The controller receives a u32 byte count followed by a fresh 32-byte nonce, PID (i32), UID (u32), cgroup digest (32), deployment digest (32) and the complete request. Return a raw 64-byte Ed25519 signature over `rsim.pilot.interlock.v1`, one zero byte and the counted payload without the length. Keep the registration channel open until retirement, fencing or expiry. Only the single byte 1 on that same authenticated connection retires that registration. The supervisor forwards it to the controller before the deadline. The controller must fence the holder on expiry, an unexpected byte or a lost stream without timely retirement. One retirement does not release other registrations. The site must supply the controller and enforce process suspension and termination independently.

Authenticate the peer and workload independently. Match its profile digest, boot, installation, node, image, mount identities, access mode, authority continuity and exclusive writer epoch against the signed deployment evidence. A run requires a live watchdog and a current grant. A readiness request additionally requires a healthy running instance of that role. Never sign a request on the basis of its supplied digest alone. Retire a lost grant immediately. The supervisor must remain independent of copied artifacts.

### Host measurement for a Compose exercise

Run [measure.py](measure.py) as a library on the independent test host. Give `Workload` the inspected leader PID, full container ID, approved role, UID and GID, expected bind records from the signed deployment, boot ID and the two executable digests as bytes. First verify the engine's image digest and the container's project and service labels. Keep a pidfd open for that exact leader. Obtain the expected PostgreSQL binary digest from the approved base package.

The library checks the live process, cgroup, mount namespace, bind source and destination, read-only flags, capabilities and binary inodes. Use the resulting mount IDs in the signed settings. Keep the approved measurement outside the container. Call `validate` again with the authenticated request PID and action before each admission. Reject missing or ambiguous observations. This probe grants no access. The controller also authenticates the supervisor, tracks active roles and leases, holds the writer fence and checks service health before reporting readiness.

## Process boundary

Preflight and run both check the hash and ownership of the executable. Run executes that same open file with a cleared environment. The database and migration roles use PostgreSQL 17 and `rsim-migrate`. Other role packages must provide an executable at `/usr/local/libexec/rsim/ROLE` accepting `--profile /etc/rsim/profile.json`. These adapters must validate their role-specific credentials and controls before service. No shell, default database, automatic unlock or legacy fallback participates.

A verification run binds the query receipt to the approved plan, release operation, destination and cut before the independent witness signs the result. Retain the signed outcomes and separate journal checkpoint for restart. A drill stops after verifier retirement. Only a separately authorized replacement can proceed to permanent access and publication.

## Provisioning order

1. Build the `host-tools`, `pilot-postgres` and `pilot` targets of `Containerfile.pilot` with an approved immutable `PG17_IMAGE` and the 32-byte public key as the `pilot_pub` build secret. Pin the resulting digests. Use the [Compose launcher](../../../compose/README.md) to merge `compose.pilot.yaml` on an isolated host or enable `pilot` in the application chart and use the [database release](../../../helm/rsim-database/README.md) for a separate in-cluster primary. The chart relies on externally provisioned storage. Keep host tools outside workload images.
2. [Provision the file keys](provision.md) under their assigned identities. Run `stage` offline as UID 65532 before either deployment. Use isolated file key mounts including publisher and registrar, a private 0700 setup directory and an empty 0700 store owned by the staging user with group 65532. Keep `/var/lib/rsim/setup` private. Transfer `journal.frame` to the independent authority for initialization over standard input. Retain `manifest.json`, protect the enrollment material and project only the approved `installation.json` into the grant administrator's control directory. Bind the packet digest to its signed profile.
3. Configure the authority's private service sockets for identity, lease, approval and control. For separated hosts use one `rsim-pilot-relay` per endpoint on each side with a private owner-only 0400 settings file. Use TLS 1.3, trusted roots and pinned peer leaves in both directions. The client also verifies the server name. Restrict local peers by UID. Keep authority keys and its database independent of the application.
4. Provision the API's private `/run/rsim/tls/chain.pem` and `key.pem` as owner-readable 0400 files and connect its identity and lease sockets. Use the approved host and origin for JSON POST requests to `/v1/auth/setup`, `/v1/auth/login`, `/v1/twins/status`, `/v1/twins/query` and `/v1/auth/logout`. Use the [recorded estate client](exercise.md) to enroll the owner and check the API. Provision a distinct approver before changing device trust.
5. Install signed, scoped service grants and exact job approvals through the [grant administrator](approvals.md). Run one collector job per synthetic cycle using recorded device command fixtures under `/run/rsim/device`. Provide the signed policy and private trust socket. A trust change requires fresh local credentials and independent approval of the staged encrypted candidate. Resume that same candidate. Fence the previous writer before any transfer to rotation.
6. Connect [independent delivery and archive receivers](receivers.md) to `control/delivery.sock` and `control/archive.sock`. The API creates `inventory.sock` in `/run/rsim/copy` (65531:65532, mode 0750). Backup gets a read-only directory view and copies encrypted objects by reference. A copy alone does not establish recovery eligibility.

## Storage and recovery

For Helm pilots, mount the audit delivery socket under the audit control claim. Backup gets its signing material through its private keys claim. The pilot has no separate `delivery`, `seal` or `signing` claim.

Co-locate each Unix socket pair. Project the same socket directory through the role-specific copy claims for API and backup and through the handoff claims for key-release and restore. Only the socket producer gets a writable directory. Project the frozen replacement graph through the read-only archive claim and the separate restore store claim with matching device and inode. Retain exclusive writer fencing. Never mount one exclusive pod claim into two pods.

Capture the [synthetic copy inventory](copies.md) before the loss exercise. Follow the [offline handoff](offline.md) for key release and import. The pilot image includes the single-use `verify-api` and `verifier` roles. Run `rsim-authority recover`, [`rsim-recovery-operator`](operator.md), `rsim-recovery-station` and `rsim-recovery-witness` as separate host identities. Use the [application monitor](monitor.md) to record admissions and mock service attempts. The site supplies the independent host controller, designated reviewers and independent retention locations. Keep the replacement fenced until authenticated verification and independent publication approval are complete.
