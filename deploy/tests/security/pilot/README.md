# Isolated pilot admission

Both deployment profiles use the Linux `rsim-pilot` executable. Keep this build isolated. The release service images, role executables and independently administered admission socket must be provisioned before starting a pilot. Do not symlink the legacy API or collector into the role directory.

## Profile

The pinned image contains the raw 32-byte Ed25519 verification key at `/usr/local/share/rsim/pilot.pub`. The control plane mounts `/etc/rsim/profile.json` and the detached 64-byte signature at `/run/rsim/proof/profile.sig`. Sign the bytes of `rsim.pilot.profile.v1` followed by a zero byte and the exact profile bytes. The JSON object contains these fields.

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

Encode each byte array as a JSON array of unsigned bytes. Profile data must contain no passwords, tokens or private keys. Mount the signed profile read-only and keep it immutable throughout the process lifetime.

## Host supervisor

The role-specific supervisor serves a private stream socket at `/run/rsim/proof/admission.sock`. Each connection carries 66 bytes. The first is version 1. The second selects preflight (1), run (2) or readiness (3). The next 32 are the SHA-256 of the exact signed profile bytes and the last 32 are a fresh random challenge. On approval, return the 64-byte signature over `rsim.pilot.admit.v1`, one zero byte and the entire challenge. On refusal close the connection. The launcher rejects replies after two seconds, including suspended time.

Authenticate the peer and workload independently. Match its profile digest, boot, installation, node, image, mount identities, protection, network policy, authority continuity and exclusive writer epoch against the signed deployment evidence. A run requires a live watchdog and a current grant. A readiness request additionally requires a healthy running instance of that role. Never sign a request on the basis of its supplied digest alone. Retire a lost grant immediately. The supervisor must remain independent of copied artifacts.

## Process boundary

Preflight and run both check the hash and ownership of the executable. Run executes that same open file with a cleared environment. The database and migration roles use PostgreSQL 17 and `rsim-migrate`. Other role packages must provide an executable at `/usr/local/libexec/rsim/ROLE` accepting `--profile /etc/rsim/profile.json`. These adapters must validate their role-specific credentials and controls before service. No shell, default database, automatic unlock or legacy fallback participates.

A verification run binds the query receipt to the approved plan, release operation, destination and cut before the independent witness signs the result. Retain the signed outcomes and separate journal checkpoint for restart. A drill stops after verifier retirement. Only a separately authorized replacement can proceed to permanent access and publication.
