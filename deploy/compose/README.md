# Run an installed Compose release

Use the Compose archive, the client and host packages and the image pins from the same verified release. The images run on Linux amd64. Use Python 3 and PyYAML. Preload each role image by its exact release digest. Keep the owner package offline.

Set RSIM_PROJECT and separate absolute RSIM_CONTROL_ROOT, RSIM_PRIVATE_ROOT and RSIM_DATA_ROOT directories. For each of live, recovery and conversion, install the 32-byte public profile verification key in the control root under `<zone>/anchor/pilot.pub`. This file must be a root-owned regular file with one link and mode 0444. Keep its signer outside the installation. Use a separate directory for each zone.

Run `python3 -B deploy/compose/pilot.py --engine ENGINE --images /absolute/path/images.lock.json config` to inspect the effective document. Set ENGINE to the installed Compose provider’s lowercase name. Use the same options with `--admission-seconds 90 up ROLE` to create a single prepared workload. Start the signed primary first, then the required jobs. Each launch requires independently mounted profiles, proof sockets, role credentials and the matching signed supervisor decision. The controller must fence the existing writer before attaching a new writer. The database, key owner, restricted importer and verification pair remain separate.

The API listens on loopback port 8787 and the optional TLS webhook on loopback port 8788. Forward only the configured origin and callback. Keep request bodies, authorization headers and query strings out of proxy logs. Only the installed collector gets device opening keys. The demo job takes a signed, read-only recording. The conversion job sees a read-only legacy source and a fresh destination. The prune job receives no decryption or publication key. Use separate projects for replacement databases. Preserve the recovery audit and verification ordering below.

## Rehearsal profiles

The following pilot mode uses separately built rehearsal images. Release images require the independent verification mount provided by `--images`.

Use an isolated Linux runner with Python 3, PyYAML, an approved Compose provider and the [required host inputs](../tests/security/compose/README.md). Use separate project names for the original installation and each recovery. Prepare the images, independent host supervisor and [private mounts](../tests/security/pilot/README.md) first.

Run `python3 -B deploy/compose/pilot.py --engine docker config` or select Podman with the engine option. The command renders all explicitly named profiles with the signed pilot overlay. The output contains mount paths and endpoint names. Keep it private. The `--base` flag inspects the base configuration alone. The program expands only the project's required settings. It resolves the overlay by container path before asking the engine for its actual configuration. This also supports providers that treat an asterisk as a literal profile.

Start one admitted role at a time with `python3 -B deploy/compose/pilot.py --engine docker up postgres` or use the corresponding Podman command. Provision all dependencies first. With Podman the launcher checks the running dependency's project, role, image, user, mounts and readiness before and after the operation. Only the new role is submitted for startup, except when launching the verification pair. This avoids starting the database a second time on providers that recreate dependencies. The launcher refuses an existing container for that role, a missing or redirected bind source, an unpinned image or a missing credential root. Inspect the result of each single-use role before retiring it. Preserve all receipts and privately retained evidence before starting another job.

When the supervisor must pin a new workload's mount IDs or cgroup after creation, use `--admission-seconds 90` before `up`. Pre-create an empty, read-only profile bind and a fresh proof directory. Keep all private mounts in place. The host verifies the workload and reads the actual namespace mount records. Complete the private profile, sign it, then publish the detached signature and bind the admission socket. Freeze the profile for the lifetime of the role. The launcher waits at most 120 seconds for provisioning. The existing signature, role, clock, admission and lease checks remain mandatory. A failed or expired decision requires a fresh attempt.

## Prepare a replacement for audit replay

After a successful import, retire the import login and stop the measured recovery primary. For a replacement, start the same data directory with `--replacement-audit up recovery-postgres`. Sign a fresh profile over [the replacement login rules](replacement.hba). They remove the import login and accept the independent audit worker with TLS and SCRAM. Keep that worker's short-lived credentials in separate custody until the signed verification outcome. Use the ordinary recovery configuration for a drill. The [reconciliation procedure](../tests/security/pilot/receivers.md) describes the two delivery channels.

## Admit a verification pair

The independent recovery guard checks both process groups before authorizing the reader. Start the recovery database first and wait for its health check. Both containers must be absent. Prepare both profiles and empty proof directories. Run the launcher with `--admission-seconds 120 --paired-verification up verifier` to create the two waiting launchers together. With this option Compose waits for the reader process to start. Waiting for the reader to report healthy at this stage would prevent the guard from measuring the verifier.

Measure both processes, sign both profiles and start the guard and monitor before the signed window opens. Keep the admission sockets unavailable until the window opens and the authority is ready. Admit the reader first. Confirm the listener before admitting the verifier. Both roles still require independent authorization, matching plan digests and mutual TLS. The database health dependency and all ordinary startup conditions are unchanged.

## Confirm the local API endpoint

Check the loopback listener separately after the API reports ready. A provider can render the port mapping and still omit the listener on an internal bridge. Inspect the running API's actual published ports. If the mapping is absent, use a host-managed TCP forwarder from 127.0.0.1 port 8787 to port 8787 on that measured API instance. Retire the forwarder with the instance and revalidate the destination on every start. Keep the engine socket out of the forwarder.

Pass TLS through to the API. Before enrollment, authenticate the configured server name with the approved CA and compare the leaf digest to the independent deployment record. The [synthetic client](../tests/security/pilot/exercise.md) performs these checks before sending any credential.
