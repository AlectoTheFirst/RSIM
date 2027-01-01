# Collection

## Set up a collection

Keep all device I/O in [`rsim-collect`](../../../crates/rsim-collect/src/lib.rs). Enable each source and its transport through the [crate features](../../../crates/rsim-collect/Cargo.toml). HTTPS uses SSH for jump hosts. Check the command or API request against the [collection fixtures](../../../crates/rsim-collect/tests/fixtures/) and follow the stored reply through ingestion to a query.

Provision [snapshot keys](../../src/content/docs/rsim/deployment.md#snapshot-keys) once with `rsim-collect --data "$data" init-keys` before the first `run` or demo `seed` of a new store. Keep both key files outside the data folder. Keep the data and env files outside the checkout. The [key tests](../../../crates/rsim-collect/tests/integration/keys.rs) check that provisioning refuses to overwrite keys and that `status` creates neither keys nor a store.

Check [collector setup](../../../crates/rsim-collect/src/bin/rsim-collect.rs) with both [env files](../../src/content/docs/rsim/collection.md#vendor-environment-keys) and [resolved inventory settings](inventory.md#settings-and-collection). A device override takes precedence over its group or the vendor env key. Reload the inventory on a version change. Reject duplicate device IDs before fetching. A missing required secret stops setup. Keep the schedule of an unchanged device across reloads. Reset its backoff when its address, vendor, credential, API site, route or managed secret revision changes.

## Schedule a cycle

The [scheduler](../../../crates/rsim-collect/src/schedule.rs) adds the current device interval to the last successful collection time. The default is 60 seconds, or 900 seconds for Equinix. A failed device retries after 60 seconds. Double the delay on each successive failure up to 900 seconds.

Include devices due within 1 second of the cycle time. Force the first read and distribute the next full reads over 900 seconds by device ID. Then force the first due read at each full interval. Force every read for devices with intervals of at least 900 seconds.

In the [pipeline](../../../crates/rsim-collect/src/pipeline.rs), keep manual devices out of the automatic schedule. A collection request wakes the collector immediately and forces one read of each requested device still in inventory, including manual devices. Merge a request with an already due read. Wake immediately for a removal or vendor replacement. Otherwise wake at the earliest automatic due time or after 60 seconds, whichever comes first.

Keep bounded channels between scheduling, fetching, classification and storage. Hold the global and per-vendor fetch permits until the next stage accepts the capture. Preserve device ID order in the report. Test channel limits, manual requests, backoff and timeouts with paused Tokio time.

The [payload queue](../../../crates/rsim-collect/src/pipeline/payload.rs) allows 256 MiB of raw sections and another 256 MiB of extracted rows. Count buffer capacity and keep the reservation through classification or the store write. If a completed batch cannot fit, stage its bytes in an encrypted anonymous file in the store directory before waiting for capacity. A batch larger than the allowance takes the whole reservation and stays on disk until a worker opens it. Active device reads, that worker's temporary data and section metadata can use additional memory. Run `cargo test --locked -p rsim-collect --lib a_blocked_sink -- --nocapture` to compare queued bytes for different peer counts and table sizes.

## Classify sections

Define each [`SectionSpec`](../../../crates/rsim-collect/src/source.rs) once per device. Return sections in a fixed order. Derive follow-up commands from the same cycle. Start each serial timeout when the command goes out. The default limits are 20 seconds per section and 45 seconds per device. Equinix and Infrahub use the inventory timeout for paged sections. Keep completed replies when the device deadline expires. In a serial batch, stop on a connection error, 2 consecutive timeouts or the device deadline. Record unsent commands as failures.

Check [classification](../../../crates/rsim-collect/src/classify.rs) across consecutive cycles.

| Read result | Expected section |
|---|---|
| Complete reply, including a valid empty table | Store a `Fresh` section. A successful empty inventory removes earlier children. |
| Optional section with `TransportError::NotFound` | Record `Absent` with the reason and no blob. Remove its former rows. A later transport failure preserves the absence. |
| Failed read or unusable extract | Keep the prior blob and its time as `Old` with the error. Without a prior blob or retained absence, record `Missing`. |
| Usable partial extract | Replace the previous complete blob with the current `Fresh` blob and readable rows. Omit the change hash and report the extraction error in `CycleReport::extract_errors`. |

Implement `Extract::partial_rows` only when ingestion can identify the unread entries from the section. In the [NX-OS tests](../../../crates/rsim-collect/tests/integration/nxos.rs), follow a complete table with a missing path and then a complete recovery. Check `SectionEntry::partial()`, the reported error and the route lookup in each cycle. Only the affected selection becomes `Unknown`. Check the same prefix in another VRF.

Retain old data for diagnostics and identity. Exclude stale routes, links and configuration from current forwarding. A retained address can still rule out an external handoff. Test a failed operational section with the other sections current. Check the [reported result](../../src/content/docs/rsim/collection.md#failed-reads) separately from `Capture::failed()`, which tests whether every remote read failed. An absent optional section does not count as a failure.

## Hashing, inheritance and publication

Include every field that affects interpretation in the change hash. Test a counter or age change separately from a change of state. An equal hash or a volatile section allows reuse of the stored blob until a forced read. The WireGuard sections bypass this shortcut. A forced refresh with the same change hash adds no class to `CycleReport::changed`. Revalidate retained data when the rules for interpreting identical bytes change.

Rebuild a shared table from all contributing sections when a blob changes, disappears or needs reinterpretation. Read unchanged parts from their retained blobs, including old rows for diagnostics. A storage error reading a retained blob stops publication. Inherit sections, tables and the last reachable management address only for the same device and vendor. Remove a departed device. A manual replacement from another vendor has no manifest or rows until its first requested collection.

Refresh the base when `HEAD` changes between cycles. Wait for a later whole second than the newest snapshot. Preserve the [parent check during publication](storage.md#publication). Test competing writers in the [cycle tests](../../../crates/rsim-collect/tests/integration/collect.rs).

On an existing store, a change to the inventory version or site map can publish a snapshot even with no reads. Preserve collection times and BGP capture settings when updating aliases or HA settings on uncollected devices. An unchanged cycle with no removal writes nothing.

Check [site changes and removals](../../../crates/rsim-store/tests/store.rs) separately from inventory resolution. The pipeline builds the site map from `Device.site` for VyOS, NX-OS, IOS-XE and IOS-XR. [Inventory resolution](../../../crates/rsim-inventory/src/resolve.rs) separates geographic `site` from `console_site`, which selects a UniFi site or VeloCloud enterprise. The collector uses the geographic site for SSH devices and the console selector for API devices. Keep the selector in the device manifest. When the UniFi console or VeloCloud orchestrator address or selector changes, withdraw the former sections and tables even for a manual target awaiting its first read. On a legacy manifest, check the address and site-qualified command paths before reusing data. Rebuild that device’s derived tables when recording its selector for the first time.

Check [retention](../../src/content/docs/rsim/snapshot-management.md#snapshot-retention) only after publication and at most once per hour. Use inventory `history_days` or 30 days by default. Preserve the newest and [pinned snapshots](storage.md#readers-and-pruning). Report a prune error in `CycleReport::prune_error` and count that attempt towards the hour.

## Transports and secrets

Use [`plain_address`](../../../crates/rsim-collect/src/trust.rs) for connection and pin lookup. A transport URL must match the scheme and omit credentials, paths, queries and fragments. Include the proxy and ordered jump hosts in [`Route::pin_name`](../../../crates/rsim-collect/src/path.rs). Authenticate each [hop](../../../crates/rsim-collect/src/tunnel.rs) with its own credential.

Check [SSH](../../../crates/rsim-collect/src/ssh.rs) with a channel per command on one connection (`exec`), sequential commands up to the prompt (`shell`) and a login per command (`connection`). Keep banners, prompts, terminal controls and vendor errors in the [CLI rules](../../../crates/rsim-collect/src/cli.rs). Limit legacy algorithms to devices that require them.

Reject a key that differs from its pin. Record the SSH host, port, key type and SHA-256 fingerprint in the device manifest when a pin exists. An explicit [pin replacement](../../src/content/docs/rsim/remote-collection.md#ssh-host-keys) removes only the requested SSH device pin from the data folder's `pins` file. Force collection, close the connection with the missing pin and pin the next key for that route even under `Strict`. Preserve the jump host pins.

Keep [HTTPS](../../../crates/rsim-collect/src/https.rs) certificate pins, CA bundles, public roots and `NoVerify` separate. Require pinned jump hosts on an `ApiServer` route. Send API keys and tokens through `key_header`. Password and OAuth client logins get one renewal on HTTP 401. Restrict `post_read` to the source's [allowed read paths](../../../crates/rsim-collect/src/transport.rs). Return HTTP 400 to 599 to status-aware callers with at most 200 characters on one line.

Share connection limits, request pacing and the HTTP 429 wait by API server address. Honour `Retry-After` in seconds or as an HTTP date. Use 5 seconds if unreadable. Apply the device retry count and request timeout separately. The transport defaults to zero retries and 60 seconds per request.

Apply [redaction](../../../crates/rsim-collect/src/redact.rs) to Equinix, VeloCloud, Proxmox VE and Infrahub JSON before hashing and storage. Replace secret values recursively with `[redacted]`. Cover nested settings, SNMP communities, activation keys and private or OpenVPN static key blocks in arbitrary strings. Verify the stored bytes with synthetic secrets.

## Router observations

- [VyOS](../../../crates/rsim-collect/src/vyos.rs) extracts next hops marked `fib`, or all hops if none has that flag set. Preserve the discard type and leave an unstated `active` flag null. Only an omitted gateway can indicate a direct hop. Reject routes from another address family. Request LLDP only with `service lldp` in the current configuration. Accept the empty `json0` reply `{"lldp":[{}]}`. Require a local name and chassis and port IDs for each neighbour. Read only public [WireGuard fields](../../../crates/rsim-collect/src/vyos/wireguard.rs). Keep tuple coverage separate from handshake and traffic statistics.
- [NX-OS](../../../crates/rsim-collect/src/nxos.rs) normalises a single `ROW_*` object to a list and a null row to an empty list. Validate route and MAC containers before reusing a filtered hash. Preserve VRF suffixes on next hops and leave the hop kind and activity null. IPv4 and IPv6 contribute to the same routes table. Read IPv6 neighbours under each address family or directly under the VRF. Fail the extract for an invalid IPv6 address.
- [IOS-XE](../../../crates/rsim-collect/src/iosxe.rs) and [IOS-XR](../../../crates/rsim-collect/src/iosxr.rs) retain text. Keep bundle, first-hop redundancy and IPv6 observations optional. For IOS-XE, derive per-VRF ARP and IPv6 neighbour reads from the current `show vrf detail` in name order. Preserve a failed VRF marker alongside successful replies. A connection error or timeout on the prerequisite or on every part fails the combined read. Check [IOS-XE](../../../crates/rsim-collect/tests/integration/iosxe.rs) and [IOS-XR](../../../crates/rsim-collect/tests/integration/iosxr.rs) for changes hidden by volatile patterns.

Preserve the requested [BGP capture mode](../../../crates/rsim-store/src/manifest.rs) in the manifest even when no peer commands run. Direct env collection and inventory default to `all`. The device env key overrides the vendor key. With `off`, omit BGP reads. With `sessions`, read summaries only. With `all`, also read neighbour details and the received, accepted and advertised routes.

Build [peer commands](../../../crates/rsim-collect/src/bgp.rs) from this cycle's summaries. Include dynamic peers and exclude listen ranges. NX-OS, IOS-XE and IOS-XR request IPv4 or IPv6 unicast according to the peer address. VyOS reads IPv4 peers only. Keep VRF, peer, family and direction distinct. An empty table establishes absence only for that scope. A failed part leaves its scope unresolved.

Use the NX-OS default summary only when the switch refuses the all-VRF form. On IOS-XE and IOS-XR, derive VRF summaries from the running BGP configuration. Retain AS numbers, peer addresses, state words and current prefix counts in summary hashes. Exclude timers and message counters. The [BGP tests](../../../crates/rsim-collect/tests/integration/bgp.rs) cover changes to a remote AS or a single peer's count, including a transition to zero.

Keep [OSPFv2 and OSPFv3](../../../crates/rsim-collect/src/ospf.rs) sections optional. NX-OS covers all VRFs and IOS-XE covers each process. On IOS-XR, collect the default VRF separately from each configured VRF for [OSPFv2](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/routing/b-ncs5500-routing-cli-reference/b-ncs5500-routing-cli-reference_chapter_010.html) and [OSPFv3](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/routing/b-ncs5500-routing-cli-reference/b-ncs5500-routing-cli-reference_chapter_011.html). Keep the VRF with each reply, including failures. On VyOS, read each version independently in its [configured VRFs](https://docs.vyos.io/en/1.5/configuration/vrf/) using the [FRR OSPFv3 command scope](https://docs.frrouting.org/en/stable-9.1/ospf6d.html). Preserve the direct OSPFv3 answer when only the default VRF runs it. Test a denied command separately from a missing feature. The [OSPF tests](../../../crates/rsim-collect/tests/integration/ospf.rs) check publication on a change of metric, sequence, checksum, relative instance age or expiry. A shared clock tick below expiry keeps the previous snapshot.

A neighbour can supply the metric type of an incomplete external LSA. Compare the relative ages of its live copies across devices before publishing. The [cycle queue](../../../crates/rsim-collect/src/pipeline/external.rs) stages the original responses and any simultaneous table updates until the comparison is possible. Keep normal suppression when the reports remain within the same [900 second interval](https://www.rfc-editor.org/rfc/rfc2328.html#section-13.1) or remain outside it. Ingestion verifies both interfaces and the LSA bodies before using peer evidence.

## API sources

### Equinix

Collect one [Equinix account](../../../crates/rsim-collect/src/equinix.rs) per device with OAuth client credentials. Search connections with the port or Network Edge device UUIDs from the current cycle. An empty list needs no search. A failed prerequisite leaves the dependent read unsent. Reject non-object page items, an empty page before the declared total and more than 10,000 pages. Sort by UUID and then canonical bytes.

For a provisioned device with an assigned interface missing operational status, fetch interfaces within the device list timeout. Merge by ID without replacing a supplied status. Keep conflicts local to that interface and independent of reply order. An interface HTTP 404 adds nothing. Other error statuses or missing IDs fail the section. A 404 on an optional Network Edge list makes it absent.

Keep local `bindings` even after a failed login. Exclude them from the remote success check. The [Equinix tests](../../../crates/rsim-collect/tests/integration/equinix.rs) verify that a failed login still puts the account in `failed` and starts backoff.

### VeloCloud

Use one [device per enterprise](../../../crates/rsim-collect/src/velocloud.rs). Require release 5.0.0 or later before reading. Share `getAggregates` within a cycle only for the same orchestrator address and token identity. Clear that cache in `begin_cycle`. Share request workers by address. Derive edge configuration and state from one reply. Use the v2 edge list only for a gap or no usable Portal edges. Send the next page token as the only query parameter. Reject malformed or repeated tokens and more than 10,000 pages.

Keep Portal gaps separate from device failures. Portal HTTP 400, 403, 404, 405 and 501 or an error member give a gap. The BGP sessions endpoint excludes 400 from that list. A missing numeric enterprise ID prevents dependent Portal reads. Invalid JSON, paging errors and a module HTTP 401 fail the device.

Restore a module only when its saved signature matches the edge listing and referenced hub or cluster memberships in the same snapshot. Skip partial reads and entries without this evidence. Scope it by address, API base, release, enterprise and token identity. Refresh missing modules and modules whose serial number, link identity or configuration changed. The default expiry is 1,800 seconds. A value of zero forces a refresh every cycle. Fetch SD-WAN peers each cycle for edges with numeric Portal IDs.

After a transport failure, HTTP 429 or a server error outside the gap list, reuse only a matching module. Preserve its original observation time and set `_freshness.stale`. Without a match, record a gap. Never cache a gap. Retry a stale module on the next scheduled read, including after a restart. The `edge_modules/v3` change identity includes the edge ID, payload or gap, effective stale flag, opaque scope key and membership signature. Observation time controls expiry. A refresh with only a newer time can leave an earlier timestamp on disk, which may trigger an early read after restart. Evict unseen edges after a successful cycle. Test [separate tokens, refresh failures and restart](../../../crates/rsim-collect/tests/integration/velocloud.rs).

### UniFi and Proxmox VE

Collect each [UniFi console site](../../../crates/rsim-collect/src/unifi.rs) separately. Keep port profiles and the classic and zone firewall paths optional. Retain client attachment and port state when excluding volatile statistics. Apply the client certificate only to UniFi consoles.

Collect one [Proxmox VE cluster or standalone node](../../../crates/rsim-collect/src/pve.rs) per device. Derive node and guest reads from successful cluster status and resource replies. Limit guest configuration to the permitted keys. Read interfaces for running containers and running VMs with the guest agent enabled. Include guest firewall reads only for guests with a firewall enabled on a network option. A required read fails on an HTTP error. Within a composite read, HTTP 401 fails the section and other error statuses produce individual gaps. Test [missing prerequisites and connection failures](../../../crates/rsim-collect/tests/integration/pve.rs).

### Infrahub and site imports

Configure one [Infrahub branch](../../../crates/rsim-collect/src/infrahub/mod.rs) per inventory device. Match exactly one profile in automatic mode. Resolve the first available field candidate against the branch schema. Send only [read-only queries](../../../crates/rsim-collect/src/infrahub/query.rs) with the branch escaped as one path segment. Keep normalised IDs and source kinds in stable order. Report unknown endpoint and location roles as schema warnings.

Keep a filtered site's ancestors, descendants, hosted devices, panels and incident cables. Fail all 5 sections together on a schema mismatch, GraphQL error, short result, changing count, unmatched facility or transport error. Check [page order and conflicting IDs](../../../crates/rsim-collect/tests/integration/infrahub.rs).

After a database cycle, [import sites](../../../crates/rsim-collect/src/infrahub_sync.rs) for collected Infrahub devices with `import_sites` enabled. An explicit import request works with either setting and triggers no device read. Require fresh `locations` and `devices` in the newest snapshot.

1. Use a valid unique site shortname and the nearest metro, country and region ancestors. Resolve placement through the rack, hosting device or deployment location in that order. Stop on cycles. Exclude duplicate device IDs, decommissioned devices and provider ports.
2. Match host IP, case-insensitive full name and first label in order. Stop at the first matching rule. Report ambiguous matches. For competing claims, place only a unique strongest match.
3. Preserve [site ownership](inventory.md#sites-and-neighbours). Leave manual assignments and other sources' placements intact. Remove no sites and clear no placements. Apply changes once as `infrahub:<device>`. An unchanged import preserves the inventory version. The [database cases](../../../crates/rsim-collect/tests/integration/infrahub_sync.rs) need `RSIM_TEST_DATABASE_URL` to exercise SQL.

## Replay and demo estates

Use [`FakeTransport`](../../../crates/rsim-collect/src/fake.rs) for pipeline tests. Run [SSH](../../../crates/rsim-collect/tests/integration/ssh.rs) and [HTTPS](../../../crates/rsim-collect/tests/integration/https.rs) tests against loopback servers with keys and certificates generated at test time. Test proxy and jump host logins with the [route helpers](../../../crates/rsim-collect/tests/integration/route.rs). Start with an [integration module](../../../crates/rsim-collect/tests/integration/main.rs), for example `cargo test --locked -p rsim-collect --test integration collect::`, before running `cargo test --locked -p rsim-collect`.

Compare [decoded rows](../../../crates/rsim-collect/tests/integration/replay.rs) with independently checked [offline replay expectations](test-infrastructure.md#replay-a-collector-response). For NX-OS, `Altn BLK` yields `false`. Reserve `null` for unrecognised combinations. Keep external captures and their expected rows outside the checkout.

Change the [generator](../../../crates/rsim-collect/examples/demo_enterprise/mod.rs) to update the [enterprise](../../../demos/enterprise/) and [global](../../../demos/global/) networks. Derive routes, ARP, MAC and spanning tree from the same model. Keep the [BGP selection](../../../crates/rsim-collect/examples/demo_enterprise/bgpsim.rs), [advertised paths](../../../crates/rsim-collect/examples/demo_enterprise/bgp.rs) and accepted prefix counts consistent. A leaf advertises a host through EVPN only with an active port and SVI and both VNIs. Remove dependent routes, ARP entries, LLDP records and BGP sessions when a port goes down.

In the 40-device estate, the provider sends a default and `192.0.2.0/24`. Only the default passes import. The [43-device global estate](../../../crates/rsim-collect/examples/demo_enterprise/global.rs) uses a dual-stack eBGP underlay, static provider defaults and a deny-all `ISP-IN`. Preserve the shared AS of each vPC pair and of each data centre's border leaves.

The [seed](../../../crates/rsim-collect/src/demo.rs) reads `devices.txt` and overlays 3 hourly cycles of reply files starting at `cycle-1`. Omitted BGP mode in this file means `sessions`. The generator specifies `all` for BGP speakers. Map each reply file to its command with a tab in `commands.txt`. Keep the original cycle files available throughout the seed. Small command replies share the overlay bytes. The local replay transport reads replies larger than 64 KiB on demand and checks each against the original file hash before handing it to the collector. A missing command makes an optional section absent. A failed device, failed section or extraction error fails the seed. A store with a snapshot rejects seeding unless `--if-empty` skips the write.

Run `cargo test --locked -p rsim-collect --test integration demo:: -- --include-ignored` for the [byte comparisons and query checks](../../../crates/rsim-collect/tests/integration/demo.rs). The `demo::generated_` cases replay both the committed and freshly generated inputs in separate temporary stores. Check every guard difference in all 3 cycles before replacing a fixture. The global RIB guard expects the seeded `PROD` prefix `10.200.0.0/16` only at `ams-bl2` and `iad-bl2`. The byte comparison excludes the hand-written [global README](../../../demos/global/README.md) and a top-level `.DS_Store` in either checked-out demo directory.

Generate [scaled estates](../../src/content/docs/rsim/collection.md#global-demo-size) outside the checkout in a new directory. The 100, 1,000, 10,000 and 50,000 endpoint totals include the named hosts. Set `RSIM_DEMO_ENDPOINTS` to exercise [builds and queries across all 3 cycles](../../../crates/rsim-collect/tests/integration/demo/scale.rs).
