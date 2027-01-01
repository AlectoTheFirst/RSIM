# Proxmox VE

Follow the [ingestion rules](../components/ingestion.md) for each change. The store has one device per cluster. Each node has a twin device named `<store device>/node/<node>`. The [device facts](../../../crates/rsim-ingest/src/facts.rs) use `cluster_status` for node names and `version` for the OS version. The platform and serial number remain `not_read`.

## Snapshot sections

Keep the [collector](../../../crates/rsim-collect/src/pve.rs) and [section list](../../../crates/rsim-ingest/src/pve/mod.rs) in sync. Check each new guest field against the collector's `kept_key` and the [source mask](../../../crates/rsim-ingest/src/pve/mask.rs). The collector requests interfaces for running containers and running QEMU guests with the agent enabled.

Check the array of records from `/cluster/status` before expanding node reads and from `/cluster/resources` before expanding guest reads. A valid empty list clears its dependants. A failed list or one with no usable records leaves those reads unavailable. For a partially readable guest list, preserve each usable row and include an unresolved flood copy for a guest whose identity is unreadable. Restrict it to the reported node when known. Keep the independent list and its results current.

Preserve the source spans and the scope of each `gap` in the [reader](../../../crates/rsim-ingest/src/pve/read.rs). Classify new keys in [coverage.rs](../../../crates/rsim-ingest/src/pve/coverage.rs). If the cluster's `resources` section is unavailable, MAC lookup returns `Unknown`. If one guest's config is unreadable, keep its inventory row without a port. Include an unresolved flood copy if the node is online and the guest could be running. Known unicasts still follow their own ports.

## Guest ports and firewalls

The [lowering](../../../crates/rsim-ingest/src/pve/lower.rs) needs a MAC for each QEMU port `tap<vmid>i<N>` or LXC port `veth<vmid>i<N>`. Templates have inventory rows only. Qualify the endpoint ID `<guest name>-<vmid>-net<N>` with the cluster key if the ID occurs in multiple clusters. Check that incremental and full builds select the same endpoints.

- A stopped guest or `link_down=1` drops traffic even if the firewall options are unreadable. An unknown guest status on a connected NIC gives `Unknown`.
- Apply [firewall defaults](../../../crates/rsim-ingest/src/pve/profile.rs) only when a valid `options` object omits the flag. The datacenter and guest firewalls default to off. The host firewall defaults to on. A disabled datacenter firewall bypasses node and guest firewall checks.
- Use `port_reason` when node nftables or a guest firewall can affect the NIC. Check guest options only for a NIC with the firewall enabled. An unread option that affects the decision leaves the port `NotLowered`. Keep the reason and the relevant spans on the port check.
- An unread node network, an SDN VNet, a missing Linux bridge, an unsupported bridge port type or an unhandled NIC option also leaves the port `NotLowered`.

## Bridge domains

Scope each bridge domain to the cluster, node and bridge. A bond supplies one logical port. Its member links have no separate forwarding paths. A VLAN device in a bridge uses its tag on the raw device. The ports accept TPID `0x8100`. Another TPID gives `Unknown`.

On a VLAN-aware bridge, use a separate domain per VLAN. The default PVID is 1. A NIC without `tag` or `trunks` uses the bridge's tagged VLANs, which default to 2 through 4094. An invalid `bridge_vids` list leaves affected tagged membership unknown in both directions. An unfiltered bridge passes unconfigured tags transparently and has a separate domain for each explicit guest tag. Guest `trunks` on an unfiltered bridge are unsupported.

Keep node bridge and VLAN addresses on their own interfaces. Traffic to a node address returns `Unknown` because the lowering omits node routing. A guest MTU of 1 uses the bridge MTU when available. A NIC with `rate` gets the note `rate not lowered` and no rate condition.

Keep the bridge spans on `mac` and `flood`. For a function without a more specific span, use the node entry, then the first interface, then the cluster version in order of availability.

## Address ownership

Match guest reports by MAC. Exclude loopback and link-local addresses and guest VLAN subinterfaces from the untagged attachment. Only LXC can use configured addresses when observations are absent. QEMU cloud-init `ipconfig<N>` proves neither ownership nor a gateway.

In [estate assembly](../../../crates/rsim-ingest/src/estate.rs), call `guest_links` before the link join. Include the bridge addresses and each guest MAC with its uplink tag for the NIC's native domain. Pass `GuestFacts` to `lower_estate` after the UniFi segments are available.

- Accept client sightings and neighbour addresses only for the matching joined port, tag and MAC. If another edge port sees the MAC, omit the guest attachment and mark the guest port `NotLowered`. Keep the evidence for each observation.
- Group selected VyOS and NX-OS BGP host routes (`/32` or `/128`) by device, VRF and prefix. Skip VRFs with unread routes. Every next hop must identify one guest on the joined segment in that VRF. A reused address requires a matching neighbour. With no neighbour and one guest, selected connected or direct routes must identify exactly one eligible interface. If any hop lacks proof, omit the whole prefix from the guest join. Record proven next hops under `routed_destinations` with their route and neighbour spans. Never use a route as an endpoint address or ingress attachment.
- Combine segment hosts and guest addresses in the native bridge domain. Keep all owners and their spans. Conflicting owners give `Unknown` only in the affected domain. A disputed MAC drops if all its ports are down.
- Use the NIC's local networks when known, otherwise the segment's networks. Use the segment gateway when a segment exists. Without a segment, an LXC gateway needs one exact host match. Preserve base observations and segment facts for scenarios that take an uplink down.

## Tests

Extend the [synthetic sections](../../../crates/rsim-ingest/tests/fixtures/pve/) and check the affected packet and an independent path. Run the relevant tests from the workspace root.

| Coverage | Command |
|---|---|
| [Collector requests and gaps](../../../crates/rsim-collect/tests/integration/pve.rs) | `cargo test --locked -p rsim-collect --features pve --test integration pve::` |
| [Reader and source mask](../../../crates/rsim-ingest/src/pve/) | `cargo test --locked -p rsim-ingest --lib pve::` |
| [Ports, VLANs and firewalls](../../../crates/rsim-ingest/tests/integration/pve.rs) | `cargo test --locked -p rsim-ingest --test integration pve::` |
| [Ownership, replies and failures](../../../crates/rsim-ingest/tests/integration/pve_estate.rs) | `cargo test --locked -p rsim-ingest --test integration pve_estate::` |
| [Guest rows and MAC search](../../../crates/rsim-cli/tests/integration/pve.rs) | `cargo test --locked -p rsim-cli --test integration pve::` |
