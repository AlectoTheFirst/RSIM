# UniFi

Follow the [ingestion rules](../components/ingestion.md). Check the [collector sections](../../../crates/rsim-collect/src/unifi.rs) against the [site reader](../../../crates/rsim-ingest/src/unifi/site.rs). Keep the [coverage rules](../../../crates/rsim-ingest/src/unifi/coverage.rs) for networks, WLANs and port profiles in sync with the fields the reader uses.

The [lowerer](../../../crates/rsim-ingest/src/unifi/lower.rs) builds switches and access points (APs) for each site. Keep source spans on every function. Use the device row when no more specific row applies. Keep device identities consistent with [device facts](../../../crates/rsim-ingest/src/facts.rs). When labels collide, use the site and full chassis MAC.

Check every site response before treating its data as a current list. An error envelope can contain an empty array. Keep the last valid rows marked old until the controller returns a successful response. Check the response status again when loading an older snapshot, even if its manifest marks the section fresh. Only use current rows when assigning stations to access points and WLANs.

## Port membership

- Use `Network::bridge` for both native and tagged networks. Exclude disabled networks, invalid VLANs, WANs and VPNs. Infer a missing native network only when exactly one eligible network is untagged. An explicit but invalid reference leaves the native network unknown.
- Read the forwarding mode, networks and isolation from the profile selected by `portconf_id`. Check `tagged_vlan_mgmt` when resolving the mode. An unknown mode leaves tagged traffic uncertain. A missing profile affects the whole port.
- Preserve every matching profile row in the trace. If profiles disagree only on tag admission, return `Unknown` only for disputed tags. Conflicting native networks, isolation, security, aggregation or disabled state affect the whole port.
- Accept TPID `0x8100`. Other TPIDs give `Unknown`. Check uncertain membership before assigning a native VLAN. Send affected unicast and flood copies to `port/<n>/unknown` on egress.

## Port security and aggregation

Check `port_table`, the profile and `port_overrides` for security and operating mode. Record unsupported modes such as `mirror`, `routed` and `routed_aggregate` in `Port::unhandled`. When `port_security_enabled` is true, require consistent flags and matching, nonempty lists of valid source MACs in `port_security_mac_address`. At `port/<n>/in`, an allowed source continues to `port/<n>/secure`. Other sources give `Unknown`.

In `fold_aggregates`, compare `aggregate_members` or the consecutive ports from `aggregate_num_ports` with `aggregated_by`. Mark invalid references and inconsistent membership as unhandled. Map clients, LLDP records, uplinks and `Summary::channel` to the first port. Any active member brings the aggregate up. A link failure on the first port takes down the aggregate. A failure on another member affects that member.

## Uplinks and spanning tree

Use the controller topology for links within a site. Infer a missing [switch uplink](../../src/content/docs/rsim/collection.md#unifi-switch-uplinks) only when LLDP identifies one local port and a port ID or the parent's downlink table confirms it. Reject conflicting records.

An AP without a port table gets one uplink. Derive its VLANs from active virtual APs and its spanning tree state from the far port. Leave membership unknown if a WLAN or network cannot be resolved. Check the far port's VLANs independently.

An enabled, active port normally requires `stp_state` of `forwarding`. Missing operational state or an unreadable spanning tree state leaves forwarding unknown. A leaf AP with one active wired uplink and `stp_state` of `disabled` can rely on a forwarding switch port. Both ports must agree on native or tagged membership. This decision requires no router neighbour. Exclude the link from spanning tree change checks when the switch reports `stp_edge_port` as true.

When a scenario invalidates spanning tree evidence, return `Unknown` for affected networks. Use `stp-link-down` for link loss and `stp-topology-change` for topology edits.

## Clients and isolation

Use `wlan/<ssid>` for an SSID with one WLAN on an AP. If the SSID has multiple WLANs, use `wlan/<ssid>/wlan-<id>` for each. In that case, select a port only if every active virtual AP for that SSID reports its radio and the client's radio identifies one WLAN. Guest policy (`is_guest`) and conflicting WLAN policies leave clients unplaced. Flood copies to those SSIDs give `Unknown`.

A unique usable neighbour on the connected router can confirm a tagged WLAN despite a conflicting client report. Match the interface, IP and MAC. Conflicting address observations prevent confirmation. With no exact IPv4 observation, apply the [IPv6 link-local checks](../../src/content/docs/rsim/assumptions.md#how-rsim-decides) only when the client reports the unique native network and the active WLAN's tag. Require a matching router subnet and an unambiguous station MAC on that interface. Preserve the supporting rows on the attachment.

On a station move use the current station and AP rows. A failed WLAN read cannot confirm a binding or establish that a WLAN is disabled. Preserve the current attachment and matching WLAN rows even for an unresolved guest policy.

Keep unresolved clients at `unplaced/<endpoint>` with a reason. Cached ports on a disconnected device cannot establish forwarding. A known disabled access port retains the wired attachment and drops its traffic.

Return `Unknown` for traffic from an SSID port to a client on that port or on an isolated WLAN on the same AP. [Client Device Isolation](https://help.ui.com/hc/en-us/articles/18965560820247-Implementing-Network-and-Client-Isolation-in-UniFi) blocks direct communication when it applies. The legacy `l2_isolation` field alone cannot establish the effective policy, its overrides or the mapping to a virtual AP. A true value also leaves clients on the same WLAN across APs unresolved. Check switch isolation separately. Wired isolation gives `Unknown` for unicast and flood copies between potentially isolated ports on the same switch.

## Host resolution and tests

Resolve addresses within each network. Keep conflicting client owners and their spans. Do not create local endpoints for route next hops or clients behind another device in the twin. Use a router subinterface as a gateway only when its MAC matches the parent port. Add [routed peer addresses](../../../crates/rsim-ingest/src/links.rs) only on admitted networks without an existing address entry. Conflicting peer MACs leave that entry absent with a note.

Extend the [site fixtures](../../../crates/rsim-ingest/tests/fixtures/unifi/) and [estate tests](../../../crates/rsim-ingest/tests/integration/estate.rs). Check both directions, flood copies, source spans and an unaffected network. Check [device facts](../../../crates/rsim-ingest/tests/integration/facts.rs) for identity changes and [Proxmox integration](../../../crates/rsim-ingest/tests/integration/pve_estate.rs) for clients behind a joined port.
