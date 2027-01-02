# NX-OS

Follow the [ingestion rules](../components/ingestion.md). Check the command and JSON shape in the [collector](../../../crates/rsim-collect/src/nxos.rs) against the [state reader](../../../crates/rsim-ingest/src/nxos/state.rs). The collector normalizes single `ROW_*` objects to lists. Resolve abbreviated interface names against the [NX-OS interface types](../../../crates/rsim-ingest/src/nxos/names.rs) before joining rows across sections.

## Running configuration

Pair each handled path in the [classification table](../../../crates/rsim-ingest/src/nxos/table.rs) with a [reader](../../../crates/rsim-ingest/src/nxos/config.rs). Check the [profile](../../../crates/rsim-ingest/src/nxos/profile.rs) for defaults, merge rules, scenario impact and the scope of unhandled commands. Check both the text and JSON [secret masks](../../../crates/rsim-ingest/src/nxos/mask.rs) when adding authentication fields. Coverage reports and unread paths must also mask secrets.

- Keep `copp` and unhandled commands under `control-plane` local to traffic addressed to the switch. An empty `control-plane` stanza has no effect. Read the strict profile or its service-policy binding and compare it with the current `show copp status` attachment. Check in-band token availability separately from the out-of-band management port. See [Configure Control Plane Policing](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/security/cisco-nexus-9000-nx-os-security-configuration-guide-103x/m-configuring-copp.html) in the Nexus 9000 NX-OS 10.3(x) Security Configuration Guide.
- Scope `vlan configuration` to the listed VLANs. Check both directions on the affected switch virtual interfaces (SVIs) for an unread VLAN command or a `vlan filter`.
- Interface `service-policy` supports input and output policies with or without `type qos`. Classify `type queuing` as irrelevant. Unsupported forms such as `type pbr` and `type epbr` make traffic through that interface uncertain in both directions.
- Check [NX-OS 10.3(x) ePBR L3](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/epbr/cisco-nexus-9000-series-nx-os-epbr-configuration-guide-103x/m-configuring-epbr-l3.html) for the interface association. Keep both forward and reverse bindings at ingress. Preserve the address family and binding line in the unsupported service chain result. Policy and service definitions alone cannot direct traffic.

Use the local VLAN assignment and the current spanning tree port row for MST. The [NX-OS 10.3(x) MST guide](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/layer-2-switching/cisco-nexus-9000-nx-os-layer-2-switching-configuration-guide-103x/m-configuring-mst.html) describes region identity. Check both ends of a boundary trunk independently.

## Routes and neighbours

A partial extraction can replace a complete route blob with a `Fresh` blob that has no change hash. Check the extraction error and the [route lookup](../../../crates/rsim-ingest/src/nxos/lower.rs). An unread path or fewer selected paths than `ucast-nhops` makes the prefix uncertain. An unread prefix container can affect every nonlocal lookup in its VRF and address family. Preserve the spans of the unread rows.

Check each family at the receiving routed port or SVI before policy and lookup. A live address or a selected, active local or connected row for that interface and VRF can prove processing. Keep the observation across unrelated edits. Discard its authority if an edit changes the attachment, VRF or that family's addressing. A route on another port does not enable reception.

On a routed VNI, `ip forward` enables IPv4. For IPv6, the [Nexus 9000 VXLAN guide for 10.3(x)](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/vxlan/cisco-nexus-9000-series-nx-os-vxlan-configuration-guide-release-103x.pdf#page=115) uses `ipv6 address use-link-local-only` on the transit SVI. This permits IPv6 reception without assigning a global address. Keep the [IPv6 forwarding command](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/config/b_n9k_config_commands_103x/m_i_cmds.html) scoped to the SVI. Check the decapsulated packet on the receiving SVI in each direction.

Keep IPv6-only routed interfaces and SVIs in the active set. Join their neighbour rows with the MAC table in the local VLAN. Use the SVI's non-link-local IPv6 subnets to resolve on-link hosts. A host route identifies an address without making other destinations local.

Check `rib` and `rib_ipv6` independently. A VRF row without routes establishes an empty table. An unnamed VRF row belongs to `default`. Missing IPv4 leaves an entry in `unguarded`. A collected IPv6 table still supplies guard rows and supports [IPv6 withdrawals](../../../crates/rsim-ingest/tests/integration/scenario.rs). An active interface still owns its configured global IPv6 addresses without a route table. IPv6 transit lookups without a table return `NotCollected`. An explicit family or prefix that contradicts the command cannot prove an empty table. Keep the affected family and VRF incomplete and check the unaffected family separately.

Accept `ip unnumbered` on an Ethernet port or port channel with `medium p2p` and no IPv4 address of its own. The source interface must have a primary IPv4 address in the same VRF and must be administratively enabled. Keep its local and connected routes on that interface. Forwarding needs a unique far port and its MAC in place of ARP. [OSPFv2](../../../crates/rsim-ingest/src/nxos/ospf_config.rs) uses the far port's borrowed address as the gateway. A `medium p2p` line alone leaves the OSPF network type unresolved.

## Switching and vPC

Compare configured VLANs with active VLANs in `vlans`. Check trunk membership against `trunks` when available. Read the text section `spanning_tree` through the [TextFSM template](../../../crates/rsim-textfsm/templates/cisco_nxos_show_spanning-tree.textfsm). `FWD` forwards and `Altn BLK` blocks. `Desg BLK` leaves the state uncertain. Duplicate rows for a port and VLAN, missing VLAN headers and MST output invalidate this per-VLAN read.

Test [switching](../../../crates/rsim-ingest/src/nxos/layer2.rs) in both directions. An enabled selective mapping such as `switchport vlan mapping 20-30 dot1q-tunnel 310` pushes tag 310 on ingress and removes it on egress. A frame arriving with the translated VLAN on that port gives `Unknown`. A transit trunk can switch double-tagged frames by the outer VLAN without a local tunnel port. Preserve the inner tag. VLANs with a VNI exclude this forwarding mode. Routed subinterfaces accept one `encapsulation dot1q` tag. The supported TPID is `0x8100`.

Match [vPC members](../../../crates/rsim-ingest/tests/integration/nxos_vpc.rs) by vPC ID even when port-channel numbers differ. A frame from the peer link can leave on a member only when the peer's matching member is down. Keep the receiving switch identity across a local SVI, then test the actual egress. The next switch and a locally generated reply have their own ingress. Missing peer state matters only for dependent egress. For a loop drop, retain the rule reference and both switches' member commands, domain status and interface rows. A routed port with links to both peers has two forwarding alternatives.

NX-OS disables `peer-gateway` by default. When enabled on the pair, a frame addressed to the peer's SVI MAC can be routed locally. A frame originated by routing on this switch uses the MAC table to reach the peer. See [Cisco Nexus 9000 NX-OS 9.3(x) Interfaces Configuration Guide, Configuring vPC Peer Gateway](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/interfaces/configuration/guide/b-cisco-nexus-9000-nx-os-interfaces-configuration-guide-93x.pdf#page=283).

Learned destinations on a failed member can move across a forwarding peer link only to a matching vPC that forwards their VLAN. When no learned row survives, check every eligible flood copy. A static binding stays on its configured interface. See [Cisco Nexus 9000 NX-OS 9.3(x) Layer 2 Guide, Building the Address Table](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/layer-2-switching/configuration/guide/b-cisco-nexus-9000-nx-os-layer-2-switching-configuration-guide-93x.pdf#page=24). Rust callers constructing `VpcSummary` or `VpcPeer` must initialize `forwarding` with evidence by vPC ID and VLAN. Use `Default` for missing evidence.

Keep the virtual gateway MAC separate from the SVI MAC. An HSRP or VRRP group without a virtual MAC supplies no gateway candidate. An active SVI without a collected MAC leaves its flood copy uncertain. If two ports in one VLAN claim the same MAC, keep that destination uncertain and exclude it from the [link join](../../../crates/rsim-ingest/src/links.rs).

## VXLAN and EVPN

Resolve the outer header and EVPN next hops in the VRF of the configured NVE source interface. Keep that VRF even when the interface is down. A missing named VRF context leaves the [tunnel](../../../crates/rsim-ingest/src/nxos/vxlan.rs) unresolved. Check underlay ACLs and NAT roles on the outer packet. Clear the tenant ingress interface, port and bridge domain on encapsulation.

- Keep a decapsulated frame out of the tunnel. A flood from the vPC peer link also excludes the tunnel.
- BGP ingress replication needs one readable `nve_ir` row for the VNI. Check both configured and collected replication lists against `nve_peers`. Send one copy per up peer address and omit down peers. Missing or contradictory peer status makes only that peer's copy uncertain. Keep the other peers' copies and their gateway election evidence. A missing address in a readable list leaves one unresolved position. Preserve the other addresses and report the damaged section. An absent replication list leaves the whole VNI's flood unresolved. A unicast MAC pointing at a down peer gives `Unknown`.
- A `mcast-group` must specify one multicast address. Check the incoming interface and each output of the [multicast route](../../../crates/rsim-ingest/src/nxos/mcast.rs). An unread output retains an uncertain copy alongside any delivered copies.
- Between unchanged collected switches, use the MAC of the active SVI for the layer 3 VNI and the remote router MAC from the peer's `Up` row. A [vPC tunnel](../../../crates/rsim-ingest/tests/integration/nxos_vpc_vtep.rs) uses the shared secondary address. With `advertise-pip`, routed traffic uses the primary address. Accept both router MACs with `peer-gateway` and evidence for both SVIs. Incomplete evidence gives `Unknown`. A known mismatch drops the packet.
- If a learned destination still points at a down VNI, keep the refusing row on the failed encapsulation. Exclude that VNI from decapsulation and flood replication.
- For a new [EVPN session](../../../crates/rsim-ingest/tests/integration/nxos_irb.rs), check both TCP open directions. An unresolved initiator leaves session state unknown and cannot supply confirmed imports.
- A missing `nve_vnis` section leaves VNI state unknown on a collected device. An `add-device` layer assumes its configured member VNIs are up. When a scenario derives a peer MAC from the twin, match the routed tunnel address and layer 3 VNI and preserve the assumption on the branch.
- Check the `TABLE_nve_vni` and `ROW_nve_vni` containers before deciding absence. Group rows by local NVE and VNI. Preserve every duplicate source and test both input orders. An unread status or conflicting reports affect that VNI. An unread identifier or damaged container prevents a membership decision across the table.
- The [Nexus 9000 NX-OS 10.3(x) command reference](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/show/b_n9k_show_commands_103x/m_n_showcmds.html) lists `TABLE_nve_vni_ingr_repl`, `vni` and `repl-ip` for `show nve vni ingress-replication`. The synthetic fixtures assume nested `TABLE_peer` and `ROW_peer` objects. Confirm that JSON layout with a release-specific capture before relying on the replication list. A different layout leaves the list unresolved.
- For a changed NVE, trace old and new source addresses, including shared addresses, through the peer and replication tables. Exercise a separate pair on an independent VNI and verify that it retains its measured peer evidence.

Keep IPv4 and IPv6 import targets, export targets and Type 5 advertisement permissions separate in the [BGP reader](../../../crates/rsim-ingest/src/nxos/bgp_config.rs). Distinct targets are valid. Automatic route targets require a two-byte AS and a VNI. Automatic route distinguishers require the default VRF's router ID. The assumed VRF numbering and automatic values lack device confirmation.

For [Type 2 routes](../../../crates/rsim-ingest/src/nxos/evpn.rs), join ARP or ND with the MAC and VLAN on an eligible local port. Recheck the effective bundle, VLAN and spanning tree after [scenario edits](../../../crates/rsim-ingest/src/estate.rs). An uncertain attachment cannot establish ownership. Loss of the last verified attachment can withdraw the route. Count [host coverage](../../../crates/rsim-ingest/src/bgp_build.rs) only for matching tenant imports in that family. Filter remote MACs by import target before resolving competing tunnel ends.

## ACLs and NAT

Check `chassis_id` and `nxos_ver_str` or `sys_ver_str` in the fresh `version` section for [platform rules](../../src/content/docs/rsim/assumptions.md). On Nexus 9000 releases 9.3(x), 10.4(x), 10.5(x) and 10.6(x), empty and undefined IPv4 and IPv6 interface ACLs permit traffic. An unread entry cannot establish emptiness. This exception excludes NAT selectors.

Test first and later fragments separately. Explicit entries precede the ACL-wide fragment action. Check the chassis for transport matches on later fragments, implicit ICMPv6 permits and IPv6 egress filtering on Nexus 9804 and 9808. Scope unsupported fragmented translations to the matching NAT rule. For uncertain ACL and NAT order, check the header before and after translation and trace the reply. A successful address-only static or dynamic translation preserves the transport port. Test overload and explicit static port mappings separately.

## Regression tests

Use the [synthetic running configuration](../../../crates/rsim-ingest/tests/fixtures/nxos/), [OSPF fixtures](../../../crates/rsim-ingest/tests/fixtures/ospf/nxos/) and [BGP routes](../../../crates/rsim-ingest/tests/fixtures/bgp/routes-nxos.json). The [coverage example](../../../crates/rsim-ingest/examples/nxos_coverage.rs) assumes collected route tables. Exercise missing tables separately in the [collector](../../../crates/rsim-collect/tests/integration/nxos.rs) and [ingestion tests](../../../crates/rsim-ingest/tests/integration/nxos.rs).

```sh
cargo run --locked -p rsim-ingest --example nxos_coverage < crates/rsim-ingest/tests/fixtures/nxos/leaf1-running-config.txt
cargo test --locked -p rsim-ingest --test integration nxos::
cargo test --locked -p rsim-collect --test integration nxos::
```

Use the filter `nxos` to include all NX-OS modules in the ingestion suite. For a focused run, replace `nxos::` with the relevant module filter.

| Filter | Cases |
|---|---|
| `nxos_vpc::` | [Peer links, loop avoidance and gateway candidates](../../../crates/rsim-ingest/tests/integration/nxos_vpc.rs) |
| `nxos_vpc_vtep::` | [Shared tunnel addresses and router MACs](../../../crates/rsim-ingest/tests/integration/nxos_vpc_vtep.rs) |
| `nxos_vxlan::` | [Tunnel forwarding, replication and underlay ACLs](../../../crates/rsim-ingest/tests/integration/nxos_vxlan.rs) |
| `nxos_vxlan_scenario::` | [Uplink failures and unnumbered links](../../../crates/rsim-ingest/tests/integration/nxos_vxlan_scenario.rs) |
| `nxos_mcast::` | [Reverse path checks and multicast copies](../../../crates/rsim-ingest/tests/integration/nxos_mcast.rs) |
| `nxos_irb::` | [EVPN imports, symmetric routing, withdrawals and restoration](../../../crates/rsim-ingest/tests/integration/nxos_irb.rs) |

For scenario changes, compare forwarding and replies on a full build and a held base. Check loss and restoration of the affected route or attachment.
