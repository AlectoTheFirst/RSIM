# IOS-XE

Follow the [ingestion rules](../components/ingestion.md). Check each [collector command](../../../crates/rsim-collect/src/iosxe.rs) against the [section names](../../../crates/rsim-ingest/src/iosxe/mod.rs) and the [state reader](../../../crates/rsim-ingest/src/iosxe/state.rs). The TextFSM platform is `cisco_ios`. Resolve abbreviated interface names against the configuration with the [IOS-XE profile](../../../crates/rsim-ingest/src/iosxe/profile.rs).

## Running configuration

Keep banner text under its `banner` stanza. Pair each handled path in the [classification table](../../../crates/rsim-ingest/src/iosxe/table.rs) with a [configuration reader](../../../crates/rsim-ingest/src/iosxe/config.rs) or a protocol reader. Check coverage with and without a route table for the affected VRF. The [IOS-XE mask](../../../crates/rsim-ingest/src/iosxe/mask.rs) shares the IOS-XR text rules. Test both coverage reports and unread paths for secret exposure.

## Route and neighbour evidence

Keep table coverage separate for each VRF and address family. Test the difference between an empty table, which can prove that a route is absent, and a missing or truncated table, which cannot.

- In `show ip route vrf *`, routes before the first `Routing Table:` header belong to `default`. A path or a `Gateway of last resort` line establishes an IPv4 table. A codes legend alone is insufficient. If the reader cannot identify the VRF of a route, keep its prefix unresolved across VRFs.
- Use `rib_global` for the default VRF when it parses. Keep that table and a diagnostic if `rib` fails. If `rib_global` fails to parse, retain the global table from `rib`.
- The [IPv6 reader](../../../crates/rsim-ingest/src/iosxe/ipv6.rs) counts one route per prefix header, including the omitted `FF00::/8` route. Each prefix needs a path. Multiple paths under one header count once. A zero-entry header proves an empty table. An invalid count, a mismatch or a repeated table header leaves the corresponding VRF incomplete. Check [both Cisco header forms](https://www.cisco.com/c/en/us/td/docs/ios/ipv6/command/reference/ipv6_book/ipv6_16.html) and preserve headerless global route rows.
- Check `rib_ipv6` and `rib_ipv6_global` independently. The collector also reads `show ipv6 route vrf <name>` into `rib_ipv6_vrfs` for named VRFs whose IPv6 unicast family is active in `show vrf detail`. Match the reported VRF to the requested VRF. Prefer a complete current table for each VRF. With equal coverage, prefer the dedicated read. Preserve the command and lines of each damaged observation even when another read supplies the selected route. Never combine competing next-hop groups from different commands.
- Preserve usable IPv6 evidence when IPv4 fails. Forwarding uses the IPv6 routes only with `ipv6 unicast-routing`. In host mode keep local IPv6 addresses. A missing IPv6 table cannot change the transit drop. With forwarding enabled, test a missing IPv6 table independently of local delivery. Treat `ipv6 address <address> link-local` as `ipv6 enable`. Do not infer a global address from DHCP, autoconfiguration or `eui-64`.
- Parse each VRF block of `arp_vrfs` and `ipv6_neighbors_vrfs` separately. Preserve the line numbers of the entire section. Match the next hop by family, VRF and egress interface. A failed ARP command leaves IPv6 neighbour discovery usable. An IPv6 route with an IPv4 gateway still needs ARP.

## ACLs and translation

Preserve the [forwarding order](../../../crates/rsim-ingest/src/iosxe/lower.rs). The input ACL and session lookup precede outside NAT. The route lookup precedes inside NAT and session commit. Next-hop resolution precedes the output ACL. Test the reply through the same session.

Implicit ACL sequence numbers start at 10 and increase by 10 from the previous entry. Check for overflow. IPv6 accepts `sequence <n>` before the action or at the end. Use `ACE_WORDS` for IPv4 flags and fragment handling. Keep ICMPv6 types 135 and 136 `Unknown` at the implicit end of an IPv6 ACL because platform defaults differ. An IPv6 traffic filter on a switch port makes the port unresolved.

Check `match-local-traffic` independently for IPv4 and IPv6. Test a locally generated reply and a transit packet against the same output ACL. Compare the ordered IPv4 entries of `show ip access-lists` with the configuration using the same address, protocol, port and option rules. Compare inbound and outgoing bindings in `show ip interface` independently. Check the sequence, fields and both masked sources in the device validation. A configured edit does not change the observed policy in that snapshot.

When the observations disagree, run both policies on the packets at the interface. Check that the trace identifies a differing action before translation and that a reachable claim cannot confirm a path denied by the observed ACL. Include a packet on which the actions agree.

For a DHCP interface, compare the operational address and mask with the
[local host and connected network](https://www.cisco.com/c/en/us/support/docs/ip/ip-routing/116264-technote-ios-00.html)
on the same interface in the same VRF. When the interface reports omit the
address, the pair can identify a single assignment. A local host alone
does not identify the primary address for source NAT. Check independent
traffic even if two reports disagree about that address. An edit that moves
the interface to another VRF or VLAN cannot reuse the original lease.

An empty `show ip access-lists` reply needs independent evidence. Check that `show interfaces` includes the configured interfaces and that `show ip interface` covers the same inventory. Every interface must report IPv4 processing disabled or explicitly report no inbound and no outgoing filter. Keep missing configured lists visible in validation. Test a missing direction, a conflicting row, the same interface missing from both reports, a failed read and recovery.

Check the scope of unsupported lines against `GATE` in the profile. A control-plane input policy leaves local delivery `Unknown` at the policer. Transit traffic bypasses it. Test device-wide effects such as `crypto map` separately from IPv6-only local policy and VLAN-specific settings.

For [NAT rules](../../../crates/rsim-ingest/src/nxos/lower.rs), check both matching and unrelated flows.

- Scope `ip nat inside source` to the inside and outside interfaces of its VRF, which defaults to `default`. Keep rules for undefined VRFs and `ip nat outside source` unhandled. Bound uncertainty from `extendable` to packets the static rule can translate.
- Process unhandled forms first, then static rules, then lists and route maps in configuration order. A supported NAT route map has only permit sequences, each with at least one `match ip address` line and no other clauses. Preserve sequence order, ACL order and spans for the NAT line, sequence and ACL entry.
- A successful pool translation preserves the transport port unless the rule specifies `overload`. Check the reverse mapping against the original client.
- A trailing deny lets the next list decide. A deny before a permit can leave matching traffic unresolved if another ACL or list rule follows in the VRF. A later fragment alone cannot establish a static port binding.

## Switching and gateways

Resolve the spanning tree cost method from explicit settings, then a confirmed model and release from `show version`. The [Catalyst 9500 running 17.9](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9500/software/release/17-9/configuration_guide/lyr2/b_179_lyr2_9500_cg.pdf#page=20) defaults to long. Reprice the surviving aggregate using the negotiated member speeds. Keep a configured port cost independent of the method.

The [IOS-XE switch reader](../../../crates/rsim-ingest/src/iosxe/layer2.rs) uses configured VLANs in VTP transparent and off modes. Other modes require a readable `show vlan brief`. An answer without VLAN rows is unreadable. Check inactive and filtered VLANs on both ports and SVIs. A switch port without an explicit mode has an unknown negotiated mode.

- A trunk maps priority-tagged VLAN 0 to its native VLAN. An access port drops VLAN 0. An explicitly tagged native VLAN on a trunk or access VLAN on an access port gives `Unknown`. The global `vlan dot1q tag native` setting makes trunks unresolved.
- A routed `second-dot1q` subinterface takes one inner VLAN. Both tags use TPID `0x8100`. On a trunk, `switchport vlan mapping 20 dot1q-tunnel 200` pushes service VLAN 200 and preserves customer VLAN 20. Test selective Q-in-Q separately from one-to-one translation. IOS-XE needs no mapping enable line. VLANs 1002 through 1005 are reserved.
- IOS-XE and NX-OS both supply port state to the [shared switching code](../../../crates/rsim-ingest/src/nxos/layer2.rs). Check ingress, learned unicast and flood copies per VLAN. Use the calculated port decision after a scenario change where available. Keep conflicting observations local to the affected port and VLAN. For an observed MST port, join the current instance row to that switch's running-config VLAN map. Check the [IOS-XE 17.9 MST region rules](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/17-9/configuration_guide/lyr2/b_179_lyr2_9600_cg.pdf#page=62). An instance number from the neighbouring region cannot fill a missing row.
- Without a readable MAC table, broadcast frames still flood. A unicast destination that the twin cannot place gives `Unknown`. Test a known gateway and an unknown host on the same VLAN.
- Use active bundled members for `lacp min-bundle` and `port-channel min-links`. Keep the aggregate status, carrier and negotiated role separate. Check `P` and `bndl` against `H` and `hot-sby` before and after a cable loss under `lacp max-bundle`. Test loss of the last active port of an SVI and withdrawal of its connected route.
- Prefer readable `show standby` and `show vrrp` details over the brief forms. Brief rows supply no virtual MAC. A conflict with the configured MAC or a contradiction between HSRP state and the active router leaves the group unresolved. An active group without a virtual MAC leaves its port or SVI handoff unresolved.

## Routing protocols

For [Catalyst 9300 running 17.14](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-14/configuration_guide/rtng/b_1714_rtng_9300_cg.pdf#page=74), check the directed broadcast of the selected connected IPv4 subnet before ARP. Forwarding is disabled by default. Exercise the same destination on a wider prefix, both with and without a neighbour entry. Keep this release default out of the shared IOS-XR profile.

Preserve the [OSPF redistribution tag](https://www.cisco.com/E-Learning/bulk/public/tac/cim/cib/using_cisco_ios_software/cmdrefs/redistribute.htm) as an unsigned 32-bit value. An explicit zero overrides the source default. For BGP, use the remote AS when the installed paths agree. For connected and static routes, the statement defaults to zero. A missing tag in an observed LSA remains unavailable. A downstream redistribution policy can distinguish two external routes with the same cost and gateway.

Keep the [BGP neighbour reader](../../../crates/rsim-ingest/src/iosxe/bgp.rs) and [BGP calculation](../../../crates/rsim-ingest/src/iosxe/bgp_config.rs) consistent. Direct settings take precedence. Fill missing options from peer-policy templates in descending sequence order, then from the peer group. Only IPv4 unicast in the default VRF activates implicitly, unless `no bgp default ipv4-unicast` disables it.

Combine VRF-wide route targets with the targets of each family. Use the IPv4 result for the VRF and record a gap for differing IPv6 targets. Scope unsupported redistribution and route replication to affected families and VRFs. Include the default VRF when a policy exports into the global table.

When only a default route matches a computed next hop, use observed recursion for IPv4 statics. IPv6 statics require `ipv6 route static resolve default`. For other routes, each family allows resolution by default. Evaluate any configured `bgp nexthop route-map` on that family's default route. An undefined map, unsupported action, disagreement between families or a deny contradicted by observed resolution gives `NotKnown`.

## Regression tests

Use the [router and switch fixtures](../../../crates/rsim-ingest/tests/fixtures/iosxe/) with synthetic secrets. Switch sections use the `switch-` prefix. Run the relevant [configuration](../../../crates/rsim-ingest/tests/integration/iosxe.rs), [forwarding](../../../crates/rsim-ingest/tests/integration/iosxe_l3.rs) or [link and gateway](../../../crates/rsim-ingest/tests/integration/iosxe_links.rs) tests. Check source spans alongside verdicts. The [coverage example](../../../crates/rsim-ingest/examples/iosxe_coverage.rs) assumes route tables are available.

```sh
cargo test --locked -p rsim-ingest --test integration iosxe::
cargo test --locked -p rsim-ingest --test integration iosxe_l3::
cargo test --locked -p rsim-ingest --test integration iosxe_links::
cargo run --locked -p rsim-ingest --example iosxe_coverage < crates/rsim-ingest/tests/fixtures/iosxe/running-config.txt
```

For command changes, check the [collector tests](../../../crates/rsim-collect/tests/integration/iosxe.rs) against the [collection fixtures](../../../crates/rsim-collect/tests/fixtures/iosxe/). For topology changes, run the [spanning-tree scenarios](../../../crates/rsim-ingest/tests/integration/spanning_tree.rs).

For protocol changes, check [BGP sessions](../../../crates/rsim-ingest/tests/integration/bgp.rs), [IPv6 convergence](../../../crates/rsim-ingest/tests/integration/bgp_ipv6.rs) and [BGP paths](../../../crates/rsim-ingest/tests/integration/bgp_routes.rs) with the [wrapped route fixture](../../../crates/rsim-ingest/tests/fixtures/bgp/routes-iosxe.txt). Check the [OSPF configuration reader](../../../crates/rsim-ingest/src/iosxe/ospf_config.rs) and [OSPF tests](../../../crates/rsim-ingest/tests/integration/ospf.rs) against the [IOS-XE databases](../../../crates/rsim-ingest/tests/fixtures/ospf/iosxe/).
