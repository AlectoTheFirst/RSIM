---
title: Simulation assumptions and limitations
description: How rsim reaches forwarding decisions, which vendor rules it encodes and when it returns Unknown.
---

## How rsim decides

rsim evaluates every packet against [collected device evidence](/RSIM/rsim/collection/) and explicit vendor rules in a fixed order.

1. Collected operational state takes priority in a snapshot twin. Forwarding tables, ARP and NDP tables, MAC tables, spanning tree port states, link status and tunnel peers come from read-only device commands.
2. Device configuration supplies policy, ACL, NAT, VRF, VLAN, tunnel and routing rules. Every stanza is classified as handled, known-irrelevant or unhandled. An unhandled stanza gates only the packets that reach its scope.
3. Vendor profiles supply defaults and protocol tie-breakers from vendor documentation and RFCs. Profiles keep vendor differences separate from the core engine.
4. Guards verify computed control-plane state before a scenario uses it. The RIB guard compares computed routes against the collected route table, the OSPF guard compares computed LSAs against the collected link-state database, and the spanning tree solver checks the computed base tree against `show spanning-tree`.
5. The engine returns `Unknown` with a cause for packets whose outcome it cannot determine. Trace steps identify ranges of text lines or table rows when available. An unresolved ingress can leave the trace empty. Unaffected packets keep their `Deliver`, `Drop` or `Exit` outcomes.

For each device and VRF, the RIB guard counts `match`, `differ`, `only_computed` and `only_collected` in the match rate. A route marked `seeded` comes directly from the collected table. A row marked `not_computed` gives the reason the guard could not compare it. Both categories fall outside the rate. If there are no comparable rows, the rate is unavailable.

A [change to OSPF cost](/RSIM/rsim/what-if/#semantic) recalculates the path in the scenario. A direct path costing 22 beats a detour costing 30. If another edit reduces that detour to 21, the detour wins. A change to the selected cost needs a new comparison even when the next hop stays the same. The snapshot continues to use the collected forwarding table. If lowering the cost of a backup link changes the winner only under the collected metrics, the scenario reports `Unknown` with the database conflict. A metric discrepancy cannot supply a new forwarding route.

For a UniFi wireless client, a unique neighbour entry on the connected router can confirm the WLAN VLAN even when the client reports a different network. The router interface, client IP and MAC must match. Conflicting entries for the client IP prevent confirmation.

If there is no entry for the client's IPv4 address, rsim can use an IPv6 link-local neighbour to confirm the station's MAC on the VLAN. This applies only when the client reports the site's unique native network and the tag of its active WLAN. The router interface must have a matching IPv4 subnet. Duplicate client addresses or MACs, an ambiguous neighbour entry or a usable observation of the MAC on another interface prevent confirmation.

Accepted states are `REACHABLE`, `PERMANENT`, `STALE`, `DELAY` and `PROBE`. The last three retain the address mapping while reachability awaits revalidation. The snapshot reader excludes outdated sections regardless of the neighbour state. An unresolved conflict leaves the client's attachment unknown.

A UniFi access point with a single port serving as its active wired uplink can leave spanning tree to the switch when it reports `stp_state` as `disabled`. The switch port must report `forwarding`. Both ends must admit the VLAN with matching native or tagged membership. Forwarding on this link requires no router neighbour entry. When the switch reports `stp_edge_port` as true, rsim excludes the link from spanning tree change checks.

## Current and retained state

A failed read retains the previous observation for history and device identity. A current forwarding lookup cannot use a retained route, MAC address or neighbour entry. The same rule applies to stale WAN or control plane settings inside a fresh VeloCloud enterprise response. For example, a device can report two next hops on the first cycle, only one of two on the second and both on the third. The second observation is partial. It cannot establish a withdrawal or borrow the other next hop from the first cycle.

Route coverage is per VRF and address family. An explicit empty table has no selected route. A missing IOS XE or IOS XR table has a reason in `fib` and contributes no row to `routes`. A successful IPv6 read remains usable when IPv4 fails. VyOS main tables and NX-OS IPv4 can use configured connected and static routes where the profile establishes them. A dynamic default needs an observation in the same family. A configured default alone cannot prove an external handoff.

On IOS-XE the collector requests the global IPv6 routing table and the tables of all VRFs. It also requests the IPv6 table of each named VRF with an active IPv6 unicast family. The reader counts prefixes before excluding multicast routes. A complete table takes precedence over a truncated one. When both are complete, the command for the individual VRF takes precedence. A zero count proves the table is empty only when no routes follow it. A damaged read remains visible in collection health even if another command supplies the route.

## Routing between VRFs

On NX-OS, IOS-XE and IOS-XR, rsim compares the route targets that a VRF exports with those that another VRF imports. For example, if both use `65000:10`, a selected route can enter the importing VRF. Forwarding still requires a usable next hop. The calculation does not cover every import policy. A separate set of IPv6 route targets can leave IPv6 routes unresolved.

On VyOS, rsim can collect BGP sessions in named VRFs. Packet lookups and route comparisons use the default VRF. A packet entering a named VRF can stop with `Unknown` at ingress, before a route lookup. A policy route can still select a numbered table in the default VRF.

Redistribution into BGP uses installed routes. For example, a static route with an unresolved next hop cannot supply a working path through redistribution.

After an IOS-XR import policy changes, a missing received table can leave permitted destinations uncertain. rsim follows the policy branches and prefix lengths to limit that uncertainty. When it cannot bound an accepting branch, the uncertainty can cover the whole address family. Redistribution into OSPF and aggregates can extend the affected scope. A missing route to a peer does not prove that the session is down if a possible import could reach the peer.

A BGP calculation can reach a work limit for one group of prefixes. An affected forwarding decision returns `Unknown` with `routing_budget` and the calculation stage. An internal inconsistency reports `routing_internal`. Unaffected groups keep their decisions. If the result cannot even represent the unresolved routes, the twin build stops with `resource_limit`.

On NX-OS, an imported EVPN route needs a reachable VXLAN tunnel endpoint. To forward a flooded frame, rsim uses the VNI’s ingress replication list or the collected multicast routes. A known unicast destination alone cannot establish the path for a broadcast.

## Policy and QoS

On VyOS, IPv4 policy routing checks the original destination before destination NAT. A policy can select a routing table for the packet. IPv6 packets on an interface with `policy route6` return `Unknown`.

On NX-OS, `service-policy type pbr` on an interface makes affected traffic `Unknown`. rsim does not evaluate ePBR service chains bound with `epbr ip policy <name> [reverse]`.

An ACL can match the packet’s existing DSCP value. If rsim cannot evaluate a marking policy, the trace identifies the policy and the resulting marking is unknown. A later rule that depends on the marking can change the verdict to `Unknown`. If a policer could drop the packet and rsim cannot evaluate it, the trace returns `Unknown` at the policer.

A filter can match GRE by IP protocol 47 on the outer packet. rsim does not trace encapsulation and decapsulation through a configured GRE tunnel.

## VeloCloud hub selection

When a business policy directs traffic to a hub cluster, rsim checks the branch’s SD-WAN peers for live paths to each hub. If the collector could not read the peers, the HA setting in Inventory determines which hubs rsim tries.

| HA setting | Result without peer records |
|---|---|
| `none` (default) | The trace returns `Unknown` for traffic to the cluster. |
| `all` | rsim considers every hub in the cluster. |
| `one` | rsim assumes the first hub in order of logical ID and records the assumption in the trace. |

## Documented vendor rules

The [VeloCloud 7.0.1 firewall guide](https://www.arista.com/en/admin-guide-vc-7-0-1/sd-wan-7-0-1-firewall-overview) distinguishes transit from traffic addressed to an edge. A plain datagram addressed to the edge reaches its network stack even when an unrelated port forward exists. Delivery to that stack makes no claim that an application replied. Edge Access still controls SSH, the web UI, ICMP echo and SNMP. A matching inbound translation uses the destination in the rule. An unmatched packet to an alternate translation address cannot use a local service.

The [SNMP agent settings](https://www.arista.com/en/admin-guide-vc-7-0-1/sd-wan-7-0-1-configure-device-settings-for-edges) determine the UDP port and allowed senders for v2c and v3. A request must also pass Edge Access. A listener moved to 1161 no longer admits requests on 161 unless another agent uses that port. The [route selection guide](https://www.arista.com/en/admin-guide-vc-7-0-1/sd-wan-7-0-1-overview) describes preferred and fallback static routes and equal-cost forwarding. Within a class at the same prefix, the lower known cost wins. Equal-cost paths remain alternatives.

Each vendor profile encodes defaults and protocol rules backed by vendor documentation or RFCs.

| Area | Platform | Rule |
|---|---|---|
| OSPF external order | IOS-XE | Equal-cost external paths follow RFC 3101 section 2.5 step 6(e), preferring a Type-7 LSA with the P-bit set over a Type-5 LSA unless `compatible rfc1587` is configured. |
| OSPF external order | IOS-XR | Equal-cost external paths follow RFC 1587 section 3.5, preferring a Type-5 LSA over a Type-7 LSA. |
| OSPF external order | VyOS (FRR) | Equal-cost Type-5 and Type-7 external paths merge into ECMP next hops. |
| OSPFv2 area border routers | VyOS (FRR) | An up, addressed backbone interface, including a passive interface or a loopback, counts toward [area border router status](https://github.com/FRRouting/frr/blob/frr-9.1/ospfd/ospf_abr.c#L454-L515). Advertising routes learned across the backbone into another area also requires a backbone adjacency. |
| OSPFv2 NSSA defaults | VyOS (FRR) | The border router advertises a [Type 3 default](https://github.com/FRRouting/frr/blob/frr-9.1/ospfd/ospf_abr.c#L1530-L1562) with or without `no-summary`. An internal ASBR that originates the default sets the [Type 7 P bit and forwarding address](https://github.com/FRRouting/frr/blob/frr-9.1/ospfd/ospf_lsa.c#L1938-L1979). An ambiguous forwarding address leaves a gap. |
| BGP route maps | VyOS (FRR) | After a permit with [on-match next or goto](https://github.com/FRRouting/frr/blob/frr-9.1/lib/routemap.c#L2659-L2736), a later evaluated clause that misses clears the permit. A jump past the end or a next on the last clause keeps it. |
| BGP route maps | NX-OS | A missing policy denies the affected network, redistribution or neighbor update. [NX-OS 10.6(3)](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/configuring-bgp.html) adds the [`undefined-policy any action permit` override](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_u_cmds.pdf#page=23). A defined route map still applies. |
| BGP policy lists | VyOS (FRR) | [Numbered community lists](https://docs.frrouting.org/en/stable-9.1/bgp.html#numbered-community-lists) 1 to 99 require all listed communities. Lists 100 to 500 and named lists use patterns. A prefix list containing only a description permits all prefixes of its address family. Community add preserves prior values and replace removes them. |
| BGP path attributes | VyOS (FRR) | Expanded community lists match [well-known names](https://github.com/FRRouting/frr/blob/frr-9.1/bgpd/bgp_community.c#L293-L427) such as `no-export`. Prepending the [last AS](https://github.com/FRRouting/frr/blob/frr-9.1/bgpd/bgp_aspath.c#L479-L488) requires a leading AS sequence. |
| BGP AS paths | IOS-XR | The supported [position tests](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r6-7/routing/command/reference/b-routing-cr-asr9000-67x/b-routing-cr-asr9000-67x-chapter-01010.pdf#page=18) `neighbor-is`, `originates-from` and `passes-through` ignore consecutive repeats in the AS sequence. The `exact` modifier remains unsupported. |
| BGP community sets | IOS-XR | An [ios-regex community element](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r6-7/routing/command/reference/b-routing-cr-asr9000-67x/b-routing-cr-asr9000-67x-chapter-01010.pdf#page=32) matches each community separately. For example, `^64497:` matches `64497:1` even when the path also carries `64496:5`. |
| BGP peer policy templates | IOS-XE | When inherited [peer policy templates](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/configuration/xe-16-6/irg-xe-16-6-book/configuring-a-basic-bgp-network.html) set the same option, the highest sequence number wins. A direct setting overrides inheritance. |
| BGP loopback peers | NX-OS | [Disabling the connected check](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m-n9k-configuring-advanced-bgp-102x.html) allows eBGP to a loopback on a directly attached router. TTL stays at one. With an intervening router both peers need a TTL of at least two. A switch on the path does not consume an IP hop. A neighbor's own `ebgp-multihop` value takes priority over an inherited one in either command order. |
| BGP best-path changes | [IOS-XR 7.11](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/bgp/711x/configuration/guide/b-bgp-cg-ncs5500-711x.pdf#page=34) and [NX-OS 10.2](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/102x/configuration/Unicast-routing/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-release-102x/m-n9k-configuring-basic-bgp-101x.html) | When external paths tie, a scenario can retain a single previously selected path if both ends of its direct session still work, the sender still offers the same path and every stable outcome is available for comparison. Comparing router IDs disables this rule. |
| Discard route recursion | BGP (all platforms) | A BGP next hop that resolves through a `Null0` or blackhole route installs as a discard route per RFC 5635. |
| Discard route recursion | VyOS (FRR) | A recursive static route whose gateway resolves through a blackhole route installs as a discard route. |
| ACL sequence numbers | IOS-XE | A named IPv4 ACL with unnumbered permit and deny entries uses [sequence numbers](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-acl-seq-num.html) 10, 20 and so on. Inserting entry 5 places it before those entries. A scenario that cannot establish the sequence of the existing entries is refused. |
| TCP flags | IOS-XE | In the [old ACL syntax](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-create-ip-al-filter-0.html), `ack rst` matches a packet with either flag set. `match-all` requires all the signed conditions, and `match-any` requires at least one. |
| Empty and undefined IP ACLs | NX-OS | Nexus 9000 releases [9.3(x)](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/security/configuration/guide/b-cisco-nexus-9000-nx-os-security-configuration-guide-93x/b-cisco-nexus-9000-nx-os-security-configuration-guide-93x_chapter_01010.html), [10.4(x)](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-104x/m-configuring-ip-acls.html), [10.5(x)](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-105x/m-configuring-ip-acls.html) and [10.6(x)](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-ip-acls.html) permit traffic through an empty or undefined interface ACL. An unread entry does not establish that the list is empty. The rule needs the chassis and version. NAT selectors are separate. |
| ACL fragments | NX-OS | An entry with `fragments` matches only later fragments. The ACL-wide `fragments permit-all` or `fragments deny-all` applies after explicit entries. By default, an IPv4 TCP or UDP port permit uses only IP conditions for later fragments. A Nexus 7000 applies the IP conditions of a transport permit to later fragments and skips a transport deny. |
| IPv6 ACL implicit ICMPv6 | NX-OS | A Nexus 9000 switch permits ICMPv6 Neighbor Solicitation (135) and Neighbor Advertisement (136) and denies Router Solicitation (133) and Router Advertisement (134) via the implicit deny. A Nexus 7000 switch permits all 4 types. |
| Firewall default action | VyOS | A named firewall rule set without `default-action` defaults to `drop`. A global `forward`, `input` or `output` filter base chain defaults to `accept`. |
| ICMP selectors | VyOS | An IPv4 firewall or policy route rule can use `icmp type-name`. Named and global IPv6 firewall rules use [`icmpv6 type-name`](https://docs.vyos.io/en/1.5/configuration/firewall/ipv6.html). The type name selects the ICMP protocol of that family even when the rule omits the protocol. NAT rules have no ICMP type selector. |
| NAT ports | VyOS | Without a translation port, destination NAT preserves the destination port. Source NAT leaves the selected source port unknown. The simulator accepts one port from 1 to 65535 for `tcp`, `udp` or `tcp_udp`. For a target prefix with an explicit translation port and no address criterion on the translated side, a fresh numeric 1.4 or 1.5 version selects the [bare prefix form](https://github.com/vyos/vyos-1x/blob/circinus/python/vyos/nat.py#L77-L112), which omits the port. Otherwise the simulator uses the explicit port as in the [current generator](https://github.com/vyos/vyos-1x/blob/current/python/vyos/nat.py#L77-L116). |
| SVI autostate | IOS-XE, NX-OS | When a VLAN loses its last known active port, the SVI loses its connected route unless autostate is disabled or an overlay can still carry the VLAN. On [Nexus 9000 NX-OS 9.3(x)](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/interfaces/configuration/guide/b-cisco-nexus-9000-nx-os-interfaces-configuration-guide-93x.pdf#page=121), an SVI's `autostate` or `no autostate` overrides the system setting. Keeping the SVI up cannot restore a lost cable. |
| Port-channel minimum links | NX-OS, IOS-XE, IOS-XR | A member `link-down` reduces the active count at both ends when discovery identifies the cable. A single current observation may identify both physical members when the far device has no comparable table. A competing claim, a current empty far table or an aggregate ID alone cannot prove a cable. Each end uses its own minimum (default 1). Falling below the minimum takes the channel and its single peer down. On [NX-OS 9.3(x)](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/interfaces/configuration/guide/b-cisco-nexus-9000-nx-os-interfaces-configuration-guide-93x/b-cisco-nexus-9000-nx-os-interfaces-configuration-guide-93x_chapter_010000.html), `lacp min-links` applies to active or passive LACP members. Static channels, including the default `mode on`, keep the default minimum. [IOS XE 17.x routers](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/application-services/b-application-services/m_ce-ieee-link-bndl-xe.html) use `lacp min-bundle` and [Catalyst 9300 IOS XE 17.18](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-18/command_reference/b_1718_9300_cr.pdf#page=988) uses `port-channel min-links`. Both thresholds require LACP. On IOS-XR, the remaining active members must also meet any configured bandwidth minimum. |
| Partial channel membership | NX-OS, IOS-XE, IOS-XR | After a cable loss, count each surviving member once. A [bundled port](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-14/command_reference/b_1714_9300_cr/layer_2_3_commands.html) in a live channel counts toward the minimum. Suspended or down members do not. Missing or conflicting member records can raise the possible count without raising the confirmed count. If only the possible count reaches the minimum, check the member and group evidence before relying on the channel's addresses or routes. A surviving channel retains explicit costs. On NX-OS, recompute automatic OSPF and Rapid PVST+ costs when the active member rates account for the original aggregate and the lost members are known. With incomplete measurements or a possible standby replacement, keep the affected choice uncertain. A route that wins for every possible cost can still be selected. |
| Guest bridge VLANs | Proxmox VE | A guest NIC on a VLAN-aware bridge with no `tag` and no `trunks` carries VLAN 1 untagged and VLANs 2 to 4094 tagged. |
| Operational status `DOWN` | Equinix | A Fabric port, circuit or Network Edge interface with operational status `DOWN` and no status conflict lowers to `Drop`. |
| OSPF `2WAY` state | All platforms | A `2WAY` adjacency between two `DROTHER` routers on a broadcast segment is healthy per RFC 2328 section 10.4. |

## Unconfirmed profile assumptions

These behaviours have no live device capture in the project and follow the current profile default until hardware confirmation settles them.

| Area | Platform | Current assumption |
|---|---|---|
| OSPF external order | NX-OS | Uses `Type5First` (RFC 1587 order) when a Type-5 LSA and a Type-7 LSA with distinct forwarding addresses have equal cost. NX-OS documentation cites RFC 3101 section 2.5(3) for NSSA defaults and omits the tie-breaker across different forwarding addresses. |
| Static discard recursion | NX-OS, IOS-XR, IOS-XE | A recursive static route whose next-hop IP resolves only through a `Null0` discard route does not resolve as a candidate route. |
| Mixed discard and forwarding paths | NX-OS, IOS-XR, IOS-XE, VyOS | Each selected forwarding path remains an alternative. An active discard at the same preference adds a `Drop` alternative. The summary gives `depends_on_path` when the verdicts differ. |
| Plain underlay to LAN | VeloCloud | The WAN table contains local addresses and host routes for published translations. A plain packet arriving on a private WAN interface for an unmatched LAN address drops with `NoRoute`. |

## Fail-closed `Unknown` cases

In these cases rsim returns `Unknown` for affected packets rather than guessing an unconfirmed outcome.

| Area | Platform | Condition |
|---|---|---|
| External gateway | VyOS, NX-OS, IOS-XE, IOS-XR | An unlinked routed egress with no explicit owner or PPPoE mark needs an installed main default for the same family, VRF, next hop and interface. A configuration-only default, a known internal peer with missing link evidence or a retained physical or virtual gateway address cannot prove an external exit. Independent proven exits remain available. |
| ACL and NAT order | NX-OS | Translated packets traversing an interface that has both a NAT role and an IPv4 ingress or egress ACL. Ingress order between ACL and DNAT/SNAT is not documented as a single pipeline table, and egress ACLs match pre-translation headers that run after translation in the current function chain. |
| TCP flags | NX-OS, IOS-XR | Multiple bare flags on one ACL entry have an unconfirmed interpretation. A packet matching any of the flags can be affected, subject to the other conditions on the entry. |
| Fragmented NAT | NX-OS | A Nexus 9000 on 9.3(x), 10.4(x), 10.5(x) or 10.6(x) lacks support for fragmented PAT, dynamic NAT and VRF-aware NAT. A first fragment must match the selector. A later fragment has no transport fields and may belong to a matching translation. Address-only static NAT in the default VRF retains its ordinary rule. |
| Static port translation | IOS-XE | A later fragment at the translated address with the rule's protocol lacks the port from the first fragment. The query cannot infer a binding from that packet alone. IOS-XE routers use [virtual fragment reassembly](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/ip-addressing/b-ip-addressing/m_virt-frag-reassembly.html) for NAT. Address-only static rules do not require the port. |
| Dynamic NAT | IOS-XE, NX-OS | A permit whose translation target is unavailable affects only traffic the ACL can select. A trailing deny lets the next NAT list decide. An earlier deny that can exclude a later permit of the same ACL can leave the result uncertain when another list follows. |
| ACL fragments | NX-OS | Outside Nexus 7000, a later fragment can have conflicting outcomes for a transport deny or a transport condition beyond the documented IPv4 port permit. IPv6 fragments also have an uncertain result at an egress IPv6 ACL on the Nexus 9804 and 9808. |
| IPv6 ACL implicit ICMPv6 | NX-OS | ICMPv6 types 133, 134, 135 and 136 when the collected `version` section does not identify a Nexus 9000 or Nexus 7000 chassis. |
| Direct WAN exit | VeloCloud | A public address on a WAN interface alone cannot prove a handoff. Direct traffic needs a joined peer or a usable gateway from the WAN module or interface addressing. This also applies to DHCP. |
| Edge Access | VeloCloud | The firewall module omits the service, its enabled state is unreadable, or its source list cannot decide the packet. SSH, SNMP, the local web UI and ICMP echo requests use the effective profile or edge override. An empty list alone cannot establish LAN access. The same service restrictions apply to local traffic after overlay decapsulation. |
| Inbound translation | VeloCloud | A port forwarding or 1:1 NAT rule specifies a single outside address but lacks the WAN interface or has an unresolved match. The uncertainty applies within the rule bounds. The first matching rule selects the LAN segment before session lookup and destination translation. The Global Segment is the default when the rule omits the segment. An explicit firewall disable suppresses port forwarding and 1:1 NAT. Edge Access still applies to local services. |
| Undefined status words | Equinix | A port, circuit or interface status word without a documented forwarding definition, such as `PARTIAL`, or conflicting status fields. |

## Scenario assumptions

A what-if scenario records an explicit assumption on a trace step whenever it synthesizes state that does not exist in the collected snapshot.

- A `link-add` layer between two routers with no collected ARP or NDP entry resolves the peer next hop through a synthesized neighbour entry and marks the trace step with that assumption.
- A surviving channel with fewer members keeps its explicit costs. Automatic costs require evidence for the remaining bandwidth. On NX-OS the [path cost table](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/layer-2-switching/configuration/guide/b-cisco-nexus-9000-nx-os-layer-2-switching-configuration-guide-93x.pdf) defines the supported Rapid PVST+ short-method speeds. A sole downstream uplink to a vPC pair has no competing path. A known suspended member is excluded. An unread member state can leave forwarding over its channel uncertain. A logical link discovered from one end does not prove which physical cable failed.
- A scenario checks the computed base tree against the collected `show spanning-tree` observation before accepting a new port state. The solver handles STP and RSTP on a common tree, and PVST+ and Rapid PVST+ per VLAN. MST instances, mixed protocols, non-vPC shared segments and half-duplex ports return `Unknown` where a new tree is needed. Pruning a VLAN cannot establish a separate tree for that VLAN in an MST instance. On IOS-XE and NX-OS, `no spanning-tree vlan 10` leaves VLAN 10 without a validated tree. The other VLANs on that trunk retain their own evidence. A confirmed vPC with the same domain and member ID on all peers can supply one logical edge. This simplification does not predict a multi-chassis election.
