---
title: Decisions and assumptions
description: How rsim reaches forwarding decisions, which vendor rules it encodes and when it returns Unknown.
---

## How rsim decides

rsim evaluates every packet against collected device evidence and explicit vendor rules in a fixed order.

1. Collected operational state takes priority in a snapshot twin. Forwarding tables, ARP and NDP tables, MAC tables, spanning tree port states, link status and tunnel peers come from read-only device commands.
2. Device configuration supplies policy, ACL, NAT, VRF, VLAN, tunnel and routing rules. Every stanza is classified as handled, known-irrelevant or unhandled. An unhandled stanza gates only the packets that reach its scope.
3. Vendor profiles supply defaults and protocol tie-breakers from vendor documentation and RFCs. Profiles keep vendor differences separate from the core engine.
4. Guards verify computed control-plane state before a scenario uses it. The RIB guard compares computed routes against the collected route table, the OSPF guard compares computed LSAs against the collected link-state database, and the spanning tree solver checks the computed base tree against `show spanning-tree`.
5. The engine returns `Unknown` with a cause for packets whose outcome it cannot determine. Trace steps identify ranges of text lines or table rows when available. An unresolved ingress can leave the trace empty. Unaffected packets keep their `Deliver`, `Drop` or `Exit` outcomes.

A change to OSPF cost recalculates the path in the scenario. A direct path costing 22 beats a detour costing 30. If another edit reduces that detour to 21, the detour wins. A change to the selected cost needs a new comparison even when the next hop stays the same. The snapshot continues to use the collected forwarding table.

For a UniFi wireless client, a unique neighbour entry on the connected router can confirm the WLAN VLAN even when the client reports a different network. The entry must match the client's IP and MAC addresses on the router interface for that VLAN. Accepted states are `REACHABLE`, `PERMANENT`, `STALE`, `DELAY` and `PROBE`. The last three retain the address mapping while reachability awaits revalidation. The snapshot reader excludes outdated sections regardless of the neighbour state. An unresolved conflict leaves the client's attachment unknown.

A UniFi access point with a single port serving as its active wired uplink can leave spanning tree to the switch when it reports `stp_state` as `disabled`. The switch port must report `forwarding`. Both ends must admit the VLAN with matching native or tagged membership. Forwarding on this link requires no router neighbour entry. When the switch reports `stp_edge_port` as true, rsim excludes the link from spanning tree change checks.

## Documented vendor rules

Each vendor profile encodes defaults and protocol rules backed by vendor documentation or RFCs.

| Area | Platform | Rule |
|---|---|---|
| OSPF external order | IOS-XE | Equal-cost external paths follow RFC 3101 section 2.5 step 6(e), preferring a Type-7 LSA with the P-bit set over a Type-5 LSA unless `compatible rfc1587` is configured. |
| OSPF external order | IOS-XR | Equal-cost external paths follow RFC 1587 section 3.5, preferring a Type-5 LSA over a Type-7 LSA. |
| OSPF external order | VyOS (FRR) | Equal-cost Type-5 and Type-7 external paths merge into ECMP next hops. |
| OSPFv2 area border routers | VyOS (FRR) | An up, addressed backbone interface, including a passive interface or a loopback, counts toward [area border router status](https://github.com/FRRouting/frr/blob/frr-9.1/ospfd/ospf_abr.c#L454-L515). Advertising routes learned across the backbone into another area also requires a backbone adjacency. |
| OSPFv2 NSSA defaults | VyOS (FRR) | The border router advertises a [Type 3 default](https://github.com/FRRouting/frr/blob/frr-9.1/ospfd/ospf_abr.c#L1530-L1562) with or without `no-summary`. An internal ASBR that originates the default sets the [Type 7 P bit and forwarding address](https://github.com/FRRouting/frr/blob/frr-9.1/ospfd/ospf_lsa.c#L1938-L1979). An ambiguous forwarding address leaves a gap. |
| BGP route maps | VyOS (FRR) | After a permit with [on-match next or goto](https://github.com/FRRouting/frr/blob/frr-9.1/lib/routemap.c#L2659-L2736), a later evaluated clause that misses clears the permit. A jump past the end or a next on the last clause keeps it. |
| BGP policy lists | VyOS (FRR) | [Numbered community lists](https://docs.frrouting.org/en/stable-9.1/bgp.html#numbered-community-lists) 1 to 99 require all listed communities. Lists 100 to 500 and named lists use patterns. A prefix list containing only a description permits all prefixes of its address family. Community add preserves prior values and replace removes them. |
| BGP path attributes | VyOS (FRR) | Expanded community lists match [well-known names](https://github.com/FRRouting/frr/blob/frr-9.1/bgpd/bgp_community.c#L293-L427) such as `no-export`. Prepending the [last AS](https://github.com/FRRouting/frr/blob/frr-9.1/bgpd/bgp_aspath.c#L479-L488) requires a leading AS sequence. |
| BGP AS paths | IOS-XR | The supported [position tests](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r6-7/routing/command/reference/b-routing-cr-asr9000-67x/b-routing-cr-asr9000-67x-chapter-01010.pdf#page=18) `neighbor-is`, `originates-from` and `passes-through` ignore consecutive repeats in the AS sequence. The `exact` modifier remains unsupported. |
| BGP community sets | IOS-XR | An [ios-regex community element](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r6-7/routing/command/reference/b-routing-cr-asr9000-67x/b-routing-cr-asr9000-67x-chapter-01010.pdf#page=32) matches each community separately. For example, `^64497:` matches `64497:1` even when the path also carries `64496:5`. |
| BGP peer policy templates | IOS-XE | When inherited [peer policy templates](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/configuration/xe-16-6/irg-xe-16-6-book/configuring-a-basic-bgp-network.html) set the same option, the highest sequence number wins. A direct setting overrides inheritance. |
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
| Port-channel minimum links | NX-OS, IOS-XE, IOS-XR | A member `link-down` reduces the active count at both ends when unambiguous reciprocal discovery identifies the cable. Each end uses its own minimum (default 1). Falling below the minimum takes the channel and its single peer down. On [NX-OS 9.3(x)](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/interfaces/configuration/guide/b-cisco-nexus-9000-nx-os-interfaces-configuration-guide-93x/b-cisco-nexus-9000-nx-os-interfaces-configuration-guide-93x_chapter_010000.html), `lacp min-links` applies to active or passive LACP members. Static channels, including the default `mode on`, keep the default minimum. IOS-XE uses `port-channel min-links`. On IOS-XR, the remaining active members must also meet any configured bandwidth minimum. |
| Partial channel membership | NX-OS, IOS-XE, IOS-XR | Suspended members do not count as active. A surviving channel retains explicit costs. The previous aggregate bandwidth cannot establish the new automatic OSPF or spanning tree cost. A route that wins for every possible cost can still be selected. |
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
| Plain underlay to LAN | VeloCloud | A non-encapsulated packet entering a private underlay interface toward a LAN prefix follows the segment route lookup without a separate underlay firewall rule. |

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
| Edge Access | VeloCloud | The firewall module omits the service, its enabled state is unreadable, or its source list cannot decide the packet. SSH, SNMP, the local web UI and ICMP echo requests use the effective profile or edge override. An empty list alone cannot establish LAN access. The same service restrictions apply to local traffic after overlay decapsulation. |
| Inbound translation | VeloCloud | A port forwarding or 1:1 NAT rule specifies a single outside address but lacks the WAN interface or has an unresolved match. The uncertainty applies within the rule bounds. A supported rule translates the destination before routing in the Global Segment. |
| Undefined status words | Equinix | A port, circuit or interface status word without a documented forwarding definition, such as `PARTIAL`, or conflicting status fields. |

## Scenario assumptions

A what-if scenario records an explicit assumption on a trace step whenever it synthesizes state that does not exist in the collected snapshot.

- A `link-add` layer between two routers with no collected ARP or NDP entry resolves the peer next hop through a synthesized neighbour entry and marks the trace step with that assumption.
- A surviving channel with fewer members keeps its explicit costs. Costs inferred from the original bandwidth become uncertain. A known suspended member is excluded. An unread member state can leave forwarding over its channel uncertain. A logical link discovered from one end does not prove which physical cable failed.
- A scenario checks the computed base tree against the collected `show spanning-tree` observation before accepting a new port state. The solver handles STP and RSTP on a common tree, and PVST+ and Rapid PVST+ per VLAN. MST instances, mixed protocols, non-vPC shared segments and half-duplex ports return `Unknown` where a new tree is needed. Pruning a VLAN cannot establish a separate tree for that VLAN in an MST instance. A confirmed vPC with the same domain and member ID on all peers can supply one logical edge. This simplification does not predict a multi-chassis election.
