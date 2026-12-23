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

For a UniFi wireless client, a unique neighbour entry on the connected router can confirm the WLAN VLAN even when the client reports a different network. The entry must match the client's IP and MAC addresses on the router interface for that VLAN. Accepted states are `REACHABLE`, `PERMANENT`, `STALE`, `DELAY` and `PROBE`. The last three retain the address mapping while reachability awaits revalidation. The snapshot reader excludes outdated sections regardless of the neighbour state. An unresolved conflict leaves the client's attachment unknown.

A UniFi access point with a single port serving as its active wired uplink can leave spanning tree to the switch when it reports `stp_state` as `disabled`. The switch port must report `forwarding`. Both ends must admit the VLAN with matching native or tagged membership. Forwarding on this link requires no router neighbour entry. When the switch reports `stp_edge_port` as true, rsim excludes the link from spanning tree change checks.

## Documented vendor rules

Each vendor profile encodes defaults and protocol rules backed by vendor documentation or RFCs.

| Area | Platform | Rule |
|---|---|---|
| OSPF external order | IOS-XE | Equal-cost external paths follow RFC 3101 section 2.5 step 6(e), preferring a Type-7 LSA with the P-bit set over a Type-5 LSA unless `compatible rfc1587` is configured. |
| OSPF external order | IOS-XR | Equal-cost external paths follow RFC 1587 section 3.5, preferring a Type-5 LSA over a Type-7 LSA. |
| OSPF external order | VyOS (FRR) | Equal-cost Type-5 and Type-7 external paths merge into ECMP next hops. |
| Discard route recursion | BGP (all platforms) | A BGP next hop that resolves through a `Null0` or blackhole route installs as a discard route per RFC 5635. |
| Discard route recursion | VyOS (FRR) | A recursive static route whose gateway resolves through a blackhole route installs as a discard route. |
| ACL fragments | NX-OS | An entry with `fragments` matches only later fragments. The ACL-wide `fragments permit-all` or `fragments deny-all` applies after explicit entries. By default, an IPv4 TCP or UDP port permit uses only IP conditions for later fragments. A Nexus 7000 applies the IP conditions of a transport permit to later fragments and skips a transport deny. |
| IPv6 ACL implicit ICMPv6 | NX-OS | A Nexus 9000 switch permits ICMPv6 Neighbor Solicitation (135) and Neighbor Advertisement (136) and denies Router Solicitation (133) and Router Advertisement (134) via the implicit deny. A Nexus 7000 switch permits all 4 types. |
| Firewall default action | VyOS | A named firewall rule set without `default-action` defaults to `drop`. A global `forward`, `input` or `output` filter base chain defaults to `accept`. |
| Port-channel minimum links | NX-OS, IOS-XE, IOS-XR | A port channel stays up after a member `link-down` layer while the active member count meets `min-links` (default 1) and goes down below that threshold. |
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
| ACL and NAT order | NX-OS | Translated packets traversing an interface that has both a NAT role and an IPv4 ingress or egress ACL. Ingress order between ACL and DNAT/SNAT is not documented as a single pipeline table, and egress ACLs match pre-translation headers that run after translation in the current function chain. |
| ACL fragments | NX-OS | Outside Nexus 7000, a later fragment can have conflicting outcomes for a transport deny or a transport condition beyond the documented IPv4 port permit. IPv6 fragments also have an uncertain result at an egress IPv6 ACL on the Nexus 9804 and 9808. |
| IPv6 ACL implicit ICMPv6 | NX-OS | ICMPv6 types 133, 134, 135 and 136 when the collected `version` section does not identify a Nexus 9000 or Nexus 7000 chassis. |
| Edge Access | VeloCloud | The firewall module omits the service, its enabled state is unreadable, or its source list cannot decide the packet. SSH, SNMP, the local web UI and ICMP echo requests use the effective profile or edge override. An empty list alone cannot establish LAN access. |
| Undefined status words | Equinix | A port, circuit or interface status word without a documented forwarding definition, such as `PARTIAL`, or conflicting status fields. |

## Scenario assumptions

A what-if scenario records an explicit assumption on a trace step whenever it synthesizes state that does not exist in the collected snapshot.

- A `link-add` layer between two routers with no collected ARP or NDP entry resolves the peer next hop through a synthesized neighbour entry and marks the trace step with that assumption.
- A scenario spanning tree calculation checks the computed base tree against the collected `show spanning-tree` observation before accepting any scenario port state. Mixed protocols, differing MST regions, non-vPC shared segments and half-duplex ports return `Unknown`.
