---
title: Platform support
description: Compare collection, forwarding, routing and What-If support across Cisco NX-OS, IOS-XE, IOS-XR, VyOS, UniFi, VeloCloud, Equinix, Proxmox VE and Infrahub.
---

Each table compares one group of features across the platforms that can provide them. `No` means rsim lacks support for the feature. `N/A` marks a technology or device role that does not apply to that platform.

## Collection

| [Router and switch collection](/RSIM/rsim/collection/#vendor-environment-keys) | NX-OS | IOS-XE | IOS-XR | VyOS |
|---|:---:|:---:|:---:|:---:|
| Transport | SSH | SSH | SSH | SSH |
| [SSH jump hosts](/RSIM/rsim/remote-collection/) | Yes | Yes | Yes | Yes |
| [Running configuration](/RSIM/rsim/browser-ui/#device-config) | Yes | Yes | Yes | Yes |
| [Routing and neighbour tables](/RSIM/rsim/assumptions/#current-and-retained-state) | Yes | Yes | Yes | Yes |
| [BGP routes per peer with `CAPTURE_BGP=all`](/RSIM/rsim/collection/#bgp-collection) | IPv4, IPv6 | IPv4, IPv6 | IPv4, IPv6 | IPv4 only |
| [OSPF link-state databases](/RSIM/rsim/assumptions/#how-rsim-decides) | Per VRF | Per VRF | Per configured VRF | Per configured VRF |
| [Switch port roles and VLAN membership](/RSIM/rsim/what-if/#spanning-tree-changes) | Yes | Yes | No | No |

| [API collection](/RSIM/rsim/collection/#https-sources) | UniFi | VeloCloud | Equinix | Proxmox VE | Infrahub |
|---|:---:|:---:|:---:|:---:|:---:|
| Transport | HTTPS | HTTPS | HTTPS | HTTPS | HTTPS |
| [SSH jump hosts](/RSIM/rsim/remote-collection/#https-through-jump-hosts) | Yes | Yes | Yes | Yes | [Inventory route](/RSIM/rsim/remote-collection/#configure-a-route-in-inventory) |
| Collection scope | [Site](/RSIM/rsim/collection/#unifi-switch-uplinks) | Enterprise | Account | Cluster | [Branch](/RSIM/rsim/collection/#infrahub) |

An [inventory route](/RSIM/rsim/remote-collection/#configure-a-route-in-inventory) can use an HTTP CONNECT or SOCKS5 proxy before the first SSH hop. For VeloCloud, provision the SSH host keys of all jump hosts before collection.

The collector requests IPv4 unicast routes from IPv4 BGP peers. On NX-OS, IOS-XE and IOS-XR it also requests IPv6 unicast routes from IPv6 peers.

Full BGP capture requests neighbour detail on all four SSH platforms. For external paths, rsim uses the reported router ID of the peer in its local VRF. A comparison that needs a missing or conflicting ID can give `Unknown`. An earlier preference, such as a shorter AS path, can still decide the exit. Session-only capture omits neighbour detail.

IOS-XE, IOS-XR and NX-OS check IPv4 and IPv6 processing on the receiving interface. An interface with only a link-local IPv6 address can receive IPv6 traffic. On IOS-XE, IPv6 transit requires `ipv6 unicast-routing`. A configured global IPv6 address on an active interface can still receive local traffic with forwarding disabled.

IOS-XR Management Plane Protection filters new requests to the router by receiving interface, VRF, protocol and peer address. The model covers SSH, Telnet, HTTP, HTTPS, SNMP, TFTP and configured NETCONF over SSH. It reads SSH and NETCONF port changes. A management Ethernet port keeps its default permit unless parity with data interfaces is enabled. Local delivery means that IP traffic reached the router. It does not confirm that a service is listening.

On Nexus 9000 switches, rsim collects `show copp status` and checks the [strict control-plane policy](/RSIM/rsim/assumptions/) for traffic to the switch. In-band delivery depends on tokens at arrival. Management ingress bypasses this policer.

For SSH devices the snapshot records the inventory site used for cable matching. The UniFi site and VeloCloud enterprise select API data. A failed section can retain its last successful capture for inspection. Current tables and their joins exclude rows backed only by stale sections on that device.

On VyOS, IPv4 and IPv6 route observations refresh independently. The [neighbour state](/RSIM/rsim/collection/#unifi-wireless-clients) affects next-hop resolution and confirmation of a UniFi client's WLAN.

## Routing

On IOS-XE, explicit directed broadcast settings apply to directly connected IPv4 networks. The disabled default requires a Catalyst 9300 running 17.14 identified by `show version`. A broadcast access list leaves forwarding unresolved.

On an OSPFv2 broadcast segment, a current network LSA and the advertising routers’ transit links can identify an incumbent designated router. With no election history rsim models simultaneous startup. An unresolved incumbent can leave membership uncertain when the candidate routers have incompatible MTUs. A new database exchange and an uninterrupted adjacency can give different results after an MTU change.

| Operation | NX-OS | IOS-XE | IOS-XR | VyOS | VeloCloud |
|---|:---:|:---:|:---:|:---:|:---:|
| [Connected and static routes](/RSIM/rsim/assumptions/#how-rsim-decides) | Yes | Yes | Yes | Yes | Per segment |
| [Equal-cost forwarding](/RSIM/rsim/assumptions/#documented-vendor-rules) | Yes | Yes | Yes | Yes | Static routes |
| [Forwarding table lookup](/RSIM/rsim/assumptions/#routing-between-vrfs) | Per VRF | Per VRF | Per VRF | Default VRF | Per segment |
| [BGP session collection](/RSIM/rsim/collection/#bgp-collection) | Yes | Yes | Yes | Yes | Yes |
| [BGP convergence](/RSIM/rsim/assumptions/#how-rsim-decides) | Yes | Yes | Yes | Yes | No |
| [BGP import and export policy](/RSIM/rsim/assumptions/#documented-vendor-rules) | Route maps | Route maps | Route policies | Route maps | No |
| [Redistribute connected, static and OSPF routes into BGP](/RSIM/rsim/assumptions/#routing-between-vrfs) | Yes | Yes | Yes | Yes | No |
| [Route leaking between VRFs by route target](/RSIM/rsim/assumptions/#routing-between-vrfs) | Yes | Yes | Yes | No | No |
| [OSPFv2 route calculation](/RSIM/rsim/assumptions/#how-rsim-decides) | Yes | Yes | Yes | Yes | No |
| [OSPFv3 route calculation](/RSIM/rsim/assumptions/#how-rsim-decides) | Yes | Yes | Yes | Yes | No |
| [Compare OSPF databases, external tags and link-local addresses](/RSIM/rsim/assumptions/#how-rsim-decides) | Per VRF | Per VRF | Per configured VRF | Per configured VRF | No |
| [Compare computed and collected routes](/RSIM/rsim/assumptions/#how-rsim-decides) | Yes | Yes | Yes | Default VRF | No |

For static and BGP routes at the same administrative distance, the [FRR 10.7.1 model](/RSIM/rsim/assumptions/#documented-vendor-rules) compares metrics, then RIB insertion order. Without a known order, a metric tie gives `Unknown`. On NX-OS, [the simulator gives static routes priority](/RSIM/rsim/assumptions/#unconfirmed-profile-assumptions). Hardware parity is unverified.

VeloCloud reports BGP sessions and remote overlay routes. When a segment has a configured LAN BGP neighbour, rsim lacks the routes learned from that neighbour. Only local and connected lookups give a definite result on that segment, even if the session is down.

On IOS-XE, a complete IPv6 route table can resolve a truncated read of the same VRF in the same collection. An incomplete wrapped route or invalid gateway can leave a lookup unresolved for the recorded prefix in its VRF. A more specific route still decides the lookup when it wins in every case. A routing resource limit identifies the affected routes separately from missing observations.

## Switching

| Operation | NX-OS | IOS-XE | UniFi |
|---|:---:|:---:|:---:|
| [VLAN access and trunk forwarding](/RSIM/rsim/architecture/#function-graph) | Yes | Yes | Yes |
| [MAC lookup and flooding](/RSIM/rsim/architecture/#function-graph) | Yes | Yes | Yes |
| [Link aggregation](/RSIM/rsim/assumptions/#documented-vendor-rules) | Port channel | Port channel | Aggregate port |
| [Selective Q-in-Q mapping](/RSIM/rsim/what-if/#hsrp-and-vrrp-changes) | Yes | Yes | No |
| [vPC member and peer-link forwarding](/RSIM/rsim/assumptions/#scenario-assumptions) | Yes | N/A | N/A |
| [Collected spanning tree port state](/RSIM/rsim/what-if/#spanning-tree-changes) | Yes | Yes | Yes |
| STP recalculation | Yes | Yes | No |
| RSTP recalculation | Yes | Yes | No |
| PVST+ recalculation | Yes | Yes | No |
| Rapid PVST+ recalculation | Yes | Yes | No |
| MST recalculation | No | No | No |
| [Wireless client, access point and WLAN VLAN](/RSIM/rsim/collection/#unifi-wireless-clients) | N/A | No | Yes |

IOS-XE, IOS-XR and VyOS can receive and send traffic on [routed subinterfaces with two VLAN tags](/RSIM/rsim/cli/#two-vlan-tags). Selective Q-in-Q mapping changes the tags on a switch port.

For a [spanning tree change](/RSIM/rsim/what-if/#spanning-tree-changes), the computed root and port roles must first match the snapshot. For IOS-XE and NX-OS, rsim joins each observed MST port state to the VLAN assignment on that switch. A change that needs a new tree for an MST instance gives [`Unknown`](/RSIM/rsim/assumptions/#scenario-assumptions) on affected paths. A confirmed vPC pair can form one logical link. rsim does not simulate the election between vPC peers.

## Gateway redundancy

| Operation | NX-OS | IOS-XE | IOS-XR | VyOS |
|---|:---:|:---:|:---:|:---:|
| [Forward through the active HSRP router](/RSIM/rsim/what-if/#hsrp-and-vrrp-changes) | IPv4 | IPv4 | IPv4 | N/A |
| [Forward through the VRRP master](/RSIM/rsim/what-if/#hsrp-and-vrrp-changes) | IPv4 | IPv4 | IPv4 | No |
| [Recalculate HSRP after a failure](/RSIM/rsim/what-if/#hsrp-and-vrrp-changes) | IPv4 | IPv4 | IPv4 | N/A |
| [Recalculate VRRP after a failure](/RSIM/rsim/what-if/#hsrp-and-vrrp-changes) | IPv4 | IPv4 | IPv4 | No |

If a failure divides a VLAN, each side can elect its own active router. A VyOS VRRP configuration alone cannot establish which router owns the virtual MAC address.

## Security and policy

| Operation | NX-OS | IOS-XE | IOS-XR | VyOS | VeloCloud |
|---|:---:|:---:|:---:|:---:|:---:|
| [Packet filtering](/RSIM/rsim/assumptions/#documented-vendor-rules) | ACLs | ACLs | ACLs | Firewall rules | Edge firewall |
| [Session lookup on replies](/RSIM/rsim/browser-ui/#tcp-traces) | NAT only | NAT only | No | Yes | Yes |
| [Source NAT](/RSIM/rsim/architecture/#function-graph) | Yes | Yes | No | Yes | Direct internet |
| [Destination NAT](/RSIM/rsim/assumptions/#fail-closed-unknown-cases) | Yes | Yes | No | Yes | Port forwarding and 1:1 NAT |
| [Reverse NAT on replies](/RSIM/rsim/browser-ui/#tcp-traces) | Yes | Yes | No | Yes | Yes |
| [Policy-based routing](/RSIM/rsim/assumptions/#policy-and-qos) | No | No | No | IPv4 table selection | Business policies |
| [ePBR service chains](/RSIM/rsim/assumptions/#policy-and-qos) | Ingress binding and family only | N/A | N/A | N/A | N/A |
| [Match DSCP in a filter](/RSIM/rsim/assumptions/#policy-and-qos) | Yes | Yes | Yes | No | Yes |
| [Match GRE by IP protocol 47](/RSIM/rsim/assumptions/#policy-and-qos) | Yes | Yes | Yes | Yes | Yes |
| [Apply service-policy DSCP writes](/RSIM/rsim/assumptions/#policy-and-qos) | DSCP and precedence classes | DSCP and precedence classes | DSCP and precedence classes | No | No |
| [Evaluate queue scheduling](/RSIM/rsim/assumptions/#policy-and-qos) | No | No | No | No | No |

On IOS-XE and NX-OS, a successful address-only NAT binding preserves the transport port. Port translation can change it. The reply uses the binding for that flow.

The IOS-XR ACL reader accepts [signed TCP flags](/RSIM/rsim/assumptions/#documented-vendor-rules) with or without spaces after the signs.

VyOS TCP session lookup checks the [handshake phase and direction](/RSIM/rsim/assumptions/#documented-vendor-rules). Sequence numbers, window validation and idle timeouts are outside the model.

On IOS-XE, rsim checks an empty IPv4 access list report against the complete interface inventory. Each interface must report IPv4 processing disabled or no filters in either direction. A configured list missing from the report still appears in ACL validation.

## Overlays and tunnels

On NX-OS, a VNI with an unread status or conflicting Up and Down rows gives `Unknown` when a packet needs that VNI. Other VNIs keep their own status. A damaged row container or an unread VNI identifier can affect the entire tunnel interface. A readable empty list rules out active membership. A missing list leaves membership unresolved on a collected device.

VXLAN ingress replication uses observed peers for each VNI. A working unicast path does not establish a flood list. The [replication evidence](/RSIM/rsim/assumptions/#routing-between-vrfs) and router MACs used by a changed tunnel require separate checks.

| Operation | NX-OS | VyOS | VeloCloud |
|---|:---:|:---:|:---:|
| [Trace a tunnel through its underlay](/RSIM/rsim/browser-ui/#topology-layers) | VXLAN | WireGuard | VCMP |
| [VXLAN bridging and routing](/RSIM/rsim/architecture/#function-graph) | L2 and L3 VNIs | No | No |
| [EVPN route import](/RSIM/rsim/assumptions/#routing-between-vrfs) | MAC/IP and IP prefix | No | No |
| [Distributed anycast gateway](/RSIM/rsim/architecture/#function-graph) | Yes | No | No |
| [VXLAN ingress replication](/RSIM/rsim/what-if/#hsrp-and-vrrp-changes) | Per-VNI list and peer state | No | No |
| [VXLAN multicast replication](/RSIM/rsim/assumptions/#routing-between-vrfs) | Collected multicast routes | No | No |
| [WireGuard peer selection and UDP session lookup](/RSIM/rsim/collection/#vyos-wireguard) | No | Yes | No |
| [Trace a configured GRE tunnel](/RSIM/rsim/assumptions/#policy-and-qos) | No | No | No |

VyOS WireGuard transport lookup uses the default routing context and conntrack zone. Two peers can use the same UDP endpoint. A trace can return `Unknown` when admission depends on an unverified peer identity.

On NX-OS, an input ACL or NAT on the underlay interface can make the VXLAN path to the tunnel endpoint `Unknown`. For VeloCloud, rsim can follow a VCMP packet through a routed WAN gateway. A gateway on a switched virtual interface (SVI) gives `Unknown`.

## SD-WAN

| Operation | VeloCloud |
|---|---|
| [Segment forwarding](/RSIM/rsim/architecture/#function-graph) | Each segment has its own interfaces and routes. A stale module on a selected edge appears in `sdwan-paths` with reason `stale_modules`, its source span and no tunnel state. Local routes remain available. |
| [Business policy](/RSIM/rsim/assumptions/#velocloud-hub-selection) | A matching rule can send traffic directly to the internet or through a hub. |
| [Branch-to-hub tunnels](/RSIM/rsim/browser-ui/#topology-layers) | A trace follows the available VCMP tunnels and excludes tunnels reported down. |
| [Hub clusters](/RSIM/rsim/assumptions/#velocloud-hub-selection) | rsim selects hubs with live paths from the branch. If peer records are unavailable, the inventory HA setting applies. |
| [LAN neighbours](/RSIM/rsim/assumptions/#velocloud-lan-neighbours) | The collector can resolve IPv4 neighbours and replies with [authorised Edge CLI reads](/RSIM/rsim/collection/#velocloud-lan-neighbours). |
| [WAN handoff](/RSIM/rsim/assumptions/#fail-closed-unknown-cases) | The trace follows the WAN gateway or reports where the packet leaves the model. |
| [Edge Access](/RSIM/rsim/assumptions/#fail-closed-unknown-cases) | The edge checks the source and service for SSH, web access, ICMP echo and SNMP. |

## Cloud and virtualisation

| Operation | Equinix Fabric and Network Edge | Proxmox VE |
|---|---|---|
| [Identify the attachment](/RSIM/rsim/collection/#https-sources) | Bind a Fabric port or Network Edge device to a device in the twin. | Connect a guest NIC to a bridge and its physical uplink. [BGP next hops](/RSIM/rsim/assumptions/#documented-vendor-rules) need separate evidence of local delivery. |
| [Trace Layer 2 traffic](/RSIM/rsim/architecture/#function-graph) | Follow virtual circuits and device link groups. | Follow traffic between guests or between a guest and a physical switch. |
| [VLAN handling](/RSIM/rsim/assumptions/#documented-vendor-rules) | On a QinQ-to-QinQ circuit, translate the service tag and preserve the customer tag. | Apply bridge VLAN membership and guest NIC tags. |
| [Simulate a failure](/RSIM/rsim/what-if/#state) | Disable a Fabric link or device. | Disable a node or its uplink. A bond counts as one logical port. |

An unbound Network Edge interface remains in the inventory even without a circuit. A circuit can reach a Network Edge device whose interface has no binding. The trace stops there with `Unknown`. On Proxmox VE, an unavailable guest agent can leave the IP address of a running VM unknown.

## Inventory

| Record | [Infrahub](/RSIM/rsim/collection/#infrahub) |
|---|---|
| Devices and interfaces | Match cable endpoints to devices and ports in the twin. |
| Cables and patch panels | Follow a physical connection through the front and rear ports of patch panels. |
| Port channels | Combine member cables into a logical link when the endpoints agree. Check the surviving members against the minimum. On IOS-XE and NX-OS, use measured rates to recalculate automatic costs after a member failure. Compare the resulting route with any backup. |
| Sites | Import site assignments to group devices in Inventory and [filter the topology map by site](/RSIM/rsim/browser-ui/#views). |

Infrahub supplies inventory and cabling. It adds no forwarding device. The map uses current Inventory assignments even on a pinned snapshot. A site cannot serve as a [failure target](/RSIM/rsim/what-if/#limits).

## What-If

| Operation | NX-OS | IOS-XE | IOS-XR | VyOS |
|---|:---:|:---:|:---:|:---:|
| [Disable a link or device](/RSIM/rsim/what-if/#state) | Yes | Yes | Yes | Yes |
| [Replace configuration](/RSIM/rsim/what-if/#config) | Yes | Yes | Yes | Yes |
| [Merge a configuration snippet](/RSIM/rsim/what-if/#config) | CLI text | CLI text | CLI text | JSON |
| [Patch a stanza](/RSIM/rsim/what-if/#config) | Yes | Yes | Yes | Yes |
| [Add a device from configuration](/RSIM/rsim/what-if/#config) | Yes | Yes | Yes | Yes |
| [Disable or restore a BGP session](/RSIM/rsim/what-if/#state) | Yes | Yes | Yes | Yes |
| [Inject, change or withdraw an external BGP route](/RSIM/rsim/what-if/#state) | Yes | Yes | Yes | Yes |
| [Make an OSPF interface passive or active](/RSIM/rsim/what-if/#state) | Yes | Yes | Yes | Yes |
| [Change OSPF cost](/RSIM/rsim/what-if/#semantic) | Yes | Yes | Yes | Yes |
| [Apply BGP graceful shutdown](/RSIM/rsim/what-if/#semantic) | Yes | Yes | Yes | Yes |
| [Drain a device](/RSIM/rsim/what-if/#macro) | Yes | Yes | Yes | Yes |
| [Fail a physical bundle member](/RSIM/rsim/assumptions/#scenario-assumptions) | Port channel | Port channel | Bundle-Ether | No |

[Link and device failures](/RSIM/rsim/what-if/#state) also apply to UniFi switches, VeloCloud edges, Equinix Fabric and Proxmox VE nodes. A [sweep](/RSIM/rsim/what-if/#blast-radius-and-sweep) tests one or two links at a time. Use a separate scenario for a device or session failure.
