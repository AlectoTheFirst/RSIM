---
title: Collection
description: Device collection with rsim-collect, vendor credentials, PostgreSQL inventory and the synthetic demo estate.
---

Configure the approved device inventory through the API. Give the collector the signed site profile, read access to required observations and only the credential openers for device collection. Install the approved host keys and certificate trust before connecting. The application stores historical sections and table parts under separate object keys.

VyOS, NX-OS, IOS-XR and IOS-XE use SSH. UniFi, VeloCloud, Equinix and Proxmox use HTTPS. Review the endpoint, route, proxy, tenant and device scope before approving credentials. A failed trust check keeps the target disabled. Pin replacement requires independent evidence for the new endpoint.

When a device reports unreadable paths, the collector preserves a partial result. The twin uses readable rows and returns `Unknown` for lookups that depend on the missing data.

## Replace an SSH host key

Check the new fingerprint with the device owner over an independent channel. Have the collector stage the exact approved policy for the current inventory version. Keep the staging receipt. An unexpected host key alone cannot start a replacement.

In the inventory, select the device with the current pin and choose **Replace the pin**. Enter the staged policy as a JSON object with the following fields. Supply only public identifiers and digests.

| Fields | Values |
|---|---|
| `name`, `inventory_version` | Exact current device name and integer version |
| `device`, `approver` | The pin identity from the SSH pin directory and the other administrator's subject ID, each 32 lowercase hexadecimal characters |
| `endpoint`, `previous`, `fingerprint` | Approved endpoint digest, current fingerprint and different approved fingerprint |
| `previous_policy`, `policy`, `history` | Current and staged policy digests and approval history digest |
| `staged`, `target` | Staged object and target digests from the independent receipt |

Use 64 lowercase hexadecimal characters for each digest and fingerprint. Review the exact request on the approval device. Pass the resulting `confirm_pin` request and staged record to the second authorized administrator. They compare the target, job and request digests with the approved record and submit the confirmation through access control. Only the collector can apply the change. Verify the new pin in the directory and check the completion record. After any version change, refusal or uncertain result, check the operation record before staging another policy.

## UniFi switch uplinks

When a switch reports its parent switch and the parent port but omits its own uplink port, rsim checks LLDP for a unique local port. An LLDP port ID or the parent’s downlink table must confirm the connection. Conflicting records leave the link unresolved. VLAN membership, port state and spanning tree still determine which frames can cross the link.

## UniFi wireless clients

For a wireless client with conflicting network information, collect the client, WLAN, access point and network records along with the connected router's ARP and IPv6 neighbour tables. [Decisions and assumptions](/RSIM/rsim/assumptions/) describes when a neighbour can confirm the client's VLAN.

## VyOS WireGuard

For routers with enabled WireGuard interfaces, the collector requests the listen port, peer endpoints, allowed IPs, keepalive, last handshake and traffic counters with six field-specific `wg show all` commands. It requests UDP conntrack rows in both directions for each distinct listen port and peer endpoint in the default routing context. These reads use the SSH account's permissions. The operational sections exclude private and preshared keys.

The `wireguard` section records missing fields and the coverage of each tuple lookup. The separate `wireguard_stats` section holds handshake times and byte counts. A handshake alone cannot identify a NAT binding.

A trace starts a new application request. When an observed bidirectional UDP binding matches the local address, listen port and remote endpoint, the output policy sees an established transport. Without a matching binding, rsim simulates a new transport. Older snapshots can use configured endpoints. An unknown endpoint stops the affected path.

A masquerade can leave the source port unknown. The trace continues until a decision depends on that port. An `Exit` identifies the device and physical egress and establishes outbound forwarding only. A reply requires delivery inside the twin.

## BGP collection

Set BGP collection for the selected router in the approved inventory. The per-device setting overrides its group.

| Setting | Sections requested |
|---|---|
| `off` | No BGP session or neighbour tables |
| `sessions` (default) | Session summaries |
| `all` | Session summaries, neighbour details and the received, accepted and advertised routes of the peers in the summaries |

Use `all` on routers that learn routes from outside the twin. The received table shows the routes before import policy. The accepted table omits rejected paths. If a scenario changes that policy, the accepted table alone cannot establish which routes the new policy would admit.

The neighbour route commands on IOS-XE, IOS-XR and NX-OS request IPv4 unicast for an IPv4 peer and IPv6 unicast for an IPv6 peer. VyOS requests IPv4 unicast for IPv4 peers only. A session can carry another address family. An established session does not establish coverage of its routes.

A successful empty table applies only to its VRF, peer, requested family and direction. A failed command leaves that table unknown. If a withdrawal depends on an uncollected alternative, the affected route can be `Unknown` even when the snapshot has a working path.

## Failed reads

Inventory shows a failed or partial collection in the last cycle column. Inspect the status for the affected sections and the last successful configuration time. The `devices` table exposes `collection_state`, `config_collected_at` and `failed_sections`. Each device's `collection` object in `list_devices` also gives the manifest time and the last successful read of each failed section. A stale section has a retained copy. A missing section has never had a successful read.

When configuration collection fails on an NX-OS, IOS-XE, IOS-XR or VyOS device, the twin keeps its identity. Retained interface names can identify an ingress or the far side of a link reported by a current neighbour. Traffic reaching that ingress stops with `Unknown` and reason `not_collected`. Retained addresses prevent an internal gateway from being mistaken for an external exit. The failed device contributes no routes, adjacencies or links from its old configuration. Other paths continue to use their current evidence.

When an API inventory read fails, retained records can identify VeloCloud edges, UniFi devices, Proxmox VE nodes and Equinix Network Edge devices. A retained address can rule out an external handoff. Traffic that enters an unavailable device stops with `Unknown`. A successful empty inventory removes the former children.

A failed operational section with a current configuration leaves the other current sections available. A deliberately absent section does not count as a failed read.

## PostgreSQL inventory

The installed collector reads the protected inventory from a PostgreSQL 17 primary with verified TLS and its own database role. Device groups supply route, transport trust, collection interval and collection mode. Each snapshot records the inventory version used for its cycle.

The API seals an approved credential to its designated recipient. The collector can open only material for its own purpose and revision. Rotate credentials at the issuer and confirm the new pin before resuming collection. An inventory update increments the version. A manual collection request requires an active subject and service identity. Check the recorded outcome before submitting another request.

## Demo estate

The synthetic fixtures under `demo/` model a 40-device Cisco installation in two sites over three cycles. Use the isolated demo seed job only with an approved empty synthetic destination. Keep recorded replies separate from site data. The source fixture generator and its regression checks are for development.


The global demo estate in `demo-global/` has 43 devices. Each of its 2 data centres, Amsterdam and Ashburn, has an NX-OS VXLAN EVPN fabric with an eBGP underlay of IPv4 and IPv6, the tenant VRFs `PROD`, `DEV`, `PCI`, `SHARED-SVC` and `DMZ`, an IOS-XE firewall pair, an IOS-XE internet edge pair with 2 providers and NAT, and 2 IOS-XR WAN routers. The border leaves join the 2 fabrics and hold a cloud on-ramp. The WAN connects an IOS-XE campus in London, 2 regional offices and 4 branches. `cargo run -p rsim-collect --example demo_enterprise -- demo-global global` generates it, and `demo-global/README.md` gives its plan. The `rsim-collect` image includes both `/usr/share/rsim/demo/` and `/usr/share/rsim/demo-global/`.
