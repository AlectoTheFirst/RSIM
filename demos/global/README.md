# Global demo estate

Valdris Logistics is a fictional freight company with a head office in London and data centres in Amsterdam and Ashburn. It has regional offices in Singapore and São Paulo and 4 branches.

The estate has 43 devices in 3 collection cycles. From the repository root, seed a new store with the [recorded command replies](../README.md#how-rsim-reads-the-files). Leave `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY` unset to create separate [snapshot keys](https://alectothefirst.github.io/RSIM/rsim/deployment/#snapshot-keys) for the demo.

```sh
data="$(mktemp -d)/rsim-global"
rsim-collect --data "$data" init-keys
rsim-collect --data "$data" seed --demo demos/global
```

To generate another copy of the input files, choose a new destination outside the repository.

```sh
cargo run --locked -p rsim-collect --example demo_enterprise -- ../demo-global-copy global
```

All addresses are RFC 1918 addresses or documentation addresses (RFC 5737). All AS numbers are private AS numbers or documentation AS numbers (RFC 5398). The MAC addresses of the devices and the hosts are locally administered. The anycast gateway MAC is the documentation MAC 00:00:5e:00:53:00 (RFC 7042). The HSRP virtual MACs of the London cores have the Cisco form.

## Topology

```mermaid
flowchart TB
  subgraph AMS[Amsterdam DC]
    aspine[ams-spine1, ams-spine2]
    aspine --- aleaf[ams-leaf1 to ams-leaf4]
    aspine --- asvc[ams-svc1, ams-svc2]
    aspine --- abl[ams-bl1, ams-bl2]
    asvc --- afw[ams-fw1, ams-fw2]
    afw --- aedge[ams-edge1, ams-edge2]
    abl --- awan[ams-wan1, ams-wan2]
  end
  subgraph IAD[Ashburn DC]
    ispine[iad-spine1, iad-spine2]
    ispine --- ileaf[iad-leaf1 to iad-leaf4]
    ispine --- isvc[iad-svc1, iad-svc2]
    ispine --- ibl[iad-bl1, iad-bl2]
    isvc --- ifw[iad-fw1, iad-fw2]
    ifw --- iedge[iad-edge1, iad-edge2]
    ibl --- iwan[iad-wan1, iad-wan2]
  end
  abl ===|DCI| ibl
  awan ===|WAN core| iwan
  aedge --- isp[ISP A, ISP B]
  iedge --- isp
  abl --- cloud[Cloud on-ramp]
  ibl --- cloud
  awan --- sites[London campus, Singapore, Sao Paulo, 4 branches]
  iwan --- sites
```

| Role | Devices | Platform |
|---|---|---|
| Spine | `ams-spine1`, `ams-spine2`, `iad-spine1`, `iad-spine2` | NX-OS |
| Server leaf, vPC pairs | `*-leaf1` and `*-leaf2`, `*-leaf3` and `*-leaf4` | NX-OS |
| Service leaf | `*-svc1`, `*-svc2` | NX-OS |
| Border leaf | `*-bl1`, `*-bl2` | NX-OS |
| Firewall | `*-fw1`, `*-fw2` | IOS-XE |
| Internet edge with NAT | `*-edge1`, `*-edge2` | IOS-XE |
| WAN router | `*-wan1`, `*-wan2` | IOS-XR |
| Campus core with HSRP | `lon-core1`, `lon-core2` | IOS-XE |
| Campus access | `lon-acc1`, `lon-acc2`, `lon-acc3` | IOS-XE |
| Office and branch switch | `sin-sw1`, `sao-sw1`, `br01-sw1` to `br04-sw1` | IOS-XE |

## Fabric

Each data centre has a VXLAN EVPN fabric with an eBGP underlay and an eBGP EVPN overlay between the loopbacks. The underlay has an IPv4 unicast session and an IPv6 unicast session on each fabric link and on each link between the border leaves of the 2 data centres. Each spine and each leaf has IPv6 addresses from `2001:db8::/32`: `2001:db8:<a b>:<c d>::1/128` on a loopback with the IPv4 address `a.b.c.d`, and a /64 with the interface identifiers 1 and 2 on a link. Each switch advertises the /128 of `loopback0` and of `loopback1`. The tunnel ends and the overlay sessions use IPv4. The underlay sessions use `bestpath as-path multipath-relax` and `bestpath compare-routerid`. The 2 leaves of a vPC pair share 1 anycast tunnel end and 1 AS. The 2 border leaves of a data centre share 1 AS.

The tenant VRFs have a layer 3 VNI each:

| VRF | Layer 3 VNI | VLAN |
|---|---|---|
| PROD | 50001 | 3001 |
| DEV | 50002 | 3002 |
| PCI | 50003 | 3003 |
| SHARED-SVC | 50004 | 3004 |
| DMZ | 50005 | 3005 |

PROD and DEV, PROD and PCI, and each tenant and SHARED-SVC connect only through the firewall pair. Each firewall has 1 leg in each tenant VRF on a service leaf and an access list on each leg. The second firewall prepends its AS 3 times, so `*-fw1` is the active path.

The border leaves connect the 2 fabrics with eBGP and EVPN (DCI), hand off the VRF PROD to the WAN routers, and hold the cloud on-ramp in the VRF PROD of `*-bl2`.

## AS plan

| Devices | AS in Amsterdam | AS in Ashburn |
|---|---|---|
| Spines | 65100 | 65200 |
| `leaf1`, `leaf2` | 65101 | 65201 |
| `leaf3`, `leaf4` | 65103 | 65203 |
| `svc1` | 65121 | 65221 |
| `svc2` | 65122 | 65222 |
| `bl1`, `bl2` | 65131 | 65231 |
| WAN routers | 65150 | 65250 |
| Firewalls | 65190 | 65290 |
| Internet edges | 64500 | 64500 |
| ISP A | 64496 | 64496 |
| ISP B | 64511 | 64511 |
| Cloud on-ramp | 64510 | 64510 |

## Addressing

| Block | Use |
|---|---|
| 10.1.0.0/16, 10.2.0.0/16 | Loopbacks, tunnel ends and fabric links of Amsterdam and Ashburn |
| 10.1.101.0/24, 10.2.101.0/24 | Firewall legs |
| 10.1.102.0/24, 10.2.102.0/24 | Links between the firewalls and the internet edges |
| 10.1.103.0/24, 10.2.103.0/24 | Links between the border leaves and the WAN routers |
| 10.0.100.0/24 | DCI links |
| 10.16.0.0/16 | PROD, with 10.16.0.0/17 in Amsterdam and 10.16.128.0/17 in Ashburn |
| 10.32.0.0/16 | DEV |
| 10.48.0.0/16 | PCI |
| 10.64.0.0/16 | SHARED-SVC |
| 10.80.0.0/16 | DMZ |
| 10.10.0.0/16 | London campus |
| 10.21.0.0/16, 10.22.0.0/16 | Singapore and São Paulo |
| 10.100.0.0/16 | Branches, with 10.100.<n>.0/24 for branch n |
| 10.250.0.0/24 | WAN links |
| 10.250.200.0/24 | Cloud on-ramp links |
| 10.250.255.0/24 | WAN router loopbacks |
| 10.255.0.0/16 | Management |
| 10.200.0.0/16 | Cloud prefix |
| 192.0.2.0/25, 192.0.2.128/25 | Public block of Amsterdam and Ashburn |
| 203.0.113.0/24 | Links to ISP A |
| 198.51.100.0/24 | Links to ISP B |

The WAN runs OSPF area 0. The WAN routers redistribute BGP into OSPF and originate the default route. The campus and the offices learn the data centres through OSPF. Each office and branch has a link to 1 WAN router in each data centre. The OSPF cost of one link is lower.

The internet edges have a static default route to the ISP and originate 0.0.0.0/0 with `network 0.0.0.0`. The import policy `ISP-IN` refuses each route of the ISP. The edges translate the internal sources to the address of the provider interface. The DMZ web server of each data centre has a static NAT entry in the public block.

## Cycles

| Cycle | Time on 2 November 2026 (UTC) | Change |
|---|---|---|
| 1 | 08:00 | The base estate |
| 2 | 09:00 | `DEV-IN` of `ams-fw1` and `ams-fw2` permits TCP 5432 from DEV to PROD |
| 3 | 10:00 | The provider link `GigabitEthernet0/0/0` of `ams-edge1` is down |

The generator applies the firewall edit at 08:45 and the provider failure at 09:47:20. A BGP session that stays up between polls exchanges one keepalive per minute. The withdrawal of the default route adds an update from `ams-edge1` to each firewall. A replay of cycle 2 restores the earlier observation. Cycle 3 ends with the outage still in effect.

## Flows

The demo test runs these path queries on the snapshot of cycle 3.

| Flow | Result |
|---|---|
| PROD web 10.16.10.11 to PROD app 10.16.20.12, TCP 8443 | Deliver |
| PROD web to PROD database 10.16.30.11, TCP 5432 | Deliver |
| PROD app 10.16.20.11 to PCI 10.48.10.11, TCP 8443 | Deliver through `ams-fw1` |
| PROD app to PCI, TCP 22 | Drop at `PROD-IN/30` of `ams-fw1` |
| DEV 10.32.10.11 to PROD database, TCP 5432 | Deliver, the reply drops at `PROD-IN/50` |
| DEV to PCI, TCP 8443 | Drop at `DEV-IN/70` of `ams-fw1` |
| London 10.10.110.20 to PROD web, TCP 443 | Deliver |
| London to PROD database, TCP 5432 | Drop at `WAN-IN/10` of `ams-bl1` |
| London to DNS 10.64.10.53, UDP 53 | Deliver |
| London to DEV, TCP 22 | Deliver |
| Branch 10.100.3.20 to Ashburn PROD 10.16.148.11, TCP 8443 | Deliver |
| Amsterdam PROD to Ashburn database 10.16.158.11, TCP 5432 | Deliver over the DCI |
| DEV to Ashburn DNS 10.64.138.53, UDP 53 | Deliver over the DCI |
| Singapore 10.21.110.20 to London printer 10.10.120.20, TCP 9100 | Deliver |
| DMZ 10.80.10.10 to PROD app, TCP 8443 | Deliver |
| PROD to internet 198.51.100.80, TCP 443 | Exit on `ams-edge2` through `GigabitEthernet0/0/0` |
| London to cloud 10.200.1.10, TCP 443 | Unknown at the border leaf |

In cycle 2, [`DEV-IN/60`](cycle-2/ams-fw1/config.txt#L151) permits the request to the database. [`PROD-IN/50`](cycle-2/ams-fw1/config.txt#L142) drops the reply.

In cycle 3, `ams-edge1` has no provider link, no static default route and no session to ISP A. The default route of Amsterdam comes from `ams-edge2`.

## Twin boundary

The ISPs and the cloud on-ramp are outside the twin. In cycles 1 and 2, the request from `10.16.10.11:40000` to `198.51.100.80:443` exits on `ams-edge1` with source address `203.0.113.0`. In cycle 3 it exits on `ams-edge2` with source address `198.51.100.0`. Both exits use `GigabitEthernet0/0/0`. The allocated source port, delivery beyond the provider interface and the return from the internet remain unverified.

The cloud prefix `10.200.0.0/16` comes from the collected `PROD` tables on `ams-bl2` and `iad-bl2`. The RIB guard marks both entries `seeded`. The cloud query ends `Unknown` with `no link on interface Ethernet1/4` at the border leaf.

The fabric switches have IPv6 routes, neighbours and per-neighbour unicast tables. The IOS-XE and IOS-XR devices use IPv4. A packet to the loopback of `iad-leaf3` ends `Unknown` at `local/policer` because the twin lacks the state of the strict control plane policer.
