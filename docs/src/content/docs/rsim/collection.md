---
title: Collection
description: Device collection with rsim-collect, vendor credentials, PostgreSQL inventory and the synthetic demo estate.
---

`rsim-collect` reads devices into a snapshot store:

```sh
rsim-collect --env <env file> --data <data folder> run --repeat
```

The env file has one `KEY=VALUE` on each line. The doc comment of `crates/rsim-collect/src/bin/rsim-collect.rs` lists each key. Keep the env file and the data folder outside the repository.

If NX-OS reports a prefix with unreadable paths, `rsim-collect status` shows `partial` even after a complete read. The twin uses the readable rows and returns `Unknown` for lookups that depend on the unreadable paths.

## Vendor environment keys

| Vendor | Transport | Env keys |
|---|---|---|
| VyOS, NX-OS, IOS-XR, IOS-XE | SSH | `<P>_<NAME>_IP`, `<P>_USER` with `<P>_PASS`, `<P>_KEY_FILE` or `<P>_AGENT`, optional `<P>_VIA`, `<P>_PROXY` and `<P>_CAPTURE_BGP` (`sessions`, `all` or `off`), where `<P>` is `VYOS`, `NXOS`, `IOSXR` or `IOSXE` |
| UniFi | HTTPS | `UNIFI_CONTROLLER`, `UNIFI_SITES`, `UNIFI_API_KEY` or `UNIFI_USER` and `UNIFI_PASS` |
| VeloCloud SD-WAN | HTTPS | `VELOCLOUD_<NAME>_URL`, `VELOCLOUD_<NAME>_TOKEN`, `VELOCLOUD_<NAME>_ENTERPRISES` and `VELOCLOUD_<NAME>_RELEASE` (`discover <name>` lists enterprises and `probe <name>` tests access) |
| Equinix Fabric and Network Edge | HTTPS | `EQUINIX_<NAME>_URL`, `EQUINIX_CLIENT_ID`, `EQUINIX_CLIENT_SECRET` and optional `EQUINIX_NETWORK_EDGE=on` |
| Proxmox VE | HTTPS | `PVE_<NAME>_URL` and `PVE_<NAME>_TOKEN` (`probe <name>` reads version and cluster status) |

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

`<P>_<NAME>_CAPTURE_BGP` overrides `<P>_CAPTURE_BGP` for one router. For example, `IOSXE_EDGE_CAPTURE_BGP=all` requests the neighbour tables on the IOS-XE router `edge`.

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

The inventory can also stay in PostgreSQL. Device groups hold the credential, route, SSH settings, TLS trust, collection interval (`interval_seconds`), collection mode (`auto` or `manual`) and collector settings, and a device inherits each setting from its group unless it overrides it. A credential has one of 3 sources: `env` references a prefix in the env file, `env-url` references a key whose URL holds a login, and `managed` holds the kind (`password`, `ssh-key` or `api-key`), the user and the secret in the database sealed with `RSIM_SECRET_KEY`. The Inventory page and `PUT /v1/inventory/credentials/<name>` write a managed secret, and no response returns it. Each change increments the inventory version and writes an audit record, and each snapshot records the inventory version that its cycle read.

Database connections require a PostgreSQL 17 primary with TLS. The endpoint includes the login and database. Set `RSIM_INVENTORY_CA_FILE` to the trusted CA bundle. Set `RSIM_INVENTORY_PASSWORD_FILE` to an absolute path without symlinks. The service account must own the password file with mode 0400 or 0600. The driver reads it again on reconnect.

The isolated installation tests use `crates/rsim-inventory/security/roles.sql` once on a dedicated cluster. The database administrator issues a temporary login for `rsim_migrator`. The migration command checks role permissions and the ordered schema history.

```sh
export RSIM_INVENTORY_CA_FILE=/run/rsim/db/ca.pem
export RSIM_INVENTORY_PASSWORD_FILE=/run/rsim/db/migrator
rsim-migrate --database postgres://rsim_migrator@db.example.test/rsim
```

The API and collector check the schema at startup. The restricted roles do not support the full application yet. Keep this build out of production.

With `RSIM_INVENTORY_URL` set, `rsim-collect` checks the inventory version before each cycle and reloads its configuration only when the version changes. The env file is then optional and gives only the secrets of `env` and `env-url` credentials. A device with `collection` set to `manual` runs only on an explicit request from the API ("Collect now"), which wakes the collector through PostgreSQL `NOTIFY rsim_collect`.

## Demo estate

The demo estate is a synthetic Cisco enterprise of 40 devices in 2 sites, Frankfurt and Paris. Each site has an NX-OS data centre fabric with EVPN, VXLAN and vPC, an IOS-XE campus, 2 IOS-XR WAN routers and an IOS-XE internet edge. `demo/` holds the command replies of each device across 3 cycles. The seed writes them into a new store through the fake transport of the collector with no network and refuses a store that already has a snapshot. With `--if-empty`, it writes nothing and succeeds:

```sh
rsim-collect --data <data folder> seed --demo demo
```

`cargo run -p rsim-collect --example demo_enterprise -- demo` generates `demo/` again from `crates/rsim-collect/examples/demo_enterprise/`, and `cargo test -p rsim-collect --test integration demo::` fails when `demo/` or `demo-global/` does not match its output.

The global demo estate in `demo-global/` has 43 devices. Each of its 2 data centres, Amsterdam and Ashburn, has an NX-OS VXLAN EVPN fabric with an eBGP underlay of IPv4 and IPv6, the tenant VRFs `PROD`, `DEV`, `PCI`, `SHARED-SVC` and `DMZ`, an IOS-XE firewall pair, an IOS-XE internet edge pair with 2 providers and NAT, and 2 IOS-XR WAN routers. The border leaves join the 2 fabrics and hold a cloud on-ramp. The WAN connects an IOS-XE campus in London, 2 regional offices and 4 branches. `cargo run -p rsim-collect --example demo_enterprise -- demo-global global` generates it, and `demo-global/README.md` gives its plan. The `rsim-collect` image includes both `/usr/share/rsim/demo/` and `/usr/share/rsim/demo-global/`.
