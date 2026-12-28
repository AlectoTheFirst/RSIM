---
title: Collection
description: Device collection with rsim-collect, vendor credentials, PostgreSQL inventory and the synthetic demo estate.
---

Provision the [snapshot keys](/RSIM/rsim/deployment/#snapshot-keys) before running `rsim-collect` or seeding a demo.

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

## Remote collection through SSH jump hosts

Run one `rsim-collect` writer per snapshot store. The collector connects to the first jump host over SSH. Each jump host must allow SSH TCP forwarding (`direct-tcpip`) to the next host and port. The last jump host must reach the router's SSH port, normally 22. A shell login alone does not establish that forwarding works.

The jump hosts need no rsim software. A site that can only initiate outbound connections cannot use this route. rsim has no remote agent that sends results back to the central collector.

### Configure a route in Inventory

The Helm chart uses the PostgreSQL inventory. Editing routes requires `rsim.inventory.write`. Requesting a collection requires `rsim.inventory.collect`.

1. In Credentials, add a credential for each jump host and a separate read-only credential for the routers. SSH accepts a password or a private key.
2. In Routes, select Add jump host. Enter a name, an address (`host` or `host:port`) and the host's credential. Save each host.
3. Select Add route. Give the route a name and select the jump hosts in order, starting with the one the collector can reach. Leave the proxy empty unless the first connection uses a proxy. Select Save.
4. In Devices, edit the group. Select the router credential and the route, then save. To test a single router first, open its device panel, select Override group settings and save the route on that device.
5. Select Collect now on one router. Check the last cycle in Devices and the [collection status](#failed-reads). When it loads the inventory, the collector logs the device address and the jump hosts in connection order.

An empty device setting inherits the group route. For a directly reachable router in a group that uses jump hosts, create a named route with no proxy and no jump hosts. Select that route on the router.

### Env file without PostgreSQL

In this example, the collector reaches `edge` through `gateway` and then `branch`. It connects to `local` directly. The key files must be readable by the collector.

```text
JUMP_GATEWAY_IP=192.0.2.10
JUMP_GATEWAY_USER=transit
JUMP_GATEWAY_KEY_FILE=/run/keys/gateway
JUMP_BRANCH_IP=198.51.100.10:2222
JUMP_BRANCH_USER=transit
JUMP_BRANCH_KEY_FILE=/run/keys/branch

IOSXE_USER=readonly
IOSXE_KEY_FILE=/run/keys/routers
IOSXE_EDGE_IP=203.0.113.20
IOSXE_EDGE_VIA=gateway,branch
IOSXE_LOCAL_IP=192.0.2.20
```

`IOSXE_VIA` sets the jump hosts for all IOS-XE routers. A device value takes precedence. An empty `IOSXE_LOCAL_VIA=` skips the jump hosts for `local`. Proxy settings apply independently. The same rules apply to `VYOS`, `NXOS` and `IOSXR`.

After a collection, run `rsim-collect --data <data folder> status` to check the latest snapshot. For a failed section, `old` indicates a retained copy and `missing` indicates no successful read.

With `RSIM_INVENTORY_URL` set, the collector reads the routes from PostgreSQL. Configure the routes in Inventory or [import the env file](#postgresql-inventory).

### SSH host keys

For SSH routers, the collector pins each host key on first contact by default. It rejects a key that differs from its pin. With `run --strict-pins` or Helm `collector.strictPins: true`, provision the verified public host keys in `<data folder>/pins` before starting the collector. The chart uses `/data/rsim/pins`.

Each SSH line has the form `ssh <route> <key type> <base64 public key>`. Use the first two fields of the OpenSSH public key without its comment. The direct router `local` uses `192.0.2.20` as its route. The connection to `edge` needs a pin for each of these routes.

```text
192.0.2.10
192.0.2.10>198.51.100.10:2222
192.0.2.10>198.51.100.10:2222>203.0.113.20
```

A proxy address precedes the first hop when the route uses a proxy. A change to the path can require new pins even when the router address stays the same.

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

```sh
export RSIM_INVENTORY_URL=postgres://rsim:<password>@127.0.0.1:5432/rsim
rsim-inventory migrate
rsim-inventory import-env <env file>     # the groups, devices and routes of the env file
rsim-collect --env <env file> --data <data folder> run --repeat
rsim-api --inventory "$RSIM_INVENTORY_URL" --env <env file>   # GET and PUT /v1/inventory/...
```

With `RSIM_INVENTORY_URL` set, `rsim-collect` checks the inventory version before each cycle and reloads its configuration only when the version changes. The env file is then optional and gives only the secrets of `env` and `env-url` credentials. A device with `collection` set to `manual` runs only on an explicit request from the API ("Collect now"), which wakes the collector through PostgreSQL `NOTIFY rsim_collect`.

## Snapshot retention

In Inventory, open Collection and retention. Under Snapshot retention, enter a whole number from 1 to 3650 days and select Save. The setting applies to the whole store. The default is 30 days. A collector without a PostgreSQL inventory uses the default.

The collector reads the new value at the next inventory reload. It checks for expired snapshots after writing a snapshot, at most once per hour. It always keeps the newest snapshot and preserves snapshots that readers still hold. Shortening the period can delete existing history at the next cleanup. Increasing it cannot recover deleted snapshots.

At one published snapshot per minute, 30 days of history can contain 43,200 snapshots. The [snapshot control](/RSIM/rsim/browser-ui/#snapshot-control) lists the runs the API holds in memory.

## Demo estate

The demo estate is a synthetic Cisco enterprise of 40 devices in 2 sites, Frankfurt and Paris. Each site has an NX-OS data centre fabric with EVPN, VXLAN and vPC, an IOS-XE campus, 2 IOS-XR WAN routers and an IOS-XE internet edge. `demo/` holds the command replies of each device across 3 cycles. The seed writes them into a new store through the fake transport of the collector with no network and refuses a store that already has a snapshot. With `--if-empty`, it writes nothing and succeeds:

```sh
rsim-collect --data <data folder> seed --demo demo
```

`cargo run -p rsim-collect --example demo_enterprise -- demo` generates `demo/` again from `crates/rsim-collect/examples/demo_enterprise/`, and `cargo test -p rsim-collect --test integration demo::` fails when `demo/` or `demo-global/` does not match its output.

The global demo estate in `demo-global/` has 43 devices. Each of its 2 data centres, Amsterdam and Ashburn, has an NX-OS VXLAN EVPN fabric with an eBGP underlay of IPv4 and IPv6, the tenant VRFs `PROD`, `DEV`, `PCI`, `SHARED-SVC` and `DMZ`, an IOS-XE firewall pair, an IOS-XE internet edge pair with 2 providers and NAT, and 2 IOS-XR WAN routers. The border leaves join the 2 fabrics and hold a cloud on-ramp. The WAN connects an IOS-XE campus in London, 2 regional offices and 4 branches. `cargo run -p rsim-collect --example demo_enterprise -- demo-global global` generates it, and `demo-global/README.md` gives its plan. The `rsim-collect` image includes both `/usr/share/rsim/demo/` and `/usr/share/rsim/demo-global/`.

### Global demo size

Use `global --endpoints` to generate three collection cycles in a new directory. Its parent must exist. The generator rejects other counts and existing destinations. The count includes the 56 named hosts in the global demo. Without this option, both demo commands keep their fixed sizes. The example uses a new store with its own snapshot keys.

```sh
cargo run --release --locked -p rsim-collect --example demo_enterprise -- ../demo-10000 global --endpoints 10000
rsim-collect --data ../store-10000 init-keys
rsim-collect --data ../store-10000 seed --demo ../demo-10000
```

| Endpoints | Network devices | Guests and servers in both data centres | Office and branch endpoints |
|---:|---:|---:|---:|
| 100 | 57 | 50 | 50 |
| 1000 | 62 | 500 | 500 |
| 10000 | 157 | 5000 | 5000 |
| 50000 | 584 | 25000 | 25000 |

Each guest has its own IP and MAC on a shared server uplink. Each new office workstation has its own access port. The generator adds VLANs, gateways, access and distribution switches, and extends the WAN database restrictions to the new database subnets. The three cycles retain the same host attachments, the Amsterdam firewall change and the provider failure.

Generate large estates on demand outside the repository. To check a size from generation through replay, set `RSIM_DEMO_ENDPOINTS` to the count and run `cargo test --locked -p rsim-collect --test integration -- demo::scale::scaled_global_replays_all_cycles --ignored --nocapture`. Without the environment variable, the nightly check compares two 100-host generations and seeds all three snapshots. Setting the count also runs the routing, attachment and path checks on the twins.
