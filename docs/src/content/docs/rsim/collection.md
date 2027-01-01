---
title: Device collection
description: Device collection with rsim-collect, vendor credentials, PostgreSQL inventory and the synthetic demo estate.
---

Provision the [snapshot keys](/RSIM/rsim/deployment/#snapshot-keys) before collecting devices or seeding a demo. For an instance managed through the browser, use the [PostgreSQL inventory](#postgresql-inventory). To collect directly from an env file, leave `RSIM_INVENTORY_URL` unset.

```sh
rsim-collect --env "$HOME/collect.env" --data "$HOME/rsim-data" run --repeat
```

The env file has one `KEY=VALUE` on each line. Keep the file and data folder outside the repository. The module documentation in `crates/rsim-collect/src/bin/rsim-collect.rs` lists the available keys.

`rsim-collect --data "$HOME/rsim-data" status` shows the latest published snapshot and its [failed or partial reads](#failed-reads). An unchanged collection or a repeated failure can leave that snapshot unchanged. Check the collector logs for the last attempt.

## Vendor environment keys

| Vendor | Transport | Env keys |
|---|---|---|
| VyOS, NX-OS, IOS-XR, IOS-XE | SSH | `<P>_<NAME>_IP`, `<P>_USER` with `<P>_PASS`, `<P>_KEY_FILE` or `<P>_AGENT`, optional `<P>_VIA`, `<P>_PROXY` and `<P>_CAPTURE_BGP` (`sessions`, `all` or `off`), where `<P>` is `VYOS`, `NXOS`, `IOSXR` or `IOSXE` |
| UniFi | HTTPS | `UNIFI_CONTROLLER`, `UNIFI_SITES`, `UNIFI_API_KEY` or `UNIFI_USER` and `UNIFI_PASS` |
| VeloCloud SD-WAN | HTTPS | `VELOCLOUD_<NAME>_URL`, `VELOCLOUD_<NAME>_TOKEN`, `VELOCLOUD_<NAME>_ENTERPRISES` and `VELOCLOUD_<NAME>_RELEASE` (`discover <name>` lists enterprises and `probe <name>` tests access) |
| Equinix Fabric and Network Edge | HTTPS | `EQUINIX_<NAME>_URL`, `EQUINIX_CLIENT_ID`, `EQUINIX_CLIENT_SECRET` and optional `EQUINIX_NETWORK_EDGE=on` |
| Proxmox VE | HTTPS | `PVE_<NAME>_URL` and `PVE_<NAME>_TOKEN` (`probe <name>` reads version and cluster status) |

Set `<P>_KEY_PASS` for an encrypted SSH private key or `<P>_AGENT=default` to use the agent at `SSH_AUTH_SOCK`. Set `<P>_<NAME>_MODE` for each router.

| SSH mode | Connection use |
|---|---|
| `exec` (default) | Commands share one connection. On NX-OS, IOS-XE and IOS-XR, `<P>_<NAME>_CHANNELS` limits concurrent commands. The default is one. |
| `shell` | Commands run in one interactive shell. Each command waits for the previous prompt. |
| `connection` | Each command needs a new login. Use this mode if the router closes the connection after each command. |

The default SSH time limits are 45 seconds per device and 20 seconds per section. Set `<P>_TIMEOUT` and `<P>_SECTION_TIMEOUT` in whole seconds from 1 to 86400. A device setting such as `IOSXE_EDGE_TIMEOUT` overrides the vendor setting. Check both limits when [BGP collection](#bgp-collection) includes full neighbour tables.

### HTTPS sources

- For VeloCloud, select enterprise logical IDs from `discover`. The orchestrator release needs three or four numeric components, starting at `5.0.0`. The collector refreshes edge modules every 1800 seconds by default. Set `VELOCLOUD_<NAME>_REFRESH=0` to read them every cycle.
- For Equinix, enable Network Edge to read devices, device link groups and connections. Inventory bindings map Fabric ports to local device ports and Network Edge devices to local devices.
- For Proxmox VE, the collector requests interface data for running containers and running QEMU guests with the guest agent enabled. A guest without that data can lack an observed IP address. Even with a known guest IP, a trace can return `Unknown` at the guest NIC. Check whether the firewall options were readable, whether the API denied access and whether rsim can evaluate the enabled policy.

In Inventory, the HTTPS request timeout applies to each request. The retries setting for VeloCloud and Equinix applies to HTTP 429 responses. The automatic schedule measures the retry delay from the end of each failed device read. The delay starts at 60 seconds and doubles after each failure up to 900 seconds.

### Equinix bindings

For an account named `equinix-main`, these requests bind Fabric port `port-1` to interface `eth1` on `r1` and Network Edge device `ne-1` to `r2`.

| Request | JSON body |
|---|---|
| `PUT /v1/inventory/bindings/fabric-ports/equinix-main/port-1` | `{"device":"r1","port":"eth1"}` |
| `PUT /v1/inventory/bindings/edge-devices/equinix-main/ne-1` | `{"device":"r2"}` |

Check both mappings with `GET /v1/inventory/bindings`. If the trace still returns `Unknown` at a bound port, compare the circuit’s tag protocol identifier (TPID) with the TPIDs the local port accepts.

### VeloCloud LAN neighbours

The collector reads the orchestrator over HTTPS. To collect IPv4 neighbours, authorise a separate read on each selected Edge. The following file `edge-arp.json` permits one [Edge CLI 6.4 diagnostic](https://www.arista.com/assets/data/pdf/qsg/VC-SD-WAN-6.4-Operator-Guide.pdf#page=189) when the collector reads `vco-lab-ent-a`.

```json
[
  {
    "device": "vco-lab-ent-a",
    "enterprise": "ent-a",
    "edge": "edge-branch",
    "serial": "S-edge-branch",
    "address": "192.0.2.21",
    "credential": "EDGE_READ",
    "count": 7
  }
]
```

Use the enterprise and edge logical IDs, the edge serial number and its SSH management address. Use a read-only SSH identity. Without PostgreSQL, `credential` is an env prefix. Set `EDGE_READ_USER` and either `EDGE_READ_KEY_FILE` or `EDGE_READ_AGENT` in the env file. With PostgreSQL, use the name of an Inventory SSH key credential or an env credential for that identity. Keep secrets out of the JSON file.

```sh
rsim-collect --env lab.env --data "$data" run --edge-arp edge-arp.json
```

The collector reads this file at startup. Omit `--edge-arp` to disable Edge reads. Restart a repeating collector after changing the file. The Edge uses the enterprise schedule, route and SSH pin policy. With `--strict-pins`, provision the Edge host key before the first read.

The collector checks the device, enterprise, edge and serial before issuing `diag ARP_DUMP --count 7`. Give a positive integer for `count`. A failed read or changed serial withdraws the previous rows. A missing row in a bounded read cannot establish that the neighbour is unreachable. See [VeloCloud LAN neighbours](/RSIM/rsim/assumptions/#velocloud-lan-neighbours) for the packet decisions.

## Remote collection through SSH jump hosts

- [Collector and jump host requirements](/RSIM/rsim/remote-collection/)
- <a id="configure-a-route-in-inventory" href="/RSIM/rsim/remote-collection/#configure-a-route-in-inventory">Configure a route in Inventory</a>
- <a id="env-file-without-postgresql" href="/RSIM/rsim/remote-collection/#env-file-without-postgresql">Env file without PostgreSQL</a>
- <a id="ssh-host-keys" href="/RSIM/rsim/remote-collection/#ssh-host-keys">SSH host keys</a>

## UniFi switch uplinks

When a switch reports its parent switch and the parent port but omits its own uplink port, rsim checks LLDP for a unique local port. An LLDP port ID or the parent’s downlink table must confirm the connection. Conflicting records leave the link unresolved. VLAN membership, port state and spanning tree still determine which frames can cross the link.

## UniFi wireless clients

For a wireless client with conflicting network information, collect the client, WLAN, access point and network records along with the connected router's ARP and IPv6 neighbour tables. [Simulation assumptions and limitations](/RSIM/rsim/assumptions/) describes when a neighbour can confirm the client's VLAN.

[Client Device Isolation](https://help.ui.com/hc/en-us/articles/32065480092951-UniFi-WiFi-SSID-and-AP-Settings-Overview) can prevent two clients on the same AP from communicating directly. The collected WLAN flag alone cannot establish which policy the AP enforces. A direct path between clients on the same SSID port returns `Unknown`. A path through a routed gateway has its own VLAN and firewall checks.

On VyOS, the collector refreshes the neighbour table when a state change affects forwarding or WLAN confirmation. A transition from `REACHABLE` to `STALE` can reuse the previous observation until the next full read. A transition to `FAILED` or `INCOMPLETE` invalidates it immediately.

## VyOS WireGuard

For routers with enabled WireGuard interfaces, the collector requests the listen port, peer endpoints, allowed IPs, keepalive, last handshake and traffic counters with six field-specific `wg show all` commands. It requests UDP conntrack rows in both directions for each distinct listen port and peer endpoint in the default routing context. These reads use the SSH account's permissions. The operational sections exclude private and preshared keys.

The `wireguard` section records missing fields and the coverage of each tuple lookup. The separate `wireguard_stats` section holds handshake times, byte counts and, on new captures, the direction and remaining lifetime of UDP observations. A complete operational read selects peers by their current allowed IPs, including peers added since the configuration read.

A trace starts a new application request. For an unexpired matching UDP binding, the output policy sees the first packet in the reply direction as established. In the original direction, a packet stays new while the binding is marked `[UNREPLIED]`. Resetting packet counters leaves this status unchanged. A complete lookup with no matching binding starts a new transport. An incomplete lookup can leave the result `Unknown`. Older captures may lack reliable reply status or lifetime.

An unknown endpoint stops the affected outbound path. On reception the last UDP address and port alone cannot identify which peer sent a packet. If the possible senders have different allowed source prefixes, admission can remain `Unknown`.

A masquerade can leave the source port unknown. The trace continues until a decision depends on that port. An `Exit` identifies the device and physical egress and establishes outbound forwarding only. A reply requires delivery inside the twin.

## BGP collection

`<P>_<NAME>_CAPTURE_BGP` overrides `<P>_CAPTURE_BGP` for one router. For example, `IOSXE_EDGE_CAPTURE_BGP=all` requests the neighbour tables on the IOS-XE router `edge`.

| Setting | Sections requested |
|---|---|
| `off` | No BGP session or neighbour tables |
| `sessions` | Session summaries |
| `all` (default for live collection) | Session summaries, neighbour details and the received, accepted and advertised routes of the peers in the summaries |

Use `all` on routers that learn routes from outside the twin. The received table shows the routes before import policy. The accepted table omits rejected paths. If a scenario changes that policy, the accepted table alone cannot establish which routes the new policy would admit.

The neighbour route commands on IOS-XE, IOS-XR and NX-OS request IPv4 unicast for an IPv4 peer and IPv6 unicast for an IPv6 peer. VyOS requests IPv4 unicast for IPv4 peers only. A session can carry another address family. An established session does not establish coverage of its routes.

A successful empty table applies only to its VRF, peer, requested family and direction. A failed command leaves that table unknown. If a withdrawal depends on an uncollected alternative, the affected route can be `Unknown` even when the snapshot has a working path.

## Failed reads

If NX-OS reports a prefix with unreadable paths, `rsim-collect --data <data folder> status` shows `partial` even after a complete read. The twin uses the readable rows and returns `Unknown` for lookups that depend on the unreadable paths.

Inventory shows a failed or partial collection in the last cycle column. Inspect the status for the affected sections and the last successful configuration time. The `devices` table exposes `collection_state`, `config_collected_at` and `failed_sections`. Each device's `collection` object in `list_devices` also gives the manifest time and the last successful read of each failed section. A stale section has a retained copy. A missing section has never had a successful read.

The `devices` table appends `acl_validation`. Each cell contains a JSON array encoded as text, including in CSV and Parquet. The entries identify the IPv4 filter, binding, rule, differing fields and masked source spans. An empty array means the model recorded no discrepancy. Check the collection state before inferring agreement. To see the configured and observed actions for a packet, run a path query.

When configuration collection fails on an NX-OS, IOS-XE, IOS-XR or VyOS device, the twin keeps its identity. Retained interface names can identify an ingress or the far side of a link reported by a current neighbour. Traffic reaching that ingress stops with `Unknown` and reason `not_collected`. Retained addresses prevent an internal gateway from being mistaken for an external exit. The failed device contributes no routes, adjacencies or links from its old configuration. Other paths continue to use their current evidence.

Changing a UniFi site, VeloCloud enterprise or the address of the corresponding API server withdraws that device’s former observations. A manual device then needs a new collection request. Earlier snapshots retain their original scope.

When an API inventory read fails, retained records can identify VeloCloud edges, UniFi devices, Proxmox VE nodes and Equinix Network Edge devices. A retained address can rule out an external handoff. Traffic that enters an unavailable device stops with `Unknown`. A successful empty inventory removes the former children.

For VeloCloud, check the last successful read of the affected edge’s settings. If a module refresh fails temporarily and the edge has not changed, the collector can retain the previous settings and their original timestamp. If the edge changed or has no saved settings, the module can be missing. An ordinary cycle publishes both loss and recovery of module authority. The affected edge reports partial coverage even when the enterprise read succeeded. The collector retries a stale module on the next cycle, including after a restart. It checks the stored edge and cluster membership before reusing settings. A change to the edge or collection scope can require a new observation even if the settings look identical. An older snapshot without a matching identity cannot verify the affected WAN paths.

A failed operational section with a current configuration leaves the other current sections available. For example, an empty IPv4 route table withdraws the previous IPv4 routes even if the collector cannot extract the retained IPv6 rows. A deliberately absent section does not count as a failed read.

## PostgreSQL inventory

Device groups set credentials, routes, SSH settings, TLS trust, collection intervals and collection mode (`auto` or `manual`). Each device inherits these settings unless it overrides them. Each change increments the inventory version and writes an audit record. Each snapshot records the version used for its cycle.

Set `RSIM_INVENTORY_URL` to the PostgreSQL connection URL in the environment of the inventory command, collector and API. Run `rsim-inventory migrate` once. To import groups, devices and routes from an existing env file, run `rsim-inventory import-env "$HOME/collect.env"`. Otherwise, add them in the browser.

Run the collector and the API as separate processes with the same data folder and [snapshot keys](/RSIM/rsim/deployment/#snapshot-keys). The examples use `$HOME/collect.env` for [credentials](#credentials). In one terminal, run the collector.

```sh
rsim-collect --env "$HOME/collect.env" --data "$HOME/rsim-data" run --repeat
```

In another terminal, start the API. Open `http://127.0.0.1:8787/` and create the first admin for a new instance.

```sh
rsim-api --env "$HOME/collect.env" --store "$HOME/rsim-data"
```

### Credentials

- `env` references a prefix in the collector's env file.
- `env-url` references a key whose URL contains the login.
- `managed` stores a password, SSH private key or API key in PostgreSQL. Supply the same `RSIM_SECRET_KEY` to the API and collector through the environment or the env file. The API seals the secret on write and never returns it. Keep the key for [recovery](/RSIM/rsim/snapshot-management/#back-up-and-restore-snapshots).

When all credentials are managed and `RSIM_SECRET_KEY` is in the environment, the collector can run without `--env` unless it needs a UniFi client certificate. For UniFi mutual TLS, supply both `UNIFI_CLIENT_CERT` and `UNIFI_CLIENT_KEY` in the collector env file at startup.

### Collection cycles

The collector checks the inventory version before each cycle and reloads its configuration when the version changes. Devices in `manual` mode run only on request. Select Collect now in Inventory to wake the repeating collector through PostgreSQL `NOTIFY rsim_collect`.

On an existing store, a change to the inventory version or site assignments can publish a snapshot even when no device is due. Check `config_collected_at` for the last successful configuration read.

### Infrahub

Add one Infrahub device per branch in the PostgreSQL inventory. Use the instance URL as its address and an API token as its credential. The default branch is `main` and the default schema profile is `auto`. The collector reads locations, devices, patch panels and cables without writing to Infrahub. Cables can connect ports of existing devices in the twin.

Turn on Import sites to update inventory sites after collection. With `rsim.inventory.write`, Read sites from a source uses the sections marked fresh in the latest stored snapshot. Run Collect now first to fetch changes from Infrahub. A failed schema check or incomplete read leaves the previous snapshot of the branch in place.

If a device stays unassigned, check the import notes for ambiguous matches. An import preserves assignments made manually or by another source. The [topology map](/RSIM/rsim/browser-ui/#topology-layers) uses current Inventory assignments. The snapshot records geographic sites for SSH devices. Cable matching uses the site recorded at collection time. An older snapshot can lack that site.

## Snapshot retention

[Snapshot management](/RSIM/rsim/snapshot-management/#snapshot-retention)

## Demo estate

The enterprise demo has 40 synthetic Cisco devices across Frankfurt and Paris. Each site has an NX-OS data centre fabric with EVPN, VXLAN and vPC, an IOS-XE campus, 2 IOS-XR WAN routers and an IOS-XE internet edge. The `demos/enterprise/` folder holds command replies for 3 cycles.

From the repository root, seed a new store with the included replies. The collector uses no network connections. Leave `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY` unset to use separate keys for the demo.

```sh
data="$(mktemp -d)/rsim"
rsim-collect --data "$data" init-keys
rsim-collect --data "$data" seed --demo demos/enterprise
```

If a snapshot already exists, `seed` refuses to write. With `--if-empty` it skips the write and succeeds.

The collector reads `devices.txt` and replays the command replies listed in each device's `commands.txt`. The 3 cycles run at 08:00, 09:00 and 10:00 UTC on 2 November 2026. Cycle 1 supplies all the files. Later cycles reuse earlier replies for any files they omit.

Both demos use synthetic replies to exercise the collector and the network model. Some commands include only the fields used by the demo. In particular, the NX-OS 10.3(4a) ingress replication JSON format remains unverified on hardware. The event times and BGP message counts come from the generator. They cannot establish convergence times on a live network.

The global demo estate in `demos/global/` has 43 devices. Each of its 2 data centres, Amsterdam and Ashburn, has an NX-OS VXLAN EVPN fabric with an eBGP underlay of IPv4 and IPv6, the tenant VRFs `PROD`, `DEV`, `PCI`, `SHARED-SVC` and `DMZ`, an IOS-XE firewall pair, an IOS-XE internet edge pair with 2 providers and NAT, and 2 IOS-XR WAN routers. The border leaves join the 2 fabrics and hold a cloud on-ramp. The WAN connects an IOS-XE campus in London, 2 regional offices and 4 branches. `demos/global/README.md` describes the topology and how to generate a separate copy. The `rsim-collect` image includes both `/usr/share/rsim/demo/` and `/usr/share/rsim/demo-global/`.

### Global demo size

Use `global --endpoints` to generate three collection cycles in a new directory. Its parent must exist. The generator rejects other counts and existing destinations. The count includes the 56 named hosts in the global demo. The `demo_enterprise` generator writes the fixed enterprise or global network when the endpoint count is omitted. The example uses a new store with its own snapshot keys.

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
