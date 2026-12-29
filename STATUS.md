# rsim support and limits

## Network state

| Source | Collection and forwarding |
|---|---|
| [VyOS, NX-OS, IOS-XR and IOS-XE](docs/src/content/docs/rsim/collection.md#vendor-environment-keys) | The collector reads the running configuration, routes, neighbours and protocol state over SSH. It connects directly or through [jump hosts and proxies](docs/src/content/docs/rsim/remote-collection.md). |
| [UniFi](docs/src/content/docs/rsim/collection.md#unifi-wireless-clients) | rsim maps clients to switch ports, access points and VLANs. If the client and WLAN disagree on the VLAN, rsim checks the router's neighbour table. Conflicting entries leave the VLAN unknown. |
| [VeloCloud](docs/src/content/docs/rsim/collection.md#https-sources) | rsim traces SD-WAN traffic between branches and hubs. If the collector times out while reading a branch router's settings, rsim returns `Unknown` for the tunnel to the hub. It can still trace traffic within the branch LAN. |
| [Equinix](crates/rsim-ingest/tests/integration/equinix_estate.rs) | Inventory maps Fabric ports and Network Edge devices to local ports and devices. A trace across a virtual circuit stops with `Unknown` if the Network Edge device at the far end has no mapping. |
| [Proxmox VE](crates/rsim-ingest/tests/integration/pve_estate.rs) | rsim traces requests and replies between the physical switch and a guest interface through the Proxmox node's uplink and bridge. |
| [Infrahub](docs/src/content/docs/rsim/collection.md#infrahub) | rsim connects existing devices using cable and patch panel records. Site assignments, imported or manual, group devices in Inventory and filter the topology map. |

[Collection status](docs/src/content/docs/rsim/collection.md#failed-reads) lists which reads failed and when the collector last read the configuration successfully. After a failed read, rsim can identify the device from [saved records](docs/src/content/docs/rsim/assumptions.md#current-and-retained-state). If a routing, MAC or neighbour table read fails, rsim excludes the previous copy of that table from packet traces.

### Snapshot history

The collector retains snapshots for 30 days by default. Administrators can configure [retention](docs/src/content/docs/rsim/snapshot-management.md#snapshot-retention) from 1 to 3,650 days under Inventory > Collection and retention. This setting requires a PostgreSQL inventory.

The browser provides access to the current and previous snapshots.

| Interface | Available snapshots |
|---|---|
| [CLI](docs/src/content/docs/rsim/cli.md#commands) | Queries use the newest snapshot by default. The `--base` option on `rsim scenario create` and `rsim scenario rebase` selects any snapshot still in the store. |
| [REST API](docs/src/content/docs/rsim/rest-api.md#streamable-http-mcp-and-snapshot-reload), [browser](docs/src/content/docs/rsim/browser-ui.md#snapshot-control) and [terminal](docs/src/content/docs/rsim/tui.md#tabs) | The server keeps at most two snapshots in memory. Comparisons cover table rows, query results and claims for the current and previous snapshots. |
| [MCP](docs/src/content/docs/rsim/mcp.md#snapshot-freshness) | Scenarios can use the current or previous snapshot. The `served` field identifies the snapshot used for each query, even during a reload. |

The browser supports search, column filters and CSV or Parquet export for [network tables](docs/src/content/docs/rsim/browser-ui.md#views). The [operation registry](crates/rsim-contract/src/registry.rs) maps CLI commands to HTTP routes and MCP tools.

## Forwarding and routing

| Analysis | What rsim checks |
|---|---|
| [Packet traces](docs/src/content/docs/rsim/browser-ui.md#tcp-traces) | A trace shows ACL matches and NAT translations in both directions. rsim uses the firewall session established by the request to trace the reply. |
| [Packet sets](docs/src/content/docs/rsim/browser-ui.md#set-traces) | One query can cover IP prefixes and port ranges. rsim groups packets by outcome. For example, a packet may reach its destination over one equal-cost path and hit an ACL on another. |
| [Topology](docs/src/content/docs/rsim/browser-ui.md#topology-layers) | The map shows physical links, BGP sessions, OSPF adjacencies and tunnels for VXLAN, WireGuard and SD-WAN. On NX-OS, rsim models EVPN routes and anycast gateways. It does not evaluate ePBR service chains. |
| [Routing](docs/src/content/docs/rsim/assumptions.md#how-rsim-decides) | rsim computes connected, static, OSPFv2, OSPFv3 and BGP routes on VyOS, NX-OS, IOS-XR and IOS-XE. It supports redistribution, route leaking between VRFs and EVPN import. `rib-guard` compares computed routes with the routers' routing tables. `ospf-guard` compares OSPF link-state advertisements with the collected databases. |
| [Claims](crates/rsim-contract/src/claim.rs) | `reachable` requires delivery on every path. `isolated` requires a drop on every path. `stateful-symmetry` checks that replies reach the sender through the same stateful devices. Other checks cover unknown outcomes, MTU, link speed and duplex, BGP sessions and agreement between computed and collected routes. |

`Deliver` means the packet reached its destination. `Drop` means a device discarded the packet. `Exit` means the packet left the modelled network. rsim cannot verify delivery beyond that point. If rsim cannot determine the outcome on a path, it reports [`Unknown` with the reason](docs/src/content/docs/rsim/assumptions.md#fail-closed-unknown-cases).

## What-If

An [unnamed scenario](docs/src/content/docs/rsim/what-if.md#scenario-kinds) simulates link failures only. Named scenarios and [private drafts](docs/src/content/docs/rsim/rest-api.md#scenarios-drafts-and-suites) combine edits in layers. rsim applies the edits in memory and leaves the snapshot unchanged.

| Operation | Behaviour and limits |
|---|---|
| [Edit configuration](docs/src/content/docs/rsim/what-if.md#config) | On VyOS, NX-OS, IOS-XR and IOS-XE, a scenario can replace a configuration, merge a snippet, patch a stanza or add a device. The preview lists changed stanzas and lines rsim could not interpret. |
| [Change routing](docs/src/content/docs/rsim/what-if.md#semantic) | Scenarios support OSPF cost changes, BGP graceful shutdown and device drains. They can inject, modify or withdraw external BGP routes. Static routes and BGP policies require configuration edits. Individual forwarding functions are read-only. |
| [Simulate failures](docs/src/content/docs/rsim/what-if.md#limits) | `fail-selector` takes a list of device names or selects all links between two devices. It rejects sites and name patterns. `session-down` disables a BGP session or makes an OSPF interface passive. |
| [Change links](docs/src/content/docs/rsim/what-if.md#state) | `link-add` takes two free ports in `device:interface` form. `link-override` changes the MTU at both ends. Neither edit sets latency or utilisation. |
| [Spanning tree](docs/src/content/docs/rsim/what-if.md#spanning-tree-changes) | rsim recalculates port roles for STP, RSTP, PVST+ and Rapid PVST+. The original root and port roles must match what the switches reported. If a change requires a new MST tree, rsim returns `Unknown` for the affected paths. |
| [Gateway elections](docs/src/content/docs/rsim/what-if.md#hsrp-and-vrrp-changes) | rsim calculates which router becomes active in each IPv4 HSRP or VRRP group. If a link failure splits a VLAN, each side can elect its own router. Scenarios cannot set the active router manually with `ha-active`. |
| [Check a change](docs/src/content/docs/rsim/what-if.md#impact-report) | The impact report flags a regression when a guardrail assertion passes on the original snapshot and fails in the scenario. |
| [Measure blast radius](docs/src/content/docs/rsim/what-if.md#blast-radius-and-sweep) | For the packet set specified in the query, rsim compares verdicts, paths, reasons and source records before and after the edit. The report omits changes to MTU or packet markings alone. |
| [Sweep failures](docs/src/content/docs/rsim/what-if.md#blast-radius-and-sweep) | A sweep tests the same packet set with one or two links down at a time. It can test logical links or individual physical members. `--device` selects the device's links. Device and session failures require separate edits. Sweeps cannot run claims or suites. |

rsim saves a new revision whenever the layers or base snapshot of a [named scenario](docs/src/content/docs/rsim/what-if.md#revisions) change. A scenario can be cloned, rebased onto another snapshot or reverted to an earlier revision. A [scenario export](docs/src/content/docs/rsim/what-if.md#scenario-files) includes one revision's layers and suite names. It omits the base snapshot and revision history.

[GitHub sync](docs/src/content/docs/rsim/rest-api.md#github-sources) imports scenarios and suites from a branch. It also imports scenarios from open pull requests targeting that branch unless `include_prs` is false.
