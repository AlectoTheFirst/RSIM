---
title: Browser UI
description: Trace a connection, inspect the network map and check the snapshot behind a result.
---

## Sign in

Open the instance URL. Enter the user name and password for a local account and select Sign in, or select the configured single sign-on provider. A [local server without an inventory database](/RSIM/rsim/installation/#add-a-local-browser-ui) opens directly.

Select Trace. The [first query](/RSIM/rsim/first-query/#in-the-browser) lists the fields for a TCP connection. Select Run to see the forward paths and replies.

## Views

| View | Task |
|---|---|
| Trace | Follow a packet or packet set. Select a step to inspect a decision, rewritten fields and available masked source lines. |
| [Topology](#topology-layers) | Inspect physical links, routing sessions and tunnels. Select a device for its details. |
| [What-If](/RSIM/rsim/what-if/) | Try edits in a draft. Compare the impact, calculate the blast radius or test link failures with N-1 Sweep. |
| Tables | Search the twin, filter rows and export results as CSV or Parquet. |
| Coverage | Check which configuration lines rsim handles or ignores. Inspect unhandled paths for one device. |
| [Inventory](/RSIM/rsim/collection/#postgresql-inventory) | Manage devices, credentials, routes, neighbours and collection schedules. |
| [Settings](#access-and-settings) | Manage users, access tiers, sign-in, API tokens and GitHub sources. |

Permissions determine which views and records are available. Open Preferences to change the theme, row height and [map colours](#map-colours). The account menu includes My API tokens and Sign out.

## Snapshot control

The snapshot menu shows the UTC time, the number of devices that changed or disappeared and any reload error. In Live mode the browser follows the newest built snapshot. In Pinned mode it stays on the selected snapshot. The URL includes `twin=snapshot-YYYY-MM-DD-HHMMSS` only when pinned.

A live refresh keeps the open trace on its original snapshot. Select Run on latest to repeat the query on the newer snapshot. Show in topology opens the snapshot used for the answer.

| State | Meaning |
|---|---|
| `live` | Live mode on the newest built snapshot |
| `updating` | Live mode while the server builds a newer snapshot |
| `pinned` | Pinned mode on the newest built snapshot |
| `older` | Pinned mode on a snapshot before the newest built snapshot |
| `build failed` | Live mode, and the newest snapshot of the store does not build |
| `HEAD not read` | Live mode, and the server cannot read the `HEAD` of the store |

The server holds the current and previous snapshots. When it drops a pinned snapshot, the browser reports the expiry and returns to Live mode. A live table read starts again from the first page when its snapshot changes. An expired evidence or comparison request reports the problem so you can select a new snapshot.

The browser checks for updates every 30 seconds. It checks every 2 seconds during a build and for 60 seconds after Collect now. A hidden tab pauses these checks and refreshes when it becomes visible.

When the server drops the base of an open What-If draft, the bar shows "needs rebase". Topology shows the selected snapshot without layers. The draft keeps its edits. "Open What-If" opens the draft, where "Rebase" applies its layers to the newest built snapshot.

## Query defaults

Trace, Blast radius and N-1 sweep use [connection defaults](/RSIM/rsim/cli/#connection-defaults). Under Packet assumptions, New connection applies defaults to omitted fields. In Trace, expand Applied defaults to inspect them. Select All packet combinations for unrestricted fields. Explicit values apply in both modes.

## TCP traces

Trace uses `syn` for a new TCP connection, including queries with a prefix such as `192.0.2.0/24`. Enter `syn+ack` for both flags on one packet or select `any` to include all combinations. A stateful firewall can drop combinations that are invalid for a first packet.

Results show flag names. Optional flags can be present or absent in any combination.

The step panel shows which packets matched a branch under Matched packets. The Rewrite column shows changes to packet headers.

For an unknown step, inspect the reason code and detail. For example, `routing_budget` identifies [a calculation limit](/RSIM/rsim/assumptions/). The detail names the affected routing calculation. If source lines are unavailable, the panel keeps the reference and reports the failed read.

## Set traces

The headline reports the engine's outcome for the query. Select Packet sets to see the engine summary, filter by outcome and inspect the original packets. A partial path listing may cover only some of those packets.

The table groups listed forward paths by decision. For example, a router can accept UDP and TCP traffic to port 53 on its own address and deny that traffic to the rest of the subnet. The two rows show the address and the subnet with that address excluded. Each row counts paths. The same addresses can follow several paths.

Select a row to see its first path in the ladder. Use Forward path to find another path by number, device or source IP. Selected coverage shows the original packets for the row. Path details shows those for the selected path. Long IPv4 lists show a count of distinct addresses. Expand the original packets in the side panel to read the exact prefixes.

The reply summary applies to the selected forward path. Select it to see the reply packet sets. In reply or both, use Reply path to choose among several replies.

A set query can show one exit in the outcome summary and separate forwarding groups for direct and WireGuard traffic. A firewall can permit a packet even when the router lacks a neighbour entry for the next hop. The delivery outcome then remains unknown. A client with unresolved placement can stop at ingress before any policy runs. Expand Reasons by path in the packet sets panel to see the evidence for the listed paths in that direction.

## Guardrail suites

In What-If, select the suites under Evaluated against or choose All suites. Impact runs only when the catalog is available and the selection is valid. If the catalog request fails, Retry keeps your selection. Remove or replace any unavailable suites before running impact.

## Query timing

The round trip in milliseconds measures how long the browser waited for the query. The server reports engine time or a cache hit when available. The step panel shows [simulated network delay](/RSIM/rsim/cli/#simulated-delay) in nanoseconds. “At least 0 ns” means that rsim lacks enough data to calculate the delay.

## Topology layers

On a large network, start with Show in topology from a trace or select one device in the Device field. The map can display up to 300 devices. A path view includes neighbours when they fit. Use Focus path to fit the selected route and Fit the map to return to the wider view. Fit includes all guest cards, even when the map needs to hide their labels. Zoom in to read a label. When you pan, the map draws guest links for visible cards and keeps links on the selected path.

The map uses the first 1,024 forward paths. For a partial drawing, it shows the listed count and the total when available. It identifies a selected path outside the list.

The physical map can appear before device facts, endpoints or routing layers arrive. A message identifies missing access or a failed read. When more than 300 outside neighbours connect to the displayed devices, use Previous neighbours and Next neighbours to inspect each group. The counts show how many neighbours and links are visible.

### Inspect a switch

On the [bundled network](/RSIM/rsim/first-query/#on-the-command-line), select `fra-dc-leaf1` and choose the physical layer. Turn on Port names and Link speed. The switch connects to both spines and to `fra-dc-leaf2`. Select the switch card to inspect its links.

![Physical links from fra-dc-leaf1 to fra-dc-leaf2 and two Frankfurt spine switches, with port names and 10 Gbit/s links.](/RSIM/physical-links.png)

The site filter matches device names and store device names in the selected snapshot against current Inventory assignments. Search by the start of a name, display name, country, country code or metro. The list includes assigned names that have no site record. If Inventory changes between pages, reopen the list.

Trace shows the current site of each device on the selected path. If the device has no site, Trace checks its store device on the displayed snapshot. Site lookups require Inventory access and permission to read the devices table. Pinning a snapshot keeps the path fixed while site labels can change.

### Compare layers

| Layer | What the lines show |
|---|---|
| physical | Connections between devices. A dashed link to an outside card crosses the model boundary. |
| overlay | VXLAN, WireGuard and VCMP tunnels above the physical links. |
| underlay | BGP sessions in the default VRF and OSPF adjacencies, grouped by device pair. |

The underlay is available when two devices in the current view share a BGP session or OSPF adjacency. Switching between physical and underlay preserves the card positions, zoom and pan. An underlay connection follows the physical link when one exists. Otherwise it has its own line.

A dashed exit marks the edge of the model. Delivery beyond it remains unverified. In overlay and underlay, the map dims cards with no connections on that layer unless they belong to the query path.

Select a device or point to its card to highlight its lines. Underlay lines keep their status colour and widen to 2 px. The labels identify the connections between the devices.

| Layer | Label | Example |
|---|---|---|
| physical | Link count when several links connect a pair | `2` |
| overlay | Tunnel count | `2 tunnels` |
| underlay | Sessions or adjacencies per protocol | `BGP 2, OSPF 1` |

### Check routing sessions

Use the BGP and OSPF filters when both protocols are present. For BGP, choose a Family to restrict sessions to one address family. Open Sessions in the device panel for the peer, protocol, addresses or OSPF interfaces and state.

A BGP session must report `up`. An OSPF adjacency counts as up when both sides report `FULL` or both report `2WAY/DROTHER` on a broadcast segment. If one side reports `FULL` and the other reports `2WAY/DROTHER`, the map marks the pair down and shows both states.

| Line state | Condition | Appearance |
|---|---|---|
| up | Every session and adjacency is up | Solid 1 px line |
| down | At least one session or adjacency is down | Solid 2 px line with a state label |
| unknown | None are down and at least one state is unknown | Dashed line with a hatched marker |

## Tables

Select a table, filter or sort the rows and open a record to inspect its source lines. Hide unused columns before exporting. The export contains the filtered rows and visible columns.

| Data | Tables |
|---|---|
| Devices and attachments | `devices`, `functions`, `endpoints`, `attachments`, `edge-interfaces`, `guests` |
| Forwarding and routing | `fib`, `routes`, `bgp-sessions`, `sdwan-paths` |
| Links and neighbours | `interfaces`, `links`, `neighbours`, `fabric-connections`, `mac`, `arp` |
| Validation | `rib-guard`, `ospf-guard`, `coverage` |

## Access and Settings

In Settings, use Access tiers to grant scopes and restrict which tables a tier can read. Assign a tier to a local user in Users. Review [Device config](#device-config) before granting `rsim.twin.config`. It exposes raw configuration, including secrets. The `rsim.twin.sources` scope gives access to masked source lines.

Open rsim at the URL that users visit to sign in. In Settings, configure the provider under SSO providers. For OIDC, select Copy callback URL and register it as the redirect URI at the identity provider. For SAML, select Copy metadata URL and use it to register the service provider.

In Group mappings, associate the provider’s groups with access tiers. Matching groups grant their tiers together. A user without a matching group is denied access.

To [create or revoke a personal API token](/RSIM/rsim/authentication/#create-an-api-token), open My API tokens from the account menu. Each token grants only its assigned scopes. Disabling a user invalidates the user's sessions and tokens.

In GitHub, choose the repository, branch and folders for scenarios and suites. Select Pull request sync to include scenarios from open pull requests. Save the source and select Sync. Check the last sync and any errors. The [REST API guide](/RSIM/rsim/rest-api/#github-sources) covers polling, webhooks and read-only scenarios.

## Snapshot retention

Open Inventory and select Collection and retention. The Snapshot retention card shows how many days the collector keeps. Users with `rsim.inventory.write` can set [the retention period](/RSIM/rsim/snapshot-management/#snapshot-retention) and select Save or press Enter. Cancel or Escape restores the saved value.

## Device config

Select View config in the device panel or Browse config in the layer editor. The dialog shows one section with the original line numbers. Access tiers in Settings control what each user can read.

- `rsim.twin.sources` alone shows masked lines referenced by the device’s forwarding functions, up to 3,200 lines per section. A horizontal rule marks a gap.
- `rsim.twin.config` exposes full sections, including secrets in clear text. This includes `config` for NX-OS, IOS-XE, IOS-XR and VyOS, and collected sections for UniFi, VeloCloud, Equinix and Proxmox VE.

Search matches text and line numbers. Use Enter, Previous match or Next match to navigate. Set Lines to show only matches. Select a line to toggle it, hold Shift to select a range or choose Select shown.

| Action | Result in the layer editor |
|---|---|
| Use in snippet | Start a Config snippet with the selected lines. |
| Use in stanza patch | Start a Patch stanza edit with the selected lines. |
| Use full section | Start a Replace section edit with the entire section and its hash. |

When only matches are visible and no lines are selected, the first two actions use all visible matches. The Use full section button appears only when the complete section is available.

## Map colours

Open Preferences and choose Map colours. The browser saves changes separately for `light`, `dark`, `darcula` and `mono`. Reset restores one colour. Reset to default restores every colour in the active scheme. The blue and orange palette uses the alternate colours for delivery and drop.

<details>
<summary>Default map colours</summary>

| Group | Colour | Default |
|---|---|---|
| Lines | Physical link | `control` |
| Lines | Link to a card outside the twin | `control` |
| Lines | Overlay tunnel | `tunnel` |
| Lines | Underlay up | `deliver` |
| Lines | Underlay down | `drop` |
| Lines | Underlay unknown | `ink-muted` |
| Lines | Lines below | `rule` |
| Lines | Selected lines | `action-ink` |
| Lines | Query path | `forward` |
| Lines | What-If link down | `parameter` |
| Cards | Card border | `control` |
| Cards | Card fill | `surface` |
| Cards | Card name | `ink` |
| Cards | Card second line | `ink-muted` |
| Cards | Card under the pointer | `selected` |
| Cards | Quiet card border | `rule` |
| Cards | Quiet card text | `ink-muted` |
| Cards | Card outside the twin | `ink-muted` |
| Cards | Hatch | `ink-muted` |
| Cards | Card of the query path | `forward` |
| Cards | End of a delivered path | `deliver` |
| Cards | End of a dropped path | `drop` |
| Cards | End of a path that exits | `ink` |
| Cards | End of a path of an unknown outcome | `ink-muted` |
| Cards | What-If edited device | `parameter` |
| Cards | What-If device down | `drop` |
| Cards | Selection ring | `action-ink` |
| Cards | Focus ring | `action-ink` |
| Labels | Label text | `ink` |
| Labels | Label fill | `surface` |
| Labels | Label border | `control` |
| Labels | Count label fill | `raise` |
| Labels | Link speed text | `ink-muted` |
| Labels | Link speed border | `rule` |
| Labels | State tag | `drop` |
| Labels | What-If down tag | `parameter` |
| Map | Map ground | `surface` |
| Map | Band fill | `raise` |
| Map | Band border | `rule` |
| Map | Band label | `ink-muted` |

The token `tunnel` has these values.

| Scheme | `tunnel` |
|---|---|
| `light` | `#A6246E` |
| `dark` | `#F28BC8` |
| `darcula` | `#F0A0CF` |
| `mono` | `#111111` |

</details>

## Build and start

For a local build, follow [installation](/RSIM/rsim/installation/#add-a-local-browser-ui). The API serves the UI at `/`. A build without the UI shows the build commands there. The version under the wordmark comes from the workspace version.

For containers or Helm, follow [deployment](/RSIM/rsim/deployment/). With a PostgreSQL inventory, the first visitor creates the first admin. Complete setup before granting access to other users.

## Development commands

| Task | Command |
|---|---|
| UI tests | `npm --prefix ui test` |
| UI types from the OpenAPI document | `npm --prefix ui run api` |
| Check that UI types match `openapi.json` | `npm --prefix ui run api:check` |
| UI with reload on change | `npm --prefix ui run dev` on port 5173, with `cargo run --locked -p rsim-api -- --allow-origin http://localhost:5173` |
