---
title: Browser UI
description: The TypeScript, Preact and Vite browser interface embedded in rsim-api.
---

The `rsim-api` binary serves the browser UI at `/`. For a container or Helm installation, follow [Deployment](/RSIM/rsim/deployment/).

## Build and start

To build the UI from source, use Node 24 and a store with at least one snapshot. Give the API read access to the store and both [snapshot keys](/RSIM/rsim/deployment/#snapshot-keys).

1. Build the UI with `npm --prefix ui ci` and `npm --prefix ui run build`.
2. Start the server with `cargo run --locked -p rsim-api -- --listen 127.0.0.1:8787 --store "$HOME/rsim-data"`. Substitute the path of the populated data folder.
3. Open `http://127.0.0.1:8787/`, fill the source and destination fields on the twin `store` and run the query.

Without an inventory database the API listens only on loopback and has no sign-in. For sign-in, device management and retention settings, start the API with a [PostgreSQL inventory](/RSIM/rsim/collection/#postgresql-inventory). The first visitor creates the first admin. Complete setup before granting access to other users.

A build of `rsim-api` without a built UI serves a page that gives the build commands. The top bar shows the rsim version under the wordmark. The UI build uses the workspace version with the same `v` prefix as the GitHub release tag.

The top bar also holds the snapshot control, the 6 views, the Preferences menu (theme, colours, row height and "Map colours") and the account menu ("My API tokens" and "Sign out"). An admin also has the view Settings.

## Snapshot control

The browser provides access to the current and previous snapshots.

In Live mode the URL has no parameter `twin`. The page shows the newest built snapshot of the store and follows each new snapshot. In Pinned mode the URL has `twin=snapshot-YYYY-MM-DD-HHMMSS`, and the page stays on that snapshot.

A live refresh keeps the open trace on its original snapshot. Select "Run on latest" to repeat the submitted query on the newer snapshot. "Show in topology" opens the snapshot of the answer.

The control shows the UTC time of the snapshot and one state.

| State | Meaning |
|---|---|
| `live` | Live mode on the newest built snapshot |
| `updating` | Live mode while the server builds a newer snapshot |
| `pinned` | Pinned mode on the newest built snapshot |
| `older` | Pinned mode on a snapshot before the newest built snapshot |
| `build failed` | Live mode, and the newest snapshot of the store does not build |
| `HEAD not read` | Live mode, and the server cannot read the `HEAD` of the store |

Use the snapshot menu to switch modes or select a snapshot. The menu shows how many devices changed or disappeared, which snapshot is building and why a reload failed. When the server drops a pinned snapshot, the page goes to Live mode.

The page reads the state of the store each 30 s, and each 2 s while a snapshot builds and for 60 s after "Collect now". A hidden browser tab reads no state, and reads it at once when it becomes visible.

When the server drops the base of an open What-If draft, the bar shows "needs rebase". Topology shows the selected snapshot without layers. The draft keeps its edits. "Open What-If" opens the draft, where "Rebase" applies its layers to the newest built snapshot.

## Views

| View | Content |
|---|---|
| Trace | Inline query inputs with required source and destination, automatic path or set mode, outcome summary with "Show in topology", paths, parts or forwarding groups, trace ladder and step panel with masked source lines and RIB guard status. |
| Topology | Scope map of a site, a query with its neighbours, a device with its neighbours or the full twin up to 300 devices, tier bands, the layers physical, overlay (VXLAN, WireGuard, VCMP) and underlay (BGP, OSPF), Proxmox VE guest cards, device panel and GraphML, Mermaid or D2 export. |
| [What-If](/RSIM/rsim/what-if/) | Scenario list by origin with the drafts of the user, layers with toggles, previews and the layer editor, guardrail suite selection, JSON import and export, clone, revert and promotion of a draft, and the modes Impact, Blast radius and N-1 Sweep with a detail panel of each change. |
| Tables | The 19 tables of the twin (`devices`, `functions`, `endpoints`, `attachments`, `edge-interfaces`, `fib`, `rib-guard`, `ospf-guard`, `coverage`, `neighbours`, `fabric-connections`, `guests`, `bgp-sessions`, `sdwan-paths`, `interfaces`, `routes`, `mac`, `arp` and `links`), with search, table forms, column filters, sort, hidden columns, CSV or Parquet export and row panel with source lines. |
| Coverage | The handled, known-irrelevant and unhandled lines of each device and the unhandled config paths of a selected device. |
| Inventory | Devices, Credentials, Routes with [SSH jump hosts](/RSIM/rsim/remote-collection/), Collection and retention, external LLDP and CDP neighbours, and manual "Collect now" triggers. |
| Settings | The tabs Users, Access tiers, Group mappings, SSO providers, API tokens, GitHub (the GitHub sources with "Sync"), Settings and Events. |

## Access and Settings

In Settings, use Access tiers to grant scopes and restrict which tables a tier can read. Assign a tier to a local user in Users. Review [Device config](#device-config) before granting `rsim.twin.config`. It exposes raw configuration, including secrets. The `rsim.twin.sources` scope gives access to masked source lines.

Open rsim at the URL that users visit to sign in. In Settings, configure the provider under SSO providers. For OIDC, select Copy callback URL and register it as the redirect URI at the identity provider. For SAML, select Copy metadata URL and use it to register the service provider.

In Group mappings, associate the provider’s groups with access tiers. Matching groups grant their tiers together. A user without a matching group is denied access.

Users with permission to manage their own tokens can open My API tokens from the account menu. Each token grants only its assigned scopes. Disabling a user invalidates the user's sessions and tokens.

In GitHub, choose the repository, branch and folders for scenarios and suites. Select Pull request sync to include scenarios from open pull requests. Save the source and select Sync. Check the last sync and any errors. The [REST API guide](/RSIM/rsim/rest-api/#github-sources) covers polling, webhooks and read-only scenarios.

## Snapshot retention

Open Inventory and select Collection and retention. The Snapshot retention card shows how many days the collector keeps. Users with `rsim.inventory.write` can set [the retention period](/RSIM/rsim/snapshot-management/#snapshot-retention) and select Save or press Enter. Cancel or Escape restores the saved value.

## Query defaults

Trace, Blast radius and N-1 sweep use [connection defaults](/RSIM/rsim/cli/). Under Packet assumptions, New connection applies defaults to omitted fields. In Trace, expand Applied defaults to inspect them. Select All packet combinations for unrestricted fields. Explicit values apply in both modes.

## Query timing

The round trip in milliseconds measures how long the browser waited for the query. The server reports engine time or a cache hit when available. The step panel shows [simulated network delay](/RSIM/rsim/cli/#simulated-delay) in nanoseconds. “At least 0 ns” means that rsim lacks enough data to calculate the delay.

## Set traces

The headline reports the engine's outcome for the query. Select Packet sets to see the engine summary, filter by outcome and inspect the original packets. A partial path listing may cover only some of those packets.

The table groups listed forward paths by decision. For example, a router can accept UDP and TCP traffic to port 53 on its own address and deny that traffic to the rest of the subnet. The two rows show the address and the subnet with that address excluded. Each row counts paths. The same addresses can follow several paths.

Select a row to see its first path in the ladder. Use Forward path to find another path by number, device or source IP. Selected coverage shows the original packets for the row. Path details shows those for the selected path. Long IPv4 lists show a count of distinct addresses. Expand the original packets in the side panel to read the exact prefixes.

The reply summary applies to the selected forward path. Select it to see the reply packet sets. In reply or both, use Reply path to choose among several replies.

A set query can show one exit in the outcome summary and separate forwarding groups for direct and WireGuard traffic. A firewall can permit a packet even when the router lacks a neighbour entry for the next hop. The delivery outcome then remains unknown. A client with unresolved placement can stop at ingress before any policy runs. Expand Reasons by path in the packet sets panel to see the evidence for the listed paths in that direction.

## TCP traces

Trace uses `syn` for a new TCP connection, including queries with a prefix such as `192.0.2.0/24`. Enter `syn+ack` for both flags on one packet or select `any` to include all combinations. A stateful firewall can drop combinations that are invalid for a first packet.

Results show flag names. Optional flags can be present or absent in any combination.

The step panel shows which packets matched a branch under Matched packets. The Rewrite column shows changes to packet headers.

## Topology layers

The site filter matches device names in the selected snapshot against the site assignments in Inventory. An inventory edit can change the devices shown for a site even when the snapshot is pinned.

| Layer | Lines | Line colour |
|---|---|---|
| physical | The links between the devices, with the port names and the link speed | "Physical link". A link to a card outside the twin has a dash and the colour "Link to a card outside the twin". |
| overlay | The VXLAN, WireGuard and VCMP tunnels over the physical links | "Overlay tunnel". The physical links are below the tunnels in the colour "Lines below". |
| underlay | The BGP sessions of the default VRF and the OSPF adjacencies, one line for each device pair | "Underlay up", "Underlay down" or "Underlay unknown". A physical link with no underlay line has the colour "Lines below". |

The control Layer shows underlay when the scope has a BGP session or an OSPF adjacency between 2 of its devices. In the layer underlay, the cards stay at the places of the layer physical. The map keeps its zoom and its pan when the layer changes between physical and underlay.

The underlay line of 2 devices with a physical link is on the points of that link. The underlay line of 2 devices with no physical link has a route of its own.

The checkboxes "Port names" and "Link speed" show in the layer physical.

Focus path fits the selected route. Fit the map restores the wider view. Overlay keeps the traced physical links visible beneath the tunnels. A dashed exit marks the edge of the model. The trace cannot verify delivery beyond it.

In the layers overlay and underlay, a card with no line of the layer is a quiet card. It has the colours "Quiet card border" and "Quiet card text". A card of a path of the query is not quiet.

The lines of the selected card and of the card under the pointer have the colour "Selected lines" in the layers physical and overlay. In the layer underlay, these lines keep the colour of their state and are 2px wide. Each of these lines has a label at its middle.

| Layer | Label | Example |
|---|---|---|
| physical | The number of links, for more than 1 link | `2` |
| overlay | The number of tunnels | `2 tunnels` |
| underlay | Each protocol with the number of its sessions or adjacencies | `BGP 2, OSPF 1` |

With both protocols in the scope, the checkboxes BGP and OSPF select the protocols of the lines. With BGP and more than one address family, the field Family keeps the sessions of one family.

A BGP session is up in the state `up`. An OSPF adjacency is up when each side has a `FULL` state, or when both sides are `2WAY/DROTHER` on a broadcast segment.

| State of a line | Condition | Look |
|---|---|---|
| up | Each session and adjacency is up | A solid line of 1px in the colour "Underlay up" |
| down | A session or an adjacency is down | A solid line of 2px in the colour "Underlay down", and a tag with the state words in the colour "State tag" |
| unknown | No session or adjacency is down, and one has an unknown state | A line with a dash in the colour "Underlay unknown", and the hatch mark "not known" |

The device panel of the layer underlay has the list Sessions: the peer, the protocol with the address families, the local and the remote address or OSPF interface, and the state.

## Map colours

The button "Map colours" of the Preferences menu opens the dialog of the map colours of the scheme in use. The schemes are `light`, `dark`, `darcula` and `mono`. Each scheme has a default for each of the 40 colours, which is the value of a colour token of the scheme. A changed colour applies to its scheme, and the browser keeps it with the theme. The button "Reset" of a changed colour sets it to its default. The button "Reset to default" sets each colour of the scheme to its default.

With the colours "blue and orange", the defaults of the token `deliver` and of the token `drop` are the second colours of the scheme.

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

## Device config

The button "View config" of the device panel and the button "Browse config" of the layer editor open the config dialog of the device. The dialog shows the lines of one section with their line numbers in the file. The device panel has "View config" with the scope `rsim.twin.sources` or `rsim.twin.config`.

With the scope `rsim.twin.config`, the dialog shows each line of a config section of the device, with the secrets in clear. The config sections are the section `config` of an NX-OS, IOS-XE, IOS-XR or VyOS device, and the sections that the twin reads of a UniFi site, a VeloCloud enterprise, an Equinix account and a Proxmox VE cluster. An administrator sets the scope for an access tier in the tab Access tiers of the view Settings.

With no scope `rsim.twin.config`, the dialog shows the masked lines of the source spans of the functions of the device, at most 3,200 lines of a section. A rule above a line marks lines of the file that the dialog does not hold.

The search field marks each match in the text and in the line numbers. Enter, "Previous match" and "Next match" step over the matching lines. The control Lines shows all lines or only the matching lines.

A click picks a line or removes its pick. A click with Shift picks the lines from the last picked line. "Select shown" picks each shown line.

| Button | Layer editor |
|---|---|
| "Use in snippet" | The edit kind Config snippet with the picked lines |
| "Use in stanza patch" | The edit kind Patch stanza with the picked lines |
| "Use full section" | The edit kind Replace section with each line of the section, as the dialog shows it, and the hash of the section |

With no picked line, the first 2 buttons take the shown lines when the dialog shows only the matching lines. The dialog has "Use full section" when it shows each line of the section.

## Development commands

| Task | Command |
|---|---|
| UI tests | `npm --prefix ui test` |
| UI types from the OpenAPI document | `npm --prefix ui run api` |
| Check that UI types match `openapi.json` | `npm --prefix ui run api:check` |
| UI with reload on change | `npm --prefix ui run dev` on port 5173, with `cargo run --locked -p rsim-api -- --allow-origin http://localhost:5173` |
