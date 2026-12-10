---
title: Browser UI
description: The TypeScript, Preact and Vite browser interface embedded in rsim-api.
---

`rsim-api` serves the browser UI at `/` from its binary. The UI is in `ui/` using TypeScript, Preact and Vite. Node 24 is required.

## Build and start

1. Build the UI with `npm --prefix ui ci` and `npm --prefix ui run build`.
2. Build and start the server with `cargo run -p rsim-api -- --listen 127.0.0.1:8787 --store <data folder>`.
3. Open `http://127.0.0.1:8787/`, fill the source and destination fields on the twin `store`, and run the query.

A build of `rsim-api` without a built UI serves a page that gives the build commands. The top bar holds the snapshot control, the 6 views, the Preferences menu (theme, colours and row height) and the account menu ("My API tokens" and "Sign out"). An admin also has the view Settings.

## Snapshot control

In Live mode the URL has no parameter `twin`. The page shows the newest built snapshot of the store and follows each new snapshot. In Pinned mode the URL has `twin=snapshot-YYYY-MM-DD-HHMMSS`, and the page stays on that snapshot.

The control shows the UTC time of the snapshot and one state.

| State | Meaning |
|---|---|
| `live` | Live mode on the newest built snapshot |
| `updating` | Live mode while the server builds a newer snapshot |
| `pinned` | Pinned mode on the newest built snapshot |
| `older` | Pinned mode on a snapshot before the newest built snapshot |
| `build failed` | Live mode, and the newest snapshot of the store does not build |
| `HEAD not read` | Live mode, and the server cannot read the `HEAD` of the store |

The menu of the control sets the mode, selects the newest built snapshot or the snapshot before it, and shows the number of changed and removed devices of the newest built snapshot, the snapshot that builds and the detail of a reload error. When the server drops a pinned snapshot, the page goes to Live mode.

The page reads the state of the store each 30 s, and each 2 s while a snapshot builds and for 60 s after "Collect now". A hidden browser tab reads no state, and reads it at once when it becomes visible.

## Views

| View | Content |
|---|---|
| Trace | Inline query inputs with required source and destination, automatic path or set mode, outcome summary with "Show in topology", path or part list, trace ladder and step panel with masked source lines and RIB guard status. |
| Topology | Scope map of a site, a query with its neighbours, a device with its neighbours or the full twin up to 300 devices, tier bands, the layers physical, overlay (VXLAN, WireGuard, VCMP) and underlay (BGP, OSPF), Proxmox VE guest cards, device panel and GraphML, Mermaid or D2 export. |
| What-If | Scenario list by origin with the drafts of the user, layers with toggles, previews and the layer editor, guardrail suite selection, JSON import and export, clone, revert and promotion of a draft, and the modes Impact, Blast radius and N-1 Sweep with a detail panel of each change. |
| Tables | The 19 tables of the twin (`devices`, `functions`, `endpoints`, `attachments`, `edge-interfaces`, `fib`, `rib-guard`, `ospf-guard`, `coverage`, `neighbours`, `fabric-connections`, `guests`, `bgp-sessions`, `sdwan-paths`, `interfaces`, `routes`, `mac`, `arp` and `links`), with search, table forms, column filters, sort, hidden columns, CSV or Parquet export and row panel with source lines. |
| Coverage | The handled, known-irrelevant and unhandled lines of each device and the unhandled config paths of a selected device. |
| Inventory | Devices, Credentials (including managed credentials), Routes with jump hosts, Collection settings, external LLDP and CDP neighbours, and manual "Collect now" triggers. |
| Settings | The tabs Users, Access tiers, Group mappings, SSO providers, API tokens, GitHub (the GitHub sources with "Sync"), Settings and Events. |

## Topology layers

| Layer | Lines |
|---|---|
| physical | The links between the devices, with the port names and the link speed |
| overlay | The VXLAN, WireGuard and VCMP tunnels over the physical links |
| underlay | The BGP sessions of the default VRF and the OSPF adjacencies over the physical links, one line for each device pair |

The control Layer shows underlay when the scope has a BGP session or an OSPF adjacency between 2 of its devices. In the layer underlay, the cards stay at the places of the layer physical. The map keeps its zoom and its pan when the layer changes between physical and underlay.

With both protocols in the scope, the checkboxes BGP and OSPF select the protocols of the lines. With BGP and more than one address family, the field Family keeps the sessions of one family.

A BGP session is up in the state `up`. An OSPF adjacency is up when each side has a `FULL` state. A line with a session or an adjacency that is down is in the colour `drop` and has a tag with the state words. A line with no session or adjacency that is down, and with one of an unknown state, has the hatch mark "not known".

The device panel of the layer underlay has the list Sessions: the peer, the protocol with the address families, the local and the remote address or OSPF interface, and the state.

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
| UI with reload on change | `npm --prefix ui run dev` on port 5173, with `cargo run -p rsim-api -- --allow-origin http://localhost:5173` |
