---
title: Browser UI
description: The TypeScript, Preact and Vite browser interface embedded in rsim-api.
---

`rsim-api` serves the browser UI at `/` from its binary. The UI is in `ui/` using TypeScript, Preact and Vite. Node 24 is required.

## Build and start

1. Build the UI with `npm --prefix ui ci` and `npm --prefix ui run build`.
2. Build and start the server with `cargo run -p rsim-api -- --listen 127.0.0.1:8787 --store <data folder>`.
3. Open `http://127.0.0.1:8787/`, fill the source and destination fields on the twin `store`, and run the query.

A build of `rsim-api` without a built UI serves a page that gives the build commands. The top bar holds the snapshot selector, "Load newest snapshot", the 6 views, the Preferences menu (theme, colours and row height) and the account menu ("My API tokens" and "Sign out"). An admin also has the view Settings.

## Views

| View | Content |
|---|---|
| Trace | Inline query inputs with required source and destination, automatic path or set mode, outcome summary with "Show in topology", path or part list, trace ladder and step panel with masked source lines and RIB guard status. |
| Topology | Scope map of a site, a query with its neighbours, a device with its neighbours or the full twin up to 300 devices, tier bands, physical and overlay (VXLAN, WireGuard, VCMP) layers, Proxmox VE guest cards, device panel and GraphML, Mermaid or D2 export. |
| What-If | Scenario list by origin with the drafts of the user, layers with toggles, previews and the layer editor, guardrail suite selection, JSON import and export, clone, revert and promotion of a draft, and the modes Impact, Blast radius and N-1 Sweep with a detail panel of each change. |
| Tables | The 19 tables of the twin (`devices`, `functions`, `endpoints`, `attachments`, `edge-interfaces`, `fib`, `rib-guard`, `ospf-guard`, `coverage`, `neighbours`, `fabric-connections`, `guests`, `bgp-sessions`, `sdwan-paths`, `interfaces`, `routes`, `mac`, `arp` and `links`), with search, table forms, column filters, sort, hidden columns, CSV or Parquet export and row panel with source lines. |
| Coverage | The handled, known-irrelevant and unhandled lines of each device and the unhandled config paths of a selected device. |
| Inventory | Devices, Credentials (including managed credentials), Routes with jump hosts, Collection settings, external LLDP and CDP neighbours, and manual "Collect now" triggers. |
| Settings | The tabs Users, Access tiers, Group mappings, SSO providers, API tokens, GitHub (the GitHub sources with "Sync"), Settings and Events. |

## Development commands

| Task | Command |
|---|---|
| UI tests | `npm --prefix ui test` |
| UI types from the OpenAPI document | `npm --prefix ui run api` |
| Check that UI types match `openapi.json` | `npm --prefix ui run api:check` |
| UI with reload on change | `npm --prefix ui run dev` on port 5173, with `cargo run -p rsim-api -- --allow-origin http://localhost:5173` |
