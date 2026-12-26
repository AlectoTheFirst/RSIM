---
title: Terminal client
description: The terminal UI client rsim-tui for rsim-api.
---

Run `rsim-tui --profile /run/rsim/client/profile.json` with the same [connection profile](/RSIM/rsim/cli/#connection-profile) as the CLI. Use `--motion on` or `--motion off` for animation and `--scheme light`, `dark`, `darcula` or `mono` for colours.

The terminal client uses the authenticated API. Restart it with a current profile after a change of identity. Private transfers expire. Keep terminal recordings and any retained output under the same access restrictions as the query.

The Trace form uses connection defaults. An exit marks the handoff interface. Open the exit step to see the delivery boundary. Delivery beyond that interface is unverified.

## Tabs

| Tab | Content |
|---|---|
| Trace | Query form with address completion and recent queries, outcome bars, paths, parts or forwarding groups, hop ladder with packet panel and step panel, and step-by-step packet replay. |
| Topology | Braille map of a scope or a query with neighbours, link-down overlays, device panel, minimap and packet replay. |
| Tables | Table sidebar, table forms, row panel, CSV or Parquet export and full-twin search with `/`. |
| Claims | Claim catalog, claim results with evidence rows and row panel with source lines. |
| Changes | Row, query and claim differences against the previous snapshot. |

When a set query lists Forwarding groups, select a group and press Enter to open Group paths. Select a path and press Enter to inspect its hops. Press Esc to return to the paths and Esc again to return to the group list.

The command palette accepts the `rsim` CLI commands without the twin argument, including `down <device>:<interface>` and `up <device>:<interface>` to test link-down scenarios.
