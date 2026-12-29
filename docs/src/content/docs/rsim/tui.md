---
title: Terminal client
description: The terminal UI client rsim-tui for rsim-api.
---

`rsim-tui` is the terminal client of [`rsim-api`](/RSIM/rsim/rest-api/). It reads `RSIM_URL`, `RSIM_TOKEN` and the optional `RSIM_CA_FILE` from an env file or from the environment.

```sh
cargo run -p rsim-tui -- --env-file <env file>
```

By default, the terminal client reads `.env` in the current directory if it exists. An explicit `--env-file` must exist. Process environment variables override file values. On Unix, the client refuses a file readable by the group or other users. Mode `0600` works.

The Trace form uses [connection defaults](/RSIM/rsim/cli/#query-flags-and-semantics). Select `all` under Unstated fields or pass `--unstated all` to `path` or `set` to vary unspecified fields. A path still assumes an unfragmented packet unless given another fragment state. A set can include first and later fragments.

An `exit` marks the handoff interface. Open the exit step to see the delivery boundary. Delivery beyond that interface is unverified.

For a local server with no sign-in, set `RSIM_URL` directly:

```sh
RSIM_URL=http://127.0.0.1:8787 cargo run -p rsim-tui
```

`--twin <id>` selects the starting twin, `--motion on|off` controls animations, and `--scheme light|dark|darcula|mono` selects the colour scheme.

If the server returns 410 `snapshot_replaced`, the client refreshes the twin list. Check the selected snapshot and its predecessor before repeating a comparison.

## Tabs

| Tab | Content |
|---|---|
| Trace | Query form with address completion and recent queries, outcome bars, paths, parts or forwarding groups, hop ladder with packet panel and step panel, and step-by-step packet replay. |
| Topology | Braille map of a scope or a query with neighbours, link-down overlays, device panel, minimap and packet replay. |
| Tables | Table sidebar, table forms, row panel, CSV or Parquet export and full-twin search with `/`. |
| Claims | Claim catalog, claim results with evidence rows and row panel with source lines. |
| Changes | Row, query and claim differences against the previous snapshot. |

When a set query lists Forwarding groups, select a group and press Enter to open Group paths. Select a path and press Enter to inspect its hops. Press Esc to return to the paths and Esc again to return to the group list.

The command palette accepts the [`rsim` CLI commands](/RSIM/rsim/cli/#commands) without the twin argument, including `down <device>:<interface>` and `up <device>:<interface>` to test link-down scenarios.
