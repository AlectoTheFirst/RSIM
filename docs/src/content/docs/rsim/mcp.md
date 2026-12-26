---
title: MCP server
description: Model Context Protocol stdio server and available tools in rsim-mcp.
---

Run `rsim-mcp --profile /run/rsim/client/profile.json` as a stdio process. Use a separate [connection profile](/RSIM/rsim/cli/#connection-profile) for each integration identity. The process forwards bounded JSON-RPC requests to the authenticated HTTPS service at `/mcp`. Keep tool arguments and replies out of the host’s logs.

The adapter accepts protocol revisions `2026-07-28` and `2025-11-25`. Start with initialization and list the available tools. The server checks access on each call. If the account, policy or installation changes, close the adapter and reconnect. Do not retry a write after losing its reply.

## Snapshot freshness

Check the served snapshot and the latest observation before relying on an answer. A named scenario uses its approved base. An unavailable authority, primary or key grant prevents protected output. A failed or partial collection can affect a particular answer. Inspect [failed reads](/RSIM/rsim/collection/#failed-reads) before interpreting an unknown outcome.

## Tools

For `get_topology`, pass `devices` and `layers` as arrays, for example `{"topology":"store","devices":["leaf1","leaf2"],"layers":["physical"]}`. If any device name is unknown, the whole filter fails with `invalid_filter`. An unsupported argument such as `device` returns `invalid_query`.

Path, set, blast radius and sweep requests use [connection defaults](/RSIM/rsim/cli/). Set `"unstated": "all"` for unrestricted fields. Explicit constraints take precedence.

| Tool | Arguments | Result |
|---|---|---|
| `list_devices` | `topology` | The devices, functions, endpoints, attachment records and edge interfaces |
| `path_query` | `topology`, the query fields of `rsim path`, optional `form` and optional `down` or `scenario` | The path result in the requested form |
| `set_query` | `topology`, the set query fields, optional `form` and optional `down` or `scenario` | The results for each part of the set in the requested form |
| `explain_step` | The query fields, `branch`, `step`, optional `reply_of`, `mode` (`path` or `set`), `source_lines` and `down` or `scenario` | One trace step with optional masked source lines |
| `list_tables` | None | The catalog of the 19 tables, their columns and their verbs |
| `table_query` | `topology`, `table`, `verb`, optional filters, selection parameters and `down` or `scenario` | The table rows, summary, unique values, top values, LPM match or description |
| `search` | `topology`, `q` and optional `down` or `scenario` | The matching groups and rows across all tables of the twin |
| `list_claims` | None | The catalog of the 9 claims and their scopes |
| `run_claim` | `topology`, `claim`, optional scope (`devices` or query fields), `min` and `down` or `scenario` | The claim verdict and evidence rows |
| `get_topology` | `topology` and optional `devices`, `around`, `hops`, `level`, `layers`, `claims`, `protocol` and `family` | The topology graph of the scope |
| `list_suites`, `run_suite` | `topology`, `suite` and optional `down` or `scenario` | The guardrail suite catalog or suite verdict and assertion results |
| `impact_report` | `topology`, optional `suites`, `limit` and `down` or `scenario` | Confirmed changes, uncertain changes by cause and unchanged items |
| `blast_radius`, `sweep` | `topology`, set query fields, optional `limit` and `down` or `scenario` (`sweep` also takes `devices`, `links`, `unit`, `depth`, `preview` and `members`) | Changed packet sets and paths for a scenario or across selected failures |
| `list_scenarios`, `get_scenario`, `create_scenario`, `clone_scenario`, `rebase_scenario`, `revert_scenario`, `add_layer`, `change_layer`, `delete_layer` | Scenario name, revision or layer edits | Read and manage named scenarios in the authenticated workspace |

For path and set queries, MCP defaults to `summary`, which omits trace steps. Set `form` to `steps` for brief step lines or `full` for step-by-step packet details. The CLI defaults to `full` with `--format json`. Use the same `form` in MCP and `--form` in the CLI when comparing results.

In any form, `set_query` can include `answer.forwarding_groups` for exit paths with matching forwarding decisions. To inspect a step, call `explain_step` with the same query, `mode` set to `set`, a zero-based `branch` index from the group's `branches` and the `step` index.
