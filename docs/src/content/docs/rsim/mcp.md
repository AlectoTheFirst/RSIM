---
title: MCP server
description: Model Context Protocol stdio server and available tools in rsim-mcp.
---

`rsim-mcp` is a Model Context Protocol server on stdio. It supports the protocol revisions `2026-07-28` and `2025-11-25`. Without `--scenarios <folder>`, it writes no files.

## Setup

Give the server read access to the [snapshot keys](/RSIM/rsim/deployment/#snapshot-keys) for its store.

1. Build the server with `cargo build --release --locked -p rsim-mcp`.
2. Add `target/release/rsim-mcp` to the MCP client as a stdio server. Add `--store <data folder>` for the topology `store`, `--scenarios <folder>` for named scenarios, and `--suites <folder>` for guardrail suites.

## Snapshot freshness

A store query keeps using the last successful twin while a newer snapshot builds or after a reload fails. The first request waits for the initial build. If that build fails, there is no twin to answer from and the request returns an error.

Read `_meta["rsim/freshness"]` on a successful store query. The `served` field identifies the snapshot behind the answer, including a scenario's pinned base. Compare it with `newest`, the latest snapshot the server observed. The `loading` field names a snapshot being built. A `reload_error` reports `build_failed` with the failed snapshot or `head_unavailable` with a null snapshot. The `failed_devices` count covers devices with a failed, partial or unread section in the served snapshot.

When the snapshots differ, a build is in progress, a reload failed or the count is nonzero, the same object appears in `structuredContent.freshness` and the JSON text. Use `list_devices` to identify [failed reads](/RSIM/rsim/collection/#failed-reads). An unrelated failure leaves the path verdict unchanged.

Errors and scenario management operations carry no snapshot freshness. A successful query on a named scenario reports the snapshot behind that answer.

## Tools

Use `tools/list` to check which tools the server offers. The stdio server exposes suite tools with `--suites` and named scenario tools with `--scenarios`. Both listing calls take an empty arguments object (`{}`).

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
| `list_suites` | `{}` | The guardrail suite catalog |
| `run_suite` | `topology`, `suite` and optional `down` or `scenario` | The suite verdict and assertion results |
| `impact_report` | `topology`, optional `suites`, `limit` and `down` or `scenario` | Confirmed changes, uncertain changes by cause and unchanged items |
| `blast_radius`, `sweep` | `topology`, set query fields, optional `limit` and `down` or `scenario` (`sweep` also takes `devices`, `links`, `unit`, `depth`, `preview` and `members`) | Changed packet sets and paths for a scenario or across selected failures |
| `list_scenarios` | `{}` | The named scenarios |
| `get_scenario`, `create_scenario`, `clone_scenario`, `rebase_scenario`, `revert_scenario`, `add_layer`, `change_layer`, `delete_layer` | Scenario name, revision or layer edits (requires `--scenarios <folder>`) | Read and manage named scenarios in the scenario folder |

For path and set queries, MCP defaults to `summary`, which omits trace steps. Set `form` to `steps` for brief step lines or `full` for step-by-step packet details. The CLI defaults to `full` with `--format json`. Use the same `form` in MCP and `--form` in the CLI when comparing results.

In any form, `set_query` can include `answer.forwarding_groups` for exit paths with matching forwarding decisions. To inspect a step, call `explain_step` with the same query, `mode` set to `set`, a zero-based `branch` index from the group's `branches` and the `step` index.
