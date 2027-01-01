---
title: MCP server
description: Connect to rsim over stdio or HTTP, check snapshot freshness and select an MCP tool.
---

Use Model Context Protocol (MCP) over stdio when the client can start a local process with access to the snapshot files. Use HTTP to connect to a running server.

## Setup

### Local store

Build the server with `cargo build --release --locked -p rsim-mcp`. Register the binary as a stdio server in the client. The process needs read access to the data directory and both [snapshot key files](/RSIM/rsim/authentication/#open-an-existing-store).

This example uses the [VS Code configuration format](/RSIM/rsim/ai-agents/#local-store). Put `target/release` on the client’s search path or set `command` to the absolute path of the binary. Replace the three example paths. Omit the `env` block when the keys are in the default directory.

```json
{
  "servers": {
    "rsim": {
      "type": "stdio",
      "command": "rsim-mcp",
      "args": ["--store", "/srv/rsim-data"],
      "env": {
        "RSIM_STORE_ENVELOPE": "/srv/rsim-keys/envelope.cms",
        "RSIM_STORE_PRIVATE_KEY": "/srv/rsim-keys/private.key"
      }
    }
  }
}
```

The server exposes the store as `store`. Stdio supports protocol revisions `2026-07-28` and `2025-11-25`. Add `--suites <folder>` for guardrail suites. Adding `--scenarios <folder>` enables tools that write named scenarios. Without it, `rsim-mcp` writes no files.

### Shared instance

Use the [Streamable HTTP endpoint](/RSIM/rsim/rest-api/#streamable-http-mcp-and-snapshot-reload) with a client that supports revision `2026-07-28`. [Create a token](/RSIM/rsim/authentication/#create-an-api-token) with `rsim.mcp` and `rsim.twin.query` for the trace below. Add `rsim.twin.topology` for the map.

Replace the example host in this VS Code configuration. Enter the token alone at the password prompt. The client adds the `Bearer` prefix.

```json
{
  "servers": {
    "rsim": {
      "type": "http",
      "url": "https://rsim.example.com/mcp",
      "headers": { "Authorization": "Bearer ${input:rsim-token}" }
    }
  },
  "inputs": [
    {
      "type": "promptString",
      "id": "rsim-token",
      "description": "Read-only rsim API token",
      "password": true
    }
  ]
}
```

HTTP 403 on `/mcp` can indicate a missing `rsim.mcp` scope. If the connection succeeds but a tool is absent from `tools/list`, check the token’s scope for that tool.

## Trace a connection

Call `tools/list` to confirm that `path_query` is available. Pass this object as its arguments for the [bundled network](/RSIM/rsim/first-query/#on-the-command-line). The `topology` argument selects the configured store.

```json
{
  "topology": "store",
  "source.ip": "10.22.110.21",
  "source.port": 40000,
  "destination.ip": "10.11.10.11",
  "destination.port": 443,
  "network.transport": "tcp",
  "form": "summary"
}
```

Read `structuredContent.answer.summary` for the forward outcome and `structuredContent.answer.replies` for each return path. On the newest bundled snapshot, the first summary entry has this `result`.

```json
{
  "kind": "same",
  "verdict": {
    "kind": "deliver",
    "destination": {
      "endpoint": "fra-dc-leaf1/vlan10/02:5e:0a:0b:0a:0b",
      "device": null
    },
    "reason": null
  },
  "verdict_kind": "deliver"
}
```

All four forward branches deliver the request. Each has four possible return paths, all of which reach the sender. The reply with `forward_branch: 0` contains the return paths for the first branch in `answer.branches`. These appear as rows 1.1 through 1.4 in the [terminal trace](/RSIM/rsim/tui/#trace-a-connection).

To inspect the links around the destination switch, call `get_topology` with these arguments.

```json
{"topology":"store","around":"fra-dc-leaf1","hops":1,"layers":["physical"]}
```

The result includes the other leaf and both spine switches in the [physical map](/RSIM/rsim/browser-ui/#inspect-a-switch). Restricting the request to one hop keeps the result small on a large network.

## Snapshot freshness

A store query keeps using the last successful twin while a newer snapshot builds or after a reload fails. The first request waits for the initial build. If that build fails, there is no twin to answer from and the request returns an error.

Read `_meta["rsim/freshness"]` on each successful store query. Check the base and scenario on the same served snapshot.

| Field | Meaning |
|---|---|
| `served` | Snapshot behind this answer, including the pinned base of a scenario |
| `newest` | Latest snapshot observed by the server |
| `loading` | Snapshot under construction, if any |
| `reload_error` | `build_failed` with the failed snapshot or `head_unavailable` with a null snapshot |
| `failed_devices` | Number of devices with at least one failed, partial or unread section in the served snapshot |

The same object appears in `structuredContent.freshness` and the JSON text when the snapshots differ, a build is in progress, a reload failed or `failed_devices` is nonzero. Use `list_devices` to identify [failed reads](/RSIM/rsim/collection/#failed-reads). An unrelated failure leaves the path verdict unchanged.

Errors and scenario management operations carry no snapshot freshness. A successful query on a named scenario reports the snapshot behind that answer.

## Tools

Use `tools/list` to check the available tools and their input schemas. The `topology` field lists the available twin names in `enum`. The stdio server exposes suite tools with `--suites` and named scenario tools with `--scenarios`. The `readOnlyHint` annotation is false for tools that write scenario files.

For `get_topology`, pass `devices` and `layers` as arrays, for example `{"topology":"store","devices":["leaf1","leaf2"],"layers":["physical"]}`. If any device name is unknown, the whole filter fails with `invalid_filter`. An unsupported argument such as `device` returns `invalid_query`.

Path, set, blast radius and sweep requests use [connection defaults](/RSIM/rsim/cli/#connection-defaults). Set `"unstated": "all"` for unrestricted fields. Explicit constraints take precedence.

### Traces and devices

| Tool | Arguments | Result |
|---|---|---|
| `list_devices` | `topology` | The devices, functions, endpoints, attachment records and edge interfaces |
| `path_query` | `topology`, the query fields of `rsim path`, optional `form` and optional `down` or `scenario` | The path result in the requested form |
| `set_query` | `topology`, the set query fields, optional `form` and optional `down` or `scenario` | The results for each part of the set in the requested form |
| `explain_step` | The query fields, `branch`, `step`, optional `reply_of`, `mode` (`path` or `set`), `source_lines` and `down` or `scenario` | One trace step with optional masked source lines |

For a large path or packet set, send `"form": "full"` and `"compact": true`. The result has kind `compact_trace`. Read `result` and `trace` using the [trace dictionary](/RSIM/rsim/rest-api/) format. Keep the same snapshot and scenario revision for `explain_step`.

The scenario cache admits up to 16 concurrent lookups and four builds. Requests for the same revision share a build. A distinct build can wait up to five seconds for capacity. The cache keeps up to four completed models. The default 512 MiB model budget covers estimated retained weights, temporary change work and evicted models still in use. Set it in bytes with `--model-budget` on either server. Process memory also includes other allocations.

On a model budget refusal, `resource_limit` includes `error.capacity` with `phase`, `required_bytes`, `budget_bytes`, `held_bytes` and `retryable`. If retryable, let other builds or readers finish. Otherwise reduce the model or provision a larger budget. A sweep preview counts the selected combinations. Execution checks capacity separately.

### Tables, topology and claims

| Tool | Arguments | Result |
|---|---|---|
| `list_tables` | None | The catalog of the 19 tables, their columns and their verbs |
| `table_query` | `topology`, `table`, `verb`, optional filters, selection parameters and `down` or `scenario` | The table rows, summary, unique values, top values, LPM match or description |
| `search` | `topology`, `q` and optional `down` or `scenario` | The matching groups and rows across all tables of the twin |
| `list_claims` | None | The catalog of the 9 claims and their scopes |
| `run_claim` | `topology`, `claim`, optional scope (`devices` or query fields), `min` and `down` or `scenario` | The claim verdict and evidence rows |
| `get_topology` | `topology` and optional `devices`, `around`, `hops`, `level`, `layers`, `claims`, `protocol` and `family` | The topology graph of the scope |

### Query output

For path and set queries, MCP defaults to `summary`, which omits trace steps. Set `form` to `steps` for brief step lines or `full` for step-by-step packet details. The CLI defaults to `full` with `--format json`. Use the same `form` in MCP and `--form` in the CLI when comparing results.

In any form, `set_query` can include `answer.forwarding_groups` for exit paths with matching forwarding decisions. To inspect a step, call `explain_step` with the same query, `mode` set to `set`, a zero-based `branch` index from the group's `branches` and the `step` index.

### Suites and changes

| Tool | Arguments | Result |
|---|---|---|
| `list_suites` | `{}` | The guardrail suite catalog |
| `run_suite` | `topology`, `suite` and optional `down` or `scenario` | The suite verdict and assertion results |
| `impact_report` | `topology`, optional `suites`, `limit` and `down` or `scenario` | Confirmed changes, uncertain changes by cause and unchanged items |
| `blast_radius` | `topology`, set query fields, optional `limit` and `down` or `scenario` | Changes to packet sets and paths under one scenario |
| `sweep` | The blast radius arguments plus `devices`, `links`, `unit`, `depth`, `preview` and `members` | Results for the selected failures |

### Named scenarios

| Tool | Arguments | Result |
|---|---|---|
| `list_scenarios` | `{}` | The named scenarios |
| `get_scenario` | Scenario name | The saved scenario |
| `create_scenario`, `clone_scenario`, `rebase_scenario`, `revert_scenario`, `add_layer`, `change_layer`, `delete_layer` | Scenario name, revision or layer edits as specified by the tool | These operations write to the scenario folder. |

For `add_layer`, `change_layer` and `delete_layer`, send a unique
`idempotency_key` for each change. Set `receipt` to `true` for a small
`layer_receipt` with the scenario name and saved revision. The server
validates the change even when you request only a receipt.

If you lose the response and the scenario still has its original name,
retry with the same key and arguments, including the original ETag.
You can set `receipt` to `true` on this retry. For a recorded change the
server returns the original revision without rebuilding the model.
Use `get_scenario` with that revision to read it. Reusing the key for a
different change in the same scenario fails.

Renaming a scenario clears its keys. If someone may have renamed or
replaced it, check the history before sending another write. Also check
the history after losing a response to a write without a key. For an
unkeyed layer write over HTTP, the server checks that the full response
fits the size limit before saving.
