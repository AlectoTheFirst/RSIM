---
title: REST API
description: HTTP resources, Streamable HTTP MCP transport, snapshot reloads and authentication in rsim-api.
---

`rsim-api` serves the twins, tables, search, topology, queries, claims, differences, named scenarios, drafts, GitHub sources, guardrail suites, impact reports, blast radius and link-failure sweeps as REST resources. The contract is the OpenAPI 3.1 document in `crates/rsim-api/openapi.json`, rendered in the [REST API reference](/RSIM/rsim/api-reference/).

Give the server read access to the [snapshot keys](/RSIM/rsim/deployment/#snapshot-keys) for its store.

```sh
cargo run --locked -p rsim-api -- --listen 127.0.0.1:8787 --store "$HOME/rsim-data"
```

## Resources

For a topology view, use singular query keys and comma-separated lists, as in `GET /v1/twins/store/topology?device=leaf1,leaf2&layer=physical`. If any device name is unknown, the request returns HTTP 422 with `invalid_filter`. An unsupported query key such as `devices` returns HTTP 422 with `invalid_query`. The [MCP tool](/RSIM/rsim/mcp/#tools) uses plural array arguments.

Repeat `around` to see several neighbourhoods together. For example, `?around=leaf1&around=leaf2&hops=1` selects both leaves and every device within one physical hop of either. The graph includes links between the two neighbourhoods. A `device` filter further restricts the result.

Path, set, blast radius and sweep requests use [connection defaults](/RSIM/rsim/cli/). Set `"unstated": "all"` for unrestricted fields. Explicit constraints take precedence.

Query URLs include the canonical query up to 1,024 bytes. For longer queries the URL contains a hash. With `--inventory`, the server stores the query arguments in PostgreSQL before returning the URL. The URL survives a restart with the same database while the twin remains available. A standalone server keeps long queries in memory until restart.

The server keeps up to 64 MiB of long query text. It removes the oldest entries first. Submitting the same query again does not refresh its position. An expired identifier returns HTTP 404 (`no_such_query`). Resubmit the request body to restore the URL.

The `devices` table lists affected section names in `failed_sections`. A fresh section can still be unreadable. The device has partial coverage and its collection record in `list_devices` identifies such sections as `unread`. These records omit collector and parser messages. For a rule with missing members, inspect the trace step's `reason.code`, `reason.detail` and `provenance`. A missing group can leave `match_unknown` on only the packets that reach it. An unsupported match option gives `unhandled_stanza` and the detail identifies both causes if they coincide.

| Resource | Request |
|---|---|
| The twin list and reload status | `GET /v1/twins` |
| The table catalog | `GET /v1/tables` |
| The rows of a table | `GET /v1/twins/store/tables/fib/rows?device=<device>&vrf=<vrf>` |
| A route lookup | `GET /v1/twins/store/tables/fib/lpm?device=<device>&address=<address>` |
| A table export | `GET /v1/twins/store/tables/<table>/export?format=csv\|parquet` |
| A table difference | `GET /v1/twins/store/tables/<table>/diff?against=<twin>` |
| A search across all tables | `GET /v1/twins/store/search?q=<text>` |
| The topology graph | `GET /v1/twins/store/topology` |
| A query | `POST /v1/twins/store/queries` with a JSON object. The 303 response gives the query URL in `Location`. |
| The answer | `GET` the query resource, with `?form=summary`, `steps` or `full` |
| A query difference | `GET <query resource>/diff?against=<twin>` |
| The claim catalog | `GET /v1/claims` |
| A claim on the twin or on a query | `GET /v1/twins/store/claims/<claim>` or `GET <query resource>/claims/no-unknown` |
| A claim difference | `GET /v1/twins/store/claims/<claim>/diff?against=<twin>` |
| Named scenarios and layers | `GET /v1/scenarios`, `POST /v1/scenarios`, `GET /v1/scenarios/<name>`, `POST /v1/scenarios/<name>/layers`, plus `PATCH` (the base, the description, the suites and the name), `DELETE`, `clone` and `revert` |
| The export and the import of a scenario | `GET /v1/scenarios/<name>/export?format=spec\|file` and `POST /v1/scenarios/import` |
| Drafts | `GET /v1/drafts`, `POST /v1/drafts`, `GET /v1/drafts/<draft>`, `POST /v1/drafts/<draft>/layers`, plus `PATCH`, `DELETE`, `revert`, `export` and `POST /v1/drafts/<draft>/promote` |
| GitHub sources | `GET /v1/github-sources`, `PUT` and `DELETE /v1/github-sources/<slug>`, and `POST /v1/github-sources/<slug>/sync` (with `--inventory`) |
| The GitHub webhook of a source | `POST /v1/webhooks/github/<slug>` with the header `X-Hub-Signature-256` |
| Guardrail suites | `GET /v1/suites`, `PUT` and `DELETE /v1/suites/<suite>` (with `--inventory` and no `--suites`), and `GET /v1/twins/store/suites/<suite>` |
| An impact report | `GET /v1/twins/<twin>/impact` (optional `against`, `suite`, `limit` and `down`) |
| A blast radius or link-failure sweep | `POST /v1/twins/<twin>/blast-radius` and `POST /v1/twins/<twin>/sweep` |
| Masked source lines of a span | `GET /v1/twins/store/sources?file=<file>&lines=a-b` |
| Stored configuration, including secrets (`rsim.twin.config`) | `GET /v1/twins/store/config?device=r1&section=config&lines=1-20` |

The routes under `/queries`, `/tables`, `/claims`, `/search`, `/suites`, `/impact`, `/blast-radius` and `/sweep` take the repeatable query parameter `down=<device>:<interface>` to build a link-down scenario on a store snapshot. The twin of a named scenario or of a draft uses `<snapshot>~<scenario>~<hash>` as the `{twin}` path segment.

Check `config_collected_at` and `failed_sections` in the `devices` table before using a retained configuration. For masked trace evidence, request the source lines with `rsim.twin.sources`.

## Submit a query

The URL selects the twin. Omit `mode` or use `"mode": "path"` for one packet. For a set, send `"mode": "set"`. For example, post this body to `/v1/twins/store/queries` to trace TCP traffic from a prefix to one address.

```json
{
  "mode": "set",
  "source.ip": "198.51.100.0/24",
  "destination.ip": "203.0.113.10",
  "network.transport": "tcp",
  "destination.port": 443
}
```

Follow `Location` with `GET`. The default answer is a summary. Set `form=steps` or `form=full` in the POST URL to select the answer in the redirect, or set it on GET. The server ignores `topology` and `form` in the POST body.

Use `?form=full&drawing=true` on POST or GET to get packet details and the path drawing from one execution. The optional `drawing` field has the same content as `GET <query resource>/topology`. With sign-in enabled, the combined answer requires both `rsim.twin.query` and `rsim.twin.topology`. These parameters leave the query identifier unchanged.

For set queries, `answer.summary` groups original requests by outcome. Direct traffic and WireGuard traffic can share one physical exit. When multiple exit branches share forwarding decisions, `answer.forwarding_groups` can combine equivalent paths and keep direct and tunneled traffic separate.

Each group lists the original `packets`, zero-based indexes into `answer.branches` in `branches`, and the encapsulation functions in traversal order in `tunnels`. Each branch belongs to one group. Alternative paths and flood copies can cover the same packets in separate groups.

All three forms support this optional field. The server omits it when no branches combine or the branch list is incomplete. Use the summary for the overall result and the listed branches for individual traces.

The [delay fields](/RSIM/rsim/cli/#simulated-delay) describe simulated network time. Each `round_trip` belongs to a reply branch that reached the sender.

## Conditional requests and errors

When a GET returns an `ETag`, send it in `If-None-Match` on the next request for the same resource. HTTP 304 has an empty body. Reuse the cached response.

For errors with `application/problem+json`, use `code` to choose the next action and `detail` for the message.

| Response | Action |
|---|---|
| 410 `snapshot_replaced` | Resolve `store` again. Check the new snapshot before repeating the query or rebasing a draft. |
| 412 `twin_changed` | Fetch the current layer and review the change. Send its new `ETag` in `If-Match` when editing or deleting the layer. |
| 422 `invalid_query` or `invalid_filter` | Correct the query or filter using the [operation reference](/RSIM/rsim/api-reference/). |
| 428 `precondition_required` | Include the layer’s `ETag` in `If-Match` when sending `PATCH` or `DELETE` for a scenario or draft layer. |
| 503 | Wait for the interval in `Retry-After` before retrying a read. |

## Scenarios, drafts and suites

| Start options | Named scenarios | Guardrail suites |
|---|---|---|
| `--scenarios <folder>`, `--suites <folder>` | The scenario files of the folder | The suite files of the folder, read only |
| `--inventory` with no folder | The inventory database | The inventory database |
| No folder and no `--inventory` | Memory | None |

A draft is a private scenario of one user with the name `d-<16 hex digits>`. A user has a maximum of 8 drafts, and a draft stays for 24 hours after its last use. `POST /v1/drafts/<draft>/promote` changes the draft into a named scenario.

### GitHub sources

A source synchronizes the scenarios and suites from a repository branch. By default, `include_prs` also imports scenarios from open pull requests targeting that branch as `<name>--pr-<number>`. Set `include_prs` to `false` to read only the branch. Editing a synchronized scenario returns HTTP 409 `read_only_scenario`. Change the source file and sync again.

The default `poll_seconds` is 300. Set it to 0 to disable polling or choose an interval from 30 to 86400 seconds. An admin can also select Sync in [Settings](/RSIM/rsim/browser-ui/#access-and-settings) or configure a signed webhook for `push` and `pull_request` events. Storing a token or webhook secret requires `RSIM_SECRET_KEY`. The API never returns these secrets.

## Streamable HTTP MCP and snapshot reload

The same server exposes the MCP tools at `POST /mcp` over the Streamable HTTP transport of MCP revision `2026-07-28`. The twin `store` redirects to its snapshot `snapshot-YYYY-MM-DD-HHMMSS`, identified by its UTC second. When a newer snapshot appears in the store, `rsim-api` builds it on a background thread while the current twin keeps serving requests, and holds at most 2 snapshots (current and previous). A request for an older replaced snapshot returns 410 `snapshot_replaced` even if [retention](/RSIM/rsim/snapshot-management/#snapshot-retention) keeps the snapshot on disk. A page of another origin needs `--allow-origin <origin>`.

## Authentication

With no inventory database, the server has no sign-in and accepts only a loopback listen address. With `--inventory <postgres URL>`, the server enables sign-in and accepts any listen address. While no user exists, the UI shows the one-time setup page for the first admin. A request authenticates by the session cookie or by `Authorization: Bearer <API token>`. For cookie-authenticated writes, send the browser's `Origin`. Behind a proxy, set `--public-origin https://<host>` and `--trusted-proxy <address/length>`. Configure user permissions, group mappings and tokens in [Settings](/RSIM/rsim/browser-ui/#access-and-settings).
