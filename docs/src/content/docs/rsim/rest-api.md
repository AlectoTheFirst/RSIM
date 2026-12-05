---
title: REST API
description: HTTP resources, Streamable HTTP MCP transport, snapshot reloads and authentication in rsim-api.
---

`rsim-api` serves the twins, tables, search, topology, queries, claims, differences, named scenarios, guardrail suites, impact reports, blast radius and link-failure sweeps as REST resources. The contract is the OpenAPI 3.1 document in `crates/rsim-api/openapi.json`, rendered in the [REST API reference](/RSIM/rsim/api-reference/).

```sh
cargo run -p rsim-api -- --listen 127.0.0.1:8787 --store <data folder>
```

## Resources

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
| A query | `POST /v1/twins/store/queries` with the fields of `rsim path` or `rsim set` as a JSON object. The answer is 303 to the query resource. |
| The answer | `GET` the query resource, with `?form=summary`, `steps` or `full` |
| A query difference | `GET <query resource>/diff?against=<twin>` |
| The claim catalog | `GET /v1/claims` |
| A claim on the twin or on a query | `GET /v1/twins/store/claims/<claim>` or `GET <query resource>/claims/no-unknown` |
| A claim difference | `GET /v1/twins/store/claims/<claim>/diff?against=<twin>` |
| Named scenarios and layers | `GET /v1/scenarios`, `POST /v1/scenarios`, `GET /v1/scenarios/<name>`, `POST /v1/scenarios/<name>/layers` (plus `PATCH`, `DELETE`, `clone`, `rebase` and `revert`, with `--scenarios <folder>`) |
| Guardrail suites | `GET /v1/suites` and `GET /v1/twins/store/suites/<suite>` (with `--suites <folder>`) |
| An impact report | `GET /v1/twins/<twin>/impact` (optional `against`, `suite`, `limit` and `down`) |
| A blast radius or link-failure sweep | `POST /v1/twins/<twin>/blast-radius` and `POST /v1/twins/<twin>/sweep` |
| Masked source lines of a span | `GET /v1/twins/store/sources?file=<file>&lines=a-b` |

The routes under `/queries`, `/tables`, `/claims`, `/search`, `/suites`, `/impact`, `/blast-radius` and `/sweep` take the repeatable query parameter `down=<device>:<interface>` to build a link-down scenario on a store snapshot. Named scenario twins use `<snapshot>~<scenario>~<hash>` as the `{twin}` path segment.

## Streamable HTTP MCP and snapshot reload

The same server exposes the MCP tools at `POST /mcp` over the Streamable HTTP transport of MCP revision `2026-07-28`. The twin `store` redirects to its snapshot `snapshot-YYYY-MM-DD-HHMMSS`, identified by its UTC second. When a newer snapshot appears in the store, `rsim-api` builds it on a background thread while the current twin keeps serving requests, and holds at most 2 snapshots (current and previous). A request for an older replaced snapshot returns 410 `snapshot_replaced`. A page of another origin needs `--allow-origin <origin>`.

## Authentication

With no inventory database, the server has no sign-in and accepts only a loopback listen address. With `--inventory <postgres URL>`, the server enables sign-in and accepts any listen address. While no user exists, the UI shows the one-time setup page for the first admin. A request authenticates by the session cookie or by `Authorization: Bearer <API token>`. `--public-origin https://<host>` sets the host behind a proxy, and `--trusted-proxy <address/length>` sets the proxy.
