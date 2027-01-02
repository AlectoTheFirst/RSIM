---
title: REST API guide
description: Authenticate with rsim-api, choose a snapshot, submit a query and read the answer.
---

Use the REST API to trace traffic, read network tables and compare scenarios over HTTP. The [API reference](/RSIM/rsim/api-reference/) lists the endpoints and schemas from `crates/rsim-api/openapi.json`.

## Connect to a server

For a running instance, go to [Authentication](#authentication). To start a local server, use the same shell and store as the [CLI access check](/RSIM/rsim/authentication/#open-an-existing-store).

```sh
cargo run --locked -p rsim-api -- --listen 127.0.0.1:8787 --store "$data"
```

In another terminal, set the local URL and go to [Choose a snapshot](#choose-a-snapshot). This local server accepts loopback requests without sign-in.

```sh
base=http://127.0.0.1:8787
```

## Authentication

On a shared instance, [create an API token](/RSIM/rsim/authentication/#create-an-api-token) with `rsim.twin.query` for the first trace. Replace the example URL with the HTTPS address of that instance. Load the token from a secret manager into `RSIM_TOKEN`, or use this Bash prompt to enter it without echoing it.

```bash
read -rs -p 'API token: ' RSIM_TOKEN
printf '\n'
```

Use this function in the same shell. It passes the bearer header to curl on standard input. For the shared instance, replace `curl` with `rsim_curl` in the examples below.

```sh
base=https://rsim.example.com
rsim_curl() {
  printf 'Authorization: Bearer %s\n' "$RSIM_TOKEN" | curl --header @- "$@"
}
rsim_curl -sS "$base/v1/twins"
```

The response lists the twins available to the client. If the server returns 401 or 403, [check the credentials and token scopes](/RSIM/rsim/authentication/#troubleshooting). Run `unset RSIM_TOKEN` when finished.

For a browser session, send the session cookie and include the browser’s `Origin` on writes. Behind a reverse proxy, set `--public-origin https://<host>` and `--trusted-proxy <address/length>`. Use `--allow-origin <origin>` for a page served from another origin.

Starting the server with `--inventory <postgres URL>` enables sign-in. When no users exist, open the UI to create the first admin before granting network access.

## Choose a snapshot

```sh
curl -sS "$base/v1/twins"
```

In the `store` entry, `held` identifies the snapshot serving requests and `newest` identifies the latest snapshot on disk. A large snapshot can take time to build. Check `loading` and `reload_error` before comparing two runs. Use a snapshot ID in place of `store` to pin a query.

## Submit a query

This request traces the TCP connection from the [first query](/RSIM/rsim/first-query/). The server responds with HTTP 303. The `Location` header points to the query on the selected snapshot. The `--location` option follows that URL with GET.

```sh
curl -sS --location "$base/v1/twins/store/queries" \
  --header 'Content-Type: application/json' \
  --data '{
    "mode": "path",
    "source.ip": "10.22.110.21",
    "source.port": 40000,
    "destination.ip": "10.11.10.11",
    "destination.port": 443,
    "network.transport": "tcp"
  }'
```

Read `twin.id` and `answer.summary`, then check `answer.replies`. On the bundled network the request reaches `fra-dc-leaf1` and the replies reach the Paris workstation. To see the redirect itself, replace `--location` with `--include`.

The URL selects the twin and answer format. The server ignores `topology` and `form` in the POST body. Set `form` on the POST URL to carry it into the redirect, or on the GET URL when retrieving the result.

| Query parameter | Result |
|---|---|
| `form=summary` | Outcomes and branch summaries, the default |
| `form=steps` | Summaries and brief trace steps |
| `form=full` | Detailed packets and decisions for each step |
| `form=full&drawing=true` | Full answer and the path drawing from the same execution |
| `form=full&compact=true` | Full answer with shared packets, steps and sources in a trace dictionary |
| `form=full&against=<twin>` | Full answer and a comparison with the selected baseline |

The optional `drawing` field matches `GET <query resource>/topology`. With sign-in enabled, the combined answer requires both `rsim.twin.query` and `rsim.twin.topology`. Neither parameter changes the query identifier.

With `compact=true`, read `answer.result` for the query, twin, decisions and reply associations. For each branch, take the next row of `answer.trace.branches`. Visit the forward branches in order first, then each reply answer in order using the same procedure. Each row lists zero-based indices into `answer.trace.steps`. Resolve the step’s input and output in `trace.packets` and its provenance in `trace.sources`. These indices apply only to this response. The same branch and step limits apply in both representations.

Pass the baseline’s immutable twin ID in `against` to include `comparison`. The server checks access to both twins. Use the returned snapshot and revision for subsequent step reads. If that identity expires, start a new query before displaying more evidence. A step from a later snapshot can have a different decision at the same position.

A changed reply can include `before_not_run_reason` for the baseline and `not_run_reason` for the selected twin. Check these fields even if neither reply ran. A change to ingress attribution sets `ingress_changed` on the forward or reply difference, even when the path counts and outcomes stay the same. A change to source spans alone does not count.

The [delay fields](/RSIM/rsim/cli/#simulated-delay) describe simulated network time. Each `round_trip` belongs to a reply branch that reached the sender.

### Trace a packet set

For one connection, omit `mode` or set it to `path`. To trace a whole prefix, send a `set` body to the same URL. Substitute a prefix and destination from the selected snapshot.

```json
{
  "mode": "set",
  "source.ip": "198.51.100.0/24",
  "destination.ip": "203.0.113.10",
  "network.transport": "tcp",
  "destination.port": 443
}
```

Path, set, blast radius and sweep requests use [connection defaults](/RSIM/rsim/cli/#connection-defaults). Set `"unstated": "all"` for unrestricted fields. Explicit constraints take precedence.

For set queries, `answer.summary` groups original requests by outcome. Direct traffic and WireGuard traffic can share one physical exit. When multiple exit branches share forwarding decisions, `answer.forwarding_groups` can combine equivalent paths and keep direct and tunneled traffic separate.

Each group lists the original `packets`, zero-based indexes into `answer.branches` in `branches`, and the encapsulation functions in traversal order in `tunnels`. Each branch belongs to one group. Alternative paths and flood copies can cover the same packets in separate groups.

All three forms can include `answer.forwarding_groups`. The server omits it when no branches combine or the branch list is incomplete. Use the summary for the overall result and the branches for individual traces.

### Reuse a query URL

Query URLs include the canonical query up to 1,024 bytes. For longer queries the URL contains a hash. With `--inventory`, the server stores the query arguments in PostgreSQL before returning the URL. The URL survives a restart with the same database while the twin remains available. A standalone server keeps long queries in memory until restart.

The server keeps up to 64 MiB of long query text. It removes the oldest entries first. Submitting the same query again does not refresh its position. An expired identifier returns HTTP 404 (`no_such_query`). Resubmit the request body to restore the URL.

## Resources

| Task | API operations |
|---|---|
| Select a snapshot | [List twins and check reload status](/RSIM/rsim/api-reference/operations/listtopologies/) |
| Trace traffic | [Create a query](/RSIM/rsim/api-reference/operations/createquery/), [get the answer](/RSIM/rsim/api-reference/operations/getquery/) or [inspect one step](/RSIM/rsim/api-reference/operations/getstep/) |
| Compare snapshots | [Compare a query](/RSIM/rsim/api-reference/operations/diffquery/), [table](/RSIM/rsim/api-reference/operations/difftable/) or [claim](/RSIM/rsim/api-reference/operations/diffclaim/) |
| Inspect routes | [Read table rows](/RSIM/rsim/api-reference/operations/querytable/), [look up a prefix](/RSIM/rsim/api-reference/operations/lpmtable/) or [export a table](/RSIM/rsim/api-reference/operations/exporttable/) |
| Search the network | [Search tables](/RSIM/rsim/api-reference/operations/searchtwin/) or [get the topology](/RSIM/rsim/api-reference/operations/gettopology/) |
| Check a requirement | [List claims](/RSIM/rsim/api-reference/operations/listclaims/), [check a twin](/RSIM/rsim/api-reference/operations/runclaim/) or [check a query](/RSIM/rsim/api-reference/operations/runqueryclaim/) |
| Test a change | [Read an impact report](/RSIM/rsim/api-reference/operations/getimpact/), [calculate the blast radius](/RSIM/rsim/api-reference/operations/blastradius/) or [run a failure sweep](/RSIM/rsim/api-reference/operations/sweeplinks/) |

### Filter the topology

For a topology view, use singular query keys and comma-separated lists, as in `GET /v1/twins/store/topology?device=leaf1,leaf2&layer=physical`. If any device name is unknown, the request returns HTTP 422 with `invalid_filter`. An unsupported query key such as `devices` returns HTTP 422 with `invalid_query`. The [MCP tool](/RSIM/rsim/mcp/#tools) uses plural array arguments.

Views with more than 2,000 nodes return HTTP 422 with `invalid_filter`. The problem includes the size of the rejected view in `node_count`. Narrow the selection with `device` or `around`.

Repeat `around` to see several neighbourhoods together. For example, `?around=leaf1&around=leaf2&hops=1` selects both leaves and every device within one physical hop of either. The graph includes links between the two neighbourhoods. A `device` filter further restricts the result.

### Read site labels

To read current site assignments, use `rsim.inventory.read` and `rsim.twin.tables` with access to the `devices` table. Each response gives the inventory `version` as a decimal string. Keep it separate from the twin ID. Pass the same version on later requests and restart the lookup after HTTP 409.

| Request | Result |
| --- | --- |
| `GET /v1/inventory/site-names?q=lab` | Up to 50 assigned names in natural order with available site labels. The prefix also matches display names, countries, country codes and metros. When `more` is true, send the number already read as `offset` and include `version`. |
| `GET /v1/inventory/site-members?site=lab` | Device names and the total. Above 300 members, `devices` is empty and `total` still gives the full count. |
| `GET /v1/inventory/device-sites?device=leaf1&device=leaf2` | Current assignments for up to 64 requested names. A device without a site has no entry. |

### Check the evidence

Read `config_collected_at` and `failed_sections` in the `devices` table before relying on retained configuration. A fresh section can still be unreadable. The MCP tool `list_devices` marks such sections as `unread`. These records omit collector and parser messages.

In a query, `answer.acl_validation` identifies a disagreement or an unread IPv4 interface policy for the requested packets. A listed reply carries its checks in its own `answer`, alongside its `forward_branch` owner. When a cut omits a return, the top-level check uses `unlisted_reply` to identify the reply record. That index is independent of branch numbering. The full, compact, steps and summary forms use the same checks. Older responses can omit these fields.

Use [masked source lines](/RSIM/rsim/api-reference/operations/getsourcelines/) with `rsim.twin.sources` for trace evidence. [Stored configuration](/RSIM/rsim/api-reference/operations/getconfigtext/) requires `rsim.twin.config` when sign-in is enabled and can include secrets in clear text.

For a rule with missing members, inspect `reason.code`, `reason.detail` and `provenance` on the trace step. A missing group can leave `match_unknown` on only the packets that reach it. An unsupported match option gives `unhandled_stanza`. The detail identifies both causes if they coincide.

## Conditional requests and errors

When a GET returns an `ETag`, send it in `If-None-Match` on the next request for the same resource. HTTP 304 has an empty body. Reuse the cached response.

For errors with `application/problem+json`, use `code` to choose the next action and `detail` for the message.

| Response | Action |
|---|---|
| 410 `snapshot_replaced` | Resolve `store` again. Check the new snapshot before repeating the query or rebasing a draft. |
| 412 `twin_changed` | Fetch the current layer and review the change. Send its new `ETag` in `If-Match` when editing or deleting the layer. |
| 422 `invalid_query` or `invalid_filter` | Correct the query or filter using the [operation reference](/RSIM/rsim/api-reference/). |
| 428 `precondition_required` | Include the layer’s `ETag` in `If-Match` when sending `PATCH` or `DELETE` for a scenario or draft layer. |
| 503 | Check the cause. For temporary model pressure, wait for the interval in `Retry-After` before retrying a read. |

For a scenario budget refusal, HTTP 503 retains the `resource_limit` code. The optional `capacity` object gives the `phase` (preparation, change or retention), `required_bytes`, `budget_bytes`, `held_bytes` and `retryable`. The requirement includes any parent and comparison model that the operation must keep. Held bytes include active reservations and may already include those models. When `retryable` is false, reduce the model or provision more capacity with `rsim-api --model-budget <bytes>`. The default is 536870912 bytes. A sweep preview counts combinations and reserves no worker for their execution.

The server buffers a complete response before sending it. A response over 64 MiB returns HTTP 503 with `resource_limit`. Narrow the query or export, use a smaller batch or request the compact trace. Retrying an unchanged oversized request will reach the same limit. The server reserves 512 MiB for concurrent query responses and 128 MiB separately for other reads. Slow readers keep capacity in use until their buffered bytes are sent or the connection closes.

## Scenarios, drafts and suites

The routes under `/queries`, `/tables`, `/claims`, `/search`, `/suites`, `/impact`, `/blast-radius` and `/sweep` take the repeatable query parameter `down=<device>:<interface>` to build a link-down scenario on a store snapshot. The twin of a named scenario or of a draft uses `<snapshot>~<scenario>~<hash>` as the `{twin}` path segment.

| Start options | Named scenarios | Guardrail suites |
|---|---|---|
| `--scenarios <folder>`, `--suites <folder>` | The scenario files of the folder | The suite files of the folder, read only |
| `--inventory` with no folder | The inventory database | The inventory database |
| No folder and no `--inventory` | Memory | None |

A draft is a private scenario of one user with the name `d-<16 hex digits>`. A user has a maximum of 8 drafts, and a draft stays for 24 hours after its last use. `POST /v1/drafts/<draft>/promote` changes the draft into a named scenario.

Use [Create a scenario](/RSIM/rsim/api-reference/operations/createscenario/) for a shared change or [Create a draft](/RSIM/rsim/api-reference/operations/createdraft/) for private edits. The [what-if guide](/RSIM/rsim/what-if/) covers layers, revision history and guardrail suites.

### Confirm a layer save

Send a unique `Idempotency-Key` header with each new layer on
`POST /v1/scenarios/{scenario}/layers`. A successful add returns HTTP 201
with the scenario. If the connection closes or the response is too large,
you can check whether the server saved the change. Send the same header
and path with the original layer inside `receipt_for`. For example, to
check a layer that took down a link, send this body.

```json
{"receipt_for":{"edits":[{"kind":"state","text":"link-down r1:eth0"}]}}
```

This request only checks for a saved layer. A match returns HTTP 201
with the original `Location` and a receipt such as the following.

```json
{"rsim_json":2,"kind":"layer_receipt","scenario":"failover","revision":"r2"}
```

HTTP 409 `layer_conflict` can mean the server has no record of that key.
A missing key header or a different layer under the same key returns
HTTP 422. Renaming a scenario clears its keys. If you cannot confirm a
save, check the scenario history before adding the layer again.

For layer adds, changes and removals without a key, the server checks
the response size before saving. A lost connection can still leave the
outcome uncertain. Draft layers and edits to existing layers have no
receipt lookup.

### GitHub sources

A source synchronizes the scenarios and suites from a repository branch. By default, `include_prs` also imports scenarios from open pull requests targeting that branch as `<name>--pr-<number>`. Set `include_prs` to `false` to read only the branch. Editing a synchronized scenario returns HTTP 409 `read_only_scenario`. Change the source file and sync again.

Each branch folder and pull request can supply up to 200 matching files of up to 256 KiB each. A sync reads at most 100 MiB of file contents. When a listing is incomplete, the server keeps the rows it cannot verify and reports the error. A later sync retries unfinished work even if the commit has stayed the same. A missing folder requires confirmation from its parent at the same commit before the server removes files.

The default `poll_seconds` is 300. Set it to 0 to disable polling or choose an interval from 30 to 86400 seconds. An admin can also select Sync in [Settings](/RSIM/rsim/browser-ui/#access-and-settings) or configure a signed webhook for `push` and `pull_request` events. Storing a token or webhook secret requires `RSIM_SECRET_KEY`. The API never returns these secrets.

## Streamable HTTP MCP and snapshot reload

The API serves [MCP tools](/RSIM/rsim/mcp/) at `POST /mcp` using Streamable HTTP revision `2026-07-28`.

The alias `store` resolves to a snapshot named `snapshot-YYYY-MM-DD-HHMMSS` in UTC. Most requests to this alias return a 307 redirect. A query POST returns a 303 directly to the query URL.

During a reload the server continues to serve the last successful build. It holds at most two snapshots, the current one and its predecessor. Requests for an older snapshot return 410 `snapshot_replaced` even when [retention](/RSIM/rsim/snapshot-management/#snapshot-retention) keeps it on disk.
