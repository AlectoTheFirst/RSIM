# Terminal client

## Requests and credentials

Keep [`rsim-tui`](../../../crates/rsim-tui/Cargo.toml) independent of the engine. Use `rsim-contract` for API results and [owned types](../../../crates/rsim-tui/src/catalog.rs) for the table and claim catalogs and the twin list. Keep the [terminal commands](../../src/content/docs/rsim/tui.md) consistent with the [command tests](../../../crates/rsim-tui/tests/integration/command.rs).

Pass the process variable lookup to the [environment loader](../../../crates/rsim-tui/src/env.rs). Process values override file values. On Unix, reject an env file that the group or other users can read. A token starts with `rsim_` followed by 64 lower-case hexadecimal digits. Keep tokens out of errors and debug output. Check these cases in the [environment tests](../../../crates/rsim-tui/tests/integration/env.rs).

Send requests through [`Transport`](../../../crates/rsim-tui/src/client.rs). The HTTP client adds the certificates from `RSIM_CA_FILE` to the public roots. It sends a bearer token when configured and follows no redirects. Keep problem bodies readable. Accept 200 for GET and 200 or 303 for a query POST. Limit JSON responses to `JSON_LIMIT`. Stream downloads through [`export::write`](../../../crates/rsim-tui/src/export.rs). Refuse an existing file and remove an incomplete export after a write failure.

Check [HTTP errors](../../../crates/rsim-tui/tests/integration/errors.rs) with an injected wait function. A 401 returns the problem title. A 429 allows three retries. Clamp `Retry-After` to 1 through 60 seconds and use 1 second if the header is missing.

## State and snapshots

Keep I/O outside [`App`](../../../crates/rsim-tui/src/app.rs). The [event loop](../../../crates/rsim-tui/src/main.rs) sends each `Job` to a worker and passes the result to `App::done`. Discard responses from older generations. Advance animations, delayed requests and the 60-second twin poll through `App::tick`. Check the 150 ms panel slide, 400 ms row fade and 300 ms replay step with explicit time increments. With motion off, the load mark stays still and replay jumps to the last step.

Use `--twin` when supplied. Otherwise select `store` if available, then fall back to the first twin. Pin `store` to its held snapshot when available. For a table or twin view, refresh the twin list on `snapshot_replaced`. Only `store` moves to the new held snapshot. For a query, its claim, comparison or map, report an expired reference and leave the pin in place. For a [difference](../../../crates/rsim-tui/src/diff.rs), use the refreshed list's `previous` snapshot only if it precedes the pinned snapshot. Preserve summary changes and truncation notices even when no branch changes appear.

Send each `down` parameter in [layer order](../../../crates/rsim-tui/tests/integration/layer/mod.rs) on queries, claims, search, table views and exports. Omit layers from the twin list, catalogs, source lines, physical topology and host and guest lookups. Reload the current view after a layer change. Mark other populated views stale and refresh each on its next [tab selection](../../../crates/rsim-tui/src/frame.rs).

## Queries and replies

Use [`query_body`](../../../crates/rsim-tui/src/command.rs) for both the palette and the [Trace form](../../../crates/rsim-tui/src/form.rs). Cover connection defaults and `--unstated all`. Update [command completion](../../../crates/rsim-tui/src/line.rs) when flags change. Let focused text fields consume printable keys before global shortcuts. Wait 200 ms after typing before requesting address or ingress completions. Discard suggestions when the field or generation changes.

- A path keeps IP addresses and ingress as text. It converts other scalar values to unsigned integers when possible. It splits `tcp_flags` into an array. The value `0` gives an empty array.
- A set sends `mode` as `set` and keeps packet fields including `tcp_flags` as text.
- Both modes encode `reply_tcp_flags` as an array. The value `0` gives an empty array. The flag `--no-reply` sets `reply` to false.

Merge edits into the original request. Preserve the types and values of untouched fields, including command options outside the form. Warn before submitting edits that conflict with those options.

After the [query POST](../../../crates/rsim-tui/src/query.rs), [validate the reference](../../../crates/rsim-tui/src/query/reference.rs) against the submitted body, the ordered layers and the requested twin. Only a cold `store` alias can resolve to a new snapshot. Bind that snapshot before constructing the next request. Then fetch `form=steps` and then `form=full&drawing=true`. Retry the full form alone if the combined response is too large or the server refuses the drawing. Request a separate drawing only when the map needs it. Keep [answer decoding](../../../crates/rsim-tui/src/answer.rs) separate from [drawing](../../../crates/rsim-tui/src/trace.rs). Count forward outcomes from summary parts. Keep the original requests, reasons and reply summaries even when the API lists no paths. Show forwarding groups only for complete set listings whose groups cover each branch exactly once. Preserve the original branch index when opening a group member.

Request source lines for the selected step and pass `reply_of` for a reply. Show rewrites of the current header. Use the input header when a step has no output. Keep assumptions and source spans with the step. An exit leaves delivery beyond the interface unverified.

## Claims, tables and search

Keep the [claim scope](../../../crates/rsim-tui/src/claim.rs) explicit. Path flags start a new query and exclude `--device`. With neither, reuse the active query in the query view or run the claim on the twin elsewhere. Preserve source spans on evidence rows. A claim on a query has no difference.

Validate table columns against the catalog and preserve filter order. Use column semantics for navigation. A [search group](../../../crates/rsim-tui/src/search.rs) opens its first filter. A row opens the table with its scalar, non-null key values as filters. Return to the search when the table closes.

In the [table and row panel](../../../crates/rsim-tui/src/view.rs), show the reason for a null value beside the hatch or use `not available` if the reason is missing. Hide a reason column when its value column is present. Use `shown_rows` for tables, row panels and search. On a nonempty page with both `store_device` and `collection_state`, check whether every state is null or missing. Only then omit `collection_state`, `config_collected_at`, `failed_sections` and `acl_validation`.

## Topology

Keep the [layout](../../../crates/rsim-tui/src/layout.rs) deterministic. Order nodes within each rank by ID. Merge parallel links in order of precedence from `Path` to `Down` to `Plain`. Mark a link down only if a layer affects an endpoint device and the links table with the layers applied has no row in either direction.

In an open forwarding group, restrict the [query map](../../../crates/rsim-tui/src/topology.rs) and forward replay to the selected path. Keep external peers in the drawing. Use the nodes' `device` values for a single physical lookup with repeated `around` parameters. Drop neighbours first if expansion exceeds `MAX_DRAWN` or the server rejects a neighbour lookup for exceeding its node limit. Prompt for a device if the layout exceeds 300 nodes or the server rejects the requested scope for exceeding 2,000 nodes.

## Tests and stored frames

Keep `RSIM_BLESS` unset for verification. [The frame comparison](../../../crates/rsim-tui/tests/integration/common/mod.rs) overwrites the [stored frames](../../../crates/rsim-tui/tests/frames/) whenever the variable exists, even with the value `0`. Inspect the symbols and cell styles in the `FRAME|` output before any approved update.

Run `cargo test --locked -p rsim-tui --test integration query::` for the query view. The [integration modules](../../../crates/rsim-tui/tests/integration/main.rs) are siblings. The filter `frames::` runs only the [table and frame tests](../../../crates/rsim-tui/tests/integration/frames.rs). Run `cargo test --locked -p rsim-tui` for the whole crate.

- Use `Local` and Ratatui's `TestBackend` for socket-free frame tests. Check [tabs](../../../crates/rsim-tui/tests/integration/tabs/mod.rs) and the [form](../../../crates/rsim-tui/tests/integration/form/mod.rs) at 120x40, 80x24, 40x10 and 24x5. Check [theme tokens](../../../crates/rsim-tui/tests/integration/theme.rs) against the [browser theme](../../../ui/src/theme.ts).
- Use the [query tests](../../../crates/rsim-tui/tests/integration/query/mod.rs) to compare brief and full forms from [stored CLI answers](../../../crates/rsim-cli/tests/golden/). Check [claims](../../../crates/rsim-tui/tests/integration/claim/mod.rs), [snapshot differences](../../../crates/rsim-tui/tests/integration/diff/mod.rs), [search](../../../crates/rsim-tui/tests/integration/search/mod.rs) and [topology limits](../../../crates/rsim-tui/tests/integration/topology/mod.rs) in their own modules.
- Use the loopback HTTP tests for [table routes and exports](../../../crates/rsim-tui/tests/integration/client.rs) and [query requests and step details](../../../crates/rsim-tui/tests/integration/queries.rs).
