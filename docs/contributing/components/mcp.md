# MCP server

## Change a tool

Declare the operation, argument type, result type, effect and support for layers in the [operation registry](../../../crates/rsim-contract/src/registry.rs). Generate the tool list and schemas from the registry. Keep argument parsing and JSON output consistent with the [CLI and contracts](cli-and-contracts.md). Implement the call in [`Tools::call`](../../../crates/rsim-mcp/src/tools.rs) or `Tools::scenario_call`. Check the published arguments in the [MCP guide](../../src/content/docs/rsim/mcp.md).

Reject unknown arguments, including arguments to catalog tools that take none. Keep the topology filters distinct. MCP accepts arrays called `devices` and `layers`. REST accepts comma-separated values under `device` and `layer`. Reject the whole filter if it includes an unknown device.

Return the same JSON in the text item and `structuredContent`. A tool failure returns a structured error with `isError` set to true. A protocol fault or unknown tool returns a JSON-RPC error. Check both cases in the [stdio tests](../../../crates/rsim-mcp/tests/stdio.rs). They also validate calls against the advertised schemas and compare query results with the stored CLI answers.

## Transports and permissions

Keep the [stdio binary](../../../crates/rsim-mcp/src/main.rs) synchronous. Write one JSON-RPC message per line to stdout and send diagnostics to stderr. The [protocol server](../../../crates/rsim-mcp/src/server.rs) accepts revision `2026-07-28` with the protocol version and client capabilities in `params._meta`. An `initialize` request selects `2025-11-25` for the rest of the stdio process.

The [HTTP handler](../../../crates/rsim-api/src/handler.rs) accepts one message per POST to `/mcp`. It uses `2026-07-28` without a handshake or session. Check `MCP-Protocol-Version` and `Mcp-Method` against the request. For `tools/call`, also check `Mcp-Name`. Notifications and responses get 202 with an empty body.

With sign-in enabled, the HTTP route requires `rsim.mcp`. Pass the author's name, scopes and permitted tables to `Tools::with_access` for each request. Set the tool's domain scope in `Tools::required_scope`. Filter `tools/list` by scope, mark a scoped list private and check access again on execution. Apply table restrictions to the catalog, queries and search results. The [HTTP tests](../../../crates/rsim-api/tests/integration/api.rs) cover transport and schema errors. The [access tests](../../../crates/rsim-api/tests/integration/auth.rs) distinguish a refused HTTP request from a forbidden tool call.

## Stores and scenarios

Select the data folder only at startup. Expose it as `store` and reject paths supplied by callers. The stdio server writes no files without `--scenarios`. With that option, confine writes to [scenario files](scenarios.md) outside the data folder. Keep `--suites` read-only. Over HTTP, use the [API's configured stores](api.md), including scenarios in memory or PostgreSQL and suites in PostgreSQL.

Advertise scenario and suite tools according to the available stores. Keep `impact_report` available without a suite store. Mark scenario writes with `ScenarioWrite` and set `readOnlyHint` to false. With sign-in enabled, require `rsim.whatif.write` for writes. Require `rsim.whatif.read` in addition to the tool's own scope when a call selects layers.

For tools that accept layers, preserve the order of `down` links. A named `scenario` selects its revision on `store` and cannot be combined with link failures in `down`. An `explain_step` call with `source_lines` requires `rsim.twin.sources` under sign-in. Attach only [masked source evidence](../../../crates/rsim-cli/src/sources.rs). Never expose stored configuration through a tool.

Check [sweep limits](../../../crates/rsim-contract/src/blast.rs) before executing members. Stdio defaults to 64 members and permits up to 1,024. HTTP MCP and REST default to 16 and permit up to 32. Test previews and refusals on both transports.

## Reload snapshots and report freshness

Share the [model lifecycle](../../../crates/rsim-cli/src/lifecycle.rs) between REST and HTTP MCP. Cache no query answers. Concurrent callers wait for the first store build. On a newer manifest time, release the previous snapshot and build the new twin in the background while the current twin answers. Publish only a successful build. Keep the current twin after failure and wait for a newer snapshot before retrying. A late read of `HEAD` must never replace a newer twin.

Admit at most 16 requests for a model, including waiters, and at most four concurrent builds. Use a single build permit per cold snapshot, scenario construction or sweep. Retaining an already built revision uses no build permit. Wait up to five seconds for a build slot. Use the configurable model budget (512 MiB by default) for retained models and in-flight work. Measure the snapshot weight in bytes, counting shared routes on each model. Reserve three weights for retained preparation and one additional weight during its construction. A change worker requires three additional weights including the child. Preparation and change scratch run sequentially, so reserve the larger of the two alongside the parent. Reconcile the completed child against its own weight and charge it through its last reader. Keep the parent pinned during a change and allow an idle preparation to be evicted. Include a pinned comparison in the minimum for a layered sweep. Preserve the `resource_limit` code and tell clients to retry only when other workers or readers can release enough space. Check both the number of completed entries and the bytes still pinned after eviction. Measure retained allocations separately with `RSIM_DELTA_MODELS=1` on the collector’s `delta` bench.

Build each scenario twin once per ID while allowing unrelated IDs to proceed. Keep the four most recently used completed entries. Preserve builds in progress during eviction. Remove failed entries and release retired twins outside the cache lock. Test concurrent callers and retirement in the cache module and check [revision sharing](../../../crates/rsim-api/tests/integration/scenarios.rs) over HTTP.

For successful store queries, derive `served` and `failed_devices` from the snapshot that answered, including the base of a named scenario. Return these fields with `newest`, `loading` and a sanitized `reload_error` in `_meta["rsim/freshness"]`. Report `build_failed` with the failed snapshot or `head_unavailable` with a null snapshot. Also include `freshness` in both result forms when the served snapshot differs from the newest, a build is pending, a reload failed or collection failed on a device. Omit freshness from errors and scenario management results. Check the stdio cases for initial failure, failed reload and a partial collection.


Use the persisted idempotency key before checking an ETag on a layer
retry. Include the operation, layer number, original ETag and requested
change in the request identity. Exclude the choice of full output or a
receipt so the client can recover from a response that exceeded the
envelope limit.
