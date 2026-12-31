# REST API

## Change a route

Keep HTTP transport in [the server](../../../crates/rsim-api/src/server.rs). Exercise the [request handler](../../../crates/rsim-api/src/handler.rs) directly with a request and an expected response. Return [RFC 9457 problem details](../../../crates/rsim-api/src/problem.rs) for REST errors. Preserve the difference between a failed request and a successful query with an unknown outcome.

Add the operation to the [OpenAPI route tables](../../../crates/rsim-api/src/openapi.rs) with the [shared request and response types](cli-and-contracts.md). Set the access rule in [`auth::gate`](../../../crates/rsim-api/src/auth.rs). OpenAPI derives operation security from the same function. Check the handler against the [REST guide](../../src/content/docs/rsim/rest-api.md) and the [committed OpenAPI document](../../../crates/rsim-api/openapi.json). The [API tests](../../../crates/rsim-api/tests/integration/api.rs) compare the generated document with that file and check query bodies, references and stored answers. Check the browser types when the contract changes.

## Authorize requests

Without an inventory database, [the server](../../../crates/rsim-api/src/main.rs) has no sign-in and listens only on loopback. Keep the host and origin checks separate. `--public-origin` adds a host and an origin. `--allow-origin` adds only an origin. Trust forwarded client addresses and protocols only from configured proxies. The two GET probes accept any host and return no application data.

With sign-in enabled, check each route's gate, including public setup, sign-in, [SSO](../../../crates/rsim-api/src/sso.rs) and webhook routes. Setup can create the first administrator only while no users exist. A protected request with a session cookie needs an allowed origin for methods other than GET and HEAD. Token management requires a browser session with `rsim.tokens.own`. Limit bearer tokens to the intersection of their scopes and the user's current permissions. Keep rate limits per user for sessions and per token for API tokens. Return 429 with `Retry-After` when the limit is reached.

Check each batch item against its own scope and return one JSON line per item. Apply table restrictions to the catalog, search, table requests and batch items. Check [authentication and table access](../../../crates/rsim-api/tests/integration/auth.rs), [OIDC and SAML sign-in](../../../crates/rsim-api/tests/integration/sso.rs) and [MCP tool access](mcp.md) together when permissions change.

## Keep a query on its snapshot

Resolve `store` to the newest built snapshot. A POST to `/v1/twins/store/queries` returns a 303 directly to the query on that snapshot. Other requests to the alias redirect with a 307. Preserve the order and encoding of repeated `down` parameters. Keep `form` and `drawing` out of the [query identifier](../../../crates/rsim-api/src/qid.rs). A full answer with a drawing requires both query and topology scopes. Check both before returning 304. The [query tests](../../../crates/rsim-api/src/handler/query_tests.rs) cover redirects and revalidation.

Inline up to 1,024 bytes of canonical query text. Store longer queries by hash in PostgreSQL with inventory or in memory otherwise. Evict the oldest entries first above 64 MiB. An expired identifier returns 404 `no_such_query`. Keep timing in `Server-Timing` so the response bytes stay stable.

Resolve `against` under the same access and snapshot rules as the path twin. Both can identify a named revision or a private draft. Check `rsim.whatif.read` for either revision and for `down`. Include both twin IDs in the ETag of a comparison. Omit the ETag for an unresolved comparison, suite runs, impact reports, restricted searches and configuration text.

An older snapshot that the server released returns 410 `snapshot_replaced`. A malformed snapshot ID or an unbuilt newer snapshot returns 404. Keep `held`, `previous`, `newest`, `loading` and `reload_error` distinct in the twin list. Count changed and removed devices against the held snapshot. A snapshot with no parent counts all its devices. For a checkpoint with a parent, compare device manifests and report null if the parent is unreadable. Check [snapshot selection](../../../ui/test/snapshot.test.ts) and [retry behaviour](../../../ui/test/auth.test.ts) with the API reload tests. Never redirect a trace step, source lookup or scenario revision to another snapshot.

## Tables and topology

Export all matching rows in the selected order with the requested columns. Reject `limit` and `cursor` on [exports](../../../crates/rsim-cli/src/frame.rs). Check the CSV and Parquet attachment headers against the media types in OpenAPI. Compare the export with the filtered row count across all pages.

Include the [underlay](../../../crates/rsim-cli/src/topology.rs) in a device topology only on request. Group BGP sessions in the default VRF and OSPF adjacencies by device pair. Keep a missing side unknown. Compute the available protocols and BGP families before filtering. After filtering, list each physical link once with the indexes of the sessions and adjacencies that use it. Include the egress links at both ends of a multihop BGP session.

In a path drawing, associate each tunnel hop with its own overlay edge when the endpoint is known. Keep an external peer visible for a WireGuard or VCMP tunnel whose peer lies outside the twin. Check [path drawings and multihop sessions](../../../crates/rsim-api/tests/integration/api.rs) and [the browser underlay](../../../ui/test/topologyUnderlay.test.ts).

## Protect source text

Require `rsim.twin.sources` for masked source requests and trace steps with `source_lines=true` when sign-in is enabled. Use the [span index](../../../crates/rsim-cli/src/sources.rs) before reading a blob. Only text spans of functions in the requested twin grant access. A row span gives `no_source_text`. A range outside every text span gives 403 `not_a_source_span`. Preserve the parser's line numbering and refuse sections without a [vendor mask](../../../crates/rsim-ingest/src/mask.rs).

Return at most 200 lines. Include uncovered lines and lines past the end in `left_out` only up to the cut. Report the rest in the cut note. Never disclose the section length through a masked response. Check [span coverage](../../../crates/rsim-cli/tests/integration/span_index.rs) and [masked responses](../../../crates/rsim-api/tests/integration/sources.rs), including a range whose covered lines all fall beyond the section.

Both [configuration routes](../../../crates/rsim-cli/src/config.rs) require `rsim.twin.config` when sign-in is enabled. Configuration text can contain secrets. Read the underlying snapshot even for a scenario. Return at most 2,000 lines with `next_line` when more remain. Mark the text response `private, no-store`. Keep both operations out of MCP. The [configuration tests](../../../crates/rsim-api/tests/integration/config.rs) compare the same secret in stored text and masked evidence.

## Preserve revisions and ownership

REST and HTTP MCP share the configured [scenario and suite stores](../../../crates/rsim-api/src/whatif_store.rs). An explicit folder takes precedence for its resource. Suite folders are read-only. Otherwise use PostgreSQL with inventory. Without either source, the server keeps named scenarios in memory and has no suite store.

For [scenario writes](../../../crates/rsim-api/src/scenarios.rs), preserve the author and apply `Idempotency-Key` to creation, cloning, reversion and layer addition. A layer PATCH or DELETE requires its ETag in `If-Match`. Return 428 for a missing header and 412 for a mismatch. A rejected layer returns 409 and leaves the revision unchanged. Release cached revisions after a rename or removal. Check [revision and storage tests](../../../crates/rsim-api/tests/integration/scenarios.rs) alongside [scenario semantics](scenarios.md).

Keep [drafts](../../../crates/rsim-api/src/drafts.rs) private to their owner. Return 404 for another user's draft or twin. Limit each user to eight drafts. Remove a new draft if its first layer fails. Draft operations require `rsim.whatif.read` except promotion, which requires `rsim.whatif.write`. Promote a database draft in one transaction. Check [ownership and promotion](../../../crates/rsim-api/tests/integration/drafts.rs), [impact comparisons](../../../crates/rsim-api/tests/integration/impact.rs) and [blast radius and sweep limits](../../../crates/rsim-api/tests/integration/blast.rs).

## Inventory and external services

Read [inventory records, sites and site sources](../../../crates/rsim-api/src/inventory.rs) at one version. Repeat the reads if the version changes. Keep `site_source` read-only. A site PUT sets the source to manual. Collection and pin replacement need their own scopes. Test [inventory writes and audit records](../../../crates/rsim-api/tests/integration/inventory.rs) and [SSH pins](../../../crates/rsim-api/tests/integration/ssh_pins.rs), including encoded route segments.

Use the [outbound HTTP client](../../../crates/rsim-api/src/http_client.rs) with bounded bodies, a 15-second timeout and no redirects. Pin GitHub requests to the configured HTTPS host. Reject `localhost` and internal IP literals outside test mode. SSO permits plain HTTP only on loopback.

Verify the [GitHub webhook](../../../crates/rsim-api/src/github.rs) signature over the raw body before decoding the payload. Keep secrets sealed and out of responses. Serialize syncs, read files at the selected commit and save the branch ETag only after a complete sync. Preserve entries whose files could not be read. Remove missing entries only after a complete listing. Keep imported scenarios read-only and report rebase conflicts in `sync_error`. Check [branch and pull request sync](../../../crates/rsim-api/tests/integration/github.rs).

## Bound work and recover from timeouts

Classify new routes in `server::pool`. Engine requests, batches and MCP share 16 permits. Other ordinary requests share 64. UI files need none. Health checks run on the connection task and readiness checks have a separate limit. A 5-second permit wait returns 503 `too_many_queries`. The handler timeout defaults to 60 seconds and returns 503 `time_limit`. Both responses include `Retry-After`. Cancel queued work on timeout. A running handler retains its permit until it finishes.

`server::work_pool` also charges cold twin reads, scenario builds and comparisons to the query pool. For a read of a twin, reserve up to 64 MiB when encoding begins. Reserve response space before a write can commit. Charge draft mutations, Git synchronization and scenario rebases to the query pool. Keep the worker permit until the active handler finishes, including after a timeout or disconnect. Keep query and ordinary read capacity separate. Release unused pages after encoding, then release the remaining charge when the last response slice drops. Check for cancellation between batch items. If an encoder reaches its limit, return HTTP 503 with `resource_limit` and discard the partial response. This includes NDJSON batches, MCP envelopes, CSV and Parquet.

Give each reader its own cancellation signal. A timeout or disconnect releases that reader's demand. A shared producer continues while another reader needs the result. Shutdown withdraws demand from all requests. Attach a new reader to a fresh generation if the last reader has already cancelled the previous one.

Use `rsim_core::work::check` at phase boundaries and `tick` inside loops. Each worker polls at least once per 128 counted iterations. This bounds counted work between polls. A blocking call and worker cleanup can still add time. Propagate the active signal to pool workers and catch a cooperative stop at the owner of the calculation. Drop partial results, release reservations and wake waiters before retrying. Keep the last published model available.

Use `CallLimit::call` for database calls from handlers. The default 5-second budget includes waiting for the connection, connecting and running statements. Exclude a scenario build with `CallLimit::work`. Preserve explicit connection settings and use a separate migration connection without adding a statement timeout. Check [concurrent requests](../../../crates/rsim-api/tests/integration/limits.rs) and [database recovery](../../../crates/rsim-api/tests/integration/outage.rs). The outage tests use `RSIM_TEST_DATABASE_URL` and check that a new request succeeds after the relay stops responding or closes connections.
