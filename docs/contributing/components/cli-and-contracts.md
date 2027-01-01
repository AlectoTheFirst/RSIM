# CLI and contracts

## Change an operation

Keep [`rsim-contract`](../../../crates/rsim-contract/Cargo.toml) independent of the engine. Define the [arguments](../../../crates/rsim-contract/src/args.rs), result types and [errors](../../../crates/rsim-contract/src/error.rs) there. Convert engine values in [`rsim-cli`](../../../crates/rsim-cli/src/json.rs). Keep the [CLI flags](../../../crates/rsim-cli/src/main.rs), [query parser](../../../crates/rsim-cli/src/args.rs) and [user guide](../../src/content/docs/rsim/cli.md) consistent.

The [operation registry](../../../crates/rsim-contract/src/registry.rs) associates a command with its [HTTP route](api.md), MCP tool and schemas. Set `layers` for operations that accept `down`. With scenario support, `tool_input` also adds `scenario` to those tools. Classify scenario writes as `ScenarioWrite`. Check tool availability with and without scenario and suite stores. An impact report can run without a suite.

Keep [source lines](../../../crates/rsim-cli/src/sources.rs) within the indexed text spans and mask secrets. A [row span](../../../crates/rsim-cli/tests/integration/span_index.rs) grants no access to lines. The [configuration commands](../../../crates/rsim-cli/src/config.rs) can return secrets in clear text. Keep both configuration operations out of MCP. Check [configuration output](../../../crates/rsim-cli/tests/integration/config.rs) separately from trace output.

## Preserve query results

Keep the [version 2 JSON](../../../crates/rsim-contract/src/json.rs) deterministic. Check the normalised query echo and both [path](../../../crates/rsim-cli/src/query.rs) and [set](../../../crates/rsim-cli/src/set_query.rs) defaults. Preserve the original and current headers of each packet. A description that exceeds 4,096 members or ranges gives `invalid_query`. A failure to compute the description gives `internal`.

Full and brief answers list the first 1,024 forward branches. The replies of those branches share a separate budget of 1,024 branches in reply order. Preserve `branches_cut` with the listed and total counts. Set `branches_overflow` when the count overflows. Include `session` only for a matched reply session. Compute each round trip from its forward path and the return that reaches the sender.

For a path-dependent result, keep every possible outcome in `verdict_kinds`, including outcomes beyond the branch list. An `exit` has reason code `exited` and detail `<device> <interface>`. The [text summary](../../../crates/rsim-cli/src/text.rs) must explain that delivery beyond the exit is unverified. Check [forwarding groups](../../../crates/rsim-cli/tests/integration/forwarding.rs) with multiple access paths, tunnels and distinct source translations.

## Load the same snapshot for a comparison

Use the [twin identifier](../../../crates/rsim-contract/src/twin.rs) in each answer. Snapshot names use the UTC second of the manifest time. Keep cycle numbers inside the store. Preserve layer order in the hash of an unnamed scenario. Include enabled edit labels and the scenario name in the identity of a [named scenario](scenarios.md). Use `ScenarioRef::parse` for named scenarios. Keep built-in topologies behind `test-fixtures`.

Use the [query service](../../../crates/rsim-cli/src/service.rs) to execute a validated request on its pinned model. Derive the answer, drawing and comparison from the same execution. Reuse an answer across assertions only within one impact request after validating each input. A [compact trace](../../../crates/rsim-cli/src/json/compact.rs) must expand to the full result with identical ordering, limits, source references and reply associations.

The [loader](../../../crates/rsim-cli/src/model.rs) accepts repeated `--down` layers or a named scenario pinned to its base. Reject combinations of the two. The CLI option `--edge` marks an unlinked routed interface as an exit for one path or set query. Include these marks in the twin identity. Check that [query options](../../../crates/rsim-cli/tests/integration/scenario.rs) leave the store unchanged. Route named scenario writes through the [scenario store](../../../crates/rsim-cli/src/scenarios.rs).

Impact and blast radius use `load_layered_on`. Sweeps use `load_for_sweep` and build each member on the held snapshot with `load_on`. Share unchanged functions, the snapshot lock and the store keys. Cache a scenario base only after a successful build. Compare [answers from held and full builds](../../../crates/rsim-cli/tests/integration/delta.rs) byte for byte, including after withdrawals and edits to backup routes. Check [restored snapshots](../../../crates/rsim-cli/tests/integration/restore.rs) for equivalent answers, spans and rows.

Once the snapshot weight is known, check the minimum model budget before waiting for a build permit. Include a pinned comparison even when another caller supplied the completed model. Reserve the actual work under the preparation lock and keep snapshot reads available after a refusal.

The route weight includes room for a summary of each trie node and a compact comparison index when the computed table has extra prefixes. Building either index on a query leaves the model weight unchanged. Use `heap_bytes` to measure the allocated route storage.

## Add a table or change a join

Define the key, column types and semantics in the [table catalogue](../../../crates/rsim-contract/src/table.rs). Build each [table](../../../crates/rsim-cli/src/tables.rs) on first use in a twin. Preserve key order in the [Arrow dictionary columns](../../../crates/rsim-cli/src/frame.rs). Filter distinct values, use the row number to break sort ties and materialise JSON only for returned rows. Compare indexed selections, pages and exports with the [reference implementation on JSON rows](../../../crates/rsim-cli/src/frame/tests.rs).

For [FIB pages](../../../crates/rsim-cli/src/tables/fib.rs), share the ordered function and VRF identifiers only within the same immutable function map. A natural page resolves the groups intersecting its row interval. Keep the requested filters, projections and ordering local to each scan. Interleave equal device and VRF keys by prefix and function.

For `interfaces`, `routes`, `mac` and `arp`, reuse [device frames](../../../crates/rsim-cli/src/tables/collected.rs) only when the store, table, device, row locations, schema versions and stale sections match. Exclude stale rows from each affected table. A twin without a store has no collected rows. An unreadable table gives a `store` error. Test [partial and failed reads](../../../crates/rsim-cli/tests/integration/collected_tables.rs) even when the store retains the same rows.

Recompute joins for each twin after combining device frames. A changed device can affect the peer, host or next hop of another device. Resolve abbreviated Cisco interface names only when the type and number identify one interface. A missing or ambiguous match gives null with `not_found` or `ambiguous`. With no input, both the value and reason are null. Preserve each fact's store device and spans. Check row identity for [guest NICs](../../../crates/rsim-cli/tests/integration/pve.rs), [fabric connections](../../../crates/rsim-cli/tests/integration/equinix.rs) and [SD-WAN paths](../../../crates/rsim-cli/tests/integration/velocloud.rs).

- [Search](../../../crates/rsim-cli/tests/integration/search.rs) uses column semantics. Include exact device aliases from the snapshot manifest before falling back to substring matches. Use longest prefix matching for addresses in `fib` and `routes`. Match the address before `@` in a next hop. Return groups in catalogue order with counts and the first 20 matching rows in key order.
- Export every matching row in selection order without a limit or cursor. CSV uses CRLF, an empty field for null, `""` for empty text and JSON for lists. Parquet uses nullable columns and Snappy compression.
- [Table differences](../../../crates/rsim-cli/tests/integration/table_diff.rs) ignore `source_span` columns. Within each key, pair equal rows first. A single remaining row on each side gives a change with `before`. Report other unmatched rows as additions or removals. Preserve the counts across pages.

## Evaluate a claim

Declare the scope and required data in the [claim catalogue](../../../crates/rsim-contract/src/claim.rs). Build [evidence](../../../crates/rsim-cli/src/claims.rs) for the selected devices, the functions on the query paths or the whole twin. One refuted row refutes the claim. Otherwise an unknown row or no rows gives `unknown`. Explain omissions in `detail`.

| Claim | Evidence to check |
|---|---|
| `reachable` and `isolated` | Evaluate each summary part. Delivery on every path confirms reachability. A drop refutes it. Drops on every path confirm isolation. Delivery or exit refutes it. An exit alone leaves reachability unknown. |
| `stateful-symmetry` | Each return must reach the original sender through the same set of devices that created or matched sessions or translated addresses. A drop or wrong recipient gives `reply_fails`. Different stateful devices give `asymmetric`. Otherwise an unverified, missing or unknown return leaves the result unknown. A TCP reset with no automatic reply confirms the expected absence of a reply. |
| `path-mtu` | Check link ends and the path MTU of requests and replies. With a minimum, include open egresses. A mismatch or an MTU below the minimum refutes the claim, even when the low value is an upper bound. An upper bound alone cannot confirm it. Without a minimum, check for a tunnel MTU below the known outside MTU. |
| `rib-fib-agree` | Retain VRF scope. Differences and one-sided routes refute. Seeds and uncomputed routes are unknown. Distinguish `not_compared` from `not_in_twin`. |

Bound path evidence before expanding shared branches. If `forward_paths * (1 + largest_reply)` exceeds 4,096 or overflows, report abbreviated evidence as unknown. Check reachable terminal edges and each distinct reply for a counterexample. An unknown flood copy refutes `no-unknown` even when the summary records delivery. A dropped reply or a return to another known endpoint refutes `stateful-symmetry`. Evaluate reachability and isolation from the complete summary.

For [BGP claims](../../../crates/rsim-cli/tests/integration/bgp_claims.rs), resolve each requested device identifier in each twin before filtering peer rows. Count an absent or ambiguous identifier once and block validation even when the suite expects unknown. Keep independent refutations. Exclude shutdown neighbours. Check external peers for `bgp-peers-up` and omit them from `bgp-peers-agree`. A missing session refutes only with complete coverage of the VRF and every active family. One established family cannot confirm a dual-stack peer. Apply scenario session changes before combining evidence.

Check source addresses, listen ranges, AS numbers and address families in both directions. Require complete configuration before inferring a missing peer. An inheritance gap that could hide shutdown prevents a refutation. Compare VyOS prefix counts separately by direction and family. Skip a direction with missing counts or a receiver import filter or prefix limit. Conflicting samples or unequal comparable counts leave the result unknown.

## Compare answers and scenarios

Compare from `against` to the candidate. [Answer and claim differences](../../../crates/rsim-cli/src/diff.rs) ignore `provenance` recursively. Pair evidence by subject and branches by their ordered alternatives and flood copies. Pair equal branches and replies first, then pair remaining branches by index. Retain the first differing step and reply differences. Check [full and brief comparisons](../../../crates/rsim-cli/tests/integration/answer_diff.rs) for cuts on either side. A forward cut makes both paths and replies incomplete.

The [blast radius](../../../crates/rsim-cli/src/blast.rs) compares the union of both inputs in one packet arena. Copy sets with `copy_to`. Treat uncovered packets as having no result. An arena fault gives `internal`. Compare complete summary verdicts without provenance. Group brief paths by first function. An abbreviated baseline cannot establish a new symmetry regression.

Match each failed return to at most one earlier occurrence on the same original packets, path and copy. A moved source line or a different branch index leaves the result unchanged. Retain the spans on the evidence row. Count new failures before limiting the list.

Pair equal packet regions first. In a fresh comparison arena, skip a remaining pair only when every packet on each side has a known, different original address in the same field. Preserve candidate order and intersect the remaining pairs. Count and sort all causes before rendering the requested rows. Compare fresh and repeated probes with `cargo bench --locked -p rsim-cli --features test-fixtures --bench regions`.

For forwarding changes, compare full paths. With equal verdict kinds, check the entry point, devices, flood and ordered functions before reasons. Different reasons give `reason_changed`, even for two unknowns. Changed sources or assumptions alone give `evidence_changed`. Reserve `recovered` for newly proven delivery. An added exit or a removed flow gives `changed`.

Filter [sweep targets](../../../crates/rsim-cli/tests/integration/blast.rs) by device and port before counting combinations at the requested depth. Default to one logical failure. Test physical members and combined failures too. A preview or an over-limit request runs no members. The [member limits](../../../crates/rsim-contract/src/blast.rs) default to 64 for CLI and stdio MCP and 16 for HTTP and HTTP MCP. The respective maxima are 1,024 and 32. Report a refused build per member. A proven change takes priority. An incomplete comparison with no proven change gives `unknown`.

## Check suites and impact

Validate [suite files](../../../crates/rsim-cli/src/suites.rs) against version 1. Reject duplicate assertion names and unknown claims. A suite folder is read-only. Return `invalid_suite` for an invalid file and `unknown_suite` for a missing suite. The [expected result](../../../crates/rsim-contract/src/suite.rs) defaults to `confirmed`. A match passes. An unexpected unknown stays unknown. Other mismatches fail. A failure takes priority over an unknown.

The [impact report](../../../crates/rsim-cli/src/impact.rs) separates confirmed changes, uncertain results and unchanged scope. Group uncertainty by cause and required data. Preserve separate spanning tree reasons for link loss and topology changes. Retain route totals even at a zero row limit. Report forwarding changes once per distinct suite query under its first assertion. A null change list means the comparison is incomplete.

Test [candidate results and regressions](../../../crates/rsim-cli/tests/integration/impact.rs) separately. A pass that becomes a failure fails the regression gate. Otherwise an unknown candidate assertion or a failure against an unknown baseline gives an unknown gate. An existing failure alone passes the gate. The CLI uses the gate for the impact exit code. Claims, suites and impact use 0 for success, 1 for refutation or failure and 3 for unknown. Path and set queries return 0 for answers including `Drop` and `Unknown`, 1 for query errors and 2 for usage errors.

## Verify the published formats

Start with the affected [integration module](../../../crates/rsim-cli/tests/integration/main.rs), for example `cargo test --locked -p rsim-cli --test integration schema::`. The [schema tests](../../../crates/rsim-cli/tests/integration/schema.rs) validate each stored answer and compare bytes after a JSON round trip. They check path and set flags against the typed arguments and CLI options. Check [MCP over stdio](../../../crates/rsim-mcp/tests/stdio.rs) and the [API test](../../../crates/rsim-api/tests/integration/api.rs) for the committed [OpenAPI document](../../../crates/rsim-api/openapi.json).

Follow the [stored answer checks](test-infrastructure.md#check-stored-answers) for fixture flags, output formats and regeneration.

For table performance, compare the first lookup with later lookups in the [frame benchmark](../../../crates/rsim-cli/benches/frame.rs). Keep `RSIM_FRAME_DEVICES` and `RSIM_FRAME_ROWS` fixed. Use `RSIM_SCALE_PHASES` in the [scale benchmark](../../../crates/rsim-cli/benches/scale.rs) to measure the twin build, path and set queries and `fib` requests separately.

For the incremental heap cost of one full route table, run `RSIM_SCALE_PHASES=fulltable` with `RSIM_SCALE_FULL_ROUTERS=0` and `1` in separate processes. Both controls generate two sites with the same ordinary routes and policies. Repeat each size and alternate which runs first. Verify the difference in total route counts equals the number of unique full-table routes. Compare equal-size runs for noise before dividing the live heap difference by the added routes. Report peak heap and process RSS separately.
