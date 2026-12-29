# Engineering requirements

## From input to result

Trace a change through the [architecture](../src/content/docs/rsim/architecture.md) from the collected input to a query result. Use a test that exercises the changed path and another that checks unaffected traffic.

1. Only [the collector](components/collection.md) connects to devices. Persist the sources in the [snapshot store](components/storage.md). The reader and the [ingestion code](components/ingestion.md) work offline. The engine needs no inventory database. Rebuild the immutable twin for a version from its sources.
2. Keep the structural parser and link join independent of vendor syntax. Put defaults and tie breakers in vendor profiles. Classify each stanza. A handled stanza needs a handler that reads it. Preserve its file and line range, VRF and object dependencies through lowering.
3. Check [routing convergence](components/routing.md#bgp-convergence) and [observed routes](components/route-comparison.md) separately. Preserve all four results, `Converged`, `MultipleStableOutcomes`, `NoConvergence` and `Unknown`. An exhausted round limit alone cannot prove a cycle.
4. For a withdrawal or a [scenario edit](components/scenarios.md), compare the incremental build with a full build under equivalent runtime state. Check the installed paths and the resulting queries, including the reply. Repeat after reversing the edit.

## Function contract

Check each [network function](components/network-functions.md#function-contract) against the [contract tests](../../crates/rsim-engine/tests/integration/contract.rs). Exercise every successor, including branches that set or clear different context attributes. Test a change to each object on which the result depends.

Use [packet sets](components/packet-sets.md) for packet operations. Keep the decision diagram representation behind that interface and prefix lookup behind its trait. Keep the original request when a function rewrites a header. Verify the partition within each forwarding alternative and each flood copy. Preserve the session and translation state of each branch for its [reply](components/execution-engine.md#start-and-verify-replies).

Use [virtual delays](../../crates/rsim-core/src/delay.rs). Report the known total as a lower bound when a delay component is missing. Keep packet buffers, checksums, real queues, clocks, randomness and device I/O outside the simulation. Preserve policy and event order. Use a stable order for equal alternatives.

## Evidence and uncertainty

Choose an [outcome](../../crates/rsim-core/src/outcome.rs) for each branch. Include a cause for `Unknown`. Distinguish an incomplete read, an unsupported effect, an exhausted budget and an internal error. If a match is uncertain, use the [definite set and upper bound](../../crates/rsim-core/src/predicate.rs). Keep a decision when the possible continuations agree.

For example, an uncollected forwarding selection can have two candidates. If both deliver, the answer can report delivery. If one drops and the other delivers, report `SelectionNotCollected`. Preserve the assumptions in the trace. Check the [combination rules](components/execution-engine.md#partition-and-combine-results) for each branch kind.

## Layer 2

Use the bridge domain to identify a flood domain. A VLAN number can occur in several bridge domains. Check MAC and ARP entries, client attachments and eligible ports against the snapshot. For a scenario, validate the base tree against its observations before recomputing port roles. Cover changes with [spanning tree](../../crates/rsim-ingest/tests/integration/spanning_tree.rs) and [frame forwarding](../../crates/rsim-engine/tests/integration/layer2.rs) tests.

## Interfaces and side effects

- Keep [contract types](components/cli-and-contracts.md) independent of the engine. Check that the same request against the same snapshot produces identical JSON. Compare the CLI and [MCP](components/mcp.md) responses with the stored answers. Update the [REST contract](components/api.md) and [browser types](components/browser.md) together.
- Respect the Clippy restrictions for the [CLI](../../crates/rsim-cli/clippy.toml), [MCP server](../../crates/rsim-mcp/clippy.toml), [API](../../crates/rsim-api/clippy.toml) and [terminal](../../crates/rsim-tui/clippy.toml). Limit terminal file writes to exports. Use the [scenario folder](../../crates/rsim-scenario/src/folder.rs) for scenario files and keep it outside the store.
- Limit async runtimes in production to collection, inventory and the API server. Keep database timestamps for audit records and sessions. Use monotonic time for rate limits, retries and polling.
- Explain the safety requirements of each unsafe operation and how callers satisfy them.

## Dependencies

Check [workspace dependencies](../../Cargo.toml), enabled features and the lockfile together. Keep test topologies, test helpers and comparison tools such as OxiDD and Batfish out of production dependencies.

- Keep native builds in production limited to `aws-lc-sys` through `aws-lc-rs`. Use the pure Rust features for BLAKE3 and Snappy. Development dependencies such as benchmark tools can compile C.
- Keep `ring` disabled in the TLS and SSH dependencies. Pin `russh` exactly. Preserve the first key exchange offers, `X25519MLKEM768` for TLS and `mlkem768x25519-sha256` for SSH. Enable legacy SSH algorithms only for devices that require them.
- Pin UI and documentation dependencies to exact versions and commit both lockfiles. Pin GitHub Actions to commit SHAs with the release tag in a comment. Pin [container base images](../../Containerfile) by digest. Keep [Compose](../../compose.yaml) compatible with Podman and Docker.
