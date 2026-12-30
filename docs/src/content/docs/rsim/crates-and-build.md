---
title: Building and testing
description: The 19 Cargo workspace crates and the build, test, lint and benchmark commands.
---

## Crates

The Cargo workspace holds 19 crates. The [module diagram](/RSIM/rsim/architecture/#modules) shows how data moves between them.

| Crate | Contents |
|---|---|
| `rsim-core` | Packets, packet sets, context, flow state, outcomes and traces |
| `rsim-dd` | Reduced ordered binary decision diagrams with complement edges for the packet sets |
| `rsim-functions` | The network functions for forwarding, layer 2, routing, ACL, firewall policy, NAT, sessions, tunnels, multicast, SD-WAN, circuits and host ports |
| `rsim-engine` | The twin, the executor, verdict aggregation and the return path |
| `rsim-store` | The snapshot store format, writer, reader and prune |
| `rsim-collect` | SSH and HTTPS transports, jump hosts, proxies and 9 sources covering 8 forwarding platforms and Infrahub |
| `rsim-ingest` | The stanza reader, the coverage report, the link join, the lowering of each vendor and what-if scenario builds |
| `rsim-routing` | The OSPF and BGP calculations, route installation with recursive next-hop resolution, redistribution, VRF leaking, EVPN import and convergence detection |
| `rsim-guard` | The comparison of computed route tables and OSPF databases against collected state |
| `rsim-scenario` | Named scenario files, revisions, layer edits and the scenario folder |
| `rsim-textfsm` | A TextFSM engine, the ntc-templates index and the NX-OS, IOS-XR and IOS-XE templates |
| `rsim-topologies` | The hand-built topologies for tests and benchmarks |
| `rsim-test-support` | The shared helpers of the integration tests |
| `rsim-contract` | The contract types, the table and claim catalogs, and the operation registry with JSON Schemas |
| `rsim-cli` | The command `rsim` |
| `rsim-api` | The REST API with its OpenAPI 3.1 contract, the Streamable HTTP MCP endpoint, the browser UI and sign-in |
| `rsim-mcp` | A Model Context Protocol server on stdio |
| `rsim-tui` | The terminal client of `rsim-api` |
| `rsim-inventory` | The inventory and sign-in database in PostgreSQL for device groups, devices, credentials with sealed secrets, routes, Equinix bindings, users, API tokens, scenarios, drafts, guardrail suites, GitHub sources and the audit log |

## Build

Rust 1.99 or later is required.

| Task | Command |
|---|---|
| Build | `cargo build --workspace --locked` |
| Check all targets | `cargo check --workspace --all-targets --locked` |
| Workspace tests except ignored cases | `cargo test --workspace --locked` |
| One test module | `cargo test --locked -p rsim-engine --test integration forwarding::` |
| One test | `cargo test --locked -p rsim-engine --test integration forwarding::guest_to_dns_on_tcp_80_is_denied_by_the_default_action` |
| Layer 2 forwarding | `cargo test --locked -p rsim-engine --test integration layer2::` |
| VXLAN tunnels | `cargo test --locked -p rsim-engine --test integration tunnel::` |
| Equinix Fabric circuits | `cargo test --locked -p rsim-engine --test integration equinix::` |
| Decision diagrams | `cargo test --locked -p rsim-dd` |
| Decision diagram validator | `cargo test --locked -p rsim-dd --release --features dd-check` |
| TextFSM conformance | `cargo test --locked -p rsim-textfsm` |
| Lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Format check | `cargo fmt --all -- --check` |
| Path query benchmark | `cargo bench --locked -p rsim-engine --bench single_path` |
| Set query benchmark | `cargo bench --locked -p rsim-engine --bench set_query` |
| Memory per device | `cargo bench --locked -p rsim-engine --bench memory` |
| Decision diagram operations | `cargo bench --locked -p rsim-dd --bench ops` |
| Routing benchmark | `RSIM_ROUTING_SITES=1 cargo bench --locked -p rsim-routing --bench routing` |
| Scenario build benchmark | `cargo bench --locked -p rsim-collect --bench delta` |

### Compare benchmark runs

Run one timed benchmark at a time. Set `RSIM_BENCH_FIXTURE` to the input revision and `RSIM_BENCH_ORDER` to the position of each process in the run. Alternate the order of the revisions. Set `RSIM_BENCH_REVISION` for binaries run outside their build checkout and `RSIM_BENCH_PROFILE` when overriding the Cargo profile. Fix `RAYON_NUM_THREADS` and the benchmark worker counts. Keep each process output in a separate file.

Use `RSIM_SCALE_COUNT=0`, `RSIM_ROUTING_COUNT=0`, `RSIM_OSPF_COUNT=0` or `RSIM_DELTA_COUNT=0` for timing. The scale and routing heap caps apply only to counted runs. Set the corresponding variable to `1` for a separate allocation run. For external sampling set `RSIM_BENCH_SAMPLE=1` on an uncounted process. Use `RSIM_ROUTING_CASE=repeat` with `--features bgp-metrics` for the repeated BGP control.

For example, compare the first FIB page with `python3 .github/ci/bench_report.py 'fib JSON page' us --before old.log --after new.log`. Use `peak_bytes` with the allocation logs. The report rejects mixed instrumentation, different fixtures and changed row counts. A page reports its returned rows and total matches separately. The complete export follows each cursor.

## Browser and documentation

Run the commands from the workspace root. Build the browser before compiling `rsim-api`. The binary embeds `ui/dist`. Set `RSIM_UI_REQUIRED=1` to fail the build if the UI is missing.

| Task | Command |
|---|---|
| Install browser dependencies | `npm --prefix ui ci` |
| Check the generated OpenAPI types and query fields | `npm --prefix ui run api:check` |
| Generate the types and fields after an API change | `npm --prefix ui run api` |
| Test the browser | `npm --prefix ui test` |
| Check types and build the browser | `npm --prefix ui run build` |
| Install documentation dependencies | `npm --prefix docs ci` |
| Build the site and API reference in `docs/dist` | `npm --prefix docs run build` |

For browser development, start `cargo run --locked -p rsim-api -- --allow-origin http://localhost:5173` and run `npm --prefix ui run dev` in another terminal. Vite proxies `/v1` requests to port 8787. Run `npm --prefix docs run dev` to preview the documentation.

## CI checks

CI tests the merge tree of a pull request when it is ready for review. The workspace job runs `cargo nextest run --workspace --locked --profile ci`. Changes to the engine and its dependencies also run the sweep checks with and without slot reuse. The `check` job requires each applicable job to pass.

Changes confined to Markdown and `docs/` skip the workspace, images, chart, dependency audit and CodeQL checks. The skill examples in `.agents/skills/rsim/examples/` require the full checks. CI still checks the contributor guides, skill discovery and CI policy and scans the commits for secrets.

A version-only pull request must increase the stable workspace version and update exactly the 19 local package versions in `Cargo.lock`, the OpenAPI version, both Helm versions and the two release references in the deployment guide. The OpenAPI JSON contract suffix must stay the same. Any additional edit to this release change requires full CI.

The version checks cover the package versions, generated UI bindings, browser tests and build, OpenAPI export, ETags, embedded UI, CLI version and MCP server identity and snapshot reloads. Security, chart, documentation and image checks still run. The two engine sweeps and the full workspace test run are skipped for this case.

After a code change merges, CI checks that the Git tree matches a successful pull request run. It scans the full history for secrets. CodeQL also runs on code changes to `main` and on its daily schedule.

Deep verification runs daily at 02:17 UTC. Apply the `full-checks` label to test the current pull request once. Apply it again after removing it to request another run. A manual run of `.github/workflows/nightly.yml` accepts these scopes.

| Scope | Checks |
|---|---|
| `deep-oracles` | 2,000 cases per decision diagram, packet and engine property, 1,000 per engine property with `sweep-check` and the two frame comparisons with `RSIM_DEEP_TESTS=1` |
| `slow-e2e` | The ignored API, collector and ingestion tests and the serial million-key EVPN test in release mode |
| `release-invariants` | The release suites with `dd-check` and `contract-check` |
| `all` | All three scopes |
