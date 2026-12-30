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

The main test job runs `cargo nextest run --workspace --locked --profile ci`. Separate jobs run the engine suite with `--features sweep-check` and `--features sweep-each-step`. These features exercise a sweep at each step with different slot reuse settings.

Deep verification runs the `deep` profile for property tests and checks release builds with `dd-check` and `contract-check`. The slow end-to-end job runs the ignored cases with `cargo nextest run --workspace --locked --profile ci --run-ignored ignored-only`. The full commands and environment are in `.github/workflows/ci.yml` and `.github/workflows/nightly.yml`. The profiles are in `.config/nextest.toml`.
