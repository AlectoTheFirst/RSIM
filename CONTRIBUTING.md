# Contributing to rsim

Find each changed file in the tables below. Follow every matching guide. For example, a change to `pve_estate.rs` needs the ingestion, Proxmox VE and UniFi guides. The test connects a guest on a host bridge to a physical switch.

- Use the [crate list](docs/src/content/docs/rsim/crates-and-build.md#crates) and [architecture diagrams](docs/src/content/docs/rsim/architecture.md) to trace a change across crates.
- Check the [engineering requirements](docs/contributing/engineering.md) and [test instructions](docs/contributing/testing.md). Include the input, expected result and regression test in a pull request.
- Follow the [writing guide](docs/contributing/writing.md) for product text, documentation, comments and reviews.

Use synthetic data in tests and examples. Keep credentials, captures, private hostnames, design notes and benchmark reports outside this repository.

## Components

Paths start at the repository root. `*` matches part of a filename and `**` includes all files under a directory.

| Guide | Paths | Tests |
|---|---|---|
| [Collection](docs/contributing/components/collection.md) | `crates/rsim-collect/**`, `demos/**` | [Replay](crates/rsim-collect/tests/integration/replay.rs), [demo](crates/rsim-collect/tests/integration/demo.rs) |
| [Snapshot storage](docs/contributing/components/storage.md) | `crates/rsim-store/**` | [Store](crates/rsim-store/tests/store.rs) |
| [Ingestion](docs/contributing/components/ingestion.md) | `crates/rsim-ingest/**` | [Joined devices](crates/rsim-ingest/tests/integration/estate.rs), [links](crates/rsim-ingest/tests/integration/links.rs) |
| [TextFSM](docs/contributing/components/textfsm.md) | `crates/rsim-textfsm/**` | [Conformance](crates/rsim-textfsm/tests/integration/conformance.rs) |
| [Routing](docs/contributing/components/routing.md) | `crates/rsim-routing/**` | [OSPF](crates/rsim-routing/tests/integration/ospf.rs), [BGP](crates/rsim-routing/tests/integration/bgp_convergence.rs) |
| [Route comparison](docs/contributing/components/route-comparison.md) | `crates/rsim-guard/**` | [Route and database comparisons](crates/rsim-guard/src/tests.rs) |
| [Decision diagrams](docs/contributing/components/decision-diagrams.md) | `crates/rsim-dd/**` | [OxiDD oracle](crates/rsim-dd/tests/integration/oracle.rs) |
| [Packet sets](docs/contributing/components/packet-sets.md) | `crates/rsim-core/**`, `crates/rsim-functions/src/fib.rs` | [Explicit sets](crates/rsim-core/tests/integration/explicit_oracle.rs) |
| [Network functions](docs/contributing/components/network-functions.md) | `crates/rsim-functions/**` | [Function contract](crates/rsim-engine/tests/integration/contract.rs) |
| [Execution engine](docs/contributing/components/execution-engine.md) | `crates/rsim-engine/**` | [Forwarding and replies](crates/rsim-engine/tests/integration/forwarding.rs), [frames](crates/rsim-engine/tests/integration/layer2.rs) |
| [Scenarios](docs/contributing/components/scenarios.md) | `crates/rsim-scenario/**`, `crates/rsim-ingest/src/scenario.rs`, `crates/rsim-ingest/src/scenario/**`, `crates/rsim-ingest/tests/integration/*scenario.rs` | [Forwarding after edits](crates/rsim-ingest/tests/integration/scenario.rs) |
| [Inventory](docs/contributing/components/inventory.md) | `crates/rsim-inventory/**`, `crates/rsim-api/src/inventory.rs` | [Devices](crates/rsim-api/tests/integration/inventory.rs), [authentication](crates/rsim-api/tests/integration/auth.rs) |
| [CLI and contracts](docs/contributing/components/cli-and-contracts.md) | `crates/rsim-contract/**`, `crates/rsim-cli/**` | [JSON schemas](crates/rsim-cli/tests/integration/schema.rs) |
| [REST API](docs/contributing/components/api.md) | `crates/rsim-api/**` | [HTTP](crates/rsim-api/tests/integration/api.rs) |
| [MCP](docs/contributing/components/mcp.md) | `crates/rsim-mcp/**` | [Standard I/O](crates/rsim-mcp/tests/stdio.rs) |
| [Browser](docs/contributing/components/browser.md) | `ui/**` | [UI tests](ui/test/) |
| [Terminal](docs/contributing/components/terminal.md) | `crates/rsim-tui/**` | [Client and rendering](crates/rsim-tui/tests/integration/) |
| [Test infrastructure](docs/contributing/components/test-infrastructure.md) | `crates/rsim-topologies/**`, `crates/rsim-test-support/**`, `tests/cases.rs` | [Topology queries](crates/rsim-engine/tests/integration/forwarding.rs), [replay](crates/rsim-collect/tests/integration/replay.rs) |

## Changes across components

| Guide | Paths | Tests |
|---|---|---|
| [MCP](docs/contributing/components/mcp.md) | `crates/rsim-contract/src/registry.rs`, `crates/rsim-api/src/handler.rs`, `crates/rsim-api/src/auth.rs` | [HTTP tools](crates/rsim-api/tests/integration/api.rs), [permissions](crates/rsim-api/tests/integration/auth.rs) |
| [Scenarios](docs/contributing/components/scenarios.md) | `crates/rsim-cli/src/scenarios.rs`, `crates/rsim-contract/src/scenario.rs`, `crates/rsim-api/src/scenarios.rs`, `crates/rsim-api/src/github.rs`, `crates/rsim-api/src/whatif_store.rs` | [CLI edits](crates/rsim-cli/tests/integration/scenario.rs), [revisions](crates/rsim-api/tests/integration/scenarios.rs), [GitHub sync](crates/rsim-api/tests/integration/github.rs) |
| [Test infrastructure](docs/contributing/components/test-infrastructure.md) | `crates/rsim-functions/src/tunnel.rs`, `crates/rsim-functions/src/sdwan.rs`, `crates/rsim-functions/src/circuit.rs` | [VXLAN](crates/rsim-engine/tests/integration/tunnel.rs), [SD-WAN](crates/rsim-engine/tests/integration/sdwan.rs), [circuits](crates/rsim-engine/tests/integration/equinix.rs) |
| [Routing](docs/contributing/components/routing.md) | `crates/rsim-ingest/src/ospf/**`, `crates/rsim-ingest/src/bgp*.rs`, `crates/rsim-ingest/src/bgp_build/**`, `crates/rsim-ingest/src/bgp_routes/**` | [OSPF](crates/rsim-ingest/tests/integration/ospf.rs), [next hops](crates/rsim-ingest/tests/integration/bgp_nht.rs) |
| [Network functions](docs/contributing/components/network-functions.md) | `crates/rsim-ingest/src/stp/**`, `crates/rsim-ingest/tests/integration/spanning_tree.rs` | [Spanning tree](crates/rsim-ingest/tests/integration/spanning_tree.rs) |

## Vendor changes

Read the [ingestion guide](docs/contributing/components/ingestion.md) and the guide for each platform in the change. The same guides apply to the corresponding [collector](crates/rsim-collect/src/) and its [fixtures](crates/rsim-collect/tests/fixtures/). Check the command or API request, the parsed state and the resulting route, packet or inventory record against the [documented assumptions](docs/src/content/docs/rsim/assumptions.md).

| Guide | Paths under `crates/rsim-ingest/` | Tests |
|---|---|---|
| [Cisco NX-OS](docs/contributing/vendors/nxos.md) | `src/nxos/**`, `tests/integration/nxos*.rs`, `tests/fixtures/nxos/**`, `examples/nxos_coverage.rs`, `tests/fixtures/ospf/nxos/**`, `tests/fixtures/bgp/routes-nxos.json` | [Cisco NX-OS](crates/rsim-ingest/tests/integration/nxos.rs), [VXLAN](crates/rsim-ingest/tests/integration/nxos_vxlan.rs) |
| [Cisco IOS-XE](docs/contributing/vendors/iosxe.md) | `src/iosxe/**`, `tests/integration/iosxe*.rs`, `tests/fixtures/iosxe/**`, `examples/iosxe_coverage.rs`, `tests/fixtures/ospf/iosxe/**`, `tests/fixtures/bgp/routes-iosxe.txt` | [Cisco IOS-XE](crates/rsim-ingest/tests/integration/iosxe.rs), [links](crates/rsim-ingest/tests/integration/iosxe_links.rs) |
| [Cisco IOS-XR](docs/contributing/vendors/iosxr.md) | `src/iosxr/**`, `tests/integration/iosxr*.rs`, `tests/fixtures/iosxr/**`, `examples/iosxr_coverage.rs`, `tests/fixtures/ospf/iosxr/**`, `tests/fixtures/bgp/routes-iosxr.txt`, `tests/integration/bgp_xr_prepend.rs` | [Cisco IOS-XR](crates/rsim-ingest/tests/integration/iosxr.rs), [OSPF](crates/rsim-ingest/tests/integration/iosxr_ospf_config.rs) |
| [VyOS](docs/contributing/vendors/vyos.md) | `src/vyos/**`, `tests/integration/vyos*.rs`, `tests/fixtures/vyos/**`, `examples/vyos_*.rs`, `tests/fixtures/ospf/vyos/**`, `tests/fixtures/bgp/routes-vyos.json` | [VyOS](crates/rsim-ingest/tests/integration/vyos.rs) |
| [UniFi](docs/contributing/vendors/unifi.md) | `src/unifi/**`, `tests/fixtures/unifi/**`, `tests/integration/estate.rs`, `tests/integration/pve_estate.rs` | [UniFi](crates/rsim-ingest/tests/integration/estate.rs), [Proxmox bridge](crates/rsim-ingest/tests/integration/pve_estate.rs) |
| [VeloCloud](docs/contributing/vendors/velocloud.md) | `src/velocloud/**`, `tests/integration/velocloud*.rs`, `tests/fixtures/velocloud/**` | [VeloCloud](crates/rsim-ingest/tests/integration/velocloud.rs), [lowering](crates/rsim-ingest/tests/integration/velocloud_lower.rs) |
| [Equinix Fabric](docs/contributing/vendors/equinix.md) | `src/equinix/**`, `tests/integration/equinix*.rs` | [Equinix Fabric](crates/rsim-ingest/tests/integration/equinix.rs), [edge](crates/rsim-ingest/tests/integration/equinix_edge.rs) |
| [Proxmox VE](docs/contributing/vendors/proxmox.md) | `src/pve/**`, `tests/integration/pve*.rs`, `tests/fixtures/pve/**` | [Proxmox VE](crates/rsim-ingest/tests/integration/pve.rs), [UniFi switch](crates/rsim-ingest/tests/integration/pve_estate.rs) |
| [Infrahub](docs/contributing/vendors/infrahub.md) | `src/infrahub/**`, `tests/integration/infrahub*.rs` | [Infrahub](crates/rsim-ingest/tests/integration/infrahub.rs) |

## Maintaining the index

Add a row with a guide, a directory pattern and a regression test for each new workspace crate or vendor module. Run `python3 tests/agents/check_contributors.py` from the repository root with Python 3.11 or later. The [CI workflow](.github/workflows/ci.yml) runs this check on pull requests.
