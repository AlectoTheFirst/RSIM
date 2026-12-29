# rsim

[![CI](https://github.com/AlectoTheFirst/RSIM/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AlectoTheFirst/RSIM/actions/workflows/ci.yml)
[![CodeQL](https://github.com/AlectoTheFirst/RSIM/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/AlectoTheFirst/RSIM/actions/workflows/codeql.yml)
[![Docs](https://github.com/AlectoTheFirst/RSIM/actions/workflows/docs.yml/badge.svg?branch=main)](https://alectothefirst.github.io/RSIM/)
[![Release](https://img.shields.io/github/v/release/AlectoTheFirst/RSIM)](https://github.com/AlectoTheFirst/RSIM/releases/latest)
[![License](https://img.shields.io/github/license/AlectoTheFirst/RSIM)](LICENSE)

rsim is a high-performance network simulation and verification engine written in Rust. It compiles device configurations and operational state into a graph of virtual network functions, forming an in-memory digital twin of an entire multi-vendor network.

Each virtual network function implements a specific part of a device's behaviour, from Ethernet switching and routing to stateful firewall inspection, NAT and tunnel encapsulation. rsim connects these functions across devices and vendors, computes OSPF and BGP convergence and validates the resulting forwarding state against the operational network.

The engine uses binary decision diagrams (BDDs) to process packet sets symbolically. A single query can evaluate entire address spaces and port ranges, including every forwarding alternative and its return path, while preserving individual firewall sessions and address translations.

[Documentation](https://alectothefirst.github.io/RSIM/) | [How rsim works](https://alectothefirst.github.io/RSIM/rsim/overview/) | [Feature support by platform](https://alectothefirst.github.io/RSIM/rsim/feature-support/) | [Releases](https://github.com/AlectoTheFirst/RSIM/releases)

## What-If simulation

Network engineers can modify configurations, withdraw routes, simulate infrastructure failures and evaluate maintenance scenarios entirely in memory. Incremental recomputation allows rsim to reuse unaffected parts of the digital twin and determine how changes affect connectivity, segmentation and redundancy across the network.

The [What-If module](https://alectothefirst.github.io/RSIM/rsim/what-if/) supports layered scenarios built on any collected network snapshot. [Individual layers](https://alectothefirst.github.io/RSIM/rsim/what-if/#edit-kinds) can contain configuration patches, topology changes, routing policy modifications and simulated failures. Layers can be enabled and disabled independently to evaluate individual changes and their combined effects.

rsim recalculates routing and forwarding behaviour after each change and compares the resulting digital twin against its original snapshot.

- [Blast radius analysis](https://alectothefirst.github.io/RSIM/rsim/what-if/#blast-radius-and-sweep) identifies affected traffic, newly reachable destinations, lost connectivity and changes in forwarding paths.
- [Failure sweeps](https://alectothefirst.github.io/RSIM/rsim/what-if/#blast-radius-and-sweep) systematically simulate individual and simultaneous link failures to identify weaknesses in network redundancy.
- [Maintenance simulations](https://alectothefirst.github.io/RSIM/rsim/what-if/#macro) model device drains through OSPF cost changes and BGP graceful shutdown, revealing traffic that continues to depend on the affected infrastructure.
- [Guardrail suites](https://alectothefirst.github.io/RSIM/rsim/what-if/#guardrail-suites) verify reachability, network isolation and stateful path symmetry against predefined requirements.
- [Impact reports](https://alectothefirst.github.io/RSIM/rsim/what-if/#impact-report) compare scenario results against the baseline, distinguishing confirmed changes from outcomes that require additional evidence.

Scenarios are [versioned](https://alectothefirst.github.io/RSIM/rsim/what-if/#revisions), can be combined with guardrail suites and integrated into [GitHub pull request workflows](https://alectothefirst.github.io/RSIM/rsim/rest-api/#github-sources) to evaluate proposed network changes before deployment.

## Network analysis

| Analysis | What rsim shows |
|---|---|
| [Reachability](https://alectothefirst.github.io/RSIM/rsim/browser-ui/#set-traces) | Which address and port combinations reach a service, which drop and which depend on the choice of equal-cost path. |
| [Packet traces](https://alectothefirst.github.io/RSIM/rsim/browser-ui/#tcp-traces) | ACL matches, NAT translations and firewall sessions in both directions, with the configuration lines or table rows behind each decision when available. |
| [Topology](https://alectothefirst.github.io/RSIM/rsim/browser-ui/#topology-layers) | The physical ports and links along a path, with overlays for BGP sessions, OSPF adjacencies and VXLAN, WireGuard or SD-WAN tunnels. |
| [Routing](https://alectothefirst.github.io/RSIM/rsim/assumptions/#how-rsim-decides) | Differences between computed and collected routes and OSPF link-state databases. |

A trace can end in `Deliver`, `Drop`, `Exit` or `Unknown`. An `Exit` identifies where traffic leaves the model. Delivery beyond that point is unverified. Missing data or unsupported behaviour produces `Unknown` with [a reason](https://alectothefirst.github.io/RSIM/rsim/assumptions/#fail-closed-unknown-cases) for the affected packets. The rest of the query can still return a definite result.

## Explore the demo network

The [enterprise demo](demos/README.md) contains three collection cycles from 40 simulated devices across Frankfurt and Paris. It includes a campus, a VXLAN EVPN fabric and two WAN routers at each site. No device credentials or database are required.

From the repository root, use Rust 1.99 or later. Leave `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY` unset so the demo uses its own keys. Keep the same shell open for the examples.

```sh
data="$(mktemp -d)/rsim"
cargo run --locked -p rsim-collect -- --data "$data" init-keys
cargo run --locked -p rsim-collect -- --data "$data" seed --demo demos/enterprise
```

### Test a WAN failure

Trace a TCP connection from a Paris workstation to the Frankfurt web shop on the newest snapshot. Repeat the query with one of the two WAN links down.

```sh
rsim_demo_shop_path() {
  cargo run --locked -p rsim-cli -- path "store:$data" \
    --source.ip 10.22.110.21 --source.port 40000 \
    --destination.ip 10.11.10.11 --destination.port 443 \
    --network.transport tcp "$@"
}

rsim_demo_shop_path
rsim_demo_shop_path --down fra-wan2:TenGigE0/0/0/0
```

Both runs deliver the request through VLAN 10 on `fra-dc-leaf1` and the reply to Paris. In the second run, the BGP session between `fra-wan2` and `par-wan2` goes down. The surviving link between `fra-wan1` and `par-wan1` keeps routes to both endpoints. The stored snapshot stays unchanged.

### Topology over MCP

Follow the [MCP setup](https://alectothefirst.github.io/RSIM/rsim/mcp/#setup) to build and register `rsim-mcp` with a stdio client. For `--store`, use the absolute path printed by `echo "$data"`. To inspect the physical links one hop from the switch that delivered the request, call `get_topology` with these arguments.

```json
{"topology":"store","around":"fra-dc-leaf1","hops":1,"layers":["physical"]}
```

The result includes both Frankfurt spine switches, `fra-dc-spine1` and `fra-dc-spine2`.

| Tool | Arguments | Result |
|---|---|---|
| `get_topology` | `topology` and optional `devices`, `around`, `hops`, `level`, `layers`, `claims`, `protocol` and `family` | The topology graph of the scope |

## Collect from a network

`rsim-collect` reads VyOS, Cisco NX-OS, IOS-XR and IOS-XE over SSH. It uses HTTPS for UniFi, VeloCloud SD-WAN, Equinix Fabric and Network Edge, and Proxmox VE. [Infrahub](https://alectothefirst.github.io/RSIM/rsim/collection/#infrahub) can supply cabling, patch panels and site assignments.

Use an [env file](https://alectothefirst.github.io/RSIM/rsim/collection/#vendor-environment-keys) for standalone collection or the [PostgreSQL inventory](https://alectothefirst.github.io/RSIM/rsim/collection/#postgresql-inventory) to manage devices, credentials and schedules in the browser. A single collector can reach some devices directly and others through [SSH jump hosts](https://alectothefirst.github.io/RSIM/rsim/remote-collection/). Run one writer per store.

### Snapshot keys

For a new instance, [provision its snapshot keys](https://alectothefirst.github.io/RSIM/rsim/deployment/#snapshot-keys) before the first collection. The collector and all readers need `envelope.cms` and `private.key`. Keep recovery copies of both files separate from the encrypted snapshots. Losing either file prevents recovery.

The collector keeps 30 days of history by default. With PostgreSQL, change the period in Inventory under Collection and retention. [Snapshot management](https://alectothefirst.github.io/RSIM/rsim/snapshot-management/) covers pruning, backup, restore and offline conversion of v0.1.23 stores.

## Run rsim

- The [CLI](https://alectothefirst.github.io/RSIM/rsim/cli/) reads a store directly. Use JSON for automation or export tables as CSV or Parquet.
- [Connect an AI agent](https://alectothefirst.github.io/RSIM/rsim/ai-agents/) to a local store or a shared instance. The [rsim skill](.agents/skills/rsim/SKILL.md) covers path queries, failed collections and network changes.
- `rsim-api` serves the [browser UI](https://alectothefirst.github.io/RSIM/rsim/browser-ui/), [REST API](https://alectothefirst.github.io/RSIM/rsim/rest-api/) and MCP over HTTP. The [terminal UI](https://alectothefirst.github.io/RSIM/rsim/tui/) connects to the same API. See the [API reference](https://alectothefirst.github.io/RSIM/rsim/api-reference/) for request and response schemas.
- For a shared instance with sign-in, use [Compose](https://alectothefirst.github.io/RSIM/rsim/deployment/#containers) or the [Helm chart](https://alectothefirst.github.io/RSIM/rsim/deployment/#kubernetes). Use the same release tag for the [`rsim`](https://github.com/AlectoTheFirst/RSIM/pkgs/container/rsim) and [`rsim-collect`](https://github.com/AlectoTheFirst/RSIM/pkgs/container/rsim-collect) images.

For development, see the [contributor guides and tests by component and vendor](CONTRIBUTING.md), [architecture diagrams](https://alectothefirst.github.io/RSIM/rsim/architecture/) and [workspace build and test commands](https://alectothefirst.github.io/RSIM/rsim/crates-and-build/). The [global demo generator](https://alectothefirst.github.io/RSIM/rsim/collection/#global-demo-size) creates synthetic networks with up to 50,000 endpoints.

## License

[Apache-2.0](LICENSE)
