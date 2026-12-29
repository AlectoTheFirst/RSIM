# Crate rules and tests

Use the [crate index](../docs/src/content/docs/rsim/crates-and-build.md#crates) and [architecture diagrams](../docs/src/content/docs/rsim/architecture.md) to identify the affected crates. Match each file against the `paths` in the [crate rules](../.claude/rules/).

| Area | Rules | Tests |
|---|---|---|
| Collection and storage | [Collector](../.claude/rules/collect.md), [store](../.claude/rules/store.md) | [Collector replay](../crates/rsim-collect/tests/integration/replay.rs), [snapshot store](../crates/rsim-store/tests/store.rs) |
| Packet sets and forwarding | [Core](../.claude/rules/core.md), [function contract](engineering.md#function-contract) | [Set operations](../crates/rsim-dd/tests/integration/oracle.rs), [packet sets](../crates/rsim-core/tests/integration/explicit_oracle.rs), [forwarding and replies](../crates/rsim-engine/tests/integration/forwarding.rs) |
| Switching | [Ingestion](../.claude/rules/ingest.md), [Layer 2](engineering.md#layer-2) | [Spanning tree](../crates/rsim-ingest/tests/integration/spanning_tree.rs), [frame forwarding](../crates/rsim-engine/tests/integration/layer2.rs) |
| Routing | [Routing](../.claude/rules/routing.md), [route and OSPF guards](../.claude/rules/guard.md) | [OSPF](../crates/rsim-routing/tests/integration/ospf.rs), [BGP convergence](../crates/rsim-routing/tests/integration/bgp_convergence.rs), [route comparison](../crates/rsim-guard/src/tests.rs) |
| What-If | [Scenarios](../.claude/rules/scenario.md) | [CLI edits](../crates/rsim-cli/tests/integration/scenario.rs), [revisions](../crates/rsim-api/tests/integration/scenarios.rs), [forwarding after edits](../crates/rsim-ingest/tests/integration/scenario.rs) |
| CLI, REST and MCP | [Command and response formats](../.claude/rules/contract-cli.md), [API and MCP](../.claude/rules/api.md) | [JSON schemas](../crates/rsim-cli/tests/integration/schema.rs), [HTTP](../crates/rsim-api/tests/integration/api.rs), [MCP over stdio](../crates/rsim-mcp/tests/stdio.rs) |
| Inventory and access | [Inventory](../.claude/rules/inventory.md) | [Devices](../crates/rsim-api/tests/integration/inventory.rs), [authentication](../crates/rsim-api/tests/integration/auth.rs) |
| Clients | [Browser](../.claude/rules/ui.md), [terminal](../.claude/rules/tui.md) | [Browser tests](../ui/test/), [terminal tests](../crates/rsim-tui/tests/integration/) |
| Test networks | [Synthetic topologies](../.claude/rules/topologies.md) | [Test commands and benchmarks](commands.md) |

## Vendor changes

Read the [ingestion rules](../.claude/rules/ingest.md) and the rules for the affected platform.

- Cisco [NX-OS](../.claude/rules/ingest-nxos.md), [IOS-XE](../.claude/rules/ingest-iosxe.md) and [IOS-XR](../.claude/rules/ingest-iosxr.md)
- [VyOS](../.claude/rules/ingest-vyos.md), [UniFi](../.claude/rules/ingest-unifi.md) and [VeloCloud](../.claude/rules/ingest-velocloud.md)
- [Equinix Fabric](../.claude/rules/ingest-equinix.md), [Proxmox VE](../.claude/rules/ingest-pve.md) and [Infrahub](../.claude/rules/ingest-infrahub.md)

Check the command or API request in the [collector](../crates/rsim-collect/src/) against the [collection fixtures](../crates/rsim-collect/tests/fixtures/). Follow the response through the [parser](../crates/rsim-ingest/src/) and its [integration tests](../crates/rsim-ingest/tests/integration/). Check the resulting routes, packets or inventory records against the [documented assumptions](../docs/src/content/docs/rsim/assumptions.md).

If a case is missing, add a synthetic input to the [ingestion fixtures](../crates/rsim-ingest/tests/fixtures/) or the collection fixtures. Keep device captures and credentials outside the checkout.
