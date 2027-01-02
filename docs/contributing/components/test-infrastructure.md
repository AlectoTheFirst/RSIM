# Test infrastructure

## Choose a fixture

Use [`rsim-topologies`](../../../crates/rsim-topologies/src/lib.rs) for a hand-built forwarding graph. Use [`rsim-test-support`](../../../crates/rsim-test-support/src/lib.rs) for shared integration helpers, synthetic device inputs and snapshot stores. Keep both out of production dependency trees. The [CLI](../../../crates/rsim-cli/Cargo.toml) enables named topologies through `test-fixtures`. [CI](../../../.github/workflows/ci.yml) checks normal dependencies without this feature.

Add a test to an existing topic or register its module in the crate's [integration test binary](../../../crates/rsim-engine/tests/integration/main.rs). Share immutable twins and stores once per test binary with [`OnceLock`](../../../crates/rsim-engine/tests/integration/set_mode.rs). Build them outside property test cases. Give each test that changes a store its own temporary directory. Limit new calls to `rsim_collect::demo::seed` to the [demo tests](../../../crates/rsim-collect/tests/integration/demo.rs).

Keep each Tier 1 test under 5 seconds. Mark multi-second end-to-end tests with `#[ignore = "slow-e2e"]`. Limit real sleeps to 100 ms. For longer waits, use a short test timeout or a paused Tokio clock with `tokio::time::advance`.

Register each property, ignored test and deep frame comparison in the [suite manifest](../../../.github/ci/suites.toml) with its nextest binary ID and full test name. Run `python3 .github/ci/suites.py inventory` to check the registrations against the workspace. Run a selection with `python3 .github/ci/suites.py` followed by `properties`, `sweep`, `frames`, `slow` or `evpn`. Use `frames-and-slow` to compile the frame comparisons and the slow tests together.

## Build a topology

Put each topology in its own module. Use [`Dev`](../../../crates/rsim-topologies/src/builders.rs) to qualify function IDs by device and attach synthetic source spans. Its `routes` helper builds a single VRF and `nexthop` assumes a complete neighbour table. The `endpoint` helper expects `<device>/in/<interface>` and assumes a connected `/24`. Use `add_host` to register the endpoint, client attachment and edge interface together. Keep [fixture profiles](../../../crates/rsim-topologies/src/profiles.rs) separate from verified vendor defaults.

Only register a topology in [`BUILTIN`](../../../crates/rsim-topologies/src/lib.rs) when tests need to load it by name. Preserve the order of `names()`. Every registered twin must build and every function must have a device. Check the same order in the [CLI queries](../../../crates/rsim-cli/tests/integration/cli.rs) and [MCP stdio cases](../../../crates/rsim-mcp/tests/stdio.rs). Pass the bare name to `builtin(name)`. The [JSON identifier](../../../crates/rsim-contract/src/twin.rs) is `builtin.<name>`. An unlisted name returns `None`.

Use these builders directly without registering them.

| Builder | What to check |
|---|---|
| [`layer2_site`](../../../crates/rsim-topologies/src/layer2_site.rs) | Check [frame delivery and replies](../../../crates/rsim-engine/tests/integration/layer2.rs) through the switched site and its router. |
| [`wide_flood`](../../../crates/rsim-topologies/src/wide_flood.rs) | The MAC table covers ports 1 through `ports / 2`. Check [flood copies](../../../crates/rsim-engine/tests/integration/set_mode.rs) for destinations on the remaining ports. |
| [`fan_stages`](../../../crates/rsim-topologies/src/fan_stages.rs) | For positive width, check `width^stages` paths in each direction and [shared reply evidence](../../../crates/rsim-engine/tests/integration/forwarding.rs). Keep the `Fan` function in the fixture. |
| [`scale_estate`](../../../crates/rsim-topologies/src/scale.rs) | Keep the sequence deterministic. Compare counts, function IDs, intersite delivery, replies and a denied port. Hold `ScaleOpts` fixed across [benchmark](../../../crates/rsim-cli/benches/scale.rs) runs. |
| [`sdwan_site`](../../../crates/rsim-topologies/src/sdwan_site.rs) | For packets on the branch default route, only UDP traffic to port 53 goes to the hub. Other traffic on that route leaves on the public link. Test [link pinning, transport ACLs and LAN firewalls](../../../crates/rsim-engine/tests/integration/sdwan.rs) separately. |

## Check tunnels and circuits

The SD-WAN fixture models both transport routers. Check the VCMP outer header, WAN interface, next hop and restoration of the segment VRF on decapsulation. The [VeloCloud tests](../../../crates/rsim-ingest/tests/integration/velocloud_lower.rs) check the assumption that an external transport forwards UDP port 2426 between the selected interfaces.

[`OverlaySelect`](../../../crates/rsim-functions/src/sdwan.rs) keeps all tunnels for an empty steering link set. Any retained tunnel with uncollected state makes the selection `Unknown`. One available tunnel forwards directly. Multiple available tunnels give candidates with an assumption. With no available tunnel, mandatory pinning drops traffic and other pinning gives `Unknown`. Without pinning, a confirmed outage drops traffic and incomplete inventory gives `Unknown`.

Use [`leaf_spine`](../../../crates/rsim-topologies/src/leaf_spine.rs) to check [symmetric VXLAN routing](../../../crates/rsim-engine/tests/integration/tunnel.rs) through both spines, including an ACL denial and a missing route. This fixture disables router MAC checks. Exercise [router MAC selection](../../../crates/rsim-functions/src/tunnel.rs) separately. A peer in `RouterMacs::twin` takes precedence over `peers`. Record the advertisement assumption when its VRF supplies a MAC. Missing or uncertain evidence gives `Unknown`. Check that encapsulation sets the inner source to the local VRF router MAC and the destination to the peer router MAC. Decapsulation drops a known destination mismatch.

Check the [Equinix fixture](../../../crates/rsim-topologies/src/equinix_fabric.rs) in [both directions](../../../crates/rsim-engine/tests/integration/equinix.rs). Cover one tag, QinQ push and pop, and a service tag swap that preserves the customer tag. Replaced tags have unknown priority. A handoff to a far port records a missing link delay. Check the cause of `Unknown` separately for an unmatched VLAN at the port gate and a service profile at the sink. [Port-based circuits](../../../crates/rsim-ingest/tests/integration/equinix.rs) preserve tags. A [circuit](../../../crates/rsim-functions/src/circuit.rs) from an outer-only end to a fixed tag stack gives [`Unknown` for frames with an inner tag](../../../crates/rsim-engine/tests/integration/contract.rs).

## Build an isolated store

Keep the `TempDir` returned by [`fixture_store::temporary`](../../../crates/rsim-test-support/src/fixture_store.rs) alive until all readers finish. The data folder contains `store`. Its sibling `data.snapshot-keys` holds the envelope and private key. The helper provisions keys only when both files are absent. An incomplete pair must fail to load. Use documentation addresses and synthetic secrets.

- Use `write` for the VyOS router and UniFi site from the [ingestion fixtures](../../../crates/rsim-ingest/tests/fixtures/). Use `write_l2` to add MAC and ARP observations. Use `write_broken_snapshot` only in a disposable store to check [reload failure](../../../crates/rsim-api/tests/integration/api.rs) after a device manifest goes missing.
- Use `write_triangle` for the [NX-OS OSPF triangle](../../../crates/rsim-test-support/src/triangle.rs). For [scenario tests](../../../crates/rsim-ingest/tests/integration/scenario.rs), `devices(true)` makes the observed and computed paths disagree. Pair `ospf_devices` with `lsdb` and `ospf_neighbors` for a broadcast link and an advertised default. The boolean controls whether r3 has a configured router ID.
- Use `write_triangle_lldp_name` to test [alias matching](../../../crates/rsim-cli/tests/integration/search.rs). For a [revision](../../../crates/rsim-api/tests/integration/scenarios.rs), `write_triangle_config` adds text to the original fixture configuration and publishes the selected device at the next whole second. Read the latest section hash with `config_hash`.
- Use `write_triangle_unread` to check a partial device and an unresolved TCP rule. Keep UDP and the other devices as controls. Check that [diagnostics](../../../crates/rsim-mcp/tests/stdio.rs) retain source spans without exposing raw parser input.
- Use `write_xr_without_rib` for a [missing route table](../../../crates/rsim-cli/tests/integration/collected_tables.rs) and `write_xe_single_trunk` for [route withdrawals at both ends](../../../crates/rsim-cli/tests/integration/impact.rs).
- Pair `write_sweep_links` with `sweep_cases(default, cap)` for the [CLI](../../../crates/rsim-cli/tests/integration/blast.rs), [HTTP](../../../crates/rsim-api/tests/integration/api.rs) and [stdio](../../../crates/rsim-mcp/tests/stdio.rs). Keep the logical port MAC and reciprocal links. The bundle has one logical link and two cables. All twelve cables give 66 distinct pairs. Preview and rejected requests use a nonexistent ingress to expose accidental execution.

## Compare full and incremental builds

Use [`delta::assemble_scenario`](../../../crates/rsim-test-support/src/delta.rs) to compare builds with identical inputs, sessions, hashes and ordered layers. On success, `held_scenario` returns the estate built on the held base and its reuse report, even when no object was reused. Test an expected snapshot failure directly with the snapshot builder.

Check matching errors or equivalent estates. A full build reuses nothing. The incremental build reuses parsed inputs for unchanged VyOS, NX-OS, IOS-XR and IOS-XE configurations. Exclude devices with a `config not JSON` diagnostic. An inverse edit that restores the source restores eligibility. Reusing a summary or lowered device requires reusing its parsed input.

`same` checks estate fields, function IDs, function equality in both directions, debug representations, endpoints, attachments and edge interfaces. Equal functions must share the base instance. Use [`same_measured`](../../../crates/rsim-collect/benches/delta.rs) to separate construction, formatting and comparison costs. For [provenance checks](../../../crates/rsim-ingest/tests/integration/estate.rs), [`assert_spans`](../../../crates/rsim-test-support/src/spans.rs) requires a source span on every function. Use `assert_shared_files` on a twin with multiple source files to check that each filename shares one `Arc`.

Compare [affected and unaffected paths](../../../crates/rsim-cli/tests/integration/delta.rs) with equivalent initial flow state. `same_path` copies packet sets into common arenas before comparing small path answers, including context, flow state, delay, MTU, trace steps and replies. Check the expected outcome independently on both builds.

For [source edits](../../../crates/rsim-ingest/tests/integration/scenario/source.rs) with unchanged runtime evidence, give `delta::source_scenario` the final configuration bytes of each changed device. It builds a separate snapshot directly from those bytes. Compare both scenario paths with the snapshot, including the layer that owns each edited line. `same_path` checks ingress evidence, assumptions and each reply target in fresh arenas. An arena fault fails the comparison.

## Check stored answers

Leave `RSIM_BLESS` unset during verification. Only `RSIM_BLESS=1` enables writes in the [BGP claim tests](../../../crates/rsim-cli/tests/integration/bgp_claims.rs), [blast radius and sweep tests](../../../crates/rsim-cli/tests/integration/blast.rs) and [terminal frame tests](../../../crates/rsim-tui/tests/integration/common/mod.rs). The blast radius and sweep tests check route spans against the snapshot's section hashes before comparing the complete output bytes.

Regenerate [stored answers](../../../crates/rsim-cli/tests/golden/) only with approval for the expected output change. For path and set answers, match the [CLI flags](../../../crates/rsim-cli/tests/integration/cli.rs) in `QUERIES`, `FABRIC_QUERIES`, `EQUINIX_QUERIES` or `SET_QUERY`. Enable `--features test-fixtures`. Use `--format json` and the matching `--form` for summary and steps files. Check the exact bytes, [schema round trip](../../../crates/rsim-cli/tests/integration/schema.rs), [MCP responses](../../../crates/rsim-mcp/tests/stdio.rs), [terminal queries](../../../crates/rsim-tui/tests/integration/query/mod.rs) and [browser layouts](../../../ui/test/layout.test.ts).

## Replay a collector response

Run `cargo test --locked -p rsim-collect --test integration replay_`. [Offline replay](../../../crates/rsim-collect/tests/integration/replay.rs) uses synthetic examples by default and makes no network requests. To replace an example, set its variable to the path of a sanitized capture. Keep the capture and independently checked rows outside the checkout. For `sample.txt` or `sample.json`, place the ordered JSON array in `sample.expected.json` alongside the capture. Missing files and mismatches fail the test. Only the LLDP replay accepts an empty result.

| Capture variable | Expected rows |
|---|---|
| [`RSIM_REPLAY_EDGE`](../../../crates/rsim-collect/tests/integration/equinix.rs) | Supply `edge_device_pages` in page order with a page size of 100. Each page is an array or an object with a `data` array. A missing device UUID in `interface_pages` simulates HTTP 404. Compare UUID, interface ID as text, name, status and operational status. Missing statuses are `null`. |
| `RSIM_REPLAY_NVE_IR` | Compare VNI and peer IP from the [NX-OS collector](../../../crates/rsim-collect/tests/integration/nxos.rs) in VNI and peer order. |
| `RSIM_REPLAY_SPANNING_TREE` | Compare port, VLAN and [forwarding state](../../../crates/rsim-ingest/src/nxos/state.rs). Use `true` for `FWD`, `false` for `Altn BLK` and `null` for an unknown state. |
| `RSIM_REPLAY_VRRP` | Compare interface, group, state and virtual IP in IOS-XR record order. |
| `RSIM_REPLAY_LLDP` | Compare local port, neighbour name and remote port in VyOS `json0` record order. An empty array checks an empty table. |
