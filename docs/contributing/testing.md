# Testing changes

Choose a regression test from the [contributor index](../../CONTRIBUTING.md). Start with the narrowest case that reproduces the behaviour. Check the affected integrations next. Use the [workspace commands](../src/content/docs/rsim/crates-and-build.md#build) for builds, lint, formatting and benchmarks.

## Fixtures and expected results

For a parser change, include a complete response, a failed read and an input outside the affected scope. Check classification and the resulting route or packet. For a forwarding change, check the request, reply, evidence and branch outcomes. Compare sets with single packets under equivalent initial state and flow semantics.

Follow the [fixture and test module conventions](components/test-infrastructure.md#choose-a-fixture). Leave `RSIM_BLESS` unset. Obtain approval for a change to [stored answers](components/test-infrastructure.md#check-stored-answers) before regenerating them. Keep failure cases reproducible without device credentials or live network access.

The [mini-enterprise fixture](../../crates/rsim-topologies/src/mini_enterprise.rs) includes a guest network and a DNS server. Run these commands from the workspace root with the CLI test feature.

```sh
cargo run --locked -p rsim-cli --features test-fixtures -- path mini-enterprise \
  --source.ip 172.31.10.20 --destination.ip 10.20.0.53 \
  --network.transport udp --source.port 40000 --destination.port 53 --format json
cargo run --locked -p rsim-cli --features test-fixtures -- set mini-enterprise \
  --source.ip 172.31.10.0/24 --destination.ip 10.20.0.53 --network.transport udp,tcp
```

For a single step, use `explain` or `explain-set` with the branch and step from the trace. Hand-built topologies have no source text. For source lines, use a fixture store and [the CLI query flags](../src/content/docs/rsim/cli.md#query-flags-and-semantics). Check [MCP requests](components/mcp.md) against the same snapshot.

## CI and benchmarks

- The [CI workflow](../../.github/workflows/ci.yml) sets `RSIM_TEST_DATABASE_URL` for [inventory tests](components/inventory.md). Use a disposable PostgreSQL database. Check browser types and the generated API fields with the [browser commands](../src/content/docs/rsim/crates-and-build.md#browser-and-documentation).
- Run the [engine sweeps](components/execution-engine.md#resource-limits-and-sweeps) separately. Check [Deep verification](../../.github/workflows/nightly.yml) for routing, scenarios and solver changes. The [nextest profiles](../../.config/nextest.toml) set timeouts and test priorities. The [CI commands](../src/content/docs/rsim/crates-and-build.md#ci-checks) include the ignored end-to-end cases.
- Compare the same workload, build profile and thread count. Measure collection, compilation, convergence and query time separately where applicable. Record peak memory and the fixture revision. Keep benchmark reports private.

Run `python3 -B -m unittest discover -s tests/ci` after changing the [CI scripts](../../.github/ci/). Check the workflow files with `actionlint`. The [path rules](../../.github/ci/changes.py) apply to both sides of each rename. When the [Containerfile](../../Containerfile) or [build context](../../.dockerignore) changes, include every new input in the image check.

The [merge check](../../.github/ci/evidence.py) requires a successful pull request run for the same head commit and Git tree. A missing or mismatched record blocks publication. Run CI manually on `main` to verify its current commit and record a new result.

For a [version-only change](../../.github/ci/version_only.py), run `npm --prefix ui run api:check`, `npm --prefix ui test` and `npm --prefix ui run build`. Then run `RSIM_UI_REQUIRED=1 python3 .github/ci/version_checks.py`. The command checks the locked package versions, the version in the built UI, CLI and MCP server and the selected API, CLI and reload tests.

## Repeat a performance comparison

Run one benchmark at a time on an idle host. Keep the fixture, workload, compiler profile and thread count fixed. Alternate the order of the two builds across repetitions. For a binary outside its checkout, set `RSIM_BENCH_REVISION` to the commit that built it. Set `RSIM_BENCH_FIXTURE` to the shared fixture revision and `RSIM_BENCH_ORDER` to the position of each run.

Run timing and heap accounting in separate processes. For example, run the scale benchmark with `RSIM_SCALE_COUNT=0` for elapsed time and `RSIM_SCALE_COUNT=1` for allocations. Set `RSIM_BENCH_SAMPLE=1` only when sampling an uncounted process. Keep each output in a separate file. Use [bench_report.py](../../.github/ci/bench_report.py) to compare a named row across runs. Check output counts, limits, replies and evidence before interpreting a change in time or memory.

The [combined workload](../../crates/rsim-cli/benches/combined.rs) builds independent eBGP sites, installs routes and checks ordered policy, return delivery and table pages. Run the two-site verification first. It compares retained and fresh builds through withdrawals, changes to several sites, hub outages and restoration. The [scale workload](../../crates/rsim-cli/benches/scale.rs) starts with generated forwarding tables. Check the actual prefix and next-hop counts. Multiple insertions can select the same prefix.

Set `RSIM_COMBINED=heap` for a counted run. Start at `RSIM_SCALE_PERCENT=1` with an explicit `RSIM_SCALE_CAP_GIB` within the host allowance. Use 1, 8 or 32 for `RSIM_COMBINED_READERS` and set `RSIM_COMBINED_RELOAD=1` for a concurrent rebuild. Only use `RSIM_COMBINED=time` and `RSIM_SCALE_COUNT=0` under a separate process memory limit. Record the request samples, timeouts and errors. Require at least 1,000 completed samples of each request before reporting percentiles.

| Workload | Command |
|---|---|
| Verify combined routing and policy | `RSIM_COMBINED=verify cargo bench --locked -p rsim-cli --bench combined` |
| Table pages, exports and duplicate rows | `cargo bench --locked -p rsim-cli --bench scale --bench duplicate_keys` |
| Ingress, rendering and region comparisons | `cargo bench --locked -p rsim-cli --features test-fixtures --bench ingress --bench regions` |
| Floods, alternatives and reply state | `cargo bench --locked -p rsim-engine --bench admission --bench flow_state` |
| Ordered edits and shared scenario builds | `cargo bench --locked -p rsim-ingest --features routing-metrics --bench seed_edits --bench scenario_sweep` |
| Shared and per-VRF BGP masks | `cargo bench --locked -p rsim-ingest --bench component_masks` |
| OSPF areas and the EVPN fabric | `cargo bench --locked -p rsim-routing --bench routing --bench ospf_area` |
| Sparse withdrawals and held calculations | `RSIM_ROUTING_CASE=withdrawal cargo bench --locked -p rsim-routing --features bgp-metrics --bench routing` |
| Uncertainty propagation in recursive chains | `RSIM_ROUTING_CASE=closure cargo bench --locked -p rsim-routing --features bgp-metrics --bench routing` |
| First and repeated changes | `cargo bench --locked -p rsim-collect --features delta-routing --bench delta` |
| Retained revisions and serialized bytes | `cargo bench --locked -p rsim-scenario --bench history` |

Use `RSIM_ROUTING_COUNT=0` for routing timings and `RSIM_MASK_COUNT=1` for mask allocations. Increase `RSIM_ROUTING_ROWS` to vary the number of prefixes in the withdrawal or chain. For the enterprise WAN withdrawal, set `RSIM_DELTA_WAN=1` and `RSIM_DELTA_COUNT=0`. Add `RSIM_ROUTING_PHASES=1` to a separate timing run for the phase split and the decisions on four high-transfer WAN prefixes.

For HTTP contention, build the API and collector with the same profile. The [request runner](../../crates/rsim-api/benches/requests.py) creates a disposable enterprise store, binds to loopback and compares every compact result with the first complete answer. Each wave also requests metadata. Compare handler time with end-to-end time at the same concurrency. The difference includes transport and client scheduling.

```sh
cargo build --locked --release -p rsim-api -p rsim-collect
python3 -B crates/rsim-api/benches/requests.py \
  --api target/release/rsim-api --collector target/release/rsim-collect
```

## Rust dependency caches

Pull requests restore dependencies from `main`. Both sweep jobs share the engine cache with the scheduled property checks. The workspace, frame and slow tests, and release checks each use separate caches. The [Rust dependencies workflow](../../.github/workflows/rust-cache.yml) refreshes workspace dependencies after changes to manifests, the lockfile or cache inputs. It compiles the locked graph with empty local targets and removes those targets before saving. An exact release substitution skips this refresh.

Select `benchmark` in the Rust dependencies workflow to compare dependency, workspace, incremental and compiler caches for the same package and revision. Each strategy runs three cold builds and five restores from the same seed. The [benchmark](../../.github/ci/benchmark.py) records elapsed time, Cargo build time, summed linker time, test time, archive size and local compression and restore times. Linker invocations can overlap each other and compilation. Use the Actions job timeline to measure runner time and remote cache transfers separately. The benchmark leaves the shared caches unchanged.

## Containers and Helm

Build each target from the [Containerfile](../../Containerfile). For a proxy with a private certificate authority, pass the CA file with the build secret `id=ca`. Use the [deployment guide](../src/content/docs/rsim/deployment.md#containers) for Compose settings and snapshot keys.

```sh
podman build --target rsim -t localhost/rsim:dev .
podman build --target rsim-collect -t localhost/rsim-collect:dev .
```

With Docker, run `docker buildx bake -f docker-bake.hcl` and `bash .github/ci/smoke.sh`. Both targets use the same Rust build. Changes to workspace sources reuse the compiled external dependencies when the toolchain, manifests, target paths and lockfile match.

The [Image workflow](../../.github/workflows/image.yml) publishes commit tags from `main` on request. The [Release workflow](../../.github/workflows/release.yml) checks the tag against the workspace and Helm versions and requires the commit on `main`. It promotes published images by digest. Otherwise, the image workflow checks the archive from the verified run, adds the revision and version labels and runs the binaries before registry login.

The candidate archive expires after seven days. A missing archive, a fork or a change to the build instructions requires a build from the verified commit. A digest mismatch stops publication.

Lint and render each [chart fixture](../../deploy/helm/rsim/ci/). Check mount permissions, image tags, trusted proxies and network policies in the output.

```sh
for instance in rsim rsim-dev rsim-demo
do
  values="deploy/helm/rsim/ci/$instance-values.yaml"
  helm lint --strict deploy/helm/rsim -f "$values"
  helm template "$instance" deploy/helm/rsim -f "$values"
done
```

## Contributor guides and skills

Run `python3 tests/agents/check_contributors.py` for source coverage and local links. Run `python3 tests/agents/test_skills.py Discovery` for the [skill entry points](../../AGENTS.md) and MCP client settings. Both checks work without compiled binaries.
