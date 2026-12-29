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
- Run the [engine sweeps](components/execution-engine.md#resource-limits-and-sweeps) separately. Check [Deep verification](../../.github/workflows/nightly.yml) for routing, scenarios and solver changes. The [nextest profiles](../../.config/nextest.toml) set timeouts and retries. The [CI commands](../src/content/docs/rsim/crates-and-build.md#ci-checks) include the ignored end-to-end cases.
- Compare the same workload, build profile and thread count. Measure collection, compilation, convergence and query time separately where applicable. Record peak memory and the fixture revision. Keep benchmark reports private.

## Containers and Helm

Build each target from the [Containerfile](../../Containerfile). For a proxy with a private certificate authority, pass the CA file with the build secret `id=ca`. Use the [deployment guide](../src/content/docs/rsim/deployment.md#containers) for Compose settings and snapshot keys.

```sh
podman build --target rsim -t localhost/rsim:dev .
podman build --target rsim-collect -t localhost/rsim-collect:dev .
```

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
