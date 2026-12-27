# Command reference

Follow the build location and disk rules in `AGENTS.md` before using these commands. Run Cargo from the workspace root. Use `--locked` for checks, tests, builds and benchmarks.

| Task | Command |
|---|---|
| Build | `cargo build --workspace` |
| All tests | `cargo test --workspace` |
| One test module | `cargo test -p rsim-engine --test integration forwarding::` |
| One test | `cargo test -p rsim-engine --test integration forwarding::guest_to_dns_through_firewall_snat_ips_and_acl_and_back` |
| Lint | `cargo clippy --workspace --all-targets` |
| Format check | `cargo fmt --all --check` |
| Path query benchmark | `cargo bench -p rsim-engine --bench single_path` |
| Memory per device | `cargo bench -p rsim-engine --bench memory` |
| Install the UI dependencies | `npm --prefix ui ci`. The versions are exact and the lockfile is committed. |
| Build the UI | `npm --prefix ui run build`: the type check and the Vite build into `ui/dist`, which `rsim-api` embeds at build time. Build `rsim-api` again after it. With `RSIM_UI_REQUIRED=1`, as in CI, a missing UI is a build error of `rsim-api`. |
| UI tests | `npm --prefix ui test`: the layout of the ladder on the stored answers in `crates/rsim-cli/tests/golden/` |
| UI types from the OpenAPI document | `npm --prefix ui run api` writes `ui/src/api/schema.ts` and, through `ui/scripts/fields.mjs`, the query fields `ui/src/api/fields.ts` from `crates/rsim-api/openapi.json`; `npm --prefix ui run api:check` fails if a file is not current |
| UI with reload on change | `npm --prefix ui run dev` on port 5173, with `cargo run -p rsim-api -- --allow-origin http://localhost:5173`; the Vite server sends `/v1` to it |
| Install the docs dependencies | `npm --prefix docs ci`. The versions are exact and the lockfile is committed. |
| Build the docs site | `npm --prefix docs run build`: prepares `crates/rsim-api/openapi.json` for `starlight-openapi` and builds the Astro Starlight site into `docs/dist` |
| Docs with reload on change | `npm --prefix docs run dev` |
| Container images | `/opt/podman/bin/podman build --target rsim -t localhost/rsim:dev .` and `--target rsim-collect -t localhost/rsim-collect:dev`. `Containerfile` builds the UI on Node 24.23.0, the release binaries on Rust 1.100.1 with `RSIM_UI_REQUIRED=1`, and runs them on distroless `cc-debian13` as the user 65532 with `/data` as the data folder; each base image is pinned by its digest, and `.dockerignore` keeps `target` out of the build context. Behind a proxy that signs TLS with its own CA, add `--secret id=ca,src=<CA PEM file>`: cargo then trusts that CA and the public roots of the image (`CARGO_HTTP_CAINFO`). |
| Local instance in containers | `/opt/podman/bin/podman compose up --build` with `RSIM_DB_PASSWORD` and `RSIM_ENV_FILE`, the path of an env file outside the repository with the line `RSIM_SECRET_KEY=<64 hex digits from openssl rand -hex 32>`, in the ignored file `.env`: PostgreSQL 17.12 with no published port, `rsim-api` with sign-in on `127.0.0.1:8787` and the volume `rsim-data` read only. `rsim-api` reads only `RSIM_SECRET_KEY` from the env file. `--profile collect` adds the collector, which reads the devices from that database and writes `rsim-data`. `podman compose` runs `/usr/local/bin/docker-compose`, so the file uses only features of both. |
| Helm chart | `helm lint --strict deploy/helm/rsim -f deploy/helm/rsim/ci/<instance>-values.yaml` and `helm template <instance> deploy/helm/rsim -f ...` for the instances `rsim`, `rsim-dev` and `rsim-demo`. One pod with `rsim-api` (the volume read only) and, with `collector.enabled`, the collector, on the data folder `/data/rsim`, because the collector sets the mode 0700 on a folder that it owns; with `demo.seed`, an init container of the collector image runs `seed --demo /usr/share/rsim/<demo.estate> --if-empty` on that folder, where `demo.estate` is `demo` or `demo-global`; a PostgreSQL StatefulSet with a read-only root file system; NetworkPolicies for the API port (`networkPolicy.apiFrom`) and for PostgreSQL. `rsim.validate` in `_helpers.tpl` refuses an HTTPS origin with no `api.trustedProxies`, an ingress with no host or TLS secret, and no database password; `rsim-api` and the collector get `RSIM_SECRET_KEY`, the key that seals the secrets of the managed credentials, from the optional key `secret-key` of the database Secret; the env file of the collector (`collector.envSecret`) is optional, and with none the collector reads the devices from the inventory database and uses only the managed credentials. |
| Path query with its reply | `cargo run -p rsim-cli --features test-fixtures -- path mini-enterprise --source.ip 172.31.10.20 --destination.ip 10.20.0.53 --network.transport udp --source.port 40000 --destination.port 53` |
| Path query as JSON | Add `--format json` to the `path` command. Add `--pretty` for indented JSON, and `--form summary` or `--form steps` for a brief form. |
| Set query | `cargo run -p rsim-cli --features test-fixtures -- set mini-enterprise --source.ip 172.31.10.0/24 --destination.ip 10.20.0.53 --network.transport udp,tcp` |
| One trace step of a set query | `cargo run -p rsim-cli --features test-fixtures -- explain-set mini-enterprise --source.ip 172.31.10.20 --destination.ip 10.20.0.53 --network.transport udp --destination.port 53,80 --branch 1 --step 7` |
| Set query benchmark | `cargo bench -p rsim-engine --bench set_query` |
| Scenario build benchmark | `cargo bench -p rsim-collect --bench delta` |
| One trace step | `cargo run -p rsim-cli --features test-fixtures -- explain mini-enterprise --source.ip 172.31.10.20 --destination.ip 10.20.0.53 --network.transport udp --destination.port 53 --branch 0 --step 7`. Add `--source-lines` for the masked source lines of each span of the step; a hand-built topology of the tests has no source text. |
| MCP server on stdio | `cargo run -p rsim-mcp` |
| Path query on the newest snapshot of a store | `cargo run -p rsim-cli -- path store:<data folder> --source.ip <a> --destination.ip <b> ...`. The data folder contains `store`. Load the separate [snapshot keys](../README.md#snapshot-keys) for that folder. |
| MCP server with a store | `cargo run -p rsim-mcp -- --store <data folder>`. The tools then accept the topology `store`. Add `--scenarios <folder>` for the tools of the named scenarios and `--suites <folder>` for the tools of the guardrail suites. |
| Named scenario | `cargo run -p rsim-cli -- scenario create <name> --scenarios <folder> --store <data folder>`, then `scenario add-layer <name> --edit 'link-down <device>:<interface>'` with the same 2 options. The text of `--edit` is a state layer, a semantic layer such as `ospf-cost <device>:<interface> <cost>` or a macro such as `drain-device <device>`. `scenario list` and `scenario show <name>` need only `--scenarios`. |
| Path query on a named scenario | Add `--scenario <name> --scenarios <folder>` to a `path` command on `store:<data folder>`. |
| Guardrail suite | `cargo run -p rsim-cli -- suite store:<data folder> <suite file>`. The exit code is 0 for pass, 1 for fail and 3 for unknown. |
| Impact report of a scenario | `cargo run -p rsim-cli -- impact store:<data folder> --scenario <name> --scenarios <folder> --suite <suite file>`, or `--down <device>:<interface>` for an unnamed scenario. The exit code is 0, 1 or 3 as for a suite. |
| Blast radius of a scenario for a set query | `cargo run -p rsim-cli -- blast-radius store:<data folder> --source.ip <prefixes> --destination.ip <prefixes> --scenario <name> --scenarios <folder>`, or `--down <device>:<interface>` for an unnamed scenario. The command takes the flags of `rsim set`. |
| Sweep of the link failures of a twin | `cargo run -p rsim-cli -- sweep store:<data folder> --source.ip <prefixes> --destination.ip <prefixes> --device <device>`. Each selected link fails in turn, and each result is compared with the twin. |
| Decision diagram tests | `cargo test -p rsim-dd` |
| Decision diagram tests, release build with the validator | `cargo test -p rsim-dd --release --features dd-check` |
| Decision diagram benchmark | `cargo bench -p rsim-dd --bench ops` |
| TextFSM tests, with the conformance to Python textfsm | `cargo test -p rsim-textfsm` |
| Layer 2 tests | `cargo test -p rsim-engine --test integration layer2::` |
| VXLAN fabric tests | `cargo test -p rsim-engine --test integration tunnel::` |
| Equinix Fabric circuit tests | `cargo test -p rsim-engine --test integration equinix::` |
