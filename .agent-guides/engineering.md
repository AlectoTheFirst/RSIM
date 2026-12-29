# Engineering rules

### Principles

| Principle | Rule |
|---|---|
| No confident wrong answers | Return `Unknown` with a reason when the engine cannot be sure. `Unknown` is a valid result. Do not report it as an error. |
| Deterministic | Do not use clocks or randomness. Do not let a result depend on the iteration order of an unordered collection. |
| Provenance everywhere | Each function instance keeps the source spans from which it came. A source span is a file and a line range. |
| Vendor behaviour is data | Put vendor defaults, tie-breakers and implicit rules in vendor behaviour profiles. Do not put them in engine code. |
| Functions written for simulation | Do not add packet buffers, checksums, queues, timers or I/O. |

### Function contract

Check changes to [`NetFunction`](../crates/rsim-core/src/function.rs) against the [engine contract tests](../crates/rsim-engine/tests/integration/contract.rs).

- Each forwarding alternative and each flood copy must partition the input `PacketSet`. Every input packet must occur exactly once within that alternative or copy.
- Declare required and optional context reads in `requires` and `optional_reads`. List the attributes the function sets in `provides` and the ones it clears in `clears`. If these sets depend on the next function, specify them per edge in `provides_to` and `clears_to`. The twin builder checks that each required attribute is available.
- On entry to a device, keep only the attributes the function provides and those in `ContextAttr::CROSS_DEVICE`.
- Declare the objects the function reads in `reads`. An incremental build uses these dependencies to identify which functions to rebuild.
- Declare reads and writes of QoS header fields in `qos_reads` and `qos_writes`.
- Return the resulting `FlowState` on each branch. Keep session and NAT state in that value.
- Return `Unknown` for packets affected by an unhandled stanza. When only the match is uncertain, use the definite and upper bounds of [`RulePredicate`](../crates/rsim-core/src/predicate.rs).
- Use [virtual delay](../crates/rsim-core/src/delay.rs). A function must never sleep. If a delay component is missing, identify it and report the known total as a lower bound.

### Semantics

Use the [`Outcome` variants](../crates/rsim-core/src/outcome.rs) for branch results. Include a reason for `Outcome::Unknown`. Do not use `open`, `split` or `partly` as verdicts.

- **Original request.** A `PacketSet` holds pairs of the original request header and the current header. A rewrite changes only the current header.
- **Forwarding choice.** The same packets can go to more than one alternative, for example on equal-cost paths. The engine follows each alternative in a fixed order. The answer shows each path with its own result and a summary over all paths.
- **Candidate.** The alternatives of a decision point have a kind, `AlternativeKind`. `Choice` is a forwarding choice. `Candidate` is a selection that is not collected: the device sends the packets to one or more of the alternatives, and the engine follows each one. Candidates with one result give that result, candidates with one kind of result give that kind, and each other case gives `Unknown` with the reason code `SelectionNotCollected` (`answer::combine_candidates`). A branch has an optional assumption: a statement that the collected data does not prove and on which its result depends. The JSON has `kind` with the value `candidate` on the alternative and `assumption` on the trace step only when they are present.
- **Exit.** An unlinked routed egress can give `Exit` with the device and interface via PPPoE, an owner mark or an external gateway of the installed main default. The estate checks each forwarding path against the observed default and stores `ExitMark::GatewayEvidence` for that VRF and interface. The packet must use the matching family and immediate next hop. The direct VyOS lowerer supplies `ExitMark::DefaultRoute` before the estate check. An internal peer, a retained physical or virtual address, a link-local gateway, a missing gateway and a WireGuard interface cannot prove a default-route exit. An unresolved handoff gives `Unknown`. An `Exit` refutes isolation and leaves delivery unverified. ECMP paths combine by equality and kind, a flood combines copies under the order `Drop < Exit < Unknown < Deliver`, and an `Exit` branch has no reply. The JSON value of the verdict kind and the outcome kind is `exit`.
- **Match bounds.** An uncertain match set has a definite set and an upper bound. `Unknown` applies only to packets for which the continuations give different outcomes.
- **Knowledge mask and header validity.** An unstated field is not a field with all values. A field exists only where its header is present.
- **Loop.** A loop is a return to the same full state. A second visit to a device is not proof of a loop.
- **Reply header.** ICMP and ICMPv6 echo requests give echo replies. For TCP, SYN alone gives SYN-ACK and SYN-ACK gives ACK. A reset elicits no automatic reply. An explicit reply flag set models a hypothetical response. Other TCP flags, other ICMP types and codes, DSCP and ECN remain unstated.

### QoS

- Preserve the marking and class when a function declares no QoS write. The [trace](../crates/rsim-core/src/trace.rs) records the QoS fields after each step.
- [`QosNotEvaluated`](../crates/rsim-functions/src/qos.rs) forwards the packets and identifies the unevaluated stanza. The markings, traffic class, drop precedence and queue become unknown. A later rule that reads an unknown marking must use match bounds.
- `PolicerNotEvaluated` returns `Unknown` for packets that reach it. The [IOS-XE tests](../crates/rsim-ingest/tests/integration/iosxe_links.rs) cover a control plane policer that affects only traffic to the switch.
- A [`RateCondition`](../crates/rsim-core/src/branch.rs) records a decision that depends on traffic rate. Packet headers alone cannot establish that the rate exceeds the limit.

### Layer 2

- A bridge domain is one flood domain. Do not use the VLAN number as its identity.
- A flood sends a copy to each eligible port. Combine the results with [`combine_flood`](../crates/rsim-engine/src/answer.rs). The [Layer 2 tests](../crates/rsim-engine/tests/integration/layer2.rs) cover frame forwarding.
- The MAC table, the ARP table, the port state and the client attachment are collected state from the snapshot store. For a scenario, validate the base tree against its observations. Recompute stable point-to-point STP and RSTP roles across the common tree, and PVST+ and Rapid PVST+ roles per VLAN. Use scoped `Unknown` where port eligibility cannot be established. MST and multi-chassis election behaviour require separate support.

### Component boundaries

- Use the [`PacketSet` interface](../crates/rsim-core/src/packet_set.rs) for packet operations. Keep the decision diagram representation behind that interface.
- The prefix table is in-house, behind a trait.
- Only `rsim-collect` talks to devices. It writes the snapshot store, and the engine reads only the store.
- Lower vendor structures directly into function instances.
- The structural parsers contain no vendor knowledge. Classify each stanza as handled, known-irrelevant or unhandled. Do not drop a stanza silently.
- A new handled path needs a handler that reads it.
- Routing convergence gives one of 3 results: `Converged`, `MultipleStableOutcomes` or `NoConvergence`. Detect the last 2. Do not hide them behind an iteration limit. The rounds of the routing calculation over the protocols stop after `MAX_ROUNDS` (64) rounds with no fixed point and no cycle, and each BGP prefix of each routing component that does not settle is then `Unknown`. In the base twin, and in a BGP calculation of a scenario that reads the input of the same calculation of the base, a component whose stable state the collected selection of the routers confirms is `Converged` with the note "another stable state is possible".
- The compiled twin is immutable for each version and is not persisted. The source snapshots are persisted: the writer adds files, and only the prune of the history deletes them. Rebuild the twin from the sources.
- The engine does not read the inventory database. A twin is built from the snapshot store only.
- `rsim-contract` has no engine dependency. `links.rs` of `rsim-ingest` knows no vendor.
- `rsim-store` and `rsim-ingest` have no network code.
- `ui/src/app.css` uses only the CSS custom properties of `ui/src/theme.ts`.

### Dependencies and runtime

- The product is Rust. `aws-lc-rs` is the only dependency that builds C code, through `aws-lc-sys`. `rsim-collect` uses it for SSH, TLS and digests, `rsim-inventory` for TLS, the seal of the secrets, digests and random bytes, `rsim-api` for TLS, signatures, HMAC, digests and random bytes, and `rsim-tui` for TLS through `ureq`. Do not add another dependency that builds C or C++ code. A development dependency of the tests or the benchmarks can build C code, for example `alloca` through `criterion`.
- Do not turn on `ring` in `russh`, `rustls`, `tokio-rustls`, `tokio-postgres-rustls` or `rcgen`. TLS offers the key exchange `X25519MLKEM768` first, and SSH offers `mlkem768x25519-sha256` first. `blake3` uses its `pure` feature, and `parquet` uses the pure Rust Snappy codec. On Linux, the `-sys` crates of the dependency tree are `aws-lc-sys` and `linux-raw-sys`, which `rustix` of `crossterm` adds to `rsim-tui`. `linux-raw-sys` has no C code. On macOS, `chrono` adds `core-foundation-sys` and `whoami` of `tokio-postgres` adds `objc2-system-configuration`, bindings to system frameworks.
- `russh` is pinned to one exact version. Turn on the `Legacy` SSH algorithm set only for the devices that need it.
- OxiDD and Batfish are test aids for oracle comparison only. Do not make them a dependency of the product.
- Only `rsim-collect`, `rsim-inventory` and the server of `rsim-api` use an async runtime. `rsim-tui` has no async runtime, and its client test runs `rsim-api` on `tokio`.
- A clock and random bytes are used only in `rsim-collect`, in the writer of `rsim-store`, and for the sign-in: `rsim-inventory` makes the random session tokens, API tokens and password salts, and `rsim-api` uses a monotonic timer for the limit of the request rate. `rsim-api` also makes the random names of the drafts and runs the prune of the drafts each 600 s on a monotonic timer, and the database gives the time of the end of a draft. The reader of `rsim-store` and `rsim-ingest` use neither. The database gives the time of each audit record, sign-in event and session, so `rsim-api` and `rsim-inventory` read no wall clock. `rsim-tui` uses a monotonic timer for the animations, the poll of the twin list and the wait of `Retry-After`. It reads no wall clock and makes no random bytes. `rustls` reads the wall clock for the validity of a certificate and makes the random bytes of TLS.
- `crates/rsim-cli/clippy.toml` and `crates/rsim-mcp/clippy.toml` deny the file write functions and the network socket types. `crates/rsim-api/clippy.toml` denies the file write functions; the server opens its TCP listener and, with `--inventory`, its connection to the inventory database, and it writes only to that database and, with `--scenarios`, the scenario files through `rsim-scenario`. `crates/rsim-tui/clippy.toml` denies the file write functions and the network socket types of `std`, and only the module `export` allows the file writes. Only a test helper can allow them.
- The UI and docs dependencies have exact versions in `ui/package.json` and `docs/package.json`, and both lockfiles are committed.
- Each GitHub action is pinned by its commit SHA, with the release tag as a comment. Each base image of `Containerfile` is pinned by its digest. `compose.yaml` uses only features of both `podman compose` and Docker Compose.

### CLI, MCP and JSON

- The product has no built-in topology. A twin comes only from collected data, the newest snapshot of a store.
- `rsim-topologies` holds the hand-built topologies, which are test fixtures. The tests, the benchmarks, `rsim-cli` and `rsim-mcp` use it. `rsim-cli` loads them by name only with its feature `test-fixtures`, which only the dev-dependencies of `rsim-cli`, `rsim-mcp`, `rsim-api` and `rsim-tui` turn on: a test build has them and no binary of the product has them. CI fails when `rsim-topologies` or `rsim-test-support` is a normal dependency of `rsim-api`, `rsim-cli`, `rsim-mcp`, `rsim-collect` or `rsim-inventory`.
- The JSON output is versioned and deterministic: the same query gives the same bytes.
- The JSON output is version 2. The summary is a list of parts, and each packet value is a set of members with field values. The field names are the names of the Elastic Common Schema where it has one, for example `source.ip`.
- If an intended change alters the JSON output, make the stored answers in `crates/rsim-cli/tests/golden/` again only with approval for the expected output change. See `.claude/rules/contract-cli.md`. The CLI test and the MCP stdio test compare their outputs with these files.
- `rsim-mcp` uses the stdio transport. With `--store <data folder>`, the topology `store` is the newest snapshot of that store when a call first names it. A tool call cannot name another store. It writes nothing with no `--scenarios <folder>`. With that folder, the scenario tools write only scenario files in it.
- Only the module `folder` of `rsim-scenario` writes scenario files. `rsim-cli`, `rsim-mcp` and `rsim-api` write them only through it, in the scenario folder that the caller sets. A scenario folder in the data folder of a store is refused.
- A topology name `store:<data folder>` opens the store with `Store::open_read`, which writes nothing. It keeps no answer between calls.
- The libraries are `serde` and `serde_json` for JSON and `clap` for the arguments. The MCP protocol code is in-house and has no async runtime.

### Tests

- Add new integration tests as modules under `crates/*/tests/integration/main.rs` (or into an existing topic module) instead of creating a new top-level `crates/*/tests/<topic>.rs` binary. Put shared cross-crate test helpers in `crates/rsim-test-support`.
- Build immutable twins, topologies and fixture stores once per test binary in `OnceLock`. Do not construct twins inside a `proptest!` body or rebuild the same fixture in each test.
- Do not add new `rsim_collect::demo::seed` calls outside `crates/rsim-collect/tests/integration/demo.rs`. Functional and API tests use small fixtures such as `triangle`, `leaf-spine` and `mini-enterprise`.
- Do not sleep on real wall-clock timers longer than 100 ms in a test. Use `#[tokio::test(start_paused = true)]` with `tokio::time::advance`, or pass a short timeout to the component under test.
- Keep each Tier 1 test under 5 s. Mark multi-second end-to-end tests with `#[ignore = "slow-e2e"]`.

The tests of `rsim-dd` turn on the feature `dd-shadow` through a development dependency of the crate on itself. Each public operation then also runs in a plain BDD, and the 2 results must be the same set. A benchmark turns the shadow check off with `Dd::set_shadow(false)`. The OxiDD oracle in `crates/rsim-dd/tests/integration/oracle.rs` compares the results with OxiDD on 3,256 levels. OxiDD is a development dependency only.
