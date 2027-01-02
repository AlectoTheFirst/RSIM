# Execution engine

## Build the twin and resolve ingress

Keep the [compiled twin](../../../crates/rsim-engine/src/twin.rs) immutable. Share a function across builds only when its identifier and content agree. Use `Twin::held_builder` to share a frozen predicate base when every producer is unchanged. The builder keeps a weak reference to the base. Each query owns its mutable arena. Check [declared readers and sharing](../../../crates/rsim-engine/tests/integration/share.rs) against a full build and compare the resulting traces.

In `validate_composition`, start each ingress and each function without predecessors with an empty context. Intersect the attributes available on all reachable paths. On device entry, retain only `CROSS_DEVICE` attributes before applying the edge's `clears_to` and `provides_to`. Report a missing required attribute as a build error.

An explicit ingress without a registered function gives `ExecError::UnknownIngress`. When the query omits ingress, the [executor](../../../crates/rsim-engine/src/exec.rs) partitions requests by source address. Prefer attachment records. Without a record, consider every covering edge network. A unique interface gives an ingress, but a connected network alone leaves the host unconfirmed. Missing or ambiguous ingress gives `Unknown` for the affected requests. Group [attachments on one interface](../../../crates/rsim-engine/tests/integration/ingress.rs) in the prefix walk before materializing packet sets. Keep the first matching prefix position and append distinct spans in prefix order. Keep connected networks and ambiguous candidates separate. A group beyond the run limit retains its ingress, evidence and packet set with a `SetBudget` outcome.

## Walk the branches

Follow branches depth first in the order each function returns them. Preserve each branch's context, `FlowState` and [original and current headers](packet-sets.md). Check [determinism](../../../crates/rsim-engine/tests/integration/determinism.rs) across insertion orders, repeated queries and concurrent calls on one executor.

Detect loops before applying the step limit. Compare packet pairs against earlier visits on the active path at the same function, context and flow state. Drop repeated pairs with reason `Loop` and continue with fresh pairs. If one original request has both repeated and fresh pairs, return `Unknown` for that request with reason `Loop` and the detail `partial loop`. A rewrite to another request's current header can proceed.

Share a completed subtree only at an identical function, packet set, context and flow state. Its depth must fit the remaining steps and its loop keys must be complete and disjoint from the active path. Keep subtrees with loops, truncated work or allocation decisions out of the cache.

## Partition and combine results

Check branch shape, declared successors and context changes in every build. Reject empty branches. Each decision needs a complete set of indexes with consistent counts and labels. Keep one kind per choice. A branch cannot be both an alternative and a flood copy.

Check coverage by original request. Each alternative or copy must partition the same subset exactly once. Count that subset once alongside the other decisions and plain branches. Together they must cover the input without overlap. `ExecOptions::check_contract` enables per-step partition and QoS checks by default in debug builds and with `contract-check`. Always check the partitions of each run and the final answer.

Combine [summaries](../../../crates/rsim-engine/src/answer.rs) from the ends back to the root. Intersect the parts of each alternative or copy before combining their results. Merge equal summaries in order of first occurrence. Share unchanged partitions through single-successor chains. A run can spend up to 1,000,000 intersections combining partitions. On exhaustion preserve completed parts and report `SetBudget` for the unresolved requests.

| Decision | Result for the same requests |
|---|---|
| Forwarding choice | Keep an identical summary. Different details of one kind give `SameKind`. Different kinds give `DependsOnPath`. |
| Uncollected selection | Keep identical summaries, including the same set of ECMP verdict kinds. Different verdicts of one kind give `SameKind`. Different sets give `Unknown` with `SelectionNotCollected`. Each candidate keeps its paths and replies. |
| Flood | For each possible combination of copy outcomes, take the highest kind under `Drop < Exit < Unknown < Deliver`. A guaranteed delivery alongside a possible unknown gives `SameKind(Deliver)`. |

Set queries retain separate parts for different summaries. A nonempty path query has one part. When unstated fields give different summaries, preserve a budget reason first, then a common kind. If neither applies, return `Unknown` with `MatchUnknown`.

If a later predicate distinguishes addresses from a NAT pool, restrict the bindings of each candidate. Make a shared allocation decision before the earliest flood that copies it. Keep independent allocations within their copies. Test [complementary multicast copies](../../../crates/rsim-engine/tests/integration/set_mode.rs) and [mixed outcomes](../../../crates/rsim-engine/tests/integration/candidates.rs).

When an unread member can change dynamic routing after a cable failure, the scenario builder solves each feasible membership separately. Static channels can have different line states at the two ends. A request, its flood copies and its replies use one graph throughout. The executor shares the query budget across graphs. It compares complete answers, including return owners and evidence, before combining equal cases. A shared forward action alone cannot establish equal replies. The FIB table labels routes that exist only under particular assignments.

## Trace evidence

Record the function spans first, then append any distinct deciding spans. Preserve assumptions, route comparison flags and rate conditions. Derive QoS from each step's output, including after a loop split. Compute virtual delay and [path MTU](../../../crates/rsim-core/src/mtu.rs) in path order. Missing components leave a lower bound for delay and an upper bound for a known MTU. Clear tunnel overhead at decapsulation, including WireGuard.

The nodes of a run form a directed acyclic graph. Use `Answer::visit_steps` for evidence independent of the path into a node. It visits each reachable edge once. Use `branches` for paths in run order and `branch_at` to select one without expanding earlier paths. Use `checked_branch_count` to distinguish overflow from exactly `usize::MAX`. Pass a scratch arena to `aggregate_nodes` for evidence reads.

## Start and verify replies

For repeated random access, borrow `Answer::branch_index()` once per immutable execution. Use `Answer::reply_index()` to look up multiple replies by run and terminal edge, including explicit refusals. Each index borrows its answer. Drop the index before changing any run or reply. The service's `Execution::steps()` keeps those indexes and builds a return index on first use of each shared reply.

When replies are enabled, record one result per delivered terminal edge in order of first encounter within each run. An `Exit` has no reply. Resolve a path's reply by run, node and edge with `reply_for`. Share a reply within a run only when the destination, device, interface, device delivery VRF, routed egress status, packets and flow state agree.

Build the [reply packets](../../../crates/rsim-core/src/packet_set.rs) with `trace_reply`. Copy the delivering branch's [flow state](../../../crates/rsim-core/src/flow_state.rs) into the reply arena and call `start_reply`. ICMP and ICMPv6 echo requests give echo replies. TCP SYN alone gives SYN-ACK and SYN-ACK gives ACK. A reset has no automatic response. Explicit reply flags model a hypothetical response. Leave other TCP flags, other ICMP types and codes, DSCP and ECN unstated.

For an [endpoint](../../../crates/rsim-engine/tests/integration/layer2.rs), start at the ingress of the delivering interface. After a routed `Egress`, preserve the assumption that the endpoint replies through that interface on the run and each first step.

For a [device](../../../crates/rsim-engine/tests/integration/device_reply.rs), search breadth first from the receiving ingress. Stay on that device. Stop each path at its first `RouteLookup` with a table for the delivery VRF and no fallback. Require one distinct qualifying lookup. A later redirect in the same VRF adds no ambiguity. Missing context, no lookup or competing first lookups give `ReplyResult::NotRun` with the cause.

Start the device reply at the lookup with the device, VRF and `SessionMatch::Local`. Keep the receiving interface in the ingress record and leave it unset in the context. Skip the ingress ACL and NAT functions before the lookup. Test a valid lookup with no return route separately. The reply runs and drops with `NoRoute`.

`Answer::reply_session` returns a slot only if every path in every run first matches the same device and slot. Check return delivery separately. `ReturnTarget::Sender` requires unique endpoint ownership and a reply whose addresses and ports mirror the original request. For a shared address, keep the ingress that started the request. Require exactly one sender at that attachment and evidence that each other owner is elsewhere. Compare each original with its own reply after inverse translation. A known mismatch proves a wrong return even when a port is unreadable. An unknown port alone leaves the return unverified. Report exhaustion of the verification arena separately as `ReturnTarget::Budget` and block approval for the affected reply.

Use `Run::return_regions` when a delivered branch covers several return targets. Each region retains the connection between the original and the current header. The aggregate target reports a proven mismatch first, then an unresolved return. A uniform branch has no separate regions. Copy regions to a common arena before comparing or combining them.

## Resource limits and sweeps

Keep arenas local to each query. Give each walk its own arena and share one arena for that query's reply summaries. Register live sets through [`HoldsSets`](../../../crates/rsim-core/src/sweep.rs). Include the inputs, trace and ends, open frames, pending branches, visited and memo tables, and subtree loop keys. Retain the root summaries during a sweep after aggregation. The arena also protects compiled predicates and cubes.

- `max_steps` applies per path. `max_branches` covers forward and reply walks together. Count a branch entering a shared subtree once. Preserve completed results and mark unresolved traffic `Unknown` with `StepBudget`.
- Freed nodes still count against `node_budget`. If a walk exceeds the budget after freeing nodes, retry in a fresh arena with `Sweep::Off`. Avoid charging twice for the same attempt.
- If a forward run still exceeds the budget, split on the first varying original bit, zero first. Reserve room for both parts and pending runs. An unsplittable or run-limited part gets `Unknown` with `SetBudget`. Apply `max_runs` separately to replies. Charge before preparing a distinct reply, including a failed start. Reusing an identical reply consumes no further run. Check `ReplyStats` for the number of preparations and reuses. A reply over its run or node limit gives `NotRun` with the cause.
- The default preparation limit is 256. A library caller can use `Request::execute_with_run_limit` on a pinned model, or `Executor::with_options` with `ExecOptions::max_runs`. Choose a limit for the original request and the distinct returns before starting the execution. For example, 512 unique destinations with one return each need room for at least 512 preparations. Node and branch limits still apply. Inspect every result for refusals.
- Check arena faults before interpreting empty sets. Propagate other packet set faults as `ExecError::PacketSet`.

## Regression tests

Run `cargo bench --locked -p rsim-cli --features test-fixtures --bench ingress` to measure packet construction, execution, replies, summaries and JSON encoding for IPv4 and IPv6. Repeat with `RSIM_INGRESS_COUNT=1` for peak heap and per-arena counts. Compare explicit and inferred ingress separately because their evidence differs.

Start with the affected [contract](../../../crates/rsim-engine/tests/integration/contract.rs) or [forwarding](../../../crates/rsim-engine/tests/integration/forwarding.rs) case. Compare set members and their replies with singleton queries under equivalent ingress, initial state and flow semantics. Check the [packet pair oracle](../../../crates/rsim-core/tests/integration/explicit_oracle.rs) for rewrites. Compare runs just below, at and above the node budget with sweeping off and both slot reuse settings.

The [CI sweep checks](../../../.github/workflows/ci.yml) run `python3 .github/ci/sweeps.py sweep-check` and `python3 .github/ci/sweeps.py sweep-each-step`. Workspace CI covers the [independent tests](../../../.github/ci/sweep-independent.txt). Changes to the workspace manifests, the shared case runner, the engine, core, DD, functions, topology helpers or exclusion list restore both full suites. Check the excluded tests and their helpers in both modes before updating `REVIEWED` in the [selector](../../../.github/ci/sweeps.py).

Run the full suites separately. The first disables slot reuse and the second enables it. Check the release build with the function contract enabled.

```sh
cargo nextest run -p rsim-engine --locked --features sweep-check --profile ci
cargo nextest run -p rsim-engine --locked --features sweep-each-step --profile ci
cargo test -p rsim-engine --locked --release --features contract-check
```
