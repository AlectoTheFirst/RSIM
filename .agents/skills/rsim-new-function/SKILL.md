---
name: rsim-new-function
description: Use when adding or changing a NetFunction in rsim, including packet partitions, context dependencies, flow state and reply tests.
license: Apache-2.0
---

# Implement a network function

Read [AGENTS.md](../../../AGENTS.md), the [function contract](../../../docs/contributing/components/network-functions.md#function-contract) and the guides for each changed file in the [contributor index](../../../CONTRIBUTING.md).

1. Write down the packet set, input context, decision and expected reply for a minimal example. Find a comparable [`NetFunction`](../../../crates/rsim-core/src/function.rs) and its builder. Identify which objects and source spans determine the result.
2. Declare `reads` for incremental builds. Check `requires`, `optional_reads`, `provides` and `clears` against each outgoing edge. Use `provides_to` and `clears_to` for edge-specific effects. Declare QoS reads and writes.
3. Partition the input exactly once within each forwarding alternative and each flood copy. Keep the original and current headers. Return the resulting `FlowState` on each branch. Check session and translation state on the reply.
4. For incomplete evidence, restrict `Unknown` to the affected packets. Test a packet outside that scope. Preserve the cause and source span in the trace.
5. Add a case to the appropriate suite. Check the [contract](../../../crates/rsim-engine/tests/integration/contract.rs) and [forwarding tests](../../../crates/rsim-engine/tests/integration/forwarding.rs). Compare a set with singletons under equivalent initial state. For a changed dependency, compare the incremental result with a full build.

Follow the [test instructions](../../../docs/contributing/testing.md) and build location in AGENTS.md. Report the input, expected and observed decisions, and any checks still pending.
