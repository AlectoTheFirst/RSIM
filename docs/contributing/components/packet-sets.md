# Packet sets

## Preserve the request through a rewrite

Each member of a [`PacketSet`](../../../crates/rsim-core/src/packet_set.rs) pairs the original request with its current header. A rewrite changes only the current header. If two requests translate to the same address and port, keep both pairs. Use `project_with_original` when the selected fields must stay associated with their requests. Reserve `witness` for reports and tests. A forwarding decision must cover the entire set.

Keep the entry and commit flows of a [session](../../../crates/rsim-core/src/flow_state.rs) restricted to the original requests of its branch. Track which session last allocated each field. A later translation can displace an allocation, even through an intervening fixed port. Restore the previous writer only when the inverse is known. Keep an unresolved lookup uncertain for the affected requests.

Check rewrites, replies and session lookups against the [explicit lists of packet pairs](../../../crates/rsim-core/tests/integration/explicit_oracle.rs). Include a many-to-one translation and verify the destination of each reply. Check that the [members of the description](../../../crates/rsim-core/src/describe.rs) are disjoint, cover the set and have a deterministic order.

## Field presence and query defaults

Keep the four [field states](../../../crates/rsim-core/src/field.rs) distinct. A request can specify a value or leave it unstated. A function can make a present field unknown. An absent field fails a predicate that reads it. For example, a later IP fragment has no transport ports.

Apply [connection defaults](../../../crates/rsim-core/src/header.rs) only to unstated fields on present headers. A [set query](../../../crates/rsim-core/src/spec.rs) applies them separately for each protocol and fragment state. When a field varies, each initial pair has the same value in both headers. Check [path and set behaviour](../../src/content/docs/rsim/cli.md#query-flags-and-semantics) with both `defaults` and `all`.

Preserve the address family when projecting an address. Check the family separately for each header when decoding a rewrite or a tunnel. In the [bit table](../../../crates/rsim-core/src/bits.rs), IPv4 source and destination addresses use the first 32 value bits and 96 zero bits. Tunnel endpoints use the low 32 bits for IPv4.

## Match bounds and partitions

Keep the definite match of a [`RulePredicate`](../../../crates/rsim-core/src/predicate.rs) within its upper bound. Evaluate both continuations for packets inside the upper bound but outside the definite match. Preserve the distinction between an unsupported match option and missing group members. An inverted bound causes `DdError::InvariantBroken` during base compilation or when a split encounters the violation.

Check that each split covers the input exactly once, including unmatched and uncertain packets. After a rewrite, check [branch partitions](../../../crates/rsim-engine/src/exec.rs) by original request within each alternative or flood copy.

For an unknown address, `split_prefix` and `partition_by_prefix` consider only entries of its family. The packet is unmatched if that family has no entry. It matches if the only entry has prefix length zero. Every other case is uncertain. `partition_by_group` puts every unknown address in `uncertain`.

Compare the [prefix table](../../../crates/rsim-core/src/prefix_table.rs) and [partition walk](../../../crates/rsim-core/src/partition.rs) with the [longest-prefix oracle](../../../crates/rsim-core/tests/integration/prefix_oracle.rs). Check group membership, entry indexes and whole subtrees. Skip a subtree only when every selected address resolves to the same group, including addresses that fall back to an ancestor. For exact MAC, IP and VNI partitions, supply sorted values without duplicates.

## Tags, QoS and encapsulation

An inner [VLAN tag](../../../crates/rsim-core/tests/integration/vlan_tag.rs) requires an outer tag. An omitted inner tag is absent. An omitted TPID defaults to `0x8100`, except that connection defaults use `0x88a8` for the outer tag of a double-tagged frame.

Move the VLAN, priority and TPID together when pushing or popping a tag. A pushed tag starts with unknown priority. `set_vlan(Some(tag))` retains the inner tag. `set_vlan(None)` removes both. For each original request, compare QoS fields before and after the step. Only fields in `qos_writes` may change.

Encapsulation moves the current header to the inner level. Specify every outer field. Handle already encapsulated packets separately in `nested`. Check that decapsulation restores the pairs and that `has_free_levels` and `has_valid_tags` hold. Test [VXLAN VNIs](../../../crates/rsim-core/tests/integration/vni.rs) and [VCMP segments](../../../crates/rsim-core/tests/integration/vcmp.rs) with the same 24-bit identifier and verify that each lookup selects only its own encapsulation.

## Arenas and limits

Combine sets only in the same [arena](../../../crates/rsim-core/src/set.rs). Use `copy_to` to cross arenas, even when both share a frozen base. Check `SetArena::fault` before relying on an empty result. A failed difference cannot prove that one set is a subset of another. Preserve the first fault and distinguish node budget exhaustion from an invariant violation.

Expose each retained set through [`HoldsSets`](../../../crates/rsim-core/src/sweep.rs). A sweep preserves the edges of live sets. Freed nodes still count against the allocation budget. Compare [set queries near the budget](../../../crates/rsim-engine/tests/integration/set_mode.rs) with sweeping disabled and with each slot reuse setting.
