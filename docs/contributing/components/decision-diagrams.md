# Decision diagrams

## Set operations

An edge in `rsim-dd` represents the set of bit assignments that satisfy a Boolean function. Keep header fields and their [bit layout](../../../crates/rsim-core/src/bits.rs) in `rsim-core`. Use [packet sets](packet-sets.md) for forwarding decisions.

Use `and` for intersection, `or` for union and `diff(a, b)` for the members of `a` outside `b`. Build constraints with `literals`. Conflicting values for one level give `Edge::FALSE`. For projection, call `cube` with the levels to remove. Pass the resulting conjunction of positive variables to `exists`. Use `and_exists` to intersect two sets and project the result in one pass.

Register a level map in the arena that calls `rename`. The map must be injective across all levels, including those left in place. To swap levels 0 and 1, supply both `(0, 1)` and `(1, 0)`. The first pair alone would send both variables to level 1.

## Canonical nodes

Build diagrams from the leaves up with [`Dd::mk_node(level, lo, hi)`](../../../crates/rsim-dd/src/dd.rs). The result equals `ite(var(level), hi, lo)`. Each child must be a constant or start at a larger level number. Equal children reduce to one edge. If the high edge is complemented, the constructor complements both children and the result. Use `branch` to read both children with the incoming complement applied.

Keep all node creation in `mk`. It looks up the normalised node in the frozen and local [unique tables](../../../crates/rsim-dd/src/unique.rs) before allocating a slot. Keep the table at most half full and preserve the saturating capacity checks. Use the evaluator's task and value stacks for walks whose depth can grow with the number of levels.

At the load limit, probe before growing the table. On a miss, check that the arena can accept another node, then resize and recompute the slot. Keeping the smaller table on hits can lengthen probe chains. Compare repeated imports with fresh insertions at and around each threshold using the [retention benchmark](../../../crates/rsim-dd/benches/retention.rs). Set `RSIM_RETENTION_COUNT=1` for a separate heap run.

## Arena ownership

`Dd::new` panics if the level count reaches or exceeds `FREE_LEVEL - 4`. Build shared functions in a root arena. `freeze` consumes the root and validates its nodes. Each scratch arena can use the frozen edges and add local nodes. A read-only view returns [`DdError::ArenaFrozen`](../../../crates/rsim-dd/src/error.rs) if an operation needs a new node.

Check operands through [`Dd::operand`](../../../crates/rsim-dd/src/checked.rs) before any shortcut or cache lookup. Even `and(Edge::FALSE, stale)` must reject an expired edge. Edge equality compares the node index, complement flag and generation. It ignores the owner. To compare sets from different arenas, use `target.import(&source, edge)` and compare the live edges in the target. Both arenas need the same number of levels. Scratch edges and map IDs remain local even when two arenas share a frozen base.

## Budgets and garbage collection

The scratch budget counts every local node created, including intermediate nodes. Track this count with `local_nodes()`. A sweep can reduce `live_nodes()` and leave free slots in `node_slots()`. It never refunds the budget. Rebuilding a swept node costs another allocation. At the limit, lookups of existing nodes still succeed. Preserve `DdError::NodeBudget` when an operation needs a new node. A failed difference cannot establish that one set contains another.

Pass every scratch edge needed later to `collect`, including intermediate results while building another operand. The sweep marks reachable nodes and preserves their handles. It clears the operation cache and the table of checked cubes. With reuse enabled, the arena trims trailing free slots and allocates the lowest free slot first. Preserve slot generations across truncation so an expired handle stays invalid after reuse.

Expose retained packet sets through [`HoldsSets`](../../../crates/rsim-core/src/sweep.rs). [`SetArena::sweep`](../../../crates/rsim-core/src/set.rs) adds compiled predicates and cubes to the roots. If a run or reply hits the budget after a sweep freed nodes, the [executor](../../../crates/rsim-engine/src/exec.rs) retries in a fresh arena with sweeping off.

Use `release_tables` to discard caches, the unique table and evaluator stacks while retaining every node. The next operation that needs the unique table rebuilds it from the nodes. Check that repeating an operation returns the same edge without increasing `local_nodes()`.

## Verification

- Extend the [formula generator and direct evaluator](../../../crates/rsim-dd/tests/integration/common/mod.rs) for a new operation. Compare [every assignment](../../../crates/rsim-dd/tests/integration/exhaustive.rs) on small diagrams. For [prefix construction](../../../crates/rsim-dd/tests/integration/bottom_up.rs), compare the edge with the union of the literal constraints.
- The [test configuration](../../../crates/rsim-dd/Cargo.toml) enables `dd-shadow`. Add the operation to `ShadowOp` and compare the result with the [plain diagram](../../../crates/rsim-dd/src/plain.rs) without complement edges. The shadow check skips imports. Check imports, field swaps and sweeps against the [OxiDD oracle](../../../crates/rsim-dd/tests/integration/oracle.rs) on 3,256 levels. Keep OxiDD in development dependencies.
- Extend the [arena tests](../../../crates/rsim-dd/tests/integration/algebra.rs) for changes to allocation or collection. Compare results with caches on and off. Check retained and expired handles with and without slot reuse. Include a budget failure and verify that the operands remain usable.

Run `cargo test --locked -p rsim-dd` and `cargo test --locked -p rsim-dd --release --features dd-check`. The second command enables node validation in release builds. The [operations benchmark](../../../crates/rsim-dd/benches/ops.rs) disables the shadow check for both root and scratch arenas.
