# Equinix Fabric and Network Edge

## Account data

Follow the [ingestion rules](../components/ingestion.md) for source spans and coverage. When adding a field, check the [collector](../../../crates/rsim-collect/src/equinix.rs), the [account reader](../../../crates/rsim-ingest/src/equinix/reader.rs) and the [coverage table](../../../crates/rsim-ingest/src/equinix/coverage.rs) together. Use `*` for each array element in a coverage path. Check that the [source mask](../../../crates/rsim-ingest/src/mask.rs) hides service keys.

The collector reads `ports` and `connections` for each account. Network Edge adds `edge_devices`, `edge_links` and `edge_connections`. The collector writes `bindings` from inventory without an API request.

Keep one Fabric port, Network Edge device or link group per UUID. Retain conflicts even when only a later record reports one. Group circuits from both connection sections by UUID. Merge records when the type, state, statuses and endpoints agree. The endpoints can appear in either order. Preserve all circuit source spans. If records disagree, reserve every identifiable tag and Network Edge interface from every record.

## Circuit outcomes

Keep supported values and their sources in the [Equinix profile](../../../crates/rsim-ingest/src/equinix/profile.rs). The [lowerer](../../../crates/rsim-ingest/src/equinix/lower.rs) checks the lifecycle state, operational status and provider readiness separately.

| Evidence | Expected result |
|---|---|
| The records agree and the connection `state` is in `ENDED_STATES` | The circuit has no leg and claims no tags. |
| An active circuit has a terminal `operation.equinixStatus` | Its claims remain uncertain. Affected frames return `Unknown`. |
| A Fabric port, active circuit or Network Edge interface has a confirmed operational status of `DOWN` | Affected frames drop. Check both directions through the circuit. |
| Operational observations conflict, are missing or have an unsupported value such as `PARTIAL` | Affected frames return `Unknown` with the cause. |
| A valid port has no legs and the `connections` list is missing | Its gate returns `Unknown` with `NotCollected`. |
| A valid port has no legs and the collected `connections` list is empty | Its gate returns `Unknown` because no circuit matches the frame tags. |

The Fabric ports and the `EVPL_VC` circuit must be `ACTIVE` and operationally `UP` to forward frames. The circuit requires `equinixStatus` of `PROVISIONED`. Accept `providerStatus` of `PROVISIONED`. Accept `AVAILABLE` only for the pairs in `PROVIDER_AVAILABLE_ENDS` in either order. Check each endpoint independently. A service profile, a port outside the account or a hairpin circuit leaves the affected frames `Unknown`. A valid far port without a peer ends at `port/<uuid>/unbound`.

## Frame tags

The ingress gate at `port/<uuid>/in` matches each leg and leaves unmatched frames `Unknown`. Match the endpoint protocol to the port encapsulation using `LINK_PROTOCOLS`. Accept a 16-bit `tagProtocolId` in hexadecimal with a `0x` or `0X` prefix, or in decimal from 33024 to 65535 as a string or number.

- A `DOT1Q` port uses one tag. Its default TPID is `0x8100`.
- A `QINQ` port requires an explicit outer TPID. The inner TPID is `0x8100`. Between two QinQ ports, match only the S-tag and preserve the customer frame. Reject a requested C-tag translation. A mixed DOT1Q to QinQ circuit still needs an explicit C-tag. A null, malformed or out-of-range C-tag gives `Unknown`. Valid VLAN IDs run from 1 to 4094.
- An `UNTAGGED` port accepts `UNTAGGED` or `NULL` endpoints. Both ends must be port-based. Preserve the frame's tags.

Two circuits that claim overlapping frames on a port are uncertain. A port-based leg claims every frame. An outer-only leg overlaps every C-tag under its S-tag. Two QinQ-to-QinQ services at the same port and S-tag conflict even when their C-tags differ.

## Network Edge

Resolve each interface by UUID or ID. If both resolve to different interfaces, retain the conflict. Skip unnamed interfaces with a note. The account port is `ne-<device uuid>/<interface id>`. Use the interface name when the ID is absent. Compare `operationalStatus` and `operationStatus` without regard to case. Preserve conflicts in repeated interface rows and in `_fallbackStatuses`. Keep the uncertainty local to the affected interface and its paths.

A virtual device (`VD`) endpoint has no supported forwarding protocol. A missing protocol leaves the tagging unknown even with a valid device binding. A confirmed outage can still prove a drop.

The [link group lowerer](../../../crates/rsim-ingest/src/equinix/edge.rs) builds a bridge domain for each complete, unambiguous `PROVISIONED` group. A malformed member invalidates its group even if two valid members remain. An interface shared by groups or circuits makes each affected connection uncertain.

Forwarding requires a provisioned member and device, an `ASSIGNED` interface and operational status `UP`. Tagged ingress frames are `Unknown`. Keep a down member's MAC in the lookup, drop traffic to it and exclude it from floods. Apply the same rule to scenario failures.

In a two-member group, flood misses to the other eligible member. In larger groups, forward known unicast only to a unique member. Drop a hit on the ingress member. Flood broadcasts and return `Unknown` for other misses, including disputed MACs.

## Bindings and endpoint placement

The [account summary](../../../crates/rsim-ingest/src/equinix/mod.rs) resolves Fabric bindings by UUID, then by unique name. Operator bindings take precedence over descriptions. A description must identify one Fabric port. If it lists cable IDs, at least one must match a cross-connect ID. Even an ambiguous reference to an unbound Fabric port excludes direct neighbour and subnet inference. If `lag.enabled` is false or the port records conflict, [Infrahub](../../../crates/rsim-ingest/src/infrahub/mod.rs) cannot combine multiple cables at that Fabric port into one link.

Resolve Network Edge devices by UUID first, then by name or host name, ignoring case. Remove ambiguous bindings before checking whether two devices bind to the same target. Match each bound interface to exactly one target port by MAC. Report missing or ambiguous matches without creating a link. Unbound devices remain separate twins with terminal interfaces, including interfaces without a circuit or link group. Only an observed attachment creates a link. Preserve the reason for a refused binding.

The [link join](../../../crates/rsim-ingest/src/links.rs) uses only unambiguous, reciprocal Fabric transits for endpoint placement. A single-tag circuit can translate VLANs when both bound ports accept the corresponding tags. A port-based circuit preserves the tag or uses the far native VLAN for an untagged frame. Exclude QinQ and Network Edge legs from placement. For VLAN connectivity notes, a tagged circuit joins sites only when the tags agree.

## Tests

Start with the affected integration module.

| Coverage | Command |
|---|---|
| [Account sections and fallback reads](../../../crates/rsim-collect/tests/integration/equinix.rs) | `cargo test --locked -p rsim-collect --test integration equinix::` |
| [Circuit claims, status and masking](../../../crates/rsim-ingest/tests/integration/equinix.rs) | `cargo test --locked -p rsim-ingest --test integration equinix::` |
| [Network Edge bindings and floods](../../../crates/rsim-ingest/tests/integration/equinix_edge.rs) | `cargo test --locked -p rsim-ingest --test integration equinix_edge::` |
| [Joined paths and failure scenarios](../../../crates/rsim-ingest/tests/integration/equinix_estate.rs) | `cargo test --locked -p rsim-ingest --test integration equinix_estate::` |
| [Descriptions, bindings and VLANs](../../../crates/rsim-ingest/tests/integration/links.rs) | `cargo test --locked -p rsim-ingest --test integration links::` |
| [Frame partitions, paths and replies](../../../crates/rsim-engine/tests/integration/equinix.rs) | `cargo test --locked -p rsim-engine --test integration equinix::` |
