# Network functions

## Function contract

Implement [`NetFunction`](../../../crates/rsim-core/src/function.rs) as a deterministic operation on a packet set, a context and a flow state. Return the resulting context and `FlowState` on each nonempty branch. Keep the original request intact when changing the current header. Keep device I/O, clocks and random choices outside the function.

Use [`Meta`](../../../crates/rsim-functions/src/common.rs) for the function identity, provenance and virtual processing delay. Add the spans of the rules, routes or table entries that decide each branch. Include every possible trace span in `each_span`. Keep defaults in [vendor profiles](../../../crates/rsim-functions/src/profile.rs). Use the [synthetic profiles](../../../crates/rsim-topologies/src/profiles.rs) only in fixtures.

- Declare required context attributes in `requires` and reads that allow an unset value in `optional_reads`. An unknown attribute counts as set. Check its value before using it.
- List every forwarding target in `successors`. Declare writes in `provides` and resets to `Attr::Unset` in `clears`. Use `provides_to` and `clears_to` when the guarantees differ by successor. The [twin builder](../../../crates/rsim-engine/src/twin.rs) checks each incoming path.
- Preserve other attributes. On device entry, use [`Context::cross_device`](../../../crates/rsim-core/src/context.rs) or `enter_device`. Only traffic class, drop precedence and queue survive from the previous device.
- Declare dependencies in `reads` for incremental builds. Expose rule predicates through `predicates` for compilation into the frozen base. Compare type and content in `same`. Use `Derived` only for values that a clone can rebuild from the other fields. Release spare table capacity in `shrink_to_fit` before sharing a function.

## Branches and evidence

Check the [partition by original request](execution-engine.md#partition-and-combine-results). Ordinary branches and groups of alternatives or copies must cover the input without overlap. Every alternative or copy must cover its group's part exactly once.

| Branch | When to use it |
|---|---|
| `Choice` | The forwarding table offers several paths, such as ECMP. Keep the order deterministic. |
| `Candidate` | The selection is missing from the snapshot. Record the assumption on each alternative. |
| `FloodCopy` | The device sends a copy to each eligible output. Keep each copy's flow state separate. |

Use one kind of alternative per choice. Never mark a branch as both an alternative and a copy. Check remaining room in `apply_bounded` before building branches for a flood or a forwarding choice. Admit only complete groups. Return `None` when the entire input is unresolved. When independent decisions fit, keep them and return `Unknown` with `StepBudget` for the unresolved requests.

The Rust fields `Alternative::key` and `FloodCopy::key` now hold `Arc<str>`. Convert a string once with `.into()` and clone the reference for each member. The JSON choice key remains a string.

The [executor](../../../crates/rsim-engine/src/exec.rs) checks branch structure, successors and context changes in every build. `ExecOptions::check_contract` also checks the partition and undeclared QoS changes. Debug builds and the `contract-check` feature enable it by default. Exercise both [contract violations](../../../crates/rsim-engine/tests/integration/contract.rs) and [valid partitions](../../../crates/rsim-engine/tests/integration/properties.rs).

## Routing and egress

[`Ingress`](../../../crates/rsim-functions/src/forwarding.rs) sets the device and ingress interface. `VrfSelection` uses that interface and the profile default. `ZoneLookup` reads the ingress interface for the source zone and the egress interface for the destination zone. Apply the profile's unzoned action only to a known interface.

[`PolicyRoute`](../../../crates/rsim-functions/src/routing.rs) evaluates rules in order and sends unmatched packets to the main lookup. `RouteLookup` uses the current destination in the selected VRF. A missing table gives `Unknown`. A unicast miss follows `fallback` or drops. A local route follows `local` or delivers plain packets to the device. Unhandled encapsulation at local delivery gives `Unknown`. Both `fallback` and `local` preserve the context. Give them separate targets from routes that set the egress interface and next hop.

Group longest matches in the [FIB](../../../crates/rsim-functions/src/fib.rs) by forwarding result. Keep the trie entry index aligned with the route index. Static and learned routes can share a group. Keep the protocol and spans per prefix. Include discard alternatives, unknown causes and selection assumptions in the group identity. A group with multiple alternatives uses `Candidate` when the route has a selection assumption and `Choice` otherwise.

An uncertain aggregate has one membership decision across its subinterfaces and both directions. The lookup records the active or inactive state in `FlowState` before selecting the route. This decision adds no delay. An ECMP choice within either resulting table stays separate. Only a delivered request can own a reply.

Rust callers constructing `NextHopGroup` literals use `withdrawal: None` for an unconditional route. The `withdrawal` field replaces `may_withdraw` and holds the deciding interface and any replacement route. `Route::with_withdrawal` still describes a miss when the aggregate is down. Use `Route::with_link_choice` to record a covering or floating replacement. `Route::may_withdraw()` covers both cases.

Use `Route::with_link_choices` for multiple uncertain members of the same ECMP group. The chosen network determines the eligible next hops before forwarding selects a path. When all conditional members are down, the installation for their combined loss supplies the replacement. It can itself depend on another aggregate. Walk `Withdrawal::replacements()` to include the lower ranks and their evidence.

For a conditional SVI, `Route::with_svi_carriers` records which physical groups can sustain that VLAN. A forwarding carrier proves the SVI up. An active carrier with an unresolved spanning tree role may still be blocked. Physical decisions follow the packet into later lookups and its reply. Direct `Withdrawal` literals need `autostate: Vec::new()` for routes without SVI dependencies.

On route replacement, the FIB bounds interned group and file slots at twice the entry count. `Fib::shrink_to_fit` removes remaining obsolete slots at the end of assembly. Keep first-use order among the surviving groups and rebuild summaries that contain old group numbers. Check protocol, guard and source spans on each route that shares a group.

The trace samples up to five routes per group. Calculate the [comparison flag](route-comparison.md#forwarding-flags) over every selected longest match. Ignore shadowed routes and untouched siblings. Any difference gives `DiffersFromCollected`. All selected routes must match for `MatchesCollected`. Otherwise use `NotChecked`.

A prefix present only in the computed table sets `DiffersFromCollected` where it would win, even on a collected miss. Keep the collected forwarding result. A more specific collected route retains its flag. Include computed-only prefixes and multicast coverage in both FIB equality and `Fib::same_routes`. The latter compares routes and guards independently of insertion order.

`NextHopResolution` looks up a gateway on the selected interface. For a connected route, partition by destination address. A point-to-point interface can resolve directly to its peer. If a neighbour is missing, drop the packet only when the table is complete. An explicit dead entry can prove a drop for the current packet even in a partial table. A miss in an incomplete table, an unreadable MAC or conflicting ownership gives `Unknown`.

A routed `Egress` delivers to a resolved endpoint or follows the link. Multiple links with peers form one choice with one alternative per link in peer order. With no peer, require an access link, an owner mark or default route evidence for `Exit`. For `GatewayEvidence`, match the VRF, immediate gateway and address family on that interface. An unresolved handoff gives `Unknown`. An exit has no reply.

## Filters and policy

Keep the definite match inside the upper bound of a [`RulePredicate`](../../../crates/rsim-core/src/predicate.rs). Preserve both facts in `MatchGaps` when a rule has an unsupported option and unread members. When the gap matters, `rules::explain` reports `UnhandledStanza` for the unsupported option and includes the missing members. Missing members alone give `MatchUnknown`.

The [ordered evaluator](../../../crates/rsim-functions/src/rules.rs) follows the match and no-match continuations of an uncertain rule. Keep an action when all continuations agree. Preserve the deciding rule references. When grouping evidence, merge only equal actions and mark shared references with `RuleRef::Aggregate`. Use `UnhandledWithin` when the affected region is bounded. An unrestricted `Unhandled` makes every packet that reaches it unresolved.

Use `evaluate_flow` to keep an allocated port consistent across rules. For unknown ACL and NAT order, [`NatOrderAcl`](../../../crates/rsim-functions/src/policy.rs) compares actions before and after the possible rewrite. Keep the common decision where the order cannot affect it.

`FirewallPolicy` evaluates unset or unknown session state as untracked. Compare new and established actions for those packets. Disagreement gives `Unknown`. Keep state actions separate from ordered rules. `Continue` evaluates the rules with the applicable connection state.

## NAT, sessions and replies

Scope [NAT rules](../../../crates/rsim-functions/src/nat.rs) by interface and preserve any source NAT constraints on VRF and next hop. Prefix translation keeps the host bits. Pool translation covers the inclusive address range. An allocated port has an unknown value. Track its writer in [`FlowState`](../../../crates/rsim-core/src/flow_state.rs) and restore the previous writer only after a proven inverse.

[`SessionLookup`](../../../crates/rsim-functions/src/session.rs) checks sessions of the device in the same VRF. For each session it checks the reply direction before the forward direction. A reply reverses the binding and a forward match reapplies it. With `FirstPacket::Netfilter`, each NAT hook applies its side of the binding after lookup. Ambiguous bindings give `MatchUnknown`.

`SessionCommit` needs a known session state. Restrict entry and commit flows to the branch's original requests. When `keep_untranslated` is false, separate translated members before committing transit traffic. Check many-to-one rewrites against the [packet-pair oracle](../../../crates/rsim-core/tests/integration/explicit_oracle.rs). For [pooled addresses](../../../crates/rsim-engine/tests/integration/set_mode.rs), verify the route and reply for each allocation.

For a [device reply](../../../crates/rsim-engine/tests/integration/device_reply.rs), search from the receiving ingress on that device. Stop on each path at the first `RouteLookup` with the delivery VRF and no fallback. Distinct first lookups are ambiguous. A later redirect in the same VRF leaves the start unchanged.

The reply starts with `SessionMatch::Local` and no ingress interface in the context. `LocalOutput` selects the local path. `FirewallPolicy` treats the reply as established. An ACL with `skips_local` still checks unhandled rules. First-packet-only source NAT passes the reply unchanged. For other NAT rules, separate requests whose current header would stay unchanged from those that would change. Preserve prior allocation evidence for the unchanged packets. A translation on a local reply or an untracked flow gives `Unknown` only for the affected requests. Session commit creates no local reply session.

[`Answer::reply_session`](../../../crates/rsim-engine/src/answer.rs) returns a slot only when every path first matches the same device and slot. Check [delivery and session matches](../../../crates/rsim-engine/tests/integration/forwarding.rs) separately.

## Bridge domains and MAC lookup

Use a [bridge domain](../../../crates/rsim-functions/src/layer2.rs) for each flood domain. Resolve local host MACs by address. For a remote destination, one gateway needs no alternative. Multiple gateway MACs give one candidate each with the host's assumed choice. A [host port](../../../crates/rsim-functions/src/host_port.rs) that is down drops traffic. An up port forwards only to known addresses behind it.

Apply the port's `TagRules` for TPIDs, native tags and VLAN 0. Keep unknown membership scoped to the affected tags. A transparent bridge can preserve unmatched tags. For stacked domains, classify on the outer tag and preserve the inner tag through forwarding. `Layer3HandOff` checks the router MAC and the configured tag combination. Strip both tags on a matching stacked interface. Include the spans of `unknown_mac_reason` in `each_span`.

`MacLookup` groups destinations by port and isolation status within the bridge domain. Keep contested MACs separate. Conflicting ports give `Unknown` unless all are known down. A blocked destination gives `Unknown` for the affected ingress port. Drop a return to the ingress port unless hairpin forwarding is enabled.

Exclude broadcast from learned entries. Send broadcast and remaining table misses to `Flood`. Copy to each eligible port except the ingress port. Missing ingress gives `Unknown` wherever exclusion or isolation depends on it. Group `PortEgress` deliveries by endpoint. Check [wired and wireless paths](../../../crates/rsim-engine/tests/integration/layer2.rs) in both directions.

## Circuits and stacked tags

[`Circuit`](../../../crates/rsim-functions/src/circuit.rs) preserves the tags on a port-based leg. For a tag-based leg, match the VLANs, TPIDs and required tag count. An outer-only end accepts a frame with or without an inner tag. An outer-only far end replaces just the outer tag. From an outer-only near end to a fixed-tag far end, return `Unknown` for frames with an inner tag. New tags have unknown priority.

Check [circuit paths and replies](../../../crates/rsim-engine/tests/integration/equinix.rs) with one and two tags. In `TagStack`, `TagOp::Push` gives `Unknown` for a double-tagged frame. `TagOp::Pop` requires two tags with the specified outer tag. `TagOp::Untag` requires exactly one matching tag.

## Multicast

In each VRF, check [multicast routes](../../../crates/rsim-functions/src/multicast.rs) for `(S,G)` before `(*,G)`. Use `rpf_interface` when supplied and the ingress interface otherwise. Return `Unknown` for missing reverse path evidence, conflicting rows or no collected match. A failed reverse path check drops a source-specific match and leaves a wildcard-source match unresolved.

Set the group destination MAC. Emit one flood copy per distinct outgoing interface except the incoming interface. Keep an unread output as an unknown copy. Drop when there are no other outputs. The unicast edge preserves the context. A unicast lookup never forwards multicast on a default route. Missing multicast coverage there gives `Unknown`.

## Tunnels and SD-WAN

Check the [current outer header](../../../crates/rsim-engine/tests/integration/transport.rs) after any transport rewrite. Keep inner and transport state separate. Reject nested encapsulation with `Unknown`. Keep VXLAN VNIs and VCMP segment IDs within 24 bits.

For [routed VXLAN](../../../crates/rsim-functions/src/tunnel.rs) with `RouterMacs`, set the inner source MAC from the local VRF and the destination MAC from the peer. A peer in `RouterMacs::twin` takes precedence over `peers`. Record the assumed advertisement or return `Unknown` if its MAC is unavailable. At the receiver, check the underlay VRF, local tunnel ends and UDP listener. Group VNIs by segment and successor. When checking router MACs, drop a known mismatch and leave missing evidence unresolved.

WireGuard selects the peer with the longest allowed destination prefix. Drop packets with no match. Ambiguous ownership gives `Unknown`. `WireguardEncap` provides `SrcZone` when set and clears it otherwise. With `WireguardAdmission`, check the UDP sender against the most specific owner of the inner source. Require an unambiguous sender even after NAT.

[`OverlaySelect`](../../../crates/rsim-functions/src/sdwan.rs) restricts eligible tunnels to the steering rule's local links. An empty set leaves all links eligible. Return `Unknown` if any eligible tunnel has uncollected state. If exactly one eligible tunnel is up, forward without an assumption. If more than one is up, emit a candidate for each.

If no eligible tunnel is up, drop packets pinned by a mandatory rule. Other pinned packets give `Unknown`. Without a pin, drop only when a nonempty inventory confirms the outage. An empty inventory or a gap in path evidence gives `Unknown`. Check [VeloCloud path counts and outages](../../../crates/rsim-ingest/tests/integration/velocloud_lower.rs).

`VcmpEncap` sets the WAN interface and next hop. The receiving segment selects the VRF. Give VXLAN and VCMP decapsulation separate successors from branches that preserve the context. A segment that reuses a preserving successor gives `Unknown`.

The [SD-WAN fixture](../../../crates/rsim-topologies/src/sdwan_site.rs) uses explicit transport routers. Its `backhaul-dns` rule matches UDP port 53. TCP port 53 follows the Direct default. Reserve the UDP 2426 assumption for `TransportLookup` on an external VeloCloud transport. Check [tunnel selection and policy](../../../crates/rsim-engine/tests/integration/sdwan.rs) independently.

## QoS, delay and MTU

Declare `qos_reads` and `qos_writes` for header fields. Preserve undeclared markings for each original request. Include both layer 2 priorities when changing the tag stack. [`QosNotEvaluated`](../../../crates/rsim-functions/src/qos.rs) forwards packets with unknown markings, class, drop precedence and queue. Later matches use bounds. `PolicerNotEvaluated` returns `Unknown` for traffic that reaches it. Check [control plane policer scope](../../../crates/rsim-ingest/tests/integration/iosxe_links.rs).

Use [`RateCondition`](../../../crates/rsim-core/src/branch.rs) for decisions that depend on traffic rate. Packet headers alone cannot establish that the rate exceeds the limit. Report missing [delay components](../../../crates/rsim-core/src/delay.rs) and keep the known total as a lower bound. Endpoint delivery through a routed egress needs exactly one link for a known link delay.

Record [MTU conditions](../../../crates/rsim-core/src/mtu.rs) on the branch without changing the outcome. Use the layer 3 link MTU. Count explicit tag pushes and pops and the tunnel overhead for the outer address family. `TagPopLink` removes the outer tag before the link check. Record `Decapsulation` after VXLAN, VCMP and WireGuard so later links exclude the tunnel overhead. Missing MTU or overhead makes the path value an upper bound. Check [tunnel MTU traces](../../../crates/rsim-engine/tests/integration/tunnel.rs) and `wireguard_prefix_mtu` in [the tunnel tests](../../../crates/rsim-functions/src/tunnel.rs).

## Forwarding table benchmark

Run `cargo bench --locked -p rsim-functions --bench fib`. Compare [heap use, build time, point lookups and grouped splits](../../../crates/rsim-functions/benches/fib.rs) with the same `RSIM_FIB_V4` and `RSIM_FIB_V6` counts. Set `RSIM_FIB_SKIP_ALL=1` to omit the splits over all destinations.
