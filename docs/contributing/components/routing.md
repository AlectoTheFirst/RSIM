# Routing convergence

Keep `rsim-routing` deterministic and free of I/O. Preserve the device, VRF, address family and source spans through route selection, installation and [comparison with collected routes](route-comparison.md). Check a changed route and an unaffected prefix in the same VRF. Include a withdrawal and verify the resulting forwarding lookups.

## Route installation

The [installer](../../../crates/rsim-routing/src/install.rs) resolves gateways over installed routes. Start with the lowest [administrative distance](../../../crates/rsim-routing/src/platform.rs) that has a resolved or uncertain candidate. A route cannot resolve through itself. Check recursive dependencies again after a replacement or withdrawal.

When a default route is the longest match, `DefaultRules::of` uses the candidate kind and, for static routes, the destination family. Apply `ThroughDefault::allows` to the actual gateway at each recursive hop. A rule can permit IPv4 gateways and leave IPv6 gateways undecided. Preserve the cause and spans of an unknown route through recursion.

Before accepting a recursive discard through a default, check the device profile and the address family of the gateway. If permission is unresolved, compare both continuations. Preserve an agreed action and report its rank only when the winning attributes also agree. Use the actual installed candidates for the route guard. A recursive static can forward as a discard while retaining its own distance. Check possible backups again when the rank or a dependency changes.

At equal distance, give connected and local routes precedence. FRR compares metrics across the remaining protocols and then prefers the older route. Input order gives no evidence of arrival time. Return an unknown route if the winner depends on an unread metric or arrival order. Preserve equal-cost paths within one source, including a static discard alongside a forwarding path.

When resolution repeats or reaches its pass limit, follow both the installed dependencies and the gateways covered by each unsettled prefix. Check candidate rank, the current longest match and the default rule before propagating uncertainty to a possible replacement. Compare the [queue and full scan](../../../crates/rsim-routing/benches/routing/calibration/closure.rs) in both prefix orders. Check that a more specific settled route still shields its readers.

## OSPF databases and adjacencies

Rebuild scenario databases from the effective [configuration](../../../crates/rsim-routing/src/ospf/config.rs) and topology. Keep [direct database edits](../../../crates/rsim-routing/src/ospf/change.rs) confined to library tests. Scope each database to a device, process, VRF and OSPF version. Compare instances per area, type, link-state ID and advertising router under [RFC 2328 section 13.1](https://www.rfc-editor.org/rfc/rfc2328.html#section-13.1). Select the instance before excluding expired LSAs. Preserve conflicting bodies and check the forwarding and ranking results separately. Update shared stores through `SharedLsas::lsas_mut` so a changed store gets its own index.

Set `generated` on an LSA built from configuration. For an observation, keep the optional unsigned checksum, sequence, age and the virtual link endpoint bit. A `DeviceOspf` owns its inputs and its route cache. Clones share both until mutable access detaches the cache and copies any shared inputs. Read public fields through a reference or clone them. Use `DeviceOspf::built` for generated databases.

Use the [builder](../../../crates/rsim-routing/src/ospf/build.rs) and [OSPF profile](../../../crates/rsim-routing/src/ospf/mod.rs) for router IDs, costs, default origination and redistribution. Prefer the configured router ID, then the collected ID, then the platform rule. For ordinary interfaces use the configured cost or derive it from the reference bandwidth and the configured or collected bandwidth. Apply the loopback rule even on a point-to-point loopback. A loopback cannot form an adjacency. A missing cost on a passive interface affects its prefixes at other routers. An unknown cost on an ordinary active interface can exclude the process.

- Check adjacencies against collected neighbours in FULL or 2WAY. A contradiction excludes both processes. A direct link to a different device creates a router LSA gap at both ends. A missing direct link record alone proves no contradiction.
- For an active NX-OS default, evaluate the first route map clause in sequence order. This [origination command](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/configuration/unicast/cisco-n9000-nx-os-unicast-routing-configuration-guide-101x.pdf) ignores match statements in both versions. Apply the clause's metric, external type and tag before comparing with the observed LSA. If the map cannot be evaluated, a live self-originated external default can supply those attributes only for the same process. Include the observed spans and exclude this borrowed result from independent matches. A disputed tag leaves the OSPF cost usable. A reported zero is an explicit value.
- For a missing external metric type or tag, compare direct observations of the same live instance across reciprocal Full adjacencies in its flooding scope. Both neighbours can tie the local age even when their own ages differ by more than [900 seconds](https://www.rfc-editor.org/rfc/rfc2328.html#section-13.1). Discard superseded reports before joining complementary fields. Keep the original headers and spans. Recheck the surviving reports when publishing age changes.
- Keep a finite set of disputed tags only if every surviving external supplies a tag. Preserve it through redistribution and subsequent local policies. Evaluate each value through the whole ordered policy under one shared work budget. A permit covering tags 7 and 42 settles an exhaustive choice between them. A permit covering only 42 distinguishes the two. A tag write replaces the choice, and a wire transfer or VRF leak clears it.
- Pair unnumbered OSPFv2 interfaces only across reciprocal point-to-point links in the same area and area type. Resolve the local interface index through the neighbour table. Keep a gap if the first hop is ambiguous.
- For an added link, check only the specified endpoints. Exclude passive interfaces, loopbacks and incompatible areas. The end with the smaller MTU rejects the peer unless that end ignores the MTU. A missing MTU needed for the check, unknown cost, network type mismatch or OSPFv2 subnet mismatch leaves the adjacency uncertain. Preserve other adjacencies on the segment.

## Shortest paths and gaps

In the [shortest-path calculation](../../../crates/rsim-routing/src/ospf/spf.rs), require a return link. At equal cost, process networks before routers and combine next hops from all equal-cost parents. OSPFv3 identifies a network by its designated router and interface ID. Read its prefixes from intra-area-prefix LSAs and the neighbour's link-local next hop from its link LSA. Include secondary prefixes on transit networks. Exclude the calculating router's own subnets. When the path count exceeds the configured or profile limit, keep the alternatives and record the installation assumption in `Route::selection`.

With an active backbone, an area border router first reads backbone summaries. A transit area with a reachable virtual-link endpoint can improve a backbone route while preserving its path type. It cannot add a destination. Without an active backbone, read summaries from all attached areas. A virtual link of the calculating router produces a note and a `FromCost` gap at the link cost.

Keep the builder's area border rules separate from summary lookup. An up, addressed passive or loopback backbone interface can count toward FRR OSPFv2 border status. Passing on inter-area routes still requires an active backbone adjacency. Check the NSSA translator election against reachability and router ID. Preserve the profile's forwarding address, P bit and default route rules. An uncertain translator leaves a gap in the affected AS.

Use the narrowest justified [`GapReach`](../../../crates/rsim-routing/src/ospf/mod.rs). Check `Route::unknown` for present routes and `Calculation::absent_gap` for absent ones.

| Evidence | Scope |
|---|---|
| Known missing advertisements | Use exact `Prefixes` or the eligible `Import` range. Include external routes whose forwarding address depends on a missing prefix. |
| Unknown summary or external prefixes | Use `InterArea` or `External`. Both can affect an absent route. |
| Missing shortest-path vertex | Use `FromCost` at the cost of reaching the vertex. Lower-cost intra-area paths stay known. A hidden intra-area path can beat any inter-area or external route. A missing root router LSA requires `All`. |
| Uncertain adjacency | Compare routes with and without each possible adjacency in attached areas. Include the databases beyond the link. Check all uncertain links together for changes that require more than one link. If further gaps prevent comparison, minimise the sum of the cost to each reachable endpoint and its link cost. |

The [library test target](../../../crates/rsim-routing/src/lib.rs) includes the [OSPF database](../../../crates/rsim-routing/tests/integration/ospf.rs) and [builder](../../../crates/rsim-routing/tests/integration/ospf_build.rs) suites. The [integration target](../../../crates/rsim-routing/tests/integration/main.rs) registers the BGP suites and the independent OSPF oracles.

## BGP inputs and policy

Declare every object a stage reads in [`RoutingStage::reads`](../../../crates/rsim-routing/src/bgp/stage.rs). Include both session ends, profiles, policies reached through `apply`, referenced lists, IGP routes, candidates and aggregate contributors as applicable. Extend the [stage mutation tests](../../../crates/rsim-routing/tests/integration/bgp_stage_reads.rs) when a stage gains an input. Changing an undeclared object must leave its result unchanged.

Use [process options](../../../crates/rsim-routing/src/bgp/process.rs) for the applicable family and [BGP profile](../../../crates/rsim-routing/src/bgp/profile.rs) defaults. Keep an undefined policy distinct from an absent neighbour policy. On NX-OS the process override for undefined policies leaves defined policies intact.

Preserve [route-map and RPL order](../../../crates/rsim-routing/src/bgp/policy.rs), including `continue` and nested `apply`. Explore both results of an unread match. Reuse the choice for the same predicate on unchanged input. A write can change the next match. If both branches agree on the route and policy effects, retain only spans common to both. Different outcomes or an unsupported action on a reachable branch give `Unknown`. Keep resource limits distinct from unread predicates.

For [session transfers](../../../crates/rsim-routing/src/bgp/session.rs), distinguish received seeds from accepted seeds. Only received seeds still need import policy. Preserve AS, originator and cluster loop checks. Apply export filters to reflected paths even when attribute changes are disabled. FRR requires `allow_reflected_policy` for reflected changes. IOS-XR requires `ibgp_policy_out_enforce_modifications`. Check [propagation](../../../crates/rsim-routing/tests/integration/bgp_propagation.rs) with a deny, a permitted edit and a local advertisement.

For multihop peers, count physical forwarding hops to the remote TCP endpoint. Resolving a gateway through another prefix on the same router consumes no TTL. Two gateways can share a completed resolution. Only a dependency back to an active ancestor forms a recursive loop. A discard route can resolve a BGP next hop for blackholing, but it cannot carry the session. Preserve the alternatives when some paths discard and others forward.

## BGP selection

Keep [candidate sources](../../../crates/rsim-routing/src/bgp/propagate.rs) in decision order. An unreachable next hop excludes the candidate. Uncertain reachability produces an unknown offer. In the [decision](../../../crates/rsim-routing/src/bgp/decision.rs), require evidence only when the comparison needs it. A missing attribute on a path eliminated by an earlier step cannot change the winner. Check router IDs when a multipath limit cuts a tie.

Use `med_group` for deterministic MED. IOS-XR and NX-OS put a [leading `AS_SET`](../../../crates/rsim-routing/tests/integration/bgp_decision.rs) in the internal group. Handle leading confederation segments separately. When MED makes the winner depend on arrival order, use `order_winners` to retain every possible winner. The subset calculation for a Smith set with ties stops at `ORDER_WINNERS_LIMIT` (16 candidates). An oversized set gives an unknown selection.

Two eBGP paths equal through IGP cost tie unless router ID comparison applies. Use the collected selection to break a tie only when it marks exactly one tied path. Check collected next hops only in the absence of a marked peer. Collapse equivalent ties only if the installed paths and every outgoing advertisement and leak agree under `same_effect`. Check advertisements before the receiver's import policy. Keep ties that affect an aggregate or a router ID comparison.

## Redistribution and EVPN

[Redistribute](../../../crates/rsim-routing/src/bgp/redistribute.rs) installed routes of the matching VRF, family and source. Apply the profile's OSPF route types and default route rule. Keep unread tags on static and external OSPF routes uncertain until replaced. For OSPF redistribution of BGP, exclude defaults and apply the profile's iBGP rule. Distinguish an empty installed table from missing VRF evidence.

An unresolved advertisement affects the RIB only if one of its possible sources installs a route. Check the offers of the completed decision before assigning a distance. A local `network` or redistribution keeps the source route. An aggregate can install a discard. Include incoming sessions, leaks and missing peer alternatives. Use the same [installation bound](../../../crates/rsim-routing/src/bgp/converge.rs) for forwarding and for the next redistribution round. An unfinished search supplies no such proof.

Group each aggregate with its contributors and each EVPN [route key](../../../crates/rsim-routing/src/bgp/mod.rs) with the unicast key of its prefix. A Type 2 key includes the route distinguisher, host prefix, Ethernet tag and MAC. Keep the binding off the unicast key.

- [VRF leaks](../../../crates/rsim-routing/src/bgp/leak.rs) require matching route targets. Resolve the next hop in the exporting VRF. Prevent a second leak or EVPN export of an imported path.
- Type 5 export requires family activation, a route distinguisher and a known tunnel endpoint. Match imports by family and targets. Exclude a local path with the importing VRF's distinguisher and a path via its own tunnel endpoint. Resolve imported next hops in the configured underlay VRF or the default VRF. Preserve every eligible tunnel endpoint in `overlay_candidates`.
- A remote [Type 2 advertisement](../../../crates/rsim-routing/tests/integration/bgp_evpn_mac_ip.rs) needs the router MAC community for host route import. Check remote MAC learning separately. Preserve the VNI, targets, source spans and any cause of an unknown tunnel endpoint.

## BGP convergence

The [solver](../../../crates/rsim-routing/src/bgp/converge.rs) starts with no best paths. Read the previous round for every synchronous update. Compare states exactly and retain cycle witnesses per component. A synchronous cycle can coexist with stable assignments. Check uniqueness over possible candidates from distinct sources. When the proof fails, check a collected state or search the remaining assignments. Validate each assignment against simultaneous decisions. Ground unknown selections by replay from no path.

| Result | Evidence |
|---|---|
| `Converged` | Preserve timing qualifications and any reliance on observations. `ObservedTie` settles a tie. `CollectedState` requires a stable state consistent with the observations, including installed multipath membership. A best peer alone cannot confirm extra paths. |
| `MultipleStableOutcomes` | Distinct outcomes differ in installed paths or advertisements. Use `GroupResult::outcome_count()` for the count. Stored examples can be incomplete or empty. Preserve an [identical selection](../../../crates/rsim-routing/src/bgp/converge/tests/stable_effects.rs) across outcomes only with complete evidence, including all multipath members. |
| `NoConvergence` | A completed search finds no stable assignment and the forward pass has a cycle witness. A dispute wheel alone cannot establish a cycle. |
| `Unknown` | Distinguish an incomplete search (`StepLimit`) from a limit outside the search (`ResourceLimit`), unresolved inputs and internal inconsistencies. Zero recorded outcomes after a limit proves nothing about stability. |

Count EVPN Type 5 keys from sparse origins and reachable distinguishers before expanding the groups. [Admission](../../../crates/rsim-routing/src/bgp/converge/admission.rs) charges one visit per key and the logical queue size of the whole group. A pass has 1,000,000 visits and 256 MiB of queue space. A rejected group consumes neither allowance. Account separately for the complete result, including rejected rows, with 512 MiB of logical storage and a 128 MiB key index limit. Refuse an unrepresentable result before expansion. Preserve the affected prefix and source evidence through installation for a representable rejection.

The [search](../../../crates/rsim-routing/src/bgp/converge/search.rs) shares a successful derivation only while extending its assignment with a previously empty slot. Retry failed reads. Reuse a stability check only when the chosen source and the complete competing offer set were resolved. Keep one memo entry per variable, record the branch that established each path and proof, and discard that branch’s entries before its sibling runs. Compare ordered outcomes, observation use, steps and both budgets with the uncached search. Check all eight exit combinations and next-hop reads on the [connected three-speaker line](../../../crates/rsim-routing/src/bgp/converge/tests/stable_effects.rs).

Keep independent components decidable. For an unresolved component, include possible routes absent from the sampled cycle. Check the [convergence cases](../../../crates/rsim-routing/tests/integration/bgp_convergence.rs) for multiple stable schedules, incomplete searches and effects on forwarding.

## Reuse and withdrawals

For [base result reuse](../../../crates/rsim-routing/src/bgp/converge/tests/reuse.rs) in `compute_on`, compare participating processes, variables, dependencies, origins, seeds, route targets and candidate domains. Compare each predecessor's transfers in candidate order under both IGP views. Equal domains alone can conceal a changed offer. Recompute groups with `GroupResult::used_observed`. If observations differ, allow reuse only when the change removes an unused mark and every component passed the uniqueness check without a qualification.

Locate each prior group through the private route table. Check the complete keys and the positions in the corresponding event range. If events are out of group order, calculate fresh results. When most groups share tables and all remaining groups form single-member classes that needed no search, solve those classes directly. Compare both paths in the [withdrawal benchmark](../../../crates/rsim-routing/benches/routing/calibration/fabric.rs) with `RSIM_ROUTING_VALIDATE_SPARSE=0` and `1`. Set `RSIM_ROUTING_PHASES=1` during timing runs to distinguish validation, network reconstruction, grouping, solving and evidence transfer.

On IOS-XR and NX-OS, [retaining a tied eBGP winner](../../../crates/rsim-ingest/src/bgp_build/observed.rs) requires an unrestricted calculation first. Check the single incumbent, unchanged attributes, direct session in both directions and consistent sender across all outcomes. Incomplete evidence or router ID comparison prevents retention. Charge the second calculation to the shared budget.

Share a calculation only for groups with one non-default prefix and no aggregate. Match families, key shapes, prefix-list decisions, origins, redistributed routes including their administrative distances, seeds, observations and span counts. Recompute when a diagnostic includes the first group's prefix or a span has two possible replacements.

A [Type 2 class](../../../crates/rsim-routing/src/bgp/converge/tests/evpn_classes.rs) requires one known local binding per prefix. Match the originating process, distinguisher, tag, VNI, next hop, targets and router MAC. Restore each host's key, VNI and spans. Map host evidence one-to-one, preserve file name lengths and leave shared configuration spans fixed. Solve received Type 2 seeds, marked Type 2 keys, competing bindings and unresolved attachments individually.

On a tree of sessions with one local Type 2 origin, replay the export and import policies along the unique path to each receiver. A pending tunnel can prevent selection even when the received VNI and targets are known. A stripped route target or missing router MAC can prevent tenant import while preserving a layer 2 binding.

Several known local hosts can depend on the same unresolved tunnel. They can share a completed fixed-point calculation when the class has no other origin and the evidence is independent of the host key. Keep every unresolved import, route key and event. Compare with separate host calculations before and after the next hop resolves. A cycle, resource stop or host-specific diagnostic precludes this reuse.

The [first underlay calculation](../../../crates/rsim-routing/src/bgp/converge/underlay.rs) can defer equivalent local hosts only with an unresolved unicast witness for each class. Charge every original group in order on an accepted retry. Use only the full calculation for routes and events. Compare fresh and reused results after a host moves or withdraws, including route keys, spans and event order.

## Cross-protocol rounds

Merge [component masks](../../../crates/rsim-ingest/benches/component_masks.rs) with each VRF's local prefixes on the first calculation. Later rounds use the local and previously installed prefixes. Run normal installation for competing routes and for every mask when a candidate resolves a gateway recursively.

In a held scenario, compare the preceding round's BGP input and IGP tables before reusing a complete calculation. Otherwise validate each candidate group independently. Charge admission in the original group order on every round. The original snapshot still supplies the evidence for retaining observed incumbents.

The [estate](../../../crates/rsim-ingest/src/estate.rs) uses installed BGP state to rebuild OSPF and the IGP view for the next BGP calculation. Include next hops, metrics, unknown prefixes and import ranges with their evidence when comparing states. The [round runner](../../../crates/rsim-routing/src/rounds.rs) records up to 64 transitions for this calculation. A hash locates a possible repeat and exact equality proves a cycle. Never rerun a recorded transition against a live scenario cursor or charge its budget twice. Reuse the previous OSPF result only while all the mutable redistribution inputs remain equal. When a scenario takes more rounds than its base, check the current observations against the final base dependencies before using any mark.

On a cycle, mark oscillating prefixes and their dependants unknown. Include aggregates whose contributing route disappeared. At `MAX_ROUNDS` (64) without a repeat, return `Rounds::NotSettled`. Mark the BGP prefixes of each unsettled component unknown, including changes that have yet to reach every member. Sessions, VRF leaks and OSPF domains connect the component. Check [mutual redistribution](../../../crates/rsim-routing/tests/integration/bgp_redistribution.rs) with and without a policy that breaks the cycle.

Preserve the union of possible imports in the repeating states, or in all rounds when the work limit is reached. Keep each range in its own VRF and flooding scope. Check missing peer routes against those ranges even when no installed route changed. An outer cycle alone cannot establish that the BGP solver failed.
