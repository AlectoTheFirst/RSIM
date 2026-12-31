# Snapshot ingestion

Build the twin from the snapshot store in [`estate`](../../../crates/rsim-ingest/src/estate.rs). Keep device I/O, inventory queries, clocks, randomness and async runtimes out of `rsim-ingest`. Lower vendor input directly into functions. Put defaults and implicit rules in the vendor profile.

## Device identity and freshness

Use the same device key in the lowering, [device facts](../../../crates/rsim-ingest/src/facts.rs), port summaries and trace. Keep the parent `store_device` for a device in a controller inventory. Take the vendor and collection time from the manifest. Preserve the source of each known fact. A manifest management address has no line span.

Use `not_collected` for a missing section or record. Use `not_read` for a missing field in a captured record, an unsupported value or a placeholder. Apply `placeholder_serial` and `placeholder_text` before matching devices. The [fact tests](../../../crates/rsim-ingest/tests/integration/facts.rs) check values, causes and spans.

For an old or missing router or switch configuration, [`Unavailable`](../../../crates/rsim-ingest/src/estate/unavailable.rs) retains identity and terminal ingress points. A fresh neighbour report can identify a port. A trace reaching that port ends in `Unknown` with `NotCollected`. Historical addresses can disqualify an external gateway. Never derive active ownership, links, routes or adjacencies from historical rows. An unavailable controller inventory can retain previously observed children. A fresh empty inventory removes them.

## Stanzas and gates

Keep the [structural reader](../../../crates/rsim-ingest/src/stanza.rs) independent of the vendor. Parse JSON and indented text with the line ranges of the canonical section. Use `nest_banners` to keep multiline banner text under the opening stanza.

Classify every stanza in the [coverage table](../../../crates/rsim-ingest/src/coverage.rs). A `Handled` entry needs a reader that records the lines it consumes. Use `Irrelevant` only when the stanza cannot affect the result. Unmatched paths are `Unhandled`. Prefer `Node` when children need separate checks. The longest path wins, then the most literal words, then the first entry. Preserve this order when combining indexed entries and wildcards. Register handled VRF nodes before the routing subtrees of equal rank. Shared routing lines depend on coverage in every VRF with a dynamic protocol.

Within a parsing pass, share the immutable classification rules for devices with the same vendor profile and route table inputs. Include the observed VRFs and dynamic protocol scopes in the key. Classify each document separately so its lines, unread stanzas and masked sources stay with the device.

For indented Cisco configurations, [`gate::find`](../../../crates/rsim-ingest/src/gate.rs) uses the longest matching `GATE` path in the profile. Gate an unhandled top-level stanza at device scope by default. Within a VRF, gate the first unhandled stanza of each subtree at VRF scope by default. An unhandled child of another handled or irrelevant top-level stanza needs an explicit two-segment entry. Keep the masked path, the reason `<path> not lowered` and the stanza span.

| Scope | Where the gate applies |
|---|---|
| `Device` | All routed ingress interfaces and switch ports |
| `Vrf` | Routed ingress in that VRF, or the device if the VRF cannot be identified |
| `Vlan` | The switch ports and SVIs of the listed VLANs, or all VLANs if the list is unreadable |
| `Ipv6Only` | IPv6 packets at routed ingress |
| `LocalInput` | Packets to a device address after the route lookup |
| `None` | No extra gate. Document which reader or observation covers the effect or why forwarding is independent. |

## Source spans and masking

Give each function the spans of the records or stanzas it uses. Use [`rule_spans` and `or_span`](../../../crates/rsim-ingest/src/source.rs) to combine rule evidence and supply a fallback. Use the first configuration line or the device record when no narrower span exists. Use the layer file for an added device. Keep assembly inside `rsim_core::share_span_files` and check file sharing with the [span helpers](../../../crates/rsim-test-support/src/spans.rs).

Use [`mask::section_lines`](../../../crates/rsim-ingest/src/mask.rs) before serving source lines. JSON masks cover VyOS, UniFi, VeloCloud, NX-OS, Equinix, Proxmox VE and Infrahub. Text masks cover NX-OS, IOS-XE and IOS-XR. Return `Refusal::NoMask` for an unsupported combination. Keep canonical line numbers for JSON and configurations. Use the TextFSM line split for template records. Preserve spacing on unchanged text lines.

- Mask the whole value of a secret JSON key, including nested keys and values. Keep the separate rules for user-defined subtrees, setting records, SNMP communities and crypt hashes.
- Check URLs in JSON keys and strings and in text words. Check both the whole word and its comma-separated parts. Mask credentials through the last `@` and secret query values. A username alone can remain for SSH and Git.
- Check quoted and punctuated secret words and inline assignments. Mask private key blocks from the opening marker through the closing line or the end of the section. Mask a JSON string containing an opening marker in full. Preserve public keys and certificates.

Test masked output against canonical line positions in the [mask tests](../../../crates/rsim-ingest/src/mask.rs) and [API source tests](../../../crates/rsim-api/tests/integration/sources.rs). Check reports, gate reasons and scenario previews for the same secrets.

## Partial tables

Keep section freshness separate from row validity in [`Collected`](../../../crates/rsim-ingest/src/collected.rs). Preserve health even for a device with no rows. Skip rows from blobs belonging only to stale sections. A partial extract can still establish a complete path for an individual prefix.

Resolve columns once per batch. Share repeated text and file names within a read. Preserve the exact text of noncanonical `Typed` cells and unknown protocol words. Cell equality uses the text. Keep interface addresses with their prefix lengths. Treat out-of-range distances and metrics as missing. Reject incorrect Arrow types and unsupported route schema versions. Versions 1 and 2 have no `active` flag.

Keep the table, span and any known interface or VRF for each unread row. Use the scoped accessors when building summaries and functions.

| Unread evidence | Effect |
|---|---|
| A required route field or a selected prefix | Apply `unread_routes_of` to its VRF. A missing VRF affects every VRF. |
| An address row | Apply the route gap to every VRF. Keep possible next hops out of endpoint placement with `gated_neighbours`. |
| A neighbour row | Suppress neighbour rows on that interface, or all interfaces when the interface is missing. Return `IncompleteTable` for affected resolutions. |
| A link row | Gate ingress and egress on the interface and its subinterfaces. Without an interface, gate device ingress. |
| A speed row | Withhold the speed table and derived bandwidths. |
| A MAC table row | Withhold the MAC table. An unresolved lookup cannot prove a miss. |

Read [`RouteTables`](../../../crates/rsim-ingest/src/route_tables.rs) and the section headers by VRF and address family. A complete table with no selected route is empty. A missing table leaves an unresolved range with a cause. On IOS-XE and IOS-XR, an IPv4 failure leaves the IPv6 result intact. Test both a [known IPv6 miss](../../../crates/rsim-ingest/tests/integration/iosxe_l3.rs) and [IPv6 forwarding](../../../crates/rsim-ingest/tests/integration/iosxr_l3.rs) while IPv4 remains unknown.

Preserve the narrowest known scope of an unread path. Where a whole VRF is unreadable, `unread_fib` supplies unknown defaults for both families with the row spans. Keep local routes, omit the guard and exclude unreliable selections from BGP and next-hop inference. Keep conditional OSPF default origination uncertain unless a readable non-OSPF default establishes it. Before falling back to connected or static configuration, check the vendor rules for dynamic routing and address acquisition.

## Port and cable joins

Keep [`links`](../../../crates/rsim-ingest/src/links.rs) independent of vendor modules. Resolve interface names in the adapter. Populate `Summary` with lowered port entries, addresses by VRF and tag, MACs, discovery records, next hops and peer facts. Keep the evidence for each physical member separate from its logical aggregate.

1. Match neighbour records by full host name or inventory alias before trying a short name. Use the short name only when at least one side lacks a domain and the match is unique. A shared port MAC cannot identify a port. Keep unmatched external reports in `Joined::seen`. Record ambiguous identities as notes.
2. Check reverse reports against the discovery protocol the far end collected. An LLDP report can stand alone if the far end collected only CDP or has no discovery section. A current empty LLDP table cannot confirm it. Require a reply when a section lacks protocol attribution. A conflicting far-port row prevents a one-sided link.
3. Apply bindings and Fabric descriptions before cable checks. Bind only lowered ports. Merge duplicate bindings and retain both spans. A valid binding displaces conflicting discovery links. Check single cables before forming vPC pairs, then check cables to both members of a confirmed pair.
4. Apply the address and uplink rules, then the subnet and ARP rule. Reject links with unlowered ends before counting claims. A port with competing claims gets a note and no link.

Pass snapshot sites and device facts to [Infrahub matching](../../../crates/rsim-ingest/src/infrahub/match_device.rs). Match by serial, primary address, site and name, then name alone. A name cannot join devices at different known sites. Stop on ambiguity. Preserve the available identity evidence when a snapshot lacks sites.

Keep cable IDs and spans from both sources in the [cable guard](../../../crates/rsim-ingest/tests/integration/cable_guard.rs). A matching cable can confirm a one-sided report when the far port has no record. `Match` adds evidence to the link. `CableOnly` joins otherwise unclaimed ports and excludes their switch ports from endpoint placement. `CableDown` excludes the down leg. `Differ` retains the other source's link. `OnlyObserved` records discovery links without cables between devices covered by cable inventory.

## Address evidence and endpoints

Use the [join tests](../../../crates/rsim-ingest/tests/integration/links.rs) for changes to inference or placement. Check the same address in multiple VRFs and on multiple ports.

- For address-based inference, require a unique owner and compatible VRFs. Exclude shared addresses. Follow an SVI's ARP and MAC evidence across confirmed links to a unique switch port. An untagged ARP row or a routed subinterface cannot start this cable inference. A gateway or peer address needs compatible untagged subnets on free ports.
- For an uplink with addresses, use sightings of those addresses or their ARP MACs. Use declared MACs alone only without addresses. Require one edge port. Keep a declared MAC seen elsewhere on that other port and report the conflict.
- Infer a subnet link only when exactly two ports on different devices share the subnet. Both must be free of links and named neighbours. Exclude host prefixes and link-local addresses. Require an untagged ARP row matching the other port's address and MAC. An untagged ARP row for a third address in that subnet prevents the join.

Build Layer 2 components from actual tag and native VLAN mappings, reciprocal circuits and matching tunnel segments. Cross a circuit only when the return mapping gives the same port and tag. All legs of a vPC walk must lead to the same attachment. A routed subinterface needs an unambiguous tag and subnet, matching MAC evidence and far ports that admit the tag. Omit conflicting address-to-MAC mappings from the host table.

Exclude device MACs, next hops including outside BGP peers, declared hosts behind uplinks and ports with peers from endpoint placement. Limit `UnknownMac` to the reachable Layer 2 components. Include the SVI's VLAN or the far VLANs of the routed port and tag. Widen the scope when the port or VLAN membership is unknown. Unrelated components remain eligible.

Use the networks of the SVIs whose ARP rows reach the endpoint. Conflicting networks leave the network and gateway unknown. Preserve distinct known gateway MACs in order. A missing gateway MAC alongside a known one leaves the gateway uncertain. Use a virtual gateway only with evidence of active ownership.

For an automatic gateway exit, `estate::mark_gateways` checks the observed main default against the forwarding VRF, family, interface and immediate gateway. A missing or link-local gateway cannot prove an exit. Check internal peers, retained addresses, configured virtual addresses and neighbours matching a known device MAC with missing address data. Keep uncertainty local to the affected handoff. The [estate tests](../../../crates/rsim-ingest/tests/integration/estate.rs) exercise stale addresses and independent exits.

## Route resolution and protocol inputs

Use the [shared resolver](../../../crates/rsim-ingest/src/resolve.rs) for recursive gateways. Keep explicit interfaces. Follow the longest match in the gateway's VRF, including a default for collected routes. Keep all distinct interface and gateway alternatives, discard choices and route spans. A missing, local, unread or looping resolution gives `Unknown`. Two paths meeting at a completed prefix do not form a loop.

For computed routes, combine the profile with [observed resolution rules](../../../crates/rsim-ingest/tests/integration/igp_tables.rs) from readable tables. Retain the base observations in a scenario. For FRR, use [`Config::nht_via_default`](../../../crates/rsim-ingest/src/vyos/config.rs) with the VRF and family. The traditional profile permits default resolution and the datacenter profile suppresses it. Apply `no-resolve-via-default` separately in each family of the default and named VRFs. Check `invalid_nht_for` first. A malformed setting leaves the affected rule unknown.

Keep [BGP session scope](../../../crates/rsim-ingest/src/bgp.rs) by VRF and family. Only `Complete` and `CompleteEmpty` establish absence within their scope. Keep `NotCaptured`, `Failed` and `Partial` distinct. Keep the [requested capture mode](../../../crates/rsim-ingest/src/bgp_routes/coverage.rs) separate from the outcome of each peer command.

For [BGP route tables](../../../crates/rsim-ingest/src/bgp_routes.rs), preserve the VRF, peer, command family and direction. IOS-XE and IOS-XR text needs a validated zero counter for `CompleteEmpty`. Without a counter, return `Failed` with no readable rows and `Partial` with readable rows. Reject inconsistent totals and conflicting families. Duplicate commands and truncated rows cannot prove withdrawal. Check [neighbour tables](../../../crates/rsim-ingest/tests/integration/bgp_routes.rs) and [expired sections](../../../crates/rsim-ingest/tests/integration/bgp_expiry.rs).

Join [peer facts](../../../crates/rsim-ingest/src/bgp_peers.rs) by VRF and address. Keep configured and observed AS numbers separate. Missing or cyclic inheritance leaves unstated settings unknown. Use the update source when configured. Otherwise the route lookup must give a single source address of the peer's family across all egress interfaces in the VRF. Record the egress interfaces in either case. Pair peers by reciprocal transport addresses. VRF names and AS numbers need not match across routers.

Run [`routing_peers`](../../../crates/rsim-ingest/src/bgp_config.rs) after source lookup on each pass. A configured address wins over a range. A dynamic peer requires one matching range in its VRF, resolved inheritance, a known source and a configured AS consistent with the summary. Keep the range in inventory and preserve the template and session spans. Scope gaps to the families and importing VRFs they can reach. Test [peer inheritance and activation](../../../crates/rsim-ingest/tests/integration/bgp_peer_contract.rs) in both consumers.

For [external BGP seeds](../../../crates/rsim-ingest/src/bgp_build.rs), prefer a complete, consistent received table and apply import policy once. Otherwise use a complete, consistent accepted table, then eligible collected BGP routes through the peer. Keep missing attributes unknown. A post-policy route cannot establish the result of a changed import policy. Preserve the dependencies of any inferred AS path.

Build [OSPF databases](../../../crates/rsim-ingest/src/ospf/mod.rs) by VRF, process and version with spans for each LSA. Use complete observations for router IDs and costs only where the source configuration still applies. Preserve exclusions from contradictory base neighbour evidence. Include connected host prefixes in [redistribution](../../../crates/rsim-ingest/src/ospf/inputs.rs). Exclude connected duplicates and unusable statics. Require all best-distance static hops to be usable below both eBGP and OSPF distances. Put uncertain prefixes in `static_gaps`.

Build the IGP view from the same candidates as the final installation. An uncomputed collected route blocks competing candidates except for local and connected routes. A seed with no known distance leaves a contest with another route kind unresolved. Use the [guard inputs](../../../crates/rsim-ingest/src/guard.rs) to compare installed attributes against the selected rows. Keep the [route comparison](route-comparison.md) separate from snapshot forwarding. Preserve the reason for each unguarded VRF.

Run routing rounds with the installed BGP state of the preceding round. Preserve next hops, metrics and unknowns. Keep prefix-specific OSPF gaps narrow. A cycle or exhausted round limit must leave the affected routes unresolved. Check both the [OSPF database readers](../../../crates/rsim-ingest/tests/integration/ospf.rs) and [BGP routing outcomes](../../../crates/rsim-ingest/tests/integration/bgp_routing.rs).

## Scenario changes

Use the [What-if edit kinds](../../src/content/docs/rsim/what-if.md#edit-kinds) and [`Layer`](../../../crates/rsim-ingest/src/scenario/layer.rs). Parse text for state edits, semantic edits and macros. Source edits require their structured payload. Split fields only outside JSON strings. Round-trip quoted display names containing spaces, commas, quotes or colons. Reject blank names and control characters. Vendor identifiers and base hashes cannot contain whitespace. Keep the original label and span when expanding a macro against the base.

Apply source edits to `config` in order. A replacement must come first for its device and match the manifest blob hash. Canonicalize and parse each result. Use [profile merge rules](../../../crates/rsim-ingest/src/scenario/patch.rs) and reject ambiguous edits. Compare each [preview](../../../crates/rsim-ingest/src/scenario/preview.rs) with the preceding configuration. Use the most specific impact path and all domains for unmatched changes. Classify the final configuration.

Map repeated keys by occurrence under the same parent. Keep base spans for consecutive unchanged lines and individually mapped key lines. For other ranges use candidate line numbers and the last layer that changed a line in the range. Preserve the offending edit's position on refusal.

An added device has no collected state. [NX-OS lowering](../../../crates/rsim-ingest/src/nxos/lower.rs) can synthesize deterministic MACs for enabled interfaces and join routed or switched ports. Exclude those MACs from endpoint placement. On an added link, prefer existing neighbour evidence. Synthesize a neighbour only on a joined port with a far MAC and a matching local tag. Keep the layer and address spans. Check the trace for `ADDED_LINK_ARP_ASSUMPTION`, plus `ADDED_DEVICE_ASSUMPTION` or `ADDED_SUB_INTERFACE_MAC_ASSUMPTION` when applicable.

For [bundles](../../../crates/rsim-ingest/src/bundles.rs), retain uncertainty about unread member states. Propagate a member failure to the remote member only with a unique physical pairing. Apply each end's minimum independently. Recheck bandwidth-dependent costs when the aggregate survives. Keep sibling VLANs up when only a subinterface fails. Apply [MTU overrides](../../../crates/rsim-ingest/src/mtu.rs) at both ends and recheck affected adjacencies.

Validate the observed [spanning tree](../../../crates/rsim-ingest/src/stp/mod.rs) before recomputing affected components. Use a common tree for STP and RSTP and a tree per VLAN for PVST+ and Rapid PVST+. MST observations cannot prove a new per-VLAN election. Flush invalid transit MACs and repeat the join when those rows change. Check ingress, known unicast and flood copies separately. Keep uncertainty within the affected components.

Use [bridge partitions](../../../crates/rsim-ingest/tests/integration/spanning_tree.rs) to check OSPF adjacencies and BGP transport in both directions. Reevaluate [gateway elections](../../../crates/rsim-ingest/src/scenario/fhrp.rs) before placing endpoints. Elect separately for each confirmed LAN, protocol, group and virtual address. Losing a peer observation alone cannot elect a new owner.

Check [session filters](../../../crates/rsim-ingest/src/session_check.rs) against the base and the twin with source edits. Start packet sets at the receiving interface. Test both BGP connection directions and the OSPF multicast and unicast classes. Check [BFD activation](../../../crates/rsim-ingest/src/estate/bfd.rs) for the specific peer or interface. An empty trace cannot prove delivery.

For managed BGP peers check each sender's hop limit. An exhausted limit proves failure. An established session can support unchanged transport, but a route change requires fresh evaluation. Keep [FRR active opens](../../../crates/rsim-ingest/tests/integration/bgp_nht.rs) separate from packet forwarding. Two blocked initiators prevent establishment. One allowed initiator alone cannot prove passive establishment.

Use [`forward_with_attributes`](../../../crates/rsim-ingest/src/scenario.rs) to compare base and scenario routes. Include surviving backups, distances, recursive gateways and egress availability. Preserve a usable uncomputed route across a proven independent edit. Keep the protocol cause when routing changes. Check OSPF metrics even with the same next hop. Compare both sets of dependencies, including losing paths and summaries from a differing area. A RIB disagreement gives `DiffersFromCollected`. Database uncertainty gives `NotChecked`.

## Reuse and verification

Use `estate::build_for_changes` to prepare a snapshot and its base together. For lazy preparation pass the original twin to `estate::base`. Keep that twin and base together for `build_scenario_on` and sweeps. The generation owns a store pin and the resolved snapshot, including inherited devices. A reopened store must resolve the same snapshot. A cycle number or display time alone cannot identify it. Check `Estate::reused` at each boundary.

For an in-memory model, pass the same device inputs and session sections to `assemble_with` and `assemble_base`. The latter now returns `Result<Base, String>`. Handle the error before reusing a base. Editing the builder invalidates its link to the original inputs.

- A [sweep](../../../crates/rsim-ingest/src/estate/sweep.rs) pins one base, one snapshot and the exact ordered prefix of enabled layers and labels. Share the source images, vendor parses and filter checks only across link failures on that prefix. Recalculate fault interactions for each member. A parsed edit never qualifies as an unchanged snapshot input.
- Match the full input key, including device, vendor, section bytes, file names and collected state. Reuse classification only for unchanged configuration and unread results only for the same consumed lines. Rebuild summaries affected by failed interfaces or added links.
- Reuse a join only with equal summaries, next hops, device MACs and unknown MAC records and no pending gateway election.
- Match OSPF inputs and placed devices at the same calculation position. Exclude builds with contradicted processes. For BGP compare processes, sessions, seeds, redistributed routes, collected selections and IGP tables. A changed calculation cannot assume the base selection.
- Check the [vendor dependencies](../../../crates/rsim-ingest/src/estate/lowering.rs) of final lowerings. NX-OS and IOS XE read spanning tree changes. VyOS and NX-OS read OSPF from collected state. IOS XR and IOS XE read it from the join. Reuse final functions only with unchanged parsed inputs, joins, protocol results, gateway evidence and steady forwarding tables. Check port uncertainty, spanning tree changes, cost conflicts and unenumerated imports. Share individual functions only when their identifiers and `NetFunction::same` agree.

Use the [differential helpers](../../../crates/rsim-test-support/src/delta.rs) to compare full and held builds, including refusals. Add [scenario tests](../../../crates/rsim-ingest/tests/integration/scenario.rs) for withdrawals, reverse edits, packet and reply outcomes, spans and assumptions. Check an unaffected path with the same initial flow state. Run the affected integration module first, then `cargo test -p rsim-ingest --locked`.
