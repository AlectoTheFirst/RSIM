# VeloCloud

Follow the [ingestion rules](../components/ingestion.md) when changing the [VeloCloud reader](../../../crates/rsim-ingest/src/velocloud/reader.rs), its fixtures or its tests. The [collector](../../../crates/rsim-collect/src/velocloud.rs) stores one device per enterprise. Each edge, including an HA pair, becomes one twin device with the ID `<store device>/edge/<edge logicalId>`.

## Sections and policy order

Check new inputs against [`SECTIONS`](../../../crates/rsim-ingest/src/velocloud/mod.rs). Use `edges_v2` when `edges` has no rows with a logical ID. Preserve the [JSON stanza](../../../crates/rsim-ingest/src/velocloud/json.rs) of each value. In [coverage paths](../../../crates/rsim-ingest/src/velocloud/coverage.rs), use `*` for array elements and the module name for entries in `modules`. The [estate](../../../crates/rsim-ingest/src/estate.rs) assigns shared coverage to the enterprise and edge coverage to each twin device. Use the edge row as the source span for any edge function without a more specific span.

The [module merge](../../../crates/rsim-ingest/src/velocloud/effective.rs) checks the enterprise scope before the operator scope. The first scope that lists the module selects the profile. Apply `edgeSpecificData` over the profile and merge each segment by key. Put edge rules first, then profile rules whose `ruleLogicalId` the edge did not replace. Preserve the positions of malformed rules and rules without IDs. Business policy defaults follow the ordinary rules.

If the profile is unavailable, keep the edge overrides and mark the remaining rules unknown. An empty module body gives `Policy::NotRead`. In [rule matches](../../../crates/rsim-ingest/src/velocloud/rules.rs), open values such as `any` and `-1` leave the field unrestricted. Ignore disabled pre-NAT flags. Preserve known match fields when an active condition is unsupported, a value is unreadable or an object group is missing or contains a domain. Limit uncertainty to packets within those bounds.

An optional Edge CLI target uses the existing SSH transport. The collector reads the explicit mapping from `run --edge-arp FILE`. Bind it to the enterprise device, enterprise logical ID, edge logical ID and serial with `VelocloudSource::with_edge_arp`. See the [Edge CLI example](https://www.arista.com/assets/data/pdf/qsg/VC-SD-WAN-6.4-Operator-Guide.pdf#page=189). The collector issues `diag ARP_DUMP --count N` on each scheduled capture. Store row numbers and parsed columns in `edge_arp`. Exclude only the age column from change detection. A failed read, serial change or withdrawn target invalidates the old rows. Never derive SSH credentials or management addresses from Portal data.

Resolve each LAN interface by name or by a unique mapped VLAN. Keep ARP evidence within the interface subnet and segment. Follow a joined link. On an open LAN, label the assumption that the observed neighbour owns its address. Use the [VeloCloud 6.4 ARP timeout rules](https://www.arista.com/en/admin-guide-vc-6-4/sd-wan-6-4-configure-device-settings-for-profiles) for ALIVE, REFRESH and DEAD. A missing row in a bounded read cannot prove a drop.

## Segment forwarding

The [lowerer](../../../crates/rsim-ingest/src/velocloud/lower.rs) selects the LAN segment before session lookup. Established sessions bypass the stateful outbound firewall. A new SYN follows the ordinary rules. An unsolicited ACK drops in stateful mode and gives `Unknown` when the edge and segment state flags disagree. The [profile](../../../crates/rsim-ingest/src/velocloud/profile.rs) uses [`FirstPacket::TcpSyn`](../../../crates/rsim-functions/src/session.rs) for stateful traffic. ICMP and ICMPv6 errors without a session give `Unknown`. Commit stateful sessions before LAN forwarding or tunnel selection.

Keep a separate routing table per segment. The [overlay reader](../../../crates/rsim-ingest/src/velocloud/routes.rs) counts router, withheld and eligible exits separately. Use only preferred edge exits for forwarding. Preserve unlisted segment IDs and unresolved edge references. Skip the local edge's own overlay rows.

- Compare route class before cost at the same prefix. A static route with Preferred off ranks last. Within a class, lower cost wins. Keep all usable next hops when the best routes have equal costs or all omit cost. If the best routes mix known and missing costs or include an unresolved next hop, return `Unknown` for that prefix.
- A LAN BGP neighbour leaves only local and connected routes decidable in that segment. An unresolved far edge, a route between edges of the same role or backhaul from a hub also gives `Unknown`.
- The implicit default reaches business policy only with a readable `route_table.subnets` array. An empty array qualifies. Missing or malformed data gives `Unknown`.

Use the edge-to-edge action for overlay steering and the edge-to-cloud action for Internet traffic. Internet policy selects Direct, a segment gateway or the first backhaul target. Keep unsupported NAT actions and missing or unsupported Internet actions within the matching rule. Preserve QoS and DSCP evidence with `QosNotEvaluated`. Unmatched traffic at the end of an enabled outbound firewall or business policy remains unknown.

## WAN links and tunnels

Group listing rows by link logical ID. Prefer the row whose `internalId` matches the WAN module. Without a match, multiple rows are ambiguous. If the WAN module lists links, exclude groups that match neither an internal ID nor a logical ID. Use the module's `mode` for the link kind. A supplied carrier name can identify a private link only when there are no WAN module rows.

On an edge or cluster identity change, refresh that edge and any control plane that references the changed member or cluster. Keep unrelated edges on their normal schedule. Check the signature against the listing saved in the same snapshot before reusing a module. An older listing with the same link addresses cannot establish the authority of a later module.

If either `_freshness.stale` or `_freshness.modules.stale` is true, discard that edge's retained WAN and control plane settings from the calculation. Keep current listing data and unrelated LAN forwarding. Record a controller disconnect as an edge note. Use WAN states and peer paths to determine availability.

Pair public links with public links and private links within the same known network. Check peer counts against the original link pairs before applying scenario outages. To confirm a live tunnel, the number of stable and unstable paths must match the number of pairs with both links up. All pair states must be known. Require consistent totals, dead paths and other reported counters across every applicable observation, including a reported zero. A missing count cannot keep an isolated edge reachable when the scenario forces all links in a complete nonempty inventory down. An unresolved interface, VLAN or link setting can still make an affected tunnel uncertain.

For a cluster, consider all hubs with live paths. If a readable peer table shows none, check every hub for evidence of an outage. Apply the enterprise [HA setting](../../src/content/docs/rsim/assumptions.md#velocloud-hub-selection) only when the peer read is missing or failed.

In [tunnel selection](../../../crates/rsim-functions/src/sdwan.rs), `fixed` restricts traffic to the specified link. A missing link or no live pinned tunnel gives `Unknown`. Automatic steering keeps all candidates. Preserve other link policies in the trace and record a note. A retained tunnel with unknown state makes the selection unknown. An unpinned selection drops only when a nonempty inventory proves every candidate down. A missing peer row leaves the path count unavailable. Keep the span of the edge's inventory. Reserve a zero path count for a reported zero.

## Direct traffic and WAN ingress

For the [link join](../../../crates/rsim-ingest/src/velocloud/join.rs), use the WAN interface address as evidence and mark a different listing address as shared. Keep LAN neighbours in their segment and attach matching `ESTABLISHED` BGP session spans. A joined WAN link forwards to the peer. Exclude it from the enterprise transport network and mark its host route there unknown.

Direct uses active public links or a pinned link. A missing link state or a down pinned link gives `Unknown`. An unjoined link needs a usable external gateway even with DHCP. Prefer a nonzero `nextHopIpAddress`, then the interface gateway. A public address alone can reflect upstream NAT. Check outbound 1:1 mappings by interface and segment before NAT Direct. Unresolved precedence affects only matching traffic.

The WAN table contains local addresses and single outside hosts from port forwarding and 1:1 NAT rules that could apply to a WAN interface. A plain packet to an unmatched LAN prefix drops with [`NoRoute`](../../../crates/rsim-functions/src/routing.rs), including on a private WAN link. A VCMP packet uses its segment after decapsulation.

For plain WAN traffic, check the Direct return binding first. Preserve inbound rule order and select the LAN segment from the original tuple and ingress before session lookup and DNAT. An omitted segment selects the Global Segment. A disabled firewall publishes no inbound translations. A missing interface for an explicit outside address leaves only matching traffic uncertain.

Apply [Edge Access and SNMP restrictions](../../src/content/docs/rsim/assumptions.md#documented-vendor-rules) to local requests from the WAN, LAN and overlay. A disabled service denies access. An empty source list for an enabled service cannot prove access. Preserve explicit matches when another source is unreadable. An unmatched alternate translation address cannot reach a local service.

## Tests

Use [synthetic sections](../../../crates/rsim-ingest/tests/fixtures/velocloud/) and fake secrets. Check both the affected packets and an unaffected flow. For tunnel changes, compare the reported path counts with the forwarding verdict before and after a link outage.

| Test | Command |
|---|---|
| [Section reads, merging and coverage](../../../crates/rsim-ingest/tests/integration/velocloud.rs) | `cargo test --locked -p rsim-ingest --test integration velocloud::` |
| [Forwarding, replies and scenarios](../../../crates/rsim-ingest/tests/integration/velocloud_lower.rs) | `cargo test --locked -p rsim-ingest --test integration velocloud_lower::` |
| [Collection and refresh failures](../../../crates/rsim-collect/tests/integration/velocloud.rs) | `cargo test --locked -p rsim-collect --test integration velocloud::` |
| [Tunnel tables and edge facts](../../../crates/rsim-cli/tests/integration/velocloud.rs) | `cargo test --locked -p rsim-cli --test integration velocloud::` |
