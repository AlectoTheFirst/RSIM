# Route and OSPF comparisons

Keep `rsim-guard` free of I/O. Compare the computed and collected state of one device and VRF at a time. Preserve source spans from both sides.

## Route selection

The [RIB guard](../../../crates/rsim-guard/src/lib.rs) returns one row per eligible prefix in prefix order. Count a route as collected only if the prefix appears in both the collected forwarding table and the `routes` map.

- Exclude prefixes within `127.0.0.0/8`, `::1/128` and `fe80::/10`. Exclude `169.254.0.0/16` itself. Compare more specific subnets such as `169.254.10.0/30`.
- Check IPv4 and IPv6 separately for local routes. Omit a computed local route only when the family has no collected local routes and the prefix has no entry in `routes`.

Apply the collected class first. Keep the reason for `Class::NotComputed`. A `seeded` route supplies input to the calculation.

For other routes, `View::of` preserves explicit unknowns on either side. An empty next-hop list also means unknown except for local and discard routes. Report `not_computed` with the reason from the unknown side, even without a route on the other side. If both sides are unknown, use the collected reason.

For known routes, use `only_computed` or `only_collected` when one side is missing. Otherwise, `compare` checks `kind` and the full set of `next_hops`, including each gateway and interface and any discard selected alongside forwarding. With the [installed and collected attributes](../../../crates/rsim-ingest/src/guard.rs), `compare_with` also checks `distance` and `metric`. Skip a field if either side has `Value::NotKnown`. A `Mixed` set can include missing values and differs from `One`. Report `match` if all compared fields agree or `differ` with the fields that changed.

## Forwarding flags

`mark` sets `MatchesCollected` for a match and `DiffersFromCollected` for `differ` or `only_collected`. It leaves `not_computed` and `seeded` routes untouched.

Partition packet sets by the combination of forwarding action and route agreement. Even with the same next hop, two adjacent prefixes can have different guard results. Keep their source spans with the matching packets.

Keep `only_computed` prefixes separate in the [forwarding table](../../../crates/rsim-functions/src/fib.rs). At [route lookup](../../../crates/rsim-functions/src/routing.rs), set `DiffersFromCollected` for destinations where such a prefix would win, even without a collected route. Sibling prefixes and more specific collected routes retain their flags.

## OSPF databases

Pass databases for the same router, version and VRF to [`ospf::compare_databases`](../../../crates/rsim-guard/src/ospf.rs). Skip expired LSAs. Merge LSAs with the same comparison key and compare field values as sets. Use age, sequence number and checksum to select the current instance before comparing its body. A conflict between equally recent instances leaves the comparison unavailable. Order rows by area, LSA type and key, with area-free LSAs last.

Compare external tags and the NSSA P bit alongside the metric, type and forwarding address. Include the link-local address of a Link LSA. If the external type, tag or link-local address is unreadable and the remaining fields agree, report `not_computed` and identify the missing field. Keep a difference in the external route tag visible in the guard and evaluate the tag in redistribution policy. A tag alone has no effect on OSPF path selection, so it leaves the other routes in the flooding domain usable after an edit. See [RFC 2328, appendix A.4.5](https://www.rfc-editor.org/rfc/rfc2328#appendix-A.4.5).

Gaps leave `match` and `only_built` rows unchanged. For a `differ` or `only_collected` row, find the first applicable gap for each collected origin in the built database's `gaps`, then `own_gaps`. Match the advertising router, area and LSA type. If every origin has a matching gap, report `not_computed` with the distinct gap details as the reason.

- `All`, `InterArea` and `External` need no further check. `Adjacency` applies only to router LSAs. `FromCost` never suppresses a comparison.
- `Import` checks range inclusion. `Prefixes` requires the exact LSA prefix in the list, except for router LSAs.
- For a router LSA, `Prefixes` requires at least one differing link. Every differing link must have a known OSPFv2 scope within the same gap. Match stub and transit subnets exactly. Check that a listed prefix contains each point-to-point interface address.

## Verification

Run `cargo test -p rsim-guard --locked`. The [route tests](../../../crates/rsim-guard/src/tests.rs) check both single destinations and a prefix that splits across two guard flags. The [OSPF tests](../../../crates/rsim-guard/src/ospf/tests.rs) cover designated router changes, parallel links and gaps that leave unrelated differences visible.

For both guards, check that `Counts::rate` includes one-sided rows and excludes `not_computed` and any seeds. It returns the percentage of matches rounded to one decimal place, or `None` with no comparable rows.
