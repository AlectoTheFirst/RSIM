---
paths:
  - "crates/rsim-guard/**"
---

# `rsim-guard`

`rsim-guard` compares the computed route table of a device and VRF with its collected route table. It has no I/O. `compare` gives one row for each prefix of the 2 tables in prefix order, with one category: `match` (the same kind and next hops), `differ` (with the fields `kind` or `next_hops`, and with `compare_with` also `distance` or `metric` when both sides of `Sides` know the value and the values differ; a `Value::Mixed` of the routes of a prefix with more than 1 value differs from a `Value::One`), `only_computed`, `only_collected`, `not_computed` and `seeded` (a collected route that the calculation takes as its input). A route is `not_computed` with its reason when the class of the collected route is `NotComputed`, when the collected route has no next hop (`collected route unknown: <reason>`), or when the computed route has no next hop and is not a local or a discard route (`computed route unknown: <reason>`), also with no collected route. A prefix of the collected table with no collected route, for example a local route of the config, is left out, and so is a prefix inside `127.0.0.0/8`, `::1/128` or `fe80::/10` and the prefix `169.254.0.0/16` itself. A prefix inside `169.254.0.0/16` that is longer, such as a `/30` transit subnet, is compared. If no collected route is a local route, the computed local routes are left out. `mark` sets `MatchesCollected` and `DiffersFromCollected` on the routes of the collected table, and no flag for a route that is `not_computed` or `seeded`. For an `only_computed` route, the longest route of the collected table that covers its prefix gets `DiffersFromCollected`, also after a match. A collected table that holds the prefix itself gets no flag for it. `View::of` gives the kind, the next hops and the reason of one route. `Counts::rate` is the share of the matches in the compared routes, in percent with 1 decimal; the routes that are not computed and the seeds are outside it.

`ospf::compare_databases` compares the OSPF database that the twin builds for a router with the collected database of the same router, version and VRF. It gives one row for each LSA key in the order of area, LSA type and key, with one category: `match`, `differ` (with the fields that differ), `only_built`, `only_collected` and `not_computed`. A collected LSA with no built LSA of its key, or with a built LSA that differs, is `not_computed` when a gap of `Database::gaps` or `Database::own_gaps` of the built database with its advertising router, its area and its type reaches it: a gap of the reach `All`, `InterArea` or `External`, or a gap of the reach `Prefixes` that holds the prefix of the LSA. A gap of the reach `Prefixes` reaches a router LSA only if each link that the built and the collected LSA do not share is an OSPFv2 stub or transit link whose subnet the gap holds, or a point-to-point link whose interface address a prefix of the gap holds. The row then holds the detail of the gap as its reason. `ospf::Counts::rate` leaves the rows that are not computed out.

## Commands

| Task | Command |
|---|---|
| Guard tests | `cargo test -p rsim-guard` |
