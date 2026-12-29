# Infrahub cabling

Each Infrahub branch occupies one device in the snapshot store. Its cables can connect existing ports in the twin. The branch adds no forwarding device or network function. Follow the [common ingestion rules](../components/ingestion.md) when changing how the [estate](../../../crates/rsim-ingest/src/estate.rs) passes cable links to the [link join](../../../crates/rsim-ingest/src/links.rs).

## Snapshot sections

Keep schema-specific kinds and attributes in the [collector](../../../crates/rsim-collect/src/infrahub/normalize.rs). The [branch reader](../../../crates/rsim-ingest/src/infrahub/read.rs) consumes the normalized `meta` object and four lists, `locations`, `devices`, `patch_panels` and `cables`. Preserve the source span of each row, including nested panel ports.

- Report missing sections, invalid list shapes, top-level rows without an `id` and each warning in `meta.schema_warnings`. The reader silently skips nested ports without an ID.
- Exclude all rows with a duplicate ID within a section and record a note. Check port IDs across both sides of all retained panels.
- Require exactly two endpoints with nonblank IDs per cable. If an endpoint ID belongs to a panel port, its role and any supplied `panel_id` must agree with the port. Skip conflicting cables with a note.

Review [`KEPT`](../../../crates/rsim-ingest/src/infrahub/mask.rs) before exposing a new field in source lines. The [JSON mask](../../../crates/rsim-ingest/src/mask.rs) applies the common secret rules and masks the value of every unlisted key, including all descendant keys and values. The unlisted key itself remains visible subject to URL masking.

## Device identity

For each Infrahub device, find the nearest location with role `site` at or above its rack. If none exists, follow up to eight hosting devices, then try the deployment location and its ancestors. Use the twin device's site from the snapshot manifest when available.

Exclude provider ports and decommissioned devices from [device matching](../../../crates/rsim-ingest/src/infrahub/match_device.rs). Apply the rules in order.

1. Compare serial numbers without regard to case. Ignore placeholder serials.
2. Compare the host address of `primary_address` with the management and local addresses.
3. Match the site `shortname` and the host or device name.
4. Match the host or device name. Reject a mismatch between two known sites.

Compare names in lower case. If no full name matches, compare the first labels only when at least one name lacks a domain. Never index a twin IP address as a short name.

Only a branch device with no candidates proceeds to the next rule. Report ambiguous matches and stop matching those branch devices. If multiple devices claim the same twin device in one rule, reject all those claims and reserve that twin device against later matches.

## Cable paths and links

[Trace](../../../crates/rsim-ingest/src/infrahub/trace.rs) paths between interfaces. Record each complete path once. Each panel crossing requires a unique front and rear pair on opposite sides of the same panel. Preserve the ordered cable IDs, spans and panel port labels.

Skip console connections and decommissioned devices silently. Report a shared endpoint once and discard every path through it. Reject paths with unknown roles, missing devices or ports, incomplete or ambiguous connections, repeated endpoints or more than 16 panel crossings. Record the cause.

[Resolve provider ports](../../../crates/rsim-ingest/src/infrahub/mod.rs) by comparing the trimmed `external_id` with the Fabric port UUID after the last slash, ignoring case. Fall back to the exact Fabric port name only when no UUID matches. Skip decommissioned ports. Report missing, ambiguous or competing claims and leave them unresolved.

Resolve interface aliases and map members to their port channels before folding paths. Keep paths with an unmatched device in `Folded::outside`. Report and reject links within one device. Accept only these arrangements.

- One path connects two individual ports.
- Member paths connect two port channels.
- One port channel connects to two member port channels on different switches. Both switches must have valid vPC summaries with the same domain and vPC ID. Keep both far ports. The link join checks the peer link.
- One customer port channel connects to one Fabric port over one or more cables. Exclude ports in `unbundled_fabric`. The [Equinix summary](../../../crates/rsim-ingest/src/equinix/mod.rs) marks these ports when `lag_enabled` is explicitly false or the port has a conflict.

Report miswiring and reject the affected group of paths. Preserve every cable span. Add the span of each matching Fabric operator binding. A conflicting binding rules out the cable link and produces a note.

## Tests

Use the [Infrahub tests](../../../crates/rsim-ingest/tests/integration/infrahub.rs) for matching, panel validation and folding. Check the resulting links, source spans and forwarding in the [cable guard tests](../../../crates/rsim-ingest/tests/integration/cable_guard.rs). For changes to the normalized fields, also check the [collector fixtures](../../../crates/rsim-collect/tests/fixtures/infrahub/) and [collection tests](../../../crates/rsim-collect/tests/integration/infrahub.rs).

```sh
cargo test --locked -p rsim-ingest --test integration infrahub::
cargo test --locked -p rsim-ingest --lib infrahub
cargo test --locked -p rsim-ingest --test integration cable_guard::
cargo test --locked -p rsim-collect --test integration infrahub::
```
