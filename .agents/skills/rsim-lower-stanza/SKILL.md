---
name: rsim-lower-stanza
description: Use when adding support for a vendor configuration stanza or collected field in rsim, from parser and coverage through routing, forwarding and trace evidence.
license: Apache-2.0
---

# Lower a vendor stanza

Read [AGENTS.md](../../../AGENTS.md), the [ingestion guide](../../../docs/contributing/components/ingestion.md) and each affected platform guide under [vendor changes](../../../CONTRIBUTING.md#vendor-changes).

1. Identify the vendor, platform, input format and expected network effect. Check the collector command or API request and its [fixtures](../../../crates/rsim-collect/tests/fixtures/). Model a successful empty read separately from a missing or failed read.
2. Add minimal synthetic [ingestion fixtures](../../../crates/rsim-ingest/tests/fixtures/) for a match, a near miss and an unsupported variant. Preserve the enclosing stanza, VRF, address family, policy order and canonical line ranges. Check masking for any sensitive field.
3. Follow the [stanza tree](../../../crates/rsim-ingest/src/stanza.rs) through the vendor parser and builder. Check [coverage](../../../crates/rsim-ingest/src/coverage.rs) for each node. Mark a subtree handled only if the handler covers its children. Classify a stanza as irrelevant only when it has no effect on the twin.
4. Keep defaults in the vendor profile. Preserve object dependencies and source spans. For an unhandled effect, check the [gate](../../../crates/rsim-ingest/src/gate.rs) on affected traffic and a control packet outside its scope.
5. Exercise the resulting route, packet, reply or inventory record in an [integration test](../../../crates/rsim-ingest/tests/integration/). Check withdrawal or removal when the stanza affects convergence. Follow the [test instructions](../../../docs/contributing/testing.md).

Update the [platform matrix](../../../docs/src/content/docs/rsim/feature-support.md) and [assumptions](../../../docs/src/content/docs/rsim/assumptions.md) if the supported behaviour changes. Distinguish collection, forwarding and simulation.
