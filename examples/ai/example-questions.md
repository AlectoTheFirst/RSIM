# Questions for an rsim agent

Use [the rsim skill](../../.agents/skills/rsim/SKILL.md) with the store for the selected example. The two demo networks use separate stores.

## Frankfurt and Paris

Seed the [demo store](../../README.md#explore-the-demo-network).

- Which switches connect directly to `fra-dc-leaf1` over physical links?
- Can `10.22.110.21` reach `10.11.10.11` over TCP from port 40000 to port 443? Identify the snapshot and check the reply.
- Repeat the same trace with `fra-wan2:TenGigE0/0/0/0` down for this query only. Which WAN path remains available?

Compare the results with the [WAN failure example](../../.agents/skills/rsim/examples/change-assessment.md).

## Global demo

Seed the [global demo store](../../demos/global/README.md).

- Why does the TCP handshake from `10.32.10.11:40000` to `10.16.30.11:5432` fail? Identify the rule for each direction.
- Which addresses in `10.32.10.0/24` have the same result with those ports? Separate any addresses for which rsim cannot decide.

Compare the results with the [database trace](../../.agents/skills/rsim/examples/reachability.md).

## Collection

On an instance with a reported collection failure, identify the affected device and failed section. When did that section last succeed? Which decisions in the path depend on it? Follow the [failed read example](../../.agents/skills/rsim/examples/failed-collection.md).
