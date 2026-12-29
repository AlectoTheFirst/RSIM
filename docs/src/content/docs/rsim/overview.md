---
title: Overview
description: How rsim collects device state, builds an immutable digital twin and evaluates path and packet-set queries.
---

rsim builds an in-memory digital twin of a network from [collected device configs and operational state](/RSIM/rsim/collection/). It compiles each device directly into [typed network functions](/RSIM/rsim/architecture/#function-graph), computes OSPF and BGP routing, and runs reachability queries, guardrail claims and [what-if scenarios](/RSIM/rsim/what-if/) on the compiled graph. Trace steps keep available source spans from text lines or table rows. The engine returns `Unknown` with a reason when it cannot determine an outcome. An unresolved ingress can give `Unknown` before the first step.

The [platform matrix](/RSIM/rsim/feature-support/) lists the operations rsim supports on each platform.

## Pipeline

```mermaid
flowchart LR
  DEV["Network devices<br/>read-only SSH and HTTPS"] -->|"rsim-collect"| STORE[("Snapshot store<br/>versioned configs and tables")]
  LAYERS["What-if layers<br/>config patches, failures, routing edits"]

  subgraph BUILD["Twin build (rsim-ingest, rsim-routing, rsim-guard)"]
    direction TB
    LOW["Classify stanzas and lower<br/>into typed functions"] --> CONV["Join links across vendors<br/>and converge OSPF and BGP"]
    CONV --> GUARD["Compare computed routes and OSPF<br/>against collected tables"]
  end

  STORE -->|"snapshot"| LOW
  LAYERS -.->|"scenario twin<br/>store unchanged"| LOW
  CONV --> TWIN["Immutable twin in memory"]
  GUARD --> TWIN

  subgraph EVAL["Evaluation (rsim-engine)"]
    direction TB
    Q["Path or packet-set query"] --> EX["Executor<br/>forward branches and reply with FlowState"]
    EX --> ANS["Traced outcome<br/>Deliver, Drop, Exit or Unknown"]
    ANL["Tables, claims, suites,<br/>impact reports and sweeps"]
  end

  TWIN --> EX
  TWIN --> ANL
  ANS --> OUT["CLI, MCP, REST API, browser UI, TUI"]
  ANL --> OUT
```

1. `rsim-collect` reads each device with read-only SSH or HTTPS commands and writes the answers to a snapshot store. The store keeps [30 days of history](/RSIM/rsim/snapshot-management/#snapshot-retention) by default and always keeps the newest snapshot. A loaded twin keeps its source files and tables until the last reader releases it.
2. `rsim-ingest` loads one snapshot and classifies every config stanza as handled, known-irrelevant or unhandled. It lowers the handled stanzas and collected rows into function instances, joins links across all vendors, computes OSPF and BGP routes with `rsim-routing`, and compares them against collected tables with `rsim-guard`.
3. `TwinBuilder` validates function composition and builds an immutable twin in memory. What-if layers (`link-down`, `device-down`, `link-add`, `add-device`, session and external-route edits, config patches, OSPF cost changes and macros) build scenario twins on top of a snapshot without writing to the store.
4. The executor sends a single packet or a packet set from the resolved ingress function. An ordinary split assigns each input packet to exactly one branch. Forwarding alternatives and flood copies can include the same packet. The partition rule applies separately within each alternative or copy. With replies enabled, the executor attempts a reply for each delivered branch using the sessions and NAT translations in `FlowState`. It reports when a reply cannot start.

<span id="decisions-and-assumptions"></span>

## Simulation assumptions and limitations

rsim prefers collected operational state over inference, validates computed routes and spanning trees against collected tables before a scenario relies on them, and returns `Unknown` with a cause when evidence or vendor documentation does not settle an outcome. [Simulation assumptions and limitations](/RSIM/rsim/assumptions/) lists the vendor profile rules, unconfirmed profile defaults and fail-closed `Unknown` cases.

## License

Apache-2.0. The text is in `LICENSE` in the repository root.
