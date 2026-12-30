---
title: Introduction
description: How rsim uses network snapshots to trace connections and test changes.
---

rsim builds a model of a network from device configurations and operational data. Use it to trace traffic, check whether replies reach the sender and test changes without touching the live network.

For example, a workstation can reach a web server through two WAN links. A [path query](/RSIM/rsim/first-query/) shows which routers carry the request and the reply. Repeat the query with one link down to check whether the other link can carry both directions.

<span id="pipeline"></span>

## How a trace works

1. Collect a snapshot. The [collector](/RSIM/rsim/collection/) reads configurations and tables such as routes, MAC addresses and neighbours. A snapshot records the observations from one collection cycle.
2. Build the twin. A twin is the in-memory model of one snapshot. rsim connects devices, computes OSPF and BGP routes and checks them against the collected tables.
3. Run a query. A path query follows a connection. A set query checks a range of addresses, ports or other packet fields together. Each trace records the forwarding decisions and the available configuration lines or table rows behind them.
4. Read the result. A path can deliver traffic, drop it or leave the model. If the evidence cannot establish an outcome, rsim reports `Unknown` with a reason. [Understand the results](/RSIM/rsim/results/) explains how to check the reply and investigate uncertainty.

## Test a change

A [what-if scenario](/RSIM/rsim/what-if/) applies edits to a separate twin. Compare the same query on the base snapshot and the scenario to find broken connections or changes in the path. The original snapshot stays unchanged.

A claim checks a requirement such as reachability or isolation. A [guardrail suite](/RSIM/rsim/what-if/#guardrail-suites) groups checks that should hold after a change.

## Choose an interface

| Task | Interface |
|---|---|
| Inspect a trace and its network map | [Browser UI](/RSIM/rsim/browser-ui/) |
| Run a query directly against a local store | [Command line](/RSIM/rsim/cli/) |
| Inspect a running server from a terminal | [Terminal UI](/RSIM/rsim/tui/) |
| Automate queries against a server | [REST API guide](/RSIM/rsim/rest-api/) |
| Give an agent access to the twin | [MCP server](/RSIM/rsim/mcp/) and [AI agents](/RSIM/rsim/ai-agents/) |

<span id="decisions-and-assumptions"></span>

## Simulation assumptions and limitations

Check [platform support](/RSIM/rsim/feature-support/) for the features available on each vendor. The [simulation rules](/RSIM/rsim/assumptions/) explain how rsim handles missing observations and vendor defaults. The [architecture diagrams](/RSIM/rsim/architecture/#from-snapshot-to-trace) show how rsim builds and queries a twin.

## License

rsim uses the [Apache License 2.0](https://github.com/AlectoTheFirst/RSIM/blob/main/LICENSE).
