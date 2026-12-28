# rsim

[![CI](https://github.com/AlectoTheFirst/RSIM/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AlectoTheFirst/RSIM/actions/workflows/ci.yml)
[![CodeQL](https://github.com/AlectoTheFirst/RSIM/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/AlectoTheFirst/RSIM/actions/workflows/codeql.yml)
[![Docs](https://github.com/AlectoTheFirst/RSIM/actions/workflows/docs.yml/badge.svg?branch=main)](https://alectothefirst.github.io/RSIM/)
[![Release](https://img.shields.io/github/v/release/AlectoTheFirst/RSIM)](https://github.com/AlectoTheFirst/RSIM/releases/latest)
[![License](https://img.shields.io/github/license/AlectoTheFirst/RSIM)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.99%2B-orange?logo=rust)](Cargo.toml)
[![Edition](https://img.shields.io/badge/edition-2024-orange)](Cargo.toml)
[![Helm chart](https://img.shields.io/badge/helm%20chart-0.1.26-0F1689?logo=helm)](deploy/helm/rsim)
[![Container images](https://img.shields.io/badge/images-ghcr.io-2496ED?logo=docker)](https://github.com/AlectoTheFirst/RSIM/pkgs/container/rsim)

rsim builds an in-memory digital twin of a network from collected device configs and operational state. It compiles each device directly into typed network functions, computes OSPF and BGP routing, and runs reachability queries, guardrail claims and what-if scenarios on the compiled graph. Trace steps keep available source spans from text lines or table rows. The engine returns `Unknown` with a reason when it cannot determine an outcome. An unresolved ingress can give `Unknown` before the first step.

## How it works

```mermaid
flowchart TD
  DEV["Network devices<br/>read-only SSH and HTTPS"] -->|"rsim-collect"| STORE[("Snapshot store<br/>versioned configs and tables")]
  LAYERS["What-if layers<br/>config patches, failures, routing edits"]

  subgraph BUILD["Twin build (rsim-ingest, rsim-routing, rsim-guard)"]
    LOW["Classify stanzas and lower<br/>into typed functions"] --> CONV["Join links across vendors<br/>and converge OSPF and BGP"]
    CONV --> GUARD["Compare computed routes and OSPF<br/>against collected tables"]
  end

  STORE -->|"snapshot"| LOW
  LAYERS -.->|"scenario twin<br/>store unchanged"| LOW
  CONV --> TWIN["Immutable twin in memory"]
  GUARD --> TWIN

  subgraph EVAL["Evaluation (rsim-engine)"]
    Q["Path or packet-set query"] --> EX["Executor<br/>forward branches and reply with FlowState"]
    EX --> ANS["Traced outcome<br/>Deliver, Drop, Exit or Unknown"]
    ANL["Tables, claims, suites,<br/>impact reports and sweeps"]
  end

  TWIN --> EX
  TWIN --> ANL
  ANS --> OUT["CLI, MCP, REST API, browser UI, TUI"]
  ANL --> OUT
```

1. `rsim-collect` reads each device with read-only SSH or HTTPS commands and writes the answers to a snapshot store. The store keeps 30 days of history by default and always keeps the newest snapshot. A loaded twin keeps its source files and tables until the last reader releases it.
2. `rsim-ingest` loads one snapshot and classifies every config stanza as handled, known-irrelevant or unhandled. It lowers the handled stanzas and collected rows into function instances, joins links across all vendors, computes OSPF and BGP routes with `rsim-routing`, and compares them against collected tables with `rsim-guard`.
3. `TwinBuilder` validates function composition and builds an immutable twin in memory. What-if layers (`link-down`, `device-down`, `link-add`, `add-device`, session and external-route edits, config patches, OSPF cost changes and macros) build scenario twins on top of a snapshot without writing to the store.
4. The executor sends a single packet or a packet set from the resolved ingress function. An ordinary split assigns each input packet to exactly one branch. Forwarding alternatives and flood copies can include the same packet. The partition rule applies separately within each alternative or copy. With replies enabled, the executor attempts a reply for each delivered branch using the sessions and NAT translations in `FlowState`. It reports when a reply cannot start.

### Modules

```mermaid
flowchart TD
  D["Devices"]
  Q["Query"]
  subgraph C["rsim-collect"]
    T["ssh.rs, https.rs, tunnel.rs, path.rs<br/>transports and routes"]
    SRC["vyos.rs, unifi.rs, nxos.rs, iosxr.rs, iosxe.rs,<br/>velocloud.rs, equinix.rs, pve.rs<br/>vendor sources"]
    CL["classify.rs, redact.rs<br/>change hash, extracts"]
    T --> SRC --> CL
  end
  subgraph S["rsim-store"]
    ST["Store<br/>snapshots"]
    TBL["table.rs<br/>routes, neighbours, mac_table, links,<br/>addresses, link_speeds, clients, velocloud_*"]
    ST --- TBL
  end
  subgraph I["rsim-ingest"]
    SZ["stanza.rs<br/>JSON or indented text to a stanza tree"]
    CV["coverage.rs<br/>handled, known-irrelevant, unhandled"]
    CF["vyos, nxos, iosxr, iosxe, unifi,<br/>velocloud, equinix, pve<br/>readers and handlers"]
    CO["collected.rs<br/>table rows"]
    PR["profile.rs<br/>VendorProfile"]
    LW["lower.rs<br/>lowering into functions"]
    LK["links.rs<br/>link join"]
    ES["estate.rs, scenario.rs<br/>assembly and what-if scenarios"]
    SZ --> CV --> CF --> LW
    CO --> LW
    PR --> LW
    LW -->|"summaries"| LK
    LK -->|"links"| ES
    LW -->|"functions"| ES
  end
  subgraph R["rsim-routing and rsim-guard"]
    RT["ospf, bgp, install.rs, rounds.rs<br/>routing and convergence"]
    GD["compare, mark<br/>RIB and OSPF guards"]
    RT --> GD
  end
  subgraph TF["rsim-textfsm"]
    TX["templates of IOS-XR and IOS-XE"]
  end
  subgraph F["rsim-functions"]
    FN["function types"]
  end
  subgraph E["rsim-engine"]
    TW["twin.rs<br/>TwinBuilder::build"]
    EX["exec.rs<br/>Executor::run"]
    AN["answer.rs<br/>Answer with trace"]
    TW --> EX --> AN
  end
  SCN["rsim-scenario<br/>named scenarios and layers"]
  D --> T
  CL --> ST
  ST --> SZ
  ST --> CF
  TBL --> CO
  TX -.->|"used by"| CF
  FN -.->|"types used by"| LW
  ES <-->|"routes"| RT
  GD -->|"guards"| ES
  ES -->|"TwinBuilder"| TW
  Q --> EX
  AN --> CLI["rsim-cli, rsim-mcp"]
  AN --> API["rsim-api"]
  SCN -.->|"used by"| CLI
  SCN -.->|"used by"| API
  API --> UI["browser UI, rsim-tui"]
```

### Function graph

All 8 vendors lower directly into typed functions from `rsim-functions` and connect across links in one graph.

```mermaid
flowchart TD
  subgraph L2["Host and layer 2 (Proxmox VE, UniFi, IOS-XE, NX-OS)"]
    HR["HostResolution / HostPort"] --> PI["PortIngress"]
    PI --> ML["MacLookup"]
    ML --> PE["PortEgress"]
    ML --> FL["Flood"]
    FL --> PE
  end

  subgraph L3["Layer 3 router and firewall (VyOS, NX-OS, IOS-XE, IOS-XR)"]
    HO["Layer3HandOff"] --> IN["Ingress"]
    IN --> VRF["VrfSelection"]
    VRF --> PRE["Input filter, session and DNAT"]
    PRE --> RL["RouteLookup"]
    RL --> POST["Output filter, SNAT and NextHopResolution"]
    POST --> EG["Egress"]
    RL --> LI["LocalInput"]
    LI --> DD["DeviceDelivery"]
  end

  subgraph TUN["Tunnels (NX-OS VXLAN, VyOS WireGuard)"]
    TE["VxlanEncap / WireguardEncap"] --> UR["Underlay RouteLookup"]
    UR --> TD["VxlanDecap"]
  end

  subgraph SDW["SD-WAN (VeloCloud)"]
    OS["PolicyRoute / OverlaySelect"] --> VE["VcmpEncap"]
    VE --> TL["TransportLookup"]
    TL --> VD["VcmpDecap"]
  end

  subgraph EQX["Provider L2 (Equinix)"]
    GA["AclMatch"] --> CI["Circuit (VLAN push or pop)"]
  end

  PE -->|"link"| HO
  RL -->|"tunnel route"| TE
  RL -->|"overlay or internet"| OS
  EG -->|"carrier link"| GA
  TD -->|"L2 VNI"| ML
  TD -->|"L3 VNI"| IN
  VD -->|"inner packet"| RL
  CI -->|"bound peer"| PI
  PRE -->|"deny"| DROP["Drop"]
  EG -->|"edge interface"| EXIT["Exit"]
  EG -->|"unlinked or unhandled"| UNK["Unknown"]
```

On an unlinked routed interface, PPPoE, an explicit owner mark or a proven external gateway can establish an `Exit`. A gateway must match the installed main default and the packet’s family, VRF, next hop and egress interface. A known internal peer or an unavailable device’s retained address can rule out that handoff. Missing next-hop evidence alone leaves the path `Unknown`. An `Exit` refutes isolation and leaves delivery beyond the twin unverified.

| Vendor | Roles | Function chain and vendor-specific functions |
|---|---|---|
| VyOS | L3 router, firewall | `Layer3HandOff`, `Ingress`, `VrfSelection`, `ZoneLookup`, `SessionLookup`, `DestinationNat`, `PolicyRoute`, `RouteLookup`, `FirewallPolicy`, `SourceNat`, `SessionCommit`, `NextHopResolution`, `WireguardEncap`, `QosNotEvaluated`, `Egress` |
| NX-OS | L2/L3 fabric switch | L2 `PortIngress`, `MacLookup`, `Flood`, `Layer3HandOff` (anycast SVI), L3 input and output `AclMatch`, `SessionLookup`, outside and inside NAT, `MulticastLookup`, `RouteLookup`, `VxlanEncap`, `VxlanDecap` |
| IOS-XE | L2/L3 router, Catalyst | L2 `PortIngress`, `MacLookup`, `Flood` (spanning tree), `Layer3HandOff` (HSRP and VRRP), L3 input and output `AclMatch`, `SessionLookup`, outside and inside NAT, `RouteLookup`, `QosNotEvaluated` |
| IOS-XR | L3 WAN router | `Layer3HandOff` (HSRP and VRRP), `Ingress`, input `AclMatch`, `VrfSelection`, `RouteLookup`, `NextHopResolution`, output `AclMatch`, `QosNotEvaluated`, `Egress` |
| UniFi | L2 switch, WLAN | `HostResolution`, `HostPort`, `Unplaced`, `PortIngress`, `MacLookup`, `Flood` (spanning tree), `PortEgress` |
| Proxmox VE | Hypervisor bridge | `HostResolution`, `HostPort`, `Unplaced`, `PortIngress`, `MacLookup`, `Flood`, `PortEgress` |
| VeloCloud | SD-WAN edge, transport | `Ingress`, `VrfSelection`, `SessionLookup`, `SessionBypass`, `AclMatch`, `RouteLookup`, `PolicyRoute`, `OverlaySelect`, `SessionCommit`, `VcmpEncap`, `TransportLookup`, `VcmpDecap`, `SourceNat` |
| Equinix | Fabric, Network Edge | `AclMatch` (tag gate) and `Circuit` (EVPL VLAN push and pop), plus `PortIngress`, `MacLookup`, `Flood` and `PortEgress` for device link groups |

## Crates

The Cargo workspace holds 18 crates.

| Crate | Contents |
|---|---|
| `rsim-core` | Packets, packet sets, context, flow state, outcomes and traces |
| `rsim-dd` | Reduced ordered binary decision diagrams with complement edges for the packet sets |
| `rsim-functions` | The network functions for forwarding, layer 2, routing, ACL, firewall policy, NAT, sessions, tunnels, multicast, SD-WAN, circuits and host ports |
| `rsim-engine` | The twin, the executor, verdict aggregation and the return path |
| `rsim-store` | The snapshot store format, writer, reader and prune |
| `rsim-collect` | The SSH and HTTPS transports, jump hosts, proxies and the 8 vendor sources |
| `rsim-ingest` | The stanza reader, the coverage report, the link join, the lowering of each vendor and what-if scenario builds |
| `rsim-routing` | The OSPF and BGP calculations, route installation with recursive next-hop resolution, redistribution, VRF leaking, EVPN import and convergence detection |
| `rsim-guard` | The comparison of computed route tables and OSPF databases against collected state |
| `rsim-scenario` | Named scenario files, revisions, layer edits and the scenario folder |
| `rsim-textfsm` | A TextFSM engine, the ntc-templates index and the IOS-XR and IOS-XE templates |
| `rsim-topologies` | The hand-built topologies for tests and benchmarks |
| `rsim-contract` | The contract types, the table and claim catalogs, and the operation registry with JSON Schemas |
| `rsim-cli` | The command `rsim` |
| `rsim-api` | The REST API with its OpenAPI 3.1 contract, the Streamable HTTP MCP endpoint, the browser UI and sign-in |
| `rsim-mcp` | A Model Context Protocol server on stdio |
| `rsim-tui` | The terminal client of `rsim-api` |
| `rsim-inventory` | The inventory and sign-in database in PostgreSQL for device groups, devices, credentials with sealed secrets, routes, Equinix bindings, users, API tokens and the audit log |

## Build

Rust 1.99 or later is required.

| Task | Command |
|---|---|
| Build | `cargo build --workspace` |
| All tests | `cargo test --workspace` |
| Forwarding tests | `cargo test --locked -j 1 -p rsim-engine --test integration forwarding:: -- --test-threads=1` |
| One test | `cargo test --locked -j 1 -p rsim-engine --test integration forwarding::guest_to_dns_through_firewall_snat_ips_and_acl_and_back -- --exact --test-threads=1` |
| Lint | `cargo clippy --workspace --all-targets` |
| Format check | `cargo fmt --all --check` |
| Path query benchmark | `cargo bench -p rsim-engine --bench single_path` |
| Set query benchmark | `cargo bench -p rsim-engine --bench set_query` |
| Memory per device | `cargo bench -p rsim-engine --bench memory` |
| Decision diagram operations | `cargo bench -p rsim-dd --bench ops` |
| Routing benchmark | `RSIM_ROUTING_SITES=1 cargo bench -p rsim-routing --bench routing` |
| Scenario build benchmark | `cargo bench -p rsim-collect --bench delta` |

## CLI

The twin argument is `store:<data folder>`, which opens the newest snapshot of the store in the data folder of `rsim-collect`. rsim has no built-in topology. A twin comes only from collected data. The CLI needs read access to the [snapshot keys](#snapshot-keys).

| Task | Command |
|---|---|
| List devices, functions, endpoints and attachment records | `cargo run -p rsim-cli -- devices store:<data folder>` |
| Run a path query with its reply | `cargo run -p rsim-cli -- path store:<data folder> --source.ip <source> --destination.ip <destination> --network.transport udp --source.port 40000 --destination.port 53` |
| Mark an exit for one path or set query | Add `--edge <device>:<interface>` for each unlinked routed interface. Packets that reach it give `Exit`. The store stays unchanged. |
| Run a path query with a link down | Add `--down <device>:<interface>` (repeatable) |
| Run a query on a named scenario | Add `--scenario <name> --scenarios <folder>` (on `path`, `set`, `explain`, `explain-set`, table commands, `search` and `claim run`) |
| Show one trace step | `cargo run -p rsim-cli -- explain store:<data folder> --source.ip <source> --destination.ip <destination> --network.transport udp --destination.port 53 --branch 0 --step 7` |
| Show one trace step of the reply of branch 0 | Add `--reply-of 0` to `explain` |
| Show masked source lines of a trace step | Add `--source-lines` to `explain` or `explain-set` |
| Get JSON | Add `--format json`, with optional `--pretty` and `--form summary`, `steps` or `full` |
| Run a set query | `cargo run -p rsim-cli -- set store:<data folder> --source.ip <source prefix> --destination.ip <destination> --network.transport udp,tcp` |
| Show one trace step of a set query | Use `explain-set` with the flags of `set`, `--branch` and `--step` |
| List the table catalog | `cargo run -p rsim-cli -- tables` |
| Query or export a table | `cargo run -p rsim-cli -- store:<data folder> fib show --device <device>` (verbs: `show`, `summarize`, `unique`, `top`, `lpm`, `export --as csv\|parquet`, `describe`) |
| Search all tables | `cargo run -p rsim-cli -- store:<data folder> search <text>` |
| Print or export the topology | `cargo run -p rsim-cli -- store:<data folder> topology` (optional `--as mermaid`, `d2` or `graphml`, `--device`, `--around`, `--hops`, `--level`, `--layer`) |
| List or run claims | `cargo run -p rsim-cli -- store:<data folder> claim list` and `claim run <claim>` |
| Manage named scenarios | `cargo run -p rsim-cli -- scenario <list\|show\|create\|clone\|add-layer\|change-layer\|delete-layer\|rebase\|revert> --scenarios <folder>` (writes also take `--store <data folder>`) |
| Run a guardrail suite | `cargo run -p rsim-cli -- suite store:<data folder> <suite file>` |
| Run an impact report | `cargo run -p rsim-cli -- impact store:<data folder> --scenario <name> --scenarios <folder> --suite <suite file>` (or `--down <device>:<interface>`) |
| Compute blast radius of a scenario | `cargo run -p rsim-cli -- blast-radius store:<data folder> --source.ip <prefixes> --destination.ip <prefixes> --scenario <name> --scenarios <folder>` (or `--down <device>:<interface>`) |
| Sweep single-link failures | `cargo run -p rsim-cli -- sweep store:<data folder> --source.ip <prefixes> --destination.ip <prefixes> --device <device>` |
| Show all flags | `cargo run -p rsim-cli -- path --help` |

The query flags are `--source.ip`, `--destination.ip`, `--network.iana_number`, `--network.transport`, `--source.port`, `--destination.port`, `--source.mac`, `--destination.mac`, `--network.vlan.id`, `--l2_priority`, `--network.vlan.tpid`, `--network.inner.vlan.id`, `--inner_l2_priority`, `--network.inner.vlan.tpid`, `--tcp_flags`, `--icmp_type`, `--icmp_code`, `--dscp`, `--ecn`, `--fragment`, `--ingress`, `--no-reply`, `--unstated` (`defaults` or `all`) and `--down`. `--tcp_flags` takes a comma-separated list on `path`, for example `syn,ack`, and flag names joined with `+` on `set`, for example `syn+ack`.

- A path query needs `--source.ip`, `--destination.ip`, and `--network.iana_number` or `--network.transport`.
- Automatic ingress uses an exact source attachment first. If the attachment is on a disabled UniFi access port, the port drops the packets. Without an attachment, a covering edge network can supply the ingress without confirming the host. A missing or ambiguous ingress gives `Unknown` for the affected packets.
- `--ingress <device>/<interface>` starts the query at that interface. A router start tests only the path from the router onward. For a Proxmox node or a VeloCloud edge, include the full device name, as in `pve-lab/node/pve1/tap101i0` or `lab/edge/edge1/GE1`.
- Path and set queries use connection defaults. A packet is unfragmented and untagged with DSCP and ECN 0. TCP starts with SYN. TCP and UDP source ports range from 49152 to 65535. ICMP and ICMPv6 use echo requests with code 0. An inner VLAN tag sets the outer TPID to 0x88a8. Explicit values take precedence. MAC addresses and destination ports have no default.
- Use `--unstated all` to vary unspecified fields. A path query still assumes an unfragmented packet. A path summary is `unknown` when the result depends on an unstated field. A set query lists the different results. To vary only TCP flags, use `--tcp_flags 0-255` on a set query.
- In a set query, each flag takes an address, a prefix, a number, a range such as `1-1023`, or a comma list. Defaults apply separately to each protocol in the set.
- With `--ingress`, a set query without `--source.ip` uses the attached hosts. If there are none, it uses the edge networks of that interface. If both are missing, specify a source. Use `0.0.0.0/0` for all IPv4 sources or `::/0` for all IPv6 sources.
- `--down <device>:<interface>` takes down the interface and the far end of its link in a store twin without writing to the store. It can repeat on `path`, `set`, `explain`, `explain-set`, table commands, `search`, `claim`, `suite`, `impact`, `blast-radius` and `sweep`.

The exit code is 0 for an answer, 1 for a query error and 2 for a usage error. `Drop` and `Unknown` are answers. `claim run` returns 0 for confirmed, 1 for refuted and 3 for unknown. `suite` and `impact` return 0 for pass, 1 for fail and 3 for unknown.

The JSON output has the field `rsim_json` with the version number 2. A packet set is a list of members, and each member is a product of field values.

## MCP server

`rsim-mcp` is a Model Context Protocol server on stdio. It supports the protocol revisions `2026-07-28` and `2025-11-25`. Without `--scenarios <folder>`, it writes no files.

1. Build the server with `cargo build --release -p rsim-mcp`.
2. Add `target/release/rsim-mcp` to the MCP client as a stdio server. Add `--store <data folder>` for the topology `store`, `--scenarios <folder>` for named scenarios, and `--suites <folder>` for guardrail suites.

| Tool | Arguments | Result |
|---|---|---|
| `list_devices` | `topology` | The devices, functions, endpoints, attachment records and edge interfaces |
| `path_query` | `topology`, the query fields of `rsim path`, optional `form` and optional `down` or `scenario` | The path result in the requested form |
| `set_query` | `topology`, the set query fields, optional `form` and optional `down` or `scenario` | The results for each part of the set in the requested form |
| `explain_step` | The query fields, `branch`, `step`, optional `reply_of`, `mode` (`path` or `set`), `source_lines` and `down` or `scenario` | One trace step with optional masked source lines |
| `list_tables` | None | The catalog of the 19 tables, their columns and their verbs |
| `table_query` | `topology`, `table`, `verb`, optional filters, selection parameters and `down` or `scenario` | The table rows, summary, unique values, top values, LPM match or description |
| `search` | `topology`, `q` and optional `down` or `scenario` | The matching groups and rows across all tables of the twin |
| `list_claims` | None | The catalog of the 9 claims and their scopes |
| `run_claim` | `topology`, `claim`, optional scope (`devices` or query fields), `min` and `down` or `scenario` | The claim verdict and evidence rows |
| `get_topology` | `topology` and optional `devices`, `around`, `hops`, `level`, `layers`, `claims`, `protocol` and `family` | The topology graph of the scope |
| `list_suites`, `run_suite` | `topology`, `suite` and optional `down` or `scenario` (requires `--suites <folder>`) | The guardrail suite catalog or suite verdict and assertion results |
| `impact_report` | `topology`, optional `suites`, `limit` and `down` or `scenario` | Confirmed changes, uncertain changes by cause and unchanged items |
| `blast_radius`, `sweep` | `topology`, set query fields, optional `limit` and `down` or `scenario` (`sweep` also takes `devices`, `links`, `unit`, `depth`, `preview` and `members`) | Changed packet sets and paths for a scenario or across selected failures |
| `list_scenarios`, `get_scenario`, `create_scenario`, `clone_scenario`, `rebase_scenario`, `revert_scenario`, `add_layer`, `change_layer`, `delete_layer` | Scenario name, revision or layer edits (requires `--scenarios <folder>`) | Read and manage named scenarios in the scenario folder |

For path and set queries, MCP defaults to `summary`, which omits trace steps. Set `form` to `steps` for brief step lines or `full` for step-by-step packet details. The CLI defaults to `full` with `--format json`. Use the same `form` in MCP and `--form` in the CLI when comparing results.

## REST API

`rsim-api` serves the twins, tables, search, topology, queries, claims, differences, named scenarios, guardrail suites, impact reports, blast radius and link-failure sweeps as REST resources. The contract is the OpenAPI 3.1 document in `crates/rsim-api/openapi.json`.

```sh
cargo run -p rsim-api -- --listen 127.0.0.1:8787 --store <data folder>
```

Query URLs include the canonical query up to 1,024 bytes. For longer queries the URL contains a hash. With `--inventory`, the server stores the query arguments in PostgreSQL before returning the URL. The URL survives a restart with the same database while the twin remains available. A standalone server keeps long queries in memory until restart.

The server keeps up to 64 MiB of long query text. It removes the oldest entries first. Submitting the same query again does not refresh its position. An expired identifier returns HTTP 404 (`no_such_query`). Resubmit the request body to restore the URL.

| Resource | Request |
|---|---|
| The twin list and reload status | `GET /v1/twins` |
| The table catalog | `GET /v1/tables` |
| The rows of a table | `GET /v1/twins/store/tables/fib/rows?device=<device>&vrf=<vrf>` |
| A route lookup | `GET /v1/twins/store/tables/fib/lpm?device=<device>&address=<address>` |
| A table export | `GET /v1/twins/store/tables/<table>/export?format=csv\|parquet` |
| A table difference | `GET /v1/twins/store/tables/<table>/diff?against=<twin>` |
| A search across all tables | `GET /v1/twins/store/search?q=<text>` |
| The topology graph | `GET /v1/twins/store/topology` |
| A query | `POST /v1/twins/store/queries` with the fields of `rsim path` or `rsim set` as a JSON object. The answer is 303 to the query resource. |
| The answer | `GET` the query resource, with `?form=summary`, `steps` or `full` |
| A query difference | `GET <query resource>/diff?against=<twin>` |
| The claim catalog | `GET /v1/claims` |
| A claim on the twin or on a query | `GET /v1/twins/store/claims/<claim>` or `GET <query resource>/claims/no-unknown` |
| A claim difference | `GET /v1/twins/store/claims/<claim>/diff?against=<twin>` |
| Named scenarios and layers | `GET /v1/scenarios`, `POST /v1/scenarios`, `GET /v1/scenarios/<name>`, `POST /v1/scenarios/<name>/layers` (plus `PATCH`, `DELETE`, `clone`, `rebase` and `revert`, with `--scenarios <folder>`) |
| Guardrail suites | `GET /v1/suites` and `GET /v1/twins/store/suites/<suite>` (with `--suites <folder>`) |
| An impact report | `GET /v1/twins/<twin>/impact` (optional `against`, `suite`, `limit` and `down`) |
| A blast radius or link-failure sweep | `POST /v1/twins/<twin>/blast-radius` and `POST /v1/twins/<twin>/sweep` |
| Masked source lines of a span | `GET /v1/twins/store/sources?file=<file>&lines=a-b` |

To get a full trace and its path drawing from one execution, use `POST /v1/twins/store/queries?form=full&drawing=true` and follow the redirect. This requires both `rsim.twin.query` and `rsim.twin.topology` when sign-in is enabled. For a graph around several devices, repeat `around` on the topology URL, for example `?around=leaf1&around=leaf2&hops=1`.

The routes under `/queries`, `/tables`, `/claims`, `/search`, `/suites`, `/impact`, `/blast-radius` and `/sweep` take the repeatable query parameter `down=<device>:<interface>` to build a link-down scenario on a store snapshot. Named scenario twins use `<snapshot>~<scenario>~<hash>` as the `{twin}` path segment.

The same server exposes the MCP tools at `POST /mcp` over the Streamable HTTP transport of MCP revision `2026-07-28`. The twin `store` redirects to its snapshot `snapshot-YYYY-MM-DD-HHMMSS`, identified by its UTC second. When a newer snapshot appears in the store, `rsim-api` builds it on a background thread while the current twin keeps serving requests, and holds at most 2 snapshots (current and previous). A request for an older replaced snapshot returns 410 `snapshot_replaced`. A page of another origin needs `--allow-origin <origin>`.

With no inventory database, the server has no sign-in and accepts only a loopback listen address. With `--inventory <postgres URL>`, the server enables sign-in and accepts any listen address. While no user exists, the UI shows the one-time setup page for the first admin. A request authenticates by the session cookie or by `Authorization: Bearer <API token>`. `--public-origin https://<host>` sets the host behind a proxy, and `--trusted-proxy <address/length>` sets the proxy.

## Browser UI

`rsim-api` serves the browser UI at `/` from its binary. The UI is in `ui/` using TypeScript, Preact and Vite. Node 24 is required.

1. Build the UI with `npm --prefix ui ci` and `npm --prefix ui run build`.
2. Build and start the server with `cargo run -p rsim-api -- --listen 127.0.0.1:8787 --store <data folder>`.
3. Open `http://127.0.0.1:8787/`, fill the source and destination fields on the twin `store`, and run the query.

A build of `rsim-api` without a built UI serves a page that gives the build commands. The top bar shows the rsim version under the wordmark. The GitHub release workflow checks that the tag matches the workspace version used by the UI. The bar also holds the snapshot selector, the views, Preferences and the account menu.

| View | Content |
|---|---|
| Trace | Inline query inputs with required source and destination, automatic path or set mode, outcome summary with "Show in topology", paths, parts or forwarding groups, trace ladder and step panel with masked source lines and RIB guard status. |
| Topology | Scope map of a site, a query with its neighbours, a device with its neighbours or the full twin up to 300 devices, tier bands, physical and overlay (VXLAN, WireGuard, VCMP) layers, Proxmox VE guest cards, device panel and GraphML, Mermaid or D2 export. |
| Tables | The 19 tables of the twin (`devices`, `functions`, `endpoints`, `attachments`, `edge-interfaces`, `fib`, `rib-guard`, `ospf-guard`, `coverage`, `neighbours`, `fabric-connections`, `guests`, `bgp-sessions`, `sdwan-paths`, `interfaces`, `routes`, `mac`, `arp` and `links`), with search, table forms, column filters, sort, hidden columns, CSV or Parquet export and row panel with source lines. |
| Coverage | The handled, known-irrelevant and unhandled lines of each device and the unhandled config paths of a selected device. |
| Inventory | Devices, Credentials (including managed credentials), Routes with jump hosts, Collection and retention, external LLDP and CDP neighbours, and manual "Collect now" triggers. |

In Trace, TCP queries default to `syn` for both hosts and subnets. Select `any` in `tcp_flags` to include all flag combinations.

| Task | Command |
|---|---|
| UI tests | `npm --prefix ui test` |
| UI types from the OpenAPI document | `npm --prefix ui run api` |
| Check that UI types match `openapi.json` | `npm --prefix ui run api:check` |
| UI with reload on change | `npm --prefix ui run dev` on port 5173, with `cargo run -p rsim-api -- --allow-origin http://localhost:5173` |

## Terminal client

`rsim-tui` is the terminal client of `rsim-api`. It reads `RSIM_URL`, `RSIM_TOKEN` and the optional `RSIM_CA_FILE` from an env file or from the environment.

```sh
cargo run -p rsim-tui -- --env-file <env file>
```

For a local server with no sign-in, set `RSIM_URL` directly:

```sh
RSIM_URL=http://127.0.0.1:8787 cargo run -p rsim-tui
```

`--twin <id>` selects the starting twin, `--motion on|off` controls animations, and `--scheme light|dark|darcula|mono` selects the colour scheme.

| Tab | Content |
|---|---|
| Trace | Query form with address completion and recent queries, outcome bars, paths, parts or forwarding groups, hop ladder with packet panel and step panel, and step-by-step packet replay. |
| Topology | Braille map of a scope or a query with neighbours, link-down overlays, device panel, minimap and packet replay. |
| Tables | Table sidebar, table forms, row panel, CSV or Parquet export and full-twin search with `/`. |
| Claims | Claim catalog, claim results with evidence rows and row panel with source lines. |
| Changes | Row, query and claim differences against the previous snapshot. |

The command palette accepts the `rsim` CLI commands without the twin argument, including `down <device>:<interface>` and `up <device>:<interface>` to test link-down scenarios.

## Snapshot keys

Use separate keys for each instance. AES-256-GCM encrypts the snapshot files in segments. An ML-KEM-1024 envelope protects the encryption and naming keys. For an existing v0.1.23 store, follow [offline conversion](#offline-conversion) instead of running `init-keys`.

Before the first collection or demo seed, run the following command outside the repository.

```sh
rsim-collect --data "$HOME/rsim-data" init-keys
```

This creates `$HOME/rsim-data.snapshot-keys/envelope.cms` and `$HOME/rsim-data.snapshot-keys/private.key`. It refuses to overwrite either file. The first `run` or `seed` initializes the encrypted store. For a different data folder, the default key directory is the folder path with `.snapshot-keys` appended.

To override the defaults, set both `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY` to absolute file paths outside the data folder. The collector, CLI, MCP server and API need the same two files. Give only the collector write access to the store. Give readers read-only access to the store and both key files. Restrict key files to the service account or a dedicated group. Save separate recovery copies of both files outside snapshot backups. Losing either file prevents recovery.

### Offline conversion

Stop collection and pruning. Use a trusted v0.1.23 data folder with a published snapshot, its original restricted `keys` file and its `store` directory. Only `convert` reads this format. It preserves snapshot numbers, source IDs, scenario references and table bytes. It creates a fresh encryption key and separate key files for the destination.

Choose a new data folder outside the source. Its parent must exist. These examples use the default key paths.

```sh
rsim-collect --data "$HOME/rsim-new" convert --from "$HOME/rsim-old"
rsim-collect --data "$HOME/rsim-new" verify
```

The converter leaves the source untouched. Only snapshot history moves. Keep the collector's trust pins and other configuration separately. If interrupted, keep the source and retry with unused destination and key paths. Never replace a key file to clear an error.

### Back up and restore snapshots

Stop collection and pruning. Copy the complete encrypted `store/` directory, including `LOCK`, into a backup folder. Keep the envelope and private key in separate recovery locations outside the backup. To restore, recover both files at the configured paths for a **new** destination. For the example below, put them in `$HOME/rsim-restored.snapshot-keys/`.

```sh
rsim-collect --data "$HOME/rsim-restored" restore --from "$HOME/rsim-backup"
rsim-collect --data "$HOME/rsim-restored" verify
```

`restore` checks the backup and the staged copy before publishing. `verify` checks every segment, retained reference and table, including files outside the newest snapshot. A failure stops the operation. Keep readers off the destination until verification succeeds and known queries match.

Switch all readers together and start the collector last. Before the first write, rollback can use the original folder, keys and binaries. After new writes, preserve and reconcile both histories before rollback. Retire legacy copies and staging files only after a successful restore and the rollback window. Apply the site's retention policy to old backups and keep their keys until expiry.

## Containers

`Containerfile` builds 2 images: `rsim` with `rsim-api`, `rsim-inventory` and `rsim`, and `rsim-collect` with the collector, the demo estate in `/usr/share/rsim/demo` and the global demo estate in `/usr/share/rsim/demo-global`. `compose.yaml` starts a local instance with sign-in: PostgreSQL 17.12, `rsim-api` on `http://localhost:8787` and, with the profile `collect`, the collector. It works with `podman compose` and with Docker Compose.

1. Write the database password in the file `.env`, which Git ignores: `echo "RSIM_DB_PASSWORD=$(openssl rand -hex 16)" > .env`.
2. Write the key of the managed credentials in an env file outside the repository, and write the path of that file in `.env`: `echo "RSIM_SECRET_KEY=$(openssl rand -hex 32)" >> <env file>` and `echo "RSIM_ENV_FILE=<env file>" >> .env`. Keep the key, because another key cannot open the stored secrets. The same env file holds the secrets of the credentials of the source `env` or `env-url`. `rsim-api` reads only `RSIM_SECRET_KEY`.
3. Add the absolute host paths of the [snapshot keys](#snapshot-keys) to `.env` as `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY`. The bind mounts are read-only. Make the files readable by container UID 65532 (mode 0400) or its dedicated group 65532 (mode 0440). Account for the host ID mapping with rootless containers.
4. Start the instance with `podman compose up --build`.
5. Open `http://localhost:8787/` and create the first admin on the setup page.
6. Start the collector with `podman compose --profile collect up --build`. The collector reads the devices and the managed credentials from the inventory of the instance.

The volume `rsim-data` holds the encrypted store and the pins. The API mounts it read-only. The volume `rsim-db` holds the database. A new instance has no snapshot. The views Trace, Topology, Tables and Coverage show "no snapshot" until the collector writes the first snapshot, and the view Inventory works at once.

## Kubernetes

The Helm chart `deploy/helm/rsim` installs one instance. It creates one pod with `rsim-api` and, when `collector.enabled` is true, the collector on one volume with the data folder `/data/rsim`, plus a PostgreSQL StatefulSet for the inventory and sign-in. `rsim-api` applies the database migrations at startup, so the chart has no migration job.

Create two Secrets in the target namespace before installation. The following example uses the default [snapshot key](#snapshot-keys) paths above and the release name `rsim`. Keep the file contents out of Helm values and manifests.

```sh
kubectl create namespace rsim
kubectl -n rsim create secret generic rsim-envelope --from-file="$HOME/rsim-data.snapshot-keys/envelope.cms"
kubectl -n rsim create secret generic rsim-private --from-file="$HOME/rsim-data.snapshot-keys/private.key"
helm install rsim deploy/helm/rsim -n rsim -f <values file>
```

| Value | Content |
|---|---|
| `image`, `collector.image` | The images `rsim` and `rsim-collect`, by `digest` or `tag` |
| `persistence.claimName` | Name of the snapshot volume claim the chart manages. The default is the full instance name with the suffix `-data`. For an upgrade, protect the original claim from pruning and verify the converted store on the new claim before switching. |
| `snapshotKeys.envelopeSecret`, `snapshotKeys.privateKeySecret` | Separate Secret names. Defaults append `-envelope` and `-private` to the full instance name. The API, collector and demo seed mount `envelope.cms` and `private.key` read-only with mode 0440 and the pod group. |
| `secrets.existingSecret` | A Secret with the key `postgres-password` and the optional key `secret-key`. Use hex digits only for the password, because the password goes into the database URL. `secret-key` is 64 hex digits from `openssl rand -hex 32`, passed to `rsim-api` and the collector as `RSIM_SECRET_KEY`. With no key, the API refuses managed secrets. Keep the key across upgrades. |
| `collector.enabled`, `collector.envSecret` | The collector container and the optional Secret with its env file under the key `collect.env` for `env` and `env-url` credential secrets. With no env file, the collector uses only managed credentials. |
| `demo.seed` | Runs an init container with the collector image to seed `/usr/share/rsim/<demo.estate>` when the store is empty |
| `demo.estate` | The folder of the demo estate in the collector image, `demo` or `demo-global`. The default is `demo` |
| `ingress.host`, `ingress.tls.secretName`, `api.trustedProxies` | The host behind the ingress. An HTTPS host needs the address of the proxy in `api.trustedProxies`. |
| `networkPolicy.apiFrom` | The peers that can reach the API port, by default the namespace `traefik` |

`deploy/helm/rsim/ci/` has the value sets of the 3 instances `rsim`, `rsim-dev` and `rsim-demo` with example names. The volume of the data folder stays after an uninstall.

## Collection

Provision the [snapshot keys](#snapshot-keys) before running `rsim-collect` or seeding a demo.

```sh
rsim-collect --env <env file> --data <data folder> run --repeat
```

The env file has one `KEY=VALUE` on each line. The doc comment of `crates/rsim-collect/src/bin/rsim-collect.rs` lists each key. Keep the env file and the data folder outside the repository.

| Vendor | Transport | Env keys |
|---|---|---|
| VyOS, NX-OS, IOS-XR, IOS-XE | SSH | `<P>_<NAME>_IP`, `<P>_USER` with `<P>_PASS`, `<P>_KEY_FILE` or `<P>_AGENT`, optional `<P>_VIA`, `<P>_PROXY` and `<P>_CAPTURE_BGP` (`sessions`, `all` or `off`), where `<P>` is `VYOS`, `NXOS`, `IOSXR` or `IOSXE` |
| UniFi | HTTPS | `UNIFI_CONTROLLER`, `UNIFI_SITES`, `UNIFI_API_KEY` or `UNIFI_USER` and `UNIFI_PASS` |
| VeloCloud SD-WAN | HTTPS | `VELOCLOUD_<NAME>_URL`, `VELOCLOUD_<NAME>_TOKEN`, `VELOCLOUD_<NAME>_ENTERPRISES` and `VELOCLOUD_<NAME>_RELEASE` (`discover <name>` lists enterprises and `probe <name>` tests access) |
| Equinix Fabric and Network Edge | HTTPS | `EQUINIX_<NAME>_URL`, `EQUINIX_CLIENT_ID`, `EQUINIX_CLIENT_SECRET` and optional `EQUINIX_NETWORK_EDGE=on` |
| Proxmox VE | HTTPS | `PVE_<NAME>_URL` and `PVE_<NAME>_TOKEN` (`probe <name>` reads version and cluster status) |

The inventory can also stay in PostgreSQL. Device groups hold the credential, route, SSH settings, TLS trust, collection interval (`interval_seconds`), collection mode (`auto` or `manual`) and collector settings, and a device inherits each setting from its group unless it overrides it. A credential has one of 3 sources: `env` references a prefix in the env file, `env-url` references a key whose URL holds a login, and `managed` holds the kind (`password`, `ssh-key` or `api-key`), the user and the secret in the database sealed with `RSIM_SECRET_KEY`. The Inventory page and `PUT /v1/inventory/credentials/<name>` write a managed secret, and no response returns it. Each change increments the inventory version and writes an audit record, and each snapshot records the inventory version that its cycle read.

```sh
export RSIM_INVENTORY_URL=postgres://rsim:<password>@127.0.0.1:5432/rsim
rsim-inventory migrate
rsim-inventory import-env <env file>     # the groups, devices and routes of the env file
rsim-collect --env <env file> --data <data folder> run --repeat
rsim-api --inventory "$RSIM_INVENTORY_URL" --env <env file>   # GET and PUT /v1/inventory/...
```

With `RSIM_INVENTORY_URL` set, `rsim-collect` checks the inventory version before each cycle and reloads its configuration only when the version changes. The env file is then optional and gives only the secrets of `env` and `env-url` credentials. A device with `collection` set to `manual` runs only on an explicit request from the API ("Collect now"), which wakes the collector through PostgreSQL `NOTIFY rsim_collect`.

### Snapshot retention

In Inventory, open Collection and retention. Under Snapshot retention, enter 1 to 3650 whole days and select Save. The default is 30 days. The collector [prunes expired snapshots](docs/src/content/docs/rsim/collection.md#snapshot-retention) after a write, at most once per hour. It keeps the newest snapshot and any that readers still hold.

### Remote collection through SSH jump hosts

Use one collector per store. In Inventory, add credentials for the jump hosts and routers. In Routes, add the jump hosts in connection order to a named route. Assign it to a group or device in Devices. Each jump host must allow SSH TCP forwarding to the next hop. The [jump host guide](docs/src/content/docs/rsim/collection.md#remote-collection-through-ssh-jump-hosts) covers the UI, env files and host key pins.

### Demo estate

The demo estate is a synthetic Cisco enterprise of 40 devices in 2 sites, Frankfurt and Paris. Each site has an NX-OS data centre fabric with EVPN, VXLAN and vPC, an IOS-XE campus, 2 IOS-XR WAN routers and an IOS-XE internet edge. `demo/` holds the command replies of each device across 3 cycles. The seed writes them into a new store through the fake transport of the collector with no network and refuses a store that already has a snapshot. With `--if-empty`, it writes nothing and succeeds:

```sh
rsim-collect --data <data folder> seed --demo demo
```

`cargo run -p rsim-collect --example demo_enterprise -- demo` generates `demo/` again from `crates/rsim-collect/examples/demo_enterprise/`, and `cargo test -p rsim-collect --test integration demo::` fails when `demo/` or `demo-global/` does not match its output.

The global demo estate in `demo-global/` has 43 devices. Each of its 2 data centres, Amsterdam and Ashburn, has an NX-OS VXLAN EVPN fabric with an eBGP underlay of IPv4 and IPv6, the tenant VRFs `PROD`, `DEV`, `PCI`, `SHARED-SVC` and `DMZ`, an IOS-XE firewall pair, an IOS-XE internet edge pair with 2 providers and NAT, and 2 IOS-XR WAN routers. The border leaves join the 2 fabrics and hold a cloud on-ramp. The WAN connects an IOS-XE campus in London, 2 regional offices and 4 branches. `cargo run -p rsim-collect --example demo_enterprise -- demo-global global` generates it, and `demo-global/README.md` gives its plan. The `rsim-collect` image includes both `/usr/share/rsim/demo/` and `/usr/share/rsim/demo-global/`.

### Global demo size

Use `global --endpoints` to generate three collection cycles in a new directory. Its parent must exist. The generator rejects other counts and existing destinations. The count includes the 56 named hosts in the global demo. Without this option, both demo commands keep their fixed sizes. The example uses a new store with its own snapshot keys.

```sh
cargo run --release --locked -p rsim-collect --example demo_enterprise -- ../demo-10000 global --endpoints 10000
rsim-collect --data ../store-10000 init-keys
rsim-collect --data ../store-10000 seed --demo ../demo-10000
```

| Endpoints | Network devices | Guests and servers in both data centres | Office and branch endpoints |
|---:|---:|---:|---:|
| 100 | 57 | 50 | 50 |
| 1000 | 62 | 500 | 500 |
| 10000 | 157 | 5000 | 5000 |
| 50000 | 584 | 25000 | 25000 |

Each guest has its own IP and MAC on a shared server uplink. Each new office workstation has its own access port. The generator adds VLANs, gateways, access and distribution switches, and extends the WAN database restrictions to the new database subnets. The three cycles retain the same host attachments, the Amsterdam firewall change and the provider failure.

Generate large estates on demand outside the repository. To check a size from generation through replay, set `RSIM_DEMO_ENDPOINTS` to the count and run `cargo test --locked -p rsim-collect --test integration -- demo::scale::scaled_global_replays_all_cycles --ignored --nocapture`. Without the environment variable, the nightly check compares two 100-host generations and seeds all three snapshots. Setting the count also runs the routing, attachment and path checks on the twins.

## Decisions and assumptions

rsim decides a packet outcome from collected operational state, classified config stanzas and vendor profiles backed by vendor documentation and RFCs. Computed routes, OSPF databases and spanning trees are checked against collected tables before a scenario relies on them. When evidence is missing or vendor behaviour is unconfirmed, rsim returns `Unknown` with the cause and source lines for the affected packets and leaves unrelated traffic decided.

See [docs/src/content/docs/rsim/assumptions.md](docs/src/content/docs/rsim/assumptions.md) (published at [Decisions and assumptions](https://alectothefirst.github.io/RSIM/rsim/assumptions/)) for the documented vendor rules, unconfirmed profile assumptions and fail-closed `Unknown` cases.

## License

Apache-2.0. The text is in `LICENSE`.
