---
title: Architecture
description: Workspace modules, 9 collection sources and the forwarding functions of 8 platforms.
---

## From snapshot to trace

```mermaid
flowchart LR
  DEV["Network devices<br/>read-only SSH and HTTPS"] -->|"rsim-collect"| STORE[("Snapshot store<br/>versioned configs and tables")]
  LAYERS["What-if layers<br/>config patches, failures, routing edits"]

  subgraph BUILD["Twin build (rsim-ingest, rsim-routing, rsim-guard)"]
    direction TB
    LOW["Convert configuration and<br/>tables to network functions"] --> CONV["Join links across vendors<br/>and converge OSPF and BGP"]
    CONV --> GUARD["Compare computed routes and OSPF<br/>against collected tables"]
  end

  STORE -->|"snapshot"| LOW
  LAYERS -.->|"scenario twin<br/>store unchanged"| LOW
  CONV --> TWIN["Immutable twin in memory"]
  GUARD --> TWIN

  subgraph EVAL["Evaluation (rsim-engine)"]
    direction TB
    Q["Path or packet-set query"] --> EX["Executor<br/>Trace each branch and its reply"]
    EX --> ANS["Traced outcome<br/>Deliver, Drop, Exit or Unknown"]
    ANL["Tables, claims, suites,<br/>impact reports and sweeps"]
  end

  TWIN --> EX
  TWIN --> ANL
  ANS --> OUT["CLI, MCP, REST API, browser UI, TUI"]
  ANL --> OUT
```

The collector stores read-only SSH and HTTPS observations in [snapshots](/RSIM/rsim/snapshot-management/). By default it keeps 30 days of history and always retains the newest snapshot. A loaded twin holds its sources until its last reader releases them.

`rsim-ingest` classifies each configuration stanza as handled, known-irrelevant or unhandled. It turns handled stanzas and collected rows into network functions and connects the links between devices. `TwinBuilder` checks how the functions fit together before creating the immutable twin. A scenario applies its layers to a separate twin.

The executor starts at the resolved ingress. Each ordinary split assigns every input packet to one branch. Alternative paths and flood copies can carry the same packet. The split rule applies separately within each alternative or copy. For a delivered branch, the executor uses the sessions and NAT translations in that branch’s `FlowState` to trace the reply. If it cannot start a reply, it reports the reason.

## Modules

The [collector](/RSIM/rsim/collection/) reads [8 forwarding platforms](/RSIM/rsim/feature-support/) and [Infrahub](/RSIM/rsim/collection/#infrahub). Infrahub supplies cabling and patch panel data. The link builder uses it to identify the ports at each end of a connection. An Infrahub branch adds no forwarding device to the twin.

```mermaid
flowchart LR
  D["Devices and Infrahub"]
  Q["Query"]
  subgraph C["rsim-collect"]
    direction TB
    T["ssh.rs, https.rs, tunnel.rs, path.rs<br/>transports and routes"]
    SRC["vyos.rs, unifi.rs, nxos.rs, iosxr.rs, iosxe.rs,<br/>velocloud.rs, equinix.rs, pve.rs, infrahub<br/>collection sources"]
    CL["classify.rs, redact.rs<br/>change hash, extracts"]
    T --> SRC --> CL
  end
  subgraph S["rsim-store"]
    direction TB
    ST["Store<br/>snapshots"]
    TBL["table.rs<br/>routes, neighbours, mac_table, links,<br/>addresses, link_speeds, clients, velocloud_*"]
    ST --- TBL
  end
  subgraph I["rsim-ingest"]
    direction TB
    SZ["stanza.rs<br/>JSON or indented text to a stanza tree"]
    CV["coverage.rs<br/>handled, known-irrelevant, unhandled"]
    CF["vyos, nxos, iosxr, iosxe, unifi,<br/>velocloud, equinix, pve<br/>readers and handlers"]
    CO["collected.rs<br/>table rows"]
    PR["profile.rs<br/>VendorProfile"]
    LW["lower.rs<br/>lowering into functions"]
    IH["infrahub<br/>cables and patch panels"]
    LK["links.rs<br/>link join"]
    IH --> LK
    ES["estate.rs, scenario.rs<br/>assembly and what-if scenarios"]
    SZ --> CV --> CF --> LW
    CO --> LW
    PR --> LW
    LW -->|"summaries"| LK
    LK -->|"links"| ES
    LW -->|"functions"| ES
  end
  subgraph R["rsim-routing and rsim-guard"]
    direction TB
    RT["ospf, bgp, install.rs, rounds.rs<br/>routing and convergence"]
    GD["compare, mark<br/>RIB and OSPF guards"]
    RT --> GD
  end
  subgraph TF["rsim-textfsm"]
    TX["templates of NX-OS, IOS-XR and IOS-XE"]
  end
  subgraph F["rsim-functions"]
    FN["function types"]
  end
  subgraph E["rsim-engine"]
    direction TB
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
  ST --> IH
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

## Function graph

The builder translates the 8 forwarding platforms into typed functions from `rsim-functions` and connects them across links in one graph.

```mermaid
flowchart LR
  subgraph L2["Host and layer 2 (Proxmox VE, UniFi, IOS-XE, NX-OS)"]
    direction TB
    HR["HostResolution / HostPort"] --> PI["PortIngress"]
    PI --> ML["MacLookup"]
    ML --> PE["PortEgress"]
    ML --> FL["Flood"]
    FL --> PE
  end

  subgraph L3["Layer 3 router and firewall (VyOS, NX-OS, IOS-XE, IOS-XR)"]
    direction TB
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
    direction TB
    TE["VxlanEncap / WireguardEncap"] --> UR["Underlay RouteLookup"]
    UR --> TD["VxlanDecap / WireguardDecap"]
  end

  subgraph SDW["SD-WAN (VeloCloud)"]
    direction TB
    OS["PolicyRoute / OverlaySelect"] --> VE["VcmpEncap"]
    VE --> TL["TransportLookup"]
    TL --> VD["VcmpDecap"]
  end

  subgraph EQX["Provider L2 (Equinix)"]
    direction TB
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
| VyOS | L3 router, firewall | `Layer3HandOff`, `Ingress`, `VrfSelection`, `ZoneLookup`, `SessionLookup`, `DestinationNat`, `PolicyRoute`, `RouteLookup`, `FirewallPolicy`, `SourceNat`, `SessionCommit`, `NextHopResolution`, `WireguardEncap`, `WireguardDecap`, `QosNotEvaluated`, `Egress` |
| NX-OS | L2/L3 fabric switch | L2 `PortIngress`, `MacLookup`, `Flood` (spanning tree), `Layer3HandOff` (anycast SVI), L3 input and output `AclMatch`, `SessionLookup`, outside and inside NAT, `MulticastLookup`, `RouteLookup`, `VxlanEncap`, `VxlanDecap` |
| IOS-XE | L2/L3 router, Catalyst | L2 `PortIngress`, `MacLookup`, `Flood` (spanning tree), `Layer3HandOff` (HSRP and VRRP), L3 input and output `AclMatch`, `SessionLookup`, outside and inside NAT, `RouteLookup`, `QosNotEvaluated` |
| IOS-XR | L3 WAN router | `Layer3HandOff` (HSRP and VRRP), `Ingress`, input `AclMatch`, `VrfSelection`, `RouteLookup`, `NextHopResolution`, output `AclMatch`, `QosNotEvaluated`, `Egress` |
| UniFi | L2 switch, WLAN | `HostResolution`, `HostPort`, `Unplaced`, `PortIngress`, `MacLookup`, `Flood` (spanning tree), `PortEgress` |
| Proxmox VE | Hypervisor bridge | `HostResolution`, `HostPort`, `Unplaced`, `PortIngress`, `MacLookup`, `Flood`, `PortEgress` |
| VeloCloud | SD-WAN edge, transport | `Ingress`, `VrfSelection`, `SessionLookup`, `SessionBypass`, `AclMatch`, `RouteLookup`, `PolicyRoute`, `OverlaySelect`, `SessionCommit`, `VcmpEncap`, `TransportLookup`, `VcmpDecap`, `SourceNat` |
| Equinix | Fabric, Network Edge | `AclMatch` (tag gate) and `Circuit` (EVPL VLAN push and pop), plus `PortIngress`, `MacLookup`, `Flood` and `PortEgress` for device link groups |
