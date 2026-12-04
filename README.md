# rsim

[![CI](https://github.com/AlectoTheFirst/RSIM/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AlectoTheFirst/RSIM/actions/workflows/ci.yml)
[![CodeQL](https://github.com/AlectoTheFirst/RSIM/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/AlectoTheFirst/RSIM/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/AlectoTheFirst/RSIM)](https://github.com/AlectoTheFirst/RSIM/releases/latest)
[![License](https://img.shields.io/github/license/AlectoTheFirst/RSIM)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.99%2B-orange?logo=rust)](Cargo.toml)
[![Edition](https://img.shields.io/badge/edition-2024-orange)](Cargo.toml)
[![Helm chart](https://img.shields.io/badge/helm%20chart-0.1.1-0F1689?logo=helm)](deploy/helm/rsim)
[![Container images](https://img.shields.io/badge/images-ghcr.io-2496ED?logo=docker)](https://github.com/AlectoTheFirst/RSIM/pkgs/container/rsim)

rsim is a Rust engine for a network digital twin. It compiles device configs and collected state into network functions, computes routing tables, and sends packets or packet sets through the functions. Each answer has a trace.

## How it works

```mermaid
flowchart TD
  D[Devices] -->|rsim-collect| S[Snapshot store]
  S -->|rsim-ingest| W[Twin]
  W --> X[Executor]
  Q[Query] --> X
  X --> A[Answer with trace]
```

1. `rsim-collect` reads each device with read-only commands or API calls and writes the answers to a snapshot store. The store keeps the snapshots of the last 30 days by default and always keeps the newest snapshot.
2. `rsim-ingest` reads one snapshot. It classifies each config stanza as handled, known-irrelevant or unhandled, lowers the handled stanzas and the collected rows into function instances, and joins links across all vendors. It computes the OSPF and BGP routes with `rsim-routing` and compares them against the collected state with `rsim-guard`.
3. The twin build checks the composition of the functions. The twin is immutable and is built again from the store. Link-down layers build a scenario twin on a snapshot without writing to the store.
4. The executor sends the packet set of the query from the ingress function. Each function splits its input into branches, and the executor follows each branch to its outcome. For each delivered branch, the executor then runs the reply.

Sessions and NAT translations stay in a `FlowState` value passed through each function. Each function keeps the file and the line range from which it came. A result that the engine cannot decide is `Unknown` with a reason.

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
    ES["estate.rs, scenario.rs<br/>assembly and link-down scenarios"]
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
  API --> UI["browser UI, rsim-tui"]
```

### Router functions

The function chain of a VyOS router behind a switch port. Each box is one function instance with its id.

```mermaid
flowchart TD
  subgraph SW["Switch, layer 2"]
    PI["PortIngress<br/>port/1/in"] --> ML["MacLookup<br/>mac"]
    ML -->|"known MAC"| PE["PortEgress<br/>port/2/out"]
    ML -->|"broadcast or unknown MAC"| FL["Flood<br/>flood"]
    FL -->|"each copy"| PE
  end
  subgraph R["VyOS router, layer 3"]
    HO["Layer3HandOff<br/>handoff/eth1"] --> IN["Ingress<br/>in/eth1"]
    IN --> VRF["VrfSelection<br/>vrf"]
    VRF --> ZS["ZoneLookup<br/>zone-src"]
    ZS --> SL["SessionLookup<br/>session-lookup"]
    SL --> DN["DestinationNat<br/>dnat"]
    DN -->|"with a policy route"| PBR["PolicyRoute<br/>pbr"]
    PBR --> RLK["RouteLookup<br/>route"]
    DN -->|"with no policy route"| RLK
    RLK -->|"to the router"| LI["LocalInput<br/>local"]
    LI -->|"with a local zone"| PL["FirewallPolicy<br/>policy-local"]
    PL --> DD["DeviceDelivery<br/>deliver"]
    LI -->|"with no local zone"| DD
    RLK -->|"each next hop"| ZD["ZoneLookup<br/>zone-dst"]
    ZD --> FP["FirewallPolicy<br/>policy"]
    FP --> SN["SourceNat<br/>snat"]
    SN --> SC["SessionCommit<br/>session-commit"]
    SC --> NH["NextHopResolution<br/>nexthop"]
    NH -->|"with egress QoS"| QS["QosNotEvaluated<br/>qos/eth2"]
    QS --> EG["Egress<br/>out/eth2"]
    NH -->|"with no egress QoS"| EG
  end
  PE -->|"link"| HO
  EG -->|"link"| NX["PortIngress or Layer3HandOff<br/>of the next device"]
  EG -->|"edge interface with no link"| EXIT["Exit"]
  EG -->|"other interface with no link"| UNK["Unknown"]
```

| Function | Action on the packet set |
|---|---|
| `Ingress` | Records the ingress interface. |
| `VrfSelection` | Sets the VRF from the interface. |
| `ZoneLookup` | Sets the source zone. |
| `SessionLookup` | Passes the packets of a session in the flow state. |
| `DestinationNat` | Rewrites the destination address and port. |
| `PolicyRoute` | Selects a route table by policy. |
| `RouteLookup` | Splits the set by next-hop group. Equal-cost paths give a forwarding choice. Packets to the router go to `LocalInput`. |
| `ZoneLookup` | Sets the destination zone. |
| `FirewallPolicy` | Splits the set into accepted and dropped packets, with the rule that decided. |
| `SourceNat` | Rewrites the source address and port. |
| `SessionCommit` | Adds the session to the flow state. |
| `NextHopResolution` | Finds the egress interface and the MAC of the next hop. |
| `QosNotEvaluated` | Forwards the packets of a QoS stanza that is not evaluated. Makes the DSCP, the ECN, the traffic class and the queue unknown. |
| `Egress` | Sends the set on the link to the next device. |
| `LocalInput` | Sets the local zone as the destination zone of the packets to the router. |
| `DeviceDelivery` | Delivers the packets to the router. An encapsulated packet is `Unknown`. |

A switch uses `PortIngress`, `MacLookup`, and `PortEgress` or `Flood`. `Layer3HandOff` gives the packets from a switch port to a router.

A VXLAN tunnel end uses `VxlanEncap` and `VxlanDecap`. `VxlanEncap` puts the packets of a VRF or a bridge domain in an outer header to the peer tunnel end, and the underlay routes the outer header. `VxlanDecap` takes the packets to a local tunnel end out of the tunnel, and the VNI selects the VRF or the bridge domain. `WireguardEncap` encapsulates packets to a WireGuard peer. `MulticastLookup` replicates packets for a multicast group to the outgoing interfaces of the collected multicast routes after the reverse path check.

VeloCloud SD-WAN edges use `OverlaySelect`, `VcmpEncap`, `VcmpDecap`, `TransportLookup` and `SessionBypass`. `OverlaySelect` chooses the WAN tunnels of an overlay segment, `VcmpEncap` and `VcmpDecap` handle the VCMP tunnel headers, and `TransportLookup` routes underlay packets across a public or private transport network.

Equinix Fabric ports use `Circuit` to forward EVPL legs with VLAN tag push and pop operations. Proxmox VE nodes use `HostPort` on a bridge to represent the state and addresses of each guest NIC.

## Crates

The Cargo workspace holds 17 crates.

| Crate | Contents |
|---|---|
| `rsim-core` | Packets, packet sets, context, flow state, outcomes and traces |
| `rsim-dd` | Reduced ordered binary decision diagrams with complement edges for the packet sets |
| `rsim-functions` | The network functions for forwarding, layer 2, routing, ACL, firewall policy, NAT, sessions, tunnels, multicast, SD-WAN, circuits and host ports |
| `rsim-engine` | The twin, the executor, verdict aggregation and the return path |
| `rsim-store` | The snapshot store format, writer, reader and prune |
| `rsim-collect` | The SSH and HTTPS transports, jump hosts, proxies and the 8 vendor sources |
| `rsim-ingest` | The stanza reader, the coverage report, the link join, the lowering of each vendor and the link-down scenarios |
| `rsim-routing` | The OSPF and BGP calculations, route installation with recursive next-hop resolution, redistribution, VRF leaking, EVPN import and convergence detection |
| `rsim-guard` | The comparison of computed route tables and OSPF databases against collected state |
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
| One test file | `cargo test -p rsim-engine --test forwarding` |
| One test | `cargo test -p rsim-engine --test forwarding <test_name>` |
| Lint | `cargo clippy --workspace --all-targets` |
| Format check | `cargo fmt --all --check` |
| Path query benchmark | `cargo bench -p rsim-engine --bench single_path` |
| Set query benchmark | `cargo bench -p rsim-engine --bench set_query` |
| Memory per device | `cargo bench -p rsim-engine --bench memory` |
| Decision diagram operations | `cargo bench -p rsim-dd --bench ops` |
| Routing benchmark | `RSIM_ROUTING_SITES=1 cargo bench -p rsim-routing --bench routing` |

## CLI

The twin argument is `store:<data folder>`, which opens the newest snapshot of the store in the data folder of `rsim-collect`. rsim has no built-in topology. A twin comes only from collected data.

| Task | Command |
|---|---|
| List devices, functions, endpoints and attachment records | `cargo run -p rsim-cli -- devices store:<data folder>` |
| Run a path query with its reply | `cargo run -p rsim-cli -- path store:<data folder> --source.ip <source> --destination.ip <destination> --network.transport udp --source.port 40000 --destination.port 53` |
| Run a path query with a link down | Add `--down <device>:<interface>` (repeatable) |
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
| Show all flags | `cargo run -p rsim-cli -- path --help` |

The query flags are `--source.ip`, `--destination.ip`, `--network.iana_number`, `--network.transport`, `--source.port`, `--destination.port`, `--source.mac`, `--destination.mac`, `--network.vlan.id`, `--l2_priority`, `--network.vlan.tpid`, `--network.inner.vlan.id`, `--inner_l2_priority`, `--network.inner.vlan.tpid`, `--tcp_flags`, `--icmp_type`, `--icmp_code`, `--dscp`, `--ecn`, `--fragment`, `--ingress`, `--no-reply`, `--unstated` (`all` or `defaults`, on `path`) and `--down`. `--tcp_flags` takes a comma-separated list on `path`, for example `syn,ack`, and flag names joined with `+` on `set`, for example `syn+ack`.

- A path query needs `--source.ip`, `--destination.ip`, and `--network.iana_number` or `--network.transport`.
- `--ingress <device>/<interface>` sets the ingress. Without it, the attachment records of the source address give the ingress.
- In a path query, an unstated field is not known by default, or takes its default value with `--unstated defaults`. If the result depends on an unknown field, the summary is `unknown`.
- In a set query, each flag takes an address, a prefix, a number, a range such as `1-1023`, or a comma list. A field that is not given has all values. The answer has a part for each different result.
- `--down <device>:<interface>` takes down the interface and the far end of its link in a store twin without writing to the store. It can repeat on `path`, `set`, `explain`, `explain-set`, table commands, `search` and `claim`.

The exit code is 0 for an answer, 1 for a query error and 2 for a usage error. `Drop` and `Unknown` are answers. `claim run` returns 0 for confirmed, 1 for refuted and 3 for unknown.

The JSON output has the field `rsim_json` with the version number 2. A packet set is a list of members, and each member is a product of field values.

## MCP server

`rsim-mcp` is a Model Context Protocol server on stdio. It supports the protocol revisions `2026-07-28` and `2025-11-25`. It writes no files.

1. Build the server with `cargo build --release -p rsim-mcp`.
2. Add `target/release/rsim-mcp` to the MCP client as a stdio server. Add `--store <data folder>` to use the topology `store`.

| Tool | Arguments | Result |
|---|---|---|
| `list_devices` | `topology` | The devices, functions, endpoints, attachment records and edge interfaces |
| `path_query` | `topology`, the query fields of `rsim path` and optional `down` | The answer with the ingress, the trace and the reply |
| `set_query` | `topology`, the set query fields and optional `down` | The parts of the set with their results, traces and replies |
| `explain_step` | The query fields, `branch`, `step`, optional `reply_of`, `mode` (`path` or `set`), `source_lines` and `down` | One trace step with optional masked source lines |
| `list_tables` | None | The catalog of the 19 tables, their columns and their verbs |
| `table_query` | `topology`, `table`, `verb`, optional filters, selection parameters and `down` | The table rows, summary, unique values, top values, LPM match or description |
| `search` | `topology`, `q` and optional `down` | The matching groups and rows across all tables of the twin |
| `list_claims` | None | The catalog of the 6 claims and their scopes |
| `run_claim` | `topology`, `claim`, optional scope (`devices` or query fields), `min` and `down` | The claim verdict and evidence rows |
| `get_topology` | `topology` and optional `device`, `around`, `hops`, `level`, `layer`, `claims` and `format` | The topology graph of the scope |

The JSON of a tool result is the same as the output of `rsim` with `--format json`.

## REST API

`rsim-api` serves the twins, tables, search, topology, queries, claims and differences as REST resources. The contract is the OpenAPI 3.1 document in `crates/rsim-api/openapi.json`.

```sh
cargo run -p rsim-api -- --listen 127.0.0.1:8787 --store <data folder>
```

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
| Masked source lines of a span | `GET /v1/twins/store/sources?file=<file>&lines=a-b` |

The routes under `/queries`, `/tables`, `/claims` and `/search` take the repeatable query parameter `down=<device>:<interface>` to build a link-down scenario on a store snapshot.

The same server exposes the MCP tools at `POST /mcp` over the Streamable HTTP transport of MCP revision `2026-07-28`. The twin `store` redirects to its snapshot `snapshot-YYYY-MM-DD-HHMMSS`, identified by its UTC second. When a newer snapshot appears in the store, `rsim-api` builds it on a background thread while the current twin keeps serving requests, and holds at most 2 snapshots (current and previous). A request for an older replaced snapshot returns 410 `snapshot_replaced`. A page of another origin needs `--allow-origin <origin>`.

With no inventory database, the server has no sign-in and accepts only a loopback listen address. With `--inventory <postgres URL>`, the server enables sign-in and accepts any listen address. While no user exists, the UI shows the one-time setup page for the first admin. A request authenticates by the session cookie or by `Authorization: Bearer <API token>`. `--public-origin https://<host>` sets the host behind a proxy, and `--trusted-proxy <address/length>` sets the proxy.

## Browser UI

`rsim-api` serves the browser UI at `/` from its binary. The UI is in `ui/` using TypeScript, Preact and Vite. Node 24 is required.

1. Build the UI with `npm --prefix ui ci` and `npm --prefix ui run build`.
2. Build and start the server with `cargo run -p rsim-api -- --listen 127.0.0.1:8787 --store <data folder>`.
3. Open `http://127.0.0.1:8787/`, fill the source and destination fields on the twin `store`, and run the query.

A build of `rsim-api` without a built UI serves a page that gives the build commands. The top bar holds the snapshot selector, "Load newest snapshot", the 5 views, the Preferences menu (theme, colours and row height) and the account menu ("My API tokens" and "Sign out").

| View | Content |
|---|---|
| Trace | Inline query inputs with required source and destination, automatic path or set mode, outcome summary with "Show in topology", path or part list, trace ladder and step panel with masked source lines and RIB guard status. |
| Topology | Scope map of a site, a query with its neighbours, a device with its neighbours or the full twin up to 300 devices, tier bands, physical and overlay (VXLAN, WireGuard, VCMP) layers, Proxmox VE guest cards, device panel and GraphML, Mermaid or D2 export. |
| Tables | The 19 tables of the twin (`devices`, `functions`, `endpoints`, `attachments`, `edge-interfaces`, `fib`, `rib-guard`, `ospf-guard`, `coverage`, `neighbours`, `fabric-connections`, `guests`, `bgp-sessions`, `sdwan-paths`, `interfaces`, `routes`, `mac`, `arp` and `links`), with search, table forms, column filters, sort, hidden columns, CSV or Parquet export and row panel with source lines. |
| Coverage | The handled, known-irrelevant and unhandled lines of each device and the unhandled config paths of a selected device. |
| Inventory | Devices, Credentials (including managed credentials), Routes with jump hosts, Collection settings, external LLDP and CDP neighbours, and manual "Collect now" triggers. |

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
| Trace | Query form with address completion and recent queries, outcome bars, path or part list, hop ladder with packet panel and step panel, and step-by-step packet replay. |
| Topology | Braille map of a scope or a query with neighbours, link-down overlays, device panel, minimap and packet replay. |
| Tables | Table sidebar, table forms, row panel, CSV or Parquet export and full-twin search with `/`. |
| Claims | Claim catalog, claim results with evidence rows and row panel with source lines. |
| Changes | Row, query and claim differences against the previous snapshot. |

The command palette accepts the `rsim` CLI commands without the twin argument, including `down <device>:<interface>` and `up <device>:<interface>` to test link-down scenarios.

## Containers

`Containerfile` builds 2 images: `rsim` with `rsim-api`, `rsim-inventory` and `rsim`, and `rsim-collect` with the collector and the demo estate in `/usr/share/rsim/demo`. `compose.yaml` starts a local instance with sign-in: PostgreSQL 17.11, `rsim-api` on `http://localhost:8787` and, with the profile `collect`, the collector. It works with `podman compose` and with Docker Compose.

1. Write the database password in the file `.env`, which Git ignores: `echo "RSIM_DB_PASSWORD=$(openssl rand -hex 16)" > .env`.
2. Write the key of the managed credentials in an env file outside the repository, and write the path of that file in `.env`: `echo "RSIM_SECRET_KEY=$(openssl rand -hex 32)" >> <env file>` and `echo "RSIM_ENV_FILE=<env file>" >> .env`. Keep the key, because another key cannot open the stored secrets. The same env file holds the secrets of the credentials of the source `env` or `env-url`. `rsim-api` reads only `RSIM_SECRET_KEY`.
3. Start the instance with `podman compose up --build`.
4. Open `http://localhost:8787/` and create the first admin on the setup page.
5. Start the collector with `podman compose --profile collect up --build`. The collector reads the devices and the managed credentials from the inventory of the instance.

The volume `rsim-data` holds the store, the store keys and the pins, and `rsim-api` mounts it read only. The volume `rsim-db` holds the database. A new instance has no snapshot. The views Trace, Topology, Tables and Coverage show "no snapshot" until the collector writes the first snapshot, and the view Inventory works at once.

## Kubernetes

The Helm chart `deploy/helm/rsim` installs one instance. It creates one pod with `rsim-api` and, when `collector.enabled` is true, the collector on one volume with the data folder `/data/rsim`, plus a PostgreSQL StatefulSet for the inventory and sign-in. `rsim-api` applies the database migrations at startup, so the chart has no migration job.

```sh
helm install rsim deploy/helm/rsim -n rsim --create-namespace -f <values file>
```

| Value | Content |
|---|---|
| `image`, `collector.image` | The images `rsim` and `rsim-collect`, by `digest` or `tag` |
| `secrets.existingSecret` | A Secret with the key `postgres-password` and the optional key `secret-key`. Use hex digits only for the password, because the password goes into the database URL. `secret-key` is 64 hex digits from `openssl rand -hex 32`, passed to `rsim-api` and the collector as `RSIM_SECRET_KEY`. With no key, the API refuses managed secrets. Keep the key across upgrades. |
| `collector.enabled`, `collector.envSecret` | The collector container and the optional Secret with its env file under the key `collect.env` for `env` and `env-url` credential secrets. With no env file, the collector uses only managed credentials. |
| `demo.seed` | Runs an init container with the collector image to seed `/usr/share/rsim/demo` when the store is empty |
| `ingress.host`, `ingress.tls.secretName`, `api.trustedProxies` | The host behind the ingress. An HTTPS host needs the address of the proxy in `api.trustedProxies`. |
| `networkPolicy.apiFrom` | The peers that can reach the API port, by default the namespace `traefik` |

`deploy/helm/rsim/ci/` has the value sets of the 3 instances `rsim`, `rsim-dev` and `rsim-demo` with example names. The volume of the data folder stays after an uninstall.

## Collection

`rsim-collect` reads devices into a snapshot store:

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

### Demo estate

The demo estate is a synthetic Cisco enterprise of 40 devices in 2 sites, Frankfurt and Paris. Each site has an NX-OS data centre fabric with EVPN, VXLAN and vPC, an IOS-XE campus, 2 IOS-XR WAN routers and an IOS-XE internet edge. `demo/` holds the command replies of each device across 3 cycles. The seed writes them into a new store through the fake transport of the collector with no network and refuses a store that already has a snapshot. With `--if-empty`, it writes nothing and succeeds:

```sh
rsim-collect --data <data folder> seed --demo demo
```

`cargo run -p rsim-collect --example demo_enterprise -- demo` generates `demo/` again from `crates/rsim-collect/examples/demo_enterprise/`, and `cargo test -p rsim-collect --test demo` fails when `demo/` does not match its output.

## License

Apache-2.0. The text is in `LICENSE`.
