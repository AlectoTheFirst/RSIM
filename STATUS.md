# Status

The [installed security and recovery candidate](deploy/release/README.md) is under qualification. Keep deployment on hold until the candidate has passed both independent recovery exercises and the capacity checks. Earlier development milestones below describe engine and client capabilities. The [installed API](docs/src/content/docs/rsim/rest-api.md) and [client guides](docs/src/content/docs/rsim/cli.md) define the current access path.

| Step | State |
|---|---|
| 1 | Complete |
| 1b: `rsim-topologies`, `rsim-cli` and `rsim-mcp` | Complete |
| 2: the packet sets | Complete |
| 3: collection, the snapshot store, ingestion and the snapshot view | Complete |
| 4: routing, convergence and the RIB guard | Complete |
| 5: what-if | Complete, with the items of the list "Not built" |
| 6 to 9 | Not started |

## Step 1b

`rsim-cli` and `rsim-mcp` load a twin and run a path query for one packet with its reply. `rsim-mcp` has the tools `list_devices`, `path_query`, `set_query` and `explain_step`. The JSON output is version 2.

## Step 2

The packet-set engine in `rsim-dd`, `PacketSet` on `rsim-dd`, the sessions as relations, set-mode execution, the ingress resolver, JSON version 2, the set input of the query, `rsim set`, `set_query` and the set benchmark.

## Step 3

Complete:

- the snapshot store `rsim-store` and the collector `rsim-collect` with the SSH and HTTPS transports
- the collection and the ingestion of VyOS, UniFi, NX-OS, IOS-XR and IOS-XE, with one link join for all vendors
- the collection and the ingestion of VeloCloud SD-WAN
- the collection and the ingestion of the Equinix Fabric ports, circuits and Network Edge devices, with the bindings in the link join
- the collection of Proxmox VE from its API, and the ingestion of its nodes, bridges and guest NICs with the link join of the node uplinks
- EVPN, VXLAN and the anycast gateway on NX-OS
- the Rust TextFSM engine `rsim-textfsm`
- the BGP sessions, the BGP neighbour config and the claims `bgp-peers-up` and `bgp-peers-agree`
- the collection interval of each device and the retention of the snapshot history
- the manual collection of a device or a group
- the snapshot view: the tables of the collected state with their join columns and the frames of each device shared between twins, the table `links` and the claim `path-mtu`, the indexes of the lookups, the export as CSV or Parquet, and the difference of a table, a query and a claim between the 2 held twins

## Step 4

Complete:

- the crate `rsim-routing` with the administrative distances and the install stage with recursive next-hop resolution
- the connected, local and static routes from the config of VyOS, NX-OS, IOS-XR and IOS-XE
- OSPFv2 and OSPFv3 from the config: the config readers of the 4 vendors, the database builder of the twin and the shortest-path calculation
- the collection and the readers of the OSPF databases of the 4 vendors, the reference of the database guard
- the crate `rsim-guard`: the database guard (the table `ospf-guard`) and the route guard (the table `rib-guard`, the claim `rib-fib-agree` and the guard flag of each route lookup step)
- the BGP calculation in `rsim-routing`: the policy evaluator, the decision function, the propagation and the convergence detection, on hand-built inputs
- BGP from the config of VyOS, NX-OS, IOS-XR and IOS-XE, the section `bgp_routes` and the BGP rows of the guard
- redistribution, VRF leaking and the EVPN import
- the routing benchmark `cargo bench -p rsim-routing --bench routing`, with recorded results in `../rsim-project/benchmarks.md`

## Step 5

Complete:

- the unnamed scenario of a snapshot with the layer `link-down`, and the option `--down` of `rsim-cli`, the argument `down` of `rsim-mcp` and the query parameter `down` of `rsim-api`
- part W1: the 3 planes of a layer, the OSPF and BGP calculation of a scenario, the layers `device-down`, `session-down`, `session-up` and `external-route`, and the layer `replace-section` on VyOS, NX-OS, IOS-XR and IOS-XE
- part W2: the layers `merge-snippet` and `patch-stanza` on VyOS, NX-OS, IOS-XR and IOS-XE with the stack of the source layers of a device, the preview of each source layer with its impact domains, the layer `link-override` with the MTU, and the filter check of the BGP sessions, the OSPFv2 adjacencies and BFD. The layer `ha-active` is refused, because the twin holds no HA pair.
- After a link failure, link addition or topology edit, switches flush learned transit MACs in affected bridge domains. Scenarios calculate stable roles for validated point-to-point STP, RSTP, PVST+ and Rapid PVST+ instances. A decision that needs an unsupported MST calculation or lacks proof of port eligibility gives `Unknown`. The vPC link model does not cover multi-chassis spanning tree elections.
- part W3: the named scenarios in scenario files of a scenario folder, with layers of 1 or more edits, titles, toggles, revisions, the revert, the clone and the rebase with the layer conflict; the routes `/v1/scenarios` and the scenario twins of `rsim-api`; the scenario tools of `rsim-mcp`; the commands `rsim scenario` and the options `--scenario` and `--scenarios` of `rsim-cli`
- part W4: the control-plane summary of a twin, the query claims `reachable`, `isolated` and `stateful-symmetry`, the guardrail suites with the command `rsim suite`, the routes `/v1/suites` and the tools `list_suites` and `run_suite`, and the impact report with the buckets confirmed, uncertain by cause and unchanged: the command `rsim impact` with its exit code as a gate, the route `/v1/twins/{twin}/impact` and the tool `impact_report`
- part W5: the build of a scenario on the held twin of its base in `rsim-api`, `rsim-mcp` and `rsim impact`, with shared functions (including NX-OS VXLAN underlay lookups), per-prefix-group BGP reuse (`compute_on`), base host attachment preservation across uplink failures, coverage reuse, and the benchmark `cargo bench -p rsim-collect --bench delta`
- part W6, the additive layers: the layer `link-add` with synthesized peer neighbour resolution (tagged with an explicit assumption), and `add-device` for VyOS, NX-OS, IOS-XR and IOS-XE with configured admin state, deterministic synthetic MACs, computed FIBs, and full `link-add` connectivity
- part W6, the blast radius and the sweep: `rsim blast-radius`, `rsim sweep`, the MCP tools `blast_radius` and `sweep`, and the REST routes `POST /v1/twins/{twin}/blast-radius` and `POST /v1/twins/{twin}/sweep` with a server-side cap of 16 default / 32 max members on HTTP and HTTP-MCP
- part W6, the semantic patch and the macros: `ospf-cost`, `bgp-graceful-shutdown`, the macro `drain-device` (OSPF cost 65535 on up non-passive interfaces plus RFC 8326 graceful shutdown on active BGP sessions), and `fail-selector devices` / `fail-selector links`

A named scenario takes each layer. The unnamed scenario of `rsim-cli`, `rsim-mcp`, `rsim-api` and `rsim-tui` takes only the layer `link-down`.

Not built:

- the macro `fail-site`, because the twin has no sites
- the semantic patches of a function, which are the parameter edit, the splice and the bypass
- a semantic patch of a static route or general BGP policy attributes beyond `bgp-graceful-shutdown`
- a selector of sessions and a selector with a name pattern in `fail-selector`
- the latency and the utilisation of the layer `link-override`, and the attributes of the layer `link-add`
- the scope of a blast radius from the changed stanzas of a scenario, and its MTU and marking changes
- the sweep of the device failures and the session failures, and a sweep against a claim or a suite
- the load of an older snapshot from the store for the base of a scenario

## Other parts

Complete:

- the REST server `rsim-api` with the tables, the claims and the MCP tools over HTTP
- the inventory in PostgreSQL, `rsim-inventory`
- the sign-in of `rsim-api` and the load of a newer snapshot with no restart
- the browser UI in `ui/`
- encrypted named scenarios and guardrail suites with explicit ownership, sharing and portable scenario import and export
- the private draft operations of `rsim-api`: the private scenarios of each user with each edit kind, their twins, the limit of 8 drafts, the time of 24 hours after the last use, and the promotion to a shared scenario
- the GitHub sources of `rsim-api`: the sync of the scenarios and the suites of a branch and of the scenarios of its open pull requests by webhook, by poll and on request, the rebase of these scenarios onto the held snapshot, and the tab GitHub in Settings
- the second VLAN tag with the TPIDs
- the container images, the compose file, the Helm chart and the CI image build
- part T1 of the terminal client `rsim-tui`: the protected connection profile, the HTTPS client, the twin list, the snapshot pin, the table list, the table view with the forms, the row panel, the moves by semantic type and the export, the command line with the table commands, and the load and panel animations
- part T2a of `rsim-tui` covers authenticated table search with the current table permissions
- part T3 of `rsim-tui`: the history and the completion of the command line, the commands `path` and `set`, the path list, the hop list with the ladder and the reply, the step panel with the source lines, the packet replay on the hop list, and the part table of a set query
- part T4 of `rsim-tui`: the claim catalog and the claim view on the twin, the devices and a query, the difference of a table, a query and a claim against the previous snapshot with the fade of the changed rows, and the link-down layers `down` and `up`
- part T5 of `rsim-tui`: the topology view of a scope and of the paths of a query with their source, their ends and the neighbours of their devices, with the Braille lines on the canvas, the device cards, the links that are down in the link-down layers, the limit of 300 devices with the device field, the packet replay on the map and the move of the view with the mouse
- part T2b of `rsim-tui`: the search view with `/` in the table list and the command `search <text>`, the table of a filter of a group, and the row of a group in its table
- part U1 of `rsim-tui`: the tab row with the tabs Trace, Topology, Tables, Claims and Changes, the gauge row with the load and the replay progress, and the command palette
- part U2 of `rsim-tui`: the query form of the Trace tab with the completion, the popup lists, the validation and the Recent panel, the outcome bars and the Packet panel
- part U3 of `rsim-tui`: the device panel, the minimap and the keys of the neighbours and the hops of the topology view
- part U4 of `rsim-tui`: the sidebar of the table groups, the row panel below the table, the bars of `summarize` and `unique`, the claim results with the evidence, and the signs of the changes

The workspace manifest lists the libraries, installed commands and separate test helpers.
