---
title: What-if scenarios
description: Scenario layers and edits, scenario files, guardrail suites, impact reports, blast radius and sweeps in rsim.
---

A scenario is a list of layers on a snapshot of the store. rsim builds the twin of the scenario in memory, computes OSPF and BGP again, and writes nothing to the store. A layer holds 1 to 256 edits and has a toggle.

A link failure can split a VLAN while both switched virtual interfaces (SVIs) or routed ports stay up. For routed ports, rsim uses the switch port and VLAN at each end of the link. OSPF forms adjacencies only within each connected part of the VLAN. For BGP peers, rsim checks the spanning tree in both directions. If either peer must use a connected route across the split, both ends of the session go down. A surviving bridge path keeps the peers connected. Missing evidence about the bridge path makes the session state uncertain. Routes through another interface keep their usual routing checks.

## Scenario kinds

| Kind | Layers | Interfaces |
|---|---|---|
| Unnamed scenario | `link-down` only | `--down <device>:<interface>` of `rsim`, the argument `down` of the MCP tools and the query parameter `down` of the REST API |
| Named scenario | Each edit kind | `rsim scenario`, the [scenario tools of `rsim-mcp`](/RSIM/rsim/mcp/#tools), [`/v1/scenarios`](/RSIM/rsim/rest-api/#scenarios-drafts-and-suites) and the [What-If view](/RSIM/rsim/browser-ui/#views) |
| Draft | Each edit kind | `/v1/drafts` and the view What-If |

The twin of a named scenario or of a draft has the identifier `<snapshot>~<scenario>~<hash>`. Each table, query, claim and difference runs on it.

Use a draft to try edits privately. If the API drops the base snapshot, open What-If and select Rebase to apply the layers to the newest built snapshot. Review the result before promotion. Promotion creates a shared named scenario and requires `rsim.whatif.write` when sign-in is enabled.

Scenarios synchronized from a [GitHub source](/RSIM/rsim/rest-api/#github-sources) are read-only in rsim. Edit them in the repository and sync the source.

## Edit kinds

[Feature support by platform](/RSIM/rsim/feature-support/#what-if) lists the edits available for each device platform.

An edit is a JSON object with the field `kind`. The kinds `state`, `semantic` and `macro` take the field `text`. `rsim scenario add-layer --edit` accepts the text alone or the JSON object.

### State

| Text | Result |
|---|---|
| `link-down <device>:<interface>` | The interface and the far end of each of its links are down |
| `device-down <device>` | Each interface of the device and the far end of each of its links are down |
| `link-add <device>:<interface> <device>:<interface>` | A link between 2 ports that have no link |
| `link-override <device>:<interface> mtu <68 to 65535>` | The MTU of the interface and of the far end of each of its links |
| `session-down bgp <device> <vrf> <neighbor>` | The BGP session is down at both ends |
| `session-up bgp <device> <vrf> <neighbor>` | A BGP session that is shut down comes up |
| `session-down ospf <device>:<interface>` | The interface and the far end of its link are passive |
| `session-up ospf <device>:<interface>` | A passive OSPF interface forms its adjacency |
| `external-route inject <device> <vrf> <neighbor> <prefix>` | A route from a BGP neighbour outside the twin |
| `external-route modify <device> <vrf> <neighbor> <prefix>` | Other attributes for a route of that neighbour |
| `external-route withdraw <device> <vrf> <neighbor> <prefix>` | No route of that prefix from that neighbour |

`inject` and `modify` take the optional attributes `next-hop`, `as-path`, `origin`, `med`, `local-pref` and `communities` in this order, each as a name and a value.

### Semantic

| Text | Result |
|---|---|
| `ospf-cost <device>:<interface> <1 to 65535>` | The OSPF cost of the interface in each process |
| `bgp-graceful-shutdown <device> <vrf> <neighbor>` | Applies RFC 8326 graceful shutdown to the local BGP neighbour while keeping the session up. |

### Macro

| Text | Result |
|---|---|
| `drain-device <device>` | Sets cost 65535 on each up, non-passive OSPF interface. Then applies `bgp-graceful-shutdown` to each BGP neighbour enabled in the base. |
| `fail-selector devices <device>[,<device>]...` | A `device-down` layer for each device |
| `fail-selector links <device>,<device>` | A `link-down` layer for each link between the 2 devices |

A drain leaves links, active BGP sessions, connected routes and static routes available. Traffic can still use the drained device when it has no alternate path. The sender and receiver profiles determine how graceful shutdown affects BGP routes. A route can become `Unknown` with the reason `vendor rule not known` when its selection depends on unsupported maintenance behaviour.

### Config

rsim applies edits to the `config` section of a VyOS, NX-OS, IOS-XR or IOS-XE device in layer order. To change a static route or a BGP policy, edit the device configuration. Individual forwarding functions are read-only.

| `kind` | Fields | Result |
|---|---|---|
| `replace-section` | `device`, `section`, `base_hash`, `text` | The text replaces the config. `base_hash` is the hash of the section in the base snapshot. |
| `merge-snippet` | `device`, `section`, `text` | The text merges into the config. The text is a JSON object on VyOS and config lines on the other vendors. |
| `patch-stanza` | `device`, `section`, `path`, `op`, `text` | The operation `set`, `delete`, `insert-before` or `insert-after` on the stanza at the path of keys |
| `add-device` | `device`, `vendor`, `text` | A new device of the vendor `vyos`, `nxos`, `iosxr` or `iosxe` with the config of the text and no collected state |

The answer of a write has a preview of each config edit: the stanzas that it adds, changes and removes, the unhandled stanzas, and the impact domains `ForwardingOnly`, `Filter`, `L2Topology`, `Igp`, `Bgp` and `LinkAttributes`.

## Revisions

Each change of the layers or of the base adds a revision and removes none. The revision `r1` of a new scenario has no layer.

| Operation | Rule |
|---|---|
| Create | The base is a snapshot name, or the newest snapshot |
| Add layer | The layer goes after the layers of the newest revision |
| Change layer, delete layer | The request gives the ETag of the layer. Another ETag is the error `twin_changed`. |
| Rebase | The new revision has the new base. `base_hashes` sets the base hash of each `replace-section` edit. |
| Revert | The new revision has the base and the layers of an older revision. The revision name `base` gives no layer. |
| Clone | The revision `r1` of the new scenario has the base and the layers of one revision of the source |

A write builds the twin of the new revision before it stores the scenario. A layer that the build refuses is the error `layer_conflict` with the label of the layer, and the scenario does not change. The label is `<n>` for the layer `n`, and `<n>.<k>` for the edit `k` of a layer with 2 or more edits.

## Scenario files

A scenario folder holds one file `<name>.json` for each scenario, with `rsim_scenario` set to 1, the layers, the revisions, an optional description and the suite names. A name has 1 to 63 lower-case letters, digits and `-`. The file holds the config text of its edits and has the mode 0600. rsim refuses a scenario folder that is in the data folder of a store.

The portable scenario holds the layers of one revision with no base and no revision list. The export and the import of the REST API and of the view What-If use it, and a GitHub source reads it.

```json
{
  "rsim_scenario_spec": 1,
  "name": "core1-maintenance",
  "description": "Drain of core1",
  "suites": ["core"],
  "layers": [
    {
      "title": "Drain",
      "enabled": true,
      "edits": [
        { "kind": "macro", "text": "drain-device core1" },
        { "kind": "state", "text": "link-down core1:eth1" }
      ]
    }
  ]
}
```

## Guardrail suites

A suite is a named list of assertions. An assertion is a claim with its scope and the result that it must give.

```json
{
  "rsim_suite": 1,
  "name": "core",
  "assertions": [
    { "name": "mtu", "claim": "path-mtu", "min": 1500 },
    { "name": "peers", "claim": "bgp-peers-up", "devices": ["core1", "core2"] },
    {
      "name": "guest-isolated",
      "claim": "isolated",
      "query": {
        "source.ip": "192.0.2.10",
        "destination.ip": "198.51.100.53",
        "network.transport": "udp",
        "destination.port": 53
      }
    }
  ]
}
```

| Field | Content |
|---|---|
| `devices` | The device scope of the claim |
| `query` | The fields of a path query, for a claim on a query |
| `min` | The minimum MTU of `path-mtu` |
| `expect` | `confirmed`, `refuted` or `unknown`. The default is `confirmed`. |

An assertion passes when the claim gives the expected result. It is unknown when the claim is unknown and another result is expected. Each other result is a failure. A suite fails with a failed assertion, is unknown with an unknown assertion and no failure, and else passes.

## Impact report

The impact report compares the twin of a scenario with its base. It has 3 buckets.

| Bucket | Content |
|---|---|
| `confirmed` | The changed routes with a known route, the changed BGP sessions and OSPF adjacencies with a known state, the changed convergence states, the assertions whose result changes to pass or fail, and the flows whose stateful symmetry changes to a known state |
| `uncertain` | One entry for each cause and reason, with the data needed to resolve it and the affected routes, sessions, convergence states, ports, unhandled lines, assertions and flows |
| `unchanged` | The compared items, the devices with no difference, and the VRFs with an equal forwarding table on the devices with a difference |

A BGP listen range accepts observed peers in its VRF. Each dynamic peer needs one matching range, resolved group settings, a known source address and a configured remote AS or `internal`. An explicit neighbour takes precedence. A link failure affects the session through its transport path. A session summary alone can leave a route uncertain when the calculation needs path attributes from the peer tables.

For directly connected VyOS eBGP peers, rsim can verify local equal-cost forwarding even when accepted routes omit communities or local preference. Each path must be valid and marked as multipath, with exactly one best path. The peers must match the complete set of installed gateways and fit within the configured path limit. A policy that needs a missing attribute still returns unknown.

The route guard skips IPv6 link-local prefixes. A scenario keeps an unchanged connected link-local route while its outgoing interface stays up. On VyOS, rsim can also use a collected kernel IPv6 default with a single link-local gateway on a PPPoE interface when no computed route competes for that prefix. Loss of the underlying link invalidates that path.

The cause `S4` identifies uncertain spanning tree state. If a link loss and a topology edit both leave ports uncertain, the report lists two `S4` entries. The link loss comes first. Each entry groups the ports, assertions and flows that share its reason.

Each route list has a maximum of 1,000 rows by default and of 100,000 rows with `limit`. The field `routes_total` holds the count.

An impact report with assertions includes `candidate` and `regression`. The candidate result includes unchanged failures. The regression gate returns 1 for a new failure on a passing baseline. Otherwise it returns 3 for an unknown candidate result or a failure on an unknown baseline. It returns 0 for the other cases.

A `reachable` claim needs delivery on every path. An exit at a known boundary leaves delivery outside the estate unverified. It refutes `isolated`, which requires every path to drop.

## Blast radius and sweep

Both reports and the path queries in guardrail suites use [connection defaults](/RSIM/rsim/cli/). The same constraints apply to the base and the scenario. Select All values under Unstated fields in the browser, use `--unstated all` on the command line or set `"unstated": "all"` in a query to vary unspecified fields. A path query still defaults to an unfragmented packet. A set query can include all three fragment states.

The blast radius compares the same packet set before and after the scenario. The report omits changes to MTU or packet markings alone.

In the browser, Summary counts causes, Results counts changed results and Raw paths counts paths. If a switch floods a frame to multiple ports, several paths can end at unused ports for the same reason. Summary groups those copies under one cause.

It reports a path change as `rerouted` when the forwarding path changes with the same verdict kind. A change to the reason on an unchanged path gives `reason_changed`. This includes a different reason for two `unknown` verdicts. When the path and reasons agree, a change to the recorded sources or assumptions gives `evidence_changed`. A newly delivered flow can give `recovered`. A new external handoff gives `changed` because the destination remains unverified. A removed flow gives `changed`. A previously delivered flow that now drops gives `broken`.

A sweep selects failure targets with `--device` and `--link`. The default `--unit logical` tests each link group. The option `--unit physical` tests individual port channel members, legs of a shared link and ordinary links. A cable with both member ports confirmed counts once. Selecting either port tests the same cable loss. A member without a proven partner remains a local failure target and the result identifies the missing endpoint. Selecting a port channel by name includes its active local members for physical sweeps. The option `--unit both` includes both selections.

The default depth is 1. Use `--depth 2` for every distinct pair of selected targets. Add `--preview` to count the scenarios without building them. A sweep that exceeds `--members` is refused in full. The CLI allows 64 scenarios by default and up to 1,024. HTTP and HTTP MCP allow 16 by default and up to 32. The JSON request fields are `unit`, `depth`, `preview` and `members`. A multi-failure result lists every applied layer in `layers`.

A query difference, blast radius or sweep member lists missing evidence in `incomplete`. Path comparisons use at most 1,024 forward paths and 1,024 reply paths across all replies. The blast radius compares packet results from both full summaries. Its `limit` controls how many rows appear after counting. For example, a report limited to 10 rows can still count 25 changes. When `incomplete` includes forwarding causes, the cause count is unavailable.

The impact report lists `forwarding` changes for distinct suite queries by their first assertion, even if a check still passes. A null `changes` value means the comparison exceeded its limit. The number of changes is then unknown. Each sweep member lists its `forwarding` changes separately from the result counts. The same link failure can reroute one flow and change the verdict for another.

A sweep member reports `changed` for a proven difference, `same` for a complete match and `unknown` when the evidence cannot establish either result. A member that fails to build reports `refused`.

The `stateful-symmetry` claim checks that each reply reaches the sender through the same stateful devices. A reply that exits the twin leaves the return unverified. A reply that reaches a different known endpoint refutes the claim.

A delivered TCP reset requires no automatic reply. Both `stateful-symmetry` and `no-unknown` treat that absence as expected. For a mix of SYN and reset requests the engine checks the SYN-ACK reply. An explicit `reply_tcp_flags` value asks for a hypothetical response even to a reset. If a required reply could not be calculated, both claims retain the uncertainty in suite and impact results.

## HSRP and VRRP changes

A snapshot uses the collected gateway state. In a scenario, rsim calculates the active router for each affected IPv4 group on its own Layer 2 network. Two sites can use the same virtual address, protocol, group number and VLAN. A priority change at one site leaves the other site's gateway unchanged when the networks are separate.

Peers can share a network through switches, port channels, VLAN translation, Q-in-Q or VXLAN. A Q-in-Q service keeps each customer VLAN separate. A VXLAN path needs an operational Layer 2 VNI and evidence that each end can send broadcast traffic to the other. A learned unicast MAC alone cannot establish this.

A failure that splits a network can leave an active router on each side. Removing the failure restores the base topology. Joining two networks with separate elections leaves the winner unknown.

A missing LLDP or CDP record alone cannot establish a split. The collected HSRP active and standby addresses or the master address on a VRRP backup can identify the peers. When two sites reuse the same router addresses, rsim also checks whether each router learned the other router’s physical MAC in the correct VLAN. These observations can establish election membership without supplying a missing cable or packet path.

If the election remains unknown, check the group state, ARP and MAC tables, allowed VLANs, channel members and spanning tree state on the affected path. For VXLAN, check the VNI, NVE peers and replication list. A collected peer address alone cannot establish which links still forward after a topology change.

## Spanning tree changes

A snapshot uses the collected port states. A scenario can calculate the stable tree after a link or device failure, a new link or a configuration edit. For example, when a switch loses its uplink, a blocked alternate can start forwarding. Another port that previously forwarded can block.

The calculation supports STP and RSTP with the same links across the member VLANs, and PVST+ and Rapid PVST+ per VLAN. Each instance needs one protocol, point-to-point or dual-homed vPC bundle links, the bridge and port IDs, path costs and active VLAN membership. The calculated base must match the observed root and port roles. The IOS-XE and NX-OS readers use the running configuration and the text output of `show spanning-tree`. A UniFi port state alone cannot establish the tree.

rsim reads collected MST port states and VLAN assignments. If a change requires a new MST tree, affected paths return `Unknown` even within a single region. For example, pruning one VLAN from a trunk cannot establish a separate tree for that VLAN within a shared MST instance.

A VLAN number shared by two disconnected networks does not join them. Adding a link between access ports includes their VLANs. Losing an unlinked access port leaves the other ports unchanged.

The same port decision applies to incoming frames, known destinations and flood copies. A trace of a calculated decision gives the root, path cost, port role and election evidence. If the evidence leaves a port in doubt, traffic that depends on that port gives `Unknown`. This includes mixed protocols, non-vPC shared segments and half-duplex ports.

Switches flush learned MAC entries on surviving bridge links in the affected VLANs. A verified cut also clears entries on the failed bridge link. A lookup that misses floods to the eligible ports. A host keeps its attachment while its access port stays up and unlinked. A remaining entry on a failed port gives `Unknown` when it has no egress. The calculation does not predict recovery time or which MAC addresses the switches learn after the change.

## Uncertain results

A scenario gives `Unknown` where the collected state of the base does not prove the result. These reasons occur only in a scenario.

| Reason | Condition |
|---|---|
| `route table guard mismatch` | The computed route of the base differs from the collected route, and a layer can change the route |
| `routing not recomputed` | A learned route of a table that rsim does not compute, such as a route of a UniFi, VeloCloud or Equinix device |
| `spanning tree state not known after link down` | A surviving bridge-facing port whose forwarding state is uncertain after a link fails in its spanning tree instance |
| `spanning tree state not known after topology change` | A bridge-facing port in a VLAN of a `link-add` layer or of a config edit with the domain `L2Topology` |
| `port channel state not known after a member link down` | A port channel whose member state after a layer cannot be established |
| `session filters not decided` | A config edit changes a filter on the path of a BGP session or an OSPFv2 or OSPFv3 adjacency, and the packets of the session do not have one result |

A next hop on a link of a `link-add` layer with no collected ARP row resolves through a synthesized neighbour, and the trace step has the assumption.

## Limits

- rsim refuses `fail-site` and `ha-active`. [Imported sites](/RSIM/rsim/collection/#infrahub) group devices in Inventory. They do not define failure targets. Select the affected devices or links explicitly.
- `link-override` sets only the MTU, and `link-add` takes no attributes.
- `fail-selector devices` takes a list of device names. `fail-selector links` takes two device names and selects the links between them. Neither form accepts a name pattern. Use `session-down` to fail a specific session.
- A sweep tests link failures against a packet set. It cannot run claims or suites. The `--device` option selects the device's links. Use `device-down` to simulate loss of the device itself.
- The CLI can build a named scenario on an older snapshot in the [retained history](/RSIM/rsim/snapshot-management/#snapshot-retention). Select it with `--base` on `rsim scenario create` or `rsim scenario rebase`. The API and MCP can use only the current or previous snapshot held by the server. An older base returns `snapshot_replaced`.
