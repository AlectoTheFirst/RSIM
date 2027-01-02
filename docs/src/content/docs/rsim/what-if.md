---
title: What-if scenarios
description: Scenario layers and edits, scenario files, guardrail suites, impact reports, blast radius and sweeps in rsim.
---

A scenario tests a change against a snapshot. rsim builds a separate twin in memory and recalculates the affected routes. The original snapshot stays unchanged.

## Test a link failure

Run the [first query](/RSIM/rsim/first-query/#on-the-command-line) to establish the normal path and reply. Repeat it with the same packet fields and add `--down` to disable one WAN link for this run.

```sh
rsim path "store:$data" \
  --source.ip 10.22.110.21 --source.port 40000 \
  --destination.ip 10.11.10.11 --destination.port 443 \
  --network.transport tcp \
  --down fra-wan2:TenGigE0/0/0/0
```

On the bundled network the request still reaches the web server and the reply reaches Paris. The surviving WAN connection crosses `par-wan1` and `fra-wan1`. Compare the devices on both the forward and return paths. Delivery alone cannot show whether traffic moved to a different link.

## Scenario kinds

| Task | Kind | Where to use it |
|---|---|---|
| Test one or more failed links for a single request | Unnamed scenario | CLI `--down`, MCP `down` or the REST query parameter `down` |
| Try edits privately before sharing them | Draft | What-If in the browser or `/v1/drafts` |
| Save revisions and share changes | Named scenario | What-If, `rsim scenario`, [MCP tools](/RSIM/rsim/mcp/#tools) or the [REST API](/RSIM/rsim/rest-api/#scenarios-drafts-and-suites) |

Drafts and named scenarios group edits into layers. Each layer holds 1 to 256 edits and can be enabled or disabled. The twin ID `<snapshot>~<scenario>~<hash>` selects the resulting state for queries, tables, claims and comparisons.

Use a draft to try edits privately. Each user can have eight drafts. A database draft expires 24 hours after its last individual read or write. Listing drafts leaves the deadline unchanged. If the API drops the base snapshot, open What-If and select Rebase to apply the layers to the newest built snapshot. Review the result before promotion. Promotion creates a shared named scenario and requires `rsim.whatif.write` when sign-in is enabled.

Scenarios synchronized from a [GitHub source](/RSIM/rsim/rest-api/#github-sources) are read-only in rsim. Edit them in the repository and sync the source.

### Save a scenario

To keep the WAN failure for another run, create a named scenario in a folder outside the store. Start with a new folder for this example.

```sh
scenarios="$(mktemp -d)"
rsim scenario create wan-maintenance --store "$data" --scenarios "$scenarios"
rsim scenario add-layer wan-maintenance --store "$data" --scenarios "$scenarios" \
  --title "WAN link down" --edit "link-down fra-wan2:TenGigE0/0/0/0"
rsim path "store:$data" \
  --source.ip 10.22.110.21 --source.port 40000 \
  --destination.ip 10.11.10.11 --destination.port 443 \
  --network.transport tcp \
  --scenario wan-maintenance --scenarios "$scenarios"
```

`rsim scenario create` creates revision `r1`. Adding the layer creates `r2`. The last command runs the original connection on the saved scenario. Use either a named scenario or `--down` for a query.

## Edit kinds

[Feature support by platform](/RSIM/rsim/feature-support/#what-if) lists the edits available for each device platform.

An edit is a JSON object with the field `kind`. The kinds `state`, `semantic` and `macro` take the field `text`. `rsim scenario add-layer --edit` accepts the text alone or the JSON object.

### State

| Text | Result |
|---|---|
| `link-down <device>:<interface>` | The interface and the far end of each of its links are down |
| `device-down <device>` | Each interface of the device and the far end of each of its links are down |
| `link-add <device>:<interface> <device>:<interface>` | Connects two unlinked ports |
| `link-override <device>:<interface> mtu <68 to 65535>` | Sets the MTU at both ends of each link on the interface |
| `session-down bgp <device> <vrf> <neighbor>` | The BGP session is down at both ends |
| `session-up bgp <device> <vrf> <neighbor>` | A BGP session that is shut down comes up |
| `session-down ospf <device>:<interface>` | The interface and the far end of its link are passive |
| `session-up ospf <device>:<interface>` | A passive OSPF interface forms its adjacency |
| `external-route inject <device> <vrf> <neighbor> <prefix>` | Adds a route from a BGP neighbour outside the twin |
| `external-route modify <device> <vrf> <neighbor> <prefix>` | Changes the attributes of the route from that neighbour |
| `external-route withdraw <device> <vrf> <neighbor> <prefix>` | Removes the neighbour’s route to that prefix |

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
| `patch-stanza` | `device`, `section`, `path`, `op`, `text` | Applies `set`, `delete`, `insert-before` or `insert-after` to the stanza identified by `path`. |
| `add-device` | `device`, `vendor`, `text` | Creates a device with the configuration in `text` and no collected state. Set `vendor` to `vyos`, `nxos`, `iosxr` or `iosxe`. |

When rsim saves a configuration edit, it returns a preview of the added, changed, removed and unhandled stanzas. The preview identifies the affected areas as `ForwardingOnly`, `Filter`, `L2Topology`, `Igp`, `Bgp` or `LinkAttributes`.

Changing a VyOS JSON object to an array changes the stanza even when both are empty. If later edits restore the original configuration tree, the trace uses its snapshot source lines.

## Revisions

Changing the layers or base snapshot creates a new revision. Previous revisions remain available.

| Operation | Result |
|---|---|
| Create | Start at `r1` with no layers. Choose a base snapshot or use the newest one. |
| Add layer | Append a layer to the latest revision. |
| Edit or delete a layer | Send its current ETag. A mismatch returns `twin_changed`. |
| Rebase | Apply the layers to a new snapshot. Supply `base_hashes` for each `replace-section` edit. |
| Revert | Restore the base and layers of an earlier revision. Use `base` to remove all layers. |
| Clone | Copy the selected revision’s base and layers into `r1` of a new scenario. |

rsim builds the new twin before saving the revision. If the build rejects an edit, the scenario stays unchanged. The `layer_conflict` error identifies layer `n` or, for a layer with several edits, edit `k` as `n.k`.

## Scenario files

Each named scenario starts in `<name>.json`. Once the compact JSON exceeds 4 KiB on a revision edit, rsim moves the history into `.<name>.history`. The JSON file then identifies the current revision and the committed portion of the history. Further edits add records for changed layers and reuse unchanged parts. Undo keeps the older revisions available.

Back up the entire scenario folder, including hidden files, while no one is editing. Copying the JSON file alone can leave a scenario without its history. Use the full scenario export to move a self-contained copy with all revisions. Exports omit retry keys. Use the portable export to share just the selected revision.

Names contain 1 to 63 lowercase letters, digits or hyphens. The form `d-` followed by 16 lowercase hexadecimal digits is reserved for drafts. An older shared scenario with that name keeps it. Use its returned twin ID, which includes `~shared.d-…~`, for queries and comparisons. Keep the folder outside the snapshot store. Scenario data can include configuration text. rsim creates the files with mode 0600 on Unix.

The full file includes `rsim_scenario` set to 1, the layers, revision history, optional description and suite names. A portable file contains the layers of one revision and omits the base snapshot and revision history. The REST API and What-If view use this portable format for imports and exports. GitHub sources read the same format.

An import checks every layer, including disabled layers and layers from older revisions. An invalid edit or a layer outside the range of 1 to 256 edits rejects the whole file.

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

A guardrail suite checks a set of requirements. Each assertion names a claim, its scope and the expected result. The example checks the path MTU, the BGP peers on two devices and guest isolation.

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

An assertion first compares the claim with its expected result. A match passes, an unexpected `unknown` makes the assertion unknown and any other mismatch fails.

Use the exact identifiers from the devices table in `devices`. Each distinct name must resolve in each twin. A missing device gives one `not_in_twin` row. A shared alias gives `ambiguous_device`. Both block approval even with `expect` set to `unknown`. Check the inventory of the affected snapshot. An absent device gives no evidence about its peer state. An Idle peer on another device still refutes `bgp-peers-up`. The claim excludes neighbours with shutdown and returns `unknown` when no peers remain.

An expected `unknown` can pass when the available evidence leaves a network decision open. A resource limit, an unfinished path comparison, an internal routing error or a required reply that did not run blocks approval even if the same calculation stopped on the baseline. The claim keeps completed outcomes and lists the affected request or reply, terminal, reason and available source spans in `validation`.

A long list of paths can share a terminal edge. The `no-unknown` assertion checks each terminal and summary even when listing all paths would exceed the evidence budget. A single counterexample still refutes a universal claim. A symmetry check also needs the devices on each path and the reply to its sender. Disabling replies leaves that comparison incomplete.

For a query, the suite also checks the configured IPv4 interface filters against the collected actions on the packets in each direction. An `acl_conflict` fails the assertion even when the expected claim result matches. An `acl_unverified` blocks a pass until a capture resolves the filter. A difference that leaves the actions unchanged does not block the assertion.

For example, a request can reach its destination while the return filter disagrees. The `reachable` result and its counts still describe forward delivery. The claim lists the return check in `validation`. The suite includes that check in the assertion evidence and fails the gate. Use `stateful-symmetry` to check the return path itself.

A suite fails if any assertion fails. If none fail and at least one assertion is unknown, the result is unknown. Otherwise the suite passes.

A `reachable` claim needs delivery on every path. An exit at a known boundary leaves delivery outside the estate unverified. It refutes `isolated`, which requires every path to drop.

The `stateful-symmetry` claim checks that each reply reaches the sender through the same stateful devices. A reply that exits the twin leaves the return unverified. A reply that reaches a different known endpoint refutes the claim.

When a path listing could exceed 4,096 branches, the claim reports abbreviated evidence. An unknown terminal on any forward or reply path refutes `no-unknown`, even if another flood copy delivers the packet. A dropped reply or a return to a different known endpoint still refutes `stateful-symmetry`. A complete terminal and summary check can confirm `no-unknown`. When every delivered terminal explicitly records that a TCP reset requires no response, `stateful-symmetry` reports `no reply expected` even if the listing is abbreviated. Other returns that still require an unperformed path comparison leave symmetry unresolved.

A delivered TCP reset requires no automatic reply. Both `stateful-symmetry` and `no-unknown` treat that absence as expected. For a mix of SYN and reset requests the engine checks the SYN-ACK reply. An explicit `reply_tcp_flags` value asks for a hypothetical response even to a reset. If a required reply could not be calculated, both claims retain the uncertainty in suite and impact results.

### Recheck a saved approval

Keep the original response with its engine version, snapshot ID, scenario revision and suite. Run the same suite again on those pinned inputs and save the comparison separately. Check the device list on each twin first. If a candidate lost a router, restore the intended inventory or review the change of scope before requesting approval again.

Check earlier positive answers that relied on a first TCP reply, a WireGuard endpoint, a guest reached via a BGP host route or a shared return denial. Inspect the original packet and its reply together. A reply with a known address mismatch fails the return check even if a port is unreadable. If verification reaches its node limit, `return_budget` identifies the unfinished check. An expected `unknown` cannot approve it.

If a client hides the affected device, an unavailable count or an incomplete check, use a client that displays those details before approving the change. Keep the saved result for audit. If a required historical section is unavailable, collect a new snapshot for a new assessment.

## Impact report

The impact report compares a scenario with its base snapshot. Check the confirmed changes first, then inspect the evidence needed to resolve uncertain results.

| Group | Contents |
|---|---|
| `confirmed` | Known changes to routes, peer state, convergence, assertion results, stateful symmetry or resolved coverage gaps |
| `uncertain` | Affected items grouped by cause and reason, with the evidence needed to resolve each group |
| `unchanged` | Compared items, devices with no differences and VRFs whose forwarding tables stayed the same on changed devices |

When a path disappears from the unhandled stanzas of a device with coverage in both models, `confirmed.resolved_unhandled` shows the previous stanza and line counts. This can happen when an edit removes a stanza or makes it readable. A removed device or missing coverage cannot confirm a resolution. A change to the recorded lines alone marks the device as changed and leaves equal forwarding tables in `unchanged.vrfs`.

The cause `W0` means a route depends on a protocol that the scenario cannot recompute. For example, increasing the distance of a static route can make a collected RIP backup competitive. Check the scenario layers and the route lookup in the trace for the changed setting and the backup row.

When a routing calculation repeats a verified sequence of states, the affected routes report `routing_cycle`. The impact report groups these routes under `convergence`. A cycle across protocols can leave a session uncertain even when the BGP calculation alone settles.

The cause `routing_budget` means the routing calculation reached a work or storage limit. Narrow the scope before running the comparison again. For `routing_internal`, preserve the snapshot ID, the affected group and the error detail for investigation. Neither result establishes a routing cycle.

The cause `S4` identifies uncertain spanning tree state. If a link loss and a topology edit both leave ports uncertain, the report lists two `S4` entries. The link loss comes first. Each entry groups the ports, assertions and flows that share its reason.

Each route list has a maximum of 1,000 rows by default and of 100,000 rows with `limit`. The field `routes_total` holds the count.

An impact report with assertions includes `candidate` and `regression`. The candidate result includes unchanged failures. The regression gate returns 1 for a new failure on a passing baseline or a conflicting ACL action on any candidate query. An existing conflict also blocks approval. Otherwise the gate returns 3 for an unfinished calculation, an unverified ACL check, an unknown candidate result or a failure on an unknown baseline. It returns 0 for the other cases.

An assertion's `validation` lists candidate checks that block approval, including persistent checks with no changed evidence in `rows`. The optional `acl_validation` at report level compares snapshot checks on both sides, even without a suite. Only checks on the actual suite queries affect the gate.

The impact report lists `forwarding` changes for distinct suite queries by their first assertion, even if a check still passes. A null `changes` value means the comparison exceeded its limit. The number of changes is then unknown. Each sweep member lists its `forwarding` changes separately from the result counts. The same link failure can reroute one flow and change the verdict for another.

## Blast radius and sweep

Use a blast radius report to find traffic affected by one scenario. Use a sweep to test a series of failures against the same packet set.

Both reports and guardrail queries use [connection defaults](/RSIM/rsim/cli/#connection-defaults). The same constraints apply to the base and the scenario. To vary unspecified fields, select All packet combinations under Packet assumptions in the browser, pass `--unstated all` on the command line or use `"unstated": "all"` in JSON. A path query still defaults to an unfragmented packet. A set query can include all three fragment states.

### Read a blast radius report

The blast radius compares the same packet set before and after the scenario. The report omits changes to MTU or packet markings alone.

In the browser, Summary counts causes, Results counts changed results and Raw paths counts paths. If a switch floods a frame to multiple ports, several paths can end at unused ports for the same reason. Summary groups those copies under one cause.

The filter searches the listed rows. It leaves the totals and the exported JSON unchanged. Choose Clear filter to show the listed rows again. If the row limit is zero, increase it and run the report again to see the details.

Symmetry applies when either twin delivers the request. The comparison pairs each failed reply with at most one earlier failure for the same packets, delivery and path. When a rule starts blocking another destination, the additional failure counts even if the denial message is unchanged. Moving a rule to another line alone leaves that count unchanged. For example, a new permit can change the state from `not delivered` to `unknown` when the reply exits the twin. An unperformed return check also lists the affected side in `symmetry.incomplete`.

| Change | Meaning |
|---|---|
| `rerouted` | The forwarding path changed and the verdict kind stayed the same. |
| `reason_changed` | The path stayed the same but the reason changed, including a change between two unknown results. |
| `evidence_changed` | Only the recorded sources or assumptions changed. |
| `recovered` | A flow now has proven delivery. |
| `broken` | A previously delivered flow now drops. |
| `changed` | A flow was removed or gained an external handoff with delivery beyond it unverified. |

### Choose sweep targets

A sweep selects failure targets with `--device` and `--link`. The default `--unit logical` tests each link group. The option `--unit physical` tests individual port channel members, legs of a shared link and ordinary links. A cable with both member ports confirmed counts once. Selecting either port tests the same cable loss. A member without a proven partner remains a local failure target and the result identifies the missing endpoint. Selecting a port channel by name includes its active local members for physical sweeps. The option `--unit both` includes both selections.

If a device or interface name contains a colon, quote that component inside the selector. For example, `--link '"edge:blue":"xe:0,1"'` selects the named port. A selector that could identify more than one port needs an explicit pair of names.

The default depth is 1. Use `--depth 2` for every distinct pair of selected targets. Add `--preview` to count the scenarios without building them. A sweep that exceeds `--members` is refused in full. The CLI allows 64 scenarios by default and up to 1,024. HTTP and HTTP MCP allow 16 by default and up to 32. The JSON request fields are `unit`, `depth`, `preview` and `members`. A multi-failure result lists every applied layer in `layers`.

A query difference, blast radius or sweep member lists missing evidence in `incomplete`. Path comparisons use at most 1,024 forward paths and 1,024 reply paths across all replies. The blast radius compares packet results from both full summaries. Its `limit` controls how many rows appear after counting. For example, a report limited to 10 rows can still count 25 changes.

In JSON v2, check `incomplete` before reading `causes_total`. When the list contains `forwarding causes`, the cause count is unavailable even though the field contains zero. The report retains completed changes. A cut in the path list alone leaves the cause count available. Cause comparison allows up to 4,096 forward branches per twin and 1,048,576 pairs of logical flows after grouping. Narrow the packet set if the comparison reaches a limit.

A sweep member reports `changed` for a proven difference, `same` for a complete match and `unknown` when the evidence cannot establish either result. A refused layer reports `refused` with its cause. A store failure, internal error or contract violation stops the sweep.

A preview returns `combinations` and runs no comparisons. After execution, `completion.requested` equals `completed` plus `incomplete`. The latter includes `refused` members and any comparison with missing work, even if it already proves a change. A completed comparison can still give an uncertain network result. The CLI prints all member results and exits with status 3 if any member is incomplete.

For a saved scenario or private draft, blast radius and sweep return `scenario_view` with the name, revision, origin, total layer count and disabled layer numbers starting at one. Blast radius includes `against_view` when the comparison target is also a saved scenario or draft. Disabling every layer lets the comparison use the original snapshot. Edits to disabled layers can leave the twin ID unchanged. A request by twin ID uses the latest matching revision at the time the server resolves it.

## Routing after a change

An OSPF route can keep its next hops after a cost increase on one router or a cut to one or more point-to-point cables between the same two routers. Each failed port must have a unique peer. A link selector has the same effect as the explicit cuts and keeps its original label. For the collected intra-area route to survive, it must use none of the changed exits, its destination must be separate from every removed subnet, and the new calculation must select exactly the collected next hops. The trace keeps any original difference in next hops or metric and the sources for both paths. Restoring the original costs restores the collected route.

A link failure can split a VLAN while both switched virtual interfaces (SVIs) or routed ports stay up. For routed ports, rsim uses the switch port and VLAN at each end of the link. OSPF forms adjacencies only within each connected part of the VLAN. For BGP peers, rsim checks the spanning tree in both directions. If either peer must use a connected route across the split, both ends of the session go down. A surviving bridge path keeps the peers connected. Missing evidence about the bridge path makes the session state uncertain. Routes through another interface keep their usual routing checks.

Taking down an iBGP session can leave one possible route through a directly connected eBGP peer. When that peer originates the same observed connected or discard route before and after the withdrawal, rsim checks for competing sources and compares the surviving route to the collected next hop and attributes. An original route disagreement stays visible in the trace.

A BGP listen range accepts observed peers in its VRF. Each dynamic peer needs one matching range, resolved group settings, a known source address and a configured remote AS or `internal`. An explicit neighbour takes precedence. A link failure affects the session through its transport path. A session summary alone can leave a route uncertain when the calculation needs path attributes from the peer tables.

For directly connected VyOS eBGP peers, rsim can verify local equal-cost forwarding even when accepted routes omit communities or local preference. Each path must be valid and marked as multipath, with exactly one best path. The peers must match the complete set of installed gateways and fit within the configured path limit. A policy that needs a missing attribute still returns unknown.

A change in administrative distance can change which route wins even when the next hop stays the same. For example, a recursive static route can resolve to a discard. If its distance rises from 1 to 250, a collected RIP backup at 120 could win. Because rsim cannot recompute that RIP route, the affected prefix becomes `Unknown`. A static route that still wins at 100 keeps its discard decision.

The route guard skips IPv6 link-local prefixes. A scenario keeps an unchanged connected link-local route while its outgoing interface stays up. On VyOS, rsim can also use a collected kernel IPv6 default with a single link-local gateway on a PPPoE interface when no computed route competes for that prefix. Loss of the underlying link invalidates that path.

## HSRP and VRRP changes

A snapshot uses the collected gateway state. In a scenario, rsim calculates the active router for each affected IPv4 group on its own Layer 2 network. Two sites can use the same virtual address, protocol, group number and VLAN. A priority change at one site leaves the other site's gateway unchanged when the networks are separate.

Peers can share a network through switches, port channels, VLAN translation, Q-in-Q or VXLAN. A Q-in-Q service keeps each customer VLAN separate. A VXLAN path needs an operational Layer 2 VNI and evidence that each end can send broadcast traffic to the other. A learned unicast MAC alone cannot establish this.

A failure that splits a network can leave an active router on each side. Removing the failure restores the base topology. Joining two networks with separate elections leaves the winner unknown.

A missing LLDP or CDP record alone cannot establish a split. The collected HSRP active and standby addresses or the master address on a VRRP backup can identify the peers. When two sites reuse the same router addresses, rsim also checks whether each router learned the other router’s physical MAC in the correct VLAN. These observations can establish election membership without supplying a missing cable or packet path.

If the election remains unknown, check the group state, ARP and MAC tables, allowed VLANs, channel members and spanning tree state on the affected path. For VXLAN, check the VNI, NVE peers and replication list. A collected peer address alone cannot establish which links still forward after a topology change.

## Spanning tree changes

A snapshot uses the collected port states. A scenario can calculate the stable tree after a link or device failure, a new link or a configuration edit. For example, when a switch loses its uplink, a blocked alternate can start forwarding. Another port that previously forwarded can block.

The calculation supports STP and RSTP with the same links across the member VLANs, and PVST+ and Rapid PVST+ per VLAN. Each instance needs one protocol, point-to-point or dual-homed vPC bundle links, the bridge and port IDs, path costs and active VLAN membership. The calculated base must match the observed root and port roles. The IOS-XE and NX-OS readers use the running configuration and the text output of `show spanning-tree`. A UniFi port state alone cannot establish the tree.

A new trunk to the root bridge can lack a path cost or port ID. When the access switch cannot change the other switches’ root paths, rsim keeps the port decisions it can prove. A flood can then include both a known forwarding copy and an `Unknown` copy on a disputed port. With only one surviving uplink to the root, the access switch can use it even if the exact cost is missing.

rsim reads collected MST port states and VLAN assignments. If a change requires a new MST tree, affected paths return `Unknown` even within a single region. For example, pruning one VLAN from a trunk cannot establish a separate tree for that VLAN within a shared MST instance.

A VLAN number shared by two disconnected networks does not join them. Adding a link between access ports includes their VLANs. Losing an unlinked access port leaves the other ports unchanged.

The same port decision applies to incoming frames, known destinations and flood copies. A trace of a calculated decision gives the root, path cost, port role and election evidence. If the evidence leaves a port in doubt, traffic that depends on that port gives `Unknown`. This includes mixed protocols, non-vPC shared segments and half-duplex ports.

A port channel can lose a member and keep forwarding. If the remaining members prove the same spanning tree cost, rsim keeps the observed port roles. If the cost can change, rsim recalculates the tree. When only the channel cost changes and all logical links and port roles stay the same, the switches keep their learned MAC entries. See [Cisco’s description of RSTP topology changes](https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/24062-146.html).

After a topology change, rsim flushes learned MAC entries on surviving bridge links in the affected VLANs. A verified cut also clears entries on the failed bridge link. A lookup that misses floods to the eligible ports. A host keeps its attachment while its access port stays up and unlinked. A remaining entry on a failed port gives `Unknown` when it has no egress. The calculation does not predict recovery time or which MAC addresses the switches learn after the change.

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

If a new link lacks an ARP entry for the next hop, rsim creates a neighbour for the simulation. The trace step records this assumption.

## Limits

- rsim refuses `fail-site` and `ha-active`. [Imported sites](/RSIM/rsim/collection/#infrahub) group devices in Inventory. They do not define failure targets. Select the affected devices or links explicitly.
- `link-override` sets only the MTU, and `link-add` takes no attributes.
- `fail-selector devices` takes a list of device names. `fail-selector links` takes two device names and selects the links between them. Neither form accepts a name pattern. Use `session-down` to fail a specific session.
- A sweep tests link failures against a packet set. It cannot run claims or suites. The `--device` option selects the device's links. Use `device-down` to simulate loss of the device itself.
- The CLI can build a named scenario on an older snapshot in the [retained history](/RSIM/rsim/snapshot-management/#snapshot-retention). Select it with `--base` on `rsim scenario create` or `rsim scenario rebase`. The API and MCP can use only the current or previous snapshot held by the server. An older base returns `snapshot_replaced`.
