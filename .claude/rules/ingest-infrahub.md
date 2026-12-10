---
paths:
  - "crates/rsim-ingest/src/infrahub/**"
  - "crates/rsim-ingest/tests/integration/infrahub.rs"
---

# `rsim-ingest`, Infrahub

The Infrahub module is in `infrahub/`. A branch of an Infrahub instance is one store device with the sections of `infrahub::SECTIONS`: `meta`, `locations`, `devices`, `patch_panels` and `cables`. The module reads the fields of these sections and no kind name or attribute name of an Infrahub schema. A branch gives no device and no function of the twin. `estate::inputs` reads a device of the vendor `infrahub` as `Input::Infrahub`, and the estate gives the `CableLink`s of `infrahub::cables` to the cable guard of the link join (`.claude/rules/ingest.md`).

`infrahub::read` (`read.rs`) reads the sections into a `Branch`: the locations with their role and parent, the devices, the patch panels with their front ports and rear ports, and the cables with their 2 endpoints. Each location, device, patch panel, port and cable keeps the span of its row. A warning of `meta.schema_warnings` gives the note `schema warning: <text>`. A section that is not in the snapshot, a section that is not a list and a record with no `id` give a note. The records of an `id` that 2 or more records of a section have, and the ports of an `id` that 2 or more ports of the patch panels have, are left out with a note. A cable with an endpoint count other than 2 is left out with a note. `Branch::sites` gives the site of each device: the location with the role `site` at or above its rack, else the site of its hosting device over at most `read::HOST_DEPTH` (8) devices, else the site at or above the location of its deployment.

`infrahub::match_devices` (`match_device.rs`) gives the device of the twin of each device of the branch other than a provider port and a device with the status `decommissioned` (`read::RETIRED`). A `TwinDevice` holds the facts of a device of the twin: its host name of `Summary::host_name`, its serial of `DeviceFacts::serial`, the management address of its manifest with each address of `Summary::local_addresses`, and its site of the inventory, which is `None` when the caller has none. The 4 rules run in order (`Rule::ALL`), each on the devices that no rule before it matched or refused:

| Rule | Match |
|---|---|
| `Serial` | The `serial` is the serial of the device of the twin, with case ignored. A serial of `facts::placeholder_serial` is no serial |
| `Address` | The `primary_address`, with or without a prefix length, is an address of the device of the twin |
| `SiteName` | The `shortname` of the site of the device is the site of the device of the twin, and the name is its host name or its device name |
| `Name` | The name is the host name or the device name of a device of the twin whose site, when both sites are known, is the site of the device |

A name is compared in lower case. It gives the devices with the same name, else the devices with the same name before the first dot when one of the 2 names has no domain. A device name that is an address has no short name. A device of the branch that a rule gives 2 or more devices of the twin, and 2 or more devices of the branch that a rule gives the same device of the twin, have no match and give a note, and no later rule matches them.

`infrahub::trace` (`trace.rs`) walks each path from each endpoint with the role `interface`: a cable, then for each patch panel the port of the cable, its paired port and the cable of the paired port, to an endpoint with the role `interface`. The paired port of a front port is its rear port, and the paired port of a rear port is its 1 front port. A `TracedCable` holds the 2 ends, the `id` and the span of each cable, and the label of each port of a patch panel, and `TracedCable::hops` is its number of patch panels. A path to an endpoint with the role `console`, and a path with an end on a device with the status `decommissioned`, are left out with no note. An endpoint with 2 or more cables gives 1 note, and each path through it is left out. Each other path gives a note and no `TracedCable`: an endpoint with the role `unknown`, a rear port with 2 or more front ports, a port with no paired port, a port with no cable, a port that no patch panel has, a device that the section `devices` does not have, a path that comes back to one of its endpoints, and a path with more than `trace::MAX_HOPS` (16) patch panels.

`infrahub::provider_ports` gives the Fabric port of each provider port (`is_provider_port`) from its `external_id`: the Fabric port of `Summary::fabric_ports` whose port ends with it after the last `/`, with case ignored, else the Fabric port with that name. A provider port with no `external_id`, an `external_id` of no Fabric port or of 2 or more Fabric ports, and 2 or more provider ports of one Fabric port give a note and no Fabric port.

`infrahub::fold` gives the `CableLink`s of the paths. An end on a provider port is its Fabric port. Each other end is the port of the matched device with the name of `Names::resolve`, or the port channel of that port in `Summary::channel`. A path with an end on a device with no match goes to `Folded::outside`, and a path with both ends on 1 device gives a note. The paths between 2 ports give 1 link: 1 path between 2 ports that are no port channels, or the paths of the member ports of 2 port channels. The paths from the member ports of 1 port channel to the member port channels of 1 vPC on 2 switches (`VpcSummary::ok`, the same `domain` and the same vPC id of `VpcSummary::members`) give 1 link with 2 far ports. A port channel whose paths end at another set of ports gives the note `<device> <port channel>: miswired port channel, ...` and no link, and a port that is no port channel with 2 or more paths gives a note and no link. The fold does not read the peer link of a vPC pair. `CableLink::spans` holds the span of each cable of each path. An operator binding (`Summary::bindings`) of a Fabric port of a link that names the far port of the link adds its span, and a binding that names another port gives a note and leaves the link out.

`infrahub::cables` runs the trace, the match, the provider ports and the fold on a `Branch`, and gives the links, the paths outside the twin, the matches and the notes of the 5 steps (`Cables`).

`infrahub::MASK` (`mask.rs`) is the mask of an Infrahub section for `mask::section_lines`: the common rule of `mask.rs`, and each key that is not a key of the 5 sections (`infrahub::mask::KEPT`) is masked with each key and value below it.

## Commands

| Task | Command |
|---|---|
| Infrahub ingestion tests | `cargo test -p rsim-ingest --test integration infrahub::` |
| Infrahub mask tests | `cargo test -p rsim-ingest --lib infrahub` |
