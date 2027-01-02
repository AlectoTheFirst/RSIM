# IOS-XR

Follow the [ingestion rules](../components/ingestion.md) when changing the [IOS-XR reader](../../../crates/rsim-ingest/src/iosxr/mod.rs). Check the section names and commands against the [collector](../../../crates/rsim-collect/src/iosxr.rs).

## Running configuration

Update the [classification table](../../../crates/rsim-ingest/src/iosxr/table.rs) and the [configuration reader](../../../crates/rsim-ingest/src/iosxr/config.rs) together. Keep banner text under its `banner` stanza, even when a line looks like a command. Classify `end-policy` and `end-set` with the object they close. Check routing coverage with and without collected routes in each VRF. Use the [IOS-XR mask](../../../crates/rsim-ingest/src/iosxr/mask.rs) for reported lines.

Keep interface abbreviations, state words, ACL options and gate scopes in the [profile](../../../crates/rsim-ingest/src/iosxr/profile.rs). An empty control plane has no local restriction. Keep residual control-plane children and LPTS local. A transit packet bypasses both.

The [lowerer](../../../crates/rsim-ingest/src/iosxr/lower.rs) shares [ACL and QoS functions](../../../crates/rsim-ingest/src/nxos/lower.rs) with NX-OS. Keep an unreadable numbered `permit` or `deny` at its sequence position. An IPv4 destination `net-group` composed entirely of [host entries](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5xx/ipaddress/65x/b-ip-addresses-cg-65x-ncs540/b-ip-addresses-cg-65x-ncs540_chapter_00.pdf#page=27) resolves against those hosts. If membership is unread, an immediately following unconditional rule with the same action still decides admission. Test a later, wider permit and an earlier match. An unsupported action such as `nexthop1` affects only packets that reach and match the entry. After explicit IPv6 ACL entries, permit ICMPv6 types 135 and 136 before the implicit deny.

## Management Plane Protection

Use the [NCS 5500 7.11.x MPP guide](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/security/711x/configuration/guide/b-system-security-cg-ncs5500-711x/implementing-management-plane-protection.html), especially inband step 6 and tables 2 and 3. Selecting any management interface enables the inband default deny for the protected management protocols. Use the interface of arrival even for a request addressed to a loopback. Peer permits form a union within their interface and service. An unread peer affects only the remaining possible sources. Check the [ASR 9000 restrictions](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/711x/system-security/configuration/guide/b-system-security-cg-asr9000-711x/implementing-management-plane-protection.html) for the inband interface all selector across VRFs.

The [reader](../../../crates/rsim-ingest/src/iosxr/management.rs) processes both spellings of the management Ethernet parity command in the guide. Parity is opt-in. Combine an explicit SSH permit with an HTTPS request on the same management interface to distinguish the two defaults. Check explicit ports against the [SSH server and NETCONF commands](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/security/b-system-security-cr-ncs5500/secure-shell-commands.html). The local ACL reports IP admission. Service activation and the survival of a pre-existing management session require separate evidence.

## Collected state and routing

The [state reader](../../../crates/rsim-ingest/src/iosxr/state.rs) uses traced TextFSM records. Preserve the original line ranges when removing timestamps or retrying individual LLDP records. Keep readable neighbours from a partial response. Distinguish a disabled LLDP service from an explicit empty table. Report differences between `show vrf all detail` and the configured VRFs in a note.

Check the [IOS-XR network stack commands](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/ip-addresses/b-ip-addresses-cr-ncs5500/b-ncs5500-ip-addresses-cli-reference_chapter_0110.html)
for each family on the receiving interface. Both an explicit IPv6 address
and the IPv6 enable command permit IPv6 processing. A remote route alone
cannot enable a family. Test a direct query and a tagged handoff, including
an IPv6-only interface with no IPv6 route table.

Read `rib` and [`rib_ipv6`](../../../crates/rsim-ingest/src/iosxr/ipv6.rs) independently. Routes before the first `VRF: <name>` belong to the default VRF. Check the [route comparison](../components/route-comparison.md) and the packet outcome for each case.

| Evidence | Expected result |
|---|---|
| A VRF header with no routes | The guard compares an empty table for that family. A lookup with no matching route drops. |
| A missing IPv4 table | IPv4 lookups without other evidence return `Unknown` with `NotCollected`. The VRF can still have IPv6 guard rows and forward IPv6 packets. |
| A missing IPv6 table | An unknown `::/0` covers IPv6 transit in that VRF. An active interface can still own a global IPv6 address. IPv4 remains independent. |
| An empty IPv6 table | A complete empty response such as `% No matching routes found` proves absence. A timestamp or VRF heading alone leaves the table unresolved. |
| An unreadable route or continuation with a known prefix | Only that prefix becomes unknown. Preserve the route prefix across continuation lines. |
| An unreadable line without a prefix | Scope the uncertainty to the affected family and VRF. If the VRF is unknown, it can affect all VRFs of that family. |

Exclude `(!)` backup paths from forwarding and collected BGP selections. A static route can specify the interface before or after the next hop. Resolve its short name against the configuration. Use the [resolver](../../../crates/rsim-ingest/src/resolve.rs) for recursive paths. A collected path through a label-switched next hop in another VRF remains unknown. Preserve both forwarding and discard alternatives when both are selected.

On a collected router, treat a configured IP address on a physical interface as local when the interface is up or a matching non-backup local or connected route identifies that interface in the same VRF. Missing evidence gives `Unknown`. Check both families. Exclude link-local IPv6 addresses from local routes.

The line readers for `rib_ipv6` and `ipv6_neighbors` use formats that lack device confirmation. Skip incomplete neighbour rows. A malformed neighbour section leaves IPv6 next hops unresolved.

## Routing protocols

For [OSPFv2 and OSPFv3](../../../crates/rsim-ingest/src/iosxr/ospf_config.rs), resolve interface settings from the interface, then the area, then the process. Keep router IDs, areas and redistribution local to each VRF.

Check [BGP neighbour settings](../../../crates/rsim-ingest/src/iosxr/bgp.rs) and [BGP process and policy lowering](../../../crates/rsim-ingest/src/iosxr/bgp_config.rs) together.

- Keep a process with a missing router ID. Scope `maximum-paths` by family and `nexthop resolution allow-default` by VRF. Apply `ibgp policy out enforce-modifications` to every process.
- Resolve each family from the neighbour, then its nested `af-group` settings. Repeat that order for each inherited `neighbor-group`. Follow nested session groups separately. Preserve explicit inheritance overrides and report cycles as gaps.
- Send standard and extended communities to iBGP and confederation peers. For eBGP peers, check `send-community-ebgp` and `send-extended-community-ebgp` separately.
- Preserve route-policy statement order and boolean grouping. Keep unreadable conditions and statements unknown. Treat a parameterised policy as one unknown statement. Omit a prefix set with an unreadable element so matches remain unknown.
- Match each `ios-regex` community element against one community at a time. Non-exact `neighbor-is`, `originates-from` and `passes-through` ignore consecutive AS repeats.
- Use IPv4 unicast route targets. Different IPv6 targets create an IPv6 gap. Scope unreadable targets and unsupported imports or exports to the VRF and family. Include the default VRF for `export to default-vrf`. Treat `rd auto` as a gap in its VRF.

## Links and redundant gateways

Use `show bundle` to check member state. Keep a routed bundle with uncertain membership in the lowering even when it reports down. A link requires an eligible port with a MAC in `show interfaces`. Keep the VLAN on sub-interface ARP rows so the [link join](../../../crates/rsim-ingest/src/links.rs) can place the endpoint on the far switch. Check the sub-interface MAC against the configured MAC when both exist. Test a vPC link as a forwarding choice between the two switches.

At `handoff/<port>`, match double tags before single tags and untagged traffic last. Both tags of `second-dot1q` require TPID `0x8100`. Another TPID gives `Unknown`. A linked egress sets the source MAC and encapsulation. An unlinked egress keeps the tag. A shut `l2transport` sub-interface accepts no frames. Otherwise, return `Unknown` for frames in its VLAN or untagged scope. A default or unreadable encapsulation can affect both.

Match each IPv4 HSRP or VRRP group to one state row for its interface and group number. An active or master group makes its virtual addresses local. Missing or conflicting state, an address mismatch or an unhandled group line such as VRRP `accept-mode` leaves ownership unknown. The [VRRP template](../../../crates/rsim-textfsm/templates/cisco_xr_show_vrrp.textfsm) uses a command reference example without device confirmation. Reject the section on a family mismatch and keep IPv6 rows out of IPv4 elections.

Prefer the configured HSRP MAC. For `hsrp use-bia`, use the burned-in address observed on that interface. A current MAC alone cannot establish the BIA. Otherwise use the group version, then the family version, then the profile default of 1. Preserve the source of the version. HSRP versions 1 and 2 allow group numbers 0 to 255 and 0 to 4095 respectively. VRRP uses IDs 1 to 255.

VRRP state logging does not affect ownership. Match IPv6 VRRP link-local groups and their observed states separately. Their virtual MAC uses the IPv6 prefix from [RFC 9568 section 7.3](https://www.rfc-editor.org/rfc/rfc9568.html#section-7.3). An unknown virtual MAC for an active or uncertain group affects its encapsulation. Keep sibling VLANs independent when the tag is known. If the sub-interface also lacks a known encapsulation, the whole port returns `Unknown`. An unhandled line outside the interfaces of `router hsrp` or `router vrrp` affects every group of that protocol. Report a gateway only when the active groups agree on one virtual MAC and ownership is known.

## Tests

Use the [synthetic configuration and sections](../../../crates/rsim-ingest/tests/fixtures/iosxr/) for [coverage and masking](../../../crates/rsim-ingest/tests/integration/iosxr.rs), [routing and ACLs](../../../crates/rsim-ingest/tests/integration/iosxr_l3.rs), [links and gateway ownership](../../../crates/rsim-ingest/tests/integration/iosxr_links.rs) and [endpoint placement](../../../crates/rsim-ingest/tests/integration/iosxr_endpoints.rs).

Run the relevant checks from the workspace root. The [coverage example](../../../crates/rsim-ingest/examples/iosxr_coverage.rs) assumes collected route tables and masks secrets in reported paths.

```sh
cargo test --locked -p rsim-ingest --lib iosxr::
cargo test --locked -p rsim-ingest --test integration iosxr
cargo run --locked -p rsim-ingest --example iosxr_coverage < crates/rsim-ingest/tests/fixtures/iosxr/running-config.txt
```

For protocol changes, check [OSPF inheritance](../../../crates/rsim-ingest/tests/integration/iosxr_ospf_config.rs) with the [OSPF fixtures](../../../crates/rsim-ingest/tests/fixtures/ospf/iosxr/), [AS-path prepending](../../../crates/rsim-ingest/tests/integration/bgp_xr_prepend.rs) and [BGP forwarding](../../../crates/rsim-ingest/tests/integration/bgp_routing.rs) with the [BGP fixtures](../../../crates/rsim-ingest/tests/fixtures/bgp/). For command or template changes, check [collector replay](../../../crates/rsim-collect/tests/integration/iosxr.rs) and [TextFSM conformance](../../../crates/rsim-textfsm/tests/integration/conformance.rs).
