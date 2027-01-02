# VyOS

## Configuration and coverage

Follow the [ingestion rules](../components/ingestion.md). Check the [collector commands](../../../crates/rsim-collect/src/vyos.rs) and [sample answers](../../../crates/rsim-collect/tests/fixtures/vyos/) against the JSON that the [configuration reader](../../../crates/rsim-ingest/src/vyos/config.rs) receives.

Add a path to the [classification table](../../../crates/rsim-ingest/src/vyos/table.rs) and mark each stanza the handler reads in `Config::read`. [`vyos::unread`](../../../crates/rsim-ingest/src/vyos/mod.rs) reports paths classified as handled that no handler read. Check the unhandled paths separately. Classify `service`, `system` and `system conntrack` one child at a time. Review the [mask](../../../crates/rsim-ingest/src/vyos/mask.rs) for any new secret or user-defined key.

Keep defaults, scenario impact and the scope of unsupported features in the [VyOS profile](../../../crates/rsim-ingest/src/vyos/profile.rs). In [estate assembly](../../../crates/rsim-ingest/src/estate.rs), `set_unhandled` applies the coverage report before [lowering](../../../crates/rsim-ingest/src/vyos/lower.rs). Preserve the source spans of the rules, routes and collected rows. `L::meta` uses line 1 of the configuration when a function has no more specific span.

## Scope of unknown results

- An unhandled interface stanza affects ingress, egress and the physical port handoff. Subinterfaces inherit the uncertainty of their parents. Keep sibling interfaces independent.
- Add a path to `SCOPED` only when its reader limits `Unknown` to the affected packets or records a routing gap. An unsupported filter option affects its family at that hook. A rule with an uncertain match needs bounds on the match. A VRRP group affects frames to a MAC address the port handoff cannot identify.
- An unhandled device setting can affect every ingress. This includes `policy local-route` and `local-route6`, which can match forwarded traffic, and a QoS policy in a direction other than `egress`. For DHCP, DHCPv6 and mDNS relays, use the UDP destination ports in `RELAY_PORTS`. For a broadcast relay, check the broadcast address and each configured port and ingress together. For mDNS, check the link-local group or a router address and the participating interface. Remote unicast to the same port remains transit.
- For strict IPv4 source validation, use the longest matching return route. An unambiguous route back through the ingress clears that uncertainty. A more specific route can override a connected subnet.
- Bound an interface-scoped IPsec gap to ESP, AH and UDP destination ports 500 and 4500. MPLS uncertainty on a selected interface requires a label. Keep plain IP as an independent control.
- Apply `system ip disable-forwarding` to IPv4 transit after route selection, before stateful policy or source NAT. Local delivery and IPv6 remain independent.

## Interfaces and discovery

An administratively down link or a reported operational state outside `UP` and `UNKNOWN` disables the interface and the interfaces above it. Keep each port's own `links` row as its source. A `vif` without a collected MAC has no known MAC. The link join uses untagged interfaces and ordinary `vif` subinterfaces.

When the last non-loopback interface goes down, retain the device observations and omit its forwarding functions. The VRF, zone and session lookups require an ingress. Other devices keep their own ingress paths, including those with overlapping addresses.

Test tag handling in both directions with the [stacked VLAN cases](../../../crates/rsim-ingest/tests/integration/iosxe_links.rs). Accept VLAN IDs 1 through 4094. A `vif-s` uses TPID `0x88a8` by default and `0x8100` for `802.1q`. Its `vif-c` adds an inner tag with TPID `0x8100`. Match the configured tag stack at handoff and restore it on egress. An unsupported `vif-s` protocol affects that subinterface and its children.

The [LLDP reader](../../../crates/rsim-ingest/src/vyos/lldp.rs) expects the `json0` format when `service lldp` is configured. The format is unconfirmed on a device. Preserve the discovery protocol and the row number starting at 1. The answer `{"lldp":[{}]}` establishes an empty neighbour section. A malformed answer or a missing interface name, chassis ID or port ID leaves the section unavailable. Check the [link join](../../../crates/rsim-ingest/tests/integration/estate.rs) with the router's `system host-name`.

## Route evidence

Packet lookups and route comparisons use the default VRF. Keep named VRFs separate when reading BGP and OSPF. An unsupported named VRF must never fall back to the default VRF.

Check `routes_ipv4` and `routes_ipv6` independently. A row or a VRF key establishes a table, even when the key contains no routes. Compare each collected family. A missing IPv4 table leaves an entry in `Lowered::unguarded` and can coexist with matching IPv6 guard rows. See the [next-hop tracking tests](../../../crates/rsim-ingest/tests/integration/bgp_nht.rs).

For a missing family, check the connected and static routes. Collected loopback addresses such as `127.0.0.1/8` supply no connected network. In a snapshot with dynamic routing and no table for that family, only local and connected routes remain definite. If a dynamic access interface can supply a missing default, an unmatched lookup gives `Unknown` with `NotCollected`.

Exclude `active: false` rows from forwarding and recursive resolution. Keep rows without the flag. If all paths are inactive, retain the prefix with `IncompleteTable` so a shorter route cannot take its place. Preserve equally preferred discard and forwarding paths as separate alternatives. A discard row has no gateway and a kind from `NULL_HOPS`. Version 1 stores that word in the interface column. A version 1 row with neither gateway nor interface gives `NotCollected`.

The default FRR profile, `traditional`, allows computed next hops to resolve through a default route. The `datacenter` profile disables this behaviour. Check `Config::nht_via_default` for the effective rule. The `no-resolve-via-default` setting can suppress resolution per VRF and family. Malformed settings leave the affected rule unknown. An unsupported FRR profile affects every ingress.

## Policy, translation and replies

Select the VRF and source zone before session lookup. Policy routing sees the destination before destination NAT. Each numbered table has its own destination NAT step before route lookup. Only a policy route can use `set table`. Treat a numbered target as uncertain if the number falls outside 1 through 200, belongs to a VRF or any VRF lacks a table. An interface with `policy route6` gives `Unknown` for IPv6.

| Traffic | Filter order |
|---|---|
| Forwarded packets | After `zone-dst` and `local-out`, the optional `filter-forward` runs before `policy`. |
| Packets to the router | With a local zone, the optional `filter-in` runs before `policy-local`. Without a local zone, the input filter runs at `policy-local`. Multiple local zones make local policy uncertain. |
| Router replies and outer WireGuard packets | `session-out` precedes the optional `filter-out` and `policy-out`. Source NAT, session commit and next-hop resolution follow. |

The global state policy can decide an established session before an unsupported filter option. Without a state action, evaluate the rules. A global filter defaults to accept and a named rule set defaults to drop. Keep interface groups, their includes, a single trailing wildcard and negation consistent across filters and NAT. Treat `any`, a missing group or a simultaneous name and group as unsupported selectors. Locally generated packets have no inbound interface, so a negated inbound selector can match them.

Use the [Netfilter session tests](../../../crates/rsim-functions/src/session.rs) for first-packet flags, ICMP errors and fragments. An address match alone cannot establish the quoted flow of an ICMP error. A later UDP fragment has no original ports and the reassembled datagram has unknown ports. Invalid packets bypass NAT and create no session.

For VyOS 1.4, apply the [Linux 6.6 TCP transition table](https://github.com/torvalds/linux/blob/v6.6/net/netfilter/nf_conntrack_proto_tcp.c) by direction and phase before applying the [state policy](https://docs.vyos.io/en/1.4/configuration/firewall/global-options.html). Test a first FIN-ACK in `SYN_SENT` separately from one after the handshake. Carry the phase with the branch's binding. For a later TCP fragment without a matching session, check failed reassembly and all feasible first-packet states against the forwarding rules.

A matched session skips the NAT rules for new flows. On a transit reply, destination NAT restores the client before route lookup. Zone policy sees the backend source. Source NAT restores the public source after policy. Local delivery commits translated sessions and incoming tunnel transports at `session-commit-local`. Check the reverse binding on the router's reply.

Test the [ICMP selectors and NAT port rules](../../src/content/docs/rsim/assumptions.md#documented-vendor-rules) with matching and unrelated packets. A named ICMP type selects its protocol even when the firewall rule omits the protocol. NAT has no ICMP type selector. A fixed translation port requires one number from 1 through 65535 and `tcp`, `udp` or `tcp_udp`. Without a translation port, destination NAT keeps the packet's destination port and source NAT leaves the source port unknown.

A translation prefix preserves the current host bits. An address range gives a pool. For a prefix target without an address criterion on the translated side, omit the explicit port only with a fresh numeric VyOS 1.4 or 1.5 release. Keep the version span. Masquerade needs the sole IPv4 address of the outgoing interface or a unique primary on the next-hop subnet.

## WireGuard

Apply [fresh observations](../../../crates/rsim-ingest/src/vyos/wireguard.rs) by interface, VRF, capture and peer public key. Include peers present only in the operational rows. Only a complete current read can replace the configured membership. Preserve the rows of conflicting observations. Keep private keys out of functions and notes.

The [encapsulator](../../../crates/rsim-functions/src/tunnel.rs) selects the longest allowed destination prefix. A tie across peers or an unresolved endpoint gives `Unknown`. Drop a miss only when the allowed IPs are complete. An unread entry that could change the choice gives `Unknown` with its span.

Resolve the endpoint in the main table. The outer UDP source needs one outgoing interface with one address of the endpoint family. Track the outer flow separately by device, VRF, interface and peer. Check both tuple directions before output policy. [Linux conntrack](https://github.com/torvalds/linux/blob/v6.6/net/netfilter/nf_conntrack_core.c#L1734) treats the first reply as established. An original packet remains new until the reply status changes. Parse `[UNREPLIED]` from the default formatter independently of [resettable counters](https://netfilter.org/projects/conntrack-tools/conntrack-manpage.html) and assurance.

On reception, compare the [authenticated peer](https://git.zx2c4.com/wireguard-linux/tree/drivers/net/wireguard/receive.c) with the longest allowed inner source prefix. The [last endpoint can change](https://www.wireguard.com/#built-in-roaming). A remembered socket cannot distinguish multiple possible senders.

## Routing protocols

Keep the [OSPF schemas and reader tests](../../../crates/rsim-ingest/src/vyos/ospf_config.rs) together. `Process::unhandled` includes unsupported paths and rejected values on handled paths. Only the latter can appear in `vyos::unread`. Check overlapping areas, dynamic addresses and extra global IPv6 addresses. OSPFv2 network statements must cover an address with a prefix no longer than the interface prefix. OSPFv3 uses the first non-link-local IPv6 address.

Use [FRR database fixtures](../../../crates/rsim-ingest/tests/fixtures/ospf/vyos/) and [OSPF integration tests](../../../crates/rsim-ingest/tests/integration/ospf.rs) for the [detail reader](../../../crates/rsim-ingest/src/ospf/json.rs). Keep `vlEndpoint` only on the current unexpired Router LSA in its area. An empty LSA array has no entries. A null or unreadable area body makes an otherwise complete read `Partial`.

Check [peer inheritance](../../../crates/rsim-ingest/src/vyos/bgp.rs) and [BGP process settings](../../../crates/rsim-ingest/src/vyos/bgp_config.rs) in each VRF. Neighbour settings override peer group settings per family. Generated settings for `ebgp-requires-policy` and `network-import-check` default to false independently of the FRR profile. Reflected set actions require `route-reflector-allow-outbound-policy`. Keep unsupported redistribution, VPN and EVPN imports scoped to the affected VRFs and families. Test policy changes through [BGP convergence](../../../crates/rsim-ingest/tests/integration/bgp_routing.rs).

## Regression tests

Start with the [synthetic configuration](../../../crates/rsim-ingest/tests/fixtures/vyos/) and [VyOS tests](../../../crates/rsim-ingest/tests/integration/vyos.rs). Compare affected and unaffected packets, source spans and replies. Check tunnel failure and restoration against a full build.

The [coverage example](../../../crates/rsim-ingest/examples/vyos_coverage.rs) reads JSON from standard input. The [snapshot example](../../../crates/rsim-ingest/examples/vyos_snapshot.rs) reads one device from the newest snapshot. Append the ingress interface, source address, destination address, protocol (`tcp` or `udp`) and destination port for a path query.

```sh
cargo test --locked -p rsim-ingest --test integration vyos::
cargo test --locked -p rsim-ingest --test integration bgp_nht::
cargo run --locked -p rsim-ingest --example vyos_coverage < crates/rsim-ingest/tests/fixtures/vyos/r1-config.json
cargo run --locked -p rsim-ingest --example vyos_snapshot -- "$data_folder" "$device"
```
