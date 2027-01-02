//! The BGP calculation of IPv6 unicast on 2 IOS-XR routers and 2 IOS-XE
//! routers. Each pair has an eBGP session on the IPv6 addresses of its
//! link, and each router originates one IPv6 network.
//!
//! | Session | AS |
//! |---|---|
//! | r1 2001:db8:12::1 to r2 2001:db8:12::2 | 64510 to 64511 |
//! | e1 2001:db8:34::1 to e2 2001:db8:34::2 | 64520 to 64521 |
//! | r1 2001:db8:ee::1 to 2001:db8:ee::2 | 64510 to 64999, a peer outside the twin |
//! | e1 2001:db8:ee::1 to 2001:db8:ee::2 | 64520 to 64999, a peer outside the twin |

use std::collections::BTreeMap;
use std::sync::OnceLock;

use rsim_guard::Category;
use rsim_ingest::bgp::Collected as Section;
use rsim_ingest::collected::Collected;
use rsim_ingest::estate::{Estate, Input, assemble_with};

/// The config of an IOS-XR router with the link address `::<n>` and the
/// network `net`.
fn xr_config(n: u8, asn: u32, peer_asn: u32, net: &str) -> String {
    let peer = 3 - n;
    let (port, outside) = if n == 1 {
        (
            "interface GigabitEthernet0/0/0/2\n ipv6 address 2001:db8:ee::1/64\n!\n",
            " neighbor 2001:db8:ee::2\n  remote-as 64999\n  address-family ipv6 unicast\n   route-policy PASS in\n   route-policy PASS out\n  !\n !\n",
        )
    } else {
        ("", "")
    };
    format!(
        "hostname r{n}
interface Loopback0
 ipv4 address 192.0.2.{n} 255.255.255.255
!
interface GigabitEthernet0/0/0/0
 ipv6 address 2001:db8:12::{n}/64
!
interface GigabitEthernet0/0/0/1
 ipv6 address {net}::1/64
!
{port}route-policy PASS
  pass
end-policy
!
router bgp {asn}
 bgp router-id 192.0.2.{n}
 address-family ipv6 unicast
  network {net}::/64
 !
 neighbor 2001:db8:12::{peer}
  remote-as {peer_asn}
  address-family ipv6 unicast
   route-policy PASS in
   route-policy PASS out
  !
 !
{outside}!
end
"
    )
}

/// The IPv6 route table of an IOS-XR router with the BGP route of `far`.
/// r1 also has the route of the peer outside the twin.
fn xr_rib(n: u8, net: &str, far: &str) -> String {
    let peer = 3 - n;
    let outside = if n == 1 {
        "C    2001:db8:ee::/64 is directly connected,
      1d00h, GigabitEthernet0/0/0/2
L    2001:db8:ee::1/128 is directly connected,
      1d00h, GigabitEthernet0/0/0/2
B    2001:db8:ff::/48
      [20/0] via 2001:db8:ee::2, 1d00h
"
    } else {
        ""
    };
    format!(
        "Tue Nov 17 10:00:02.000 UTC

C    2001:db8:12::/64 is directly connected,
      1d00h, GigabitEthernet0/0/0/0
L    2001:db8:12::{n}/128 is directly connected,
      1d00h, GigabitEthernet0/0/0/0
C    {net}::/64 is directly connected,
      1d00h, GigabitEthernet0/0/0/1
L    {net}::1/128 is directly connected,
      1d00h, GigabitEthernet0/0/0/1
B    {far}::/64
      [20/0] via 2001:db8:12::{peer}, 1d00h
{outside}"
    )
}

/// The config of an IOS-XE router with the link address `::<n>` and the
/// network `net`.
fn xe_config(n: u8, asn: u32, peer_asn: u32, net: &str) -> String {
    let peer = 3 - n;
    let (port, remote, activate) = if n == 1 {
        (
            "interface GigabitEthernet3\n no ip address\n ipv6 address 2001:DB8:EE::1/64\n!\n",
            " neighbor 2001:DB8:EE::2 remote-as 64999\n",
            "  neighbor 2001:DB8:EE::2 activate\n",
        )
    } else {
        ("", "", "")
    };
    format!(
        "hostname e{n}
!
ipv6 unicast-routing
!
interface Loopback0
 ip address 192.0.2.1{n} 255.255.255.255
!
interface GigabitEthernet1
 no ip address
 ipv6 address 2001:DB8:34::{n}/64
!
interface GigabitEthernet2
 no ip address
 ipv6 address {net}::1/64
!
{port}router bgp {asn}
 bgp router-id 192.0.2.1{n}
 bgp log-neighbor-changes
 no bgp default ipv4-unicast
 neighbor 2001:DB8:34::{peer} remote-as {peer_asn}
{remote} !
 address-family ipv6
  network {net}::/64
  neighbor 2001:DB8:34::{peer} activate
{activate} exit-address-family
!
end
"
    )
}

/// The IPv6 route table of an IOS-XE router with the BGP route of `far`.
/// e1 also has the route of the peer outside the twin.
fn xe_rib(n: u8, net: &str, far: &str) -> String {
    let peer = 3 - n;
    let outside = if n == 1 {
        "C   2001:DB8:EE::/64 [0/0]
     via GigabitEthernet3, directly connected
L   2001:DB8:EE::1/128 [0/0]
     via GigabitEthernet3, receive
B   2001:DB8:FF::/48 [20/0]
     via 2001:DB8:EE::2
"
    } else {
        ""
    };
    let routes = if n == 1 { 9 } else { 6 };
    format!(
        "IPv6 Routing Table - default - {routes} entries
Codes: C - Connected, L - Local, S - Static, U - Per-user Static route
       B - BGP, R - RIP, H - NHRP, I1 - ISIS L1
C   2001:DB8:34::/64 [0/0]
     via GigabitEthernet1, directly connected
L   2001:DB8:34::{n}/128 [0/0]
     via GigabitEthernet1, receive
C   {net}::/64 [0/0]
     via GigabitEthernet2, directly connected
L   {net}::1/128 [0/0]
     via GigabitEthernet2, receive
B   {far}::/64 [20/0]
     via 2001:DB8:34::{peer}
{outside}L   FF00::/8 [0/0]
     via Null0, receive
"
    )
}

/// The IPv4 route table of an IOS-XR router: the local route of Loopback0.
fn xr_rib_ipv4(n: u8) -> String {
    format!(
        "Tue Nov 17 10:00:02.000 UTC

VRF: default

Gateway of last resort is not set

L    192.0.2.{n}/32 is directly connected, 1d00h, Loopback0
"
    )
}

/// The IPv4 route table of an IOS-XE router: the local route of Loopback0.
fn xe_rib_ipv4(n: u8) -> String {
    format!(
        "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP

Gateway of last resort is not set

      192.0.2.0/32 is subnetted, 1 subnets
C        192.0.2.1{n}/32 is directly connected, Loopback0
"
    )
}

/// The sections `bgp_routes` of r2 and e2 with the accepted table of their
/// neighbours r1 and e1: the network of the neighbour and the route of the
/// peer outside the twin.
fn tables() -> BTreeMap<String, BTreeMap<String, Section>> {
    let row = |net: &str, path: &str| {
        format!(
            "*> {net:<19}{:<20}{:>6}{:>14} {path} i",
            "2001:db8:12::1", "0", "0"
        )
    };
    let text = format!(
        "NEIGHBOR: default 2001:db8:12::1 routes
Tue Nov 17 10:00:02.000 UTC
BGP router identifier 192.0.2.2, local AS number 64511
BGP table state: Active

Status codes: s suppressed, d damped, h history, * valid, > best
              i - internal, r RIB-failure, S stale, N Nexthop-discard
Origin codes: i - IGP, e - EGP, ? - incomplete
   Network            Next Hop            Metric LocPrf Weight Path
{}
{}

Processed 2 prefixes, 2 paths
",
        row("2001:db8:a::/64", "64510"),
        row("2001:db8:ff::/48", "64510 64999"),
    );
    let xe_row = |net: &str, path: &str| {
        format!(
            " *>  {net:<17}{:<20}{:>6}{:>14} {path} i",
            "2001:DB8:34::1", "0", "0"
        )
    };
    let xe = format!(
        "NEIGHBOR: default 2001:DB8:34::1 routes
BGP table version is 4, local router ID is 192.0.2.12
Status codes: s suppressed, d damped, h history, * valid, > best, i - internal,
              r RIB-failure, S Stale, m multipath, b backup-path, f RT-Filter,
              x best-external, a additional-path, c RIB-compressed,
              t secondary path, L long-lived-stale,
Origin codes: i - IGP, e - EGP, ? - incomplete
RPKI validation codes: V valid, I invalid, N Not found

     Network          Next Hop            Metric LocPrf Weight Path
{}
{}

Total number of prefixes 2
",
        xe_row("2001:DB8:C::/64", "64520"),
        xe_row("2001:DB8:FF::/48", "64520 64999"),
    );
    let section = |device: &str, text: String| {
        (
            device.to_string(),
            BTreeMap::from([(
                rsim_ingest::bgp_routes::ROUTES.to_string(),
                Section::Fresh(text.into_bytes(), format!("{device}/bgp_routes")),
            )]),
        )
    };
    BTreeMap::from([section("r2", text), section("e2", xe)])
}

fn section(device: &str, name: &str, text: String) -> (String, (Vec<u8>, String)) {
    (
        name.to_string(),
        (text.into_bytes(), format!("{device}/{name}")),
    )
}

fn estate() -> &'static Estate {
    static E: OnceLock<Estate> = OnceLock::new();
    E.get_or_init(|| {
        let mut inputs = Vec::new();
        for (n, asn, peer_asn, net, far) in [
            (1, 64510, 64511, "2001:db8:a", "2001:db8:b"),
            (2, 64511, 64510, "2001:db8:b", "2001:db8:a"),
        ] {
            let name = format!("r{n}");
            inputs.push(Input::Iosxr {
                config: xr_config(n, asn, peer_asn, net).into_bytes(),
                file: format!("{name}/config"),
                collected: Collected::default(),
                sections: BTreeMap::from([
                    section(&name, "rib", xr_rib_ipv4(n)),
                    section(&name, "rib_ipv6", xr_rib(n, net, far)),
                ]),
                name,
            });
        }
        for (n, asn, peer_asn, net, far) in [
            (1, 64520, 64521, "2001:DB8:C", "2001:DB8:D"),
            (2, 64521, 64520, "2001:DB8:D", "2001:DB8:C"),
        ] {
            let name = format!("e{n}");
            inputs.push(Input::Iosxe {
                config: xe_config(n, asn, peer_asn, net).into_bytes(),
                file: format!("{name}/config"),
                collected: Collected::default(),
                sections: BTreeMap::from([
                    section(&name, "rib", xe_rib_ipv4(n)),
                    section(&name, "rib_ipv6_global", xe_rib(n, net, far)),
                ]),
                name,
            });
        }
        assemble_with(inputs, &tables())
    })
}

/// The category, the reason and the computed next hops of the guard row of
/// `prefix` of `device`.
fn row(device: &str, prefix: &str) -> (Category, String, Vec<String>) {
    let e = estate();
    let r = e
        .guard
        .get(device)
        .into_iter()
        .flatten()
        .find(|r| r.vrf == "default" && r.prefix.to_string() == prefix)
        .unwrap_or_else(|| {
            panic!(
                "{device} {prefix} not in {:#?}, notes {:#?}",
                e.guard.get(device),
                e.notes.get(device)
            )
        });
    (
        r.category,
        r.reason.clone(),
        r.computed
            .as_ref()
            .map(|v| v.next_hops.clone())
            .unwrap_or_default(),
    )
}

#[test]
fn iosxr_computes_the_ipv6_route_of_an_ebgp_peer() {
    crate::cases::check!(
        iosxr_computes_the_ipv6_route_of_an_ebgp_peer_case,
        iosxe_computes_the_ipv6_route_of_an_ebgp_peer,
    );
}

fn iosxr_computes_the_ipv6_route_of_an_ebgp_peer_case() {
    for (device, prefix, peer) in [
        ("r1", "2001:db8:b::/64", "2001:db8:12::2"),
        ("r2", "2001:db8:a::/64", "2001:db8:12::1"),
    ] {
        let (category, reason, hops) = row(device, prefix);
        assert_eq!(category, Category::Match, "{device} {prefix}: {reason}");
        assert_eq!(
            hops,
            [format!("{peer}@GigabitEthernet0/0/0/0")],
            "{device} {prefix}"
        );
    }
}

fn iosxe_computes_the_ipv6_route_of_an_ebgp_peer() {
    for (device, prefix, peer) in [
        ("e1", "2001:db8:d::/64", "2001:db8:34::2"),
        ("e2", "2001:db8:c::/64", "2001:db8:34::1"),
    ] {
        let (category, reason, hops) = row(device, prefix);
        assert_eq!(category, Category::Match, "{device} {prefix}: {reason}");
        assert_eq!(
            hops,
            [format!("{peer}@GigabitEthernet1")],
            "{device} {prefix}"
        );
    }
}

#[test]
fn the_ipv6_route_of_a_peer_outside_the_twin_is_seeded() {
    for device in ["r1", "e1"] {
        let (category, reason, _) = row(device, "2001:db8:ff::/48");
        assert_eq!(category, Category::Seeded, "{device}: {reason}");
    }
    // The seeds of r1 and e1 take their AS path from the accepted tables of
    // r2 and e2 with the AS of the sender removed.
    let b = estate().bgp_routing.as_ref().unwrap();
    for device in ["r1", "e1"] {
        let seed = b
            .input
            .seeds
            .iter()
            .find(|s| s.device == device)
            .expect("the seed");
        assert!(seed.path.as_path_known, "{seed:?}");
        assert_eq!(
            seed.path.as_path,
            rsim_routing::bgp::AsPath::sequence(&[64999])
        );
    }
}
