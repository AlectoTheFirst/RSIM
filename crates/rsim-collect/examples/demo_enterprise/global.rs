//! The model of the global estate: 2 data centres with a VXLAN EVPN fabric
//! on eBGP with an IPv4 and an IPv6 underlay, a firewall pair and an internet edge pair in each, the WAN
//! routers, the campus of the head office, 2 regional offices and 4
//! branches.

use std::net::Ipv4Addr;

use super::build::{Builder, nbr, passive_ospf, sc};
use super::model::*;

mod scale;
pub(crate) use scale::population;

/// The short name of each site: the 2 data centres, the head office, the
/// regional offices and the branches.
pub const SITES: [&str; 9] = [
    "ams", "iad", "lon", "sin", "sao", "br01", "br02", "br03", "br04",
];

/// The VRF, the layer 3 VNI and the VLAN of each tenant.
pub const VRFS: [(&str, u32, u16); 5] = [
    ("PROD", 50001, 3001),
    ("DEV", 50002, 3002),
    ("PCI", 50003, 3003),
    ("SHARED-SVC", 50004, 3004),
    ("DMZ", 50005, 3005),
];

const EDGE_AS: u32 = 64500;
const ISP_AS: [u32; 2] = [64496, 64511];
const CLOUD_AS: u32 = 64510;

const MGMT_VLAN: u16 = 99;
const USERS: u16 = 110;
const PRINTERS: u16 = 120;
const VOICE: u16 = 130;
const TRANSIT: u16 = 900;

/// A server VLAN of a leaf pair: the VLAN, its name, its VRF, the second
/// byte of its subnet, the third byte in the first data centre and the
/// hosts, each with its name and the last byte of its address.
type Segment = (
    u16,
    &'static str,
    &'static str,
    u8,
    u8,
    &'static [(&'static str, u8)],
);

/// The server VLANs of the 2 leaf pairs of a data centre.
const PAIRS: [&[Segment]; 2] = [
    &[
        (110, "WEB", "PROD", 16, 10, &[("web01", 11), ("web02", 12)]),
        (120, "APP", "PROD", 16, 20, &[("app01", 11), ("app02", 12)]),
        (
            210,
            "DEV-APP",
            "DEV",
            32,
            10,
            &[("dev01", 11), ("dev02", 12)],
        ),
    ],
    &[
        (130, "DB", "PROD", 16, 30, &[("db01", 11), ("db02", 12)]),
        (
            310,
            "PCI-PAY",
            "PCI",
            48,
            10,
            &[("pay01", 11), ("pay02", 12)],
        ),
        (
            410,
            "INFRA",
            "SHARED-SVC",
            64,
            10,
            &[("dns01", 53), ("ntp01", 123)],
        ),
        (
            510,
            "DMZ-WEB",
            "DMZ",
            80,
            10,
            &[("www01", 10), ("www02", 11)],
        ),
    ],
];

/// The AS of a device of a data centre: 65100 or 65200 and `n`.
fn asn(dc: usize, n: u32) -> u32 {
    65000 + 100 * u32::from(sc(dc)) + n
}

/// The third byte of the tenant subnets of a data centre.
fn third(dc: usize, offset: u8) -> u8 {
    if dc == 0 { offset } else { 128 + offset }
}

fn list(name: &str, entries: &[((Ipv4Addr, u8), u8)]) -> PrefixList {
    PrefixList {
        name: name.to_string(),
        entries: entries.to_vec(),
    }
}

const DEFAULT: (Ipv4Addr, u8) = (Ipv4Addr::UNSPECIFIED, 0);
const INTERNAL: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 0, 0, 0), 8);

fn process(asn: u32, router_id: Ipv4Addr, max_paths: u8) -> Bgp {
    Bgp {
        asn,
        router_id,
        neighbors: Vec::new(),
        networks: Vec::new(),
        max_paths,
    }
}

/// The next free port of a device whose name starts with `prefix`.
fn port(b: &Builder, dev: usize, prefix: &str, first: usize) -> String {
    let n = b.e.devs[dev]
        .ifaces
        .iter()
        .filter(|i| i.name.starts_with(prefix))
        .count();
    format!("{prefix}{}", first + n)
}

fn name(b: &Builder, dev: usize) -> String {
    b.e.devs[dev].name.clone()
}

fn iface<'a>(b: &'a mut Builder, dev: usize, port: &str) -> &'a mut Iface {
    b.e.devs[dev]
        .ifaces
        .iter_mut()
        .find(|i| i.name == port)
        .expect("the interface")
}

/// An eBGP session of the default VRF on a routed link.
fn ebgp(b: &mut Builder, (x, xa): (usize, Ipv4Addr), (y, ya): (usize, Ipv4Addr)) {
    let (xn, yn) = (name(b, x), name(b, y));
    let (xs, ys) = (
        b.e.devs[x].bgp.as_ref().expect("BGP").asn,
        b.e.devs[y].bgp.as_ref().expect("BGP").asn,
    );
    b.neighbor(x, nbr("default", ya, ys, &yn));
    b.neighbor(y, nbr("default", xa, xs, &xn));
}

/// An eBGP EVPN session between the first loopbacks of 2 switches. `keep`
/// names the ends that send the routes with their next hop.
fn evpn(b: &mut Builder, x: usize, y: usize, keep: (bool, bool)) {
    for (me, far, unchanged) in [(x, y, keep.0), (y, x, keep.1)] {
        let fb = b.e.devs[far].bgp.as_ref().expect("BGP");
        let mut n = nbr("default", fb.router_id, fb.asn, &name(b, far));
        n.update_source = Some("loopback0".into());
        n.evpn = true;
        n.multihop = true;
        n.next_hop_unchanged = unchanged;
        b.neighbor(me, n);
    }
}

/// The access lists of a firewall: one for the leg of each tenant and one
/// for the links to the internet edge.
fn firewall_acls(dc: usize, cycle: usize) -> Vec<Acl> {
    let s = sc(dc);
    let legs = format!("10.{s}.101.0 0.0.0.255");
    let edges = format!("10.{s}.102.0 0.0.0.255");
    let (prod, dev, pci, shared, dmz, hq, int) = (
        "10.16.0.0 0.0.255.255",
        "10.32.0.0 0.0.255.255",
        "10.48.0.0 0.0.255.255",
        "10.64.0.0 0.0.255.255",
        "10.80.0.0 0.0.255.255",
        "10.10.0.0 0.0.255.255",
        "10.0.0.0 0.255.255.255",
    );
    let acl = |name: &str, lines: Vec<String>| Acl {
        name: name.to_string(),
        entries: lines
            .into_iter()
            .enumerate()
            .map(|(k, l)| (10 * (u32::try_from(k).expect("few") + 1), l))
            .collect(),
    };
    let mut dev_in = vec![
        format!("permit tcp {legs} {legs}"),
        format!("permit udp {dev} {shared} eq 53"),
        format!("permit udp {dev} {shared} eq 123"),
        format!("permit tcp {dev} {shared} eq 443"),
        format!("permit tcp {dev} eq 22 {hq}"),
        format!("deny ip any {int}"),
        format!("permit tcp {dev} any eq 443"),
        "deny ip any any".to_string(),
    ];
    if dc == 0 && cycle >= 2 {
        dev_in.insert(5, format!("permit tcp {dev} {prod} eq 5432"));
    }
    vec![
        acl(
            "PROD-IN",
            vec![
                format!("permit tcp {legs} {legs}"),
                format!("permit tcp {prod} {pci} eq 8443"),
                format!("deny ip any {pci}"),
                format!("permit tcp {hq} {dev} eq 22"),
                format!("deny ip any {dev}"),
                "permit ip any any".to_string(),
            ],
        ),
        acl("DEV-IN", dev_in),
        acl(
            "PCI-IN",
            vec![
                format!("permit tcp {legs} {legs}"),
                format!("permit tcp {pci} eq 8443 {prod}"),
                format!("permit udp {pci} {shared} eq 53"),
                format!("permit udp {pci} {shared} eq 123"),
                "deny ip any any".to_string(),
            ],
        ),
        acl(
            "SHARED-SVC-IN",
            vec![
                format!("permit tcp {legs} {legs}"),
                format!("permit udp {shared} eq 53 {int}"),
                format!("permit udp {shared} eq 123 {int}"),
                format!("permit tcp {shared} eq 443 {int}"),
                format!("permit udp {shared} any eq 53"),
                format!("permit tcp {shared} any eq 443"),
                "deny ip any any".to_string(),
            ],
        ),
        acl(
            "DMZ-IN",
            vec![
                format!("permit tcp {legs} {legs}"),
                format!("permit tcp {dmz} eq 443 any"),
                format!("permit tcp {dmz} {prod} eq 8443"),
                format!("permit udp {dmz} {shared} eq 53"),
                format!("permit udp {dmz} {shared} eq 123"),
                "deny ip any any".to_string(),
            ],
        ),
        acl(
            "OUTSIDE-IN",
            vec![
                format!("permit tcp {edges} {edges}"),
                format!("permit tcp any {dmz} eq 443"),
                format!("permit tcp any eq 443 {int}"),
                format!("permit udp any eq 53 {shared}"),
                "deny ip any any".to_string(),
            ],
        ),
    ]
}

/// The devices of a data centre that the other sites link to.
struct Dc {
    borders: [usize; 2],
    wans: [usize; 2],
}

fn data_centre(b: &mut Builder, dc: usize, cycle: usize) -> Dc {
    let s = sc(dc);
    let n = SITES[dc];
    let two = |k: usize| u8::try_from(k + 1).expect("2");

    let mut spines = [0usize; 2];
    for (k, slot) in spines.iter_mut().enumerate() {
        let sp = b.dev(
            &format!("{n}-spine{}", k + 1),
            Os::Nxos,
            Role::Spine,
            dc,
            "N9K-C9332C",
        );
        *slot = sp;
        let id = ip(10, s, 0, two(k));
        b.loopback(sp, "loopback0", id, false);
        let mut p = process(asn(dc, 0), id, 4);
        p.networks.push(("default".into(), (id, 32)));
        b.e.devs[sp].bgp = Some(p);
        b.e.devs[sp].bgp_underlay = true;
        b.e.devs[sp].ipv6 = true;
        b.mgmt(sp, "mgmt0", "management");
    }

    // The leaves: 2 server pairs, the service leaves and the border leaves.
    let mut leaves: Vec<(usize, Option<(usize, usize)>)> = Vec::new();
    let mut services = [0usize; 2];
    let mut borders = [0usize; 2];
    for (k, (kind, role, first)) in [
        ("leaf", Role::Leaf, 1u8),
        ("leaf", Role::Leaf, 3),
        ("svc", Role::Service, 21),
        ("bl", Role::Border, 31),
    ]
    .into_iter()
    .enumerate()
    {
        for m in 0..2usize {
            let num = first + u8::try_from(m).expect("2");
            let label = if role == Role::Leaf { num } else { two(m) };
            let l = b.dev(
                &format!("{n}-{kind}{label}"),
                Os::Nxos,
                role,
                dc,
                "N9K-C93180YC-FX",
            );
            let lo = if role == Role::Leaf { 10 + num } else { num };
            let id = ip(10, s, 0, lo);
            let tunnel = ip(10, s, 1, lo);
            b.loopback(l, "loopback0", id, false);
            // The 2 leaves of a vPC pair, and the 2 border leaves, share the AS
            // of the first leaf.
            let as_num = if matches!(role, Role::Leaf | Role::Border) {
                first
            } else {
                num
            };
            let mut p = process(asn(dc, u32::from(as_num)), id, 4);
            p.networks.push(("default".into(), (id, 32)));
            p.networks.push(("default".into(), (tunnel, 32)));
            let pair = (role == Role::Leaf).then_some((k, m));
            let lo1 = b.loopback(l, "loopback1", tunnel, false);
            let end = match pair {
                Some((pair, _)) => {
                    let shared = ip(10, s, 2, two(pair));
                    lo1.secondary = Some((shared, 32));
                    p.networks.push(("default".into(), (shared, 32)));
                    shared
                }
                None => tunnel,
            };
            let d = &mut b.e.devs[l];
            d.vtep = Some(end);
            d.bgp = Some(p);
            d.bgp_underlay = true;
            d.ipv6 = true;
            d.l3vnis = VRFS
                .iter()
                .map(|(v, vni, vlan)| (v.to_string(), *vni, *vlan))
                .collect();
            if let Some((pair, m)) = pair {
                d.vpc_domain = Some(u32::from(s) * 100 + u32::try_from(pair + 1).expect("few"));
                d.vpc_peer = Some(if m == 0 { l + 1 } else { l - 1 });
            }
            for (v, vni, vlan) in VRFS {
                d.vlans.push(Vlan {
                    id: vlan,
                    name: format!("{v}-L3VNI"),
                    vni: Some(vni),
                });
            }
            match role {
                Role::Service => services[m] = l,
                Role::Border => borders[m] = l,
                _ => {}
            }
            leaves.push((l, pair));
        }
    }

    for (li, &(l, pair)) in leaves.iter().enumerate() {
        // The uplinks to the spines, with the underlay session and the EVPN
        // session of each.
        for (k, &sp) in spines.iter().enumerate() {
            let (lname, sname) = (name(b, l), name(b, sp));
            let (sa, la) = b.routed(
                [10, s, 100],
                (sp, &format!("Ethernet1/{}", li + 1), "default", &lname),
                (l, &format!("Ethernet1/{}", 49 + k), "default", &sname),
                (10, Proto::Ebgp, Proto::Ebgp),
                false,
            );
            ebgp(b, (sp, sa), (l, la));
            // A border leaf sends the routes of the other fabric.
            let transit = b.e.devs[l].role == Role::Border;
            evpn(b, sp, l, (true, transit));
        }
        // The server VLANs with their anycast gateways.
        let segments: &[Segment] = pair.map_or(&[], |(p, _)| PAIRS[p]);
        for &(v, vname, vrf, second, offset, _) in segments {
            b.e.devs[l].vlans.push(Vlan {
                id: v,
                name: vname.to_string(),
                vni: Some(u32::from(s) * 10000 + u32::from(v)),
            });
            let i = b.add(l, Iface::new(&format!("Vlan{v}"), vname, Mode::Svi(v)));
            i.vrf = vrf.into();
            i.addr = Some((ip(10, second, third(dc, offset), 1), 24));
            i.anycast = true;
        }
        // The SVIs of the layer 3 VNIs, with one router MAC.
        let router_mac = b.e.devs[l].base_mac + 0xfff;
        for (vrf, _, vlan) in VRFS {
            let i = b.add(
                l,
                Iface::new(
                    &format!("Vlan{vlan}"),
                    &format!("{vrf}-L3VNI"),
                    Mode::Svi(vlan),
                ),
            );
            i.vrf = vrf.into();
            i.ip_forward = true;
            i.mac = Some(router_mac);
        }
        if let Some((_, m)) = pair {
            let trunk: Vec<u16> = segments
                .iter()
                .map(|x| x.0)
                .chain(VRFS.iter().map(|x| x.2))
                .collect();
            for p in ["Ethernet1/53", "Ethernet1/54"] {
                b.add(
                    l,
                    Iface::new(p, "vpc peer-link", Mode::Member(1, trunk.clone())),
                );
            }
            let mac = b.e.devs[l].iface("Ethernet1/53").mac;
            let po = b.add(
                l,
                Iface::new("port-channel1", "vpc peer-link", Mode::PortChannel(trunk)),
            );
            po.peer_link = true;
            po.mac = mac;
            if m == 1 {
                for p in ["Ethernet1/53", "Ethernet1/54"] {
                    b.link(l - 1, p, l, p);
                }
            }
            // The servers on orphan ports, in turn on the 2 switches.
            let mut next = 0;
            for &(v, _, _, second, offset, hosts) in segments {
                for (h, &(hname, last)) in hosts.iter().enumerate() {
                    if h % 2 != m {
                        continue;
                    }
                    next += 1;
                    let pname = format!("Ethernet1/{next}");
                    b.add(
                        l,
                        Iface::new(&pname, &format!("{n}-{hname}"), Mode::Access(v)),
                    )
                    .speed = 25_000;
                    b.host(
                        &format!("{n}-{hname}"),
                        ip(10, second, third(dc, offset), last),
                        l,
                        &pname,
                        v,
                    );
                }
            }
        }
        b.add(l, Iface::new("nve1", "", Mode::Nve));
        b.mgmt(l, "mgmt0", "management");
    }

    // The firewalls: one leg in each tenant on the service leaf of the same
    // number. The second firewall prepends its AS 3 times.
    let fabric = list("FW-TO-FABRIC", &[(DEFAULT, 0), (INTERNAL, 8)]);
    let inside = list("FW-TO-EDGE", &[(INTERNAL, 8)]);
    let mut firewalls = [0usize; 2];
    for (k, slot) in firewalls.iter_mut().enumerate() {
        let fw = b.dev(
            &format!("{n}-fw{}", k + 1),
            Os::Iosxe,
            Role::Firewall,
            dc,
            "ASR1002-HX",
        );
        *slot = fw;
        let id = ip(10, s, 0, 41 + two(k) - 1);
        b.loopback(fw, "Loopback0", id, false);
        let mut p = process(asn(dc, 90), id, 1);
        p.networks.push(("default".into(), INTERNAL));
        b.e.devs[fw].bgp = Some(p);
        b.e.devs[fw].statics.push(Static {
            vrf: "default".into(),
            prefix: INTERNAL,
            next_hop: Ipv4Addr::UNSPECIFIED,
        });
        b.e.devs[fw].acls = firewall_acls(dc, cycle);
        let svc = services[k];
        let prepend = if k == 0 { 0 } else { 3 };
        for (v, (vrf, _, _)) in VRFS.iter().enumerate() {
            let (fname, sname) = (name(b, fw), name(b, svc));
            let fport = format!("TenGigabitEthernet0/1/{v}");
            let (la, fa) = b.routed(
                [10, s, 101],
                (svc, &format!("Ethernet1/{}", v + 1), vrf, &fname),
                (fw, &fport, "default", &format!("{sname} {vrf}")),
                (10, Proto::Ebgp, Proto::Ebgp),
                false,
            );
            iface(b, fw, &fport).acl_in = Some(format!("{vrf}-IN"));
            b.neighbor(svc, nbr(vrf, fa, asn(dc, 90), &fname));
            let svc_as = b.e.devs[svc].bgp.as_ref().expect("BGP").asn;
            let mut x = nbr("default", la, svc_as, &format!("{sname} {vrf}"));
            x.out = Some(fabric.clone());
            x.prepend = prepend;
            b.neighbor(fw, x);
        }
        b.mgmt(fw, "GigabitEthernet0", "Mgmt-intf");
    }

    // The internet edge: the first router on provider A, the second on
    // provider B with 2 more AS in each direction.
    let default_only = list("DEFAULT-ONLY", &[(DEFAULT, 0)]);
    let public = (ip(192, 0, 2, if dc == 0 { 0 } else { 128 }), 25);
    for (k, isp_as) in ISP_AS.into_iter().enumerate() {
        let edge = b.dev(
            &format!("{n}-edge{}", k + 1),
            Os::Iosxe,
            Role::Inet,
            dc,
            "ASR1001-X",
        );
        let id = ip(10, s, 0, 51 + two(k) - 1);
        b.loopback(edge, "Loopback0", id, false);
        let mut p = process(EDGE_AS, id, 1);
        p.networks.push(("default".into(), DEFAULT));
        p.networks.push(("default".into(), public));
        b.e.devs[edge].bgp = Some(p);
        b.e.devs[edge].statics.push(Static {
            vrf: "default".into(),
            prefix: public,
            next_hop: Ipv4Addr::UNSPECIFIED,
        });
        let prepend = if k == 0 { 0 } else { 2 };
        for (j, &fw) in firewalls.iter().enumerate() {
            let (fname, ename) = (name(b, fw), name(b, edge));
            let fport = format!("TenGigabitEthernet0/1/{}", VRFS.len() + k);
            let eport = format!("TenGigabitEthernet0/1/{j}");
            let (fa, ea) = b.routed(
                [10, s, 102],
                (fw, &fport, "default", &ename),
                (edge, &eport, "default", &fname),
                (10, Proto::Ebgp, Proto::Ebgp),
                false,
            );
            iface(b, fw, &fport).acl_in = Some("OUTSIDE-IN".into());
            iface(b, edge, &eport).nat = Some(NatSide::Inside);
            let mut x = nbr("default", ea, EDGE_AS, &ename);
            x.out = Some(inside.clone());
            x.prepend = if j == 0 { 0 } else { 3 };
            b.neighbor(fw, x);
            let mut y = nbr("default", fa, asn(dc, 90), &fname);
            y.out = Some(default_only.clone());
            y.prepend = prepend;
            b.neighbor(edge, y);
        }
        let net = if k == 0 {
            ip(203, 0, 113, 2 * (s - 1))
        } else {
            ip(198, 51, 100, 2 * (s - 1))
        };
        let isp = Ipv4Addr::from(u32::from(net) + 1);
        let provider = format!("isp-{}-pe{s}", if k == 0 { "a" } else { "b" });
        // Cycle 3 takes the link of the first edge of DC1 to its provider
        // down.
        let up = !(dc == 0 && k == 0 && cycle >= 3);
        let i = b.add(
            edge,
            Iface::new("GigabitEthernet0/0/0", &provider, Mode::Routed),
        );
        i.addr = Some((net, 31));
        i.speed = 1000;
        i.nat = Some(NatSide::Outside);
        i.up = up;
        b.e.devs[edge].statics.push(Static {
            vrf: "default".into(),
            prefix: DEFAULT,
            next_hop: isp,
        });
        let mut x = nbr("default", isp, isp_as, &provider);
        x.inbound = Some(list("ISP-IN", &[]));
        x.out = Some(list("PUBLIC", &[(public, 25)]));
        x.prepend = prepend;
        x.up = up;
        b.neighbor(edge, x);
        // Each provider sends the default route and the block of the other
        // provider, and the import policy refuses each route.
        let other = if k == 0 {
            ip(198, 51, 100, 0)
        } else {
            ip(203, 0, 113, 0)
        };
        b.e.externals.push(External {
            dev: edge,
            port: "GigabitEthernet0/0/0".into(),
            name: provider,
            remote_port: "TenGigE0/0/0/7".into(),
            speaker_id: ip(192, 0, 2, 20 * s + two(k)),
            ip: isp,
            mac: 0x025e_ff00_0000 + u64::from(s) * 16 + u64::from(two(k)),
            routes: vec![DEFAULT, (other, 24)],
            community: None,
        });
        let d = &mut b.e.devs[edge];
        d.acls.push(Acl {
            name: "NAT-SRC".into(),
            entries: vec![(10, "permit ip 10.0.0.0 0.255.255.255 any".into())],
        });
        d.nat_acl = Some("NAT-SRC".into());
        d.nat_statics.push((
            ip(10, 80, third(dc, 10), 10),
            Ipv4Addr::from(u32::from(public.0) + 10),
        ));
        b.mgmt(edge, "GigabitEthernet0", "Mgmt-intf");
    }

    // The WAN routers, with the hand-off of the tenant PROD on the border
    // leaf of the same number.
    let to_wan = list(
        "PROD-TO-WAN",
        &[
            (DEFAULT, 0),
            ((ip(10, 16, third(dc, 0), 0), 17), 32),
            ((ip(10, 200, 0, 0), 16), 16),
        ],
    );
    let mut wans = [0usize; 2];
    for (k, slot) in wans.iter_mut().enumerate() {
        let w = b.dev(
            &format!("{n}-wan{}", k + 1),
            Os::Iosxr,
            Role::Wan,
            dc,
            "ASR-9901",
        );
        *slot = w;
        let id = ip(10, 250, 255, 10 * s + two(k));
        b.loopback(w, "Loopback0", id, true);
        b.e.devs[w].bgp = Some(process(asn(dc, 50), id, 1));
        b.e.devs[w].ospf_redistribute_bgp = true;
        b.e.devs[w].ospf_default = true;
        b.mgmt(w, "MgmtEth0/RP0/CPU0/0", "MGMT");
    }
    wan_link(b, wans[0], wans[1], 10);
    for (a, z) in [(0usize, 1usize), (1, 0)] {
        let far = b.e.devs[wans[z]].bgp.as_ref().expect("BGP").router_id;
        let mut x = nbr("default", far, asn(dc, 50), &name(b, wans[z]));
        x.update_source = Some("Loopback0".into());
        b.neighbor(wans[a], x);
    }
    for k in 0..2 {
        let (w, bl) = (wans[k], borders[k]);
        let (wname, bname) = (name(b, w), name(b, bl));
        let wport = port(b, w, "TenGigE0/0/0/", 0);
        let (wa, ba) = b.routed(
            [10, s, 103],
            (w, &wport, "default", &bname),
            (bl, "Ethernet1/1", "PROD", &wname),
            (30, Proto::Ebgp, Proto::Ebgp),
            false,
        );
        iface(b, bl, "Ethernet1/1").acl_in = Some("WAN-IN".into());
        b.e.devs[bl].acls.push(Acl {
            name: "WAN-IN".into(),
            entries: vec![
                (
                    10,
                    format!("deny tcp any 10.16.{}.0/24 eq 5432", third(dc, 30)),
                ),
                (100, "permit ip any any".into()),
            ],
        });
        let bl_as = b.e.devs[bl].bgp.as_ref().expect("BGP").asn;
        b.neighbor(w, nbr("default", ba, bl_as, &bname));
        let mut x = nbr("PROD", wa, asn(dc, 50), &wname);
        x.out = Some(to_wan.clone());
        b.neighbor(bl, x);
    }
    // The cloud on-ramp on the tenant PROD of the second border leaf.
    let bl = borders[1];
    let bport = port(b, bl, "Ethernet1/", 1);
    let net = ip(10, 250, 200, 2 * (s - 1));
    let cloud = Ipv4Addr::from(u32::from(net) + 1);
    let provider = format!("cloud-onramp{s}");
    let i = b.add(bl, Iface::new(&bport, &provider, Mode::Routed));
    i.vrf = "PROD".into();
    i.addr = Some((net, 31));
    b.neighbor(bl, nbr("PROD", cloud, CLOUD_AS, &provider));
    b.e.externals.push(External {
        dev: bl,
        port: bport,
        name: provider,
        remote_port: "Ethernet1".into(),
        speaker_id: ip(192, 0, 2, 200 + s),
        ip: cloud,
        mac: 0x025e_fd00_0000 + u64::from(s),
        routes: vec![(ip(10, 200, 0, 0), 16)],
        community: Some(format!("{CLOUD_AS}:{}", 100 + u32::from(s))),
    });
    Dc { borders, wans }
}

/// An OSPF link of the WAN between 2 routers, on the next free port of
/// each.
fn wan_link(b: &mut Builder, x: usize, y: usize, cost: u32) {
    let ports: Vec<String> = [x, y]
        .iter()
        .map(|&d| match b.e.devs[d].os {
            Os::Iosxr => port(b, d, "TenGigE0/0/0/", 0),
            _ => port(b, d, "TenGigabitEthernet1/1/", 1),
        })
        .collect();
    let (xn, yn) = (name(b, x), name(b, y));
    b.routed(
        [10, 250, 0],
        (x, &ports[0], "default", &yn),
        (y, &ports[1], "default", &xn),
        (cost, Proto::Ospf, Proto::Ospf),
        true,
    );
}

fn vlans(b: &mut Builder, dev: usize, list: &[(u16, &str)]) {
    for (v, vname) in list {
        b.e.devs[dev].vlans.push(Vlan {
            id: *v,
            name: (*vname).to_string(),
            vni: None,
        });
    }
}

/// The campus of the head office: a core pair with HSRP and 3 access
/// switches, each core with a link to the first WAN router of each data
/// centre.
fn campus(b: &mut Builder, site: usize, dcs: &[Dc; 2]) {
    let n = SITES[site];
    let mut cores = [0usize; 2];
    for (k, slot) in cores.iter_mut().enumerate() {
        let c = b.dev(
            &format!("{n}-core{}", k + 1),
            Os::Iosxe,
            Role::Core,
            site,
            "C9500-48Y4C",
        );
        *slot = c;
        b.e.devs[c].stp_priority = if k == 0 { 4096 } else { 8192 };
        b.loopback(
            c,
            "Loopback0",
            ip(10, 10, 255, u8::try_from(k + 1).expect("2")),
            true,
        );
        vlans(
            b,
            c,
            &[
                (MGMT_VLAN, "MGMT"),
                (USERS, "USERS"),
                (PRINTERS, "PRINTERS"),
                (TRANSIT, "CORE-TRANSIT"),
            ],
        );
    }
    let (c1, c2) = (cores[0], cores[1]);
    let trunk = vec![MGMT_VLAN, USERS, PRINTERS, TRANSIT];
    for c in [c1, c2] {
        let other = name(b, if c == c1 { c2 } else { c1 });
        for p in ["TenGigabitEthernet1/0/47", "TenGigabitEthernet1/0/48"] {
            b.add(c, Iface::new(p, &other, Mode::Member(1, trunk.clone())));
        }
        let mac = b.e.devs[c].iface("TenGigabitEthernet1/0/47").mac;
        let po = b.add(
            c,
            Iface::new("Port-channel1", &other, Mode::PortChannel(trunk.clone())),
        );
        po.mac = mac;
    }
    for p in ["TenGigabitEthernet1/0/47", "TenGigabitEthernet1/0/48"] {
        b.link(c1, p, c2, p);
    }
    for (v, third, desc) in [
        (MGMT_VLAN, 99, "MGMT"),
        (USERS, 110, "USERS"),
        (PRINTERS, 120, "PRINTERS"),
    ] {
        for (k, &c) in cores.iter().enumerate() {
            let k8 = u8::try_from(k).expect("2");
            let i = b.add(c, Iface::new(&format!("Vlan{v}"), desc, Mode::Svi(v)));
            i.addr = Some((ip(10, 10, third, 2 + k8), 24));
            i.hsrp = Some(Hsrp {
                group: v,
                vip: ip(10, 10, third, 1),
                active: k == 0,
                priority: if k == 0 { 110 } else { 100 },
                peer: ip(10, 10, third, 3 - k8),
            });
        }
    }
    for (k, &c) in cores.iter().enumerate() {
        let i = b.add(
            c,
            Iface::new(
                &format!("Vlan{TRANSIT}"),
                "CORE-TRANSIT",
                Mode::Svi(TRANSIT),
            ),
        );
        i.addr = Some((ip(10, 10, 250, 1 + u8::try_from(k).expect("2")), 29));
        i.routing = Some((10, Proto::Ospf));
        i.ospf = true;
        i.ospf_cost = 10;
    }
    let access = [MGMT_VLAN, USERS, PRINTERS];
    for a in 0..3usize {
        let an = format!("{n}-acc{}", a + 1);
        let acc = b.dev(&an, Os::Iosxe, Role::Access, site, "C9300-48P");
        vlans(
            b,
            acc,
            &[
                (MGMT_VLAN, "MGMT"),
                (USERS, "USERS"),
                (PRINTERS, "PRINTERS"),
            ],
        );
        let a8 = u8::try_from(a).expect("few");
        let mgmt = ip(10, 10, 99, 10 + a8);
        b.e.devs[acc].mgmt = mgmt;
        for (k, &c) in cores.iter().enumerate() {
            let up = format!("TenGigabitEthernet1/1/{}", k + 1);
            let down = format!("TenGigabitEthernet1/0/{}", 10 + a);
            let cn = name(b, c);
            b.add(acc, Iface::new(&up, &cn, Mode::Trunk(access.to_vec())));
            b.add(c, Iface::new(&down, &an, Mode::Trunk(access.to_vec())));
            b.link(acc, &up, c, &down);
        }
        b.add(acc, Iface::new("Vlan99", "MGMT", Mode::Svi(MGMT_VLAN)))
            .addr = Some((mgmt, 24));
        b.e.devs[acc].statics.push(Static {
            vrf: "default".into(),
            prefix: DEFAULT,
            next_hop: ip(10, 10, 99, 1),
        });
        for u in 0..3u8 {
            let p = format!("GigabitEthernet1/0/{}", u + 1);
            b.add(acc, Iface::new(&p, "user", Mode::Access(USERS)))
                .speed = 1000;
            b.host(
                &format!("{an}-pc{}", u + 1),
                ip(10, 10, 110, 20 + 4 * a8 + u),
                acc,
                &p,
                USERS,
            );
        }
        let p = "GigabitEthernet1/0/40";
        b.add(acc, Iface::new(p, "printer", Mode::Access(PRINTERS)))
            .speed = 1000;
        b.host(
            &format!("{an}-printer"),
            ip(10, 10, 120, 20 + a8),
            acc,
            p,
            PRINTERS,
        );
    }
    for (k, &c) in cores.iter().enumerate() {
        wan_link(b, c, dcs[0].wans[k], 20);
        wan_link(b, c, dcs[1].wans[k], 120);
        b.mgmt(c, "GigabitEthernet0/0", "Mgmt-vrf");
    }
}

/// A site with one layer 3 switch: its user VLANs, each with `hosts` hosts,
/// and a link to each of 2 WAN routers with its OSPF cost.
fn office(
    b: &mut Builder,
    site: usize,
    second: u8,
    segments: &[(u16, &str, u8)],
    hosts: u8,
    uplinks: [(usize, u32); 2],
    loopback: Ipv4Addr,
) {
    let n = SITES[site];
    let sw = b.dev(
        &format!("{n}-sw1"),
        Os::Iosxe,
        Role::Branch,
        site,
        "C9300-48P",
    );
    b.loopback(sw, "Loopback0", loopback, true);
    let mut next = 0;
    for &(v, vname, third) in segments {
        vlans(b, sw, &[(v, vname)]);
        let i = b.add(sw, Iface::new(&format!("Vlan{v}"), vname, Mode::Svi(v)));
        i.addr = Some((ip(10, second, third, 1), 24));
        for h in 0..hosts {
            next += 1;
            let p = format!("GigabitEthernet1/0/{next}");
            b.add(
                sw,
                Iface::new(&p, &vname.to_ascii_lowercase(), Mode::Access(v)),
            )
            .speed = 1000;
            b.host(
                &format!("{n}-{}{}", vname.to_ascii_lowercase(), h + 1),
                ip(10, second, third, 20 + h),
                sw,
                &p,
                v,
            );
        }
    }
    for (w, cost) in uplinks {
        wan_link(b, sw, w, cost);
    }
    b.mgmt(sw, "GigabitEthernet0/0", "Mgmt-vrf");
}

/// The estate of a cycle, from 1.
pub fn estate(cycle: usize) -> Estate {
    with_population(cycle, None)
}

pub(crate) fn with_population(cycle: usize, population: Option<[usize; 9]>) -> Estate {
    let mut b = Builder {
        e: Estate::default(),
        p2p: Default::default(),
    };
    let dcs = [data_centre(&mut b, 0, cycle), data_centre(&mut b, 1, cycle)];
    // The interconnect of the fabrics and the core of the WAN.
    for k in 0..2 {
        let (x, y) = (dcs[0].borders[k], dcs[1].borders[k]);
        let (xn, yn) = (name(&b, x), name(&b, y));
        let (xa, ya) = b.routed(
            [10, 0, 100],
            (x, "Ethernet1/2", "default", &yn),
            (y, "Ethernet1/2", "default", &xn),
            (100, Proto::Ebgp, Proto::Ebgp),
            false,
        );
        ebgp(&mut b, (x, xa), (y, ya));
        evpn(&mut b, x, y, (true, true));
        wan_link(&mut b, dcs[0].wans[k], dcs[1].wans[k], 100);
    }
    // Each tunnel end knows each other tunnel end of the 2 fabrics.
    let mut ends: Vec<Ipv4Addr> = b.e.devs.iter().filter_map(|d| d.vtep).collect();
    ends.sort();
    ends.dedup();
    for d in &mut b.e.devs {
        if let Some(mine) = d.vtep {
            d.nve_peers = ends.iter().copied().filter(|x| *x != mine).collect();
        }
    }
    campus(&mut b, 2, &dcs);
    let users_voice = [(USERS, "USERS", 110), (VOICE, "VOICE", 130)];
    office(
        &mut b,
        3,
        21,
        &users_voice,
        2,
        [(dcs[1].wans[1], 50), (dcs[0].wans[1], 150)],
        ip(10, 21, 255, 1),
    );
    office(
        &mut b,
        4,
        22,
        &users_voice,
        2,
        [(dcs[1].wans[0], 50), (dcs[0].wans[0], 150)],
        ip(10, 22, 255, 1),
    );
    for br in 0..4usize {
        let b8 = u8::try_from(br + 1).expect("4");
        let (near, far) = if br < 2 { (0, 1) } else { (1, 0) };
        office(
            &mut b,
            5 + br,
            100,
            &[(USERS, "USERS", b8)],
            2,
            [(dcs[near].wans[br % 2], 80), (dcs[far].wans[br % 2], 180)],
            ip(10, 100, 255, b8),
        );
    }
    if let Some(counts) = population {
        scale::expand(&mut b, counts);
    }
    passive_ospf(&mut b.e);
    b.e.check();
    b.e
}
