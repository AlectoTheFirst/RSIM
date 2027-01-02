use rsim_core::{
    Destination, EndpointId, FunctionId, Header, InterfaceId, Mac, MatchFields, PROTO_TCP, Prefix,
    PrefixTable, RulePredicate, SourceSpan, TriePrefixTable, Verdict, VerdictKind,
};
use rsim_engine::{
    Answer, AttachmentKind, AttachmentRecord, Endpoint, Executor, Query, Twin, TwinBuilder,
};
use rsim_functions::{AclMatch, HostMac, HostResolution, Meta, PortEgress, Rule, RuleAction};
use rsim_ingest::{
    collected::Collected,
    estate::{self, Input},
    iosxe,
    scenario::{Layer, SourcePatch},
};
use rsim_test_support::delta;
use std::{any::Any, collections::BTreeMap, fmt::Write, net::IpAddr, sync::Arc};

fn addr(n: u8) -> IpAddr {
    [192, 0, 2, n].into()
}
fn mac(n: u8) -> Mac {
    format!("00:00:5e:00:53:{n:02x}").parse().unwrap()
}
fn port(p: u8) -> String {
    format!("GigabitEthernet1/0/{p}")
}
fn hardware(name: &str) -> u8 {
    match name {
        "r" => 1,
        "b" => 2,
        "c" => 3,
        "a" => 4,
        "d" => 5,
        "e" => 6,
        _ => unreachable!(),
    }
}

// A, B and C form a triangle on VLAN 10. Only A and C share VLAN 20.
// R is the root through A. B wins the tie on B-C, so C blocks port 6.
// D and E are a separate VLAN 10 island.
const CLIENTS: [(&str, u8, u8); 6] = [
    ("a", 1, 11),
    ("c", 1, 13),
    ("a", 2, 21),
    ("c", 2, 23),
    ("d", 1, 31),
    ("e", 1, 32),
];

fn switch(dev: &str, mode: &str) -> Input {
    // The common-tree controls carry both VLANs over the same links.
    let common = matches!(mode, "stp" | "rstp");
    let protocol = if matches!(mode, "pvst" | "stp") {
        "ieee"
    } else {
        "rstp"
    };
    let mut ports = Vec::new();
    for (name, p, _) in CLIENTS {
        if dev == name {
            ports.push((p, "", if p == 1 { "10" } else { "20" }));
        }
    }
    for (p, left, right, vlans) in [
        (3, "a", "r", "10"),
        (4, "a", "b", "10"),
        (5, "a", "c", "10,20"),
        (6, "b", "c", "10"),
        (7, "d", "e", "10"),
    ] {
        let vlans = if common && p != 7 { "10,20" } else { vlans };
        if dev == left {
            ports.push((p, right, vlans));
        }
        if dev == right {
            ports.push((p, left, vlans));
        }
    }
    let mut cfg =
        format!("hostname {dev}\nvtp mode transparent\nspanning-tree mode {mode}\nvlan 10,20\n!\n");
    let mut lldp = String::new();
    let mut ifs = String::new();
    for &(p, far, vlans) in &ports {
        let iface = port(p);
        writeln!(cfg, "interface {iface}").unwrap();
        if far.is_empty() {
            writeln!(cfg," switchport access vlan {vlans}\n switchport mode access\n spanning-tree portfast\n!").unwrap();
        } else {
            writeln!(
                cfg,
                " switchport trunk allowed vlan {vlans}\n switchport mode trunk\n!"
            )
            .unwrap();
            writeln!(
                lldp,
                "------------------------------------------------
Local Intf: Gi1/0/{p}
Chassis id: 0000.5e00.53{}0
Port id: Gi1/0/{p}
System Name: {far}

System Description:
Example IOS XE Software, Version 17.09.04

Time remaining: 108 seconds
System Capabilities: B,R
Enabled Capabilities: B\n",
                hardware(far)
            )
            .unwrap();
        }
        let m = format!("0000.5e00.53{}{p}", hardware(dev));
        writeln!(
            ifs,
            "{iface} is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is {m} (bia {m})
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Encapsulation ARPA, loopback not set"
        )
        .unwrap();
    }
    let count = lldp.matches("Local Intf").count();
    writeln!(lldp, "Total entries displayed: {count}").unwrap();

    let mut tree = String::new();
    for v in [10, 20] {
        let instance = if common && !matches!(dev, "d" | "e") {
            10
        } else {
            v
        };
        let (root, uplink, cost) = match (instance, dev) {
            (10, "r") => ("r", 0, 0),
            (10, "a") => ("r", 3, 4),
            (10, "b") => ("r", 4, 8),
            (10, "c") => ("r", 5, 8),
            (10, "d") => ("d", 0, 0),
            (10, "e") => ("d", 7, 4),
            (20, "a") => ("c", 5, 4),
            (20, "c") => ("c", 0, 0),
            _ => continue,
        };
        let priority = if common { 32768 } else { 32768 + v };
        writeln!(
            tree,
            "\nVLAN{v:04}
  Spanning tree enabled protocol {protocol}
  Root ID    Priority    {priority}
             Address     0000.5e00.53{}0",
            hardware(root)
        )
        .unwrap();
        if dev == root {
            tree.push_str("             This bridge is the root\n");
        } else {
            writeln!(
                tree,
                "             Cost        {cost}\n             Port        {uplink} ({})",
                port(uplink)
            )
            .unwrap();
        }
        writeln!(
            tree,
            "  Bridge ID  Priority    {priority}
             Address     0000.5e00.53{}0

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------",
            hardware(dev)
        )
        .unwrap();
        for &(p, far, vlans) in &ports {
            if !vlans.contains(&v.to_string()) {
                continue;
            }
            let role = if p == uplink {
                "Root FWD"
            } else if p == 6 && dev == "c" {
                "Altn BLK"
            } else {
                "Desg FWD"
            };
            let edge = if far.is_empty() { " Edge" } else { "" };
            writeln!(
                tree,
                "Gi1/0/{p}             {role} 4         128.{p}    P2p{edge}"
            )
            .unwrap();
        }
    }
    let mut rows = String::from(
        "          Mac Address Table
-------------------------------------------

Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 All    0100.0ccc.cccc    STATIC      CPU
",
    );
    let learned: &[(u16, u8, u8)] = match dev {
        "a" => &[(10, 11, 1), (20, 21, 2), (20, 23, 5), (10, 13, 5)],
        "b" => &[(10, 11, 4), (10, 13, 4)],
        "c" => &[(10, 13, 1), (20, 23, 2), (20, 21, 5), (10, 11, 5)],
        "d" => &[(10, 31, 1), (10, 32, 7)],
        "e" => &[(10, 32, 1), (10, 31, 7)],
        _ => &[],
    };
    for (v, n, p) in learned {
        writeln!(
            rows,
            "  {v}    0000.5e00.53{n:02x}    DYNAMIC     Gi1/0/{p}"
        )
        .unwrap();
    }
    let vlans = "
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active
10   USERS                            active
20   VOICE                            active
1002 fddi-default                     act/unsup
";
    Input::Iosxe {
        name: dev.into(),
        config: cfg.into_bytes(),
        file: format!("{dev}/config"),
        collected: Collected::default(),
        sections: [
            ("interfaces", ifs),
            ("spanning_tree", tree),
            ("mac_table", rows),
            ("lldp", lldp),
            ("vlans", vlans.into()),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), (value.into_bytes(), format!("{dev}/{key}"))))
        .collect(),
    }
}

// Supply host resolution and delivery at the six access ports. All bridge
// lookups, flood decisions, tag handling and links come from the snapshot.
fn with_clients(mut b: TwinBuilder, filter: bool) -> Twin {
    let mut hosts = TriePrefixTable::new();
    for (_, _, n) in CLIENTS {
        hosts.insert(
            Prefix::host(addr(n)),
            HostMac {
                mac: mac(n),
                spans: vec![SourceSpan::line("hosts", n.into())],
            },
        );
    }
    for (dev, p, n) in CLIENTS {
        let iface = port(p);
        let id = format!("host-{n}");
        let span = SourceSpan::line("hosts", n.into());
        b.endpoint(Endpoint {
            id: EndpointId::new(&id),
            addresses: vec![addr(n)],
        });
        b.attachment(AttachmentRecord {
            address: addr(n),
            device: dev.into(),
            interface: InterfaceId::new(&iface),
            kind: AttachmentKind::Client,
            host: id.clone(),
            provenance: vec![span.clone()],
        });
        b.add(HostResolution {
            meta: Meta::new(format!("{dev}/host/{iface}"), dev, &iosxe::profile()).with_span(span),
            interface: InterfaceId::new(&iface),
            hosts: hosts.clone(),
            local: vec!["192.0.2.0/24".parse().unwrap()],
            gateway: vec![],
            next: FunctionId::new(format!("{dev}/port/{iface}/in")),
        });
        let mut attached = false;
        b.replace(|f| {
            if f.id().as_str() != format!("{dev}/port/{iface}/out") {
                return None;
            }
            let any: &dyn Any = f;
            let mut out = any.downcast_ref::<PortEgress>().unwrap().clone();
            assert!(out.peers.is_empty());
            out.hosts.insert(mac(n), EndpointId::new(&id));
            attached = true;
            Some(Arc::new(out))
        });
        assert!(attached);
    }

    if filter {
        // Deny transit from A at B. A stale direct path would evade the ACL.
        let mut applied = false;
        b.replace(|f| {
            if f.id().as_str() != "b/port/GigabitEthernet1/0/4/in" {
                return None;
            }
            let any: &dyn Any = f;
            let mut acl = any.downcast_ref::<AclMatch>().unwrap().clone();
            acl.rules.insert(
                0,
                Rule::new(
                    "block transit",
                    RulePredicate::exact(MatchFields::any()),
                    RuleAction::Deny,
                )
                .with_span(SourceSpan::line("transit-acl", 1)),
            );
            applied = true;
            Some(Arc::new(acl))
        });
        assert!(applied);
    }
    b.build().unwrap()
}

struct Pair {
    full: Twin,
    held: Twin,
}

fn fixture() -> impl Fn(&[Layer], bool) -> Pair {
    build_on(snapshot("rapid-pvst"), true)
}

fn snapshot(mode: &str) -> Vec<Input> {
    ["a", "b", "c", "d", "e", "r"]
        .into_iter()
        .map(|d| switch(d, mode))
        .collect()
}

fn build_on(inputs: Vec<Input>, solved: bool) -> impl Fn(&[Layer], bool) -> Pair {
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    let t = estate::assemble(inputs.clone()).builder.build().unwrap();
    let base = estate::assemble_base(inputs.clone(), &sessions, &t).unwrap();
    move |layers, filter| {
        let full = estate::assemble_scenario(inputs.clone(), &sessions, &hashes, layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &t, inputs.clone(), &sessions, &hashes, layers)
                .unwrap();
        delta::same(&full, &held, &t).unwrap();
        if !layers.is_empty() {
            for e in [&full, &held] {
                assert!(e.spanning_tree.validated > 0);
                if solved {
                    assert!(e.spanning_tree.calculated > 0, "{:?}", e.spanning_tree);
                    assert_eq!(e.spanning_tree.unresolved, 0, "{:?}", e.spanning_tree);
                } else {
                    assert!(e.spanning_tree.unresolved > 0, "{:?}", e.spanning_tree);
                }
            }
            assert!(held.spanning_tree.reused_observations > 0);
        }
        Pair {
            full: with_clients(full.builder, filter),
            held: with_clients(held.builder, filter),
        }
    }
}

impl Pair {
    fn path(&self, src: u8, dst: u8) -> Answer {
        let h = Header::request(addr(src), addr(dst), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        let run = |t: &Twin| Executor::new(t).run(&Query::path(t, &h)).unwrap();
        let answer = run(&self.full);
        delta::same_path(&answer, &run(&self.held));
        answer
    }

    fn controls(&self, source_edit: bool) {
        // A source edit can also flush transit entries on VLAN 20.
        // The direct trunk remains eligible in both directions.
        let a = self.path(21, 23);
        let direct = |a: &Answer, dst, from: &str, to: &str| {
            let start = format!("{from}/mac");
            let end = format!("{to}/mac");
            let flood = format!("{from}/flood");
            if source_edit
                && a.branches()
                    .any(|b| b.steps.iter().any(|s| s.function.as_str() == flood))
            {
                delivery(a, dst, &[&start, &flood, &end])
            } else {
                delivery(a, dst, &[&start, &end])
            }
        };
        let i = direct(&a, 23, "a", "c");
        direct(a.reply_of(i).unwrap(), 21, "c", "a");
        self.island();
    }

    fn island(&self) {
        round_trip(
            &self.path(31, 32),
            31,
            32,
            &["d/mac", "e/mac"],
            &["e/mac", "d/mac"],
        );
    }
}

// Reject duplicates even when the path summary reports delivery. A flood
// can have additional dropped copies, but none may produce a reply.
fn delivery(a: &Answer, dst: u8, path: &[&str]) -> usize {
    assert_eq!(
        a.single_summary().unwrap().kind(),
        Some(VerdictKind::Deliver)
    );
    let mut delivered = None;
    for b in a.branches() {
        if matches!(b.verdict, Verdict::Drop(_)) {
            assert!(a.reply_for(&b).is_none());
            continue;
        }
        assert_eq!(
            b.verdict,
            &Verdict::Deliver(Destination::Endpoint(EndpointId::new(format!(
                "host-{dst}"
            ))))
        );
        assert!(delivered.replace(b.index).is_none(), "duplicate delivery");
        let hops: Vec<_> = b
            .steps
            .iter()
            .map(|s| s.function.as_str())
            .filter(|f| f.ends_with("/mac") || f.ends_with("/flood"))
            .collect();
        assert_eq!(hops, path);
        let edge = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == *path.last().unwrap())
            .unwrap();
        assert!(
            edge.provenance
                .iter()
                .any(|s| s.file.ends_with("/mac_table"))
        );
    }
    delivered.unwrap()
}

fn round_trip<'a>(
    a: &'a Answer,
    src: u8,
    dst: u8,
    forward: &[&str],
    reverse: &[&str],
) -> &'a Answer {
    let i = delivery(a, dst, forward);
    let reply = a.reply_of(i).unwrap();
    delivery(reply, src, reverse);
    reply
}

fn via_b(a: &Answer, src: u8, dst: u8) -> &Answer {
    round_trip(
        a,
        src,
        dst,
        &["a/mac", "a/flood", "b/mac", "b/flood", "c/mac"],
        &["c/mac", "c/flood", "b/mac", "b/flood", "a/mac"],
    )
}

fn blocked_end(pair: &Pair, blocked: &str) {
    let a = pair.path(11, 13);
    let reply = via_b(&a, 11, 13);
    // A blocks port 5 after losing R. Only C blocks port 5 after the
    // cost change. Verify the direction, even on non-delivering copies.
    let (egress, ingress) = if blocked == "a" {
        (&a, reply)
    } else {
        (reply, &a)
    };
    let out = format!("{blocked}/port/GigabitEthernet1/0/5/out");
    assert!(
        !egress
            .branches()
            .any(|b| b.steps.iter().any(|s| s.function.as_str() == out))
    );
    let input = format!("{blocked}/port/GigabitEthernet1/0/5/in");
    assert!(
        ingress
            .branches()
            .any(|b| matches!(b.verdict, Verdict::Drop(_))
                && b.steps.iter().any(|s| s.function.as_str() == input))
    );
}

// x and y attach to VLAN 10 on A and C. Both routed interfaces stay up
// when A loses the two links to B and C.
fn routed_peers() -> Vec<Input> {
    let mut inputs = snapshot("rapid-pvst");
    let lldp = |far: &str, id| {
        format!(
            "------------------------------------------------
Local Intf: Gi1/0/1
Chassis id: 0000.5e00.53{id}0
Port id: Gi1/0/1
System Name: {far}

System Description:
Example IOS XE Software, Version 17.09.04

Time remaining: 108 seconds
System Capabilities: B,R
Enabled Capabilities: R\n"
        )
    };
    for (name, bridge, id, peer) in [("x", "a", 7u8, 8), ("y", "c", 8, 7)] {
        for input in &mut inputs {
            if let Input::Iosxe {
                name: switch,
                sections,
                ..
            } = input
                && switch == bridge
            {
                let neighbours = &mut sections.get_mut("lldp").unwrap().0;
                let old = std::str::from_utf8(neighbours).unwrap();
                let (body, _) = old.split_once("Total entries displayed:").unwrap();
                *neighbours = format!(
                    "{body}{}Total entries displayed: {}\n",
                    lldp(name, id),
                    body.matches("Local Intf").count() + 1
                )
                .into_bytes();
            }
        }
        let iface = port(1);
        let config = format!(
            "hostname {name}
ip routing
interface {iface}
 no switchport
 ip address 198.51.100.{id} 255.255.255.0
 ip ospf 1 area 0
 ip ospf cost 10
 no shutdown
!
router ospf 1
 router-id 198.51.100.{id}
!
router bgp 64501
 bgp router-id 198.51.100.{id}
 neighbor 198.51.100.{peer} remote-as 64501
 neighbor 198.51.100.{peer} update-source {iface}
!
"
        );
        let interfaces = format!(
            "{iface} is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is 0000.5e00.53{id}1 (bia 0000.5e00.53{id}1)
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Encapsulation ARPA, loopback not set\n"
        );
        let rib = format!(
            "Gateway of last resort is not set

C        198.51.100.0/24 is directly connected, {iface}
L        198.51.100.{id}/32 is directly connected, {iface}\n"
        );
        inputs.push(Input::Iosxe {
            name: name.into(),
            config: config.into_bytes(),
            file: format!("{name}/config"),
            collected: Collected::default(),
            sections: [
                ("interfaces", interfaces),
                ("rib_global", rib),
                (
                    "lldp",
                    format!(
                        "{}Total entries displayed: 1\n",
                        lldp(bridge, hardware(bridge))
                    ),
                ),
            ]
            .into_iter()
            .map(|(key, value)| (key.into(), (value.into_bytes(), format!("{name}/{key}"))))
            .collect(),
        });
    }
    inputs
}

#[test]
fn a_static_route_between_bgp_loopbacks_needs_the_underlying_bridge() {
    use rsim_ingest::control::SessionState;
    let mut inputs = routed_peers();
    for input in &mut inputs {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        let (id, peer) = match name.as_str() {
            "x" => (7, 8),
            "y" => (8, 7),
            _ => continue,
        };
        let iface = port(1);
        *config = format!(
            "hostname {name}
ip routing
interface {iface}
 no switchport
 ip address 198.51.100.{id} 255.255.255.0
 no shutdown
!
interface Loopback0
 ip address 192.0.2.{id} 255.255.255.255
!
ip route 192.0.2.{peer} 255.255.255.255 198.51.100.{peer}
router bgp 64501
 bgp router-id 192.0.2.{id}
 neighbor 192.0.2.{peer} remote-as 64501
 neighbor 192.0.2.{peer} update-source Loopback0
!
"
        )
        .into_bytes();
        sections.get_mut("interfaces").unwrap().0.extend_from_slice(format!(
            "Loopback0 is up, line protocol is up\n  Hardware is Loopback\n  Internet address is 192.0.2.{id}/32\n  MTU 1514 bytes, BW 8000000 Kbit/sec, DLY 5000 usec,\n  Encapsulation LOOPBACK, loopback not set\n"
        ).as_bytes());
        sections.get_mut("rib_global").unwrap().0.extend_from_slice(format!(
            "L        192.0.2.{id}/32 is directly connected, Loopback0\nS        192.0.2.{peer}/32 [1/0] via 198.51.100.{peer}\n"
        ).as_bytes());
    }
    let cut = [5, 4].map(|p| Layer::parse(&format!("link-down a:{}", port(p))).unwrap());
    let check = |inputs: &[Input], layers: &[Layer], loss: Option<SessionState>| {
        let (e, held) =
            delta::held_scenario(inputs.to_vec(), &BTreeMap::new(), &BTreeMap::new(), layers)
                .unwrap();
        assert!(held.is_some());
        let b = e.bgp_routing.as_ref().unwrap();
        for (device, peer) in [("x", 8), ("y", 7)] {
            let (prefix, route) = b.igp[&(device.into(), "default".into())]
                .lookup(addr(peer))
                .unwrap();
            assert_eq!(prefix.len(), 32);
            assert_eq!(route.kind, rsim_functions::RouteKind::Static);
        }
        assert_eq!(
            b.input.sessions.len(),
            usize::from(loss.is_none()),
            "{:?}",
            e.control.sessions
        );
        if let Some(state) = loss {
            assert_eq!(e.control.sessions.len(), 2);
            for row in &e.control.sessions {
                assert_eq!(row.state, state, "{row:?}");
            }
        }
    };
    check(&inputs, &[], None);
    check(&inputs, &cut[..1], None);
    check(&inputs, &cut, Some(SessionState::Down));
    check(&inputs, &[], None);
    for input in &mut inputs {
        if let Input::Iosxe { name, sections, .. } = input
            && name == "c"
        {
            sections.remove("spanning_tree");
        }
    }
    check(&inputs, &cut, Some(SessionState::Unknown));
}

#[test]
fn a_split_between_routed_ports_reaches_ospf_and_bgp() {
    use rsim_ingest::control::SessionState;
    let mut inputs = routed_peers();
    let layers = [5, 4].map(|id| Layer::parse(&format!("link-down a:{}", port(id))).unwrap());
    let build = |inputs: &[Input], layers: &[Layer]| {
        let (after, reused) =
            delta::held_scenario(inputs.to_vec(), &BTreeMap::new(), &BTreeMap::new(), layers)
                .unwrap();
        assert!(reused.is_some());
        for d in ["x", "y"] {
            assert!(after.ospf_active.contains(&(d.to_string(), port(1))));
            assert_eq!(after.links[&(d.to_string(), port(1))].len(), 1);
        }
        after
    };
    let adjacent = |e: &estate::Estate| {
        e.control
            .adjacencies
            .iter()
            .filter(|a| matches!(a.device.as_str(), "x" | "y") && a.interface == port(1))
            .count()
    };
    let sessions = |e: &estate::Estate| e.bgp_routing.as_ref().unwrap().input.sessions.len();
    let alternate = build(&inputs, &layers[..1]);
    assert_eq!(adjacent(&alternate), 2);
    assert_eq!(sessions(&alternate), 1);

    let split = build(&inputs, &layers);
    assert_eq!(adjacent(&split), 0);
    assert_eq!(sessions(&split), 0);
    assert_eq!(split.control.sessions.len(), 2);
    for peer in &split.control.sessions {
        assert_eq!(peer.state, SessionState::Down);
        assert!(peer.cause.contains("separate bridge components"));
    }
    for input in &mut inputs {
        if let Input::Iosxe { name, sections, .. } = input
            && name == "c"
        {
            sections.remove("spanning_tree");
        }
    }
    let missing = build(&inputs, &layers);
    assert_eq!(adjacent(&missing), 0);
    assert_eq!(missing.control.sessions.len(), 2);
    for peer in &missing.control.sessions {
        assert_eq!(peer.state, SessionState::Unknown);
        assert!(peer.cause.contains("bridge path"));
    }
}

#[test]
fn an_svi_loses_its_ospf_peer_when_the_bridge_splits() {
    let mut inputs = snapshot("rapid-pvst");
    for input in &mut inputs {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        if !matches!(name.as_str(), "a" | "r" | "c") {
            continue;
        }
        let id = hardware(name);
        config.extend_from_slice(format!("interface Vlan10\n ip address 198.51.100.{id} 255.255.255.0\n ip ospf 1 area 0\n ip ospf cost 10\n no shutdown\n!\nrouter ospf 1\n router-id 198.51.100.{id}\n!\n").as_bytes());
        sections.get_mut("interfaces").unwrap().0.extend_from_slice(format!("Vlan10 is up, line protocol is up (connected)\n  Hardware is EtherSVI, address is 0000.5e00.53{id}9 (bia 0000.5e00.53{id}9)\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n").as_bytes());
    }
    let link = |id| Layer::parse(&format!("link-down a:{}", port(id))).unwrap();
    let build = |layers: &[Layer]| {
        delta::assemble_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), layers)
            .unwrap()
    };
    let has_peer = |e: &estate::Estate, name: &str| {
        e.control
            .adjacencies
            .iter()
            .any(|a| a.device == name && a.interface == "Vlan10")
    };
    let active =
        |e: &estate::Estate, name: &str| e.ospf_active.contains(&(name.into(), "Vlan10".into()));
    let base = estate::assemble(inputs.clone());
    assert!(has_peer(&base, "r"));
    let lost = build(&[link(3)]);
    assert!(!active(&lost, "r"));
    assert!(!has_peer(&lost, "r"));
    assert!(has_peer(&lost, "a"));
    let alternate = build(&[link(5)]);
    assert!(has_peer(&alternate, "c"));
    let split = build(&[link(5), link(4)]);
    assert!(active(&split, "c"));
    assert!(!has_peer(&split, "c"));
    assert!(has_peer(&split, "a"));
    assert!(has_peer(&split, "r"));
}

#[test]
fn bgp_transport_follows_the_surviving_svi_bridge_path() {
    use rsim_ingest::control::SessionState;

    let mut inputs = snapshot("rapid-pvst");
    for input in &mut inputs {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        let peer = match name.as_str() {
            "a" => hardware("c"),
            "c" => hardware("a"),
            _ => continue,
        };
        let id = hardware(name);
        config.extend_from_slice(
            format!(
                "interface Vlan10
 ip address 198.51.100.{id} 255.255.255.0
 no shutdown
!
router bgp 64501
 bgp router-id 198.51.100.{id}
 neighbor 198.51.100.{peer} remote-as 64501
 neighbor 198.51.100.{peer} update-source Vlan10
!
"
            )
            .as_bytes(),
        );
        sections.get_mut("interfaces").unwrap().0.extend_from_slice(
            format!(
                "Vlan10 is up, line protocol is up (connected)
  Hardware is EtherSVI, address is 0000.5e00.53{id}9 (bia 0000.5e00.53{id}9)
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Encapsulation ARPA, loopback not set
"
            )
            .as_bytes(),
        );
        let rib = format!(
            "Gateway of last resort is not set

C        198.51.100.0/24 is directly connected, Vlan10
L        198.51.100.{id}/32 is directly connected, Vlan10
"
        );
        sections.insert(
            "rib_global".into(),
            (rib.into_bytes(), format!("{name}/rib_global")),
        );
    }
    let link = |id| Layer::parse(&format!("link-down a:{}", port(id))).unwrap();
    let build = |inputs: &[Input], layers: &[Layer]| {
        let (after, reused) =
            delta::held_scenario(inputs.to_vec(), &BTreeMap::new(), &BTreeMap::new(), layers)
                .unwrap();
        assert!(reused.is_some());
        after
    };
    let sessions = |e: &estate::Estate| e.bgp_routing.as_ref().unwrap().input.sessions.len();
    let base = estate::assemble(inputs.clone());
    assert_eq!(sessions(&base), 1);
    let alternate = build(&inputs, &[link(5)]);
    assert_eq!(sessions(&alternate), 1);
    assert!(alternate.control.sessions.iter().all(|s| !s.layer));

    let cut = [link(5), link(4)];
    let split = build(&inputs, &cut);
    assert_eq!(sessions(&split), 0);
    assert_eq!(split.control.sessions.len(), 2);
    for peer in &split.control.sessions {
        assert_eq!(peer.state, SessionState::Down);
        assert!(peer.cause.contains("separate bridge components"));
    }
    assert_eq!(sessions(&build(&inputs, &[link(5)])), 1);

    for input in &mut inputs {
        if let Input::Iosxe { name, sections, .. } = input
            && name == "c"
        {
            sections.remove("spanning_tree");
        }
    }
    let uncertain = build(&inputs, &cut);
    assert_eq!(uncertain.control.sessions.len(), 2);
    for peer in &uncertain.control.sessions {
        assert_eq!(peer.state, SessionState::Unknown);
        assert!(peer.cause.contains("bridge path"));
    }
    assert!(
        uncertain
            .bgp_routing
            .as_ref()
            .unwrap()
            .gaps
            .values()
            .flatten()
            .any(|gap| gap.contains("bridge path"))
    );
}

#[test]
fn loss_of_root_blocks_a_to_c_and_opens_c_to_b() {
    let build = fixture();
    let original = build(&[], false).path(11, 13);
    round_trip(&original, 11, 13, &["a/mac", "c/mac"], &["c/mac", "a/mac"]);
    let loss = [Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap()];
    let changed = build(&loss, false);
    blocked_end(&changed, "a");
    changed.controls(false);
    let filtered = build(&loss, true).path(11, 13);
    assert_eq!(
        filtered.single_summary().unwrap().kind(),
        Some(VerdictKind::Drop)
    );
    assert!(filtered.replies.is_empty());
    assert!(filtered.branches().any(|b| b.steps.iter().any(|s| {
        s.provenance
            .iter()
            .any(|p| p.file.as_ref() == "transit-acl")
    })));
    delta::same_path(&original, &build(&[], false).path(11, 13));
}

#[test]
fn raising_the_cost_on_c_moves_its_root_port_to_b() {
    let edit = Layer::Source(SourcePatch::MergeSnippet {
        device: "c".into(),
        section: "config".into(),
        text: "interface GigabitEthernet1/0/5\n spanning-tree vlan 10 cost 12\n".into(),
    });
    let changed = fixture()(&[edit], false);
    blocked_end(&changed, "c");
    changed.controls(true);
}

#[test]
fn losing_a_blocked_alternate_preserves_the_direct_path_after_flush() {
    let edit = Layer::parse("link-down c:GigabitEthernet1/0/6").unwrap();
    let pair = fixture()(&[edit], false);
    round_trip(
        &pair.path(11, 13),
        11,
        13,
        &["a/mac", "a/flood", "c/mac"],
        &["c/mac", "c/flood", "a/mac"],
    );
    pair.controls(false);
}

fn no_delivery(answer: &Answer, why: VerdictKind) {
    assert_eq!(answer.single_summary().unwrap().kind(), Some(why));
    assert!(answer.replies.is_empty());
    assert!(answer.branches().all(|b| b.verdict.kind() == why));
}

#[test]
fn the_alternate_only_carries_vlan_10() {
    let edit = Layer::parse("link-down a:GigabitEthernet1/0/5").unwrap();
    let pair = fixture()(&[edit], false);
    via_b(&pair.path(11, 13), 11, 13);
    no_delivery(&pair.path(21, 23), VerdictKind::Drop);
    no_delivery(&pair.path(23, 21), VerdictKind::Drop);
    pair.island();
}

#[test]
fn cutting_both_links_between_a_and_the_other_bridges_proves_loss() {
    let edits = [
        Layer::parse("link-down a:GigabitEthernet1/0/4").unwrap(),
        Layer::parse("link-down a:GigabitEthernet1/0/5").unwrap(),
    ];
    let pair = fixture()(&edits, false);
    no_delivery(&pair.path(11, 13), VerdictKind::Drop);
    no_delivery(&pair.path(13, 11), VerdictKind::Drop);
    pair.island();
}

#[test]
fn missing_or_disputed_evidence_only_affects_the_changed_tree() {
    for (before, after) in [
        (
            "  Bridge ID  Priority    32778\n             Address     0000.5e00.5330\n",
            "",
        ),
        ("Cost        8", "Cost        9"),
    ] {
        let mut inputs = snapshot("rapid-pvst");
        let Input::Iosxe { name, sections, .. } = &mut inputs[2] else {
            unreachable!()
        };
        assert_eq!(name, "c");
        let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
        let original = std::str::from_utf8(tree).unwrap();
        assert_eq!(original.matches(before).count(), 1);
        *tree = original.replace(before, after).into_bytes();
        let loss = Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap();
        let pair = build_on(inputs, false)(std::slice::from_ref(&loss), false);
        let path = pair.path(11, 13);
        no_delivery(&path, VerdictKind::Unknown);
        let (why, row) = if after.is_empty() {
            ("missing root or local bridge ID", 2)
        } else {
            ("observed root or path disagrees with election", 6)
        };
        assert!(
            path.branches()
                .flat_map(|b| b.steps)
                .any(|s| s.reason.detail.contains(why)
                    && s.provenance
                        .iter()
                        .any(|span| span.file.as_ref() == "c/spanning_tree"
                            && span.first_line <= row
                            && row <= span.last_line)),
            "{path:?}"
        );
        let restored = build_on(snapshot("rapid-pvst"), true);
        blocked_end(&restored(&[loss], false), "a");
        // Neither the presence of the trunk nor the endpoint alone
        // selects its blocking end. Raising C's cost moves the alternate.
        let cost = Layer::Source(SourcePatch::MergeSnippet {
            device: "c".into(),
            section: "config".into(),
            text: "interface GigabitEthernet1/0/5\n spanning-tree vlan 10 cost 12\n".into(),
        });
        blocked_end(&restored(&[cost], false), "c");
        pair.controls(false);
    }
}

#[test]
fn both_vlans_follow_the_same_explicit_common_tree() {
    for mode in ["stp", "rstp"] {
        let loss = Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap();
        let pair = build_on(snapshot(mode), true)(&[loss], false);
        blocked_end(&pair, "a");
        via_b(&pair.path(21, 23), 21, 23);
        pair.island();
    }
}

#[test]
fn classical_pvst_replaces_only_the_affected_vlan_tree() {
    let loss = Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap();
    let pair = build_on(snapshot("pvst"), true)(&[loss], false);
    blocked_end(&pair, "a");
    pair.controls(false);
}

fn gate<'a>(answer: &'a Answer, id: &str) -> &'a rsim_core::TraceStep {
    answer
        .branches()
        .flat_map(|b| b.steps)
        .find(|s| s.function.as_str() == id)
        .unwrap_or_else(|| panic!("missing tree decision at {id}"))
}

fn b_is_root(edit: Layer, priority: u16) {
    let build = fixture();
    let before = build(&[], false).path(11, 13);
    let changed = build(std::slice::from_ref(&edit), false);
    let request = changed.path(11, 13);
    let reply = via_b(&request, 11, 13);
    let root = format!("root {priority}.00005e005320");
    let uplink = gate(&request, "a/port/GigabitEthernet1/0/4/stp-out");
    assert!(
        uplink
            .reason
            .detail
            .contains(&format!("root port, {root}, cost 4"))
    );
    let blocked = gate(reply, "a/port/GigabitEthernet1/0/5/stp-in");
    assert!(
        blocked
            .reason
            .detail
            .contains(&format!("alternate port, {root}, cost 4"))
    );
    assert!(
        blocked
            .reason
            .detail
            .contains("designated by sender bridge ID")
    );
    assert!(
        blocked
            .reason
            .detail
            .contains("lost root port election on path cost")
    );
    for step in [uplink, blocked] {
        assert!(step.provenance.contains(&edit.span(1)));
        assert!(
            step.provenance
                .iter()
                .any(|s| s.file.as_ref() == "a/spanning_tree")
        );
    }
    changed.controls(matches!(edit, Layer::Source(_)));
    delta::same_path(&before, &build(&[], false).path(11, 13));
}

#[test]
fn losing_a_new_trunk_cites_both_link_layers_only_on_its_vlan() {
    let trunk = |device: &str| {
        Layer::Source(SourcePatch::MergeSnippet {
            device: device.into(),
            section: "config".into(),
            text: "interface GigabitEthernet1/0/8\n switchport trunk allowed vlan 10\n switchport mode trunk\n".into(),
        })
    };
    let layers = [
        trunk("a"),
        trunk("c"),
        Layer::parse("link-add a:GigabitEthernet1/0/8 c:GigabitEthernet1/0/8").unwrap(),
        Layer::parse("link-down c:GigabitEthernet1/0/8").unwrap(),
    ];
    let changed = fixture()(&layers, false);
    let request = changed.path(11, 13);
    let reply = round_trip(
        &request,
        11,
        13,
        &["a/mac", "a/flood", "c/mac"],
        &["c/mac", "c/flood", "a/mac"],
    );
    for step in [
        gate(&request, "a/port/GigabitEthernet1/0/5/stp-out"),
        gate(reply, "c/port/GigabitEthernet1/0/5/stp-out"),
    ] {
        for (i, layer) in layers.iter().enumerate() {
            assert!(step.provenance.contains(&layer.span(i + 1)), "{layer}");
        }
    }

    changed.controls(true);
    let other = changed.path(21, 23);
    let step = gate(&other, "a/port/GigabitEthernet1/0/5/stp-out");
    for (i, layer) in layers.iter().enumerate().skip(2) {
        assert!(!step.provenance.contains(&layer.span(i + 1)), "{layer}");
    }
}

#[test]
fn a_bridge_priority_edit_elects_b_while_r_is_still_connected() {
    crate::cases::check!(
        a_bridge_priority_edit_elects_b_while_r_is_still_connected_case,
        losing_the_root_device_elects_b_and_reversing_the_layer_restores_the_direct_path,
    );
}

fn a_bridge_priority_edit_elects_b_while_r_is_still_connected_case() {
    b_is_root(
        Layer::Source(SourcePatch::MergeSnippet {
            device: "b".into(),
            section: "config".into(),
            text: "spanning-tree vlan 10 priority 4096\n".into(),
        }),
        4106,
    );
}

fn losing_the_root_device_elects_b_and_reversing_the_layer_restores_the_direct_path() {
    b_is_root(Layer::parse("device-down r").unwrap(), 32778);
}

// D and E initially share only VLAN 20. Both are roots on their own
// VLAN 10 islands. Port 7 has a measured ID on VLAN 20 and a fixed cost.
fn separate_islands() -> Vec<Input> {
    let mut inputs = snapshot("rapid-pvst");
    for input in &mut inputs {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        if !matches!(name.as_str(), "d" | "e") {
            continue;
        }
        *config = std::str::from_utf8(config)
            .unwrap()
            .replace(
                " switchport trunk allowed vlan 10\n",
                " switchport trunk allowed vlan 20\n spanning-tree cost 4\n",
            )
            .into_bytes();
        let table = &mut sections.get_mut("mac_table").unwrap().0;
        *table = std::str::from_utf8(table)
            .unwrap()
            .lines()
            .filter(|s| !s.ends_with("Gi1/0/7"))
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes();
        table.push(b'\n');
        let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
        let backbone = std::str::from_utf8(tree)
            .unwrap()
            .lines()
            .filter(|s| !s.starts_with("Gi1/0/1 "))
            .collect::<Vec<_>>()
            .join("\n")
            .replace("VLAN0010", "VLAN0020")
            .replace("32778", "32788");
        let id = hardware(name);
        *tree = format!(
            "
VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    32778
             Address     0000.5e00.53{id}0
             This bridge is the root
  Bridge ID  Priority    32778
             Address     0000.5e00.53{id}0

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Gi1/0/1             Desg FWD 4         128.1    P2p Edge
{backbone}
"
        )
        .into_bytes();
    }
    inputs
}

#[test]
fn admitting_a_vlan_at_both_ends_of_an_observed_trunk_joins_two_trees() {
    let build = build_on(separate_islands(), true);
    let before = build(&[], false).path(31, 32);
    no_delivery(&before, VerdictKind::Drop);
    let edits = ["d", "e"].map(|device| {
        Layer::Source(SourcePatch::MergeSnippet {
            device: device.into(),
            section: "config".into(),
            text: "interface GigabitEthernet1/0/7\n switchport trunk allowed vlan 10,20\n".into(),
        })
    });
    let joined = build(&edits, false);
    let request = joined.path(31, 32);
    let reply = round_trip(
        &request,
        31,
        32,
        &["d/mac", "d/flood", "e/mac"],
        &["e/mac", "e/flood", "d/mac"],
    );
    let root = gate(&request, "e/port/GigabitEthernet1/0/7/stp-in");
    let designated = gate(reply, "d/port/GigabitEthernet1/0/7/stp-in");
    assert!(
        root.reason
            .detail
            .contains("root port, root 32778.00005e005350, cost 4")
    );
    assert!(
        designated
            .reason
            .detail
            .contains("designated port, root 32778.00005e005350, cost 0")
    );
    for step in [root, designated] {
        for (i, edit) in edits.iter().enumerate() {
            assert!(step.provenance.contains(&edit.span(i + 1)));
        }
        for file in ["d/spanning_tree", "e/spanning_tree", "d/config", "e/config"] {
            assert!(
                step.provenance
                    .iter()
                    .any(|span| span.file.as_ref() == file),
                "{file}"
            );
        }
    }
    round_trip(
        &joined.path(11, 13),
        11,
        13,
        &["a/mac", "c/mac"],
        &["c/mac", "a/mac"],
    );
    delta::same_path(&before, &build(&[], false).path(31, 32));
}

#[test]
fn a_contradictory_root_cost_on_one_vlan_invalidates_the_common_tree() {
    let mut inputs = snapshot("rstp");
    let Input::Iosxe { sections, .. } = &mut inputs[2] else {
        unreachable!()
    };
    let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
    let original = std::str::from_utf8(tree).unwrap();
    let (a, b) = original.split_once("VLAN0020").unwrap();
    assert!(b.contains("Cost        8"));
    *tree = format!("{a}VLAN0020{}", b.replace("Cost        8", "Cost        9")).into_bytes();
    let loss = Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap();
    let pair = build_on(inputs, false)(&[loss], false);
    for (from, to) in [(11, 13), (21, 23)] {
        let path = pair.path(from, to);
        no_delivery(&path, VerdictKind::Unknown);
        assert!(path.branches().any(|b| b.steps.iter().any(|step| {
            step.reason
                .detail
                .contains("common tree observations disagree")
                && step
                    .provenance
                    .iter()
                    .any(|s| s.file.as_ref() == "c/spanning_tree")
        })));
    }
    pair.island();
    let restored = build_on(snapshot("rstp"), true);
    let known = restored(
        &[Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap()],
        false,
    );
    blocked_end(&known, "a");
    via_b(&known.path(21, 23), 21, 23);
    let other = restored(
        &[Layer::parse("link-down c:GigabitEthernet1/0/6").unwrap()],
        false,
    );
    for (src, dst) in [(11, 13), (21, 23)] {
        round_trip(
            &other.path(src, dst),
            src,
            dst,
            &["a/mac", "a/flood", "c/mac"],
            &["c/mac", "c/flood", "a/mac"],
        );
    }
}

// Replace the A-R link with a two-member channel. The port number and
// cost are those of the logical port, not those of either member.
fn channel_inputs(observed: bool) -> Vec<Input> {
    let mut inputs = snapshot("rapid-pvst");
    for input in &mut inputs {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        if !matches!(name.as_str(), "a" | "r") {
            continue;
        }
        let text = std::str::from_utf8(config).unwrap();
        let member = "interface GigabitEthernet1/0/3\n switchport trunk allowed vlan 10\n switchport mode trunk\n";
        assert!(text.contains(member));
        *config = text.replace(member, &format!(
            "interface Port-channel1\n switchport trunk allowed vlan 10\n switchport mode trunk\n spanning-tree vlan 10 cost 4\n!\n{member} channel-group 1 mode active\n!\n{} channel-group 1 mode active\n",
            member.replace("1/0/3", "1/0/8")
        )).into_bytes();
        let id = hardware(name);
        let interfaces = &mut sections.get_mut("interfaces").unwrap().0;
        interfaces.extend_from_slice(format!(
            "Port-channel1 is up, line protocol is up (connected)\n  Hardware is EtherChannel, address is 0000.5e00.53{id}9 (bia 0000.5e00.53{id}9)\n  MTU 1500 bytes, BW 2000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\nGigabitEthernet1/0/8 is up, line protocol is up (connected)\n  Hardware is Gigabit Ethernet, address is 0000.5e00.53{id}8 (bia 0000.5e00.53{id}8)\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n"
        ).as_bytes());
        let lldp = &mut sections.get_mut("lldp").unwrap().0;
        let text = std::str::from_utf8(lldp).unwrap();
        let (body, _) = text.split_once("Total entries displayed:").unwrap();
        let block = body
            .split("------------------------------------------------\n")
            .find(|row| row.starts_with("Local Intf: Gi1/0/3\n"))
            .unwrap();
        *lldp = format!("{body}------------------------------------------------\n{}Total entries displayed: {}\n",
            block.replace("Gi1/0/3", "Gi1/0/8"), body.matches("Local Intf").count()+1).into_bytes();
        let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
        *tree = std::str::from_utf8(tree)
            .unwrap()
            .replace("3 (GigabitEthernet1/0/3)", "25 (Port-channel1)")
            .replace("Gi1/0/3 ", "Po1     ")
            .replace("128.3 ", "128.25 ")
            .into_bytes();
        if observed {
            sections.insert("bundle_members".into(),(
                b"Group  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------\n1      Po1(SU)         LACP      Gi1/0/3(P)     Gi1/0/8(P)\n".to_vec(),
                format!("{name}/bundle_members")));
        }
    }
    inputs
}

fn automatic_channel(speed: Option<&str>, long: bool, initial: u32) -> Vec<Input> {
    let mut inputs = channel_inputs(true);
    for input in &mut inputs {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        if !matches!(name.as_str(), "a" | "b" | "c" | "r") {
            continue;
        }
        let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
        let text = std::str::from_utf8(tree).unwrap();
        let (first, rest) = text.split_at(text.find("\nVLAN0020").unwrap_or(text.len()));
        let mut vlan = first
            .replace("Cost        4\n", &format!("Cost        {initial}\n"))
            .replace("Cost        8\n", &format!("Cost        {}\n", initial + 4))
            .replace(
                "Po1                 Root FWD 4",
                &format!("Po1                 Root FWD {initial}"),
            )
            .replace(
                "Po1                 Desg FWD 4",
                &format!("Po1                 Desg FWD {initial}"),
            )
            .into_bytes();
        vlan.extend_from_slice(rest.as_bytes());
        *tree = vlan;
        if !matches!(name.as_str(), "a" | "r") {
            continue;
        }
        *config = std::str::from_utf8(config)
            .unwrap()
            .replace(" spanning-tree vlan 10 cost 4\n", "")
            .into_bytes();
        if long {
            config.extend_from_slice(b"spanning-tree pathcost method long\n");
        }
        if let Some(speed) = speed {
            let bytes = &mut sections.get_mut("interfaces").unwrap().0;
            let mut observed = String::new();
            let mut member = false;
            for line in std::str::from_utf8(bytes).unwrap().lines() {
                if !line.starts_with(' ') {
                    member = line.starts_with("GigabitEthernet1/0/3 ")
                        || line.starts_with("GigabitEthernet1/0/8 ");
                }
                writeln!(observed, "{line}").unwrap();
                if member && line.contains("Encapsulation") {
                    writeln!(observed, "  Full-duplex, {speed}, media type is SFP").unwrap();
                }
            }
            *bytes = observed.into_bytes();
        }
    }
    inputs
}

// The learned A-C destinations stay on the same trunk. Flushing them
// would send additional copies towards B and R in each direction.
fn learned_direct(request: &Answer) {
    let reply = round_trip(request, 11, 13, &["a/mac", "c/mac"], &["c/mac", "a/mac"]);
    assert_eq!(request.branches().count(), 1);
    assert_eq!(reply.branches().count(), 1);
}

#[test]
fn a_member_loss_invalidates_an_automatic_spanning_tree_cost() {
    // All paths to R use A's channel. With no speed line the new
    // cost is unknown, but it cancels in every comparison in A-B-C.
    let loss = Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap();
    let after = build_on(automatic_channel(None, false, 3), true)(&[loss], false);
    let request = after.path(11, 13);
    learned_direct(&request);
    let step = gate(&request, "a/port/GigabitEthernet1/0/5/stp-out");
    assert!(step.reason.detail.contains("cost undetermined"));
    after.controls(false);
}

// A second A-R trunk loses to the 20 Gbit/s channel at first. Its
// configured cost beats the 10 Gbit/s channel after either member fails.
fn alternate_trunk(
    name: &str,
    config: &mut Vec<u8>,
    sections: &mut BTreeMap<String, (Vec<u8>, String)>,
) {
    let id = hardware(name);
    config.extend_from_slice(b"interface TenGigabitEthernet1/0/9\n switchport trunk allowed vlan 10\n switchport mode trunk\n spanning-tree vlan 10 cost 1500\n!\n");
    let interfaces = &mut sections.get_mut("interfaces").unwrap().0;
    interfaces.extend_from_slice(format!(
        "TenGigabitEthernet1/0/9 is up, line protocol is up (connected)\n  Hardware is Ten Gigabit Ethernet, address is 0000.5e00.54{id}9 (bia 0000.5e00.54{id}9)\n  MTU 1500 bytes, BW 10000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n  Full-duplex, 10Gb/s, media type is SFP\n"
    ).as_bytes());
    let lldp = &mut sections.get_mut("lldp").unwrap().0;
    let text = std::str::from_utf8(lldp).unwrap();
    let (body, _) = text.split_once("Total entries displayed:").unwrap();
    let block = body
        .split("------------------------------------------------\n")
        .find(|row| row.starts_with("Local Intf: Te1/0/3\n"))
        .unwrap();
    *lldp = format!(
        "{body}------------------------------------------------\n{}Total entries displayed: {}\n",
        block.replace("Te1/0/3", "Te1/0/9"),
        body.matches("Local Intf").count() + 1
    )
    .into_bytes();
    let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
    let role = if name == "a" { "Altn BLK" } else { "Desg FWD" };
    *tree = std::str::from_utf8(tree)
        .unwrap()
        .replace(
            "\nPo1 ",
            &format!("\nTe1/0/9             {role} 1500      128.9    P2p\nPo1 "),
        )
        .into_bytes();
}

fn channel_alternate(t: &Twin) {
    for (name, forwarding, role) in [
        ("TenGigabitEthernet1/0/9", true, "root port"),
        ("Port-channel1", false, "alternate port"),
    ] {
        let id = FunctionId::new(format!("a/port/{name}/stp-out"));
        let any: &dyn Any = t.function(&id).unwrap().as_ref();
        let port = any
            .downcast_ref::<rsim_functions::layer2::BridgePortState>()
            .unwrap();
        let d = port
            .decisions
            .values()
            .find(|d| d.reason.contains("in VLAN 10 "))
            .unwrap();
        assert_eq!(d.forwarding, Some(forwarding), "{d:?}");
        assert!(
            d.reason
                .contains(&format!("({role}, root 32778.00005e005310, cost 1500,")),
            "{d:?}"
        );
    }
}

fn high_speed_channel(explicit: bool, alternate: bool, initial: u32) -> Vec<Input> {
    let mut inputs = automatic_channel(Some("10Gb/s"), explicit, initial);
    for input in &mut inputs {
        if let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
            && matches!(name.as_str(), "a" | "r")
        {
            for bytes in
                std::iter::once(&mut *config).chain(sections.values_mut().map(|(data, _)| data))
            {
                *bytes = std::str::from_utf8(bytes)
                    .unwrap()
                    .replace("GigabitEthernet1/0/3", "TenGigabitEthernet1/0/3")
                    .replace("GigabitEthernet1/0/8", "TenGigabitEthernet1/0/8")
                    .replace("Gi1/0/3", "Te1/0/3")
                    .replace("Gi1/0/8", "Te1/0/8")
                    .replace("BW 2000000 Kbit", "BW 20000000 Kbit")
                    .into_bytes();
            }
            let version = "Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4, RELEASE SOFTWARE (fc3)\nCisco C9500-40X (X86) processor with 4096K bytes of memory.\n";
            sections.insert(
                "version".into(),
                (version.as_bytes().to_vec(), format!("{name}/version")),
            );
            if alternate {
                alternate_trunk(name, config, sections);
            }
        }
    }

    inputs
}

/// Compare both cost scales around the fixed-cost 1500 alternate.
/// With long costs a single surviving 10 Gb/s member costs 2000.
pub(super) fn compare_path_cost_after_member_loss(long: bool) {
    let mut baseline = None;
    for logging in [false, true] {
        let mut inputs = high_speed_channel(long, true, if long { 1000 } else { 1 });
        for input in &mut inputs {
            if let Input::Iosxe { name, config, .. } = input
                && matches!(name.as_str(), "a" | "r")
            {
                if !long {
                    config.extend_from_slice(b"spanning-tree pathcost method short\n");
                }
                if logging {
                    config.extend_from_slice(b"spanning-tree logging\n");
                }
            }
        }
        let build = build_on(inputs, true);
        let loss = Layer::parse("link-down a:TenGigabitEthernet1/0/3").unwrap();
        let after = build(&[loss], false);
        if long {
            channel_alternate(&after.full);
            channel_alternate(&after.held);
        }
        let answer = after.path(11, 13);
        let step = gate(&answer, "a/port/GigabitEthernet1/0/5/stp-out");
        assert!(
            step.reason
                .detail
                .contains(if long { "cost 1500," } else { "cost 2," }),
            "{:?}",
            step.reason
        );
        let trace = answer
            .branches()
            .map(|b| {
                (
                    b.verdict.kind(),
                    b.steps
                        .iter()
                        .map(|s| s.function.clone())
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>();
        assert!(!trace.is_empty());
        assert_eq!(baseline.get_or_insert_with(|| trace.clone()), &trace);
    }
}

#[test]
fn omitted_path_cost_method_uses_the_catalyst_9500_long_costs() {
    for (explicit, alternate) in [(false, false), (true, false), (false, true), (true, true)] {
        let inputs = high_speed_channel(explicit, alternate, 1000);
        let build = build_on(inputs, true);
        let before = build(&[], false).path(11, 13);
        for end in ["a:TenGigabitEthernet1/0/3", "r:TenGigabitEthernet1/0/8"] {
            let loss = Layer::parse(&format!("link-down {end}")).unwrap();
            let after = build(std::slice::from_ref(&loss), false);
            let request = after.path(11, 13);
            if alternate {
                for twin in [&after.full, &after.held] {
                    channel_alternate(twin);
                }
                round_trip(
                    &request,
                    11,
                    13,
                    &["a/mac", "a/flood", "c/mac"],
                    &["c/mac", "c/flood", "a/mac"],
                );
            } else {
                learned_direct(&request);
            }
            let step = gate(&request, "a/port/GigabitEthernet1/0/5/stp-out");
            assert!(
                step.reason.detail.contains(if alternate {
                    "cost 1500,"
                } else {
                    "cost 2000,"
                }),
                "{:?}",
                step.reason
            );
            if !explicit {
                assert!(
                    step.provenance
                        .iter()
                        .any(|s| s.file.as_ref() == "a/version")
                );
            }
            after.controls(false);
        }
        delta::same_path(&before, &build(&[], false).path(11, 13));
    }
}

#[test]
fn a_measured_survivor_reprices_the_root_port_and_keeps_each_reply() {
    for (long, speed, expected) in [(false, "1Gb/s", 4), (true, "1000Mb/s", 20_000)] {
        let build = build_on(
            automatic_channel(Some(speed), long, if long { 10_000 } else { 3 }),
            true,
        );
        let before = build(&[], false).path(11, 13);
        for end in ["a:GigabitEthernet1/0/3", "r:GigabitEthernet1/0/8"] {
            let loss = Layer::parse(&format!("link-down {end}")).unwrap();
            let after = build(std::slice::from_ref(&loss), false);
            let request = after.path(11, 13);
            learned_direct(&request);
            let step = gate(&request, "a/port/GigabitEthernet1/0/5/stp-out");
            assert!(
                step.reason.detail.contains(&format!("cost {expected},")),
                "{:?}",
                step.reason
            );
            assert!(step.provenance.contains(&loss.span(1)));
            for section in ["a/bundle_members", "a/interfaces", "r/interfaces"] {
                assert!(
                    step.provenance
                        .iter()
                        .any(|span| span.file.as_ref() == section),
                    "{section}"
                );
            }
            after.controls(false);
        }
        delta::same_path(&before, &build(&[], false).path(11, 13));
    }
}

#[test]
fn an_unchanged_automatic_channel_cost_preserves_learning_and_the_observed_path() {
    // The hot standby can replace the failed 1 Gb/s member. Both the
    // observed and resulting short costs are 4, with no configured cost.
    let mut inputs = automatic_channel(Some("1Gb/s"), false, 4);
    for input in &mut inputs {
        if let Input::Iosxe { sections, .. } = input
            && let Some((rows, _)) = sections.get_mut("bundle_members")
        {
            *rows = std::str::from_utf8(rows)
                .unwrap()
                .replace("Gi1/0/8(P)", "Gi1/0/8(H)")
                .into_bytes();
            let interfaces = &mut sections.get_mut("interfaces").unwrap().0;
            *interfaces = std::str::from_utf8(interfaces)
                .unwrap()
                .replace("BW 2000000 ", "BW 1000000 ")
                .into_bytes();
        }
    }
    let loss = Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap();
    let (after, _) =
        delta::held_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), &[loss]).unwrap();
    assert_eq!(after.spanning_tree.validated, 0);
    assert_eq!(after.spanning_tree.unresolved, 0);
    let before = build_on(inputs, true)(&[], false);
    let pair = Pair {
        full: with_clients(after.builder, false),
        held: before.held,
    };
    learned_direct(&pair.path(11, 13));
    pair.controls(false);
}

#[test]
fn a_member_loss_preserves_the_tree_with_an_explicit_channel_cost() {
    let inputs = channel_inputs(true);
    let loss = Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap();
    let (after, _) =
        delta::held_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[loss]).unwrap();
    assert_eq!(after.spanning_tree.validated, 0);
    assert_eq!(after.spanning_tree.unresolved, 0);
    let twin = with_clients(after.builder, false);
    let h = Header::request(addr(11), addr(13), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    let answer = Executor::new(&twin).run(&Query::path(&twin, &h)).unwrap();
    round_trip(&answer, 11, 13, &["a/mac", "c/mac"], &["c/mac", "a/mac"]);
}

#[test]
fn the_last_member_loss_cuts_one_logical_link() {
    let inputs = channel_inputs(true);
    let build = build_on(inputs, true);
    let before = build(&[], false).path(11, 13);
    let members = [
        Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap(),
        Layer::parse("link-down a:GigabitEthernet1/0/8").unwrap(),
    ];
    let changed = build(&members, false);
    blocked_end(&changed, "a");
    changed.controls(false);
    delta::same_path(&before, &build(&[], false).path(11, 13));
    let alternate = Layer::parse("link-down c:GigabitEthernet1/0/6").unwrap();
    let up = build(std::slice::from_ref(&alternate), false).path(11, 13);
    let logical = gate(&up, "a/port/Port-channel1/stp-out");
    assert!(
        logical
            .provenance
            .iter()
            .any(|s| s.file.as_ref() == "a/bundle_members")
    );
    let missing = build_on(channel_inputs(false), false)(std::slice::from_ref(&alternate), false);
    let unknown = missing.path(11, 13);
    no_delivery(&unknown, VerdictKind::Unknown);
    assert!(
        unknown
            .branches()
            .flat_map(|b| b.steps)
            .any(|s| s.reason.detail.contains("channel membership")),
        "{unknown:?}"
    );
    let lost = build(
        &[members[0].clone(), members[1].clone(), alternate.clone()],
        false,
    )
    .path(11, 13);
    round_trip(
        &lost,
        11,
        13,
        &["a/mac", "a/flood", "c/mac"],
        &["c/mac", "c/flood", "a/mac"],
    );
    assert!(
        !lost
            .branches()
            .flat_map(|b| b.steps)
            .any(|s| s.function.as_str() == "a/port/Port-channel1/stp-out")
    );
    missing.controls(false);

    // One active member meets the default minimum and the channel cost is explicit.
    let surviving = build(&[members[0].clone(), alternate], false);
    let path = surviving.path(11, 13);
    assert_eq!(
        path.single_summary().unwrap().kind(),
        Some(VerdictKind::Deliver)
    );
    gate(&path, "a/port/Port-channel1/stp-out");
    surviving.controls(false);
}

#[test]
fn a_member_loss_applies_the_minimum_of_the_remote_bridge() {
    let mut inputs = channel_inputs(true);
    for input in &mut inputs {
        if let Input::Iosxe { name, config, .. } = input
            && name == "r"
        {
            *config = std::str::from_utf8(config)
                .unwrap()
                .replace(
                    "interface Port-channel1\n",
                    "interface Port-channel1\n port-channel min-links 2\n",
                )
                .into_bytes();
        }
    }
    let build = build_on(inputs, true);
    for device in ["a", "r"] {
        let member = Layer::parse(&format!("link-down {device}:{}", port(3))).unwrap();
        let changed = build(std::slice::from_ref(&member), false);
        blocked_end(&changed, "a");
        changed.controls(false);
        // A-R is down. Cutting B-C leaves A-C as the only path.
        let alternate = Layer::parse("link-down c:GigabitEthernet1/0/6").unwrap();
        let cut = build(&[member, alternate], false);
        let answer = cut.path(11, 13);
        assert_eq!(
            answer.single_summary().unwrap().kind(),
            Some(VerdictKind::Deliver)
        );
        assert!(
            !answer
                .branches()
                .flat_map(|b| b.steps)
                .any(|s| s.function.as_str() == "a/port/Port-channel1/stp-out")
        );
    }
}

fn mst_snapshot() -> Vec<Input> {
    let mut inputs = snapshot("rstp");
    for input in &mut inputs {
        let Input::Iosxe {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        if matches!(name.as_str(), "d" | "e") {
            continue;
        }
        *config = std::str::from_utf8(config).unwrap()
            .replace("spanning-tree mode rstp", "spanning-tree mode mst\nspanning-tree mst configuration\n name LAB\n revision 1\n instance 1 vlan 10,20\n!")
            .into_bytes();
        let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
        let text = std::str::from_utf8(tree)
            .unwrap()
            .replace("protocol rstp", "protocol mstp");
        let (first, second) = text.split_once("VLAN0020").unwrap();
        let mut body = first.replace("VLAN0010", "MST0");
        for line in second.lines().filter(|l| l.starts_with("Gi1/0/2 ")) {
            writeln!(body, "{line}").unwrap();
        }
        *tree = format!(
            "{body}\n{}",
            body.replace("MST0", "MST1").replace("32768", "32769")
        )
        .into_bytes();
    }
    inputs
}

#[test]
fn observed_mst_forwarding_uses_each_regions_own_mapping_on_a_boundary() {
    // The trunk between A and C carries VLANs 10 and 20. Instance 1
    // provides both rows on A. The same instance number on C would
    // describe a different region. Its correct mappings are 2 and 3.
    for missing in [false, true, false] {
        let mut inputs = mst_snapshot();
        let c = inputs
            .iter_mut()
            .find(|i| matches!(i,Input::Iosxe{name,..} if name=="c"))
            .unwrap();
        let Input::Iosxe {
            config, sections, ..
        } = c
        else {
            unreachable!()
        };
        *config = std::str::from_utf8(config)
            .unwrap()
            .replace(
                "name LAB\n revision 1\n instance 1 vlan 10,20",
                "name EAST\n revision 2\n instance 2 vlan 10\n instance 3 vlan 20",
            )
            .into_bytes();
        let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
        let (ist, msti) = std::str::from_utf8(tree)
            .unwrap()
            .split_once("MST1")
            .unwrap();
        let boundary = msti.replace("Root FWD", "Mstr FWD");
        let mut text = format!("{ist}MST2{}", boundary.replace("32769", "32770"));
        if !missing {
            writeln!(text, "\nMST3{}", boundary.replace("32769", "32771")).unwrap();
        }
        *tree = text.into_bytes();

        let pair = build_on(inputs, false)(&[], false);
        for (src, dst) in [(11, 13), (21, 23)] {
            let a = pair.path(src, dst);
            if missing && src == 21 {
                no_delivery(&a, VerdictKind::Unknown);
                no_delivery(&pair.path(dst, src), VerdictKind::Unknown);
                assert!(a.branches().flat_map(|b| b.steps).any(|s| {
                    s.reason
                        .detail
                        .contains("MST port state or mapping not known in VLAN 20")
                }));
                continue;
            }
            let reply = round_trip(&a, src, dst, &["a/mac", "c/mac"], &["c/mac", "a/mac"]);
            let far = if src == 11 {
                "MST2 forwarding"
            } else {
                "MST3 forwarding"
            };
            for answer in [&a, reply] {
                for (bridge, why) in [("a", "MST1 forwarding"), ("c", far)] {
                    let step = answer
                        .branches()
                        .flat_map(|b| b.steps)
                        .find(|s| {
                            s.function
                                .as_str()
                                .starts_with(&format!("{bridge}/port/GigabitEthernet1/0/5/stp-"))
                        })
                        .unwrap();
                    assert!(step.reason.detail.contains(why), "{step:?}");
                    for section in ["config", "spanning_tree"] {
                        assert!(
                            step.provenance
                                .iter()
                                .any(|s| s.file.as_ref() == format!("{bridge}/{section}")),
                            "{step:?}"
                        );
                    }
                }
            }
        }
        pair.island();
    }
}

#[test]
fn pruning_a_vlan_cannot_create_a_new_tree_within_an_mst_instance() {
    let inputs = mst_snapshot();
    let prune = Layer::Source(SourcePatch::MergeSnippet {
        device: "a".into(),
        section: "config".into(),
        text: "interface GigabitEthernet1/0/5\n switchport trunk allowed vlan 10\n".into(),
    });
    let changed = build_on(inputs, false)(&[prune], false);
    for (from, to) in [(21, 23), (23, 21)] {
        let path = changed.path(from, to);
        assert_eq!(
            path.single_summary().unwrap().kind(),
            Some(VerdictKind::Unknown)
        );
        assert!(path.replies.is_empty());
        assert!(path.branches().flat_map(|b| b.steps).any(|s| s.reason.detail.contains("unsupported") && s.reason.detail.contains("MST")));
    }
    changed.island();
    // Capture both possible MST1 outcomes after pruning. With C's
    // alternate on 6, the only forwarding trunk excludes VLAN 20.
    // Moving its root port to 6 makes B the transit bridge instead.
    for via_b in [false, true] {
        let mut inputs = mst_snapshot();
        for input in &mut inputs {
            let Input::Iosxe {
                name,
                config,
                sections,
                ..
            } = input
            else {
                unreachable!()
            };
            if name == "a" {
                let text = std::str::from_utf8(config).unwrap();
                *config = text
                    .replace(
                        "interface GigabitEthernet1/0/5\n switchport trunk allowed vlan 10,20",
                        "interface GigabitEthernet1/0/5\n switchport trunk allowed vlan 10",
                    )
                    .into_bytes();
            }
            if !matches!(name.as_str(), "a" | "b" | "c") {
                continue;
            }
            if via_b && name == "c" {
                let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
                let (ist, mst) = std::str::from_utf8(tree)
                    .unwrap()
                    .split_once("MST1")
                    .unwrap();
                let mst = mst
                    .replace("Cost        8", "Cost        12")
                    .replace(
                        "Port        5 (GigabitEthernet1/0/5)",
                        "Port        6 (GigabitEthernet1/0/6)",
                    )
                    .replace(
                        "Gi1/0/5             Root FWD 4",
                        "Gi1/0/5             Altn BLK 12",
                    )
                    .replace(
                        "Gi1/0/6             Altn BLK",
                        "Gi1/0/6             Root FWD",
                    );
                *tree = format!("{ist}MST1{mst}").into_bytes();
            }
            let table = &mut sections.get_mut("mac_table").unwrap().0;
            let mut rows = std::str::from_utf8(table)
                .unwrap()
                .lines()
                .filter(|line| !line.starts_with("  20 ") || line.ends_with("Gi1/0/2"))
                .collect::<Vec<_>>()
                .join("\n");
            rows.push('\n');
            if via_b {
                for (dev, host, port) in [("a", 23, 4), ("b", 21, 4), ("b", 23, 6), ("c", 21, 6)] {
                    if name == dev {
                        writeln!(
                            rows,
                            "  20    0000.5e00.53{host:02x}    DYNAMIC     Gi1/0/{port}"
                        )
                        .unwrap();
                    }
                }
            }
            *table = rows.into_bytes();
        }
        let known = build_on(inputs, false)(&[], false);
        if via_b {
            round_trip(
                &known.path(21, 23),
                21,
                23,
                &["a/mac", "b/mac", "c/mac"],
                &["c/mac", "b/mac", "a/mac"],
            );
        } else {
            no_delivery(&known.path(21, 23), VerdictKind::Drop);
        }
        known.island();
    }
    build_on(mst_snapshot(), false)(&[], false).controls(false);
}

#[test]
fn a_missing_router_attachment_cannot_prove_an_adjacency_on_a_switched_subnet() {
    use rsim_ingest::control::SessionState;
    let mut inputs = routed_peers();
    for input in &mut inputs {
        if let Input::Iosxe { name, sections, .. } = input {
            if name == "y" {
                sections.remove("lldp");
            } else if name == "c" {
                let lldp = &mut sections.get_mut("lldp").unwrap().0;
                let text = std::str::from_utf8(lldp).unwrap();
                let (prefix, _) = text
                    .split_once(
                        "------------------------------------------------\nLocal Intf: Gi1/0/1\n",
                    )
                    .unwrap();
                *lldp = format!(
                    "{prefix}Total entries displayed: {}\n",
                    prefix.matches("Local Intf").count()
                )
                .into_bytes();
            }
        }
    }
    let cut = [5, 4].map(|id| Layer::parse(&format!("link-down a:{}", port(id))).unwrap());
    for layers in [&cut[..0], &cut[..1], &cut[..]] {
        let e =
            delta::assemble_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), layers)
                .unwrap();
        assert!(e.links.contains_key(&("x".into(), port(1))));
        assert!(!e.links.contains_key(&("y".into(), port(1))));
        assert!(
            e.control.adjacencies.is_empty(),
            "{:?}",
            e.control.adjacencies
        );
        assert_eq!(e.control.sessions.len(), 2);
        for peer in &e.control.sessions {
            assert_eq!(peer.state, SessionState::Unknown, "{peer:?}");
            assert!(peer.cause.contains("bridge path"));
        }
        let restored =
            delta::assemble_scenario(routed_peers(), &BTreeMap::new(), &BTreeMap::new(), layers)
                .unwrap();
        assert_eq!(restored.links[&("y".into(), port(1))].len(), 1);
        let split = layers.len() == 2;
        assert_eq!(
            restored
                .control
                .adjacencies
                .iter()
                .filter(|a| matches!(a.device.as_str(), "x" | "y") && a.interface == port(1))
                .count(),
            if split { 0 } else { 2 }
        );
        assert_eq!(restored.control.sessions.len(), 2);
        assert_eq!(
            restored.bgp_routing.as_ref().unwrap().input.sessions.len(),
            usize::from(!split)
        );
        for peer in &restored.control.sessions {
            if split {
                assert_eq!(peer.state, SessionState::Down, "{peer:?}");
                assert!(peer.cause.contains("separate bridge components"));
            } else {
                // The recovered bridge proves transport and adjacency.
                // No operational BGP session rows were supplied.
                assert_eq!(peer.state, SessionState::Unknown, "{peer:?}");
                assert_eq!(peer.cause, "session state not collected");
            }
        }
    }
}

#[test]
fn the_new_tree_blocks_the_last_eligible_carrier_of_each_svi() {
    // R is lost. A and C both cost 4 to B. C's lower bridge ID wins
    // A-C, so A:5 changes from designated to alternate. A:4 still
    // forwards, but an excluded port does not sustain an SVI.
    for (mode, exclude_root, exclude_voice) in [
        ("rapid-pvst", true, false),
        ("rstp", true, true),
        ("rstp", true, false),
        ("rapid-pvst", false, false),
    ] {
        let mut inputs = snapshot(mode);
        let Input::Iosxe {
            config, sections, ..
        } = &mut inputs[0]
        else {
            unreachable!()
        };
        let mut cfg = String::from_utf8(config.clone()).unwrap();
        for p in [1, 2, 4] {
            let line = format!("interface {}\n", port(p));
            let cancel = if (p == 4 && !exclude_root) || (p == 2 && !exclude_voice) {
                " no switchport autostate exclude\n"
            } else {
                ""
            };
            cfg = cfg.replace(
                &line,
                &format!("{line} switchport autostate exclude\n{cancel}"),
            );
        }
        let mut rib = String::from(
            "Gateway of last resort is not set\n\nC        192.0.2.4/32 is directly connected, Loopback0\n",
        );
        cfg.push_str(
            "interface Loopback0\n ip address 192.0.2.4 255.255.255.255\n no shutdown\n!\n",
        );
        let ifs = &mut sections.get_mut("interfaces").unwrap().0;
        ifs.extend_from_slice(b"Loopback0 is up, line protocol is up\n  Hardware is Loopback\n  Internet address is 192.0.2.4/32\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation LOOPBACK, loopback not set\n");
        for (vlan, subnet) in [(10, "198.51.100"), (20, "203.0.113")] {
            writeln!(cfg, "interface Vlan{vlan}\n ip address {subnet}.4 255.255.255.0\n ip ospf 1 area 0\n ip ospf cost 10\n no shutdown\n!").unwrap();
            ifs.extend_from_slice(format!("Vlan{vlan} is up, line protocol is up (connected)\n  Hardware is EtherSVI, address is 0000.5e00.54{vlan} (bia 0000.5e00.54{vlan})\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n").as_bytes());
            writeln!(rib,"C        {subnet}.0/24 is directly connected, Vlan{vlan}\nL        {subnet}.4/32 is directly connected, Vlan{vlan}").unwrap();
        }
        cfg.push_str("router ospf 1\n router-id 192.0.2.4\n!\n");
        *config = cfg.into_bytes();
        sections.insert(
            "rib_global".into(),
            (rib.into_bytes(), "a/rib_global".into()),
        );
        for end in [None, Some("a"), Some("r"), None] {
            let loss: Vec<_> = end
                .into_iter()
                .map(|d| Layer::parse(&format!("link-down {d}:{}", port(3))).unwrap())
                .collect();
            let e =
                delta::assemble_scenario(inputs.clone(), &BTreeMap::new(), &BTreeMap::new(), &loss)
                    .unwrap();
            if end.is_some() {
                assert!(e.spanning_tree.calculated > 0, "{:?}", e.spanning_tree);
                assert_eq!(e.spanning_tree.unresolved, 0, "{:?}", e.spanning_tree);
            }
            let t = e.builder.build().unwrap();
            let f = t.function(&FunctionId::new("a/route")).unwrap();
            let any: &dyn Any = f.as_ref();
            let lookup = any.downcast_ref::<rsim_functions::RouteLookup>().unwrap();
            let table = &lookup.tables[&rsim_core::VrfId::new("default")];
            assert!(table.get(&"192.0.2.4/32".parse().unwrap()).is_some());
            for (vlan, subnet, up) in [
                (10, "198.51.100", end.is_none() || !exclude_root),
                (20, "203.0.113", end.is_none() || !exclude_voice),
            ] {
                assert_eq!(
                    e.ospf_active.contains(&("a".into(), format!("Vlan{vlan}"))),
                    up,
                    "{mode} {end:?} {vlan} {:?}",
                    e.notes
                );
                for suffix in ["0/24", "4/32"] {
                    let prefix = format!("{subnet}.{suffix}").parse().unwrap();
                    assert_eq!(
                        table.get(&prefix).is_some(),
                        up,
                        "{mode} {end:?} {prefix} {:?}",
                        e.notes
                    );
                }
            }
        }
    }
}

#[test]
fn the_only_iosxe_trunk_controls_svi_autostate_but_never_preserves_a_cut_peer() {
    use rsim_ingest::control::SessionState;
    for keep_up in [false, true] {
        let mut inputs = snapshot("rapid-pvst");
        for input in &mut inputs {
            let Input::Iosxe {
                name,
                config,
                sections,
                ..
            } = input
            else {
                unreachable!()
            };
            let peer = match name.as_str() {
                "a" => hardware("r"),
                "r" => hardware("a"),
                _ => continue,
            };
            let id = hardware(name);
            let option = if keep_up && name == "r" {
                " no autostate\n"
            } else {
                ""
            };
            // A live loopback keeps the route lookup present when the
            // SVI loses its only port. Its local route must survive.
            config.extend_from_slice(format!("ip routing\ninterface Loopback0\n ip address 192.0.2.{id} 255.255.255.255\n no shutdown\n!\ninterface Vlan10\n{option} ip address 198.51.100.{id} 255.255.255.0\n ip ospf 1 area 0\n ip ospf cost 10\n no shutdown\n!\nrouter ospf 1\n router-id 198.51.100.{id}\n!\nrouter bgp 64501\n bgp router-id 198.51.100.{id}\n neighbor 198.51.100.{peer} remote-as 64501\n neighbor 198.51.100.{peer} update-source Vlan10\n!\n").as_bytes());
            sections.get_mut("interfaces").unwrap().0.extend_from_slice(format!("Loopback0 is up, line protocol is up\n  Hardware is Loopback\n  Internet address is 192.0.2.{id}/32\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation LOOPBACK, loopback not set\nVlan10 is up, line protocol is up (connected)\n  Hardware is EtherSVI, address is 0000.5e00.53{id}9 (bia 0000.5e00.53{id}9)\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n").as_bytes());
            sections.insert("rib_global".into(),(format!("Gateway of last resort is not set\n\nC        192.0.2.{id}/32 is directly connected, Loopback0\nC        198.51.100.0/24 is directly connected, Vlan10\nL        198.51.100.{id}/32 is directly connected, Vlan10\n").into_bytes(),format!("{name}/rib_global")));
        }
        let inspect = |layers: &[Layer], cut: bool| {
            let e = delta::assemble_scenario(
                inputs.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                layers,
            )
            .unwrap();
            let svi = |d: &str| e.ospf_active.contains(&(d.into(), "Vlan10".into()));
            assert_eq!(svi("r"), !cut || keep_up, "{:?}", e.notes);
            assert!(svi("a"));
            let adj = e
                .control
                .adjacencies
                .iter()
                .filter(|a| a.interface == "Vlan10")
                .count();
            assert_eq!(adj, if cut { 0 } else { 2 }, "{:?}", e.control.adjacencies);
            assert_eq!(
                e.bgp_routing.as_ref().unwrap().input.sessions.len(),
                usize::from(!cut)
            );
            if cut {
                assert_eq!(e.control.sessions.len(), 2);
                for s in &e.control.sessions {
                    assert_eq!(s.state, SessionState::Down, "{:?}", s.cause);
                }
            }
            let t = e.builder.build().unwrap();
            for node in ["r", "a"] {
                let f = t
                    .function(&FunctionId::new(format!("{node}/route")))
                    .unwrap();
                let any: &dyn Any = f.as_ref();
                let lookup = any.downcast_ref::<rsim_functions::RouteLookup>().unwrap();
                let table = &lookup.tables[&rsim_core::VrfId::new("default")];
                let loopback = format!("192.0.2.{}/32", hardware(node)).parse().unwrap();
                assert!(table.get(&loopback).is_some(), "{node} {keep_up} {cut}");
                let connected = table.get(&"198.51.100.0/24".parse().unwrap());
                assert_eq!(
                    connected.is_some_and(|r| r.kind == rsim_functions::RouteKind::Connected),
                    !cut || keep_up || node == "a",
                    "{node} {keep_up} {cut}"
                );
            }
        };
        inspect(&[], false);
        for end in ["a", "r"] {
            inspect(
                &[Layer::parse(&format!("link-down {end}:{}", port(3))).unwrap()],
                true,
            );
        }
        inspect(&[], false);
    }
}

#[test]
fn disabling_one_tree_does_not_disable_another_vlan_on_the_same_trunk() {
    for disabled in [false, true] {
        let mut inputs = snapshot("rapid-pvst");
        let Input::Iosxe {
            config, sections, ..
        } = &mut inputs[0]
        else {
            unreachable!()
        };
        config.extend_from_slice(b"spanning-tree portfast bpduguard default\n");
        if disabled {
            config.extend_from_slice(b"no spanning-tree vlan 10\n");
            let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
            let text = std::str::from_utf8(tree).unwrap();
            let start = text.find("VLAN0020").unwrap();
            *tree = tree.split_off(start);
        }
        let build = build_on(inputs, !disabled);
        if !disabled {
            // With the cycle intact, losing R leaves A blocking the direct
            // trunk. Remove the alternate and that trunk is the sole hop.
            let root = Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap();
            let cycle = build(std::slice::from_ref(&root), false);
            blocked_end(&cycle, "a");
            let direct = build(
                &[
                    root,
                    Layer::parse("link-down a:GigabitEthernet1/0/4").unwrap(),
                ],
                false,
            );
            round_trip(
                &direct.path(11, 13),
                11,
                13,
                &["a/mac", "a/flood", "c/mac"],
                &["c/mac", "c/flood", "a/mac"],
            );
            direct.controls(false);
        }
        for edits in [
            vec![],
            vec![Layer::parse("link-down a:GigabitEthernet1/0/3").unwrap()],
        ] {
            let pair = build(&edits, false);
            let answer = pair.path(11, 13);
            if disabled {
                no_delivery(&answer, VerdictKind::Unknown);
                assert!(
                    answer.branches().flat_map(|b| b.steps).any(|s| s
                        .reason
                        .detail
                        .contains("spanning tree disabled for VLAN 10")),
                    "{answer:?}"
                );
            } else {
                assert_eq!(
                    answer.single_summary().unwrap().kind(),
                    Some(VerdictKind::Deliver)
                );
            }
            pair.controls(false);
        }
    }
}
