//! A reflector x1 prefers x2 across the OSPF transport. n1 originates
//! the same /26 from Null0 and a separate connected /26. Only the former
//! is subject to the client export restriction.

use super::*;
use rsim_core::{Destination, FieldValue::Known, Prefix, Verdict};
use rsim_engine::Twin;
use rsim_routing::bgp::{
    BgpPath, ConvergenceKind, Offer, Resolution, RouteKey, RouteState, export,
};

const PREFIX: &str = "203.0.113.128/26";
const SERVICE: &str = "203.0.113.129";
const CLIENT: &str = "198.51.100.10";
const PORT: &str = "TenGigE0/0/0/0";

fn reflector(filter: bool) -> String {
    let base =
        fixture("x1-config.txt").replace("set local-preference 200", "set local-preference 80");
    if !filter {
        return base;
    }
    let attachment = "  description x3\n  update-source Loopback0\n  address-family ipv4 unicast\n";
    assert!(base.contains(attachment));
    base.replace("route-policy FROM-N1\n",
        "route-policy TO-X3\n  if destination in ANYCAST and as-path originates-from '64501' then\n    drop\n  endif\n  pass\nend-policy\n!\nroute-policy FROM-N1\n")
        .replace(attachment, &format!("{attachment}   route-policy TO-X3 out\n"))
}

fn client(moved: bool) -> String {
    let config = fixture("x2-config.txt");
    if moved {
        config.replace("update-source Loopback0", "update-source Loopback1")
    } else {
        config
    }
}

/// A separately observed network. Both ends of the lost cable now
/// report down. Construct the current RIBs without a scenario or caches.
fn observed(cut: bool, moved: bool, filter: bool) -> Vec<Input> {
    let mut inputs = wired_anycast();
    let Input::Nxos {
        config, collected, ..
    } = &mut inputs[0]
    else {
        unreachable!()
    };
    // There is no outside ISP in this experiment.
    *config = fixture("n1-config.txt")
        .split_once("  neighbor 203.0.113.2")
        .unwrap()
        .0
        .as_bytes()
        .to_vec();
    let preferred = !cut && !moved;
    collected.routes.retain(|r| {
        let p = r.prefix.text();
        p != "198.51.100.128/25" && (preferred || p != "192.0.2.64/27")
    });
    for input in &mut inputs[1..] {
        let Input::Iosxr {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        let dev = name.as_str();
        match dev {
            "x1" => *config = reflector(filter).into_bytes(),
            "x2" => *config = client(moved).into_bytes(),
            "x3" => (),
            _ => unreachable!(),
        }
        let mut rib = String::new();
        for line in fixture(&format!("{dev}-rib.txt")).lines() {
            if line.starts_with("Gateway of last resort is 203.0.113.254") {
                continue;
            }
            if line.starts_with("B    ") {
                if line.contains("198.51.100.128/25")
                    || (!preferred && (dev == "x2" || line.contains("192.0.2.64/27")))
                {
                    continue;
                }
                if line.contains(PREFIX) {
                    if preferred {
                        rib.push_str("B    203.0.113.128/26 [200/0] via 192.0.2.2, 1d00h\n");
                        continue;
                    }
                    if dev == "x3" && filter {
                        continue;
                    }
                }
            }
            if cut
                && (line.contains("198.51.100.4/30")
                    || line.contains("198.51.100.5/32")
                    || line.contains("198.51.100.6/32")
                    || (line.starts_with("O    ")
                        && (dev == "x2" || line.contains("192.0.2.2/32"))))
            {
                continue;
            }
            rib.push_str(line);
            rib.push('\n');
        }
        sections.get_mut("rib").unwrap().0 = rib.into_bytes();
        if cut && dev != "x3" {
            let nic = if dev == "x1" { "TenGigE0/0/0/1" } else { PORT };
            for (section, separator) in [
                ("arp", "\n"),
                ("lldp", "--------------------------------------------\n"),
            ] {
                let raw = &mut sections.get_mut(section).unwrap().0;
                *raw = std::str::from_utf8(raw)
                    .unwrap()
                    .split(separator)
                    .filter(|row| !row.contains(nic))
                    .collect::<Vec<_>>()
                    .join(separator)
                    .into_bytes();
            }
            let interfaces = &mut sections.get_mut("interfaces").unwrap().0;
            *interfaces = std::str::from_utf8(interfaces)
                .unwrap()
                .replace(
                    &format!("{nic} is up, line protocol is up"),
                    &format!("{nic} is down, line protocol is down"),
                )
                .into_bytes();
        }
    }
    inputs
}

fn attributes(path: &BgpPath, preferred: bool, next: &str) {
    assert_eq!(path.next_hop, Some(ip(next)));
    assert_eq!(path.local_pref, Some(if preferred { 100 } else { 80 }));
    let asns: Vec<_> = path.as_path.flat().iter().map(|n| n.0).collect();
    assert_eq!(asns, if preferred { vec![] } else { vec![64501] });
}

fn routes(estate: &Estate, cut: bool, moved: bool, filter: bool) {
    let preferred = !cut && !moved;
    let blocked = filter && !preferred;
    let b = estate.bgp_routing.as_ref().unwrap();
    assert!(b.refused.is_empty(), "{:?}", b.refused);
    let links = sessions(estate);
    assert_eq!(links.contains(&pair("x1", "x2")), preferred, "{:?}", b.gaps);
    assert!(links.contains(&pair("n1", "x1")) && links.contains(&pair("x1", "x3")));
    let process = |d: &str| {
        b.input
            .processes
            .iter()
            .find(|p| p.device == d && p.vrf == "default")
            .unwrap()
    };
    assert_eq!(
        process("x2").neighbors[&ip("192.0.2.1")].local_address,
        Some(ip(if moved { "192.0.2.65" } else { "192.0.2.2" }))
    );
    let result = b.result.as_deref().unwrap().as_ref().unwrap();
    assert_eq!(result.worst, ConvergenceKind::Converged);
    let prefix: Prefix = PREFIX.parse().unwrap();
    let key = RouteKey::unicast(prefix);
    for (device, cost) in [("x1", 11), ("x3", 21)] {
        let node = pair(device, "default");
        let igp = &b.igp[&node];
        let peer = ip("192.0.2.2");
        if cut {
            assert!(igp.lookup(peer).is_none());
        } else {
            assert_eq!(igp.resolve(peer), Resolution::Resolved { cost });
            assert_eq!(
                igp.lookup(peer).unwrap().1.kind,
                RouteKind::Learned(RouteProtocol::Ospf)
            );
        }

        let route = result.routes.route(device, "default", &key);
        let installed = &b.installed[&node];
        // The AS test alone would also suppress the other service of
        // n1. Its export and installation are independent controls.
        let control: Prefix = "203.0.113.64/26".parse().unwrap();
        let other = result
            .routes
            .route(device, "default", &RouteKey::unicast(control));
        let Some(RouteState::Selected(other)) = other.as_deref() else {
            panic!("{other:?}")
        };
        let gateway = ip(if device == "x1" {
            "198.51.100.1"
        } else {
            "192.0.2.1"
        });
        assert_eq!(other.best.next_hop, Some(gateway));
        assert_eq!(
            installed.next_hops.get(&control),
            Some(&BTreeSet::from([gateway])),
            "{device} {cut} {moved} {filter} {installed:?} {:?}",
            b.gaps
        );
        assert!(!installed.unknown.contains(&prefix));
        if device == "x3" && blocked {
            assert!(route.is_none(), "{route:?}");
            assert!(!installed.routes.contains_key(&prefix));
            assert!(!installed.next_hops.contains_key(&prefix));
            continue;
        }
        let Some(RouteState::Selected(s)) = route.as_deref() else {
            panic!("{device} {route:?}")
        };
        assert!(s.others.is_empty());
        let hop = if preferred {
            "192.0.2.2"
        } else if device == "x1" {
            "198.51.100.1"
        } else {
            "192.0.2.1"
        };
        attributes(&s.best, preferred, hop);
        assert_eq!(
            s.best.peer.address,
            Some(ip(if device == "x1" { hop } else { "192.0.2.1" }))
        );
        assert_eq!(
            installed.routes.get(&prefix),
            Some(&(device == "x3" || preferred))
        );
        assert_eq!(
            installed.next_hops.get(&prefix),
            Some(&BTreeSet::from([ip(hop)]))
        );
        if device == "x1" {
            let x1 = process("x1");
            let offer = export(
                x1,
                &x1.neighbors[&ip("192.0.2.3")],
                ip("192.0.2.1"),
                &key,
                &s.best,
            );
            if blocked {
                assert_eq!(offer, Offer::None);
            } else {
                let Offer::Path(path) = offer else {
                    panic!("{offer:?}")
                };
                attributes(
                    &path,
                    preferred,
                    if preferred { "192.0.2.2" } else { "192.0.2.1" },
                );
            }
        }
    }
}

fn flow(t: &Twin, router: &str, port: &str, from: &str, to: &str) -> Answer {
    let h = Header::request(ip(from), ip(to), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    let a = Executor::new(t)
        .run(&Query::path(t, &h).with_ingress(router, port))
        .unwrap();
    assert_eq!(a.branch_count(), 1);
    a
}

fn received(a: &Answer, router: &str) {
    assert_eq!(a.branch_count(), 1);
    assert_eq!(
        a.verdict(),
        Some(&Verdict::Deliver(Destination::Device(router.into()))),
        "{a:?}"
    );
}

fn returned(a: &Answer, src: &str, dst: &str) {
    assert_eq!(a.branch_count(), 1);
    let h = a
        .branches()
        .next()
        .unwrap()
        .packets
        .witness()
        .unwrap()
        .current;
    assert_eq!(
        (h.src_ip, h.src_port, h.dst_ip, h.dst_port, h.tcp_flags),
        (
            Known(ip(src)),
            Known(443),
            Known(ip(dst)),
            Known(40000),
            Known(18)
        )
    );
}

fn service_path(a: &Answer, preferred: bool, blocked: bool) {
    assert_eq!(a.branch_count(), 1);
    let b = a.branches().next().unwrap();
    let hops: Vec<_> = b
        .steps
        .iter()
        .filter(|s| s.function.as_str().ends_with("/route"))
        .collect();
    if blocked {
        assert!(matches!(b.verdict, Verdict::Drop(_)));
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].function.as_str(), "x3/route");
        assert!(hops[0].reason.detail.contains("no route"), "{b:?}");
        return;
    }
    let at_x1 = hops
        .iter()
        .find(|s| s.function.as_str() == "x1/route")
        .unwrap();
    let via = if preferred {
        "via 198.51.100.6 on TenGigE0/0/0/1"
    } else {
        "via 198.51.100.1 on TenGigE0/0/0/0"
    };
    assert!(at_x1.reason.detail.contains(via), "{b:?}");
    if preferred {
        received(a, "x2");
    } else {
        assert!(matches!(b.verdict, Verdict::Drop(_)));
        assert_eq!(hops.last().unwrap().function.as_str(), "n1/route");
        assert!(hops.last().unwrap().reason.detail.contains(PREFIX), "{b:?}");
    }
}

fn packets(t: &Twin, preferred: bool, filter: bool) -> [Answer; 4] {
    // At x1 the fallback always exists. At x3 the export decides
    // whether traffic reaches x1 at all, including on the way back.
    let reflected = flow(t, "x3", PORT, CLIENT, SERVICE);
    let direct = flow(t, "x1", "TenGigE0/0/0/2", CLIENT, SERVICE);
    let blocked = filter && !preferred;
    for (a, denied) in [(&reflected, blocked), (&direct, false)] {
        service_path(a, preferred, denied);
        if preferred {
            let back = a.reply_of(0).unwrap();
            received(back, "x3");
            returned(back, SERVICE, CLIENT);
        } else {
            assert!(a.reply_for(&a.branches().next().unwrap()).is_none());
        }
    }
    let reverse = flow(t, "x3", PORT, SERVICE, CLIENT);
    received(&reverse, "x3");
    let reply = reverse.reply_of(0).unwrap();
    service_path(reply, preferred, blocked);
    returned(reply, CLIENT, SERVICE);

    // Independent of the transport, with the same backup AS but a
    // different prefix, the other service of n1 remains reachable.
    let control = flow(t, "x1", PORT, "198.51.100.2", "203.0.113.65");
    received(&control, "n1");
    let back = control.reply_of(0).unwrap();
    received(back, "x1");
    returned(back, "203.0.113.65", "198.51.100.2");
    [reflected, direct, reverse, control]
}

#[test]
fn recursive_transport_loss_and_export_filter_with_a_changed_source_restore_independently() {
    let devices = observed(false, false, false);
    let tables = BTreeMap::new();
    let twin = assemble(devices.clone()).builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    let hashes = ["x1", "x2"]
        .map(|d| ((d.to_string(), "config".into()), "base".into()))
        .into_iter()
        .collect();
    let update = |dev: &str, text| {
        Layer::Source(SourcePatch::ReplaceSection {
            device: dev.into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text,
        })
    };
    let changes = [
        Layer::parse("link-down x1:TenGigE0/0/0/1").unwrap(),
        update("x2", client(true)),
        update("x1", reflector(true)),
    ];
    let mut checked = BTreeSet::new();
    // The same converged, untimed base starts each ordered plan.
    for order in [
        &[][..],
        &[0usize],
        &[0, 2],
        &[0, 1, 2],
        &[0, 2, 1],
        &[1, 0, 2],
        &[1, 2, 0],
        &[2, 0, 1],
        &[2, 1, 0],
        &[2, 0],
        &[0, 1],
        &[1, 0],
        &[1, 2],
        &[2, 1],
        &[1],
        &[2],
        &[],
    ] {
        let (cut, moved, filter) = (order.contains(&0), order.contains(&1), order.contains(&2));
        let layers: Vec<_> = order.iter().map(|&i| changes[i].clone()).collect();
        let full = estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, devices.clone(), &tables, &hashes, &layers)
                .unwrap();
        let reused = delta::same(&full, &held, &twin).unwrap();
        routes(&full, cut, moved, filter);
        let preferred = !cut && !moved;
        let expected = packets(&full.builder.build().unwrap(), preferred, filter);
        for (original, actual) in expected.iter().zip(packets(&reused, preferred, filter)) {
            delta::same_path(original, &actual);
        }
        if checked.insert((cut, moved, filter)) {
            let fresh = assemble(observed(cut, moved, filter));
            routes(&fresh, cut, moved, filter);
            packets(&fresh.builder.build().unwrap(), preferred, filter);
        }
    }
    assert_eq!(checked.len(), 8);
}
