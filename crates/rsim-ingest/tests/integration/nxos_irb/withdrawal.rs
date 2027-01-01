//! Adjacent tunnel and tenant observations must remain independent.

use super::*;

#[test]
fn routed_peer_rows_preserve_conflicts_without_poisoning_other_destinations() {
    use VerdictKind::{Deliver, Drop, Unknown};
    use serde_json::json;
    // .72 is the router MAC accepted at leaf2. A frame sent to .99
    // decapsulates at the same tunnel end but fails its router MAC check.
    for (macs, expected) in [
        (&["0000.5e00.5372"][..], Deliver),
        (&["0000.5e00.5399"], Drop),
        (&["0000.5e00.5372", "0000.5e00.5399"], Unknown),
        (&["0000.5e00.5399", "0000.5e00.5372"], Unknown),
        (&["0000.5e00.5372", "0000.5e00.5372"], Deliver),
    ] {
        let o = Opts::default();
        let inputs = [1u8, 2].into_iter().map(|n| {
            let mut rows = sections(n, &o);
            if n == 1 {
                let mut peers = vec![json!({"if-name":"nve1","peer-ip":"192.0.2.9","peer-state":"Init"})];
                peers.extend(macs.iter().map(|mac| {
                    json!({"if-name":"nve1","peer-ip":"192.0.2.2","peer-state":"Up","router-mac":mac})
                }));
                let state = json!({"TABLE_nve_peers":{"ROW_nve_peers":peers}});
                rows.get_mut("nve_peers").unwrap().0 = serde_json::to_vec(&state).unwrap();
            }
            Input::Nxos {
                name: format!("leaf{n}"),
                config: config(n, &o).into_bytes(),
                file: format!("leaf{n}/config"),
                collected: collected(n, &o),
                sections: rows,
            }
        }).collect();
        let a = run(&assemble(inputs).builder.build().unwrap());
        assert_eq!(a.branch_count(), 1);
        let b = a.branches().next().unwrap();
        assert_eq!(b.verdict.kind(), expected, "{:#?}", show(&a));
        let encap = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "leaf1/vxlan/encap-l3")
            .unwrap();
        for row in 2..=macs.len() as u32 + 1 {
            assert!(
                encap
                    .provenance
                    .contains(&SourceSpan::row("leaf1/nve_peers", row))
            );
        }
        if expected == Unknown {
            assert!(
                encap
                    .reason
                    .detail
                    .contains("conflicting router MACs for NVE peer 192.0.2.2")
            );
        }
        if expected == Deliver {
            let reply = a.reply_of(0).unwrap();
            assert_eq!(reply.branch_count(), 1);
            assert_eq!(reply.verdict().unwrap().kind(), Deliver);
        } else {
            assert!(a.reply_for(&b).is_none());
        }
    }
}

const CLIENT: &str = "198.51.100.11";
const HOST: &str = "203.0.113.12";
const CLIENT6: &str = "2001:db8:10::11";
const HOST6: &str = "2001:db8:20::11";

/// The IPv4 host has one local attachment and a Type 2 route. IPv6 uses
/// a different port on a local VLAN without a layer 2 VNI. Only the Type 5
/// route can carry traffic for that subnet between leaves.
fn mixed_leaves(attachment: bool, advertise: bool) -> Vec<Input> {
    let mut inputs = dual_stack_leaves(advertise, "65000:60001");
    for (n, input) in (1u8..=2).zip(&mut inputs) {
        let Input::Nxos {
            name,
            config: bytes,
            collected: c,
            sections: state,
            ..
        } = input
        else {
            unreachable!()
        };
        let v6 = if n == 1 { CLIENT6 } else { HOST6 };
        let mac = format!("00:00:5e:00:53:2{n}");
        let ipv6 = format!("  ipv6 address 2001:db8:{n}0::1/64\n");
        let sample = config(n, &Opts::default());
        let evis = sample
            .split_once("\nevpn\n")
            .unwrap()
            .1
            .split_once("router bgp")
            .unwrap()
            .0;
        let mut cfg = String::from_utf8(bytes.clone())
            .unwrap()
            .replace("vlan 1,10,20,3001\n", "vlan 1,10,20,30,3001\n")
            .replace(&ipv6, "")
            .replace("router bgp 65000", &format!("evpn\n{evis}router bgp 65000"));
        cfg.push_str(&format!(
            "interface Vlan30\n  no shutdown\n  vrf member RED\n{ipv6}interface Ethernet1/6\n  switchport\n  switchport access vlan 30\n  no shutdown\n"
        ));
        let raw = &mut state.get_mut("interfaces").unwrap().0;
        let mut table: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let rows = table["TABLE_interface"]["ROW_interface"]
            .as_array_mut()
            .unwrap();
        for port in ["Ethernet1/6", "Vlan30"] {
            rows.push(serde_json::json!({"interface":port,"admin_state":"up","state":"up","svi_admin_state":"up","svi_line_proto":"up"}));
        }
        if n == 2 && !attachment {
            rows.iter_mut()
                .find(|r| r["interface"] == "Ethernet1/5")
                .unwrap()["state"] = "down".into();
            c.neighbours.retain(|r| r.ip != HOST);
            c.macs.clear();
        }
        *raw = serde_json::to_vec(&table).unwrap();
        c.links
            .push(link(name, "Vlan30", &format!("00:00:5e:00:53:8{n}"), 4));
        c.macs.push(mac_row(name, 30, &mac, "Eth1/6", 1));
        c.neighbours.retain(|r| r.ip != v6);
        c.neighbours.push(arp(name, "Vlan30", v6, &mac, 2));
        let local = format!("2001:db8:{n}0::/64");
        c.routes
            .iter_mut()
            .find(|r| r.prefix == local.as_str())
            .unwrap()
            .interface = Some("Vlan30".into());
        if n == 1 {
            // The discard makes a stale Type 2 installation visible on the packet.
            cfg = cfg.replace(
                "vrf context RED\n",
                "vrf context RED\n  ip route 203.0.113.0/25 Null0\n",
            );
            c.routes.push(route(
                name,
                10,
                "RED",
                "203.0.113.0/25",
                "static",
                None,
                Some("Null0"),
            ));
        }
        if n == 2 || attachment {
            let (host, peer) = far(n);
            c.routes.push(route(
                name,
                8,
                "RED",
                &format!("{host}/32"),
                "bgp-65000",
                Some(peer),
                None,
            ));
            state.insert(
                "rib".into(),
                sections(n, &Opts::default()).remove("rib").unwrap(),
            );
        } else {
            state.insert(
                "rib".into(),
                (
                    br#"{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"RED"}]}}"#.to_vec(),
                    format!("{name}/rib"),
                ),
            );
        }
        *bytes = cfg.into_bytes();
    }
    inputs
}

fn imports(e: &Estate, attachment: bool, advertise: bool) {
    use rsim_routing::bgp::{Family, overlay_candidates, remote_macs};
    let b = e.bgp_routing.as_ref().unwrap();
    let result = b.result.as_deref().unwrap().as_ref().unwrap();
    let overlay = overlay_candidates(result, &b.input.processes);
    let macs = remote_macs(result, &b.input.processes);
    for (device, prefix, family, peer, installed) in [
        (
            "leaf1",
            "203.0.113.12/32",
            Family::EvpnMacIp,
            "192.0.2.2",
            attachment,
        ),
        (
            "leaf1",
            "2001:db8:20::/64",
            Family::EvpnIpPrefix,
            "192.0.2.2",
            advertise,
        ),
        (
            "leaf2",
            "198.51.100.11/32",
            Family::EvpnMacIp,
            "192.0.2.1",
            true,
        ),
        (
            "leaf2",
            "2001:db8:10::/64",
            Family::EvpnIpPrefix,
            "192.0.2.1",
            true,
        ),
    ] {
        let prefix: rsim_core::Prefix = prefix.parse().unwrap();
        let rows = overlay
            .get(&(device.into(), "RED".into()))
            .into_iter()
            .flatten()
            .filter(|o| o.prefix == prefix)
            .collect::<Vec<_>>();
        assert_eq!(
            rows.len(),
            usize::from(installed),
            "{device} {prefix} {overlay:?} {:?}",
            b.gaps
        );
        if installed {
            assert_eq!(rows[0].tunnel_ends, [ip(peer)]);
            assert!(!rows[0].spans.is_empty());
            assert!(
                result
                    .groups
                    .iter()
                    .flat_map(|g| &g.keys)
                    .any(|k| k.prefix == prefix && k.family == family)
            );
        }
    }
    for (device, mac, vni, peer, installed) in [
        ("leaf1", HOST2, 10020, "192.0.2.2", attachment),
        ("leaf2", HOST1, 10010, "192.0.2.1", true),
    ] {
        let rows = macs
            .get(device)
            .into_iter()
            .flatten()
            .filter(|r| r.mac == mac_bytes(mac))
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), usize::from(installed), "{device} {macs:?}");
        if installed {
            assert_eq!(rows[0].vni, vni);
            assert_eq!(rows[0].tunnel_end, Ok(ip(peer)));
            assert!(!rows[0].spans.is_empty());
        }
    }
}

fn requests(t: &Twin) -> [Answer; 3] {
    [(CLIENT, HOST), (CLIENT6, HOST6), (HOST6, CLIENT6)].map(|(src, dst)| {
        let h = Header::request(ip(src), ip(dst), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443);
        Executor::new(t).run(&Query::path(t, &h)).unwrap()
    })
}

fn direction(a: &Answer, src: &str, dst: &str, delivered: bool, reply: bool) {
    let (to, prefix) = match dst {
        HOST => (2, "203.0.113.12/32"),
        CLIENT => (1, "198.51.100.11/32"),
        HOST6 => (2, "2001:db8:20::/64"),
        CLIENT6 => (1, "2001:db8:10::/64"),
        _ => unreachable!(),
    };
    let from = 3 - to;
    let (sport, dport) = if reply { (443, 40000) } else { (40000, 443) };
    let tuple = |h: &Header| {
        assert_eq!(h.src_ip, FieldValue::Known(ip(src)));
        assert_eq!(h.dst_ip, FieldValue::Known(ip(dst)));
        assert_eq!(h.src_port, FieldValue::Known(sport));
        assert_eq!(h.dst_port, FieldValue::Known(dport));
        assert_eq!(h.protocol, FieldValue::Known(PROTO_TCP));
    };
    assert_eq!(a.branch_count(), 1, "{src} {dst} {:?}", show(a));
    let b = a.branches().next().unwrap();
    let end = b.packets.witness().unwrap();
    tuple(&end.original);
    tuple(&end.current);
    assert!(end.current.encap.is_empty());
    let encap = b
        .steps
        .iter()
        .find(|s| s.function.as_str().ends_with("/vxlan/encap-l3"));
    let route = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == format!("leaf{from}/route"))
        .unwrap_or_else(|| panic!("{src} {dst} {:?} {:?}", show(a), b.verdict));
    if delivered {
        assert_eq!(b.verdict.kind(), VerdictKind::Deliver, "{:?}", show(a));
        assert!(route.reason.detail.contains(prefix), "{route:?}");
        assert!(
            route
                .reason
                .detail
                .contains(&format!("VRF RED via 192.0.2.{to} on nve1")),
            "{route:?}"
        );
        let outer = encap.unwrap().output.witness().unwrap().current;
        assert_eq!(
            outer.encap,
            [rsim_core::Encap::Vxlan {
                src: ip(&format!("192.0.2.{from}")),
                dst: ip(&format!("192.0.2.{to}")),
                vni: 50001
            }]
        );
        tuple(outer.inner.as_deref().unwrap());
        let decap = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == format!("leaf{to}/vxlan-decap-l3"))
            .unwrap();
        tuple(&decap.output.witness().unwrap().current);
    } else {
        assert_eq!(b.verdict.kind(), VerdictKind::Drop, "{:?}", show(a));
        assert!(encap.is_none() && a.reply_for(&b).is_none());
        let reason = if dst == HOST {
            "203.0.113.0/25"
        } else {
            "no route in VRF RED"
        };
        assert!(route.reason.detail.contains(reason), "{route:?}");
    }
}

fn outcomes(answers: &[Answer; 3], attachment: bool, advertise: bool) {
    for (a, (src, dst, forward, back)) in answers.iter().zip([
        (CLIENT, HOST, attachment, true),
        (CLIENT6, HOST6, advertise, true),
        (HOST6, CLIENT6, true, advertise),
    ]) {
        direction(a, src, dst, forward, false);
        if forward {
            direction(a.reply_of(0).unwrap(), dst, src, back, true);
        }
    }
}

/// VLAN 30 belongs to RED but uses a physical gateway on each leaf.
/// Removing an anycast MAC from VLANs 10 and 20 cannot affect this path.
#[test]
fn losing_the_anycast_mac_leaves_a_third_svi_intact_in_both_directions() {
    let anycast = Opts::default().anycast_line;
    for missing in [
        [false, false],
        [true, false],
        [false, true],
        [true, true],
        [false, false],
    ] {
        let mut inputs = mixed_leaves(true, true);
        for (input, remove) in inputs.iter_mut().zip(missing) {
            let Input::Nxos { config, .. } = input else {
                unreachable!()
            };
            let cfg = std::str::from_utf8(config).unwrap();
            assert!(cfg.contains(anycast));
            if remove {
                *config = cfg.replace(anycast, "").into_bytes();
            }
        }
        let twin = assemble(inputs).builder.build().unwrap();
        let [v4, left, right] = requests(&twin);
        if missing[0] {
            assert_eq!(v4.verdict().unwrap().kind(), VerdictKind::Unknown);
            assert!(has(&show(&v4)[0].1, "leaf1/host/Ethernet1/5 no gateway"));
            assert!(v4.replies.is_empty());
        } else {
            direction(&v4, CLIENT, HOST, true, false);
            let reply = v4.reply_of(0).unwrap();
            if missing[1] {
                assert_eq!(reply.verdict().unwrap().kind(), VerdictKind::Unknown);
                assert!(has(&show(reply)[0].1, "leaf2/host/Ethernet1/5 no gateway"));
            } else {
                direction(reply, HOST, CLIENT, true, true);
            }
        }
        for (answer, from, src, dst) in [(&left, 1, CLIENT6, HOST6), (&right, 2, HOST6, CLIENT6)] {
            let reply = answer.reply_of(0).unwrap();
            direction(answer, src, dst, true, false);
            direction(reply, dst, src, true, true);
            for (a, n) in [(answer, from), (reply, 3 - from)] {
                let leaf = format!("leaf{n}");
                let b = a.branches().next().unwrap();
                let host = &b.steps[0];
                assert_eq!(host.function.as_str(), format!("{leaf}/host/Ethernet1/6"));
                assert!(
                    host.reason
                        .detail
                        .contains(&format!("to the gateway 00:00:5e:00:53:8{n}"))
                );
                assert!(host.provenance.contains(&row_span(&leaf, "links", "b4", 4)));
            }
        }
    }
}

#[test]
fn type_two_and_five_withdraw_independently_in_one_tenant_and_restore() {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    use rsim_test_support::delta;
    let inputs = mixed_leaves(true, true);
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::from([(("leaf2".into(), "config".into()), "base".into())]);
    let twin = assemble(inputs.clone()).builder.build().unwrap();
    let base = assemble_base(inputs.clone(), &sessions, &twin).unwrap();
    let original = requests(&twin);
    outcomes(&original, true, true);
    let down = Layer::parse("link-down leaf2:Ethernet1/5").unwrap();
    let Input::Nxos { config, .. } = &mixed_leaves(true, false)[1] else {
        unreachable!()
    };
    let withdraw = Layer::Source(SourcePatch::ReplaceSection {
        device: "leaf2".into(),
        section: "config".into(),
        base_blob_hash: "base".into(),
        text: String::from_utf8(config.clone()).unwrap(),
    });
    for (layers, attachment, advertise) in [
        (vec![down.clone()], false, true),
        (vec![down.clone(), withdraw.clone()], false, false),
        (vec![withdraw.clone()], true, false),
        (vec![withdraw, down], false, false),
        (vec![], true, true),
    ] {
        let fresh = assemble_scenario(inputs.clone(), &sessions, &hashes, &layers).unwrap();
        let held = assemble_scenario_on(&base, &twin, inputs.clone(), &sessions, &hashes, &layers)
            .unwrap();
        assert!(delta::same(&fresh, &held, &twin).is_some());
        let observed = assemble(mixed_leaves(attachment, advertise));
        let answers = [fresh, held, observed].map(|estate| {
            imports(&estate, attachment, advertise);
            let a = requests(&estate.builder.build().unwrap());
            outcomes(&a, attachment, advertise);
            a
        });
        for (f, h) in answers[0].iter().zip(&answers[1]) {
            delta::same_path(f, h);
        }
    }
    for (first, last) in original.iter().zip(requests(&twin)) {
        delta::same_path(first, &last);
    }
}
