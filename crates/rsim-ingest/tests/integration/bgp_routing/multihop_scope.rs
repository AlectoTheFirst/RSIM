//! Scope transport evidence to the families of the affected session.
use super::*;
use rsim_core::Verdict;
use rsim_ingest::bgp::SessionSections;

fn both_families() -> (String, Vec<Input>, BTreeMap<String, SessionSections>) {
    let v6 = "2001:db8:1::2";
    let config = fixture("n1-config.txt")
        .replace(
            "  ip address 203.0.113.1/30",
            "  ip address 203.0.113.1/30\n  ipv6 address 2001:db8:1::1/64",
        )
        .replace(
            "  ip address 203.0.113.65/26",
            "  ip address 203.0.113.65/26\n  ipv6 address 2001:db8:3::1/64",
        )
        + &format!("  neighbor {v6}\n    remote-as 64499\n    address-family ipv6 unicast\n");
    let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
    let Input::Nxos {
        collected,
        sections,
        ..
    } = &mut devices[0]
    else {
        unreachable!()
    };
    sections.insert("rib_ipv6".into(), (b"{}".to_vec(), "n1/rib_ipv6".into()));
    for (prefix, protocol, hop, interface) in [
        ("2001:db8:1::/64", "direct", None, "Ethernet1/2"),
        ("2001:db8:1::1/128", "local", None, "Ethernet1/2"),
        ("2001:db8:3::/64", "direct", None, "Ethernet1/3"),
        ("2001:db8:3::1/128", "local", None, "Ethernet1/3"),
        ("2001:db8:2::/64", "bgp-64501", Some(v6), "Ethernet1/2"),
    ] {
        let mut row = collected.routes[0].clone();
        row.prefix = prefix.into();
        row.protocol = protocol.into();
        row.next_hop = hop.map(Into::into);
        row.interface = Some(interface.into());
        row.span = row_span("n1", "routes", "b1", collected.routes.len() as u64);
        collected.routes.push(row);
    }
    let tables = n1_section(|v| {
        let mut copy = v["default"]["203.0.113.2"]["received-routes"].clone();
        let afi = &mut copy["answer"]["TABLE_vrf"]["ROW_vrf"][0]["TABLE_afi"]["ROW_afi"][0];
        afi["afi"] = "2".into();
        let safi = &mut afi["TABLE_safi"]["ROW_safi"][0];
        safi["af-name"] = "IPv6 Unicast".into();
        let rows = safi["TABLE_prefix"]["ROW_prefix"].as_array_mut().unwrap();
        rows.truncate(1);
        rows[0]["ipprefix"] = "2001:db8:2::/64".into();
        rows[0]["TABLE_path"]["ROW_path"][0]["ipnexthop"] = v6.into();
        v["default"][v6] = serde_json::json!({"received-routes":copy});
    });
    (config, devices, tables)
}

fn scope(command: &str) {
    let (config, inputs, tables) = both_families();
    let snapshot = assemble_with(inputs.clone(), &tables);
    for prefix in ["198.51.100.128/25", "2001:db8:2::/64"] {
        assert!(
            installed(&snapshot, "n1").contains(&prefix.to_string()),
            "{prefix} {:?}",
            gaps(&snapshot)
        );
    }
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(inputs.clone(), &tables, &twin).unwrap();
    let hashes = BTreeMap::from([(("n1".into(), "config".into()), "original".into())]);
    let paths = [
        ("203.0.113.2", "203.0.113.70", "198.51.100.130"),
        ("2001:db8:1::2", "2001:db8:3::70", "2001:db8:2::130"),
    ];
    for target in ["203.0.113.2", "2001:db8:1::2"] {
        let line = format!("  neighbor {target}\n    remote-as 64499");
        assert!(config.contains(&line));
        let layers = [Layer::Source(SourcePatch::ReplaceSection {
            device: "n1".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text: config.replace(&line, &format!("{line}\n    {command}")),
        })];
        let full = estate::assemble_scenario(inputs.clone(), &tables, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, inputs.clone(), &tables, &hashes, &layers)
                .unwrap();
        assert!(delta::same(&full, &held, &twin).is_some());
        let [a, b] = [full, held].map(|e| {
            assert!(
                gaps(&e).iter().any(|g| g.contains(command)),
                "{target} {:?}",
                gaps(&e)
            );
            let t = e.builder.build().unwrap();
            paths.map(|(peer, src, dst)| {
                let h = Header::request(ip(src), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
                let answer = Executor::new(&t).run(&q).unwrap();
                assert_eq!(answer.branch_count(), 1, "{answer:?}");
                let branch = answer.branches().next().unwrap();
                let route = branch
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "n1/route")
                    .unwrap();
                let Verdict::Unknown(reason) = branch.verdict else {
                    panic!("{branch:?}")
                };
                if target == peer {
                    assert!(reason.detail.contains(command), "{target} {branch:?}");
                    assert!(!route.reason.detail.contains("via "), "{route:?}");
                } else {
                    assert!(
                        route
                            .reason
                            .detail
                            .contains(&format!("via {peer} on Ethernet1/2")),
                        "{target} {branch:?}"
                    );
                }
                assert!(answer.reply_of(0).is_none());
                answer
            })
        });
        for (one, two) in a.iter().zip(&b) {
            delta::same_path(one, two);
        }
    }
}

#[test]
fn multihop_edit_preserves_the_unrelated_family() {
    crate::cases::check!(
        multihop_edit_preserves_the_unrelated_family_case,
        ttl_security_edit_preserves_the_unrelated_family,
    );
}

fn multihop_edit_preserves_the_unrelated_family_case() {
    scope("ebgp-multihop 5");
}

fn ttl_security_edit_preserves_the_unrelated_family() {
    scope("ttl-security hops 1");
}
