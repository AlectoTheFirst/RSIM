//! ADD-PATH is negotiated separately for each advertised family.
use rsim_core::{Header, PROTO_TCP, Verdict};
use rsim_engine::{Executor, Query};
use rsim_guard::Category;
use rsim_ingest::bgp::{Collected as Section, Outcome};
use rsim_ingest::bgp_routes::ROUTES;
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Estate, Input};
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_test_support::delta;
use serde_json::json;
use std::collections::BTreeMap;
use std::net::IpAddr;

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

#[test]
fn nxos_additional_paths_edit_only_invalidates_the_selected_family() {
    let v4 = "203.0.113.2";
    let v6 = "2001:db8:1::2";
    let config = format!(
        "hostname edge
feature bgp
interface Ethernet1/1
  no switchport
  ip address 203.0.113.1/30
  ipv6 address 2001:db8:1::1/64
  no shutdown
interface Ethernet1/2
  no switchport
  ip address 192.0.2.1/24
  ipv6 address 2001:db8:3::1/64
  no shutdown
router bgp 64501
  router-id 192.0.2.1
  neighbor {v4}
    remote-as 64499
    address-family ipv4 unicast
  neighbor {v6}
    remote-as 64499
    address-family ipv6 unicast
"
    );
    let rows = [
        ("203.0.113.0/30", "direct", None, "Ethernet1/1"),
        ("2001:db8:1::/64", "direct", None, "Ethernet1/1"),
        ("2001:db8:1::1/128", "local", None, "Ethernet1/1"),
        ("2001:db8:3::1/128", "local", None, "Ethernet1/2"),
        ("192.0.2.0/24", "direct", None, "Ethernet1/2"),
        ("2001:db8:3::/64", "direct", None, "Ethernet1/2"),
        ("198.51.100.128/25", "bgp", Some(v4), "Ethernet1/1"),
        ("2001:db8:2::/64", "bgp", Some(v6), "Ethernet1/1"),
    ];
    let devices = vec![Input::Nxos {
        name: "edge".into(),
        file: "edge/config".into(),
        config: config.clone().into_bytes(),
        sections: BTreeMap::from([("rib_ipv6".into(), (b"{}".to_vec(), "edge/rib_ipv6".into()))]),
        collected: Collected {
            routes: rows
                .into_iter()
                .enumerate()
                .map(|(i, (prefix, protocol, hop, interface))| RouteRow {
                    vrf: "default".into(),
                    prefix: prefix.into(),
                    protocol: protocol.into(),
                    selected: true,
                    next_hop: hop.map(Into::into),
                    interface: Some(interface.into()),
                    kind: None,
                    active: None,
                    span: row_span("edge", "routes", "b1", i as u64),
                    distance: None,
                    metric: None,
                })
                .collect(),
            ..Collected::default()
        },
    }];
    let received = |peer: &str, prefix: &str, afi: &str, name: &str| {
        let path = json!({"aspath":"64499","best":"true","community":"64499:1","ipnexthop":peer,"localpref":"100","metric":"0","origin":"i","weight":"0"});
        let row = json!({"ipprefix":prefix,"TABLE_path":{"ROW_path":[path]}});
        let safi = json!({"safi":"1","af-name":name,"TABLE_prefix":{"ROW_prefix":[row]}});
        let family = json!({"afi":afi,"TABLE_safi":{"ROW_safi":[safi]}});
        json!({"received-routes":{"answer":{"TABLE_vrf":{"ROW_vrf":[{"vrf-name":"default","TABLE_afi":{"ROW_afi":[family]}}]}}}})
    };
    let data = json!({"default":{
        (v4):received(v4,"198.51.100.128/25","1","IPv4 Unicast"),
        (v6):received(v6,"2001:db8:2::/64","2","IPv6 Unicast")
    }});
    let tables = BTreeMap::from([(
        "edge".into(),
        BTreeMap::from([(
            ROUTES.into(),
            Section::Fresh(data.to_string().into_bytes(), "edge/bgp_routes".into()),
        )]),
    )]);
    let snapshot = estate::assemble_with(devices.clone(), &tables);
    for prefix in ["198.51.100.128/25", "2001:db8:2::/64"] {
        let row = snapshot.guard["edge"]
            .iter()
            .find(|r| r.vrf == "default" && r.prefix.to_string() == prefix)
            .unwrap();
        assert_eq!(
            row.category,
            Category::Seeded,
            "{row:?} {:?}",
            snapshot.bgp_routing.as_ref().unwrap().gaps
        );
    }
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    let hashes = BTreeMap::from([(("edge".into(), "config".into()), "original".into())]);
    let command = "capability additional-paths receive";
    for affected in [Some("ipv4"), Some("ipv6"), None] {
        let layers = affected.map(|af| {
            let line = format!("    address-family {af} unicast");
            Layer::Source(SourcePatch::ReplaceSection {
                device: "edge".into(),
                section: "config".into(),
                base_blob_hash: "original".into(),
                text: config.replace(&line, &format!("{line}\n      {command}")),
            })
        });
        let full = estate::assemble_scenario(devices.clone(), &tables, &hashes, layers.as_slice())
            .unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &twin,
            devices.clone(),
            &tables,
            &hashes,
            layers.as_slice(),
        )
        .unwrap();
        assert!(delta::same(&full, &held, &twin).is_some());
        let check = |e: Estate| {
            let evidence = &e.bgp_coverage["edge"];
            assert_eq!(evidence.commands.len(), 2);
            for (address, family) in [(v4, "ipv4-unicast"), (v6, "ipv6-unicast")] {
                let cmd = evidence
                    .commands
                    .iter()
                    .find(|c| c.peer == ip(address))
                    .unwrap();
                assert_eq!(cmd.vrf, "default");
                assert_eq!(cmd.direction, rsim_ingest::bgp_routes::Direction::Received);
                assert_eq!(cmd.family_name(), family);
                assert_eq!(cmd.paths, 1);
            }
            assert!(
                evidence
                    .commands
                    .iter()
                    .all(|c| c.outcome == Outcome::Complete)
            );
            let gaps = &e.bgp_routing.as_ref().unwrap().gaps;
            assert_eq!(
                gaps.values().flatten().any(|g| g.contains(command)),
                affected.is_some(),
                "{gaps:?}"
            );
            let t = e.builder.build().unwrap();
            [
                ("ipv4", "192.0.2.7", "198.51.100.130", v4),
                ("ipv6", "2001:db8:3::7", "2001:db8:2::130", v6),
            ]
            .map(|(af, src, dst, hop)| {
                let h = Header::request(ip(src), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let q = Query::path(&t, &h).with_ingress("edge", "Ethernet1/2");
                let a = Executor::new(&t).run(&q).unwrap();
                assert_eq!(a.branch_count(),1);
                for (i, b) in a.branches().enumerate() {
                    let route = b
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "edge/route")
                        .unwrap();
                    if affected == Some(af) {
                        assert!(
                            matches!(b.verdict,Verdict::Unknown(r) if r.detail.contains(command)),
                            "{af} {b:?}"
                        );
                        assert!(!route.reason.detail.contains("via "));
                    } else {
                        assert!(
                            route
                                .reason
                                .detail
                                .contains(&format!("via {hop} on Ethernet1/1")),
                            "{af} {route:?}"
                        );
                        assert!(matches!(b.verdict, Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable && r.detail.contains(hop)),"{b:?}");
                    }
                    assert!(a.reply_of(i).is_none());
                }
                a
            })
        };
        let baseline = check(full);
        let incremental = check(held);
        for (a, b) in baseline.iter().zip(&incremental) {
            delta::same_path(a, b);
        }
    }
}
