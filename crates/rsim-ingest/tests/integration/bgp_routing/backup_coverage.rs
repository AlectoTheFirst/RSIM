use super::*;
use rsim_core::{ReasonCode, Verdict, VerdictKind};
use rsim_ingest::bgp::{Outcome, SessionSections};
use rsim_ingest::bgp_routes::{Direction, ROUTES};

fn check_withdrawal(
    devices: Vec<Input>,
    tables: BTreeMap<String, SessionSections>,
    device: &str,
    port: &str,
    expected: Outcome,
) {
    let snapshot = assemble_with(devices.clone(), &tables);
    assert_eq!(
        row(&snapshot, device, "198.51.100.128/25").0,
        Category::Seeded
    );
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    let layers = [Layer::parse(&format!(
        "external-route withdraw {device} default 203.0.113.2 198.51.100.128/25"
    ))
    .unwrap()];
    let hashes = BTreeMap::new();
    let fresh = estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
    let held =
        estate::assemble_scenario_on(&base, &twin, devices, &tables, &hashes, &layers).unwrap();
    delta::same(&fresh, &held, &twin);
    for e in [fresh, held] {
        let backup = e.bgp_coverage[device]
            .commands
            .iter()
            .find(|c| c.peer == ip("203.0.113.3") && c.direction == Direction::Accepted)
            .unwrap();
        assert_eq!(backup.outcome, expected);
        let t = e.builder.build().unwrap();
        let packet = |dst: &str| {
            let h = Header::request(ip("203.0.113.70"), ip(dst), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let q = Query::path(&t, &h).with_ingress(device, port);
            Executor::new(&t).run(&q).unwrap()
        };
        assert_eq!(
            packet("203.0.113.129").verdict().unwrap().kind(),
            VerdictKind::Drop
        );
        let a = packet("198.51.100.130");
        if expected == Outcome::Complete {
            assert!(a.branches().flat_map(|b| b.steps).any(|s| {
                s.function.as_str() == "n1/route" && s.reason.detail.contains("via 203.0.113.3")
            }));
            continue;
        }
        assert!(a.reply_of(0).is_none());
        if expected == Outcome::CompleteEmpty {
            assert_eq!(a.verdict().unwrap().kind(), VerdictKind::Drop);
        } else {
            let Verdict::Unknown(reason) = a.verdict().unwrap() else {
                panic!("{device} {:?}", a.verdict());
            };
            assert_eq!(reason.code, ReasonCode::IncompleteTable, "{reason:?}");
            assert!(reason.detail.contains("203.0.113.3"), "{reason:?}");
            if expected == Outcome::Partial {
                assert!(
                    reason.detail.contains("partial accepted table"),
                    "{reason:?}"
                );
                // The primary peer has two received rows and one accepted row.
                let accepted = rsim_core::SourceSpan::row("n1/bgp_routes", 4);
                let route = a
                    .branches()
                    .flat_map(|b| b.steps)
                    .find(|s| s.function.as_str() == "n1/route")
                    .unwrap();
                assert!(
                    route.provenance.contains(&accepted),
                    "{:?}",
                    route.provenance
                );
            }
        }
    }
}

#[test]
fn a_partial_accepted_backup_contradicts_an_empty_received_table() {
    crate::cases::check!(
        a_partial_accepted_backup_contradicts_an_empty_received_table_case,
        a_cut_xr_backup_row_cannot_expose_a_default_or_prove_isolation,
    );
}

fn a_partial_accepted_backup_contradicts_an_empty_received_table_case() {
    for default in [false, true] {
        let mut config = fixture("n1-config.txt").replace("203.0.113.1/30", "203.0.113.1/29")
            + "  neighbor 203.0.113.3\n    remote-as 64498\n    address-family ipv4 unicast\n";
        if default {
            config = config.replace("feature bgp", "feature bgp\nip route 0.0.0.0/0 Null0");
        }
        let mut devices = inputs_with(&config, &fixture("x1-config.txt"));
        let Input::Nxos { collected, .. } = &mut devices[0] else {
            unreachable!()
        };
        collected
            .routes
            .iter_mut()
            .find(|r| r.prefix == "203.0.113.0/30")
            .unwrap()
            .prefix = "203.0.113.0/29".into();
        if default {
            let mut discard = collected
                .routes
                .iter()
                .find(|r| r.prefix == "203.0.113.128/26")
                .unwrap()
                .clone();
            discard.prefix = "0.0.0.0/0".into();
            discard.span = row_span("n1", "routes", "b1", 9);
            collected.routes.push(discard);
        }
        for expected in [Outcome::Partial, Outcome::Complete] {
            let tables = n1_section(|v| {
                let mut copy = v.clone();
                let rows = received_rows(&mut copy);
                if expected == Outcome::Complete {
                    rows.retain(|row| row["ipprefix"] == "198.51.100.128/25");
                }
                for row in rows {
                    if row["ipprefix"] == "198.51.100.128/25" {
                        let path = &mut row["TABLE_path"]["ROW_path"][0];
                        path["ipnexthop"] = "203.0.113.3".into();
                        path["best"] = "false".into();
                        path["aspath"] = "64498".into();
                    } else {
                        row.as_object_mut().unwrap().remove("TABLE_path");
                    }
                }
                v["default"]["203.0.113.3"] = serde_json::json!({
                    "received-routes":{"answer":{}},
                    "routes":copy["default"]["203.0.113.2"]["received-routes"]
                });
            });
            check_withdrawal(devices.clone(), tables, "n1", "Ethernet1/3", expected);
        }
    }
}

fn a_cut_xr_backup_row_cannot_expose_a_default_or_prove_isolation() {
    for default in [false, true] {
        let mut config = String::from(
            "hostname x1
interface TenGigE0/0/0/0
 ipv4 address 203.0.113.1 255.255.255.248
!
interface TenGigE0/0/0/1
 ipv4 address 203.0.113.65 255.255.255.192
!
router static
 address-family ipv4 unicast
  203.0.113.128/26 Null0
",
        );
        let mut rib = String::from(
            "VRF: default
C    203.0.113.0/29 is directly connected, 1d00h, TenGigE0/0/0/0
L    203.0.113.1/32 is directly connected, 1d00h, TenGigE0/0/0/0
C    203.0.113.64/26 is directly connected, 1d00h, TenGigE0/0/0/1
L    203.0.113.65/32 is directly connected, 1d00h, TenGigE0/0/0/1
S    203.0.113.128/26 is directly connected, 1d00h, Null0
B    198.51.100.128/25 [20/0] via 203.0.113.2, 1d00h
",
        );
        if default {
            config.push_str("  0.0.0.0/0 Null0\n");
            rib.push_str("S    0.0.0.0/0 is directly connected, 1d00h, Null0\n");
        }
        config.push_str(
            " !
!
route-policy PASS
  pass
end-policy
!
router bgp 64502
 bgp router-id 203.0.113.1
 address-family ipv4 unicast
 !
",
        );
        for (host, asn) in [(2, 64499), (3, 64498)] {
            config.push_str(&format!(
                " neighbor 203.0.113.{host}
  remote-as {asn}
  address-family ipv4 unicast
   route-policy PASS in
   route-policy PASS out
  !
 !
"
            ));
        }
        config.push_str("!\nend\n");
        let xr = Input::Iosxr {
            name: "x1".into(),
            file: "x1/config".into(),
            config: config.into_bytes(),
            collected: Collected::default(),
            sections: BTreeMap::from([("rib".into(), (rib.into_bytes(), "x1/rib".into()))]),
        };
        for (body, expected) in [
            (" *>  198.51.", Outcome::Failed),
            (" *>  198", Outcome::Failed),
            ("Processed 0 prefixes, 0 paths", Outcome::CompleteEmpty),
        ] {
            let text = format!(
                "NEIGHBOR: default 203.0.113.3 routes\n   Network            Next Hop            Metric LocPrf Weight Path\n{body}\n"
            );
            let tables = BTreeMap::from([(
                "x1".into(),
                BTreeMap::from([(
                    ROUTES.into(),
                    Section::Fresh(text.into_bytes(), "x1/bgp_routes".into()),
                )]),
            )]);
            check_withdrawal(vec![xr.clone()], tables, "x1", "TenGigE0/0/0/1", expected);
        }
    }
}
