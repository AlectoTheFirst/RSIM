use super::*;
use rsim_core::{ReasonCode, Verdict};
use rsim_ingest::control::SessionState;
use rsim_routing::bgp::{ConvergenceKind, Resolution};

const PORT: &str = "TenGigE0/0/0/0";
const PEER: &str = "203.0.113.130";
const DEST: &str = "10.1.0.1";

fn router(name: &str, config: String, rib: String) -> Input {
    Input::Iosxr {
        name: name.into(),
        config: config.into_bytes(),
        file: format!("{name}/config"),
        collected: Collected::default(),
        sections: BTreeMap::from([("rib".to_string(), (rib.into_bytes(), format!("{name}/rib")))]),
    }
}

fn rib(name: &str) -> String {
    fixture(&format!("{name}-rib.txt"))
        .lines()
        .filter(|l| !l.starts_with("B "))
        .map(|line| format!("{line}\n"))
        .collect()
}

fn with_peer(config: &str, asn: u32, policy: &str) -> String {
    config.replace("router bgp 64502", &format!("{policy}\n!\nrouter bgp 64502"))
        .replace("!\nend\n", &format!(" neighbor {PEER}\n  remote-as {asn}\n  update-source Loopback0\n  address-family ipv4 unicast\n   route-policy BACKUP in\n   route-policy PASS out\n  !\n !\n!\nend\n"))
}

fn edit(devices: Vec<Input>, device: &str, text: String) -> [Estate; 2] {
    let sections = BTreeMap::new();
    let hashes = BTreeMap::from([((device.into(), "config".into()), "base".into())]);
    let layers = [Layer::Source(SourcePatch::ReplaceSection {
        device: device.into(),
        section: "config".into(),
        base_blob_hash: "base".into(),
        text,
    })];
    let twin = assemble(devices.clone()).builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &sections, &twin);
    let fresh = estate::assemble_scenario(devices.clone(), &sections, &hashes, &layers).unwrap();
    let held =
        estate::assemble_scenario_on(&base, &twin, devices, &sections, &hashes, &layers).unwrap();
    delta::same(&fresh, &held, &twin).unwrap();
    [fresh, held]
}

fn packet(twin: &rsim_engine::Twin, router: &str, address: &str) -> Answer {
    let header = Header::request(ip("198.51.100.200"), ip(address), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22);
    let query = Query::path(twin, &header).with_ingress(router, PORT);
    Executor::new(twin).run(&query).unwrap()
}

fn assert_import(answer: &Answer, router: &str, affected: bool) {
    let branch = answer.branches().next().unwrap();
    let step = branch
        .steps
        .iter()
        .find(|s| s.function.to_string() == format!("{router}/route"))
        .unwrap();
    if affected {
        assert!(
            matches!(branch.verdict, Verdict::Unknown(r) if r.code == ReasonCode::IncompleteTable),
            "{:?}",
            branch.verdict
        );
        assert!(
            step.provenance.iter().any(|s| s.file.contains("layer 1")),
            "{:?}",
            step.provenance
        );
    } else {
        assert!(
            matches!(branch.verdict, Verdict::Drop(r) if r.code == ReasonCode::NoRoute),
            "{:?}",
            branch.verdict
        );
    }
    assert!(answer.reply_of(0).is_none());
}

#[test]
fn an_nssa_import_can_hide_the_only_transport_to_the_source_peer() {
    let config = fixture("x1-config.txt");
    let (a, b) = config.split_once(" neighbor 198.51.100.1").unwrap();
    let x1 = format!("{a} neighbor 192.0.2.2{}", b.split_once(" neighbor 192.0.2.2").unwrap().1)
        .replace("  interface TenGigE0/0/0/1\n   cost 10\n   network point-to-point\n  !\n", "")
        .replace(" !\n!\nprefix-set ANYCAST", " !\n area 2\n  nssa\n  interface TenGigE0/0/0/1\n   cost 10\n   network point-to-point\n  !\n !\n!\nprefix-set ANYCAST");
    let x2 = fixture("x2-config.txt").replace("Loopback2", "TenGigE0/0/0/3")
        .replace(" area 0\n", " redistribute connected metric 20\n redistribute bgp 64502 metric 20\n area 2\n  nssa\n")
        .replace("  network 192.0.2.64/27\n  network 203.0.113.128/26\n", "");
    for (collected, reverse, asn, disjoint) in [
        (false, false, 64502, false),
        (false, true, 64504, false),
        (true, false, 64502, false),
        (false, false, 64502, true),
    ] {
        let policy = if disjoint {
            "prefix-set OTHER\n  10.1.0.0/16 le 32\nend-set\n!\nroute-policy BACKUP\n  if destination in OTHER then\n    drop\n  endif\nend-policy"
        } else {
            "route-policy BACKUP\n  drop\nend-policy"
        };
        let x3 = with_peer(&fixture("x3-config.txt"), asn, policy);
        let mut r3 = rib("x3");
        if collected {
            r3.push_str("O E2 203.0.113.128/26 [110/20] via 198.51.100.9, 1d00h, TenGigE0/0/0/0\n");
        }
        let mut devices = vec![
            router(
                "x1",
                x1.clone(),
                rib("x1")
                    + "O N2 203.0.113.128/26 [110/20] via 198.51.100.6, 1d00h, TenGigE0/0/0/1\n",
            ),
            router(
                "x2",
                x2.clone(),
                rib("x2").replace("Loopback2", "TenGigE0/0/0/3"),
            ),
            router("x3", x3.clone(), r3),
            router(
                "x4",
                format!(
                    "hostname x4\ninterface {PORT}\n ipv4 address 203.0.113.6 255.255.255.252\n!\nend\n"
                ),
                format!(
                    "VRF: default\nGateway of last resort is not set\n\nC    203.0.113.4/30 is directly connected, 1d00h, {PORT}\nL    203.0.113.6/32 is directly connected, 1d00h, {PORT}\n"
                ),
            ),
        ];
        if reverse {
            devices.reverse();
        }
        let untouched = assemble(devices.clone());
        let transport = &untouched.bgp_routing.as_ref().unwrap().igp[&pair("x3", "default")];
        assert!(
            matches!(transport.resolve(ip(PEER)), Resolution::Resolved { .. }),
            "{transport:?}"
        );
        for e in edit(devices, "x3", x3.replace("  drop", "  pass")) {
            let session = e
                .control
                .sessions
                .iter()
                .find(|s| s.device == "x3" && s.peer == ip(PEER))
                .unwrap();
            let bgp = e.bgp_routing.as_ref().unwrap();
            let resolution = bgp.igp[&pair("x3", "default")].resolve(ip(PEER));
            if disjoint {
                assert!(
                    matches!(resolution, Resolution::Resolved { .. }),
                    "{resolution:?}"
                );
                assert!(!session.cause.contains("transport"), "{session:?}");
            } else {
                assert_eq!(session.state, SessionState::Unknown, "{session:?}");
                assert!(
                    session.layer && session.cause.contains("transport"),
                    "{session:?}"
                );
                assert!(
                    matches!(resolution, Resolution::Unknown(_)),
                    "{resolution:?}"
                );
            }
            let inner = bgp.result.as_deref().unwrap().as_ref().unwrap();
            assert_eq!(inner.worst, ConvergenceKind::Converged);
            assert!(inner.groups.is_empty());
            assert!(bgp.installed.values().all(|i| i.routes.is_empty()));
            let twin = e.builder.build().unwrap();
            assert_import(&packet(&twin, "x3", DEST), "x3", true);
            if !disjoint {
                assert_import(&packet(&twin, "x3", PEER), "x3", true);
            }
            assert_import(&packet(&twin, "x4", DEST), "x4", false);
            let local = packet(&twin, "x4", "203.0.113.6");
            assert!(matches!(local.verdict(), Some(Verdict::Deliver(_))));
            assert!(
                matches!(local.reply_of(0).unwrap().verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NoRoute)
            );
        }
    }
}

#[test]
fn an_xr_policy_limits_imports_on_the_border_and_the_ospf_only_router() {
    let xr = fixture("x1-config.txt");
    let x1 = xr
        .split_once(" neighbor 192.0.2.3")
        .unwrap()
        .0
        .replace(" area 0\n", " redistribute bgp 64502\n area 0\n")
        + "!\nend\n";
    let x3 = fixture("x3-config.txt")
        .split_once("router bgp")
        .unwrap()
        .0
        .to_string()
        + "end\n";
    for (max, aggregate) in [(24, false), (32, false), (32, true)] {
        let policy = format!(
            "prefix-set BROAD\n  10.1.0.0/16 le {max}\nend-set\n!\nroute-policy BACKUP\n  if destination in BROAD then\n    drop\n  else\n    drop\n  endif\nend-policy"
        );
        let mut x2 = with_peer(&fixture("x2-config.txt"), 64504, &policy);
        if aggregate {
            x2 = x2.replace(
                "  network 192.0.2.64/27",
                "  aggregate-address 10.0.0.0/8\n  network 192.0.2.64/27",
            );
        }
        let mut devices = inputs_with(&fixture("n1-config.txt"), &x1);
        devices[2] = router("x2", x2.clone(), fixture("x2-rib.txt"));
        devices[3] = router("x3", x3.clone(), rib("x3"));
        let untouched = assemble(devices.clone()).builder.build().unwrap();
        for r in ["x2", "x3"] {
            assert_import(&packet(&untouched, r, "10.2.0.1"), r, false);
        }
        for scenario in edit(devices, "x2", x2.replacen("    drop", "    pass", 1)) {
            let b = scenario.bgp_routing.as_ref().unwrap();
            // The final lowering consumes the BGP VRFs. Inspect the bounds
            // redistributed through OSPF and the resulting FIBs separately.
            let imports = &b.igp[&pair("x2", "default")].import_ranges;
            let range = imports
                .iter()
                .find(|r| r.prefix.to_string() == "10.1.0.0/16")
                .unwrap_or_else(|| panic!("{imports:?}"));
            assert_eq!((range.min_len, range.max_len), (16, max));
            assert!(
                range.spans.iter().any(|s| s.file.contains("layer 1")),
                "{:?}",
                range.spans
            );
            assert!(range.reason.contains(PEER));
            assert_eq!(
                imports
                    .iter()
                    .any(|r| r.prefix.to_string() == "10.0.0.0/8"),
                aggregate
            );
            let twin = scenario.builder.build().unwrap();
            for router in ["x2", "x3"] {
                assert_import(&packet(&twin, router, DEST), router, true);
                assert_import(&packet(&twin, router, "10.2.0.1"), router, aggregate);
                assert_import(&packet(&twin, router, "198.18.0.1"), router, false);
            }
        }
    }
}
