//! Checks for the optional endpoint population of the global demo.
use super::*;
use demo_enterprise::{global, model};

/// Custom boundary populations are only available through the builder.
/// These counts are the named hosts in the original nine sites.
const NAMED: [usize; 9] = [14, 14, 12, 4, 4, 2, 2, 2, 2];

#[test]
fn a_guest_group_has_224_distinct_macs_on_one_uplink() {
    for (per_role, last, leaf, port) in [
        (224, "10.16.11.243", "ams-leaf1", "Ethernet1/4"),
        (225, "10.16.12.20", "ams-leaf2", "Ethernet1/4"),
        (1792, "10.16.18.243", "ams-leaf2", "Ethernet1/7"),
    ] {
        let mut size = NAMED;
        size[0] += 7 * per_role;
        let e = global::with_population(1, Some(size));
        let web: Vec<_> = e
            .hosts
            .iter()
            .filter(|h| e.devs[h.dev].site == 0 && (111..=118).contains(&h.vlan))
            .collect();
        assert_eq!(web.len(), per_role);
        assert_eq!(web[0].ip.to_string(), "10.16.11.20");
        let macs: std::collections::BTreeSet<_> = web[..224].iter().map(|h| h.mac).collect();
        assert_eq!(macs.len(), 224);
        assert!(web[..224].iter().all(|h| e.devs[h.dev].name == "ams-leaf1"
            && h.port == "Ethernet1/4"
            && h.vlan == 111));
        let end = web.last().unwrap();
        assert_eq!(end.ip.to_string(), last);
        assert_eq!(e.devs[end.dev].name, leaf);
        assert_eq!(end.port, port);
    }
}

#[test]
#[should_panic(expected = "no spare guest subnet")]
fn an_extra_guest_cannot_use_the_next_roles_subnets() {
    let mut size = NAMED;
    size[0] += 7 * 1792 + 1;
    global::with_population(1, Some(size));
}

#[test]
fn london_opens_new_switches_subnets_and_distribution_tiers_at_their_boundaries() {
    for (added, access, uplink, vlan, port, last) in [
        (48, 1, 1, 200, 48, "10.10.32.57"),
        (49, 2, 1, 200, 1, "10.10.32.58"),
        (240, 5, 1, 200, 48, "10.10.32.249"),
        (241, 6, 1, 201, 1, "10.10.33.10"),
        (1920, 40, 1, 207, 48, "10.10.39.249"),
        (1921, 41, 2, 208, 1, "10.10.40.10"),
        (9988, 209, 6, 241, 4, "10.10.73.157"),
    ] {
        let mut size = NAMED;
        size[2] += added;
        let e = global::with_population(1, Some(size));
        let count = |prefix: &str| e.devs.iter().filter(|d| d.name.starts_with(prefix)).count();
        assert_eq!(count("lon-access"), access);
        assert_eq!(count("lon-dist"), uplink);
        let users: Vec<_> = e
            .hosts
            .iter()
            .filter(|h| e.devs[h.dev].site == 2 && h.vlan >= 200)
            .collect();
        assert_eq!(users.len(), added);
        assert_eq!(users[0].ip.to_string(), "10.10.32.10");
        assert_eq!(e.devs[users[0].dev].name, "lon-access1");
        assert_eq!(users[0].port, "GigabitEthernet1/0/1");
        let end = users.last().unwrap();
        assert_eq!(end.ip.to_string(), last);
        assert_eq!(end.vlan, vlan);
        assert_eq!(e.devs[end.dev].name, format!("lon-access{access}"));
        assert_eq!(end.port, format!("GigabitEthernet1/0/{port}"));
        let (dist, _) = e.far(end.dev, "TenGigabitEthernet1/1/1").unwrap();
        assert_eq!(e.devs[dist].name, format!("lon-dist{uplink}"));
    }
}

#[test]
fn rejects_bad_sizes_and_occupied_destinations_before_writing() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("scaled");
    for invalid in ["", "0", "99", "10001", "50001", "-1", "abc"] {
        let err = demo_enterprise::generate_scaled(&out, invalid).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!out.exists());
    }
    std::fs::create_dir_all(out.join("cycle-1")).unwrap();
    let marker = out.join("cycle-1/recorded");
    std::fs::write(&marker, "keep").unwrap();
    let err = demo_enterprise::generate_scaled(&out, "100").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "keep");
}

#[test]
fn all_sizes_keep_the_named_hosts_and_fit_the_switches() {
    use std::collections::BTreeSet;
    let base = global::estate(1);
    for size in ["100", "1000", "10000", "50000"] {
        let expected = global::population(size).unwrap();
        let e = global::with_population(1, Some(expected));
        assert_eq!(e.hosts.len(), size.parse::<usize>().unwrap());
        for (old, new) in base.hosts.iter().zip(&e.hosts) {
            assert_eq!(
                (&old.name, old.ip, old.mac, old.dev, &old.port, old.vlan),
                (&new.name, new.ip, new.mac, new.dev, &new.port, new.vlan)
            );
        }
        let mut totals = [0; 9];
        let mut names = BTreeSet::new();
        let mut ports = BTreeSet::new();
        let mut gateways = BTreeSet::new();
        for d in &e.devs {
            assert!(
                d.ifaces
                    .iter()
                    .filter(|i| matches!(i.mode, model::Mode::Access(_)))
                    .count()
                    <= 48
            );
            for i in &d.ifaces {
                if let (model::Mode::Svi(v), Some((addr, 24))) = (&i.mode, i.addr) {
                    gateways.insert((d.site, *v, model::network(addr, 24)));
                }
            }
        }
        for h in &e.hosts {
            let d = &e.devs[h.dev];
            totals[d.site] += 1;
            assert!(names.insert(&h.name));
            assert_eq!(d.iface(&h.port).mode, model::Mode::Access(h.vlan));
            assert!(gateways.contains(&(d.site, h.vlan, model::network(h.ip, 24))));
            assert!((4..=254).contains(&h.ip.octets()[3]));
            if d.os == model::Os::Iosxe {
                assert!(ports.insert((h.dev, &h.port)));
            }
        }
        assert_eq!(totals, expected);
    }
}

fn endpoint(e: &model::Estate, h: &model::Host) -> String {
    format!(
        "{}/vlan{}/{}",
        e.devs[h.dev].name,
        h.vlan,
        model::colon(h.mac)
    )
}

fn check_attachments(e: &model::Estate, twin: &Twin) {
    let mut by_ip = BTreeMap::new();
    for a in twin.attachments() {
        if a.kind == rsim_engine::AttachmentKind::Client {
            assert!(
                by_ip.insert(a.address, a).is_none(),
                "duplicate {}",
                a.address
            );
        }
    }
    for h in &e.hosts {
        let a = by_ip
            .get(&IpAddr::V4(h.ip))
            .unwrap_or_else(|| panic!("missing {}", h.ip));
        assert_eq!(a.host, endpoint(e, h), "wrong host at {}", h.ip);
        assert_eq!(
            a.device.as_str(),
            e.devs[h.dev].name,
            "wrong device for {}",
            h.ip
        );
        assert_eq!(a.interface.as_str(), h.port, "wrong port for {}", h.ip);
    }
    assert_eq!(by_ip.len(), e.hosts.len());
}

#[tokio::test]
#[ignore = "slow-e2e"]
async fn scaled_global_replays_all_cycles() {
    // The nightly seed check runs without a size. Explicit sizes also build
    // and query all three snapshots, which can take several minutes each.
    let requested = std::env::var_os("RSIM_DEMO_ENDPOINTS");
    let size = requested
        .as_deref()
        .map(|s| s.to_str().unwrap())
        .unwrap_or("100");
    let counts = global::population(size).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("scaled");
    demo_enterprise::generate_scaled(&out, size).unwrap();
    if size == "100" {
        let second = tmp.path().join("second");
        demo_enterprise::generate_scaled(&second, size).unwrap();
        assert!(files(&out) == files(&second), "different command replies");
    }
    let reports = rsim_collect::demo::seed(new_store(tmp.path()), &out)
        .await
        .unwrap();
    let store = new_store(tmp.path());
    assert_eq!(reports.len(), 3);
    for (i, report) in reports.iter().enumerate() {
        let cycle = i + 1;
        let model = global::with_population(cycle, Some(counts));
        let snap = store.snapshot(report.snapshot.unwrap()).unwrap();
        assert_eq!(snap.devices.len(), model.devs.len());
        assert!(report.failed.is_empty());
        assert!(!report.changed.is_empty());
        if requested.is_none() {
            continue;
        }
        let start = std::time::Instant::now();
        eprintln!("{size} hosts, cycle {cycle}, building the twin");
        let e = estate::build(&store, &snap).unwrap();
        for (dev, rows) in &e.guard {
            for r in rows {
                let cloud = matches!(dev.as_str(), "ams-bl2" | "iad-bl2")
                    && r.vrf == "PROD"
                    && r.prefix.to_string() == "10.200.0.0/16";
                assert_eq!(
                    r.category.name(),
                    if cloud { "seeded" } else { "match" },
                    "{dev} {r:?}"
                );
            }
        }
        for row in e.ospf_guard.values().flatten() {
            assert_eq!(row.category.name(), "match", "{row:?}");
        }
        assert!(e.unguarded.is_empty());
        let bgp = e
            .bgp_routing
            .as_ref()
            .unwrap()
            .result
            .as_deref()
            .unwrap()
            .as_ref()
            .unwrap();
        assert_eq!(bgp.worst, rsim_routing::bgp::ConvergenceKind::Converged);
        for edge in ["ams-edge1", "ams-edge2"] {
            let active = e.guard[edge].iter().any(|r| {
                r.vrf == "default" && r.prefix.to_string() == "0.0.0.0/0" && r.protocol == "S*"
            });
            assert_eq!(active, cycle < 3 || edge == "ams-edge2");
        }
        let t = e.builder.build().unwrap();
        eprintln!(
            "{size} hosts, cycle {cycle}, built in {:?}",
            start.elapsed()
        );
        check_attachments(&model, &t);
        let db = ("10.32.10.11", "10.16.30.11", PROTO_TCP, 5432);
        if cycle == 1 {
            expect(&t, db, VerdictKind::Drop, "DEV-IN/60");
        } else {
            expect_reply(
                &t,
                db,
                "ams-leaf3/vlan130/",
                VerdictKind::Drop,
                "PROD-IN/50",
            );
        }
        if cycle == 3 {
            for site in 2..9 {
                let user = model
                    .hosts
                    .iter()
                    .rev()
                    .find(|h| model.devs[h.dev].site == site)
                    .unwrap();
                expect(
                    &t,
                    (&user.ip.to_string(), "10.16.10.11", PROTO_TCP, 443),
                    VerdictKind::Deliver,
                    "ams-leaf1/vlan110/02:5e:0a:10:0a:0b",
                );
            }
            // Two guests on the same port must have distinct delivery verdicts.
            for (address, owner) in [
                ("10.16.11.20", "ams-leaf1/vlan111/02:5e:0a:10:0b:14"),
                ("10.16.11.21", "ams-leaf1/vlan111/02:5e:0a:10:0b:15"),
                ("10.16.139.20", "iad-leaf1/vlan111/02:5e:0a:10:8b:14"),
            ] {
                let h = model
                    .hosts
                    .iter()
                    .find(|h| IpAddr::V4(h.ip) == ip(address))
                    .unwrap();
                assert_eq!(endpoint(&model, h), owner, "{address}");
                expect(
                    &t,
                    ("10.10.32.10", address, PROTO_TCP, 443),
                    VerdictKind::Deliver,
                    owner,
                );
            }
            expect(
                &t,
                ("10.10.32.10", "10.16.31.20", PROTO_TCP, 5432),
                VerdictKind::Drop,
                "WAN-IN/11",
            );
        }
    }
}
