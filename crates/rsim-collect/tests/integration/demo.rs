//! Compare both networks under `demos/` with the generator output.
//! Seed each store and check paths between sites on the newest snapshot.

#[path = "../../examples/demo_enterprise/mod.rs"]
mod demo_enterprise;

use rsim_test_support::delta;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rsim_core::{Header, PROTO_TCP, PROTO_UDP, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::estate;
use rsim_store::{Keys, SectionStatus, Snapshot, Store};

/// The committed demo folder.
fn committed() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demos/enterprise")
}

/// The files below a folder, by their path in the folder.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for entry in std::fs::read_dir(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display())) {
            let p = entry.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                let rel = p.strip_prefix(dir).unwrap().to_path_buf();
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

#[test]
fn the_committed_demo_folder_is_the_output_of_the_generator() {
    let tmp = tempfile::tempdir().unwrap();
    demo_enterprise::generate(tmp.path()).unwrap();
    let fresh = files(tmp.path());
    let old = files(&committed());
    let missing: Vec<&PathBuf> = fresh.keys().filter(|k| !old.contains_key(*k)).collect();
    let extra: Vec<&PathBuf> = old.keys().filter(|k| !fresh.contains_key(*k)).collect();
    let changed: Vec<&PathBuf> = fresh
        .iter()
        .filter(|(k, v)| old.get(*k).is_some_and(|o| o != *v))
        .map(|(k, _)| k)
        .collect();
    assert!(
        missing.is_empty() && extra.is_empty() && changed.is_empty(),
        "Regenerate demos/enterprise with `cargo run --locked -p rsim-collect --example demo_enterprise -- demos/enterprise`. \
         missing {missing:?}, extra {extra:?}, changed {changed:?}"
    );
}

/// Random bytes of the test process.
fn random() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

/// The store keys of the test process, the same for each store of the test.
fn keys() -> Keys {
    static KEYS: OnceLock<([u8; 32], [u8; 32])> = OnceLock::new();
    let (hash, wrap) = *KEYS.get_or_init(|| (random(), random()));
    Keys::new(hash, wrap)
}

/// A new store in a temporary folder.
fn new_store(dir: &Path) -> Store {
    Store::open(dir.join("store"), keys()).unwrap()
}

/// Device health combines collection and interpretation. A section can
/// succeed in the collector and still be unreadable by the model.
fn check_collection(store: &Store, snap: &Snapshot, estate: &estate::Estate, named_vrfs: usize) {
    assert!(
        estate.unread_sections.is_empty(),
        "{:?}",
        estate.unread_sections
    );
    let mut count = 0;
    for (device, manifest) in &snap.devices {
        for section in &manifest.sections {
            assert!(!section.partial(), "{device} {}", section.name);
        }
        if manifest.vendor != "iosxe" {
            continue;
        }
        let body = |name| {
            let section = manifest.section(name).unwrap();
            assert_eq!(section.status, SectionStatus::Fresh, "{device} {name}");
            String::from_utf8(store.read_blob(section.blob.as_ref().unwrap()).unwrap()).unwrap()
        };
        if body("acls").is_empty() {
            let bindings = body("acl_bindings");
            assert!(bindings.contains("access list is not set"), "{device}");
            assert!(
                bindings
                    .lines()
                    .filter(|l| l.contains("access list is "))
                    .all(|l| l.ends_with("not set")),
                "{device}"
            );
        }
        let detail = body("vrfs");
        if !detail.contains("Address family ipv6 unicast (") {
            continue;
        }
        count += 1;
        let name = detail.split_whitespace().nth(1).unwrap();
        assert_eq!(
            body("rib_ipv6_vrfs"),
            format!("VRF: {name}\nIPv6 Routing Table - {name} - 0 entries\n"),
            "{device}"
        );
        assert!(
            body("ipv6_neighbors_vrfs").starts_with(&format!("VRF: {name}\nIPv6 Address")),
            "{device}"
        );
    }
    assert_eq!(count, named_vrfs);
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin, src: &str, dst: &str, proto: u8, port: u16) -> Answer {
    let h = Header::request(ip(src), ip(dst), proto)
        .with_src_port(40000)
        .with_dst_port(port);
    Executor::new(t)
        .run(&Query::path(t, &h))
        .expect("the query runs")
}

/// The kind and the text of the verdict of each branch.
fn verdicts(a: &Answer) -> Vec<(VerdictKind, String)> {
    a.branches()
        .map(|b| (b.verdict.kind(), format!("{:?}", b.verdict)))
        .collect()
}

/// Checks that each branch of a query ends in `kind` with `text` in its
/// verdict, and that each reply of a delivered branch is delivered.
fn expect(t: &Twin, (src, dst, proto, port): (&str, &str, u8, u16), kind: VerdictKind, text: &str) {
    let a = run(t, src, dst, proto, port);
    let v = verdicts(&a);
    assert!(!v.is_empty(), "{src} -> {dst}: no branch");
    for (k, s) in &v {
        assert_eq!(*k, kind, "{src} -> {dst}:{port}: {v:#?}");
        assert!(s.contains(text), "{src} -> {dst}:{port}: {text} not in {s}");
    }
    if kind == VerdictKind::Deliver {
        for b in 0..v.len() {
            let r = a.reply_of(b).expect("the reply ran");
            for (k, s) in verdicts(r) {
                assert_eq!(k, VerdictKind::Deliver, "the reply of {src} -> {dst}: {s}");
            }
        }
    }
}

#[tokio::test]
async fn the_demo_store_seeds_builds_and_answers_the_planned_queries() {
    let tmp = tempfile::tempdir().unwrap();
    let reports = rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    assert_eq!(reports.len(), demo_enterprise::CYCLES);
    assert_eq!(
        reports.iter().map(|r| r.changed.len()).collect::<Vec<_>>(),
        [40, 2, 7]
    );
    for r in &reports {
        assert!(r.snapshot.is_some(), "{r:?}");
        assert!(!r.changed.is_empty(), "{r:?}");
    }
    let err = rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap_err();
    assert!(err.contains("the store has a snapshot"), "{err}");

    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().expect("a snapshot");
    assert_eq!(snap.devices.len(), 40);
    let e = estate::build(&store, &snap).unwrap();
    check_collection(&store, &snap, &e, 6);
    for (device, cov) in &e.coverage {
        assert!(cov.unhandled.is_empty(), "{device}: {:?}", cov.unhandled);
        let unread = e.unread.get(device).cloned().unwrap_or_default();
        assert!(unread.is_empty(), "{device}: {unread:?}");
    }
    // The AS-external LSAs of the WAN routers come from their
    // redistribution of BGP into OSPF, and each one matches.
    let wans = ["10.17.0.1", "10.17.0.2", "10.27.0.1", "10.27.0.2"];
    let mut redistributed = 0;
    let mut defaults = BTreeMap::new();
    let mut external: BTreeMap<String, usize> = BTreeMap::new();
    for rows in e.ospf_guard.values() {
        for r in rows.iter().filter(|r| r.area.is_none()) {
            *external.entry(r.category.name().to_string()).or_default() += 1;
            // Neither internet router tags its static default or attaches a
            // route map to default-information originate. Check both sources.
            if let Some(origin) = r.key.strip_prefix("0.0.0.0/0 from ") {
                for value in [&r.built, &r.collected] {
                    assert!(value.as_ref().unwrap().ends_with("tag 0"), "{r:?}");
                }
                *defaults.entry(origin).or_insert(0) += 1;
            }
            if wans.iter().any(|w| r.key.ends_with(&format!(" from {w}"))) {
                redistributed += 1;
            }
        }
    }
    assert_eq!(
        defaults,
        BTreeMap::from([("10.16.255.1", 5), ("10.26.255.1", 5)])
    );
    assert!(redistributed > 0, "no AS-external LSA of a WAN router");
    // Each BGP route of the guard matches.
    let mut bgp: BTreeMap<(String, String), usize> = BTreeMap::new();
    for rows in e.guard.values() {
        let is_bgp = |p: &str| p.starts_with("bgp") || p.split_whitespace().next() == Some("B");
        for r in rows.iter().filter(|r| is_bgp(&r.protocol)) {
            let reason = r
                .reason
                .split(" on ")
                .next()
                .unwrap_or_default()
                .to_string();
            *bgp.entry((r.category.name().to_string(), reason))
                .or_default() += 1;
        }
    }
    let summary = format!("external LSAs {external:?}, bgp routes {bgp:?}");
    assert_eq!(external.keys().collect::<Vec<_>>(), ["match"], "{summary}");
    assert!(bgp.keys().all(|(c, _)| c == "match"), "{summary}");

    let parts = |est: &estate::Estate| {
        let b = est.bgp_routing.as_ref().expect("a BGP calculation");
        let r = b.result.as_deref().expect("a result").as_ref().expect("ok");
        let parts: Vec<_> = r.groups.iter().flat_map(|g| g.parts.clone()).collect();
        (r.worst, parts)
    };
    let (worst, base_parts) = parts(&e);
    assert_eq!(worst, rsim_routing::bgp::ConvergenceKind::Converged);
    // The base has components that only the collected selection decides.
    let collected = rsim_routing::bgp::Method::CollectedState;
    assert!(base_parts.iter().any(|p| p.method == collected));

    let t = e.builder.build().expect("the twin builds");

    // All 18 Nexus switches select strict CoPP. Both the configuration
    // and the operational attachment must reach each local policer.
    let mut policers = 0;
    for f in t
        .functions()
        .filter(|f| f.id().as_str().ends_with("/local/policer"))
    {
        let spans = f.provenance();
        if spans.iter().any(|s| s.file.contains("/copp_status")) {
            assert!(spans.iter().any(|s| s.file.contains("/config")));
            assert!(
                spans
                    .iter()
                    .any(|s| s.file.contains("/copp_status") && s.first_line == 4)
            );
            policers += 1;
        }
    }
    assert_eq!(policers, 18);

    // All three routed interfaces are IPv4-only. Even a complete
    // empty IPv6 table is downstream of the receiving family check.
    for (device, interface, expected_reason) in [
        (
            "fra-inet1",
            "TenGigabitEthernet0/1/0",
            "IPv6 processing disabled on TenGigabitEthernet0/1/0",
        ),
        (
            "fra-wan1",
            "TenGigE0/0/0/0",
            "IPv6 processing disabled on TenGigE0/0/0/0",
        ),
        (
            "fra-dc-spine1",
            "Ethernet1/1",
            "IPv6 processing disabled on Ethernet1/1",
        ),
    ] {
        let header = Header::request(ip("2001:db8:aa::1"), ip("2001:db8:bb::2"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443);
        let query = Query::path(&t, &header).with_ingress(device, interface);
        let answer = Executor::new(&t).run(&query).expect("the query runs");
        let v = verdicts(&answer);
        assert_eq!(v.len(), 1, "{device}: {v:?}");
        assert_eq!(v[0].0, VerdictKind::Drop, "{device}: {v:?}");
        assert!(v[0].1.contains(expected_reason), "{device}: {v:?}");
        assert!(answer.reply_of(0).is_none());
    }

    // Each function of the demo twin has a source span, and the spans of one
    // file share one `Arc`.
    let empty: Vec<String> = t
        .functions()
        .filter(|f| f.provenance().is_empty())
        .map(|f| f.id().to_string())
        .collect();
    assert!(empty.is_empty(), "functions with no source span: {empty:?}");
    let mut first: BTreeMap<String, std::sync::Arc<str>> = Default::default();
    let mut twice: std::collections::BTreeSet<String> = Default::default();
    for f in t.functions() {
        for s in f.provenance() {
            let held = first
                .entry(s.file.to_string())
                .or_insert_with(|| s.file.clone());
            if !std::sync::Arc::ptr_eq(held, &s.file) {
                twice.insert(s.file.to_string());
            }
        }
    }
    assert!(twice.is_empty(), "files with 2 or more Arcs: {twice:?}");

    let tcp = PROTO_TCP;
    // A Paris user reaches the web shop in Frankfurt over the WAN and the
    // fabric of Frankfurt.
    expect(
        &t,
        ("10.22.110.21", "10.11.10.11", tcp, 443),
        VerdictKind::Deliver,
        "fra-dc-leaf1/vlan10/",
    );
    // A Frankfurt user reaches the name server of the data centre.
    expect(
        &t,
        ("10.12.110.20", "10.11.40.53", PROTO_UDP, 53),
        VerdictKind::Deliver,
        "fra-dc-leaf3/vlan40/",
    );
    // The access list of the border leaves blocks the database port and,
    // from cycle 2, SSH to the web servers.
    expect(
        &t,
        ("10.12.110.20", "10.11.30.11", tcp, 1433),
        VerdictKind::Drop,
        "DC-IN/10",
    );
    expect(
        &t,
        ("10.12.110.20", "10.11.10.11", tcp, 22),
        VerdictKind::Drop,
        "DC-IN/30",
    );
    // Inside the fabric the database port is open.
    expect(
        &t,
        ("10.11.50.11", "10.11.30.11", tcp, 1433),
        VerdictKind::Deliver,
        "fra-dc-leaf3/vlan30/",
    );
    // A web server in Frankfurt reaches the database in Paris over the
    // interconnect of the fabrics.
    expect(
        &t,
        ("10.11.10.11", "10.21.30.11", tcp, 5432),
        VerdictKind::Deliver,
        "par-dc-leaf3/vlan30/",
    );
    // A Paris user reaches a printer of the Frankfurt campus.
    expect(
        &t,
        ("10.22.110.21", "10.12.120.20", tcp, 9100),
        VerdictKind::Deliver,
        "fra-acc1/vlan120/",
    );
    // A host on the internet is past the egress of the internet edge,
    // which has no link.
    expect(
        &t,
        ("10.12.110.20", "192.0.2.80", tcp, 443),
        VerdictKind::Exit,
        "GigabitEthernet0/0/0",
    );

    // A scenario that changes no routing input keeps the BGP result of the
    // base and matches the held-base delta build.
    let base = estate::base(&store, &snap, &t).unwrap();
    let port =
        rsim_ingest::scenario::Layer::parse("link-down par-acc1:GigabitEthernet1/0/2").unwrap();
    let layers = [port];
    let full = estate::build_scenario(&store, &snap, &layers).unwrap();
    assert_eq!(parts(&full), (worst, base_parts));
    let on = estate::build_scenario_on(&base, &t, &store, &snap, &layers, None).unwrap();
    let again = delta::same(&full, &on, &t).expect("the twin of the scenario");
    let new: Vec<String> = again
        .not_shared_with(&t)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(!new.is_empty());
    for id in &new {
        assert!(id.starts_with("par-acc"), "{id} of {new:?}");
    }
}

#[tokio::test]
async fn a_scenario_on_a_held_base_is_the_scenario_of_the_full_build() {
    use rsim_ingest::scenario::{Layer, SourcePatch};
    let tmp = tempfile::tempdir().unwrap();
    rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().expect("a snapshot");
    let twin = estate::build(&store, &snap)
        .unwrap()
        .builder
        .build()
        .expect("the twin of the snapshot");
    let base = estate::base(&store, &snap, &twin).unwrap();
    let snippet = |device: &str, text: &str| {
        Layer::Source(SourcePatch::MergeSnippet {
            device: device.into(),
            section: "config".into(),
            text: text.into(),
        })
    };
    let acl = snippet(
        "fra-dc-bl1",
        "ip access-list DC-IN\n  5 permit tcp any 10.11.30.0/24 eq 1433\n",
    );
    let shop = snippet(
        "fra-dc-leaf1",
        "ip access-list SHOP-OUT\n  10 deny tcp 10.11.10.0/24 eq 443 10.22.110.0/24\n  100 permit ip any any\ninterface Vlan10\n  ip access-group SHOP-OUT in\n",
    );
    let uplink = Layer::parse("link-down fra-acc5:TenGigabitEthernet1/1/1").unwrap();
    let line = snippet("par-acc4", "rsim test-stanza 1\n");
    // The layers, and the start of the identifier of each function that
    // the twin of the base does not hold. The uplink is a port toward
    // another bridge, so its layer changes functions of each switch.
    let cases: [(Vec<Layer>, &[&str]); 2] = [
        (vec![acl.clone()], &["fra-dc-bl1/acl-in/Ethernet1/1"]),
        (vec![acl, shop, uplink, line], &[""]),
    ];
    for (layers, starts) in cases {
        let labels: Vec<String> = (1..=layers.len()).map(|n| n.to_string()).collect();
        let full = estate::build_scenario_as(&store, &snap, &layers, &labels).unwrap();
        let on = estate::build_scenario_on(&base, &twin, &store, &snap, &layers, None).unwrap();
        let again = delta::same(&full, &on, &twin).expect("the twin of the scenario");
        let new: Vec<String> = again
            .not_shared_with(&twin)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(!new.is_empty());
        for id in &new {
            assert!(starts.iter().any(|s| id.starts_with(s)), "{id} of {new:?}");
        }
    }
}

/// The layers of a second trunk between `par-acc4` and `par-core1`: the
/// 2 ports and the link.
fn second_trunk_layers() -> Vec<rsim_ingest::scenario::Layer> {
    use rsim_ingest::scenario::{Layer, SourcePatch};
    let port = |device: &str, port: &str, far: &str| {
        Layer::Source(SourcePatch::MergeSnippet {
            device: device.into(),
            section: "config".into(),
            text: format!(
                "interface {port}\n description {far}\n switchport trunk allowed vlan 99,110,120\n switchport mode trunk\n"
            ),
        })
    };
    vec![
        port("par-core1", "TenGigabitEthernet1/0/14", "par-acc4"),
        port("par-acc4", "TenGigabitEthernet1/1/3", "par-core1"),
        Layer::parse(
            "link-add par-acc4:TenGigabitEthernet1/1/3 par-core1:TenGigabitEthernet1/0/14",
        )
        .unwrap(),
    ]
}

#[tokio::test]
#[ignore = "slow-e2e"]
async fn an_added_trunk_between_2_switches_builds_on_the_held_base() {
    let tmp = tempfile::tempdir().unwrap();
    rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().expect("a snapshot");
    let twin = estate::build(&store, &snap)
        .unwrap()
        .builder
        .build()
        .expect("the twin of the snapshot");
    let base = estate::base(&store, &snap, &twin).unwrap();
    let layers = second_trunk_layers();
    let labels: Vec<String> = (1..=layers.len()).map(|n| n.to_string()).collect();
    let full = estate::build_scenario_as(&store, &snap, &layers, &labels).unwrap();
    let on = estate::build_scenario_on(&base, &twin, &store, &snap, &layers, None).unwrap();
    let end = (
        "par-acc4".to_string(),
        "TenGigabitEthernet1/1/3".to_string(),
    );
    let far = (
        "par-core1".to_string(),
        "TenGigabitEthernet1/0/14".to_string(),
    );
    assert_eq!(on.links.get(&end), Some(&vec![far.clone()]));
    assert_eq!(on.links.get(&far), Some(&vec![end]));
    let t = delta::same(&full, &on, &twin).expect("the twin of the scenario");
    let new: Vec<String> = t
        .not_shared_with(&twin)
        .iter()
        .map(ToString::to_string)
        .collect();
    // The 2 new ports have no collected spanning tree state.
    for port in [
        "par-acc4/port/TenGigabitEthernet1/1/3",
        "par-core1/port/TenGigabitEthernet1/0/14",
    ] {
        for function in ["in", "out", "stp"] {
            let id = format!("{port}/{function}");
            assert!(new.contains(&id), "{id} of {new:?}");
        }
    }
    // A port that does not forward in a VLAN of the new link has a
    // function of the rule for a changed spanning tree.
    assert!(
        new.contains(&"par-acc1/port/TenGigabitEthernet1/1/2/stp-topology-change".to_string()),
        "{new:?}"
    );
    // The base delivers the request and its reply. The new trunk changes
    // the tree in VLAN 110, so par-acc1 loses its learned uplink.
    let shop = ("10.22.110.21", "10.11.10.11", PROTO_TCP, 443);
    expect(&twin, shop, VerdictKind::Deliver, "fra-dc-leaf1/vlan10/");
    let flow = |t: &Twin| run(t, shop.0, shop.1, shop.2, shop.3);
    let answer = flow(&t);
    delta::same_path(&flow(&full.builder.build().unwrap()), &answer);
    let mut copies = std::collections::BTreeSet::new();
    for (i, branch) in answer.branches().enumerate() {
        assert_eq!(branch.verdict.kind(), VerdictKind::Unknown);
        assert!(answer.reply_of(i).is_none());
        assert!(
            branch
                .steps
                .iter()
                .any(|s| s.function.as_str() == "par-acc1/mac"
                    && s.reason.detail.contains("broadcast or unknown MAC"))
        );
        let copy = branch
            .steps
            .iter()
            .find_map(|s| s.flood_copy.as_ref())
            .unwrap();
        assert_eq!(copy.flood.as_str(), "par-acc1/flood");
        copies.insert(copy.port.to_string());
        if copy.port.as_str().starts_with("TenGigabitEthernet") {
            let last = branch.steps.last().unwrap();
            assert_eq!(
                last.function.as_str(),
                format!("par-acc1/port/{}/stp-topology-change", copy.port)
            );
            assert!(
                last.reason
                    .detail
                    .contains(rsim_ingest::scenario::STP_AFTER_TOPOLOGY_CHANGE)
            );
        }
    }
    assert_eq!(
        copies,
        [
            "GigabitEthernet1/0/1",
            "GigabitEthernet1/0/3",
            "TenGigabitEthernet1/1/1",
            "TenGigabitEthernet1/1/2",
        ]
        .map(String::from)
        .into()
    );
}

#[tokio::test]
#[ignore = "slow-e2e"]
async fn a_wan_link_down_on_the_demo_store_converges_fast_and_agrees_with_full_build() {
    use rsim_ingest::scenario::Layer;
    let tmp = tempfile::tempdir().unwrap();
    rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().expect("a snapshot");
    let twin = estate::build(&store, &snap)
        .unwrap()
        .builder
        .build()
        .expect("the twin of the snapshot");
    let base = estate::base(&store, &snap, &twin).unwrap();
    let layers = vec![Layer::parse("link-down fra-wan2:TenGigE0/0/0/0").unwrap()];
    let labels = vec!["1".to_string()];
    let on = estate::build_scenario_on(&base, &twin, &store, &snap, &layers, None).unwrap();
    let full = estate::build_scenario_as(&store, &snap, &layers, &labels).unwrap();
    delta::same(&full, &on, &twin);
}

/// The committed folder of the global estate.
fn committed_global() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demos/global")
}

#[test]
fn the_committed_global_folder_is_the_output_of_the_generator() {
    let tmp = tempfile::tempdir().unwrap();
    demo_enterprise::generate_global(tmp.path()).unwrap();
    let fresh = files(tmp.path());
    let mut old = files(&committed_global());
    old.remove(Path::new("README.md"));
    let missing: Vec<&PathBuf> = fresh.keys().filter(|k| !old.contains_key(*k)).collect();
    let extra: Vec<&PathBuf> = old.keys().filter(|k| !fresh.contains_key(*k)).collect();
    let changed: Vec<&PathBuf> = fresh
        .iter()
        .filter(|(k, v)| old.get(*k).is_some_and(|o| o != *v))
        .map(|(k, _)| k)
        .collect();
    assert!(
        missing.is_empty() && extra.is_empty() && changed.is_empty(),
        "Regenerate demos/global with `cargo run --locked -p rsim-collect --example demo_enterprise -- demos/global global`. \
         missing {missing:?}, extra {extra:?}, changed {changed:?}"
    );
}

/// Checks that each branch of a query ends in `Deliver` at an endpoint of
/// `at`, and that each reply ends in `reply` with `text` in its verdict.
fn expect_reply(
    t: &Twin,
    (src, dst, proto, port): (&str, &str, u8, u16),
    at: &str,
    reply: VerdictKind,
    text: &str,
) {
    let a = run(t, src, dst, proto, port);
    let v = verdicts(&a);
    assert!(!v.is_empty(), "{src} -> {dst}: no branch");
    for (b, (k, s)) in v.iter().enumerate() {
        assert_eq!(*k, VerdictKind::Deliver, "{src} -> {dst}:{port}: {v:#?}");
        assert!(s.contains(at), "{src} -> {dst}:{port}: {at} not in {s}");
        for (k, s) in verdicts(a.reply_of(b).expect("the reply ran")) {
            assert_eq!(k, reply, "the reply of {src} -> {dst}: {s}");
            assert!(
                s.contains(text),
                "the reply of {src} -> {dst}: {text} not in {s}"
            );
        }
    }
}

/// The verdict kind, the verdict text and the functions of each branch of
/// a TCP packet to the port 179 that enters `device` on `Ethernet1/1`.
fn underlay(
    t: &Twin,
    src: &str,
    dst: &str,
    device: &str,
) -> Vec<(VerdictKind, String, Vec<String>)> {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(179);
    let q = Query::path(t, &h)
        .with_ingress(device, "Ethernet1/1")
        .without_reply();
    let a = Executor::new(t).run(&q).expect("the query runs");
    a.branches()
        .map(|b| {
            let steps = b.steps.iter().map(|s| s.function.to_string()).collect();
            (b.verdict.kind(), format!("{:?}", b.verdict), steps)
        })
        .collect()
}

#[tokio::test]
#[ignore = "slow-e2e"]
async fn the_global_store_seeds_builds_and_answers_the_planned_queries() {
    let tmp = tempfile::tempdir().unwrap();
    let reports = rsim_collect::demo::seed(new_store(tmp.path()), &committed_global())
        .await
        .unwrap();
    assert_eq!(reports.len(), demo_enterprise::CYCLES);
    for r in &reports {
        assert!(r.snapshot.is_some(), "{r:?}");
        assert!(!r.changed.is_empty(), "{r:?}");
    }
    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().expect("a snapshot");
    assert_eq!(snap.devices.len(), 43);
    let e = estate::build(&store, &snap).unwrap();
    check_collection(&store, &snap, &e, 16);

    for (device, cov) in &e.coverage {
        assert!(cov.unhandled.is_empty(), "{device}: {:?}", cov.unhandled);
        let unread = e.unread.get(device).cloned().unwrap_or_default();
        assert!(unread.is_empty(), "{device}: {unread:?}");
    }

    // Each OSPF LSA and each route of the guard matches. The 2 seeded rows
    // are the cloud prefix 10.200.0.0/16 at the border leaves with the
    // cloud on-ramp.
    for rows in e.ospf_guard.values() {
        for r in rows {
            assert_eq!(r.category.name(), "match", "{r:?}");
        }
    }
    let mut seeded = Vec::new();
    for (device, rows) in &e.guard {
        for r in rows {
            match r.category.name() {
                "match" => {}
                "seeded" => seeded.push(format!("{device} {} {}", r.vrf, r.prefix)),
                _ => panic!("{device}: {r:?}"),
            }
        }
    }
    assert_eq!(
        seeded,
        ["ams-bl2 PROD 10.200.0.0/16", "iad-bl2 PROD 10.200.0.0/16"]
    );
    assert!(e.unguarded.is_empty(), "{:?}", e.unguarded);
    let b = e.bgp_routing.as_ref().expect("a BGP calculation");
    let r = b.result.as_deref().expect("a result").as_ref().expect("ok");
    assert_eq!(r.worst, rsim_routing::bgp::ConvergenceKind::Converged);

    // In cycle 3 the provider link of ams-edge1 is down, so only ams-edge2
    // has the static default route of the default VRF in Amsterdam.
    let static_default = |device: &str| {
        e.guard[device].iter().any(|r| {
            r.vrf == "default" && r.prefix.to_string() == "0.0.0.0/0" && r.protocol == "S*"
        })
    };
    assert!(!static_default("ams-edge1"));
    assert!(static_default("ams-edge2"));

    let t = e.builder.build().expect("the twin builds");
    let tcp = PROTO_TCP;
    let udp = PROTO_UDP;
    // Inside the PROD VRF of Amsterdam.
    expect(
        &t,
        ("10.16.10.11", "10.16.20.12", tcp, 8443),
        VerdictKind::Deliver,
        "ams-leaf2/vlan120/",
    );
    expect(
        &t,
        ("10.16.10.11", "10.16.30.11", tcp, 5432),
        VerdictKind::Deliver,
        "ams-leaf3/vlan130/",
    );
    // PROD to PCI goes through the firewall, which permits only 8443.
    expect(
        &t,
        ("10.16.20.11", "10.48.10.11", tcp, 8443),
        VerdictKind::Deliver,
        "ams-leaf3/vlan310/",
    );
    expect(
        &t,
        ("10.16.20.11", "10.48.10.11", tcp, 22),
        VerdictKind::Drop,
        "PROD-IN/30",
    );
    // The change of cycle 2 lets DEV reach the PROD database, and the
    // firewall drops the reply.
    expect_reply(
        &t,
        ("10.32.10.11", "10.16.30.11", tcp, 5432),
        "ams-leaf3/vlan130/",
        VerdictKind::Drop,
        "PROD-IN/50",
    );
    expect(
        &t,
        ("10.32.10.11", "10.48.10.11", tcp, 8443),
        VerdictKind::Drop,
        "DEV-IN/70",
    );
    // From the London campus over the WAN.
    expect(
        &t,
        ("10.10.110.20", "10.16.10.11", tcp, 443),
        VerdictKind::Deliver,
        "ams-leaf1/vlan110/",
    );
    expect(
        &t,
        ("10.10.110.20", "10.16.30.11", tcp, 5432),
        VerdictKind::Drop,
        "WAN-IN/10",
    );
    expect(
        &t,
        ("10.10.110.20", "10.64.10.53", udp, 53),
        VerdictKind::Deliver,
        "ams-leaf3/vlan410/",
    );
    expect(
        &t,
        ("10.10.110.20", "10.32.10.11", tcp, 22),
        VerdictKind::Deliver,
        "ams-leaf1/vlan210/",
    );
    // A branch reaches the second data centre.
    expect(
        &t,
        ("10.100.3.20", "10.16.148.11", tcp, 8443),
        VerdictKind::Deliver,
        "iad-leaf1/vlan120/",
    );
    // Between the data centres over the interconnect.
    expect(
        &t,
        ("10.16.10.11", "10.16.158.11", tcp, 5432),
        VerdictKind::Deliver,
        "iad-leaf3/vlan130/",
    );
    expect(
        &t,
        ("10.32.10.11", "10.64.138.53", udp, 53),
        VerdictKind::Deliver,
        "iad-leaf3/vlan410/",
    );
    // A region office reaches a printer of the campus.
    expect(
        &t,
        ("10.21.110.20", "10.10.120.20", tcp, 9100),
        VerdictKind::Deliver,
        "lon-acc1/vlan120/",
    );
    // The DMZ reaches the PROD application port through the firewall.
    expect(
        &t,
        ("10.80.10.10", "10.16.20.11", tcp, 8443),
        VerdictKind::Deliver,
        "ams-leaf1/vlan120/",
    );
    // The internet and the cloud are outside the twin. The path ends at the
    // provider port of the internet edge and at the cloud port of the
    // border leaf, which have no link.
    expect(
        &t,
        ("10.16.10.11", "198.51.100.80", tcp, 443),
        VerdictKind::Exit,
        "GigabitEthernet0/0/0",
    );
    expect(
        &t,
        ("10.10.110.20", "10.200.1.10", tcp, 443),
        VerdictKind::Unknown,
        "no link on interface Ethernet1/4",
    );
    // The IPv6 underlay. The guard matches the IPv6 routes of BGP, and a
    // packet between the loopbacks of 2 leaves of the 2 data centres goes
    // over the interconnect on 4 equal paths. The control plane policy of
    // the last switch is not lowered, as for an IPv4 packet to a switch.
    let learned = |device: &str, prefix: &str| {
        e.guard[device].iter().any(|r| {
            r.vrf == "default" && r.prefix.to_string() == prefix && r.protocol.starts_with("bgp")
        })
    };
    assert!(learned("ams-spine1", "2001:db8:a02:d::1/128"));
    assert!(learned("iad-leaf3", "2001:db8:a01:b::1/128"));
    let leaf1 = "2001:db8:a01:b::1";
    let a = underlay(&t, leaf1, "2001:db8:a02:d::1", "ams-spine1");
    assert_eq!(a.len(), 4, "{a:#?}");
    for (kind, text, steps) in &a {
        assert_eq!(*kind, VerdictKind::Unknown, "{text}");
        assert!(
            text.contains("iad-leaf3:control-plane:copp-system-p-policy-strict"),
            "{text}"
        );
        let dci = steps
            .iter()
            .any(|s| s == "ams-bl1/out/Ethernet1/2" || s == "ams-bl2/out/Ethernet1/2");
        assert!(
            dci && steps.last().is_some_and(|s| s == "iad-leaf3/local/policer"),
            "{steps:?}"
        );
    }
    let a = underlay(&t, leaf1, "2001:db8:a01:c::1", "ams-spine1");
    assert_eq!(a.len(), 1, "{a:#?}");
    assert!(
        a[0].2.iter().any(|s| s == "ams-spine1/out/Ethernet1/2"),
        "{a:#?}"
    );
    assert_eq!(
        a[0].2.last().map(String::as_str),
        Some("ams-leaf2/local/policer")
    );
    let a = underlay(&t, leaf1, "2001:db8:ffff::1", "ams-spine2");
    assert_eq!(a.len(), 1, "{a:#?}");
    assert_eq!(a[0].0, VerdictKind::Drop, "{a:#?}");
    assert!(a[0].1.contains("no route in VRF default"), "{a:#?}");
}

#[tokio::test]
#[ignore = "slow-e2e"]
async fn wan_withdrawal_checks_the_other_exit_and_the_shop_reply() {
    use rsim_ingest::scenario::Layer;
    use rsim_routing::bgp::ConvergenceKind;

    let tmp = tempfile::tempdir().unwrap();
    rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().unwrap();
    assert_eq!(snap.devices.len(), 40);
    let initial = estate::build(&store, &snap).unwrap();
    let prefix = "10.22.110.0/24".parse::<rsim_core::Prefix>().unwrap();
    let first = ("fra-wan1".to_string(), "default".to_string());
    let second = ("fra-wan2".to_string(), "default".to_string());
    let lost = "10.250.0.3".parse::<IpAddr>().unwrap();
    let surviving = "10.250.0.1".parse::<IpAddr>().unwrap();
    let before = initial.bgp_routing.as_ref().unwrap();
    assert_eq!(before.installed[&second].next_hops[&prefix], [lost].into());
    assert_eq!(
        before.installed[&first].next_hops[&prefix],
        [surviving].into()
    );
    assert_eq!(
        before.result.as_deref().unwrap().as_ref().unwrap().worst,
        ConvergenceKind::Converged
    );
    let twin = initial.builder.build().unwrap();
    let shop = |t: &Twin| run(t, "10.22.110.21", "10.11.10.11", PROTO_TCP, 443);
    let delivered = |t: &Twin| {
        let a = shop(t);
        let forward = verdicts(&a);
        assert!(!forward.is_empty());
        for (i, (kind, reason)) in forward.iter().enumerate() {
            assert_eq!(*kind, VerdictKind::Deliver, "{reason}");
            assert!(reason.contains("fra-dc-leaf1/vlan10/"), "{reason}");
            let reply = verdicts(a.reply_of(i).expect("shop reply must run"));
            assert!(!reply.is_empty());
            for (kind, reason) in reply {
                assert_eq!(kind, VerdictKind::Deliver, "{reason}");
            }
        }
    };
    delivered(&twin);
    let base = estate::base(&store, &snap, &twin).unwrap();
    let layers = [Layer::parse("link-down fra-wan2:TenGigE0/0/0/0").unwrap()];
    let held = estate::build_scenario_on(&base, &twin, &store, &snap, &layers, None).unwrap();
    let full = estate::build_scenario_as(&store, &snap, &layers, &["1".into()]).unwrap();
    let incremental = delta::same(&full, &held, &twin).expect("both scenario twins must build");
    let fresh = full.builder.clone().build().unwrap();
    for (e, t) in [(&held, &incremental), (&full, &fresh)] {
        let b = e.bgp_routing.as_ref().unwrap();
        let result = b.result.as_deref().unwrap().as_ref().unwrap();
        // A failed session cannot supply a tie breaker. The routers on
        // the surviving /31 retain their direct external peer.
        assert!(!b.input.observed.iter().any(|o| {
            (o.device == "fra-wan2" && o.next_hops.contains(&lost))
                || (o.device == "par-wan2" && o.next_hops.contains(&ip("10.250.0.2")))
        }));
        for (device, peer) in [("fra-wan2", lost), ("par-wan2", ip("10.250.0.2"))] {
            assert!(b.changed.iter().any(|c| c.end.device == device
                && c.end.vrf == "default"
                && c.end.neighbor == peer
                && c.state.name() == "down"
                && c.cause == "interface down"));
        }
        assert!(
            !b.installed
                .get(&second)
                .is_some_and(|i| i.next_hops.values().any(|h| h.contains(&lost)))
        );
        // An unrelated group with more than one stable solution must
        // not decide the shop flow. Verify both prefixes on the live link.
        assert!(matches!(
            result.worst,
            ConvergenceKind::Converged | ConvergenceKind::MultipleStableOutcomes
        ));
        let shop_prefix = "10.11.10.11/32".parse::<rsim_core::Prefix>().unwrap();
        let paris = ("par-wan1".to_string(), "default".to_string());
        for (router, network, peer) in [
            (&first, prefix, surviving),
            (&paris, shop_prefix, ip("10.250.0.0")),
        ] {
            let installed = &b.installed[router];
            assert!(
                !installed.unknown.contains(&network),
                "{router:?} {network}"
            );
            assert_eq!(installed.next_hops[&network], [peer].into());
        }
        delivered(t);
    }
}

mod scale;
