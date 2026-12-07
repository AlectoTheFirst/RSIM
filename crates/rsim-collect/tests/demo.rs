//! The demo estate: the committed folder `demo/` is the output of the
//! generator, the seed writes its cycles into a new store, and the twin of
//! the newest snapshot answers the planned path queries between the sites.

#![cfg(all(feature = "nxos", feature = "iosxe", feature = "iosxr"))]

#[path = "../examples/demo_enterprise/mod.rs"]
mod demo_enterprise;

#[path = "../../rsim-ingest/tests/support/delta.rs"]
mod delta;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rsim_core::{Header, PROTO_TCP, PROTO_UDP, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::estate;
use rsim_store::{Keys, Store};

/// The committed demo folder.
fn committed() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demo")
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
        "demo/ is not current; run `cargo run -p rsim-collect --example demo_enterprise -- demo`. \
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

#[tokio::test]
async fn the_seed_refuses_a_store_with_a_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let reports = rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    assert_eq!(reports.len(), demo_enterprise::CYCLES);
    for r in &reports {
        assert!(r.snapshot.is_some(), "{r:?}");
        assert!(!r.changed.is_empty(), "{r:?}");
    }
    let e = rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap_err();
    assert!(e.contains("the store has a snapshot"), "{e}");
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
        .iter()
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
async fn each_function_of_the_demo_twin_has_a_source_span() {
    let tmp = tempfile::tempdir().unwrap();
    rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().expect("a snapshot");
    let t = estate::build(&store, &snap)
        .unwrap()
        .builder
        .build()
        .expect("the twin builds");
    let empty: Vec<String> = t
        .functions()
        .filter(|f| f.provenance().is_empty())
        .map(|f| f.id().to_string())
        .collect();
    assert!(empty.is_empty(), "functions with no source span: {empty:?}");
    // The spans of one file share one `Arc`.
    let mut first: std::collections::BTreeMap<String, std::sync::Arc<str>> = Default::default();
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
}

#[tokio::test]
async fn the_twin_of_the_newest_snapshot_answers_the_planned_queries() {
    let tmp = tempfile::tempdir().unwrap();
    rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().expect("a snapshot");
    assert_eq!(snap.devices.len(), 40);
    let e = estate::build(&store, &snap).unwrap();
    for (device, cov) in &e.coverage {
        let unhandled: Vec<&String> = cov.unhandled.keys().collect();
        assert!(unhandled.is_empty(), "{device}: {unhandled:?}");
        let unread = e.unread.get(device).cloned().unwrap_or_default();
        assert!(unread.is_empty(), "{device}: {unread:?}");
    }
    // The AS-external LSAs of the WAN routers come from their
    // redistribution of BGP into OSPF, and each one matches.
    let wans = ["10.17.0.1", "10.17.0.2", "10.27.0.1", "10.27.0.2"];
    let mut redistributed = 0;
    let mut external: BTreeMap<String, usize> = BTreeMap::new();
    for rows in e.ospf_guard.values() {
        for r in rows.iter().filter(|r| r.area.is_none()) {
            *external.entry(r.category.name().to_string()).or_default() += 1;
            if wans.iter().any(|w| r.key.ends_with(&format!(" from {w}"))) {
                redistributed += 1;
            }
        }
    }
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
    let t = e.builder.build().expect("the twin builds");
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
        VerdictKind::Unknown,
        "no link on interface GigabitEthernet0/0/0",
    );
}

#[tokio::test]
async fn a_scenario_that_changes_no_routing_input_has_the_bgp_result_of_the_base() {
    let tmp = tempfile::tempdir().unwrap();
    rsim_collect::demo::seed(new_store(tmp.path()), &committed())
        .await
        .unwrap();
    let store = new_store(tmp.path());
    let snap = store.latest().unwrap().expect("a snapshot");
    let parts = |e: &estate::Estate| {
        let b = e.bgp_routing.as_ref().expect("a BGP calculation");
        let r = b.result.as_deref().expect("a result").as_ref().expect("ok");
        let parts: Vec<_> = r.groups.iter().flat_map(|g| g.parts.clone()).collect();
        (r.worst, parts)
    };
    let base = estate::build(&store, &snap).unwrap();
    let (worst, base_parts) = parts(&base);
    assert_eq!(worst, rsim_routing::bgp::ConvergenceKind::Converged);
    // The base has components that only the collected selection decides.
    let collected = rsim_routing::bgp::Method::CollectedState;
    assert!(base_parts.iter().any(|p| p.method == collected));
    // A host port of an access switch.
    let layer = rsim_ingest::scenario::Layer::parse("link-down par-acc1:GigabitEthernet1/0/2");
    let s = estate::build_scenario(&store, &snap, &[layer.unwrap()]).unwrap();
    assert_eq!(parts(&s), (worst, base_parts));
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
    let port = Layer::parse("link-down par-acc1:GigabitEthernet1/0/2").unwrap();
    let uplink = Layer::parse("link-down fra-acc5:TenGigabitEthernet1/1/1").unwrap();
    let line = snippet("par-acc4", "rsim test-stanza 1\n");
    // The layers, and the start of the identifier of each function that
    // the twin of the base does not hold. The uplink is a port toward
    // another bridge, so its layer changes functions of each switch.
    let cases: [(Vec<Layer>, &[&str]); 3] = [
        (vec![acl.clone()], &["fra-dc-bl1/acl-in/Ethernet1/1"]),
        (vec![port], &["par-acc"]),
        (vec![acl, shop, uplink, line], &[""]),
    ];
    for (layers, starts) in cases {
        let labels: Vec<String> = (1..=layers.len()).map(|n| n.to_string()).collect();
        let full = estate::build_scenario_as(&store, &snap, &layers, &labels).unwrap();
        let on = estate::build_scenario_on(&base, &twin, &store, &snap, &layers, None).unwrap();
        let again = estate::build_scenario_on(&base, &twin, &store, &snap, &layers, None)
            .unwrap()
            .builder
            .build()
            .expect("the twin of the scenario");
        let new: Vec<String> = again
            .not_shared_with(&twin)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(!new.is_empty());
        for id in &new {
            assert!(starts.iter().any(|s| id.starts_with(s)), "{id} of {new:?}");
        }
        delta::same(full, on, &twin);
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
    let t = estate::build_scenario_on(&base, &twin, &store, &snap, &layers, None)
        .unwrap()
        .builder
        .build()
        .expect("the twin of the scenario");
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
    // A flow that the base delivers through par-acc4 has the verdict of
    // the base.
    let flow = |t: &Twin| verdicts(&run(t, "10.22.110.21", "10.11.10.11", PROTO_TCP, 443));
    assert_eq!(flow(&t), flow(&twin));
    delta::same(full, on, &twin);
}

#[tokio::test]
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
    delta::same(full, on, &twin);
}
