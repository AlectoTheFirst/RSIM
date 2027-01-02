//! Compare both networks under `demos/` with the generator output.
//! Seed each store and check paths and guard evidence across all snapshots.

#[path = "../../examples/demo_enterprise/mod.rs"]
mod demo_enterprise;

use rsim_test_support::delta;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rsim_core::{
    Destination, EndpointId, FieldValue, Header, HeaderField, PROTO_TCP, PROTO_UDP, PacketSet,
    Verdict, VerdictKind,
};
use rsim_engine::{Answer, Executor, Query, ReplyResult, ReturnTarget, Twin};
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

/// Keep the entire fixture tree. Only Finder's metadata for the checkout
/// directory is local to the workstation.
fn fixture_files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut entries = files(dir);
    entries.remove(Path::new(".DS_Store"));
    entries
}

#[test]
fn the_fixture_inventory_keeps_extra_files_and_nested_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("cycle-1")).unwrap();
    for file in [".DS_Store", "extra.txt", "cycle-1/.DS_Store"] {
        std::fs::write(dir.join(file), b"extra").unwrap();
    }
    assert_eq!(
        fixture_files(dir).into_keys().collect::<Vec<_>>(),
        [Path::new("cycle-1/.DS_Store"), Path::new("extra.txt")]
    );
}

#[test]
fn the_committed_demo_folder_is_the_output_of_the_generator() {
    let tmp = tempfile::tempdir().unwrap();
    demo_enterprise::generate(tmp.path()).unwrap();
    let fresh = files(tmp.path());
    let old = fixture_files(&committed());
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
    let h = if proto == PROTO_TCP {
        h.with_tcp_flags(2)
    } else {
        h
    };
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

/// The unique endpoint with this address in a synthetic estate.
fn owner(t: &Twin, addr: &str) -> EndpointId {
    let endpoints: Vec<_> = t
        .endpoints()
        .filter(|e| e.addresses.contains(&ip(addr)))
        .collect();
    assert_eq!(endpoints.len(), 1, "{addr}: {endpoints:?}");
    endpoints[0].id.clone()
}

fn tuple(set: &PacketSet, expected: &Header) -> bool {
    use HeaderField::{DstIp, DstPort, Protocol, SrcIp, SrcPort, TcpFlags};
    let fields = [SrcIp, DstIp, Protocol, SrcPort, DstPort, TcpFlags];
    set.project(&fields) == PacketSet::single(set.arena(), expected).project(&fields)
        && set.arena().fault().is_none()
}

fn return_to(reply: &Answer, sender: &EndpointId, expected: &Header) -> bool {
    reply.branch_count() > 0
        && tuple(&reply.input, expected)
        && reply.branches().all(|b| {
            b.verdict == &Verdict::Deliver(Destination::Endpoint(sender.clone()))
                && reply.runs[b.run].return_target(b.end) == ReturnTarget::Sender
                && tuple(b.packets, expected)
        })
}

/// Check each delivered request separately, including the association
/// between a forward terminal and the answer to its own reply.
fn expect(t: &Twin, (src, dst, proto, port): (&str, &str, u8, u16), kind: VerdictKind, text: &str) {
    let a = run(t, src, dst, proto, port);
    assert!(a.branch_count() > 0, "{src} -> {dst}: no branch");
    let mut terminals = std::collections::BTreeSet::new();
    for b in a.branches() {
        assert_eq!(
            b.verdict.kind(),
            kind,
            "{src} -> {dst}:{port}: {:?}",
            b.verdict
        );
        match b.verdict {
            Verdict::Deliver(Destination::Endpoint(at)) => {
                let recipient = owner(t, dst);
                assert!(recipient.as_str().starts_with(text), "{recipient:?}");
                assert_eq!(at, &recipient);
                let sender = owner(t, src);
                let mut request = Header::request(ip(src), ip(dst), proto)
                    .with_src_port(40000)
                    .with_dst_port(port);
                let mut response = Header::request(ip(dst), ip(src), proto)
                    .with_src_port(port)
                    .with_dst_port(40000);
                if proto == PROTO_TCP {
                    request = request.with_tcp_flags(2);
                    response = response.with_tcp_flags(18);
                }
                assert!(
                    tuple(b.packets, &request),
                    "{src} -> {dst}: {:?}",
                    b.packets.witness()
                );
                terminals.insert((b.run, b.end));
                let Some(ReplyResult::Ran(reply)) = a.reply_for(&b) else {
                    panic!("no reply for {src} -> {dst}");
                };
                assert!(
                    return_to(reply, &sender, &response),
                    "{src} -> {dst}: {:?}",
                    verdicts(reply)
                );
                if (src, dst, port) == ("10.16.10.11", "10.16.20.12", 8443) {
                    assert_eq!(sender.as_str(), "ams-leaf1/vlan110/02:5e:0a:10:0a:0b");
                    assert_eq!(at.as_str(), "ams-leaf2/vlan120/02:5e:0a:10:14:0c");
                    assert_eq!(a.branch_count(), 1);
                    assert_eq!(reply.branch_count(), 1);
                    let other = owner(t, "10.16.10.12");
                    assert_ne!(other, sender);
                    assert!(!return_to(reply, &other, &response));
                    // The original query left the TCP flags unspecified.
                    // Check all of its terminals as a separate control.
                    let any = Header::request(ip(src), ip(dst), proto)
                        .with_src_port(40000)
                        .with_dst_port(port);
                    let broad = Executor::new(t).run(&Query::path(t, &any)).unwrap();
                    assert!(broad.branch_count() > 0);
                    for terminal in broad.branches() {
                        assert_eq!(terminal.verdict, b.verdict);
                        let Some(ReplyResult::Ran(answer)) = broad.reply_for(&terminal) else {
                            panic!("missing reply on the unspecified-flags control")
                        };
                        assert!(answer.branch_count() > 0);
                        for returned in answer.branches() {
                            assert_eq!(
                                returned.verdict,
                                &Verdict::Deliver(Destination::Endpoint(sender.clone()))
                            );
                            assert_eq!(
                                answer.runs[returned.run].return_target(returned.end),
                                ReturnTarget::Sender
                            );
                        }
                    }
                    let mut empty = reply.as_ref().clone();
                    empty.runs.clear();
                    assert!(
                        verdicts(&empty)
                            .iter()
                            .all(|(k, _)| *k == VerdictKind::Deliver)
                    );
                    assert!(!return_to(&empty, &sender, &response));
                }
            }
            Verdict::Exit(exit) => assert_eq!(exit.interface.as_str(), text),
            Verdict::Unknown(reason) | Verdict::Drop(reason) => {
                assert!(reason.detail.contains(text), "{reason:?}")
            }
            other => panic!("expected a host, got {other:?}"),
        }
    }
    if kind == VerdictKind::Deliver {
        assert_eq!(terminals.len(), a.replies.len());
    }
}

// Compare both readings of every row, including duplicate rows and the
// reasons for mismatches. Line numbers may move when a command changes.
type GuardRows = BTreeMap<String, usize>;

fn guard_rows(e: &estate::Estate, cycle: usize) -> GuardRows {
    let mut rows = GuardRows::new();
    let mut counts = BTreeMap::new();
    let mut insert = |kind: &str, category: &str, row: String| {
        *rows.entry(format!("{kind} {category} {row}")).or_default() += 1;
        *counts.entry(format!("{kind} {category}")).or_insert(0usize) += 1;
    };
    for (device, table) in &e.guard {
        for r in table {
            let mut row = format!(
                "{device} {} {} {} {:?} {:?} {:?} {:?}",
                r.vrf, r.prefix, r.protocol, r.computed, r.collected, r.fields, r.reason
            );
            // The four ASR1002-HX firewalls moved their two internet-edge
            // cables to bay 1. Provider ports on the edges did not move.
            if matches!(
                device.as_str(),
                "ams-fw1" | "ams-fw2" | "iad-fw1" | "iad-fw2"
            ) {
                row = row
                    .replace("GigabitEthernet0/0/0", "TenGigabitEthernet0/1/5")
                    .replace("GigabitEthernet0/0/1", "TenGigabitEthernet0/1/6");
            }
            insert("RIB", r.category.name(), row);
        }
    }
    for (device, table) in &e.ospf_guard {
        for r in table {
            insert(
                "OSPF",
                r.category.name(),
                format!(
                    "{device} {:?} {} {:?} {:?} {} {:?} {:?} {:?} {:?}",
                    r.version,
                    r.vrf,
                    r.area,
                    r.lsa_type,
                    r.key,
                    r.built,
                    r.collected,
                    r.fields,
                    r.reason
                ),
            );
        }
    }
    for r in &e.cable_guard {
        insert(
            "cable",
            &format!("{:?}", r.status),
            format!(
                "{} {} {:?} {:?} {:?}",
                r.device, r.port, r.cabled, r.observed, r.cables
            ),
        );
    }
    for (device, tables) in &e.unguarded {
        for (vrf, reason) in tables {
            insert("RIB", "unguarded", format!("{device} {vrf} {reason}"));
        }
    }
    eprintln!("cycle {cycle} guards {counts:?}");
    rows
}

fn compare_guards(previous: &[GuardRows], generated: &[GuardRows]) {
    assert_eq!(previous.len(), 3);
    assert_eq!(generated.len(), 3);
    for (i, (old, new)) in previous.iter().zip(generated).enumerate() {
        let changes = |a: &GuardRows, b: &GuardRows| {
            a.iter()
                .filter(|(k, v)| b.get(*k) != Some(*v))
                .map(|(k, v)| (k.clone(), *v))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            changes(old, new),
            changes(new, old),
            "guard deltas in cycle {}",
            i + 1
        );
    }
}

#[tokio::test]
async fn the_demo_store_seeds_builds_and_answers_the_planned_queries() {
    replay_enterprise(&committed()).await;
}

#[tokio::test]
#[ignore = "slow-e2e"]
async fn generated_enterprise_preserves_guards_and_the_planned_queries() {
    let source = tempfile::tempdir().unwrap();
    demo_enterprise::generate(source.path()).unwrap();
    let new = replay_enterprise(source.path()).await;
    let old = replay_enterprise(&committed()).await;
    compare_guards(&old, &new);
}

fn check_enterprise_guards(store: &Store, snap: &Snapshot, e: &estate::Estate) {
    check_collection(store, snap, e, 6);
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
}

async fn replay_enterprise(source: &Path) -> Vec<GuardRows> {
    let tmp = tempfile::tempdir().unwrap();
    let reports = rsim_collect::demo::seed(new_store(tmp.path()), source)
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
    let err = rsim_collect::demo::seed(new_store(tmp.path()), source)
        .await
        .unwrap_err();
    assert!(err.contains("the store has a snapshot"), "{err}");

    let store = new_store(tmp.path());

    let mut history = Vec::new();
    for (i, report) in reports[..2].iter().enumerate() {
        let snap = store.snapshot(report.snapshot.unwrap()).unwrap();
        assert_eq!(snap.devices.len(), 40);
        let e = estate::build(&store, &snap).unwrap();
        check_enterprise_guards(&store, &snap, &e);
        history.push(guard_rows(&e, i + 1));
        let twin = e.builder.build().unwrap();
        let ssh = ("10.12.110.20", "10.11.10.11", PROTO_TCP, 22);
        if i == 0 {
            expect(&twin, ssh, VerdictKind::Deliver, "fra-dc-leaf1/vlan10/");
        } else {
            expect(&twin, ssh, VerdictKind::Drop, "DC-IN/30");
        }
        expect(
            &twin,
            (ssh.0, ssh.1, PROTO_TCP, 443),
            VerdictKind::Deliver,
            "fra-dc-leaf1/vlan10/",
        );
        expect(
            &twin,
            (ssh.0, "10.11.30.11", PROTO_TCP, 1433),
            VerdictKind::Drop,
            "DC-IN/10",
        );
    }
    let snap = store.latest().unwrap().expect("a snapshot");
    assert_eq!(snap.devices.len(), 40);
    let e = estate::build(&store, &snap).unwrap();
    check_enterprise_guards(&store, &snap, &e);
    history.push(guard_rows(&e, 3));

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
    history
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
        (
            vec![acl, shop, uplink, line],
            &[
                "fra-acc",
                "fra-core",
                "fra-dc-bl1/acl-in/",
                "fra-dc-leaf1/",
                "fra-dc-leaf2/host/",
                "par-acc1/host/",
                "par-acc2/host/",
                "par-acc3/host/",
                "par-core1/handoff/",
                "par-core1/route",
                "par-acc4/",
            ],
        ),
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
        assert!(
            new.iter()
                .any(|id| id.starts_with("fra-dc-bl1/acl-in/Ethernet1/1"))
        );
        if layers.len() == 4 {
            for prefix in ["fra-acc5/", "fra-dc-leaf1/acl-in/Vlan10"] {
                assert!(
                    new.iter().any(|id| id.starts_with(prefix)),
                    "{prefix}: {new:?}"
                );
            }
            let devices: std::collections::BTreeSet<_> =
                new.iter().map(|f| f.split_once('/').unwrap().0).collect();
            assert_eq!(
                devices,
                [
                    "fra-acc1",
                    "fra-acc2",
                    "fra-acc3",
                    "fra-acc4",
                    "fra-acc5",
                    "fra-acc6",
                    "fra-acc7",
                    "fra-acc8",
                    "fra-core1",
                    "fra-core2",
                    "fra-dc-bl1",
                    "fra-dc-leaf1",
                    "fra-dc-leaf2",
                    "par-core1",
                    "par-acc1",
                    "par-acc2",
                    "par-acc3",
                    "par-acc4"
                ]
                .into()
            );
            let answer = run(&again, "10.22.110.21", "10.11.10.11", PROTO_TCP, 443);
            assert!(answer.branch_count() > 0);
            for b in answer.branches() {
                assert_eq!(
                    b.verdict,
                    &Verdict::Deliver(Destination::Endpoint(owner(&again, "10.11.10.11")))
                );
                let Some(ReplyResult::Ran(reply)) = answer.reply_for(&b) else {
                    panic!("no shop reply")
                };
                assert!(reply.branch_count() > 0);
                for r in reply.branches() {
                    let Verdict::Drop(reason) = r.verdict else {
                        panic!("{:?}", r.verdict)
                    };
                    assert_eq!(reason.code, rsim_core::ReasonCode::Denied);
                    assert!(reason.detail.contains("SHOP-OUT"), "{reason:?}");
                }
            }
            for stable in ["par-acc1/mac", "par-core1/mac"] {
                let id = rsim_core::FunctionId::new(stable);
                assert!(
                    std::sync::Arc::ptr_eq(
                        twin.function(&id).unwrap(),
                        again.function(&id).unwrap()
                    ),
                    "{stable}"
                );
            }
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
    for port in [
        "par-acc4/port/TenGigabitEthernet1/1/3",
        "par-core1/port/TenGigabitEthernet1/0/14",
    ] {
        for function in ["in", "out"] {
            let id = format!("{port}/{function}");
            assert!(new.contains(&id), "{id} of {new:?}");
        }
    }

    let fresh = full.builder.build().unwrap();
    let dst = "10.11.10.11";
    for (src, switch, ingress) in [
        ("10.22.110.21", "par-acc1", 2),
        ("10.22.110.32", "par-acc4", 1),
        ("10.22.110.33", "par-acc4", 2),
    ] {
        expect(
            &twin,
            (src, dst, PROTO_TCP, 443),
            VerdictKind::Deliver,
            "fra-dc-leaf1/vlan10/",
        );
        let flow = |t: &Twin| run(t, src, dst, PROTO_TCP, 443);
        let answer = flow(&t);
        delta::same_path(&flow(&fresh), &answer);
        let request = Header::request(ip(src), ip(dst), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        let response = Header::request(ip(dst), ip(src), PROTO_TCP)
            .with_src_port(443)
            .with_dst_port(40000)
            .with_tcp_flags(18);
        let mut copies = Vec::new();
        let mut delivered = 0;
        for branch in answer.branches() {
            assert!(tuple(&branch.packets.project_original(), &request), "{src}");
            let copy = branch
                .steps
                .iter()
                .find_map(|s| s.flood_copy.as_ref())
                .expect("unlearned MAC");
            assert_eq!(copy.flood.as_str(), format!("{switch}/flood"));
            copies.push(copy.port.to_string());
            if copy.port.as_str().starts_with("GigabitEthernet") {
                assert!(
                    matches!(branch.verdict,Verdict::Unknown(r) if r.code == rsim_core::ReasonCode::NoLink),
                    "{:?}",
                    branch.verdict
                );
                assert!(answer.reply_for(&branch).is_none());
            } else if switch == "par-acc1" {
                assert_eq!(copy.port.as_str(), "TenGigabitEthernet1/1/1");
                assert!(branch.steps.iter().any(|s| {
                    s.function
                        .as_str()
                        .starts_with("par-core1/port/TenGigabitEthernet1/0/10/")
                }));
                assert_eq!(
                    branch.verdict,
                    &Verdict::Deliver(Destination::Endpoint(owner(&t, dst)))
                );
                assert!(tuple(branch.packets, &request));
                delivered += 1;
                let Some(ReplyResult::Ran(reply)) = answer.reply_for(&branch) else {
                    panic!("no return for {src}")
                };
                assert!(tuple(&reply.input, &response));
                let mut returns = 0;
                let mut outcomes = std::collections::BTreeMap::new();
                for r in reply.branches() {
                    let end = r.steps.last().unwrap();
                    *outcomes
                        .entry((end.function.to_string(), format!("{:?}", r.verdict.kind())))
                        .or_insert(0) += 1;
                    match r.verdict {
                        Verdict::Deliver(endpoint) => {
                            assert_eq!(endpoint, &Destination::Endpoint(owner(&t, src)));
                            assert_eq!(
                                reply.runs[r.run].return_target(r.end),
                                ReturnTarget::Sender
                            );
                            assert!(tuple(r.packets, &response));
                            returns += 1;
                        }
                        Verdict::Unknown(why) => match why.code {
                            rsim_core::ReasonCode::NoLink => {
                                assert!(end.function.as_str().contains("/port/"), "{end:?}")
                            }
                            rsim_core::ReasonCode::IncompleteTable
                            | rsim_core::ReasonCode::UnhandledStanza => assert!(
                                why.detail.contains("spanning tree") && why.detail.contains("110"),
                                "{why:?}"
                            ),
                            _ => panic!("{why:?}"),
                        },
                        Verdict::Drop(why) => {
                            assert_eq!(why.code, rsim_core::ReasonCode::Denied);
                            assert!(
                                why.detail.contains(
                                    "spanning tree blocks on TenGigabitEthernet1/1/2 in VLAN 110"
                                ) || why.detail == "destination MAC not a MAC of the router",
                                "{why:?}"
                            );
                        }
                        other => panic!("unexpected return copy {other:?}"),
                    }
                }
                assert_eq!(returns, 4);
                // Each of four reverse paths floods once into each access
                // tree. Only A1's sender port accepts the returning frame.
                let mut expected = std::collections::BTreeMap::new();
                let mut expect = |name: String, kind: &str, n| {
                    assert!(expected.insert((name, kind.to_string()), n).is_none());
                };
                expect(
                    "par-acc1/port/GigabitEthernet1/0/2/out".into(),
                    "Deliver",
                    4,
                );
                for access in 1..=3 {
                    expect(
                        format!("par-acc{access}/port/TenGigabitEthernet1/1/2/stp-in"),
                        "Drop",
                        4,
                    );
                }
                for (access, ports) in [(2, 4), (3, 3)] {
                    for port in 1..=ports {
                        expect(
                            format!("par-acc{access}/port/GigabitEthernet1/0/{port}/out"),
                            "Unknown",
                            4,
                        );
                    }
                }
                for port in [1, 3] {
                    expect(
                        format!("par-acc4/port/TenGigabitEthernet1/1/{port}/stp-in"),
                        "Unknown",
                        4,
                    );
                }
                for core in [1, 2] {
                    expect(format!("par-core{core}/handoff/Vlan110"), "Drop", 2);
                }
                expect(
                    "par-core2/port/TenGigabitEthernet1/0/13/stp-out".into(),
                    "Unknown",
                    4,
                );
                assert_eq!(outcomes, expected);
            } else {
                // Both cost and port number of the new trunk are absent.
                let last = branch.steps.last().unwrap();
                assert!(
                    last.function
                        .as_str()
                        .starts_with(&format!("{switch}/port/{}/", copy.port))
                );
                assert!(
                    matches!(branch.verdict,Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable),
                    "{:?}",
                    branch.verdict
                );
                assert!(
                    last.reason
                        .detail
                        .contains("missing path cost and sender port ID"),
                    "{:?}",
                    last.reason
                );
                assert!(last.reason.detail.contains("VLAN 110"));
                assert!(
                    last.provenance.contains(&layers[2].span(3)),
                    "{:?}",
                    last.provenance
                );
                assert!(answer.reply_for(&branch).is_none());
            }
        }
        let mut wanted: Vec<_> = (1..=3)
            .filter(|n| *n != ingress)
            .map(|p| format!("GigabitEthernet1/0/{p}"))
            .collect();
        if switch == "par-acc1" {
            assert_eq!(delivered, 4);
            wanted.extend(vec!["TenGigabitEthernet1/1/1".into(); 4]);
        } else {
            assert_eq!(delivered, 0);
            wanted.extend((1..=3).map(|p| format!("TenGigabitEthernet1/1/{p}")));
        }
        copies.sort();
        assert_eq!(copies, wanted, "{src}");
    }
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
    let mut old = fixture_files(&committed_global());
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
    let recipient = owner(t, dst);
    assert!(recipient.as_str().starts_with(at));
    assert!(a.branch_count() > 0);
    for b in a.branches() {
        assert_eq!(
            b.verdict,
            &Verdict::Deliver(Destination::Endpoint(recipient.clone()))
        );
        let Some(ReplyResult::Ran(answer)) = a.reply_for(&b) else {
            panic!("missing reply for {src} -> {dst}")
        };
        assert!(answer.branch_count() > 0);
        for ret in answer.branches() {
            assert_eq!(ret.verdict.kind(), reply);
            let Verdict::Drop(reason) = ret.verdict else {
                panic!("expected a denied return")
            };
            assert!(reason.detail.contains(text), "{reason:?}");
        }
    }
}

/// Assert the last known exit, without assigning a recipient beyond it.
fn provider_exit(t: &Twin, primary: bool) {
    let (device, gateway, address, provider) = if primary {
        ("ams-edge1", "10.1.102.1", "203.0.113.0", "203.0.113.1")
    } else {
        ("ams-edge2", "10.1.102.5", "198.51.100.0", "198.51.100.1")
    };
    let request = Header::request(ip("10.16.10.11"), ip("198.51.100.80"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    let answer = Executor::new(t)
        .run(&Query::path(t, &request).without_reply())
        .unwrap();
    assert!(answer.branch_count() > 0);
    assert!(answer.replies.is_empty());
    assert!(tuple(&answer.input, &request));
    for b in answer.branches() {
        let Verdict::Exit(exit) = b.verdict else {
            panic!("expected {device}, got {:?}", b.verdict);
        };
        let serves = |at: &rsim_core::ExitPoint| {
            at.device.as_str() == device && at.interface.as_str() == "GigabitEthernet0/0/0"
        };
        assert!(serves(exit), "{exit}");
        let mut wrong = exit.clone();
        wrong.device = rsim_core::DeviceId::new(if primary { "ams-edge2" } else { "ams-edge1" });
        assert_eq!(wrong.interface, exit.interface);
        assert!(!serves(&wrong));
        let routed = |by: &str, via: &str| {
            b.steps.iter().any(|s| {
                s.device.as_ref().is_some_and(|d| d.as_str() == by)
                    && s.reason.code == rsim_core::ReasonCode::Routed
                    && s.reason.detail.contains(&format!(" via {via} on "))
            })
        };
        assert!(
            routed("ams-fw1", gateway),
            "{:?}",
            b.steps.iter().map(|s| &s.reason).collect::<Vec<_>>()
        );
        assert!(routed(device, provider));
        let pair = b.packets.witness().unwrap();
        assert_eq!(pair.original.src_ip, request.src_ip);
        assert_eq!(pair.original.src_port, request.src_port);
        assert_eq!(pair.original.dst_ip, request.dst_ip);
        assert_eq!(pair.original.dst_port, request.dst_port);
        assert_eq!(pair.current.src_ip.known(), Some(ip(address)));
        assert_eq!(pair.current.dst_ip, request.dst_ip);
        assert_eq!(pair.current.dst_port, request.dst_port);
        // The profile records overload as an allocated port without
        // specifying which value was available. Check the entire mapping
        // on this edge, including the distinction from an absent port.
        let mut translated = request.clone();
        translated.src_ip = FieldValue::Known(ip(address));
        translated.src_port = FieldValue::Unknown;
        assert!(
            b.state.has_port_writer(true),
            "unbound source port on {device}"
        );
        assert!(tuple(b.packets, &translated), "{pair:?}");
        let mut other_edge = translated.clone();
        other_edge.src_ip = FieldValue::Known(ip(if primary {
            "198.51.100.0"
        } else {
            "203.0.113.0"
        }));
        assert!(!tuple(b.packets, &other_edge));
        use HeaderField::{DstIp, DstPort, Protocol, SrcIp, SrcPort};
        let fields = [SrcIp, DstIp, Protocol, SrcPort, DstPort];
        // The summary and the walk use different arenas. Build the literal
        // comparison in the arena of each binding. Flags are outside a key.
        let agrees = |key: &PacketSet, h: &Header| {
            key.project(&fields) == PacketSet::single(key.arena(), h).project(&fields)
                && key.arena().fault().is_none()
        };
        let bindings: Vec<_> = b
            .state
            .sessions(&exit.device)
            .iter()
            .filter(|s| s.translated && agrees(&s.entry_flow, &request))
            .collect();
        assert_eq!(
            bindings.len(),
            1,
            "PAT entry for {src:?} on {device}",
            src = request.src_ip
        );
        assert!(
            agrees(&bindings[0].commit_flow, &translated),
            "PAT commit on {device}, got {:?}",
            bindings[0].commit_flow.witness()
        );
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
async fn generated_global_preserves_endpoint_ownership_and_the_provider_history() {
    let old = tokio::spawn(async { replay_global(&committed_global()).await }).await;
    let new = tokio::spawn(async {
        let source = tempfile::tempdir().unwrap();
        demo_enterprise::generate_global(source.path()).unwrap();
        replay_global(source.path()).await
    })
    .await;
    match (old, new) {
        (Ok(previous), Ok(generated)) => compare_guards(&previous, &generated),
        (previous, generated) => panic!(
            "committed replay: {:?}, generated replay: {:?}",
            previous.err(),
            generated.err()
        ),
    }
}

async fn replay_global(source: &Path) -> Vec<GuardRows> {
    let tmp = tempfile::tempdir().unwrap();
    let reports = rsim_collect::demo::seed(new_store(tmp.path()), source)
        .await
        .unwrap();
    assert_eq!(reports.len(), demo_enterprise::CYCLES);
    for r in &reports {
        assert!(r.snapshot.is_some(), "{r:?}");
        assert!(!r.changed.is_empty(), "{r:?}");
    }
    let store = new_store(tmp.path());
    let mut history = Vec::new();
    for (i, report) in reports[..2].iter().enumerate() {
        let snap = store.snapshot(report.snapshot.unwrap()).unwrap();
        history.push(check_global_cycle(&store, &snap, i + 1));
    }
    let snap = store.latest().unwrap().expect("a snapshot");
    history.push(check_global_cycle(&store, &snap, 3));
    // Reopen the last healthy observation separately from the outage.
    let healthy = store.snapshot(reports[1].snapshot.unwrap()).unwrap();
    let restored = estate::build(&store, &healthy)
        .unwrap()
        .builder
        .build()
        .unwrap();
    provider_exit(&restored, true);
    history
}

fn check_global_cycle(store: &Store, snap: &Snapshot, cycle: usize) -> GuardRows {
    assert_eq!(snap.devices.len(), 43);
    let e = estate::build(store, snap).unwrap();
    check_collection(store, snap, &e, 16);
    let rows = guard_rows(&e, cycle);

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
    assert_eq!(static_default("ams-edge1"), cycle < 3);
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
    if cycle == 1 {
        expect(
            &t,
            ("10.32.10.11", "10.16.30.11", tcp, 5432),
            VerdictKind::Drop,
            "DEV-IN/60",
        );
    } else {
        expect_reply(
            &t,
            ("10.32.10.11", "10.16.30.11", tcp, 5432),
            "ams-leaf3/vlan130/",
            VerdictKind::Drop,
            "PROD-IN/50",
        );
    }
    let internal_deny = if cycle == 1 { "DEV-IN/60" } else { "DEV-IN/70" };
    expect(
        &t,
        ("10.32.10.11", "10.16.30.11", tcp, 5433),
        VerdictKind::Drop,
        internal_deny,
    );
    expect(
        &t,
        ("10.32.10.11", "10.48.10.11", tcp, 8443),
        VerdictKind::Drop,
        internal_deny,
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
    provider_exit(&t, cycle < 3);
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
    rows
}

#[tokio::test]
#[ignore = "slow-e2e"]
async fn wan_withdrawal_checks_the_other_exit_and_the_shop_reply() {
    let cold = tokio::spawn(check_wan_withdrawal(false)).await;
    let warm = tokio::spawn(check_wan_withdrawal(true)).await;
    assert!(
        cold.is_ok() && warm.is_ok(),
        "cold: {cold:?}, warm: {warm:?}"
    );
}

async fn check_wan_withdrawal(warm: bool) {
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
    let delivered = |t: &Twin, withdrawn: bool| {
        let a = shop(t);
        let sender = owner(t, "10.22.110.21");
        let shop = owner(t, "10.11.10.11");
        assert!(shop.as_str().starts_with("fra-dc-leaf1/vlan10/"));
        let response = Header::request(ip("10.11.10.11"), ip("10.22.110.21"), PROTO_TCP)
            .with_src_port(443)
            .with_dst_port(40000)
            .with_tcp_flags(18);
        let live = |a: &Answer| {
            assert!(a.branch_count() > 0);
            if withdrawn {
                for b in a.branches() {
                    for s in &b.steps {
                        assert!(
                            !["fra-wan2", "par-wan2"].iter().any(|d| s
                                .function
                                .as_str()
                                .starts_with(&format!("{d}/port/TenGigE0/0/0/0/"))),
                            "stale forwarding at {}",
                            s.function
                        );
                    }
                }
            }
        };
        live(&a);
        for b in a.branches() {
            assert_eq!(
                b.verdict,
                &Verdict::Deliver(Destination::Endpoint(shop.clone()))
            );
            assert_eq!(
                b.packets.witness().unwrap().current.dst_mac,
                FieldValue::Known(rsim_core::Mac([2, 94, 10, 11, 10, 11]))
            );
            let Some(ReplyResult::Ran(reply)) = a.reply_for(&b) else {
                panic!("no shop reply for branch {}", b.index)
            };
            assert!(
                return_to(reply, &sender, &response),
                "{:?}",
                verdicts(reply)
            );
            live(reply);
            for r in reply.branches() {
                assert_eq!(
                    r.packets.witness().unwrap().current.dst_mac,
                    FieldValue::Known(rsim_core::Mac([2, 94, 10, 22, 110, 21]))
                );
            }
        }
    };
    if warm {
        delivered(&twin, false);
    }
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
            let groups: Vec<_> = result
                .groups
                .iter()
                .filter(|g| {
                    g.keys
                        .contains(&rsim_routing::bgp::RouteKey::unicast(network))
                })
                .collect();
            assert_eq!(groups.len(), 1, "{router:?} {network}");
            assert_eq!(
                groups[0].convergence.kind(),
                ConvergenceKind::Converged,
                "{router:?} {network}"
            );
            let installed = &b.installed[router];
            assert!(
                !installed.unknown.contains(&network),
                "{router:?} {network}"
            );
            assert_eq!(installed.next_hops[&network], [peer].into());
        }
        delivered(t, true);
    }
}

mod paris;
mod scale;
