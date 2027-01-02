//! Measure the WAN withdrawal through the public query and report APIs.
//! Use RSIM_DELTA_DEMO for a separately checked out fixture. Set
//! RSIM_ESTATE_FULL_FIRST=1 to reverse the two independent scenario builds.
//! The first held build includes preparing the base. The last reuses it.
//! The delta benchmark measures the underlying builds and comparison.
//! Set RSIM_ESTATE_ROUTERS to an even count from 2 through 10000 for
//! generated NX-OS pairs instead. RSIM_ESTATE_VRFS selects 1 to 5 VRFs.
//! RSIM_ESTATE_BGP_VRFS overrides that count up to 10 on BGP speakers.
//! Use a separate run with RSIM_BGP_COUNT=1 for phase heap measurements.
//! RSIM_ESTATE_GLOBAL=1 measures the 43-device demo and a pinned reload.
//! To measure a generated estate in three processes set RSIM_ESTATE_OUTPUT
//! to one private temporary directory. Run RSIM_ESTATE_PHASE=seed, full and
//! held in order with identical settings, then discard the directory.

#[path = "bgp_estate/combined.rs"]
mod combined;
#[path = "bgp_estate/global.rs"]
mod global;
#[path = "support/measurement.rs"]
mod measurement;
#[path = "bgp_estate/staged.rs"]
mod staged;

use std::path::Path;
use std::time::Instant;

use rsim_cli::commands::{self, Loaded};
use rsim_cli::{args, claims, impact, text};
use rsim_contract::claim::{ClaimArgs, ClaimResult};
use rsim_ingest::scenario::Layer;
use rsim_store::Store;
use serde_json::json;

fn phase<T>(name: &str, run: impl FnOnce() -> T) -> T {
    let heap = measurement::begin();
    let start = Instant::now();
    let value = run();
    let us = start.elapsed().as_micros();
    heap.finish(name);
    println!("phase={name} us={us}");
    value
}

fn seed(folder: &Path, generated: Option<&combined::Estate>, global: bool) {
    let name = if global { "global" } else { "enterprise" };
    let demo = std::env::var_os("RSIM_DELTA_DEMO")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../demos")
                .join(name)
        });
    let keys = rsim_test_support::fixture_store::keys(folder);
    let store = Store::open(folder.join("store"), keys).unwrap();
    if let Some(estate) = generated {
        return estate.seed(store);
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(rsim_collect::demo::seed(store, &demo))
        .unwrap();
}

/// The original enterprise capture has the two reciprocal WAN tables.
/// A checkout without these tables exercises the missing-evidence case.
fn surviving_wan_tables() -> bool {
    let custom = std::env::var_os("RSIM_DELTA_DEMO");
    let folder = custom
        .clone()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demos/enterprise"));
    let mut present = true;
    for (device, peer, prefix) in [
        ("fra-wan1", "10.250.0.1", "10.22.110.0/24"),
        ("par-wan1", "10.250.0.0", "10.11.10.11/32"),
    ] {
        let file = folder
            .join("cycle-1")
            .join(device)
            .join(format!("bgp_routes.default.{peer}.routes.txt"));
        match std::fs::read_to_string(&file) {
            Ok(raw) => assert!(
                raw.lines()
                    .any(|row| row.split_whitespace().any(|v| v == prefix)
                        && row.split_whitespace().any(|v| v == peer)),
                "{file:?} {prefix}"
            ),
            Err(e) if custom.is_some() && e.kind() == std::io::ErrorKind::NotFound => {
                present = false
            }
            Err(e) => panic!("{file:?}: {e}"),
        }
    }
    present
}

fn shop_tuple(packets: &rsim_contract::json::PacketSetJson, reverse: bool) {
    use rsim_contract::json::FieldJson::{Known, Original};
    let (src, dst, sport, dport) = if reverse {
        ("10.11.10.11", "10.22.110.21", 443, 40000)
    } else {
        ("10.22.110.21", "10.11.10.11", 40000, 443)
    };
    assert!(!packets.members.is_empty());
    for m in &packets.members {
        for (h, current) in [(&m.original, false), (&m.current, true)] {
            assert!(
                matches!(&h.source_ip, Known(v) if v==src)
                    || current && matches!(h.source_ip, Original),
                "{h:?}"
            );
            assert!(
                matches!(&h.destination_ip, Known(v) if v==dst)
                    || current && matches!(h.destination_ip, Original),
                "{h:?}"
            );
            assert!(
                matches!(h.iana_number, Known(6)) || current && matches!(h.iana_number, Original),
                "{h:?}"
            );
            assert!(
                matches!(h.source_port,Known(v) if v==sport)
                    || current && matches!(h.source_port, Original),
                "{h:?}"
            );
            assert!(
                matches!(h.destination_port,Known(v) if v==dport)
                    || current && matches!(h.destination_port, Original),
                "{h:?}"
            );
        }
    }
}

fn shop(topology: &str, twin: &Loaded, base: bool, tables: bool) -> Vec<u8> {
    let fields = json!({
        "topology": topology, "source.ip": "10.22.110.21", "destination.ip": "10.11.10.11",
        "network.transport": "tcp", "source.port": 40000, "destination.port": 443, "reply": true
    });
    let query = args::query(fields.as_object().unwrap(), &[]).unwrap();
    let path = phase("path", || commands::path(&query, twin).unwrap());
    let json = phase("path_json", || serde_json::to_vec(&path).unwrap());
    let rendered = phase("path_text", || text::path(&path));
    let state = twin
        .control
        .convergence
        .iter()
        .find(|row| row.scope == "bgp")
        .unwrap();
    println!(
        "snapshot={} bgp={} sessions={} json_bytes={} text_bytes={}",
        twin.identity.id,
        state.state,
        twin.control.sessions.len(),
        json.len(),
        rendered.len()
    );
    if base {
        assert_eq!(state.state, "converged");
    } else {
        assert!(twin.control.sessions.iter().any(|s| s.device == "fra-wan2"
            && s.vrf == "default"
            && s.peer == std::net::Ipv4Addr::new(10, 250, 0, 3)
            && s.state.name() == "down"
            && s.cause == "interface down"));
    }
    assert!(path.answer.branches_cut.is_none());
    assert!(!path.answer.branches.is_empty());
    let deliver = base || tables;
    assert_eq!(state.state, if deliver { "converged" } else { "unknown" });
    let owner = |address: &str| {
        let ip = address.parse::<std::net::IpAddr>().unwrap();
        let endpoints = twin
            .twin
            .endpoints()
            .filter(|e| e.addresses.contains(&ip))
            .collect::<Vec<_>>();
        assert_eq!(endpoints.len(), 1, "{address}");
        endpoints[0].id.as_str().to_owned()
    };
    let listener = owner("10.11.10.11");
    let sender = owner("10.22.110.21");
    assert_ne!(listener, sender);
    shop_tuple(&path.answer.input, false);
    let mut replies = std::collections::BTreeMap::new();
    for reply in &path.answer.replies {
        assert!(
            replies.insert(reply.forward_branch, reply).is_none(),
            "duplicate owner {}",
            reply.forward_branch
        );
    }
    for (index, branch) in path.answer.branches.iter().enumerate() {
        assert_eq!(branch.index, index);
        shop_tuple(&branch.packets, false);
        let reply = replies.remove(&index);
        println!(
            "branch={} verdict={} reply_ran={}",
            index,
            branch.verdict.kind,
            reply.is_some_and(|r| r.ran)
        );
        if deliver {
            assert_eq!(branch.verdict.kind, "deliver");
            let destination = branch.verdict.destination.as_ref().unwrap();
            assert_eq!(destination.endpoint.as_ref(), Some(&listener));
            assert!(destination.device.is_none());
            let reply = reply.expect("one reply per delivered request");
            assert!(reply.ran && reply.not_run_reason.is_none());
            let answer = reply.answer.as_ref().unwrap();
            assert!(answer.branches_cut.is_none() && !answer.branches.is_empty());
            shop_tuple(&answer.input, true);
            for b in &answer.branches {
                assert_eq!(b.verdict.kind, "deliver");
                let destination = b.verdict.destination.as_ref().unwrap();
                assert_eq!(destination.endpoint.as_ref(), Some(&sender));
                assert!(destination.device.is_none());
                shop_tuple(&b.packets, true);
            }
        } else {
            assert_eq!(branch.verdict.kind, "unknown");
            let detail = &branch.verdict.reason.as_ref().unwrap().detail;
            assert!(
                detail.contains("10.11.10.11/32")
                    && detail.contains("external LSAs of the unknown bgp routes"),
                "{detail}"
            );
            assert!(reply.is_none_or(|r| !r.ran && r.answer.is_none()));
        }
    }
    assert!(replies.is_empty(), "orphan replies: {replies:?}");
    json
}

fn reports(
    topology: &str,
    twin: &Loaded,
    base: &Loaded,
    mut output: Vec<Vec<u8>>,
    generated: bool,
) -> Vec<Vec<u8>> {
    let report = phase("impact", || {
        impact::report(topology, twin, base, &[], None).unwrap()
    });
    let impact = phase("impact_json", || serde_json::to_vec(&report).unwrap());
    println!(
        "impact_bytes={} uncertain_causes={}",
        impact.len(),
        report.uncertain.len()
    );
    if generated {
        assert!(report.uncertain.is_empty());
    }
    output.push(impact);
    drop(report);
    for claim in ["bgp-peers-up", "bgp-peers-agree", "rib-fib-agree"] {
        let args = ClaimArgs {
            topology: topology.into(),
            claim: claim.into(),
            devices: None,
            query: None,
            min: None,
        };
        let report = phase(claim, || claims::run(topology, twin, &args).unwrap());
        let bytes = phase("claim_json", || serde_json::to_vec(&report).unwrap());
        println!(
            "claim={claim} result={:?} rows={} bytes={}",
            report.result,
            report.evidence.len(),
            bytes.len()
        );
        assert!(!report.evidence.is_empty());
        if generated {
            // The withdrawn peer is configured consistently at both
            // ends. The guard checks only the comparable RIB rows.
            if claim.starts_with("bgp-") {
                assert_eq!(report.evidence.len(), twin.control.sessions.len());
            }
            let expected = if claim == "bgp-peers-up" {
                ClaimResult::Refuted
            } else {
                ClaimResult::Confirmed
            };
            assert_eq!(report.result, expected, "{claim}");
        }
        output.push(bytes);
    }
    output
}

fn main() {
    measurement::enable();
    if let Some(stage) = std::env::var_os("RSIM_ESTATE_PHASE") {
        let output = std::env::var_os("RSIM_ESTATE_OUTPUT").unwrap();
        let estate = combined::Estate::from_env().expect("only generated estates can be staged");
        assert!(std::env::var_os("RSIM_ESTATE_GLOBAL").is_none());
        return staged::run(Path::new(&output), stage.to_str().unwrap(), &estate);
    }
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let folder = data.to_str().unwrap();
    let topology = format!("{}{folder}", commands::STORE_PREFIX);
    let generated = combined::Estate::from_env();
    let global = std::env::var("RSIM_ESTATE_GLOBAL").as_deref() == Ok("1");
    assert!(!global || generated.is_none(), "choose one estate");
    phase("seed", || seed(&data, generated.as_ref(), global));
    let base = phase("base", || commands::load_store(folder).unwrap());
    if global {
        global::check(folder, &topology, &base);
        phase("release_base", || drop(base));
        phase("close_temporary_store", || tmp.close().unwrap());
        return;
    }
    let tables = generated.is_none() && surviving_wan_tables();
    let queries = |twin: &Loaded, initial| match &generated {
        Some(estate) => {
            phase("check", || estate.check(twin, initial));
            estate.queries(&topology, twin, initial)
        }
        None => vec![shop(&topology, twin, initial, tables)],
    };
    if generated.is_some() {
        let before = queries(&base, true);
        let reload = phase("reload", || commands::load_store(folder).unwrap());
        assert_eq!(base.control, reload.control);
        assert!(queries(&reload, true) == before, "reload answers differ");
    } else {
        queries(&base, true);
    }
    let down = if generated.is_some() {
        "link-down edge0:Ethernet1/49"
    } else {
        "link-down fra-wan2:TenGigE0/0/0/0"
    };
    let layers = [Layer::parse(down).unwrap()];
    let full_first = std::env::var("RSIM_ESTATE_FULL_FIRST").as_deref() == Ok("1");
    let mut expected = None;
    for held in [!full_first, full_first, true] {
        let twin = if held {
            phase("held", || {
                commands::load_on(&base, folder, &layers, None).unwrap()
            })
        } else {
            phase("full", || {
                commands::load_store_at(folder, None, &layers).unwrap()
            })
        };
        let actual = reports(
            &topology,
            &twin,
            &base,
            queries(&twin, false),
            generated.is_some(),
        );
        if let Some((control, output)) = &expected {
            assert_eq!(control, &twin.control);
            assert!(output == &actual, "scenario reports differ");
        } else {
            expected = Some((twin.control, actual));
        }
    }
    phase("release_base_and_reports", || {
        phase("release_reports", || drop(expected));
        phase("release_scenario_cache", || {
            let held = base.scenario_base.lock().unwrap().take().unwrap();
            assert_eq!(std::sync::Arc::strong_count(&held), 1);
            drop(held);
        });
        phase("release_base", || drop(base));
    });
    phase("close_temporary_store", || tmp.close().unwrap());
}
