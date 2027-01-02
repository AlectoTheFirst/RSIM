//! The blast radius and the sweep of the link failures of a scenario with
//! an added trunk, on the demo store.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_cli::blast::{self, Layers, Selector};
use rsim_cli::commands::{self, Loaded};
use rsim_cli::scenarios::Scenarios;
use rsim_cli::{SetInput, args};
use rsim_contract::json::{AnswerJson, BranchJson, PacketSetJson};
use rsim_ingest::scenario::{Layer, SourcePatch};
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

const PORT: u16 = 8787;

/// Seeds a new data folder of the test `tag` from the committed demo
/// folder.
#[allow(clippy::disallowed_methods)]
fn seed_demo(tag: &str) -> String {
    let data: PathBuf =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-api-blast-{tag}"));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    let keys = fixture_store::keys(&data);
    let store = rsim_store::Store::open(data.join("store"), keys).unwrap();
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demos/enterprise");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(rsim_collect::demo::seed(store, &demo))
        .unwrap();
    data.display().to_string()
}

/// A second trunk between `par-acc4` and `par-core1`: the 2 ports and the
/// link.
fn trunk() -> Vec<Layer> {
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

/// A set query from one host on par-acc1 and two on par-acc4 to TCP port 443.
fn input() -> SetInput {
    let v = json!({
        "topology": "store:demo",
        "source.ip": "10.22.110.21,10.22.110.32/31",
        "destination.ip": "10.11.10.11",
        "network.transport": "tcp",
        "destination.port": "443",
    });
    args::set_query(v.as_object().unwrap(), &[]).unwrap()
}

fn text<T: serde::Serialize>(v: &T) -> String {
    rsim_cli::json::to_text(v, false)
}

fn send(s: &State, method: &str, path: &str, body: Option<&Value>) -> Response {
    let (path, q) = path.split_once('?').unwrap_or((path, ""));
    let r = Request {
        method: method.into(),
        path: path.into(),
        query: q
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (k.to_string(), v.to_string())
            })
            .collect(),
        headers: BTreeMap::from([("host".to_string(), format!("127.0.0.1:{PORT}"))]),
        body: body.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
        peer: None,
    };
    handle(s, &r)
}

fn expect(r: Response, status: u16) -> Value {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

const SOURCES: &[&str] = &["10.22.110.21/32", "10.22.110.32/31"];

fn check_change(row: &Value, sources: &[&str], before: (&str, &str), after: (&str, &str)) {
    assert_eq!(row["changed_total"], 1);
    let changes = row["changed"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    let change = &changes[0];
    let packets = change["packets"]["members"].as_array().unwrap();
    assert!(!packets.is_empty());
    for member in packets {
        assert_eq!(member["original"]["source.ip"], json!({"in": sources}));
    }
    for (side, (kind, verdict)) in [("before", before), ("after", after)] {
        assert_eq!(change[side]["kind"], kind);
        assert_eq!(change[side]["verdict_kind"], verdict);
    }
}

fn counts(added: usize, removed: usize, changed: usize) -> Value {
    json!({"added": added, "removed": removed, "changed": changed})
}

fn check_trunk(radius: &Value) {
    // A1's direct link to the root is invariant under every cost on
    // A4's new link. A4's two hosts lack the deciding port vectors.
    let groups = radius["changed"].as_array().unwrap();
    assert_eq!(radius["changed_total"], 2);
    assert_eq!(groups.len(), 2);
    for (source, after) in [(SOURCES[0], "deliver"), (SOURCES[1], "unknown")] {
        let row = groups
            .iter()
            .find(|r| r["after"]["verdict_kind"] == after)
            .unwrap_or_else(|| panic!("{groups:?}"));
        let packets = row["packets"]["members"].as_array().unwrap();
        assert!(!packets.is_empty());
        for packet in packets {
            let source_set = if let Some(one) = source.strip_suffix("/32") {
                json!({"known":one})
            } else {
                json!({"in":[source]})
            };
            assert_eq!(packet["original"]["source.ip"], source_set, "{row}");
            assert_eq!(
                packet["original"]["destination.ip"],
                json!({"known":"10.11.10.11"})
            );
        }
        assert_eq!(row["before"]["verdict_kind"], "deliver");
        assert_eq!(row["before"]["kind"], "same");
        assert_eq!(row["after"]["kind"], "same_kind");
    }
    assert_eq!(radius["paths"]["counts"], counts(4, 0, 12));
    assert_eq!(radius["symmetry"]["before"], "symmetric");
    // Only .21 owns return paths. Its four shop paths remain symmetric.
    assert_eq!(radius["symmetry"]["after"], "symmetric");
    assert_eq!(radius["symmetry"]["regressions_total"], 0);
}

fn check_trunk_sweep(members: &Value) {
    let members = members.as_array().unwrap();
    assert_eq!(members.len(), 3);
    for (i, member) in members.iter().enumerate() {
        assert_eq!(
            member["layer"],
            format!("link-down par-acc4:TenGigabitEthernet1/1/{}", i + 1)
        );
        assert_eq!(member["result"], "changed");
    }
    assert_eq!(
        members[2]["far"],
        json!(["par-core1:TenGigabitEthernet1/0/14"])
    );

    // The gateway MAC is dynamic on Te1/1/1. Neither a topology change
    // nor losing that port can pin traffic to a missing egress. Each
    // original uplink carries one flood copy per host on par-acc4.
    for (i, lost) in members[..2].iter().enumerate() {
        assert_eq!(
            lost["far"],
            json!([format!("par-core{}:TenGigabitEthernet1/0/13", i + 1)])
        );
        assert_eq!(lost["changed_total"], 0);
        assert_eq!(lost["changed"], json!([]));
        assert_eq!(lost["forwarding"], json!(["rerouted", "evidence_changed"]));
        assert_eq!(lost["paths"], counts(0, 2, 4));
        assert_eq!(lost["symmetry"]["before"], "symmetric");
        assert_eq!(lost["symmetry"]["after"], "symmetric");
        assert_eq!(lost["symmetry"]["regressions_total"], 0);
    }

    // Removing the unobserved trunk leaves a complete tree.
    check_change(
        &members[2],
        &SOURCES[1..],
        ("same_kind", "unknown"),
        ("same_kind", "deliver"),
    );
    assert_eq!(members[2]["paths"], counts(2, 0, 10));
}

const SHOP: &str = "10.11.10.11";
const SHOP_ENDPOINT: &str = "fra-dc-leaf1/vlan10/02:5e:0a:0b:0a:0b";

fn check_segment(packets: &PacketSetJson, source: &str, returning: bool) {
    // The set query uses the full client port range. A lost part of the
    // range, or a reply owned by another sender, must not pass by count.
    let [member] = packets.members.as_slice() else {
        panic!("expected one complete segment for {source}: {packets:?}");
    };
    let (from, to, flags) = if returning {
        (SHOP, source, 18)
    } else {
        (source, SHOP, 2)
    };
    for header in [&member.original, &member.current] {
        assert_eq!(json!(header.source_ip), json!({"known":from}));
        assert_eq!(json!(header.destination_ip), json!({"known":to}));
        assert_eq!(json!(header.iana_number), json!({"known":6}));
        assert_eq!(json!(header.tcp_flags), json!({"known":flags}));
        let service = if returning {
            &header.source_port
        } else {
            &header.destination_port
        };
        assert_eq!(json!(service), json!({"known":443}));
    }
    let (client, preserved) = if returning {
        (
            &member.original.destination_port,
            &member.current.destination_port,
        )
    } else {
        (&member.original.source_port, &member.current.source_port)
    };
    assert_eq!(json!(client), json!({"in":[[49152,65535]]}));
    assert_eq!(json!(preserved), "original");
}

fn check_crossing(branch: &BranchJson, from: &str, to: &str) {
    let source = format!("{from}/out");
    let peer = format!("{to}/in");
    assert!(
        branch
            .steps
            .windows(2)
            .any(|s| s[0].function == source && s[1].function == peer),
        "branch {} missing {source} to {peer}",
        branch.index
    );
}

fn shop_path(branch: &BranchJson, vtep: &str) -> (u8, u8) {
    let index = |prefix: &str, suffix: &str| {
        let numbers: Vec<_> = (1..=2)
            .filter(|n| {
                let name = format!("fra-dc-{prefix}{n}/{suffix}");
                branch.steps.iter().any(|s| s.function == name)
            })
            .collect();
        assert_eq!(numbers.len(), 1, "branch {}: {prefix}", branch.index);
        numbers[0]
    };
    (index("spine", "route"), index(vtep, "vxlan-decap-l3"))
}

const SHOP_PATHS: [(u8, u8); 4] = [(1, 1), (1, 2), (2, 1), (2, 2)];

fn check_non_delivery(branch: &BranchJson) {
    let end = &branch.steps.last().unwrap().function;
    let port_name = || {
        end.split_once("/port/")
            .unwrap()
            .1
            .rsplit_once('/')
            .unwrap()
            .0
    };
    let reason = branch.verdict.reason.as_ref().unwrap();
    assert!(branch.verdict.destination.is_none());
    match (branch.verdict.kind.as_str(), reason.code.as_str()) {
        ("unknown", "no_link") => {
            let port = port_name();
            assert!(
                port.starts_with("GigabitEthernet1/0/") && end.ends_with("/out"),
                "{end}"
            );
            assert_eq!(
                reason.detail,
                format!("no known host or link on port {port}")
            );
        }
        ("unknown", "incomplete_table") => {
            let port = port_name();
            assert!(
                port.starts_with("TenGigabitEthernet")
                    && (end.ends_with("/stp-in") || end.ends_with("/stp-out")),
                "{end}"
            );
            assert_eq!(
                reason.detail,
                format!(
                    "spanning tree on {port} in VLAN 110 depends on the missing path cost and sender port ID of the new link"
                )
            );
        }
        ("drop", "denied") if end.ends_with("/handoff/Vlan110") => {
            assert_eq!(reason.detail, "destination MAC not a MAC of the router");
        }
        ("drop", "denied") => {
            assert!(end.ends_with("/TenGigabitEthernet1/1/2/stp-in"), "{end}");
            assert!(
                reason.detail.starts_with(
                    "spanning tree blocks on TenGigabitEthernet1/1/2 in VLAN 110 (alternate port,"
                ) && reason
                    .detail
                    .ends_with("lost root port election on path cost"),
                "{reason:?}"
            );
        }
        _ => panic!("unexpected copy at {end}: {:?}", branch.verdict),
    }
}

// One return per spine and border VTEP. Each floods through every other
// access switch. Only the original sender receives a delivery.
fn check_return(
    back: &AnswerJson,
    source: &str,
    switch: &str,
    ingress: u8,
    uplink: u8,
    cuts: &[u8],
) {
    assert!(back.branches_cut.is_none() && !back.branches_overflow.unwrap_or(false));
    check_segment(&back.input, source, true);
    let mac = match source {
        "10.22.110.21" => "15",
        "10.22.110.32" => "20",
        "10.22.110.33" => "21",
        _ => panic!("unexpected sender {source}"),
    };
    let target = format!("{switch}/vlan110/02:5e:0a:16:6e:{mac}");
    let terminal = format!("{switch}/port/GigabitEthernet1/0/{ingress}/out");
    let mut actual = Vec::new();
    let mut paths = Vec::new();
    for b in &back.branches {
        check_segment(&b.packets, source, true);
        let end = &b.steps.last().unwrap().function;
        if b.verdict.kind == "deliver" {
            assert_eq!(end, &terminal);
            assert!(b.verdict.reason.is_none());
            assert_eq!(
                b.verdict.destination.as_ref().unwrap().endpoint.as_ref(),
                Some(&target)
            );
            check_crossing(
                b,
                peer(switch, uplink),
                &format!("{switch}/port/TenGigabitEthernet1/1/{uplink}"),
            );
            paths.push(shop_path(b, "bl"));
        } else {
            check_non_delivery(b);
        }
        actual.push(end.clone());
    }
    paths.sort_unstable();
    assert_eq!(paths, SHOP_PATHS, "return to {source}");
    let mut expected = Vec::new();
    let mut add = |name: String, n| expected.extend(std::iter::repeat_n(name, n));
    add(terminal, 4);
    for core in 1..=2 {
        add(format!("par-core{core}/handoff/Vlan110"), 2);
    }
    for (access, ports) in [(1, 3), (2, 4), (3, 3), (4, 3)] {
        let device = format!("par-acc{access}");
        if access == 4 && !cuts.contains(&3) && cuts.len() < 2 {
            for port in [1, 3] {
                if !cuts.contains(&port) {
                    add(
                        format!("par-acc4/port/TenGigabitEthernet1/1/{port}/stp-in"),
                        4,
                    );
                }
            }
            if !cuts.contains(&2) {
                add("par-core2/port/TenGigabitEthernet1/0/13/stp-out".into(), 4);
            }
            continue;
        }
        if access != 4 || cuts == [3] {
            add(format!("{device}/port/TenGigabitEthernet1/1/2/stp-in"), 4);
        }
        if device != switch {
            for port in 1..=ports {
                add(format!("{device}/port/GigabitEthernet1/0/{port}/out"), 4);
            }
        }
    }
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected, "return to {source}, cuts {cuts:?}");
}

fn peer(switch: &str, port: u8) -> &'static str {
    match (switch, port) {
        ("par-acc1", 1) => "par-core1/port/TenGigabitEthernet1/0/10",
        ("par-acc4", 1) => "par-core1/port/TenGigabitEthernet1/0/13",
        ("par-acc4", 2) => "par-core2/port/TenGigabitEthernet1/0/13",
        ("par-acc4", 3) => "par-core1/port/TenGigabitEthernet1/0/14",
        _ => panic!("unexpected uplink {switch} /{port}"),
    }
}

fn check_tree(answer: &AnswerJson, cuts: &[u8], a4: Option<u8>) {
    assert!(answer.branches_cut.is_none() && !answer.branches_overflow.unwrap_or(false));
    let mut actual = Vec::new();
    let mut expected = Vec::new();
    let mut owners = BTreeMap::new();
    let mut indices = std::collections::BTreeSet::new();
    for (source, switch, ingress, uplink) in [
        ("10.22.110.21", "par-acc1", 2, Some(1)),
        ("10.22.110.32", "par-acc4", 1, a4),
        ("10.22.110.33", "par-acc4", 2, a4),
    ] {
        let host = format!("{switch}/host/GigabitEthernet1/0/{ingress}");
        let flood = format!("{switch}/flood");
        let mut ports: Vec<_> = (1..=3)
            .filter(|&p| p != ingress)
            .map(|p| format!("GigabitEthernet1/0/{p}"))
            .collect();
        let uplinks: Vec<_> = match uplink {
            Some(p) => vec![p],
            None => (1..=3).filter(|p| !cuts.contains(p)).collect(),
        };
        ports.extend(uplinks.iter().map(|p| format!("TenGigabitEthernet1/1/{p}")));
        for (i, port) in ports.iter().enumerate() {
            let count = match (i, uplink) {
                (2, Some(2)) => 8, // C2 floods to C1, its own gateway and A1..A3.
                (2, Some(_)) => 4,
                _ => 1,
            };
            expected.extend(std::iter::repeat_n(
                (host.clone(), flood.clone(), port.clone()),
                count,
            ));
        }
        let mut paths = Vec::new();
        let mut blocked = Vec::new();
        for b in answer
            .branches
            .iter()
            .filter(|b| b.steps[0].function == host)
        {
            assert!(
                indices.insert(b.index),
                "duplicate branch {} for {source}",
                b.index
            );
            check_segment(&b.packets, source, false);
            let copy = b.steps.iter().find_map(|s| s.flood_copy.as_ref()).unwrap();
            assert_eq!(copy.count as usize, ports.len());
            assert_eq!(copy.port, ports[copy.index as usize]);
            actual.push((host.clone(), copy.flood.clone(), copy.port.clone()));
            let end = &b.steps.last().unwrap().function;
            let port = format!("{switch}/port/{}", copy.port);
            if copy.index < 2 {
                assert_eq!(end, &format!("{port}/out"));
                assert_eq!(b.verdict.reason.as_ref().unwrap().code, "no_link");
                check_non_delivery(b);
            } else if let Some(p) = uplink {
                check_crossing(b, &port, peer(switch, p));
                if b.verdict.kind == "deliver" {
                    assert_eq!(end, "fra-dc-leaf1/port/Ethernet1/1/out");
                    assert_eq!(
                        b.verdict.destination.as_ref().unwrap().endpoint.as_deref(),
                        Some(SHOP_ENDPOINT)
                    );
                    assert!(b.verdict.reason.is_none());
                    paths.push(shop_path(b, "leaf"));
                    assert!(
                        owners
                            .insert(b.index, (source, switch, ingress, p))
                            .is_none()
                    );
                } else {
                    assert_eq!(b.verdict.kind, "drop");
                    check_non_delivery(b);
                    blocked.push(end.as_str());
                }
            } else {
                assert_eq!(end, &format!("{port}/stp-out"));
                assert_eq!(b.verdict.reason.as_ref().unwrap().code, "incomplete_table");
                check_non_delivery(b);
            }
        }
        paths.sort_unstable();
        assert_eq!(
            paths,
            if uplink.is_some() {
                &SHOP_PATHS[..]
            } else {
                &[]
            },
            "{source} cuts {cuts:?}"
        );
        blocked.sort_unstable();
        let via_c2 = [
            "par-acc1/port/TenGigabitEthernet1/1/2/stp-in",
            "par-acc2/port/TenGigabitEthernet1/1/2/stp-in",
            "par-acc3/port/TenGigabitEthernet1/1/2/stp-in",
            "par-core2/handoff/Vlan110",
        ];
        assert_eq!(
            blocked,
            if uplink == Some(2) { &via_c2[..] } else { &[] },
            "{source} cuts {cuts:?}"
        );
    }
    assert_eq!(indices.len(), answer.branches.len());
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected, "cuts {cuts:?}");
    for reply in &answer.replies {
        let (source, switch, ingress, p) = owners
            .remove(&reply.forward_branch)
            .expect("one reply per delivery");
        assert!(reply.ran && reply.not_run_reason.is_none());
        check_return(
            reply.answer.as_ref().unwrap(),
            source,
            switch,
            ingress,
            p,
            cuts,
        );
    }
    assert!(owners.is_empty(), "missing replies for {owners:?}");
}

fn check_surviving_copies(base: &Loaded, twin: &Loaded, data: &str) {
    // A4's missing port evidence affects only the cases with /3 and
    // another live candidate. The single surviving uplink needs no tie-break.
    check_tree(&commands::set(&input(), twin).unwrap().answer, &[], None);
    let mut identities = std::collections::BTreeSet::new();
    for (cuts, a4) in [
        (&[1][..], None),
        (&[2], None),
        (&[3], Some(1)),
        (&[1, 2], Some(3)),
        (&[1, 3], Some(2)),
        (&[2, 3], Some(1)),
    ] {
        let mut edits = trunk();
        let mut layers = twin.identity.layers.clone();
        for port in cuts {
            let name = format!("par-acc4:TenGigabitEthernet1/1/{port}");
            edits.push(Layer::link_down(&name).unwrap());
            layers.push(format!("link-down {name}"));
        }
        let failed = commands::load_on(base, data, &edits, None).unwrap();
        assert_eq!(failed.identity.base, base.identity.id);
        assert_eq!(failed.identity.layers, layers);
        assert_ne!(failed.identity.id, twin.identity.id);
        assert!(identities.insert(failed.identity.id.clone()));
        check_tree(&commands::set(&input(), &failed).unwrap().answer, cuts, a4);
    }
}

#[test]
#[ignore = "slow-e2e"]
fn a_scenario_with_an_added_trunk_has_a_blast_radius_and_a_sweep_on_the_demo_store() {
    let data = seed_demo("trunk");
    let base: Loaded = commands::load_store_at(&data, None, &[]).unwrap();
    let layers = Layers {
        layers: trunk(),
        named: None,
    };
    let twin = commands::load_on(&base, &data, &layers.layers, None).unwrap();
    assert_eq!(twin.identity.layers.len(), 3);
    check_surviving_copies(&base, &twin, &data);

    let radius = blast::radius(&input(), &twin, &base, None).unwrap();
    assert_eq!(radius.against.id, base.identity.id);
    assert_eq!(radius.twin.id, twin.identity.id);
    check_trunk(&json!(radius));

    // The failure of each link of par-acc4 in the scenario. The twin has
    // the 79 links of the snapshot and the added trunk.
    let select = Selector {
        devices: vec!["par-acc4".into()],
        links: Vec::new(),
    };
    let sweep = || blast::sweep(&input(), &twin, &base, &data, &layers, &select, None, None);
    let o = sweep().unwrap();
    assert_eq!(o.twin.id, twin.identity.id);
    assert_eq!(o.links_total, 80);
    check_trunk_sweep(&json!(o.members));

    // A second run gives the same bytes.
    let again = blast::radius(&input(), &twin, &base, None).unwrap();
    assert_eq!(text(&again), text(&radius));
    assert_eq!(text(&sweep().unwrap()), text(&o));
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_blast_radius_and_sweep_rest_routes_work_and_enforce_the_server_member_cap() {
    use rsim_api::handler::{Request, Settings, State, handle};
    use std::collections::BTreeMap;

    let data: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-blast-cap");
    let _ = std::fs::remove_dir_all(&data);
    fixture_store::write_triangle(&data);
    let data = data.display().to_string();
    let state = State::new(Settings {
        listen: ([127, 0, 0, 1], 8787).into(),
        store: Some(data),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    });
    let post = |path: &str, body: serde_json::Value, headers: &[(&str, &str)]| {
        let (path, q) = path.split_once('?').unwrap_or((path, ""));
        let query = q
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|s| {
                let (k, v) = s.split_once('=').unwrap_or((s, ""));
                (k.to_string(), v.to_string())
            })
            .collect();
        let mut h = BTreeMap::from([
            ("host".to_string(), "127.0.0.1:8787".to_string()),
            ("content-type".to_string(), "application/json".to_string()),
        ]);
        for (k, v) in headers {
            h.insert((*k).to_string(), (*v).to_string());
        }
        let req = Request {
            method: "POST".into(),
            path: path.into(),
            query,
            headers: h,
            body: body.to_string().into_bytes(),
            peer: None,
        };
        let resp = handle(&state, &req);
        let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        (resp.status, json)
    };

    // Trigger initial build of `store` and read its snapshot twin ID from 307 Location.
    let req = Request {
        method: "GET".into(),
        path: "/v1/twins/store".into(),
        query: Vec::new(),
        headers: BTreeMap::from([("host".to_string(), "127.0.0.1:8787".to_string())]),
        body: Vec::new(),
        peer: None,
    };
    let resp = handle(&state, &req);
    assert_eq!(resp.status, 307);
    let snap = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .unwrap()
        .1
        .trim_start_matches("/v1/twins/")
        .to_string();

    let query_body = json!({
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "destination.port": "22",
        "ingress": "r1/Ethernet1/3",
    });

    // POST /v1/twins/{twin}/blast-radius?down=r1:Ethernet1/1
    let (status, br) = post(
        &format!("/v1/twins/{snap}/blast-radius?down=r1:Ethernet1/1"),
        query_body.clone(),
        &[],
    );
    assert_eq!(status, 200, "{br}");
    assert_eq!(br["kind"], "blast_radius");
    assert_eq!(br["paths"]["counts"]["changed"], 1, "{br}");

    let diff = &br["paths"]["paths"][0];
    assert_eq!(br["paths"]["paths"].as_array().unwrap().len(), 1);
    assert_eq!(diff["before"]["devices"], json!(["r1", "r2"]));
    assert_eq!(diff["path"]["devices"], json!(["r1", "r3", "r2"]));
    for (side, via) in [
        ("before", "198.51.100.2 on Ethernet1/1"),
        ("path", "198.51.100.6 on Ethernet1/2"),
    ] {
        assert_eq!(diff[side]["step"]["function"], "r1/route");
        assert_eq!(
            diff[side]["step"]["reason"]["detail"],
            format!("203.0.113.64/26 (ospf) in VRF default via {via}")
        );
        assert_eq!(diff[side]["verdict"]["reason"]["code"], "no_link");
        assert_eq!(
            diff[side]["verdict"]["reason"]["detail"],
            "no link on interface Ethernet1/3"
        );
    }
    // Base twin with no layer and no against is rejected.
    let (status, no_layer) = post(
        &format!("/v1/twins/{snap}/blast-radius"),
        query_body.clone(),
        &[],
    );
    assert_eq!(status, 422, "{no_layer}");
    assert_eq!(no_layer["code"], "invalid_query");

    // Non-object JSON body is rejected with 400.
    let (status, bad_body) = post(
        &format!("/v1/twins/{snap}/blast-radius?down=r1:Ethernet1/1"),
        json!([1, 2]),
        &[],
    );
    assert_eq!(status, 400, "{bad_body}");
    assert_eq!(bad_body["code"], "invalid_body");

    // POST /v1/twins/{twin}/sweep
    let (status, sw) = post(&format!("/v1/twins/{snap}/sweep"), query_body.clone(), &[]);
    assert_eq!(status, 200, "{sw}");
    assert_eq!(sw["kind"], "sweep");
    assert_eq!(sw["links_total"], 3, "{sw}");

    // Sweep on a built-in topology is refused.
    let (status, sw_builtin) = post(
        "/v1/twins/builtin.mini-enterprise/sweep",
        query_body.clone(),
        &[],
    );
    assert_eq!(status, 422, "{sw_builtin}");
    assert_eq!(sw_builtin["code"], "invalid_query");

    // Server cap (max 32) enforced on REST POST /v1/twins/{twin}/sweep
    let mut allowed = query_body.clone();
    allowed["members"] = json!(32);
    let (status, at_limit) = post(&format!("/v1/twins/{snap}/sweep"), allowed, &[]);
    assert_eq!(status, 200, "{at_limit}");
    let rows = at_limit["members"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for (row, (layer, result, count)) in rows.iter().zip([
        ("r1:Ethernet1/1", "changed", 1),
        ("r1:Ethernet1/2", "unknown", 0),
        ("r2:Ethernet1/2", "unknown", 0),
    ]) {
        assert_eq!(row["layer"], format!("link-down {layer}"));
        assert_eq!(row["result"], result);
        assert_eq!(row["paths"], counts(0, 0, count));
    }
    let mut too_many = query_body.clone();
    too_many["members"] = json!(33);
    let (status, err) = post(&format!("/v1/twins/{snap}/sweep"), too_many, &[]);
    assert_eq!(status, 422, "{err}");
    assert_eq!(err["code"], "invalid_query");

    // Server cap (max 32) also enforced on HTTP POST /mcp
    let limit_error = "limit is 33, and the most is 32";
    assert!(
        err["detail"].as_str().unwrap().ends_with(limit_error),
        "{err}"
    );
    let mut mcp_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "sweep",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": rsim_mcp::server::MODERN,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "rsim-test", "version": "1"}
            },
            "arguments": {
                "topology": "store",
                "source.ip": "203.0.113.10",
                "destination.ip": "203.0.113.74",
                "network.transport": "tcp",
                "destination.port": "22",
                "ingress": "r1/Ethernet1/3",
                "members": 33,
            }
        }
    });
    mcp_body["params"]["arguments"]["members"] = json!(32);
    let (ok, accepted) = post(
        "/mcp",
        mcp_body.clone(),
        &[
            ("mcp-protocol-version", rsim_mcp::server::MODERN),
            ("mcp-method", "tools/call"),
            ("mcp-name", "sweep"),
        ],
    );
    assert_eq!(ok, 200, "{accepted}");
    assert_eq!(accepted["result"]["isError"], false, "{accepted}");
    assert_eq!(
        accepted["result"]["structuredContent"]["members"],
        at_limit["members"]
    );
    mcp_body["params"]["arguments"]["members"] = json!(33);
    let (status, mcp) = post(
        "/mcp",
        mcp_body,
        &[
            ("mcp-protocol-version", rsim_mcp::server::MODERN),
            ("mcp-method", "tools/call"),
            ("mcp-name", "sweep"),
        ],
    );
    assert_eq!(status, 200, "{mcp}");
    assert_eq!(mcp["result"]["isError"], true, "{mcp}");
    let msg = mcp["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(msg.contains(limit_error), "{msg}");
}

#[test]
#[ignore = "slow-e2e"]
#[allow(clippy::disallowed_methods)]
fn rest_blast_radius_and_sweep_run_on_named_and_unnamed_scenarios() {
    let data = seed_demo("rest");
    let scen_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-api-blast-rest-scenarios");
    let _ = std::fs::remove_dir_all(&scen_dir);
    std::fs::create_dir_all(&scen_dir).unwrap();
    let named = Scenarios::open(&scen_dir.display().to_string(), Some(&data)).unwrap();
    let state = State::new(Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: Some(data),
        allow_origins: Vec::new(),
        max_body: 64 * 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    })
    .with_scenarios(named);

    // Resolve base snapshot ID.
    let created = expect(
        send(
            &state,
            "POST",
            "/v1/scenarios",
            Some(&json!({"name": "uplink"})),
        ),
        201,
    );
    let base = created["base"].as_str().unwrap().to_string();

    // Add a layer that adds a second trunk to par-acc4.
    let port_edit = |device: &str, port: &str, far: &str| {
        json!({
            "kind": "merge-snippet",
            "device": device,
            "section": "config",
            "text": format!(
                "interface {port}\n description {far}\n switchport trunk allowed vlan 99,110,120\n switchport mode trunk\n"
            )
        })
    };
    let updated = expect(
        send(
            &state,
            "POST",
            "/v1/scenarios/uplink/layers",
            Some(&json!({
                "title": "Second trunk",
                "enabled": true,
                "edits": [
                    port_edit("par-core1", "TenGigabitEthernet1/0/14", "par-acc4"),
                    port_edit("par-acc4", "TenGigabitEthernet1/1/3", "par-core1"),
                    {"kind": "state", "text": "link-add par-acc4:TenGigabitEthernet1/1/3 par-core1:TenGigabitEthernet1/0/14"}
                ]
            })),
        ),
        201,
    );
    let scen_twin = updated["twin"]["id"].as_str().unwrap().to_string();

    let query_body = json!({
        "source.ip": "10.22.110.21,10.22.110.32/31",
        "destination.ip": "10.11.10.11",
        "network.transport": "tcp",
        "destination.port": "443",
    });

    // Blast radius on the named scenario compares against base by default.
    let br = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{scen_twin}/blast-radius"),
            Some(&query_body),
        ),
        200,
    );
    assert_eq!(br["kind"], "blast_radius");
    assert_eq!(br["twin"]["id"], scen_twin);
    assert_eq!(
        br["scenario_view"],
        json!({"scenario":"uplink","revision":"r2","origin":"workspace",
        "layers_total":1,"disabled_layers":[]})
    );
    assert_eq!(br["against"]["id"], base);
    check_trunk(&br);

    // Blast radius on an unnamed link-down scenario reports the affected hosts.
    let br_down = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{base}/blast-radius?down=par-acc4:TenGigabitEthernet1/1/1"),
            Some(&query_body),
        ),
        200,
    );
    assert_eq!(br_down["against"]["id"], base);
    check_change(
        &br_down,
        SOURCES,
        ("same", "deliver"),
        ("same_kind", "deliver"),
    );
    assert_eq!(br_down["paths"]["counts"], counts(14, 0, 12));
    assert_eq!(br_down["symmetry"]["before"], "symmetric");
    assert_eq!(br_down["symmetry"]["after"], "symmetric");
    assert_eq!(br_down["symmetry"]["regressions_total"], 0);

    // Base twin with no layer and no against is rejected.
    let no_layer = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{base}/blast-radius"),
            Some(&query_body),
        ),
        422,
    );
    assert_eq!(no_layer["code"], "invalid_query");

    // Non-object JSON body is rejected with 400.
    let bad_body = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{scen_twin}/blast-radius"),
            Some(&json!([1, 2])),
        ),
        400,
    );
    assert_eq!(bad_body["code"], "invalid_body");

    // Sweep on the named scenario includes the added trunk (80 links total, 3 on par-acc4).
    let mut sweep_body = query_body.clone();
    sweep_body["devices"] = json!(["par-acc4"]);
    let sw = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{scen_twin}/sweep"),
            Some(&sweep_body),
        ),
        200,
    );
    assert_eq!(sw["kind"], "sweep");
    assert_eq!(sw["twin"]["id"], scen_twin);
    assert_eq!(sw["scenario_view"], br["scenario_view"]);
    assert_eq!(sw["links_total"], 80);
    check_trunk_sweep(&sw["members"]);

    let mut pair = sweep_body.clone();
    pair["depth"] = json!(2);
    let response = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{scen_twin}/sweep"),
            Some(&pair),
        ),
        200,
    );
    assert_eq!(response["twin"]["id"], scen_twin);
    assert_eq!(response["scenario_view"], sw["scenario_view"]);
    assert_eq!(response["completion"]["requested"], 3);
    assert_eq!(response["completion"]["refused"], 0);
    let members = response["members"].as_array().unwrap();
    assert_eq!(members.len(), 3);
    for (member, (one, two)) in members.iter().zip([(1, 2), (1, 3), (2, 3)]) {
        let layer = |port| format!("link-down par-acc4:TenGigabitEthernet1/1/{port}");
        assert_ne!(member["result"], "refused", "{member}");
        assert_eq!(member["layers"], json!([layer(one), layer(two)]));
        assert_eq!(member["layer"], layer(one));
        assert_eq!(member["device"], "par-acc4");
        assert_eq!(member["interface"], format!("TenGigabitEthernet1/1/{one}"));
        assert_eq!(
            member["far"],
            json!([format!("par-core{one}:TenGigabitEthernet1/0/13")])
        );
        assert!(member["detail"].is_null());
    }

    // Sweep on the base snapshot has 79 links total and 2 on par-acc4.
    let sw_base = expect(
        send(
            &state,
            "POST",
            &format!("/v1/twins/{base}/sweep"),
            Some(&sweep_body),
        ),
        200,
    );
    assert_eq!(sw_base["links_total"], 79);
    assert_eq!(sw_base["members"].as_array().unwrap().len(), 2);
    for (i, added) in [14, 6].into_iter().enumerate() {
        let member = &sw_base["members"][i];
        assert_eq!(member["result"], "changed");
        check_change(
            member,
            SOURCES,
            ("same", "deliver"),
            ("same_kind", "deliver"),
        );
        assert_eq!(member["paths"], counts(added, 0, 12));
    }

    // Sweep on a built-in topology is refused.
    let sw_builtin = expect(
        send(
            &state,
            "POST",
            "/v1/twins/builtin.mini-enterprise/sweep",
            Some(&query_body),
        ),
        422,
    );
    assert_eq!(sw_builtin["code"], "invalid_query");
}
