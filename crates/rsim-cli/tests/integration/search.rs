//! The search of all tables of a twin: the groups of an address, a prefix,
//! a MAC address, a device name, an other name of a device and a text on
//! the fixtures `leaf-spine` and `mini-enterprise` and on store twins, and
//! the same bytes in 2 runs.

use rsim_cli::{commands, json, tables};
use rsim_contract::table::{SEARCH_ROWS, SearchKind, SearchOp, SearchOut};

use rsim_test_support::fixture_store;

/// A group as its table, its filters with their row counts, and its total.
type Group = (String, Vec<(String, SearchOp, usize)>, usize);

fn groups(o: &SearchOut) -> Vec<Group> {
    o.groups
        .iter()
        .map(|g| {
            (
                g.table.clone(),
                g.filters
                    .iter()
                    .map(|f| (f.column.clone(), f.op, f.rows))
                    .collect(),
                g.total,
            )
        })
        .collect()
}

fn group(table: &str, filters: &[(&str, SearchOp, usize)], total: usize) -> Group {
    (
        table.to_string(),
        filters
            .iter()
            .map(|(c, op, n)| (c.to_string(), *op, *n))
            .collect(),
        total,
    )
}

/// Each case is the twin, the text, the kind of the text and the groups.
type Case<'a> = (&'a str, &'a str, SearchKind, Vec<Group>);

fn check_cases(cases: Vec<Case>) {
    let mut wrong = Vec::new();
    for (twin, q, kind, want) in cases {
        let t = commands::load(twin).unwrap();
        let o = match tables::search(twin, &t, q) {
            Ok(o) => o,
            Err(e) => {
                wrong.push(format!("{twin} {q:?}: {e:?}"));
                continue;
            }
        };
        for g in &o.groups {
            assert_eq!(
                g.rows.len(),
                g.total.min(SEARCH_ROWS),
                "{twin} {q} {}",
                g.table
            );
            assert!(g.rows.iter().all(|r| r.len() == g.columns.len()));
        }
        let got = groups(&o);
        if (o.text_kind, &got) != (kind, &want) {
            wrong.push(format!(
                "{twin} {q:?}: got {:?} {got:?}, want {kind:?} {want:?}",
                o.text_kind
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn a_search_gives_a_group_for_each_table_with_a_match() {
    crate::cases::check!(
        a_search_gives_a_group_for_each_table_with_a_match_case,
        two_runs_of_a_search_give_the_same_bytes,
    );
}

fn a_search_gives_a_group_for_each_table_with_a_match_case() {
    use SearchKind as K;
    use SearchOp::*;
    let ls = "leaf-spine";
    let me = "mini-enterprise";
    check_cases(vec![
        (
            ls,
            "10.1.0.10",
            K::Address,
            vec![
                group("endpoints", &[("addresses", Eq, 1)], 1),
                group("attachments", &[("address", Eq, 1)], 1),
                group("fib", &[("prefix", Lpm, 4)], 4),
            ],
        ),
        (
            ls,
            "172.16.1.2",
            K::Address,
            vec![group("fib", &[("next_hops", InPrefix, 3)], 3)],
        ),
        (
            ls,
            "10.2.0.0/16",
            K::Prefix,
            vec![
                group("endpoints", &[("addresses", InPrefix, 1)], 1),
                group("attachments", &[("address", InPrefix, 1)], 1),
                group("edge-interfaces", &[("networks", InPrefix, 1)], 1),
                group("fib", &[("prefix", InPrefix, 4)], 4),
            ],
        ),
        (
            ls,
            "prefix:192.0.2.0/24",
            K::Prefix,
            vec![group(
                "fib",
                &[("prefix", InPrefix, 23), ("next_hops", InPrefix, 12)],
                35,
            )],
        ),
        (ls, "02:00:00:00:00:10", K::Mac, vec![]),
        (
            ls,
            "leaf1",
            K::Text,
            vec![
                group("devices", &[("device", Eq, 1)], 1),
                group("functions", &[("device", Eq, 11)], 11),
                group("attachments", &[("device", Eq, 1)], 1),
                group("edge-interfaces", &[("device", Eq, 1)], 1),
                group("fib", &[("device", Eq, 8)], 8),
                group("links", &[("device", Eq, 2), ("peer_device", Eq, 2)], 4),
            ],
        ),
        (
            ls,
            "eth9",
            K::Text,
            vec![
                group("attachments", &[("interface", Eq, 4)], 4),
                group("edge-interfaces", &[("interface", Eq, 4)], 4),
            ],
        ),
        (
            ls,
            "spine",
            K::Text,
            vec![
                group("devices", &[("device", Contains, 2)], 2),
                group(
                    "functions",
                    &[("function", Contains, 23), ("device", Contains, 23)],
                    23,
                ),
                group(
                    "fib",
                    &[("device", Contains, 7), ("function", Contains, 7)],
                    7,
                ),
                group(
                    "links",
                    &[("device", Contains, 8), ("peer_device", Contains, 8)],
                    16,
                ),
            ],
        ),
        (
            me,
            "10.20.0.53",
            K::Address,
            vec![
                group("endpoints", &[("addresses", Eq, 1)], 1),
                group("attachments", &[("address", Eq, 1)], 1),
                group("fib", &[("prefix", Lpm, 2)], 2),
            ],
        ),
        (
            me,
            "ip:10.20.0.254",
            K::Address,
            vec![group(
                "fib",
                &[("prefix", Lpm, 2), ("next_hops", InPrefix, 1)],
                3,
            )],
        ),
        (
            me,
            "172.31.0.0/16",
            K::Prefix,
            vec![
                group("endpoints", &[("addresses", InPrefix, 1)], 1),
                group("attachments", &[("address", InPrefix, 1)], 1),
                group("edge-interfaces", &[("networks", InPrefix, 1)], 1),
                group("fib", &[("prefix", InPrefix, 3)], 3),
            ],
        ),
        (me, "mac:02:00:00:00:00:10", K::Mac, vec![]),
        (
            me,
            "device:fra01-core-01",
            K::Device,
            vec![
                group("devices", &[("device", Eq, 1)], 1),
                group("functions", &[("device", Eq, 8)], 8),
                group("attachments", &[("device", Eq, 1)], 1),
                group("edge-interfaces", &[("device", Eq, 1)], 1),
                group("fib", &[("device", Eq, 4)], 4),
                group("links", &[("device", Eq, 1), ("peer_device", Eq, 1)], 2),
            ],
        ),
        (
            me,
            "dns",
            K::Text,
            vec![
                group("endpoints", &[("endpoint", Contains, 1)], 1),
                group("attachments", &[("host", Contains, 1)], 1),
            ],
        ),
    ]);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_mac_address_finds_the_rows_of_the_collected_tables() {
    use SearchOp::*;
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-search");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_l2(&dir);
    let topology = format!("store:{}", dir.display());
    let t = commands::load(&topology).unwrap();

    let o = tables::search(&topology, &t, "02:00:00:00:00:10").unwrap();
    assert_eq!(o.text_kind, SearchKind::Mac);
    assert_eq!(
        groups(&o),
        [
            group("mac", &[("mac", Eq, 1)], 1),
            group("arp", &[("mac", Eq, 1)], 1),
        ]
    );
    let o = tables::search(&topology, &t, "00:00:5E:00:53:01").unwrap();
    assert_eq!(o.groups[0].filters[0].value, "00:00:5e:00:53:01");
    assert_eq!(
        groups(&o),
        [
            group("interfaces", &[("mac", Eq, 3)], 3),
            group("mac", &[("mac", Eq, 1)], 1),
        ]
    );
}

#[test]
#[allow(clippy::disallowed_methods)]
fn an_lldp_name_that_is_an_other_name_links_the_device_and_the_search_finds_it() {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-other-names");
    let _ = std::fs::remove_dir_all(&root);
    let load = |other_name: bool| {
        let dir = root.join(if other_name { "named" } else { "plain" });
        fixture_store::write_triangle_lldp_name(&dir, "core-b", other_name);
        let topology = format!("store:{}", dir.display());
        (commands::load(&topology).unwrap(), topology)
    };
    let end = |d: &str, p: &str| (d.to_string(), p.to_string());

    // With no other name, the LLDP record of r1 names no device of the twin.
    let (t, topology) = load(false);
    assert!(
        t.seen
            .iter()
            .any(|s| s.device == "r1" && s.name == "core-b"),
        "{:?}",
        t.seen
    );
    // The search finds only the row of the table `neighbours`.
    let o = tables::search(&topology, &t, "device:core-b").unwrap();
    assert_eq!(
        groups(&o),
        [group("neighbours", &[("neighbour", SearchOp::Eq, 1)], 1)]
    );

    let (t, topology) = load(true);
    assert_eq!(
        t.links.get(&end("r1", "Ethernet1/1")),
        Some(&vec![end("r2", "Ethernet1/1")])
    );
    assert!(t.seen.is_empty(), "{:?}", t.seen);
    let o = tables::search(&topology, &t, "core-b").unwrap();
    assert_eq!(o.text_kind, SearchKind::Text);
    assert_eq!(
        (o.groups[0].table.as_str(), o.groups[0].total),
        ("devices", 1)
    );
    assert!(
        o.groups
            .iter()
            .flat_map(|g| &g.filters)
            .all(|f| f.value == "r2"),
        "{:?}",
        groups(&o)
    );
    let by_name = tables::search(&topology, &t, "device:r2").unwrap();
    let by_other = tables::search(&topology, &t, "device:core-b").unwrap();
    assert_eq!(by_other.text_kind, SearchKind::Device);
    assert_eq!(groups(&by_other), groups(&by_name));
}

#[test]
fn a_text_that_is_not_of_its_kind_is_refused() {
    let t = commands::load("leaf-spine").unwrap();
    for q in [
        "",
        "  ",
        "ip:leaf1",
        "prefix:10.0.0.0/33",
        "mac:02:00",
        "text:",
    ] {
        let e = tables::search("leaf-spine", &t, q).unwrap_err();
        assert_eq!(e.code, rsim_cli::ErrorCode::InvalidQuery, "{q:?}");
    }
}

fn two_runs_of_a_search_give_the_same_bytes() {
    for (twin, q) in [
        ("leaf-spine", "leaf1"),
        ("leaf-spine", "192.0.2.0/24"),
        ("mini-enterprise", "10.20.0.254"),
        ("mini-enterprise", "fra"),
    ] {
        let run = || {
            let t = commands::load(twin).unwrap();
            json::to_text(&tables::search(twin, &t, q).unwrap(), false)
        };
        assert_eq!(run(), run(), "{twin} {q}");
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn safe_section_and_rule_diagnostics_reach_the_cli() {
    use serde_json::json;
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-rule-diagnostic");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle_unread(&dir);
    let topology = format!("store:{}", dir.display());
    let t = commands::load(&topology).unwrap();
    let devices = commands::devices(&topology, &t);
    assert!(
        !serde_json::to_string(&devices)
            .unwrap()
            .contains("PRIVATE-PARSER-MARKER")
    );
    let collection = devices
        .devices
        .iter()
        .find(|d| d.device == "r1")
        .unwrap()
        .collection
        .as_ref()
        .unwrap();
    assert_eq!(collection.state, "partial");
    assert!(
        collection
            .failed_sections
            .iter()
            .any(|s| s.section == "vlans" && s.state == "unread")
    );
    for protocol in ["tcp", "udp"] {
        let q = json!({
            "topology":topology,"ingress":"r1/Ethernet1/3","source.ip":"203.0.113.10",
            "destination.ip":"203.0.113.65","network.transport":protocol,
            "source.port":40000,"destination.port":22,"reply":false,
        });
        let input = rsim_cli::args::query(q.as_object().unwrap(), &[]).unwrap();
        let answer = commands::path(&input, &t).unwrap();
        let text = serde_json::to_string(&answer).unwrap();
        assert!(!text.contains("PRIVATE-PARSER-MARKER"));
        assert_eq!(text.contains("address group OFFICE"), protocol == "tcp");
        assert_eq!(text.contains("CLIENT-IN/20"), protocol == "udp");
        let step = answer.answer.branches[0]
            .steps
            .iter()
            .find(|s| s.function == "r1/acl-in/Ethernet1/3")
            .unwrap();
        let (rule, code, detail, outcome) = match protocol {
            "tcp" => (
                27,
                "match_unknown",
                "rule members not known: address group OFFICE, ACL r1:acl:CLIENT-IN rule CLIENT-IN/10, line 27",
                "unknown",
            ),
            "udp" => (
                28,
                "permitted",
                "permitted, ACL r1:acl:CLIENT-IN rule CLIENT-IN/20, line 28",
                "deliver",
            ),
            _ => unreachable!(),
        };
        let config = format!("r1/config@{:.12}", fixture_store::config_hash(&dir, "r1"));
        assert_eq!(
            json!(step.provenance),
            json!([
                {"file":config,"first_line":18,"last_line":18},
                {"file":config,"first_line":rule,"last_line":rule},
            ])
        );
        assert_eq!(step.reason.code, code);
        assert_eq!(step.reason.detail, detail);
        let verdict = json!(answer.answer.branches[0].verdict);
        assert_eq!(verdict["kind"], outcome);
        if protocol == "tcp" {
            assert_eq!(verdict["reason"], json!(step.reason));
        } else {
            assert_eq!(verdict["destination"]["device"], "r2");
        }
    }
    drop(t);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hidden_equal_interfaces_do_not_suppress_visible_function_substrings() {
    let name = "leaf-spine";
    let t = commands::load(name).unwrap();
    let hits = tables::search_permitted(name, &t, "eth9", |table| table == "functions").unwrap();
    assert_eq!(hits.groups.len(), 1);
    let g = &hits.groups[0];
    assert_eq!(g.table, "functions");
    assert!(
        g.filters
            .iter()
            .any(|f| f.column == "function" && f.op == SearchOp::Contains)
    );
    let hidden = tables::search_permitted(name, &t, "eth9", |_| false).unwrap();
    assert!(hidden.groups.is_empty());
    assert_eq!(tables::search(name, &t, "eth9").unwrap().groups.len(), 2);
}
