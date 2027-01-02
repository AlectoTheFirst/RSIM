use super::*;
use rsim_ingest::estate::{self, ScenarioError, ScenarioSweep};
use rsim_store::Store;
use rsim_test_support::fixture_store;

fn trace(t: &Twin, destination: &str) -> Answer {
    let h = Header::request(ip("203.0.113.10"), ip(destination), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22)
        .with_tcp_flags(2);
    Executor::new(t)
        .run(&Query::path(t, &h).with_ingress("r1", "Ethernet1/3"))
        .unwrap()
}

fn cost(n: u32) -> Layer {
    merge(
        "r1",
        &format!("interface Ethernet1/1\n  ip ospf cost {n}\n"),
    )
}

fn label(index: usize) -> String {
    format!("change-{index}")
}

#[test]
#[allow(clippy::disallowed_methods)]
fn shared_source_images_preserve_every_members_evidence_and_refusal() {
    let (root, _) = fixture_store::temporary();
    let dir = root.path().join("sweep");
    fixture_store::write_triangle(&dir);
    let store = Store::open(dir.join("store"), fixture_store::keys(&dir)).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let (snapshot, base) = estate::build_for_changes(&store, &snap).unwrap();
    let twin = &snapshot.builder.build().unwrap();
    let filter = merge("r3", "ip access-list EDGE\n  10 deny tcp any any eq 22\n");
    let undo = Layer::Source(SourcePatch::PatchStanza {
        device: "r3".into(),
        section: "config".into(),
        path: vec![Step::new("ip access-list EDGE")],
        op: StanzaOp::Delete,
    });
    let missing = merge("absent", "interface Ethernet1/1\n  ip ospf cost 20\n");
    let mut cases = 0;
    for (prefix, changed, valid) in [
        (vec![cost(100), filter.clone()], vec!["r1", "r3"], true),
        (vec![filter, undo], vec![], true),
        (vec![r4()], vec!["r4"], true),
        (vec![missing], vec![], false),
    ] {
        let prefix_labels: Vec<_> = (0..prefix.len()).map(label).collect();
        let sweep = ScenarioSweep::new(&base, twin, &store, &snap, &prefix, Some(&prefix_labels));
        for fail in [
            &["r1:Ethernet1/1"][..],
            &["r1:Ethernet1/2"],
            &["r2:Ethernet1/2"],
            &["r1:Ethernet1/1", "r1:Ethernet1/2"],
            &["r1:Ethernet1/99"],
            &["r1:Ethernet1/1"],
        ] {
            let mut active = prefix.clone();
            active.extend(layers(fail));
            let labels: Vec<_> = (0..active.len()).map(label).collect();
            let fresh = estate::build_scenario_as(&store, &snap, &active, &labels);
            let held = sweep.build(&active, Some(&labels));
            let accepted = valid && !fail[0].ends_with("/99");
            match (fresh, held) {
                (Ok(full), Ok(member)) if accepted => {
                    let actual = member
                        .source_changes
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>();
                    assert_eq!(actual, changed);
                    assert!(member.source_changes.is_disjoint(&member.reused.parsed));
                    let after = delta::same(&full, &member, twin).unwrap();
                    let before = full.builder.build().unwrap();
                    for dst in ["203.0.113.74", "203.0.113.1", "192.0.2.130"] {
                        let answer = trace(&before, dst);
                        if dst == "203.0.113.1" {
                            assert!(answer.reply_of(0).is_some());
                        }
                        delta::same_path(&answer, &trace(&after, dst));
                    }
                }
                (Err(ScenarioError::Layer(left)), Err(ScenarioError::Layer(right)))
                    if !accepted =>
                {
                    assert_eq!(left, right);
                    assert_eq!(left.layer, Some(if valid { prefix.len() } else { 0 }));
                }
                (left, right) => panic!(
                    "member {fail:?} {prefix:?} fresh {:?} held {:?}",
                    left.err(),
                    right.err()
                ),
            }
            cases += 1;
        }
    }
    assert_eq!(cases, 24);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn different_labels_enabled_layers_order_and_snapshots_cannot_reuse_a_prefix() {
    let (root, _) = fixture_store::temporary();
    let dir = root.path().join("sweep");
    fixture_store::write_triangle(&dir);
    let store = Store::open(dir.join("store"), fixture_store::keys(&dir)).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let (snapshot, base) = estate::build_for_changes(&store, &snap).unwrap();
    let twin = &snapshot.builder.build().unwrap();
    let prefix = [cost(100), cost(200)];
    let labels = ["first".into(), "second".into(), "fail".into()];
    let sweep = ScenarioSweep::new(&base, twin, &store, &snap, &prefix, Some(&labels[..2]));
    let down = Layer::link_down("r2:Ethernet1/2").unwrap();
    assert_eq!(sweep.source_reuses(), 0);
    for (i, (mut active, names)) in [
        (prefix.to_vec(), labels.to_vec()),
        (
            prefix.to_vec(),
            vec!["changed".into(), "renamed".into(), "fail".into()],
        ),
        (vec![cost(200), cost(100)], labels.to_vec()),
        (vec![cost(100)], vec!["first".into(), "fail".into()]),
        (
            vec![cost(100), cost(200), cost(10)],
            (0..4).map(label).collect(),
        ),
        (prefix.to_vec(), labels.to_vec()),
    ]
    .into_iter()
    .enumerate()
    {
        active.push(down.clone());
        let fresh = estate::build_scenario_as(&store, &snap, &active, &names).unwrap();
        let cached = sweep.build(&active, Some(&names)).unwrap();
        delta::same(&fresh, &cached, twin).unwrap();
        // Only the final unchanged prefix can restore the first member's edits.
        assert_eq!(
            sweep.source_reuses(),
            usize::from(i == 5),
            "member {i}: {names:?}"
        );
    }
    fixture_store::write_triangle_config(&dir, "r2", "ip route 192.0.2.55/32 Null0\n");
    let newer = store.latest().unwrap().unwrap();
    let wrong = ScenarioSweep::new(&base, twin, &store, &newer, &prefix, Some(&labels[..2]));
    let mut active = prefix.to_vec();
    active.push(down);
    let problem = wrong.build(&active, Some(&labels)).err().unwrap();
    assert!(problem.to_string().contains("another snapshot"));
    assert_eq!(wrong.source_reuses(), 0);
    let cached = sweep.build(&active, Some(&labels)).unwrap();
    let fresh = estate::build_scenario_as(&store, &snap, &active, &labels).unwrap();
    delta::same(&fresh, &cached, twin).unwrap();

    assert_eq!(sweep.source_reuses(), 2);
}

#[test]
fn same_cycle_and_time_cannot_cross_the_prepared_input_boundary() {
    let (root, _) = fixture_store::temporary();
    let make = |name: &str, action: &str| {
        let dir = root.path().join(name);
        fixture_store::write_triangle_with_config(
            &dir,
            Some((
                "r1",
                &format!("ip access-list EDGE\n  10 {action} tcp any any eq 443\n"),
            )),
        );
        let store = Store::open(dir.join("store"), fixture_store::keys(&dir)).unwrap();
        let snap = store.latest().unwrap().unwrap();
        let (estate, base) = estate::build_for_changes(&store, &snap).unwrap();
        (dir, store, snap, base, estate.builder.build().unwrap())
    };
    let (dir, a, sa, ba, ta) = make("a", "permit");
    let (_, b, sb, bb, tb) = make("b", "deny");
    assert_eq!(sa.manifest.cycle, 0);
    assert_eq!(sa.manifest.cycle, sb.manifest.cycle);
    assert_eq!(sa.manifest.time, sb.manifest.time);
    let prefix = [cost(20)];
    let active = [cost(20), Layer::link_down("r1:Ethernet1/2").unwrap()];
    for (base, twin, store, snap) in [
        (&ba, &ta, &b, &sb),
        (&ba, &tb, &a, &sa),
        (&bb, &ta, &a, &sa),
        (&ba, &ta, &b, &sa),
        (&ba, &ta, &a, &sb),
    ] {
        assert!(estate::build_scenario_on(base, twin, store, snap, &active, None).is_err());
        let sweep = ScenarioSweep::new(base, twin, store, snap, &prefix, None);
        assert!(sweep.build(&active, None).is_err());
    }
    assert!(estate::base(&a, &sa, &tb).is_err());
    assert!(estate::build_for_changes(&a, &sb).is_err());
    let reopened = Store::open_read(dir.join("store"), fixture_store::keys(&dir)).unwrap();
    let held = estate::build_scenario_on(&ba, &ta, &reopened, &sa, &active, None).unwrap();
    let full = estate::build_scenario(&a, &sa, &active).unwrap();
    delta::same(&full, &held, &ta).unwrap();
    fixture_store::write_triangle_config(&dir, "r2", "ip route 192.0.2.55/32 Null0\n");
    let later = a.latest().unwrap().unwrap();
    let mut altered = later.clone();
    altered
        .devices
        .insert("r1".into(), sb.devices["r1"].clone());
    assert_eq!(later.manifest, altered.manifest);
    assert!(estate::build_for_changes(&a, &altered).is_err());
    assert!(estate::build_scenario_on(&ba, &ta, &a, &later, &active, None).is_err());
    let original = estate::build_scenario_on(&ba, &ta, &a, &sa, &active, None).unwrap();
    delta::same(&full, &original, &ta).unwrap();
}

#[test]
fn in_memory_sources_and_twin_must_match_before_reuse() {
    let input = |name: &str| {
        vec![estate::Input::Skipped {
            name: name.into(),
            addresses: vec![ip("192.0.2.1")],
        }]
    };
    let twin = |name| estate::assemble(input(name)).builder.build().unwrap();
    let left = twin("one");
    let right = twin("two");
    let sessions = BTreeMap::new();
    assert!(estate::assemble_base(input("two"), &sessions, &left).is_err());
    let base = estate::assemble_base(input("one"), &sessions, &left).unwrap();
    for (twin, name) in [(&right, "one"), (&left, "two")] {
        assert!(
            estate::assemble_scenario_on(
                &base,
                twin,
                input(name),
                &sessions,
                &BTreeMap::new(),
                &[]
            )
            .is_err()
        );
    }
    assert!(
        estate::assemble_scenario_on(&base, &left, input("one"), &sessions, &BTreeMap::new(), &[])
            .is_ok()
    );
}
