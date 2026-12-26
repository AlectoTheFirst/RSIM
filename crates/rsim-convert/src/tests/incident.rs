use super::*;
use translation::incident::{Source, rebuild};

fn protected() -> Fixture {
    let mut dest = Fixture::new();
    let budget = Budget::new(640 << 20, 64 << 20, 1).unwrap();
    let request = budget.request(512 << 20).unwrap();
    let executable = std::env::current_exe().unwrap();
    let decoder = Decoder::installed(
        executable
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("rsim-table-decoder"),
    )
    .unwrap();
    dest.reader = Some((request, decoder));
    dest
}

#[test]
#[ignore = "uses the installed table decoder"]
fn disclosure_rebuild_replaces_payloads_and_names_before_cold_open() {
    let legacy_dir = private();
    let legacy = legacy_store(legacy_dir.path(), true);
    let old = protected();
    let start = old.empty().unwrap();
    let p = plan(&legacy, &start);
    let j1 = private();
    let source_journal = Journal::open(
        j1.path(),
        zeroize::Zeroizing::new([76; 32]),
        identity(&p).unwrap().0,
    )
    .unwrap();
    let first = Target {
        access: &old,
        store: &old.store,
        initial: &start,
        generation: DATA,
        index: INDEX,
        journal: &source_journal,
    };
    let converted = translation::convert(&p, &legacy, &first, |d| {
        Ok(d.sign(sign(&old.publisher)).unwrap())
    })
    .unwrap();
    let original = old
        .store
        .verify(&old.trust, &old, 1, converted.graph.0)
        .unwrap();
    let source = Source {
        store: &old.store,
        graph: &original,
        access: &old,
        root: old.root.path(),
    };
    let fresh = protected();
    let genesis = fresh.empty().unwrap();
    let mut review = p.clone();
    review.source = inventory(old.root.path()).unwrap();
    review.genesis = Id(genesis.descriptor().digest());
    review.manifests.clear();
    for (snapshot, reference) in original.snapshots() {
        let Disposition::Retain { manifest, .. } = review.cycles.get_mut(&snapshot.cycle).unwrap()
        else {
            panic!()
        };
        *manifest = Id(reference.digest);
        let map = translation::mappings(&source_journal, snapshot.cycle).unwrap();
        for v in map.devices.values() {
            review.manifests.insert(v.new, p.manifests[&v.old].clone());
        }
    }
    let dir = private();
    let journal = Journal::open(
        dir.path(),
        zeroize::Zeroizing::new([91; 32]),
        identity(&review).unwrap().0,
    )
    .unwrap();
    let target = Target {
        access: &fresh,
        store: &fresh.store,
        initial: &genesis,
        generation: DATA,
        index: INDEX,
        journal: &journal,
    };
    assert!(rebuild(&review, &source, &target, |_| Err(Failure::Admission)).is_err());
    let run = || {
        rebuild(&review, &source, &target, |d| {
            Ok(d.sign(sign(&fresh.publisher)).unwrap())
        })
        .unwrap()
    };
    let report = run();
    assert!(report == run());
    assert_eq!(report.snapshots, 2);
    assert_eq!(report.rows, 1);
    assert!(
        fresh
            .store
            .verify(&fresh.trust, &old, 1, report.graph.0)
            .is_err()
    );
    old.denied.set(true);
    let graph = fresh
        .store
        .verify(&fresh.trust, &fresh, 1, report.graph.0)
        .unwrap();
    let current = &fresh.store.observations(&graph, &fresh, 2).unwrap()["b-retained"];
    let map = translation::mappings(&journal, 2).unwrap();
    let section = &map.devices["b-retained"].sections["config"];
    assert_eq!(
        section.old,
        translation::mappings(&source_journal, 2).unwrap().devices["b-retained"].sections["config"]
            .new
    );
    assert_ne!(section.old, section.new);
    assert_ne!(section.old_change, section.new_change);
    assert_eq!(current.manifest.sections[1].change_hash, None);
    let bytes = fresh
        .store
        .capture(
            &graph,
            &fresh,
            current.evidence[0].capture.as_ref().unwrap(),
            1024,
        )
        .unwrap();
    assert_eq!(&*bytes, BODY);
    let table = fresh
        .store
        .table_page(&graph, &fresh, 0, "addresses")
        .unwrap();
    let (budget, decoder) = fresh.table_reader().unwrap();
    let batch = budget
        .read(
            decoder,
            &fresh.store.table_source(&graph, &fresh),
            &table,
            &rsim_store::ADDRESSES,
            &current.manifest.tables["addresses"],
        )
        .unwrap();
    assert_eq!(
        batch[0]
            .column(1)
            .as_any()
            .downcast_ref::<arrow_array::StringArray>()
            .unwrap()
            .value(0),
        section.new.to_string()
    );
}
