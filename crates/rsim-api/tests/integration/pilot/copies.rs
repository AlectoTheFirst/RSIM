//! Match the approved graph to the frozen, ordinary files in this fixture.
//! The complete deployment inventory is checked separately by copies.py.
use super::*;
use rsim_inventory::recovery::import::graph_keys::Reader;
use rsim_store::immutable::{Access, StagedGraph, Store};
use rsim_test_support::security;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

fn scan(path: &Path) -> (usize, u64, usize) {
    let mut chunks = 0;
    let mut files = 0;
    let mut total = 0;
    let marker = security::MARKER.as_bytes();
    let mut buf = vec![0; 65536 + marker.len()];
    for entry in path.read_dir().unwrap() {
        let entry = entry.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        let mut file = fs::File::open(entry.path()).unwrap();
        let initial = file.metadata().unwrap();
        assert_eq!(initial.nlink(), 1);
        let mut count = 0;
        let mut carry = 0;
        loop {
            let n = file.read(&mut buf[carry..]).unwrap();
            if n == 0 {
                break;
            }
            chunks += 1;
            count += n as u64;
            let len = carry + n;
            assert!(!buf[..len].windows(marker.len()).any(|s| s == marker));
            carry = len.min(marker.len() - 1);
            buf.copy_within(len - carry..len, 0);
        }
        let end = file.metadata().unwrap();
        assert_eq!(initial.len(), count);
        assert_eq!(end.len(), count);
        assert_eq!(initial.modified().unwrap(), end.modified().unwrap());
        total += count;
        files += 1;
    }
    assert!(files > 0 && total > 0);
    (files, total, 5 * files + chunks + 1)
}

pub(super) async fn frozen(site: &Site, backup: &archive::Backup) {
    site.wait_unpinned().await;
    let db = &site.admin;
    let original: String = db
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(original, format!("rsim_cycles_{}", std::process::id()));
    let name = format!("{original}_copy");
    db.batch_execute(&format!(
        "CREATE DATABASE {name} WITH TEMPLATE {original} STRATEGY FILE_COPY ALLOW_CONNECTIONS false"
    ))
    .await
    .unwrap();
    let oid: u32 = db
        .query_one(
            "SELECT oid FROM pg_database WHERE datname=$1 AND NOT datallowconn",
            &[&name],
        )
        .await
        .unwrap()
        .get(0);
    let data = std::env::var_os("RSIM_TEST_PGDATA").unwrap();
    let (database, pg_bytes, pg_checks) =
        scan(&Path::new(&data).join("base").join(oid.to_string()));
    let (snapshots, store_bytes, store_checks) = scan(&site.read.root);
    let (retained, backup_bytes, backup_checks) = scan(&backup.destination.path);
    let set = backup.trust.digest;
    let envelope = Store::open(&backup.destination.path)
        .unwrap()
        .envelope(set)
        .unwrap();
    assert_eq!(sha256(&envelope), set);
    eprintln!(
        "E14 frozen_files database={database} snapshots={snapshots} backup={retained} bytes={} set={} assertions={}",
        pg_bytes + store_bytes + backup_bytes,
        hex(&set),
        pg_checks + store_checks + backup_checks + 2
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn denied(backup: &archive::Backup, stage: &replacement::Replacement) {
    let temp = tempfile::tempdir().unwrap();
    let absent = site::mount(temp.path(), "keys");
    let source = &backup.source;
    let cfg = source
        .config(absent.clone(), backup.destination.path.clone(), None)
        .unwrap();
    assert!(matches!(
        Runtime::with_decoder(cfg, decoder()),
        Err(Fault::MissingVersion)
    ));
    let roots = source.roots();
    let missing = site::provider(
        &absent,
        &[roots.store, roots.registry, roots.index, roots.naming],
    );
    let ordinary = Store::open(&backup.destination.path).unwrap();
    assert!(Reader::open(&missing, &stage.target, source, &ordinary, decoder()).is_err());
    eprintln!(
        "E14 ordinary_startup_and_read set={} operation={} assertions=2",
        hex(&backup.trust.digest),
        hex(&stage.target.operation)
    );
}

pub(super) fn recovered(
    store: &Store,
    graph: &StagedGraph,
    access: &impl Access,
    set: &[u8; 32],
    count: usize,
) {
    assert_eq!(graph.snapshots().count(), count);
    for cycle in 0..count {
        let devices = store.observations(graph, access, cycle as u64).unwrap();
        let router = &devices["r1"];
        let index = router
            .manifest
            .sections
            .iter()
            .position(|s| s.name == "config")
            .unwrap();
        let capture = router.evidence[index].capture.as_ref().unwrap();
        let config = store.capture(graph, access, capture, 1 << 20).unwrap();
        assert!(
            config
                .windows(security::MARKER.len())
                .any(|word| word == security::MARKER.as_bytes())
        );
        assert!(config.as_slice() == security::config(cycle).as_bytes());
    }
    eprintln!(
        "E14 authorized_captures set={} cycles={count} assertions={}",
        hex(set),
        1 + 2 * count
    );
}
