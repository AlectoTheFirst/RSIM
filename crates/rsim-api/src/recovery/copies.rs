//! Exercise ordinary copies of the encrypted fixture with and without custody.
use rsim_store::{
    codec::{Digest, Generation, Scope, WrappedGeneration},
    immutable::{self, Access, Error, Store},
};
use rsim_test_support::security;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicUsize, Ordering},
};

struct WithoutCustody(AtomicUsize);

impl Access for WithoutCustody {
    fn check(&self) -> immutable::Result<()> {
        Ok(())
    }

    fn generation(&self, _: Scope, _: Digest) -> immutable::Result<Generation<'_>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Err(Error::Authority)
    }

    fn validate(&self, _: &WrappedGeneration) -> immutable::Result<()> {
        Err(Error::Authority)
    }
}

#[test]
#[ignore = "requires RSIM_TEST_TABLE_DECODER pointing to the built Linux decoder"]
fn ordinary_copy_needs_independent_keys_for_the_same_capture() {
    let (source, trust, cuts, authorized) = crate::twins::estate::restored();
    let target = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let marker = security::MARKER.as_bytes();
    let mut files = 0;
    for entry in source.path().read_dir().unwrap() {
        let entry = entry.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        let copy = target.path().join(entry.file_name());
        security::copy_artifact(&entry.path(), &copy).unwrap();
        let bytes = fs::read(&copy).unwrap();
        assert!(!bytes.windows(marker.len()).any(|part| part == marker));
        files += 1;
    }
    assert!(files > 0);
    drop(source);
    let ordinary = Store::open(target.path()).unwrap();
    let absent = WithoutCustody(AtomicUsize::new(0));
    let cut = cuts[2];
    assert!(matches!(
        ordinary.verify(&trust, &absent, 2, cut),
        Err(Error::Authority)
    ));
    assert!(absent.0.load(Ordering::Relaxed) > 0);
    let graph = ordinary
        .verify(&trust, authorized.as_ref(), 2, cut)
        .unwrap();
    for cycle in [0, 1] {
        let devices = ordinary
            .observations(&graph, authorized.as_ref(), cycle)
            .unwrap();
        let router = &devices["r1"];
        let section = router
            .manifest
            .sections
            .iter()
            .position(|s| s.name == "config")
            .unwrap();
        let capture = router.evidence[section].capture.as_ref().unwrap();
        assert!(matches!(
            ordinary.capture(&graph, &absent, capture, 1 << 20),
            Err(Error::Authority)
        ));
        let bytes = ordinary
            .capture(&graph, authorized.as_ref(), capture, 1 << 20)
            .unwrap();
        assert!(bytes.windows(marker.len()).any(|part| part == marker));
        assert!(bytes.as_slice() == security::config(cycle as usize).as_bytes());
    }
    eprintln!(
        "E14 ordinary_copy_needs_independent_keys_for_the_same_capture files={files} cycles=2 assertions={}",
        files * 2 + 9
    );
}
