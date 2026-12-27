//! The store keys of the tests: random, made one time in each test process.

use std::sync::OnceLock;

use rsim_store::Keys;

/// The hash key and the encryption key of the test process.
pub fn keys() -> Keys {
    static KEYS: OnceLock<[[u8; 32]; 2]> = OnceLock::new();
    let k = KEYS.get_or_init(|| {
        let mut k = [[0u8; 32]; 2];
        for b in &mut k {
            getrandom::fill(b).unwrap();
        }
        k
    });
    Keys::new(k[0], k[1])
}

#[cfg(all(
    feature = "vyos",
    feature = "unifi",
    feature = "nxos",
    feature = "iosxr",
    feature = "iosxe",
    feature = "velocloud"
))]
#[test]
fn collector_provisions_once_and_status_never_creates_store_or_keys() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let envelope = root.path().join("sealed/envelope.cms");
    let private = root.path().join("private/private.key");
    let run = |command: &str, key: &std::path::Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_rsim-collect"))
            .env("RSIM_STORE_ENVELOPE", &envelope)
            .env("RSIM_STORE_PRIVATE_KEY", key)
            .arg("--data")
            .arg(&data)
            .arg(command)
            .output()
            .unwrap()
    };
    assert!(!run("status", &private).status.success());
    assert!(!envelope.exists() && !private.exists() && !data.exists());
    assert!(run("init-keys", &private).status.success());
    let keys = Keys::load_from(&data, &envelope, &private).unwrap();
    assert!(!run("init-keys", &private).status.success());
    assert!(!run("status", &private).status.success());
    assert!(!data.exists());
    let store = rsim_store::Store::open(data.join("store"), keys).unwrap();
    let head = store.dir().join("HEAD");
    let before = std::fs::read(&head).unwrap();
    let status = run("status", &private);
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stdout).contains("no snapshot"));
    let missing = root.path().join("missing");
    assert!(!run("status", &missing).status.success());
    assert!(!missing.exists() && !data.join("keys").exists());
    assert_eq!(std::fs::read(head).unwrap(), before);
}
