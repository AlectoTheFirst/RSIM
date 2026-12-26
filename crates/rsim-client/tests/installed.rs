//! Release client contract checks. No sockets or site material.
use std::process::Command;

#[test]
fn schema_is_the_one_the_command_outputs() {
    let result = Command::new(env!("CARGO_BIN_EXE_rsim-remote"))
        .arg("--openapi")
        .output()
        .unwrap();
    assert!(result.status.success());
    let json = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes).unwrap();
    assert_eq!(
        json(&result.stdout),
        json(include_bytes!("../../rsim-api/installed.openapi.json"))
    );
}

#[test]
fn forbidden_switches_never_echo_values() {
    for binary in [
        env!("CARGO_BIN_EXE_rsim-remote"),
        env!("CARGO_BIN_EXE_rsim-mcp-remote"),
    ] {
        for option in [
            "--store",
            "--scenarios",
            "--token",
            "--env-file",
            "--data",
            "--anonymous",
            "show",
        ] {
            let result = Command::new(binary)
                .args([option, "fixture-value"])
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(2));
            assert!(result.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&result.stderr).contains("fixture-value"));
        }
    }
}
