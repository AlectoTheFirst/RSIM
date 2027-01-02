//! The client env file: the keys, the replacement by a variable of the
//! process and the refusal of a file with wrong permissions.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use rsim_tui::env::{self, ClientEnv};

fn token() -> String {
    format!("rsim_{}", "0".repeat(64))
}

fn none(_: &str) -> Option<String> {
    None
}

#[test]
fn the_file_gives_the_keys_and_the_quotes_are_removed() {
    let t = token();
    let text = format!(
        "# client\nRSIM_URL=\"http://127.0.0.1:8787/\"\n\nRSIM_TOKEN='{t}'\nexport RSIM_CA_FILE = /etc/rsim/ca.pem\nOTHER=1\n"
    );
    let file = env::parse(&text).unwrap();
    let e = env::settings(&file, &none).unwrap();
    assert_eq!(
        e,
        ClientEnv {
            url: "http://127.0.0.1:8787".into(),
            token: Some(t),
            ca_file: Some(PathBuf::from("/etc/rsim/ca.pem")),
        }
    );
}

#[test]
fn a_variable_of_the_process_replaces_the_value_of_the_file() {
    let file = env::parse(&format!(
        "RSIM_URL=http://127.0.0.1:8787\nRSIM_TOKEN={}\n",
        token()
    ))
    .unwrap();
    assert_eq!(env::settings(&file, &none).unwrap().token, Some(token()));
    let process = |k: &str| match k {
        "RSIM_URL" => Some("https://rsim.example.net".into()),
        "RSIM_TOKEN" => Some(String::new()),
        _ => None,
    };
    let e = env::settings(&file, &process).unwrap();
    assert_eq!(e.url, "https://rsim.example.net");
    assert_eq!(e.token, None);
}

#[test]
fn a_missing_url_a_wrong_scheme_and_a_line_with_no_equal_sign_are_refused() {
    assert!(env::settings(&BTreeMap::new(), &none).is_err());
    let file = env::parse("RSIM_URL=ftp://rsim.example.net\n").unwrap();
    assert!(env::settings(&file, &none).is_err());
    assert!(env::parse("RSIM_URL\n").is_err());
}

#[test]
fn a_token_of_another_form_is_refused_and_the_error_does_not_show_it() {
    let secret = format!("rsim_{}", "Z".repeat(64));
    let file = env::parse(&format!(
        "RSIM_URL=http://127.0.0.1:8787\nRSIM_TOKEN={secret}\n"
    ))
    .unwrap();
    let e = env::settings(&file, &none).unwrap_err();
    assert!(!e.contains(&secret), "{e}");
    assert!(env::is_token(&token()));
    assert!(!env::is_token(&format!("rsim_{}", "0".repeat(63))));
}

#[test]
fn the_debug_text_does_not_show_the_token() {
    let e = ClientEnv {
        url: "http://127.0.0.1:8787".into(),
        token: Some(token()),
        ca_file: None,
    };
    let text = format!("{e:?}");
    assert!(!text.contains(&token()), "{text}");
    assert!(text.contains("set"), "{text}");
}

#[test]
fn a_missing_file_gives_the_variables_of_the_process_unless_the_file_is_named() {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rsim-tui-no-env-file");
    let process = |k: &str| (k == "RSIM_URL").then(|| "http://127.0.0.1:8787".to_string());
    assert_eq!(
        env::load(&path, false, &process).unwrap().url,
        "http://127.0.0.1:8787"
    );
    assert!(env::load(&path, true, &process).is_err());
}

#[cfg(unix)]
#[test]
fn a_file_that_the_group_or_other_users_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rsim-tui-env-{}", std::process::id()));
    std::fs::write(
        &path,
        format!("RSIM_URL=http://127.0.0.1:8787\nRSIM_TOKEN={}\n", token()),
    )
    .unwrap();
    for mode in [0o644, 0o640, 0o604, 0o620, 0o602] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let e = env::load(&path, true, &none).unwrap_err();
        assert!(e.contains("0600"), "{mode:o} {e}");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let ok = env::load(&path, true, &none).unwrap();
    assert_eq!(ok.token, Some(token()));
    std::fs::remove_file(&path).unwrap();
}
