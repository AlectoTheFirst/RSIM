//! The command `config` of a twin on the fixture store.

use std::path::Path;
use std::process::{Command, Output};

use rsim_cli::{commands, config, json};
use rsim_test_support::fixture_store;
use serde_json::Value;

fn rsim(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rsim"))
        .args(args)
        .output()
        .expect("rsim runs")
}

#[allow(clippy::disallowed_methods)]
fn topology(name: &str) -> String {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write(&dir);
    format!("store:{}", dir.display())
}

#[test]
fn config_show_gives_the_lines_of_the_library_with_the_secrets_in_clear() {
    let top = topology("rsim-cli-config-show");
    let t = top.as_str();
    let twin = commands::load(&top).unwrap();
    let want = config::text(&top, &twin, "r1", "config", 1, 2000).unwrap();
    assert!(want.config.next_line.is_none());
    let o = rsim(&[t, "config", "show", "r1", "--format", "json"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(o.stdout).unwrap(),
        json::to_text(&want, false) + "\n"
    );
    let text: String = want
        .config
        .lines
        .iter()
        .map(|l| format!("{}\n", l.text))
        .collect();
    assert!(text.contains("FAKEVYOSPASSWORD"));
    let o = rsim(&[t, "config", "show", "r1"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(String::from_utf8(o.stdout).unwrap(), text);

    let part = config::text(&top, &twin, "sw1", "networks", 2, 4).unwrap();
    assert_eq!(part.config.lines.len(), 3);
    let o = rsim(&[
        t,
        "config",
        "show",
        "sw1",
        "--section",
        "networks",
        "--lines",
        "2-4",
        "--format",
        "json",
    ]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(o.stdout).unwrap(),
        json::to_text(&part, false) + "\n"
    );
}

#[test]
fn config_sections_gives_the_sections_of_the_library() {
    let top = topology("rsim-cli-config-sections");
    let t = top.as_str();
    let twin = commands::load(&top).unwrap();
    let want = config::sections(&top, &twin, "site1").unwrap();
    assert_eq!(want.sections.len(), 5);
    let o = rsim(&[t, "config", "sections", "site1", "--format", "json"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(o.stdout).unwrap(),
        json::to_text(&want, false) + "\n"
    );
    let o = rsim(&[t, "config", "sections", "site1"]);
    assert_eq!(o.status.code(), Some(0));
    let text = String::from_utf8(o.stdout).unwrap();
    assert_eq!(text.lines().count(), 6, "{text}");
    assert!(text.starts_with("section"), "{text}");
}

#[test]
fn a_config_command_with_a_wrong_argument_is_refused() {
    let top = topology("rsim-cli-config-refused");
    let t = top.as_str();
    for args in [
        &["config"][..],
        &["config", "print", "r1"][..],
        &["config", "show"][..],
        &["config", "sections", "r1", "--lines", "1-2"][..],
        &["config", "show", "r1", "--lines", "9-3"][..],
        &["config", "show", "r1", "--lines"][..],
        &["config", "show", "r1", "--device", "r1"][..],
    ] {
        let all: Vec<&str> = [&[t][..], args].concat();
        assert_eq!(rsim(&all).status.code(), Some(2), "{args:?}");
    }
    let o = rsim(&[t, "config", "show", "r9", "--format", "json"]);
    assert_eq!(o.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["error"]["code"], "no_source_text", "{v}");
    let o = rsim(&["leaf-spine", "config", "show", "leaf1", "--format", "json"]);
    assert_eq!(o.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["error"]["code"], "no_source_text", "{v}");
}
