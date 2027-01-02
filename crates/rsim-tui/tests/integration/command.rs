//! The commands of the command line on the catalog of `GET /v1/tables`.

use rsim_tui::catalog::Catalog;
use rsim_tui::command::{Command, Form, Format, Scope, Sel, parse, words};

fn catalog() -> Catalog {
    crate::common::local().json("/v1/tables", &[]).unwrap()
}

fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
    p.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn a_show_command_gives_the_filters_the_sort_and_the_page_size_in_order() {
    let c = parse(
        "fib show --device leaf1,leaf2 --prefix.in_prefix 10.0.0.0/8 --sort -prefix --limit 5",
        &catalog(),
        None,
    )
    .unwrap();
    let Command::View { table, form, sel } = c else {
        panic!("{c:?}");
    };
    assert_eq!(table, "fib");
    assert_eq!(form, Form::Show);
    assert_eq!(
        sel.query(),
        pairs(&[
            ("device", "leaf1,leaf2"),
            ("prefix.in_prefix", "10.0.0.0/8"),
            ("sort", "-prefix"),
            ("limit", "5"),
        ])
    );
    assert_eq!(
        sel.flags(),
        "--device leaf1,leaf2 --prefix.in_prefix 10.0.0.0/8 --sort -prefix --limit 5"
    );
}

#[test]
fn a_command_with_no_table_name_applies_to_the_current_table() {
    crate::cases::check!(
        a_command_with_no_table_name_applies_to_the_current_table_case,
        the_other_commands_have_no_table,
    );
}

fn a_command_with_no_table_name_applies_to_the_current_table_case() {
    let cat = catalog();
    assert_eq!(
        parse("unique --columns device,vrf", &cat, Some("fib")).unwrap(),
        Command::View {
            table: "fib".into(),
            form: Form::Unique {
                columns: vec!["device".into(), "vrf".into()]
            },
            sel: Sel::default(),
        }
    );
    let top = Form::Top {
        column: "prefix".into(),
        count: Some(3),
        ascending: true,
    };
    assert_eq!(
        parse(
            "top --column prefix --count 3 --ascending",
            &cat,
            Some("fib")
        )
        .unwrap(),
        Command::View {
            table: "fib".into(),
            form: top.clone(),
            sel: Sel::default(),
        }
    );
    assert_eq!(
        top.query(&Sel::default()),
        pairs(&[("column", "prefix"), ("count", "3"), ("ascending", "true")])
    );
    assert_eq!(
        parse("lpm 10.1.0.10 --device leaf1", &cat, Some("fib")).unwrap(),
        Command::View {
            table: "fib".into(),
            form: Form::Lpm {
                address: "10.1.0.10".into(),
                column: None
            },
            sel: Sel::filtered(pairs(&[("device", "leaf1")])),
        }
    );
    assert_eq!(
        parse("fib", &cat, None).unwrap(),
        Command::View {
            table: "fib".into(),
            form: Form::Show,
            sel: Sel::default(),
        }
    );
}

#[test]
fn an_export_command_gives_the_format_and_the_file() {
    crate::cases::check!(
        an_export_command_gives_the_format_and_the_file_case,
        a_pair_of_quotes_holds_a_word_with_spaces,
    );
}

fn an_export_command_gives_the_format_and_the_file_case() {
    assert_eq!(
        parse(
            "devices export --as parquet --to \"my devices.parquet\" --vendor vyos",
            &catalog(),
            None
        )
        .unwrap(),
        Command::Export {
            table: "devices".into(),
            sel: Sel::filtered(pairs(&[("vendor", "vyos")])),
            format: Format::Parquet,
            to: "my devices.parquet".into(),
        }
    );
}

fn the_other_commands_have_no_table() {
    let cat = catalog();
    assert_eq!(parse("tables", &cat, None).unwrap(), Command::Tables);
    assert_eq!(parse("twins", &cat, None).unwrap(), Command::Twins);
    assert_eq!(parse("quit", &cat, None).unwrap(), Command::Quit);
    assert_eq!(
        parse("twin store", &cat, None).unwrap(),
        Command::Twin("store".into())
    );
}

#[test]
fn a_wrong_command_gives_an_error() {
    let cat = catalog();
    let cases: &[(&str, &[&str])] = &[
        ("fib show --nope 1", &["column", "nope"]),
        ("fib show --device", &["--device", "value"]),
        ("fib show --sort nope", &["column", "nope"]),
        ("fib show --limit x", &["--limit", "x", "number"]),
        (
            "fib export --as xml --to a",
            &["--as", "xml", "csv", "parquet"],
        ),
        ("fib export", &["export", "--to"]),
        ("fib unique", &["unique", "--columns"]),
        ("fib frobnicate", &["frobnicate", "verb"]),
        ("frobnicate", &["frobnicate", "command"]),
        ("", &["command", "empty"]),
        ("fib show --device \"leaf1", &["\"", "closing"]),
    ];
    for &(text, tokens) in cases {
        let problem = parse(text, &cat, None).unwrap_err();
        for token in tokens {
            assert!(problem.contains(token), "{text}: {problem} missing {token}");
        }
    }
}

fn a_pair_of_quotes_holds_a_word_with_spaces() {
    assert_eq!(
        words("show --name \"a b\"  c").unwrap(),
        ["show", "--name", "a b", "c"]
    );
    assert_eq!(words("--name \"\"").unwrap(), ["--name", ""]);
}

#[test]
fn the_claim_commands_give_the_claim_its_parameters_and_its_query() {
    let cat = catalog();
    assert_eq!(parse("claim list", &cat, None).unwrap(), Command::Claims);
    assert_eq!(
        parse(
            "claim run path-mtu --device leaf1,leaf2 --min 9000",
            &cat,
            None
        )
        .unwrap(),
        Command::Claim {
            claim: "path-mtu".into(),
            diff: false,
            params: pairs(&[("device", "leaf1,leaf2"), ("min", "9000")]),
            query: None,
        }
    );
    let c = parse(
        "claim run no-unknown --source.ip 10.1.0.10 --destination.ip 10.2.0.10 --destination.port 22 --no-reply",
        &cat,
        None,
    )
    .unwrap();
    let Command::Claim {
        claim,
        diff: false,
        params,
        query: Some((body, flags)),
    } = c
    else {
        panic!("{c:?}");
    };
    assert_eq!(claim, "no-unknown");
    assert!(params.is_empty());
    assert_eq!(
        serde_json::Value::Object(body),
        serde_json::json!({
            "source.ip": "10.1.0.10",
            "destination.ip": "10.2.0.10",
            "destination.port": 22,
            "reply": false
        })
    );
    assert_eq!(
        flags,
        "--source.ip 10.1.0.10 --destination.ip 10.2.0.10 --destination.port 22 --no-reply"
    );
    assert_eq!(
        parse("claim diff path-mtu --min 1500", &cat, None).unwrap(),
        Command::Claim {
            claim: "path-mtu".into(),
            diff: true,
            params: pairs(&[("min", "1500")]),
            query: None,
        }
    );
}

#[test]
fn diff_down_and_up_are_commands() {
    let cat = catalog();
    assert_eq!(parse("diff", &cat, Some("fib")).unwrap(), Command::Diff);
    let sel = Sel {
        columns: Some(vec!["device".into(), "prefix".into()]),
        limit: Some(10),
        ..Sel::default()
    };
    assert_eq!(
        parse("fib diff --columns device,prefix --limit 10", &cat, None).unwrap(),
        Command::TableDiff {
            table: "fib".into(),
            sel: sel.clone(),
        }
    );
    assert_eq!(
        parse("diff --columns device,prefix --limit 10", &cat, Some("fib")).unwrap(),
        Command::TableDiff {
            table: "fib".into(),
            sel,
        }
    );
    for text in ["fib diff --device leaf1", "fib diff --sort prefix"] {
        assert_eq!(
            parse(text, &cat, None).unwrap_err(),
            "diff takes only --columns and --limit"
        );
    }
    assert_eq!(
        parse("down r1:Ethernet1/1", &cat, None).unwrap(),
        Command::Down("r1:Ethernet1/1".into())
    );
    assert_eq!(
        parse("up r1:Ethernet1/1", &cat, None).unwrap(),
        Command::Up("r1:Ethernet1/1".into())
    );
}

#[test]
fn a_wrong_claim_or_layer_command_gives_an_error() {
    let cat = catalog();
    let cases: &[(&str, &[&str])] = &[
        ("claim", &["claim", "list", "run", "diff"]),
        ("claim list x", &["claim", "list", "run", "diff"]),
        ("claim run", &["claim run", "needs", "claim"]),
        ("claim run --min 1", &["claim run", "needs", "claim"]),
        ("claim run path-mtu --min x", &["--min", "x", "number"]),
        ("claim run path-mtu --min", &["--min", "value"]),
        (
            "claim run path-mtu --device leaf1 --source.ip 10.1.0.10",
            &["query", "--device"],
        ),
        (
            "claim diff path-mtu --source.ip 10.1.0.10",
            &["--source.ip", "flag", "claim diff"],
        ),
        ("claim run no-unknown --nope 1", &["--nope", "flag", "path"]),
        ("down r1", &["r1", "device", "interface"]),
        ("up :eth1", &[":eth1", "device", "interface"]),
        ("down", &["down", "device", "interface"]),
        ("up a:b c:d", &["up", "device", "interface"]),
    ];
    for &(text, tokens) in cases {
        let problem = parse(text, &cat, None).unwrap_err();
        for token in tokens {
            assert!(problem.contains(token), "{text}: {problem} missing {token}");
        }
    }
}

#[test]
fn topology_takes_the_devices_the_device_around_and_the_hops() {
    let cat = catalog();
    assert_eq!(
        parse("topology", &cat, None).unwrap(),
        Command::Topology(Scope::default())
    );
    let scope = Scope {
        devices: Vec::new(),
        around: Some("leaf1".into()),
        hops: Some(2),
    };
    assert_eq!(
        parse("topology --around leaf1 --hops 2", &cat, None).unwrap(),
        Command::Topology(scope.clone())
    );
    assert_eq!(scope.flags(), "--around leaf1 --hops 2");
    assert_eq!(
        parse("topology --device leaf1,spine1", &cat, None).unwrap(),
        Command::Topology(Scope {
            devices: vec!["leaf1".into(), "spine1".into()],
            ..Scope::default()
        })
    );
    for (text, error) in [
        ("topology --hops 2", "--hops needs --around"),
        (
            "topology --around leaf1 --hops x",
            "--hops x is not a number",
        ),
        (
            "topology --level device",
            "--level is not a flag of topology",
        ),
        ("topology leaf1", "leaf1 is not a flag"),
        ("topology --around", "--around has no value"),
    ] {
        assert_eq!(parse(text, &cat, None).unwrap_err(), error, "{text}");
    }
}

#[test]
fn search_takes_the_words_of_its_text() {
    let cat = catalog();
    assert_eq!(
        parse("search leaf1", &cat, None).unwrap(),
        Command::Search("leaf1".into())
    );
    assert_eq!(
        parse("search \"core 01\" ip:10.1.0.10", &cat, Some("fib")).unwrap(),
        Command::Search("core 01 ip:10.1.0.10".into())
    );
    for text in ["search", "search \"\""] {
        assert_eq!(
            parse(text, &cat, None).unwrap_err(),
            "search needs a text",
            "{text}"
        );
    }
}
