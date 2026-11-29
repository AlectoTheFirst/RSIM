//! The commands of the command line on the catalog of `GET /v1/tables`.

mod common;

use rsim_tui::catalog::Catalog;
use rsim_tui::command::{Command, Form, Format, Sel, parse, words};

fn catalog() -> Catalog {
    common::local().json("/v1/tables", &[]).unwrap()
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

#[test]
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
    for (text, error) in [
        ("fib show --nope 1", "fib has no column nope"),
        ("fib show --device", "--device has no value"),
        ("fib show --sort nope", "fib has no column nope"),
        ("fib show --limit x", "--limit x is not a number"),
        (
            "fib export --as xml --to a",
            "--as xml is not csv or parquet",
        ),
        ("fib export", "export needs --to"),
        ("fib unique", "unique needs --columns"),
        ("fib frobnicate", "frobnicate is not a verb of a table"),
        ("frobnicate", "frobnicate is not a command or a table"),
        ("", "the command is empty"),
        ("fib show --device \"leaf1", "a \" has no closing \""),
    ] {
        assert_eq!(parse(text, &cat, None).unwrap_err(), error, "{text}");
    }
}

#[test]
fn a_pair_of_quotes_holds_a_word_with_spaces() {
    assert_eq!(
        words("show --name \"a b\"  c").unwrap(),
        ["show", "--name", "a b", "c"]
    );
    assert_eq!(words("--name \"\"").unwrap(), ["--name", ""]);
}
