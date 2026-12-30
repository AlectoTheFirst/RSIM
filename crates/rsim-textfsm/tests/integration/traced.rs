//! The input lines of each record and the lines that no record holds.

use rsim_textfsm::{Field, Item, Library, Template, Unread};

fn route_template() -> Template {
    let lib = Library::builtin().unwrap();
    lib.find("cisco_xr", "show route vrf all ipv4")
        .unwrap()
        .1
        .clone()
}

#[test]
fn long_lists_keep_records_and_every_partial_or_discarded_line() {
    use std::fmt::Write;
    let t = Template::parse(
        "Value Filldown VRF (\\S+)\nValue Required PREFIX (\\S+)\nValue List NEXT (\\S+)\n\nStart\n  ^vrf ${VRF}\n  ^route ${PREFIX}\n  ^via ${NEXT}\n  ^end -> Record\n",
    ).unwrap();
    let mut input = String::new();
    let mut lines = Vec::new();
    let mut records = Vec::new();
    let mut unread = Vec::new();
    let mut n = 0;
    for (vrf, prefix) in [
        ("red", "192.0.2.0/24"),
        ("green", ""),
        ("blue", "203.0.113.0/24"),
    ] {
        writeln!(input, "vrf {vrf}").unwrap();
        n += 1;
        let first = n + 1;
        if !prefix.is_empty() {
            writeln!(input, "route {prefix}").unwrap();
            n += 1;
        }
        let mut items = Vec::new();
        for i in 0..4096 {
            let via = format!("198.51.100.{}", i % 256);
            writeln!(input, "via {via}").unwrap();
            n += 1;
            let snapshot = || vec![vrf.to_owned(), prefix.to_owned(), via.clone()];
            if prefix.is_empty() {
                unread.push(Unread {
                    line: n,
                    text: format!("via {via}"),
                    unmatched: false,
                    values: snapshot(),
                });
            }
            if i % 4 == 0 {
                input.push_str("unread continuation\n");
                n += 1;
                unread.push(Unread {
                    line: n,
                    text: "unread continuation".into(),
                    unmatched: true,
                    values: snapshot(),
                });
            }
            items.push(Item::Text(via));
        }
        if !prefix.is_empty() {
            lines.push((first, n));
            records.push(vec![
                Field::Text(vrf.into()),
                Field::Text(prefix.into()),
                Field::List(items),
            ]);
        }
        input.push_str("end\n");
        n += 1;
    }
    let trace = t.parse_traced(&input).unwrap();
    assert_eq!(trace.table.header, ["VRF", "PREFIX", "NEXT"]);
    assert_eq!(trace.table.records, records);
    assert_eq!(trace.lines, lines);
    assert_eq!(trace.unread, unread);
    assert_eq!(trace.table, t.parse_text(&input).unwrap());
}

#[test]
fn the_traced_parse_gives_the_records_of_parse_text() {
    let t = route_template();
    let input = include_str!("../fixtures/conformance/cisco_xr_show_ip_route/unread.txt");
    let traced = t.parse_traced(input).unwrap();
    assert_eq!(traced.table, t.parse_text(input).unwrap());
    assert_eq!(traced.lines.len(), traced.table.records.len());
}

#[test]
fn a_record_has_its_lines_and_a_discarded_record_is_unread() {
    let t = route_template();
    let input = "\
VRF: default

O    192.0.2.64/26 [110/20] via 198.51.100.6, 1d02h, Gi0/0/0/1
                   [110/20] via 198.51.100.10, 1d02h, Gi0/0/0/2
B    203.0.113.64/26 [1/0] via 2001:db8::1, 00:12:01
                   [1/0] via 2001:db8::2, 00:12:01
C    198.51.100.0/30 is directly connected, 3d04h, Gi0/0/0/0
VRF: RED
B    192.0.2.128/26
";
    let traced = t.parse_traced(input).unwrap();
    assert_eq!(traced.lines, [(3, 3), (4, 4), (7, 7)]);
    let unread: Vec<(usize, bool)> = traced
        .unread
        .iter()
        .map(|u| (u.line, u.unmatched))
        .collect();
    assert_eq!(unread, [(5, false), (6, false), (9, false)]);
    let vrf = traced.table.header.iter().position(|h| h == "VRF").unwrap();
    let net = traced
        .table
        .header
        .iter()
        .position(|h| h == "NETWORK")
        .unwrap();
    let u = &traced.unread[0];
    assert!(u.text.starts_with("B    203.0.113.64/26"));
    assert_eq!(u.values[vrf], "default");
    // The Filldown value of the line before.
    assert_eq!(traced.unread[1].values[net], "192.0.2.64");
    assert_eq!(traced.unread[2].values[vrf], "RED");
}

#[test]
fn a_line_that_no_rule_matches_is_unread() {
    let t = Template::parse("Value Required A (\\d+)\n\nStart\n  ^a ${A} -> Record\n  ^skip\n")
        .unwrap();
    let traced = t.parse_traced("a 1\nb 2\nskip\na 3\n").unwrap();
    assert_eq!(traced.lines, [(1, 1), (4, 4)]);
    let unread: Vec<(usize, &str, bool)> = traced
        .unread
        .iter()
        .map(|u| (u.line, u.text.as_str(), u.unmatched))
        .collect();
    assert_eq!(unread, [(2, "b 2", true)]);
}

#[test]
fn a_record_of_several_lines_spans_them() {
    let t = Template::parse(
        "Value Required NAME (\\S+)\nValue STATE (\\S+)\n\nStart\n  ^\\S+ is -> Continue.Record\n  ^${NAME} is ${STATE}\n  ^\\s+mtu\n",
    )
    .unwrap();
    let traced = t
        .parse_traced("e1 is up\n  mtu 1500\ne2 is down\n  mtu 9000\n")
        .unwrap();
    assert_eq!(traced.table.records.len(), 2);
    assert_eq!(traced.lines, [(1, 1), (3, 3)]);
}

#[test]
fn keyed_filldown_records_require_a_consuming_record_at_each_boundary() {
    let template = Template::parse(
        "Value Filldown NETWORK (\\S+)\nValue Required VIA (\\S+)\n\nStart\n  ^net ${NETWORK}\n  ^via ${VIA} -> Record\n  ^reset -> Clearall\n\nEOF\n"
    ).unwrap();
    let input = "net old\nnet good\nvia first\nvia second\nnet cleared\nreset\nnet incomplete\n";
    let traced = template.parse_keyed(input, "NETWORK").unwrap();
    assert_eq!(traced.table, template.parse_text(input).unwrap());
    assert_eq!(traced.lines, [(2, 3), (4, 4)]);
    assert_eq!(
        traced
            .unread
            .iter()
            .map(|u| (u.line, u.values[0].as_str(), u.unmatched))
            .collect::<Vec<_>>(),
        [
            (1, "old", false),
            (5, "cleared", false),
            (7, "incomplete", false)
        ]
    );
    assert!(template.parse_traced(input).unwrap().unread.is_empty());
}
