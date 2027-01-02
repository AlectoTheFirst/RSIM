//! The difference of the rows of a table between 2 frames.

use rsim_cli::frame::{self, Cell, Change, Frame, FrameBuilder};
use rsim_cli::tables::key_text;
use rsim_contract::table::{self, DiffCounts, RowChange, Selection};

/// A frame of the table `routes` with the rows `(prefix, metric, span)` of
/// the device r1 in the VRF `default`.
fn routes(rows: &[(&str, Option<u64>, &str)]) -> Frame {
    let def = table::table("routes").unwrap();
    let mut b = FrameBuilder::new(def);
    for (prefix, metric, span) in rows {
        let spans = [span.to_string()];
        b.push(&[
            Cell::Text("r1"),
            Cell::Text("default"),
            Cell::Text(prefix),
            Cell::Text("static"),
            Cell::Boolean(true),
            Cell::Integer(1),
            metric.map_or(Cell::Null, Cell::Integer),
            Cell::Text("192.0.2.1"),
            Cell::Text("eth0"),
            Cell::Null,
            Cell::Null,
            Cell::List(&spans),
        ]);
    }
    b.finish(&key_text)
}

#[test]
fn a_difference_has_the_changed_the_removed_and_the_added_rows_in_key_order() {
    let def = table::table("routes").unwrap();
    let before = routes(&[
        ("192.0.2.0/24", Some(0), "a:1-1"),
        ("10.0.0.0/8", Some(0), "a:2-2"),
        ("10.1.0.0/16", Some(0), "a:3-3"),
    ]);
    let after = routes(&[
        ("10.0.0.0/8", Some(5), "b:1-1"),
        ("172.16.0.0/12", Some(0), "b:2-2"),
        ("192.0.2.0/24", Some(0), "b:3-3"),
    ]);
    // Both frames are in key order: 10.0.0.0/8, then 10.1.0.0/16 or
    // 172.16.0.0/12, then 192.0.2.0/24. The span of 192.0.2.0/24 differs,
    // and a span is not compared.
    assert_eq!(
        frame::diff(def, &before, &after, &key_text),
        [Change::Changed(0, 0), Change::Removed(1), Change::Added(1)]
    );
    assert!(frame::diff(def, &before, &before, &key_text).is_empty());

    let page = frame::diff_page(
        def,
        &before,
        &after,
        &Selection {
            columns: Some(vec!["prefix".into(), "metric".into()]),
            limit: Some(2),
            ..Selection::default()
        },
        &key_text,
    )
    .unwrap();
    assert_eq!(
        page.counts,
        DiffCounts {
            added: 1,
            removed: 1,
            changed: 1
        }
    );
    assert_eq!((page.total, page.next.as_deref()), (3, Some("o2")));
    assert_eq!(page.rows[0].change, RowChange::Changed);
    assert_eq!(
        page.rows[0].row,
        [serde_json::json!("10.0.0.0/8"), serde_json::json!(5)]
    );
    assert_eq!(
        page.rows[0].before.as_deref(),
        Some(&[serde_json::json!("10.0.0.0/8"), serde_json::json!(0)][..])
    );
    assert_eq!(page.rows[1].change, RowChange::Removed);
    assert_eq!(page.rows[1].row[0], "10.1.0.0/16");
    assert!(page.rows[1].before.is_none());
}

#[test]
fn rows_with_a_repeated_key_pair_by_equal_values() {
    let def = table::table("routes").unwrap();
    // 2 rows with 1 key on each side. The rows with the metric 2 pair, and
    // the 2 rows left are 1 changed row.
    let before = routes(&[
        ("10.0.0.0/8", Some(1), "a:1-1"),
        ("10.0.0.0/8", Some(2), "a:2-2"),
    ]);
    let after = routes(&[
        ("10.0.0.0/8", Some(2), "b:1-1"),
        ("10.0.0.0/8", Some(3), "b:2-2"),
    ]);
    assert_eq!(
        frame::diff(def, &before, &after, &key_text),
        [Change::Changed(0, 1)]
    );
    // 2 rows left on 1 side and none on the other are removed.
    let one = routes(&[("10.0.0.0/8", Some(2), "b:1-1")]);
    let three = routes(&[
        ("10.0.0.0/8", Some(1), "a:1-1"),
        ("10.0.0.0/8", Some(2), "a:2-2"),
        ("10.0.0.0/8", None, "a:3-3"),
    ]);
    assert_eq!(
        frame::diff(def, &three, &one, &key_text),
        [Change::Removed(0), Change::Removed(2)]
    );
}

#[test]
fn a_difference_refuses_a_filter_and_a_sort() {
    let def = table::table("routes").unwrap();
    let f = routes(&[]);
    let sel = Selection {
        sort: Some(vec!["prefix".into()]),
        ..Selection::default()
    };
    assert!(frame::diff_page(def, &f, &f, &sel, &key_text).is_err());
}

fn neighbours(rows: &[(&str, Option<&str>, &str)]) -> Frame {
    let mut b = FrameBuilder::new(table::table("neighbours").unwrap());
    for (local, remote, span) in rows {
        b.push(&[
            Cell::Text("r1"),
            Cell::Text(local),
            Cell::Text("r2"),
            remote.map_or(Cell::Null, Cell::Text),
            Cell::Text("lldp"),
            Cell::List(&[span.to_string()]),
        ]);
    }
    b.finish(&key_text)
}

#[test]
fn neighbour_ports_compare_literally_and_spans_do_not_change_rows() {
    let def = table::table("neighbours").unwrap();
    let before = neighbours(&[
        ("eth0", Some("192.0.2.1"), "a"),
        ("eth1", None, "a"),
        ("eth2", None, "a"),
        ("eth3", Some("192.0.2.2"), "a"),
    ]);
    let after = neighbours(&[
        ("eth0", Some("192.0.2.1/32"), "b"),
        ("eth1", Some("null"), "b"),
        ("eth2", Some("\0"), "b"),
        ("eth3", Some("192.0.2.2"), "b"),
    ]);
    let expected = [
        Change::Changed(0, 0),
        Change::Changed(1, 1),
        Change::Changed(2, 2),
    ];
    assert_eq!(frame::diff(def, &before, &after, &key_text), expected);
    assert_eq!(frame::diff(def, &after, &before, &key_text), expected);
}

#[test]
fn text_keys_with_the_same_numeric_order_stay_distinct() {
    let def = table::table("neighbours").unwrap();
    let host = ("192.0.2.1", None, "a");
    let prefix = ("192.0.2.1/32", None, "b");
    let before = neighbours(&[prefix, host]);
    let after = neighbours(&[host, prefix]);
    // The cursor order of rows with the same numeric sort key stays stable.
    assert_eq!(frame::rows_json(&before, &[0])[0][1], prefix.0);
    assert_eq!(frame::rows_json(&after, &[0])[0][1], host.0);
    assert!(frame::diff(def, &before, &after, &key_text).is_empty());
    assert_eq!(
        frame::diff(def, &before, &neighbours(&[host]), &key_text),
        [Change::Removed(0)]
    );
    assert_eq!(
        frame::diff(def, &neighbours(&[host]), &neighbours(&[prefix]), &key_text),
        [Change::Removed(0), Change::Added(0)]
    );
}

#[test]
fn a_host_prefix_and_its_address_share_a_typed_route_key() {
    let before = routes(&[("192.0.2.1", Some(1), "a"), ("2001:db8::1", Some(1), "a")]);
    let after = routes(&[
        ("2001:db8::1/128", Some(1), "b"),
        ("192.0.2.1/32", Some(1), "b"),
    ]);
    assert!(frame::diff(table::table("routes").unwrap(), &before, &after, &key_text).is_empty());
}

#[path = "../../benches/support/pages.rs"]
mod pages;

#[test]
fn the_scale_export_follows_every_cursor_and_prices_only_returned_rows() {
    use rsim_contract::{table::TableOut, twin::TwinJson};
    let def = table::table("neighbours").unwrap();
    for count in [0usize, 9_999, 10_000, 10_001, 63_700] {
        let ports: Vec<_> = (0..count).map(|i| format!("eth{i:05}")).collect();
        let data: Vec<_> = ports
            .iter()
            .map(|p| (p.as_str(), Some("eth1"), "a"))
            .collect();
        let frame = neighbours(&data);
        let mut next = 0;
        let result = pages::export(|selection| {
            assert_eq!(selection.cursor, (next != 0).then(|| format!("o{next}")));
            let page = frame::show(def, &frame, selection).unwrap();
            assert_eq!(
                page.rows.len(),
                (count - next).min(10000),
                "{count} from {next}"
            );
            for row in &page.rows {
                assert_eq!(row[1], ports[next], "{count} at {next}");
                next += 1;
            }
            assert_eq!(page.next, (next < count).then(|| format!("o{next}")));
            TableOut {
                rsim_json: 2,
                kind: "table_rows".into(),
                topology: "scale".into(),
                twin: TwinJson::builtin("scale").unwrap(),
                table: def.name.into(),
                columns: page.columns,
                rows: page.rows,
                total: page.total,
                next_cursor: page.next,
            }
        });
        assert_eq!(next, count);
        assert_eq!(result.rows, count);
        assert_eq!(result.matches, count);
        assert_eq!(result.pages, count.div_ceil(10_000).max(1));
        assert_eq!(result.first_rows, count.min(10_000));
        assert_eq!(result.first_bytes == result.bytes, count <= 10_000);
        let cost = pages::cost((count.min(10_000) * 20) as isize, result.first_rows);
        assert_eq!(
            cost,
            if count == 0 {
                "no rows"
            } else {
                "20.0 B per returned row"
            }
        );
    }
}
