use super::*;
use rsim_contract::table;
use serde_json::json;

/// The selection on rows of JSON values, one value for each column: the
/// oracle of the selection on columns.
mod oracle {
    use super::super::parse_prefix;
    use rsim_contract::table::{ColumnSummary, ColumnType, Selection, TableDef};
    use serde_json::Value;
    use std::cmp::Ordering;
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    fn text(v: &Value) -> String {
        match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    }

    fn values(v: &Value) -> Vec<&Value> {
        match v {
            Value::Array(a) => a.iter().collect(),
            Value::Null => Vec::new(),
            other => vec![other],
        }
    }

    fn in_prefix(addr: &str, prefix: &str) -> Option<bool> {
        let addr = addr.split_once('@').map_or(addr, |(a, _)| a);
        let (a, alen, abits) = parse_prefix(addr)?;
        if !prefix.contains('/') {
            return None;
        }
        let (n, len, bits) = parse_prefix(prefix)?;
        if abits != bits || alen < len {
            return Some(false);
        }
        let shift = bits - len;
        Some(len == 0 || (a >> shift) == (n >> shift))
    }

    fn compare(a: &Value, b: &Value) -> Ordering {
        match (a, b) {
            (Value::Number(x), Value::Number(y)) => x
                .as_f64()
                .partial_cmp(&y.as_f64())
                .unwrap_or(Ordering::Equal),
            (Value::Null, Value::Null) => Ordering::Equal,
            (Value::Null, _) => Ordering::Less,
            (_, Value::Null) => Ordering::Greater,
            _ => text(a).cmp(&text(b)),
        }
    }

    fn index(def: &TableDef, name: &str) -> Result<usize, String> {
        def.columns
            .iter()
            .position(|c| c.name == name)
            .ok_or_else(|| format!("{name} is not a column of {}", def.name))
    }

    pub fn key_order(def: &TableDef, rows: &mut [Vec<Value>]) {
        let key: Vec<usize> = def
            .key
            .iter()
            .filter_map(|k| def.columns.iter().position(|c| c.name == *k))
            .collect();
        let sort_text = |v: &Value| -> String {
            match v.as_str().and_then(crate::tables::key_text) {
                Some(t) => t,
                None => text(v),
            }
        };
        rows.sort_by_cached_key(|r| key.iter().map(|i| sort_text(&r[*i])).collect::<Vec<_>>());
    }

    pub fn filter(
        def: &TableDef,
        rows: &[Vec<Value>],
        sel: &Selection,
    ) -> Result<Vec<Vec<Value>>, String> {
        let mut eq = Vec::new();
        for (k, vs) in &sel.filters {
            eq.push((index(def, k)?, vs));
        }
        let mut typed = Vec::new();
        for (k, v) in &sel.typed {
            let (c, op) = k
                .rsplit_once('.')
                .ok_or_else(|| format!("{k} is not <column>.<op>"))?;
            if !["contains", "prefix", "gt", "lt", "in_prefix"].contains(&op) {
                return Err(format!("{op} is not contains, prefix, gt, lt or in_prefix"));
            }
            let valid = match op {
                "in_prefix" => v.contains('/') && parse_prefix(v).is_some(),
                "gt" | "lt" => v.parse::<f64>().is_ok_and(f64::is_finite),
                _ => true,
            };
            if !valid {
                return Err(format!("{v} is not a value of the filter {k}"));
            }
            typed.push((index(def, c)?, op, v));
        }
        let mut out: Vec<Vec<Value>> = Vec::new();
        for r in rows {
            let ok_eq = eq
                .iter()
                .all(|(i, vs)| values(&r[*i]).iter().any(|v| vs.contains(&text(v))));
            let ok_typed = typed.iter().all(|(i, op, want)| {
                values(&r[*i]).iter().any(|v| {
                    let t = text(v);
                    match *op {
                        "contains" => t.contains(want.as_str()),
                        "prefix" => t.starts_with(want.as_str()),
                        "in_prefix" => in_prefix(&t, want) == Some(true),
                        "gt" | "lt" => match (v.as_f64(), want.parse::<f64>()) {
                            (Some(x), Ok(w)) if *op == "gt" => x > w,
                            (Some(x), Ok(w)) => x < w,
                            _ => false,
                        },
                        _ => false,
                    }
                })
            });
            if ok_eq && ok_typed {
                out.push(r.clone());
            }
        }
        if let Some(sort) = &sel.sort {
            let mut keys = Vec::new();
            for s in sort {
                let (desc, name) = match s.strip_prefix('-') {
                    Some(n) => (true, n),
                    None => (false, s.as_str()),
                };
                keys.push((index(def, name)?, desc));
            }
            out.sort_by(|a, b| {
                keys.iter()
                    .map(|(i, desc)| {
                        let o = compare(&a[*i], &b[*i]);
                        if *desc { o.reverse() } else { o }
                    })
                    .find(|o| *o != Ordering::Equal)
                    .unwrap_or(Ordering::Equal)
            });
        }
        Ok(out)
    }

    #[allow(clippy::type_complexity)]
    pub fn page(
        def: &TableDef,
        matching: Vec<Vec<Value>>,
        sel: &Selection,
    ) -> Result<(Vec<String>, Vec<Vec<Value>>, usize, Option<String>), String> {
        let names: Vec<String> = match &sel.columns {
            Some(c) => c.clone(),
            None => def.columns.iter().map(|c| c.name.to_string()).collect(),
        };
        let mut idx = Vec::new();
        for n in &names {
            idx.push(index(def, n)?);
        }
        let total = matching.len();
        let start = match &sel.cursor {
            None => 0,
            Some(c) => c
                .strip_prefix('o')
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|n| *n <= total)
                .ok_or_else(|| format!("{c} is not a cursor of this table"))?,
        };
        let end = match sel.limit {
            Some(0) => return Err("the limit is 0".into()),
            Some(l) => start.saturating_add(l).min(total),
            None => total,
        };
        let rows = matching[start..end]
            .iter()
            .map(|r| idx.iter().map(|i| r[*i].clone()).collect())
            .collect();
        let next = (end < total).then(|| format!("o{end}"));
        Ok((names, rows, total, next))
    }

    pub fn unique(
        def: &TableDef,
        matching: &[Vec<Value>],
        names: &[String],
    ) -> Result<Vec<Vec<Value>>, String> {
        let mut idx = Vec::new();
        for n in names {
            idx.push(index(def, n)?);
        }
        let mut counts: BTreeMap<String, (Vec<Value>, usize)> = BTreeMap::new();
        for r in matching {
            let key: Vec<Value> = idx.iter().map(|i| r[*i].clone()).collect();
            let k = serde_json::to_string(&key).unwrap_or_default();
            counts.entry(k).or_insert((key, 0)).1 += 1;
        }
        let mut v: Vec<(Vec<Value>, usize)> = counts.into_values().collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        Ok(v.into_iter()
            .map(|(mut k, n)| {
                k.push(Value::from(n));
                k
            })
            .collect())
    }

    pub fn summarize(def: &TableDef, matching: &[Vec<Value>]) -> Vec<ColumnSummary> {
        def.columns
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut counts: BTreeMap<String, (Value, usize)> = BTreeMap::new();
                let mut nulls = 0;
                for r in matching {
                    if r[i].is_null() {
                        nulls += 1;
                        continue;
                    }
                    for v in values(&r[i]) {
                        let k = serde_json::to_string(v).unwrap_or_default();
                        counts.entry(k).or_insert((v.clone(), 0)).1 += 1;
                    }
                }
                let distinct = counts.len();
                let mut top: Vec<(Value, usize)> = counts.into_values().collect();
                top.sort_by_key(|x| std::cmp::Reverse(x.1));
                top.truncate(5);
                ColumnSummary {
                    column: c.name.to_string(),
                    distinct,
                    nulls,
                    top,
                }
            })
            .collect()
    }

    pub fn lpm(
        def: &TableDef,
        matching: &[Vec<Value>],
        column: &str,
        address: &str,
    ) -> Result<Vec<Vec<Value>>, String> {
        let i = def
            .columns
            .iter()
            .position(|c| c.name == column && c.kind == ColumnType::Prefix)
            .ok_or_else(|| format!("{column} is not a prefix column of {}", def.name))?;
        address
            .parse::<IpAddr>()
            .map_err(|_| format!("{address} is not an address"))?;
        let len = |v: &Value| -> Option<u32> {
            let t = text(v);
            let (_, l) = t.split_once('/')?;
            l.parse().ok()
        };
        let scope = |row: &[Value]| {
            def.columns
                .iter()
                .zip(row)
                .filter(|(c, _)| matches!(c.name, "device" | "vrf" | "function"))
                .map(|(_, v)| v.to_string())
                .collect::<Vec<_>>()
        };
        let candidates: Vec<_> = matching
            .iter()
            .filter(|r| in_prefix(address, &text(&r[i])) == Some(true))
            .filter_map(|r| Some((scope(r), len(&r[i])?, r)))
            .collect();
        let mut best = BTreeMap::new();
        for (key, length, _) in &candidates {
            let longest = best.entry(key.clone()).or_insert(0);
            *longest = (*longest).max(*length);
        }
        Ok(candidates
            .into_iter()
            .filter(|(key, length, _)| best[key] == *length)
            .map(|(_, _, row)| row.clone())
            .collect())
    }
}

/// A small deterministic generator.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a>(&mut self, v: &[&'a str]) -> &'a str {
        v[self.below(v.len())]
    }
}

const TEXTS: &[&str] = &[
    "r1",
    "r2",
    "a",
    "a b",
    "a!",
    "\"q\"",
    "10.0.0.0/8",
    "null",
    "",
    "x/y",
    "9",
    "10",
    "true",
    "eth0",
];
const PREFIXES: &[&str] = &[
    "10.0.0.0/24",
    "10.0.0.0/16",
    "10.0.1.0/24",
    "192.0.2.0/24",
    "2001:db8::/32",
    "2001:db8::/48",
    "0.0.0.0/0",
    "10.0.0.7/32",
    "10.0.0.0/8",
];
const ADDRESSES: &[&str] = &["10.0.0.7", "192.0.2.1", "2001:db8::1", "10.0.1.9"];
const ELEMENTS: &[&str] = &[
    "eth0",
    "10.0.0.1@eth0",
    "a b",
    "\"q\"",
    "9",
    "10.0.0.0/8",
    "a",
];
const WORDS: &[&str] = &[
    "r1",
    "a",
    "a b",
    "9",
    "10",
    "eth0",
    "null",
    "true",
    "10.0.0.0/8",
    "1",
    "0",
    "x",
];

fn value(g: &mut Gen, t: ColumnType) -> Value {
    if g.below(6) == 0 && t != ColumnType::List {
        return Value::Null;
    }
    match t {
        ColumnType::Text => json!(g.pick(TEXTS)),
        ColumnType::Prefix => json!(g.pick(PREFIXES)),
        ColumnType::Address => json!(g.pick(ADDRESSES)),
        ColumnType::Integer => json!([0u64, 9, 10, 100, 64501, 7][g.below(6)]),
        ColumnType::Boolean => json!(g.below(2) == 0),
        ColumnType::List => {
            let n = g.below(4);
            Value::from((0..n).map(|_| g.pick(ELEMENTS)).collect::<Vec<_>>())
        }
    }
}

fn column(g: &mut Gen, def: &TableDef) -> String {
    if g.below(40) == 0 {
        "colour".into()
    } else {
        def.columns[g.below(def.columns.len())].name.to_string()
    }
}

fn selection(g: &mut Gen, def: &TableDef, n: usize) -> Selection {
    let mut sel = Selection::default();
    for _ in 0..g.below(3) {
        let c = column(g, def);
        let vs = (0..1 + g.below(2))
            .map(|_| g.pick(WORDS).to_string())
            .collect();
        sel.filters.insert(c, vs);
    }
    for _ in 0..g.below(3) {
        let c = column(g, def);
        let op = g.pick(&["contains", "prefix", "gt", "lt", "in_prefix", "like"]);
        let v = match op {
            "in_prefix" => g.pick(&["10.0.0.0/8", "0.0.0.0/0", "2001:db8::/32", "10.0.0.1"]),
            "gt" | "lt" => g.pick(&["5", "9.5", "0", "ten", "64501"]),
            _ => g.pick(WORDS),
        };
        sel.typed.insert(format!("{c}.{op}"), v.to_string());
    }
    if g.below(2) == 0 {
        sel.sort = Some(
            (0..1 + g.below(3))
                .map(|_| {
                    let c = column(g, def);
                    if g.below(2) == 0 { format!("-{c}") } else { c }
                })
                .collect(),
        );
    }
    if g.below(4) == 0 {
        sel.columns = Some((0..1 + g.below(3)).map(|_| column(g, def)).collect());
    }
    sel.limit = match g.below(5) {
        0 => None,
        1 => Some(0),
        2 => Some(usize::MAX),
        _ => Some(1 + g.below(5)),
    };
    sel.cursor = match g.below(4) {
        0 => Some(format!("o{}", g.below(n + 3))),
        1 if g.below(4) == 0 => Some("x".into()),
        _ => None,
    };
    sel
}

fn frame_of(def: &'static TableDef, rows: &[Vec<Value>]) -> Frame {
    let mut b = FrameBuilder::new(def);
    for r in rows {
        b.push_values(r);
    }
    b.finish(&crate::tables::key_text)
}

#[allow(clippy::type_complexity)]
fn page_parts(p: Page) -> (Vec<String>, Vec<Vec<Value>>, usize, Option<String>) {
    (p.columns, p.rows, p.total, p.next)
}

#[test]
fn the_selection_on_columns_gives_the_answer_of_the_selection_on_json_rows() {
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    for name in [
        "fib",
        "bgp-sessions",
        "coverage",
        "devices",
        "neighbours",
        "interfaces",
        "routes",
        "mac",
        "arp",
    ] {
        let def = table::table(name).unwrap();
        let deep = std::env::var_os("RSIM_DEEP_TESTS").is_some();
        let (rounds, big_start, trials) = if deep { (62, 60, 40) } else { (13, 12, 15) };
        for round in 0..rounds {
            // The last rounds have tables of many chunks of a parallel scan.
            let n = if round >= big_start {
                3000
            } else {
                [0, 1, 3, 12, 40, 150][round % 6]
            };
            let rows: Vec<Vec<Value>> = (0..n)
                .map(|_| def.columns.iter().map(|c| value(&mut g, c.kind)).collect())
                .collect();
            let frame = frame_of(def, &rows);
            let mut keyed = rows.clone();
            oracle::key_order(def, &mut keyed);
            for _ in 0..trials {
                let sel = selection(&mut g, def, n);
                let want =
                    oracle::filter(def, &keyed, &sel).and_then(|m| oracle::page(def, m, &sel));
                let got = show(def, &frame, &sel).map(page_parts);
                assert_eq!(got, want, "{name} show {sel:?}");

                let names: Vec<String> = sel
                    .columns
                    .clone()
                    .unwrap_or_else(|| vec![column(&mut g, def)]);
                let want =
                    oracle::filter(def, &keyed, &sel).and_then(|m| oracle::unique(def, &m, &names));
                let got = unique(def, &frame, &sel, &names);
                assert_eq!(got, want, "{name} unique {names:?} {sel:?}");

                let as_json = |r: Result<(usize, Vec<ColumnSummary>), String>| {
                    r.map(|(n, c)| (n, serde_json::to_string(&c).unwrap()))
                };
                let want = oracle::filter(def, &keyed, &sel)
                    .map(|m| (m.len(), oracle::summarize(def, &m)));
                let got = summarize(def, &frame, &sel);
                assert_eq!(as_json(got), as_json(want), "{name} summarize {sel:?}");

                let all = Selection {
                    limit: None,
                    cursor: None,
                    ..sel.clone()
                };
                let want = oracle::filter(def, &keyed, &all)
                    .and_then(|m| oracle::page(def, m, &all))
                    .map(|p| (p.0, p.1));
                let got = export(def, &frame, &all).map(|e| {
                    let rows: Vec<Vec<Value>> = e
                        .rows
                        .iter()
                        .map(|r| {
                            e.index
                                .iter()
                                .map(|i| frame.value(*r as usize, *i))
                                .collect()
                        })
                        .collect();
                    (e.columns, rows)
                });
                assert_eq!(got, want, "{name} export {all:?}");

                let column = g.pick(&["prefix", "range", "device", "nope"]);
                let address = g.pick(&["10.0.0.7", "10.0.1.1", "2001:db8::5", "8.8.8.8", "ten"]);
                let want = oracle::filter(def, &keyed, &sel)
                    .and_then(|m| oracle::lpm(def, &m, column, address))
                    .and_then(|m| oracle::page(def, m, &sel));
                let got = lpm(def, &frame, &sel, column, address).map(page_parts);
                assert_eq!(got, want, "{name} lpm {column} {address} {sel:?}");
            }
        }
    }
}

fn fib_rows() -> Vec<Vec<Value>> {
    let row = |d: &str, vrf: &str, p: &str, kind: &str, hop: &str| {
        vec![
            json!(d),
            json!(vrf),
            json!(p),
            json!(kind),
            json!(format!("{d}/route")),
            json!([hop]),
            json!([]),
            Value::Null,
        ]
    };
    vec![
        row("r1", "default", "10.0.0.0/24", "static", "10.0.0.1@eth0"),
        row("r1", "default", "10.0.1.0/24", "connected", "eth1"),
        row("r2", "blue", "192.0.2.0/24", "static", "192.0.2.1@eth0"),
        row("r1", "default", "10.0.0.0/16", "static", "10.0.0.9@eth0"),
    ]
}

#[test]
fn the_rows_are_in_key_order_with_the_prefixes_in_numeric_order() {
    crate::cases::check!(
        the_rows_are_in_key_order_with_the_prefixes_in_numeric_order_case,
        lpm_gives_the_longest_prefix_that_contains_the_address,
    );
}

fn the_rows_are_in_key_order_with_the_prefixes_in_numeric_order_case() {
    let def = table::table("fib").unwrap();
    let f = frame_of(def, &fib_rows());
    let prefixes: Vec<Value> = (0..f.len()).map(|r| f.value(r, 2)).collect();
    assert_eq!(
        prefixes,
        vec![
            json!("10.0.0.0/16"),
            json!("10.0.0.0/24"),
            json!("10.0.1.0/24"),
            json!("192.0.2.0/24")
        ]
    );
}

#[test]
fn filters_sort_and_pages_select_rows() {
    let def = table::table("fib").unwrap();
    let f = frame_of(def, &fib_rows());
    let mut sel = Selection::default();
    sel.filters.insert("device".into(), vec!["r1".into()]);
    assert_eq!(show(def, &f, &sel).unwrap().total, 3);
    sel.typed
        .insert("prefix.in_prefix".into(), "10.0.1.0/24".into());
    assert_eq!(show(def, &f, &sel).unwrap().total, 1);
    let sel = Selection {
        sort: Some(vec!["-prefix".into()]),
        limit: Some(2),
        ..Selection::default()
    };
    let page1 = show(def, &f, &sel).unwrap();
    assert_eq!(
        page1.columns,
        [
            "device",
            "vrf",
            "prefix",
            "kind",
            "function",
            "next_hops",
            "provenance",
            "reason"
        ]
    );
    assert_eq!((page1.rows.len(), page1.total), (2, 4));
    assert!(page1.rows.iter().all(|row| row[7].is_null()));
    assert_eq!(page1.rows[0][2], json!("192.0.2.0/24"));
    let sel2 = Selection {
        cursor: page1.next.clone(),
        ..sel.clone()
    };
    let page2 = show(def, &f, &sel2).unwrap();
    assert_eq!(page2.rows.len(), 2);
    assert_eq!(page2.next, None);
    let all = Selection {
        sort: sel.sort.clone(),
        ..Selection::default()
    };
    let all = show(def, &f, &all).unwrap();
    let mut joined = page1.rows;
    joined.extend(page2.rows);
    assert_eq!(joined, all.rows);
}

#[test]
fn a_column_an_op_or_a_value_that_the_table_does_not_have_is_an_error() {
    let def = table::table("fib").unwrap();
    let f = frame_of(def, &fib_rows());
    let mut sel = Selection::default();
    sel.filters.insert("colour".into(), vec!["red".into()]);
    assert!(show(def, &f, &sel).is_err());
    for (k, v) in [
        ("prefix.like", "10"),
        ("prefix.in_prefix", "10.0.0.10"),
        ("prefix.in_prefix", "10.0.0.0/33"),
        ("prefix.in_prefix", "ten/8"),
        ("prefix.gt", "ten"),
        ("prefix.lt", "nan"),
        ("prefix.gt", "inf"),
    ] {
        let mut sel = Selection::default();
        sel.typed.insert(k.into(), v.into());
        assert!(show(def, &f, &sel).is_err(), "{k}={v}");
    }
}

#[test]
fn the_largest_limit_after_a_cursor_gives_the_rest_of_the_rows() {
    let def = table::table("fib").unwrap();
    let f = frame_of(def, &fib_rows());
    let sel = Selection {
        limit: Some(usize::MAX),
        cursor: Some("o1".into()),
        ..Selection::default()
    };
    let p = show(def, &f, &sel).unwrap();
    assert_eq!((p.rows.len(), p.total, p.next), (3, 4, None));
}

#[test]
fn a_page_has_at_most_max_rows_rows_and_a_cursor_for_the_rest() {
    let def = table::table("fib").unwrap();
    let rows: Vec<Vec<Value>> = (0..MAX_ROWS + 3)
        .map(|i| {
            vec![
                json!(format!("r{i:05}")),
                json!("default"),
                json!(format!("192.0.2.{}/32", i % 256)),
                json!("static"),
                json!("route"),
                json!(["eth0"]),
                json!([]),
                Value::Null,
            ]
        })
        .collect();
    let f = frame_of(def, &rows);
    for sel in [
        Selection::default(),
        Selection {
            limit: Some(usize::MAX),
            ..Selection::default()
        },
        Selection {
            sort: Some(vec!["-device".into()]),
            ..Selection::default()
        },
    ] {
        let p = show(def, &f, &sel).unwrap();
        assert_eq!(p.rows.len(), MAX_ROWS);
        assert_eq!(p.total, MAX_ROWS + 3);
        assert_eq!(p.next, Some(format!("o{MAX_ROWS}")));
        let rest = Selection {
            cursor: p.next,
            ..sel
        };
        let tail = show(def, &f, &rest).unwrap();
        assert_eq!(
            (tail.rows.len(), tail.total, tail.next),
            (3, MAX_ROWS + 3, None)
        );
        for (index, row) in p.rows.iter().chain(&tail.rows).enumerate() {
            let input = if rest.sort.is_some() {
                MAX_ROWS + 2 - index
            } else {
                index
            };
            assert_eq!(row[0], format!("r{input:05}"), "index {index}");
        }
    }
}

#[test]
fn unique_and_summarize_count_values() {
    let def = table::table("fib").unwrap();
    let f = frame_of(def, &fib_rows());
    let all = Selection::default();
    let u = unique(def, &f, &all, &["kind".into()]).unwrap();
    assert_eq!(u[0], vec![json!("static"), json!(3)]);
    let (total, s) = summarize(def, &f, &all).unwrap();
    assert_eq!(total, 4);
    assert_eq!(s[0].distinct, 2);
    assert_eq!(s[0].top[0], (json!("r1"), 3));
}

fn lpm_gives_the_longest_prefix_that_contains_the_address() {
    let def = table::table("fib").unwrap();
    let f = frame_of(def, &fib_rows());
    let all = Selection::default();
    let r = lpm(def, &f, &all, "prefix", "10.0.0.7").unwrap();
    assert_eq!(r.rows.len(), 1);
    assert_eq!(r.rows[0][2], json!("10.0.0.0/24"));
    let r = lpm(def, &f, &all, "prefix", "10.0.9.1").unwrap();
    assert_eq!(r.rows[0][2], json!("10.0.0.0/16"));
    let r = lpm(def, &f, &all, "prefix", "198.51.100.1").unwrap();
    assert!(r.rows.is_empty());
    assert!(lpm(def, &f, &all, "device", "10.0.0.7").is_err());
}

#[test]
fn an_export_takes_no_limit_and_no_cursor() {
    let def = table::table("fib").unwrap();
    let f = frame_of(def, &fib_rows());
    for sel in [
        Selection {
            limit: Some(1),
            ..Selection::default()
        },
        Selection {
            cursor: Some("o1".into()),
            ..Selection::default()
        },
    ] {
        assert_eq!(
            export(def, &f, &sel).err().as_deref(),
            Some("an export takes no limit and no cursor")
        );
    }
}

#[test]
fn the_csv_export_quotes_a_field_with_a_comma_a_quote_or_no_text() {
    let def = table::table("fib").unwrap();
    let mut rows = fib_rows();
    rows[0][3] = json!("a,\"b\"");
    rows[1][3] = json!("");
    rows[2][3] = Value::Null;
    let f = frame_of(def, &rows);
    let sel = Selection {
        columns: Some(vec![
            "device".into(),
            "prefix".into(),
            "kind".into(),
            "next_hops".into(),
        ]),
        ..Selection::default()
    };
    let e = export(def, &f, &sel).unwrap();
    let text = String::from_utf8(csv(&f, &e)).unwrap();
    assert_eq!(
        text,
        "device,prefix,kind,next_hops\r\n\
         r1,10.0.0.0/16,static,\"[\"\"10.0.0.9@eth0\"\"]\"\r\n\
         r1,10.0.0.0/24,\"a,\"\"b\"\"\",\"[\"\"10.0.0.1@eth0\"\"]\"\r\n\
         r1,10.0.1.0/24,\"\",\"[\"\"eth1\"\"]\"\r\n\
         r2,192.0.2.0/24,,\"[\"\"192.0.2.1@eth0\"\"]\"\r\n"
    );
}

#[test]
fn the_parquet_export_reads_back_with_the_values_and_the_nulls_of_the_rows() {
    use arrow_array::cast::AsArray;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    let def = table::table("fib").unwrap();
    let mut rows = fib_rows();
    rows[2][3] = Value::Null;
    let f = frame_of(def, &rows);
    let sel = Selection {
        sort: Some(vec!["-prefix".into()]),
        ..Selection::default()
    };
    let e = export(def, &f, &sel).unwrap();
    let bytes = parquet(&f, &e).unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new(bytes::Bytes::from(bytes))
        .unwrap()
        .build()
        .unwrap();
    let batches: Vec<_> = reader.map(Result::unwrap).collect();
    let n: usize = batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(n, 4);
    let b = &batches[0];
    let schema = b.schema();
    let names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
    let want: Vec<&str> = def.columns.iter().map(|c| c.name).collect();
    assert_eq!(names, want);
    let prefixes: Vec<Option<&str>> = b.column(2).as_string::<i32>().iter().collect();
    assert_eq!(
        prefixes,
        [
            Some("192.0.2.0/24"),
            Some("10.0.1.0/24"),
            Some("10.0.0.0/24"),
            Some("10.0.0.0/16")
        ]
    );
    let kinds: Vec<Option<&str>> = b.column(3).as_string::<i32>().iter().collect();
    assert_eq!(kinds[0], None);
    let hops = b.column(5).as_list::<i32>();
    assert_eq!(hops.value(0).as_string::<i32>().value(0), "192.0.2.1@eth0");
}

#[test]
fn an_index_gives_the_rows_of_a_device_a_mac_address_and_a_prefix() {
    let def = table::table("mac").unwrap();
    let rows: Vec<Vec<Value>> = (0..400)
        .map(|i| {
            vec![
                json!(format!("sw{}", i % 7)),
                json!(10 + i % 3),
                json!(format!("02:00:00:00:00:{:02x}", i % 40)),
                json!(format!("eth{}", i % 5)),
                json!("dynamic"),
                json!([format!("input:{i}")]),
            ]
        })
        .collect();
    let rows = widen(def, &rows);
    let f = frame_of(def, &rows);
    let sel = Selection {
        filters: [
            ("device".to_string(), vec!["sw3".to_string()]),
            ("mac".to_string(), vec!["02:00:00:00:00:0a".to_string()]),
        ]
        .into(),
        ..Selection::default()
    };
    let p = plan(def, &f, &sel).unwrap();
    assert!(p.candidates.is_some());
    let got = show(def, &f, &sel).unwrap();
    // i % 7 == 3 and i % 40 == 10: i = 10 + 40k with (10 + 40k) % 7 == 3.
    let mut want = vec![rows[10].clone(), rows[290].clone()];
    oracle::key_order(def, &mut want);
    assert_eq!(got.total, want.len());
    assert_eq!(got.rows, want);
    for (field, value) in [("device", "sw3"), ("mac", "02:00:00:00:00:0a")] {
        let single = Selection {
            filters: [(field.into(), vec![value.into()])].into(),
            ..Selection::default()
        };
        let mut want: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(i, _)| {
                if field == "device" {
                    i % 7 == 3
                } else {
                    i % 40 == 10
                }
            })
            .map(|(_, r)| r.clone())
            .collect();
        oracle::key_order(def, &mut want);
        let got = show(def, &f, &single).unwrap();
        assert_eq!(got.total, want.len(), "{field}");
        assert_eq!(got.rows, want, "{field}");
    }

    let def = table::table("arp").unwrap();
    let rows: Vec<Vec<Value>> = (0..300)
        .map(|i| {
            vec![
                json!("r1"),
                json!("eth0"),
                json!(format!("198.51.{}.{}", i / 100, i % 100)),
                json!("02:00:00:00:00:01"),
                json!("reachable"),
                json!([format!("input:{i}")]),
            ]
        })
        .collect();
    let rows = widen(def, &rows);
    let f = frame_of(def, &rows);
    let sel = Selection {
        typed: [("ip.in_prefix".to_string(), "198.51.1.0/24".to_string())].into(),
        ..Selection::default()
    };
    let mut expected = rows[100..200].to_vec();
    oracle::key_order(def, &mut expected);
    let got = show(def, &f, &sel).unwrap();
    assert_eq!(got.total, 100);
    assert_eq!(got.rows, expected);
}

#[test]
fn an_equality_filter_on_a_text_column_with_many_values_finds_each_value() {
    let def = table::table("mac").unwrap();
    let rows: Vec<Vec<Value>> = (0..500)
        .map(|i| {
            vec![
                json!(format!("sw{}", i % 3)),
                json!(10),
                json!(format!("02:00:00:00:{:02x}:{:02x}", i % 7, i % 90)),
                json!(format!("eth{}", i % 60)),
                if i % 11 == 0 {
                    Value::Null
                } else {
                    json!("dynamic")
                },
                json!([format!("input:{i}")]),
            ]
        })
        .collect();
    let rows = widen(def, &rows);
    let f = frame_of(def, &rows);
    for want in [
        vec!["eth7".to_string()],
        vec!["eth7".to_string(), "eth59".to_string(), "eth60".to_string()],
        vec!["02:00:00:00:03:0a".to_string()],
        vec!["nope".to_string()],
    ] {
        for column in ["port", "mac"] {
            let i = def.columns.iter().position(|c| c.name == column).unwrap();
            let mut matching: Vec<_> = rows
                .iter()
                .filter(|r| r[i].as_str().is_some_and(|v| want.iter().any(|w| w == v)))
                .cloned()
                .collect();
            oracle::key_order(def, &mut matching);
            let sel = Selection {
                filters: [(column.to_string(), want.clone())].into(),
                ..Selection::default()
            };
            let got = show(def, &f, &sel).unwrap();
            assert_eq!(got.total, matching.len(), "{column} {want:?}");
            assert_eq!(got.rows, matching, "{column} {want:?}");
        }
    }
}

#[test]
fn the_parts_of_the_devices_in_key_order_give_the_answers_of_1_frame() {
    let mut g = Gen(0x5851_f42d_4c95_7f2d);
    let devices = ["r2", "r10", "10.0.0.0/8", "sw1", "a b"];
    for name in ["interfaces", "routes", "mac", "arp"] {
        let def = table::table(name).unwrap();
        for n in [0, 1, 7, 60, 400] {
            let rows: Vec<Vec<Value>> = (0..n)
                .map(|_| {
                    let mut r: Vec<Value> =
                        def.columns.iter().map(|c| value(&mut g, c.kind)).collect();
                    r[0] = json!(g.pick(&devices));
                    r
                })
                .collect();
            let full = frame_of(def, &rows);
            let mut by: BTreeMap<String, Vec<Vec<Value>>> = BTreeMap::new();
            for r in &rows {
                by.entry(r[0].as_str().unwrap().to_string())
                    .or_default()
                    .push(r.clone());
            }
            let mut groups: Vec<(String, Vec<Vec<Value>>)> = by.into_iter().collect();
            groups.sort_by_key(|(d, _)| crate::tables::key_text(d).unwrap_or_else(|| d.clone()));
            let parts: Vec<Frame> = groups.iter().map(|(_, r)| frame_of(def, r)).collect();
            let refs: Vec<&Frame> = parts.iter().collect();
            let joined = concat(def, &refs);
            let held: Vec<_> = parts.into_iter().map(Arc::new).collect();
            let projected = shared(def, &held);
            assert!(projected.columns.iter().all(|c| c.global.get().is_none()));
            assert_eq!(
                rows_json(&projected, &(0..n as u32).collect::<Vec<_>>()),
                rows_json(&full, &(0..n as u32).collect::<Vec<_>>())
            );
            assert!(projected.columns.iter().all(|c| c.global.get().is_none()));
            assert_eq!(joined.len(), full.len());
            let trials = if std::env::var_os("RSIM_DEEP_TESTS").is_some() {
                40
            } else {
                15
            };
            for _ in 0..trials {
                let sel = selection(&mut g, def, n);
                assert_eq!(
                    show(def, &joined, &sel).map(page_parts),
                    show(def, &full, &sel).map(page_parts),
                    "{name} show {sel:?}"
                );
                assert_eq!(
                    show(def, &projected, &sel).map(page_parts),
                    show(def, &full, &sel).map(page_parts),
                    "{name} projected show {sel:?}"
                );
                let names = vec![column(&mut g, def)];
                assert_eq!(
                    unique(def, &projected, &sel, &names),
                    unique(def, &full, &sel, &names),
                    "{name} projected unique {sel:?}"
                );
                assert_eq!(
                    unique(def, &joined, &sel, &names),
                    unique(def, &full, &sel, &names),
                    "{name} unique {sel:?}"
                );
            }
        }
    }
}

/// The rows with a null in each join column (`tables::JOINED`) and the
/// values of each row in the other columns, in column order.
fn widen(def: &TableDef, rows: &[Vec<Value>]) -> Vec<Vec<Value>> {
    let joined = crate::tables::JOINED
        .iter()
        .find(|(n, _)| *n == def.name)
        .map_or(&[][..], |(_, c)| c);
    rows.iter()
        .map(|r| {
            let mut given = r.iter();
            def.columns
                .iter()
                .map(|c| {
                    if joined.contains(&c.name) {
                        Value::Null
                    } else {
                        given.next().cloned().unwrap_or(Value::Null)
                    }
                })
                .collect()
        })
        .collect()
}

#[test]
fn bounded_pages_reuse_the_order_of_filtered_rows_and_break_ties_by_row_number() {
    use std::sync::atomic::Ordering::Relaxed;
    let def = table::table("interfaces").unwrap();
    let mut g = Gen(163);
    let mut rows: Vec<Vec<Value>> = (0..256)
        .map(|i| {
            def.columns
                .iter()
                .map(|c| match c.name {
                    "device" => json!(if i % 3 == 0 { "sw" } else { "router" }),
                    "interface" => json!(format!("port-{i}")),
                    "mtu" if i % 5 == 0 => Value::Null,
                    "mtu" => json!(1500 + i % 2),
                    _ => value(&mut g, c.kind),
                })
                .collect()
        })
        .collect();
    let frame = frame_of(def, &rows);
    oracle::key_order(def, &mut rows);
    let mut query = Selection {
        typed: [("device.prefix".into(), "rou".into())].into(),
        sort: Some(vec!["-mtu".into()]),
        columns: Some(vec!["device".into(), "interface".into(), "mtu".into()]),
        limit: Some(7),
        ..Default::default()
    };
    let pager = Pager::default();
    let first = pager.page(def, &frame, &query, None).unwrap();
    let scanned = frame.scanned.load(Relaxed);
    let compared = frame.comparisons.load(Relaxed);
    assert!(scanned > 0 && compared > 0);
    let mut all = first.rows.clone();
    query.cursor = first.next.clone();
    while query.cursor.is_some() {
        let page = pager.page(def, &frame, &query, None).unwrap();
        assert_eq!(page.total, first.total);
        all.extend(page.rows);
        query.cursor = page.next;
    }
    let unpaged = Selection {
        limit: None,
        ..query.clone()
    };
    let matching = oracle::filter(def, &rows, &unpaged).unwrap();
    assert_eq!(all, oracle::page(def, matching, &unpaged).unwrap().1);
    assert_eq!(
        pager.page(def, &frame, &query, None).unwrap().rows,
        first.rows
    );
    assert_eq!(frame.scanned.load(Relaxed), scanned);
    assert_eq!(frame.comparisons.load(Relaxed), compared);
    for n in 0..25 {
        let mut next = query.clone();
        next.limit = Some(2);
        next.typed
            .insert("interface.prefix".into(), format!("port-{n}"));
        let _ = pager.page(def, &frame, &next, None).unwrap();
    }
    assert!(pager.evictions.load(Relaxed) > 0);
    assert!(pager.bytes() < 16 * 1024 * 1024);
    query.cursor = first.next;
    assert_eq!(
        pager.page(def, &frame, &query, None).unwrap().rows,
        all[7..14]
    );
    assert!(frame.scanned.load(Relaxed) > scanned);
    eprintln!(
        "page rows={} scanned={} comparisons={} retained={} evictions={}",
        all.len(),
        scanned,
        compared,
        pager.bytes(),
        pager.evictions.load(Relaxed)
    );
}

#[test]
fn difference_plans_are_bound_to_the_exact_pair_and_do_not_hold_the_old_twin() {
    let def = table::table("devices").unwrap();
    let mut g = Gen(21194);
    let rows: Vec<Vec<Value>> = (0..100)
        .map(|i| {
            def.columns
                .iter()
                .map(|c| {
                    if c.name == "device" {
                        json!(format!("r{i}"))
                    } else {
                        value(&mut g, c.kind)
                    }
                })
                .collect()
        })
        .collect();
    let before = frame_of(def, &rows[..65]);
    let other = frame_of(def, &rows[..99]);
    let after = frame_of(def, &rows);
    let (a, b, c) = (Pager::default(), Pager::default(), Pager::default());
    let mut sel = Selection {
        limit: Some(4),
        ..Default::default()
    };
    let key = crate::tables::key_text;
    let want = diff_page(def, &before, &after, &Selection::default(), &key).unwrap();
    let mut all = Vec::new();
    loop {
        let page = diff_page_with(def, &before, &after, &sel, &key, Some((&a, &c))).unwrap();
        assert_eq!(page.counts, want.counts);
        all.extend(page.rows);
        sel.cursor = page.next;
        if sel.cursor.is_none() {
            break;
        }
    }
    assert_eq!(json!(all), json!(want.rows));
    assert!(c.bytes() > 0);
    drop(a);
    let changed = diff_page_with(def, &other, &after, &sel, &key, Some((&b, &c))).unwrap();
    assert_eq!(changed.total, 1);
    assert_eq!(c.bytes(), 0);
}

#[test]
fn a_device_projection_only_adds_the_indexes_needed_for_the_filter_and_sort() {
    let def = table::table("interfaces").unwrap();
    let mut g = Gen(107);
    let parts: Vec<_> = ["leaf1", "leaf2", "spine1"]
        .into_iter()
        .map(|device| {
            let rows: Vec<_> = (0..256)
                .map(|i| {
                    def.columns
                        .iter()
                        .map(|c| match c.name {
                            "device" => json!(device),
                            "interface" => json!(format!("port-{i}")),
                            _ => value(&mut g, c.kind),
                        })
                        .collect()
                })
                .collect();
            Arc::new(frame_of(def, &rows))
        })
        .collect();
    let merged = concat(def, &parts.iter().map(AsRef::as_ref).collect::<Vec<_>>());
    let projected = shared(def, &parts);
    let bytes = |frame: &Frame| {
        frame
            .columns
            .iter()
            .filter_map(|c| c.global.get())
            .map(|column| column.data.get_buffer_memory_size())
            .sum::<usize>()
    };
    // Both frames hold the same per-device buffers. Count only the memory
    // added by the table, including global indexes, row ranges and chunks.
    let retained = |frame: &Frame| {
        let chunks = frame.columns.iter().find_map(|c| c.chunks.as_ref());
        let tables = chunks.map_or(0, |(chunks, _)| {
            size_of::<Chunks>()
                + 2 * size_of::<usize>()
                + chunks.parts.capacity() * size_of::<Arc<Frame>>()
                + chunks.ends.capacity() * size_of::<usize>()
        });
        let ranges = frame
            .ranges
            .get()
            .and_then(Option::as_ref)
            .map_or(0, |r| r.capacity() * size_of::<(u32, u32)>());
        let indexes: usize = frame
            .columns
            .iter()
            .filter_map(|c| c.global.get())
            .map(|c| {
                assert!(c.trie.get().is_none());
                let postings = c
                    .postings
                    .get()
                    .map_or(0, |(a, b)| a.capacity() + b.capacity());
                let order = c.order.get().map_or(0, Vec::capacity);
                let sorted = c.sorted.get().map_or(0, Vec::capacity);
                c.counts.capacity() * size_of::<usize>()
                    + (postings + order + sorted) * size_of::<u32>()
            })
            .sum();
        frame.columns.capacity() * size_of::<Column>() + bytes(frame) + indexes + ranges + tables
    };
    let pager = Pager::default();
    let mut sel = Selection {
        columns: Some(vec![
            "device".into(),
            "interface".into(),
            "provenance".into(),
        ]),
        limit: Some(50),
        ..Default::default()
    };
    assert_eq!(
        page_parts(pager.page(def, &projected, &sel, None).unwrap()),
        page_parts(show(def, &merged, &sel).unwrap())
    );
    assert_eq!(bytes(&projected), 0);
    // Both exporters can read projected cells from the original parts,
    // including nulls and lists. No global dictionaries are needed.
    let columns = Selection {
        columns: sel.columns.clone(),
        ..Default::default()
    };
    for selection in [columns, Selection::default()] {
        let full = export(def, &merged, &selection).unwrap();
        let narrow = export(def, &projected, &selection).unwrap();
        assert_eq!(csv(&merged, &full), csv(&projected, &narrow));
        assert_eq!(
            parquet(&merged, &full).unwrap(),
            parquet(&projected, &narrow).unwrap()
        );
        assert_eq!(bytes(&projected), 0);
    }
    let first = retained(&projected);
    assert!(first < retained(&merged));
    sel.filters.insert("device".into(), vec!["leaf2".into()]);
    sel.sort = Some(vec!["-mtu".into()]);
    let rows = pager.page(def, &projected, &sel, None).unwrap();
    assert_eq!(rows.total, 256);
    assert_eq!(
        page_parts(rows),
        page_parts(show(def, &merged, &sel).unwrap())
    );
    let materialized: Vec<_> = projected
        .columns
        .iter()
        .zip(def.columns)
        .filter_map(|(column, schema)| column.global.get().map(|_| schema.name))
        .collect();
    assert_eq!(materialized, ["device", "mtu"]);
    assert!(bytes(&projected) < bytes(&merged));
    assert!(retained(&projected) + pager.bytes() < retained(&merged));
    eprintln!(
        "768 rows, secondary table bytes: full={} unfiltered={} filtered={}",
        retained(&merged),
        first,
        retained(&projected)
    );
    eprintln!(
        "768 rows, secondary Arrow buffers: full={} projected={} pager={}",
        bytes(&merged),
        bytes(&projected),
        pager.bytes()
    );
    let weak = Arc::downgrade(&parts[0]);
    drop(parts);
    assert!(weak.upgrade().is_some());
    drop(projected);
    assert!(weak.upgrade().is_none());
}
