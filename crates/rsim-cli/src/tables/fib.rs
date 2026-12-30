//! Natural FIB pages visit only the selected tables. Each trie yields
//! prefixes in key order. Lookups sharing a device and VRF interleave by
//! prefix, with function as the final key.
use std::any::Any;
use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};

use rsim_contract::table::{Selection, TableDef};
use rsim_core::Prefix;
use rsim_functions::{Fib, Route, RouteLookup};
use serde_json::{Value, json};

use super::{Loaded, frame, key_text, spans};

pub(super) fn hops(route: &Route) -> Vec<String> {
    route
        .next_hops()
        .iter()
        .map(|h| match h.gateway {
            Some(g) => format!("{g}@{}", h.interface),
            None => h.interface.to_string(),
        })
        .chain(route.has_discard().then(|| "discard".to_string()))
        .collect()
}

// Keep literal spellings as tie breakers, including the text "null".
fn key(value: Option<&str>) -> (Cow<'_, str>, Option<&str>) {
    let raw = value.unwrap_or("null");
    (key_text(raw).map_or(Cow::Borrowed(raw), Cow::Owned), value)
}

struct Source<'a> {
    device: Option<&'a str>,
    vrf: &'a str,
    function: &'a str,
    fib: &'a Fib,
}

impl Source<'_> {
    fn row(&self, prefix: Prefix, columns: &[String]) -> Vec<Value> {
        let route = LazyCell::new(|| self.fib.get(&prefix).expect("prefix of this table"));
        columns
            .iter()
            .map(|c| match c.as_str() {
                "device" => json!(self.device),
                "vrf" => json!(self.vrf),
                "function" => json!(self.function),
                "prefix" => json!(prefix.to_string()),
                "kind" => json!(if route.unknown_reason().is_some() {
                    "unknown"
                } else {
                    route.kind.name()
                }),
                "next_hops" => json!(hops(&route)),
                "provenance" => json!(spans(&route.spans)),
                "reason" => json!(route.unknown_reason()),
                _ => unreachable!("validated FIB projection"),
            })
            .collect()
    }
}

pub(super) fn page(
    t: &Loaded,
    def: &TableDef,
    sel: &Selection,
) -> Result<Option<frame::Page>, String> {
    if sel.sort.is_some()
        || !sel.typed.is_empty()
        || sel
            .filters
            .keys()
            .any(|k| !matches!(k.as_str(), "device" | "vrf" | "function"))
    {
        return Ok(None);
    }
    let (columns, _) = frame::projection(def, sel)?;
    let matches = |name: &str, value: Option<&str>| {
        sel.filters
            .get(name)
            .is_none_or(|vs| value.is_some_and(|v| vs.iter().any(|s| s == v)))
    };
    let mut groups = BTreeMap::new();
    let mut total = 0;
    for f in t.functions() {
        let any: &dyn Any = f.as_ref();
        let Some(lookup) = any.downcast_ref::<RouteLookup>() else {
            continue;
        };
        let device = f.device().map(|d| d.as_str());
        let function = f.id().as_str();
        if !matches("device", device) || !matches("function", Some(function)) {
            continue;
        }
        for (vrf, fib) in &lookup.tables {
            let vrf = vrf.as_str();
            if !fib.is_empty() && matches("vrf", Some(vrf)) {
                total += fib.len();
                groups
                    .entry((key(device), key(Some(vrf))))
                    .or_insert_with(Vec::new)
                    .push(Source {
                        device,
                        vrf,
                        function,
                        fib,
                    });
            }
        }
    }
    let (start, end) = frame::bounds(sel, total)?;
    let mut rows = Vec::with_capacity(end - start);
    let mut skip = start;
    for mut sources in groups.into_values() {
        let left = end - start - rows.len();
        if left == 0 {
            break;
        }
        let count = sources.iter().map(|s| s.fib.len()).sum::<usize>();
        if skip >= count {
            skip -= count;
            continue;
        }
        if let [s] = sources.as_slice() {
            rows.extend(
                s.fib
                    .prefixes()
                    .skip(skip)
                    .take(left)
                    .map(|p| s.row(p, &columns)),
            );
        } else {
            sources.sort_by_cached_key(|s| key(Some(s.function)));
            let mut walks: Vec<_> = sources.iter().map(|s| s.fib.prefixes()).collect();
            let mut next: BTreeSet<_> = walks
                .iter_mut()
                .enumerate()
                .filter_map(|(i, w)| Some((w.next()?, i)))
                .collect();
            for index in 0..count.min(skip + left) {
                let (p, i) = next.pop_first().expect("one prefix per route");
                if index >= skip {
                    rows.push(sources[i].row(p, &columns));
                }
                if let Some(prefix) = walks[i].next() {
                    next.insert((prefix, i));
                }
            }
        }
        skip = 0;
    }
    Ok(Some(frame::Page {
        columns,
        rows,
        total,
        next: (end < total).then(|| format!("o{end}")),
    }))
}

#[test]
fn direct_pages_match_the_frame_across_devices_vrfs_functions_and_cursors() {
    use rsim_core::{FunctionId, SourceSpan};
    use rsim_functions::{Ingress, Meta, RouteKind, VrfSelection};

    let mut builder = rsim_engine::TwinBuilder::new();
    for (device, function) in [("r2", "main"), ("r1", "policy"), ("r1", "main")] {
        let id = format!("{device}/{function}");
        let meta = |name| Meta::new(name, device, &rsim_topologies::generic_router());
        builder.add(Ingress {
            meta: meta(format!("{id}/in")),
            interface: function.into(),
            next: FunctionId::new(format!("{id}/vrf")),
        });
        builder.add(VrfSelection {
            meta: meta(format!("{id}/vrf")),
            by_interface: BTreeMap::new(),
            default_vrf: Some("red".into()),
            next: FunctionId::new(&id),
        });
        let tables = ["red", "blue"]
            .into_iter()
            .map(|vrf| {
                let mut fib = Fib::new();
                for (i, p) in [
                    "2001:db8::/32",
                    "192.0.2.0/25",
                    "::/0",
                    "192.0.2.0/24",
                    "0.0.0.0/0",
                ]
                .iter()
                .enumerate()
                {
                    let spans = vec![SourceSpan::line(
                        format!("{device}/{function}"),
                        i as u32 + 1,
                    )];
                    let route = if i == 0 {
                        Route::unknown(RouteKind::Static, "missing next hop", spans)
                    } else {
                        Route::new(RouteKind::Null, Vec::new(), spans)
                    };
                    fib.insert(p.parse().unwrap(), route);
                }
                (vrf.into(), fib)
            })
            .collect();
        builder.add(RouteLookup {
            meta: meta(id),
            tables,
            fallback: None,
            local: None,
        });
    }
    let mut t = crate::commands::load("leaf-spine").unwrap();
    t.twin = builder.build().unwrap();
    let def = super::def("fib").unwrap();
    let (reference, _) = super::build(&t, def).unwrap();
    for filter in [
        None,
        Some(("device", "r1")),
        Some(("vrf", "blue")),
        Some(("function", "r2/main")),
        Some(("device", "missing")),
    ] {
        let filters = filter
            .into_iter()
            .map(|(k, v)| (k.into(), vec![v.into()]))
            .collect::<BTreeMap<_, _>>();
        for columns in [
            None,
            Some(vec!["prefix".into(), "function".into(), "prefix".into()]),
        ] {
            let mut sel = Selection {
                filters: filters.clone(),
                columns,
                limit: Some(3),
                ..Default::default()
            };
            loop {
                let expected = frame::show(def, &reference, &sel).unwrap();
                for _ in 0..2 {
                    let actual = super::show("leaf-spine", &t, "fib", &sel).unwrap();
                    assert_eq!(actual.total, expected.total);
                    assert_eq!(actual.rows, expected.rows);
                    assert_eq!(actual.columns, expected.columns);
                    assert_eq!(actual.next_cursor, expected.next);
                }
                sel.cursor = expected.next;
                if sel.cursor.is_none() {
                    break;
                }
            }
        }
    }
    assert!(t.tables.frames.iter().all(|v| v.get().is_none()));
    for sel in [
        Selection {
            limit: Some(0),
            ..Default::default()
        },
        Selection {
            cursor: Some("o31".into()),
            ..Default::default()
        },
        Selection {
            columns: Some(vec!["absent".into()]),
            ..Default::default()
        },
    ] {
        assert_eq!(
            page(&t, def, &sel).err(),
            frame::show(def, &reference, &sel).err()
        );
    }
    let sorted = Selection {
        sort: Some(vec!["-prefix".into()]),
        ..Default::default()
    };
    assert_eq!(
        super::show("leaf-spine", &t, "fib", &sorted).unwrap().rows,
        frame::show(def, &reference, &sorted).unwrap().rows
    );
}
