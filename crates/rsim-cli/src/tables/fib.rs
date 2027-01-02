//! Natural FIB pages visit only the selected tables. Each trie yields
//! prefixes in key order. Lookups sharing a device and VRF interleave by
//! prefix, with function as the final key.
use std::any::Any;
use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, Weak};

use rsim_contract::table::{Selection, TableDef};
use rsim_core::{FunctionId, Prefix, VrfId};
use rsim_engine::Functions;
use rsim_functions::{Fib, Route, RouteLookup};
use serde_json::{Value, json};

use super::{Loaded, frame, key_text, spans};

/// A query follows exactly one converged graph per assignment. Keep
/// mutually exclusive installations separate here too, even if they
/// have the same route key. A row present in every graph is unconditional.
pub(super) fn conditional(t: &Loaded, b: &mut super::FrameBuilder) {
    use super::Cell;
    let mut tables = BTreeMap::new();
    let graphs = std::iter::once(&t.twin).chain(t.alternatives());
    for graph in graphs {
        let assignment = graph.link_assignment().expect("assigned membership");
        for f in graph.functions() {
            let any: &dyn Any = f.as_ref();
            let Some(lookup) = any.downcast_ref::<RouteLookup>() else {
                continue;
            };
            for (vrf, fib) in &lookup.tables {
                let key = (f.device(), vrf, f.id());
                tables
                    .entry(key)
                    .or_insert_with(Vec::new)
                    .push((assignment, fib));
            }
        }
    }
    for ((device, vrf, id), sources) in tables {
        let prefixes = sources
            .iter()
            .flat_map(|(_, fib)| fib.prefixes())
            .collect::<BTreeSet<_>>();
        for prefix in prefixes {
            rsim_core::work::tick();
            let mut rows = BTreeMap::new();
            for &(assignment, fib) in &sources {
                if let Some(route) = fib.get(&prefix) {
                    rows.entry(route).or_insert_with(Vec::new).push(assignment);
                }
            }
            for (route, owners) in rows {
                let mut evidence = route.spans.clone();
                let mut reasons = Vec::new();
                if owners.len() != 1 + t.alternatives().len() {
                    let mut cases = BTreeSet::new();
                    for state in owners {
                        cases.insert(state.description());
                        for span in &state.spans {
                            if !evidence.contains(span) {
                                evidence.push(span.clone());
                            }
                        }
                    }
                    reasons.push(format!(
                        "installed when {}",
                        cases.into_iter().collect::<Vec<_>>().join(" or ")
                    ));
                }
                if let Some(detail) = route.selection().or_else(|| route.unknown_reason()) {
                    reasons.push(detail.to_string());
                }
                let detail = reasons.join(". ");
                b.push(&[
                    device.map_or(Cell::Null, |d| Cell::Text(d.as_str())),
                    Cell::Text(vrf.as_str()),
                    Cell::Text(&prefix.to_string()),
                    Cell::Text(if route.unknown_reason().is_some() {
                        "unknown"
                    } else {
                        route.kind.name()
                    }),
                    Cell::Text(id.as_str()),
                    Cell::List(&hops(&route)),
                    Cell::List(&super::spans(&evidence)),
                    if detail.is_empty() {
                        Cell::Null
                    } else {
                        Cell::Text(&detail)
                    },
                ]);
            }
        }
    }
}

pub(super) fn hops(route: &Route) -> Vec<String> {
    route
        .next_hops()
        .iter()
        .map(|h| match h.gateway {
            Some(g) => format!("{g}@{}", h.interface),
            None => h.interface.to_string(),
        })
        .chain(route.has_discard().then(|| "discard".to_string()))
        .chain(route.withdrawal().map(|w| w.description()))
        .collect()
}

// Keep literal spellings as tie breakers, including the text "null".
fn key(value: Option<&str>) -> (Cow<'_, str>, Option<&str>) {
    let raw = value.unwrap_or("null");
    (key_text(raw).map_or(Cow::Borrowed(raw), Cow::Owned), value)
}

/// A natural page only needs the device/VRF groups intersecting its
/// range. Do not retain route tables or model pins in the inventory.
struct Group {
    first: usize,
    past: usize,
    lookups: Vec<(FunctionId, VrfId)>,
}

struct Inventory {
    owner: Weak<Functions>,
    groups: Vec<Group>,
    count: usize,
}

#[derive(Default)]
pub(super) struct InventoryCache(Mutex<Option<Arc<Inventory>>>);

impl InventoryCache {
    fn get(&self, t: &Loaded) -> Arc<Inventory> {
        let functions = t.shared_functions();
        let owner = Arc::downgrade(&functions);
        let mut slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(index) = &*slot
            && index.owner.ptr_eq(&owner)
        {
            return index.clone();
        }
        let mut tables = BTreeMap::new();
        for f in functions.values() {
            let any: &dyn Any = f.as_ref();
            let Some(lookup) = any.downcast_ref::<RouteLookup>() else {
                continue;
            };
            let device = f.device().map(|d| d.as_str());
            for (vrf, fib) in &lookup.tables {
                if !fib.is_empty() {
                    tables
                        .entry((key(device), key(Some(vrf.as_str()))))
                        .or_insert_with(Vec::new)
                        .push((f.id().as_str(), f.id(), vrf, fib.len()));
                }
            }
        }
        let mut count = 0;
        let mut groups = Vec::with_capacity(tables.len());
        for mut sources in tables.into_values() {
            sources.sort_by_cached_key(|&(function, _, _, _)| key(Some(function)));
            let first = count;
            let lookups = sources
                .into_iter()
                .map(|(_, function, vrf, n)| {
                    count += n;
                    (function.clone(), vrf.clone())
                })
                .collect();
            groups.push(Group {
                first,
                past: count,
                lookups,
            });
        }
        let index = Arc::new(Inventory {
            owner,
            groups,
            count,
        });
        *slot = Some(index.clone());
        index
    }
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
            .map(|c| self.value(prefix, c, || &route))
            .collect()
    }

    fn value<'a>(&self, prefix: Prefix, column: &str, route: impl Fn() -> &'a Route) -> Value {
        match column {
            "device" => json!(self.device),
            "vrf" => json!(self.vrf),
            "function" => json!(self.function),
            "prefix" => json!(prefix.to_string()),
            "kind" => json!(if route().unknown_reason().is_some() {
                "unknown"
            } else {
                route().kind.name()
            }),
            "next_hops" => json!(hops(route())),
            "provenance" => {
                let route = route();
                let mut sources = spans(&route.spans);
                if let Some(loss) = route.withdrawal() {
                    for (_, replacement) in loss.replacements() {
                        sources.extend(spans(&replacement.spans));
                    }
                }
                json!(sources)
            }
            "reason" => {
                let route = route();
                json!(if route.may_withdraw() {
                    route.selection()
                } else {
                    route.unknown_reason()
                })
            }
            _ => unreachable!("validated FIB projection"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Handle {
    ordinal: usize,
    source: usize,
    prefix: Prefix,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Ascending(Option<String>),
    Descending(std::cmp::Reverse<Option<String>>),
}

struct Scan<'a> {
    sources: Vec<Source<'a>>,
    first: usize,
    groups: Vec<std::ops::Range<usize>>,
    count: usize,
    filters: Vec<(&'a str, Vec<frame::Cond<'a>>)>,
    order: Vec<(&'a str, bool)>,
}

impl<'a> Scan<'a> {
    fn new(
        t: &'a Loaded,
        def: &'a TableDef,
        sel: &'a Selection,
        page: bool,
    ) -> Result<Self, String> {
        let criteria = frame::criteria(def, sel)?;
        let mut filters = Vec::new();
        let mut scope = Vec::new();
        for (i, c) in criteria.conds {
            let k = def.columns[i].name;
            if matches!(k, "device" | "vrf" | "function") {
                scope.push((k, c))
            } else {
                filters.push((k, c))
            }
        }
        let order: Vec<_> = criteria
            .sort
            .into_iter()
            .map(|(i, d)| (def.columns[i].name, d))
            .collect();
        let index = t.tables.fib.get(t);
        let direct = page && filters.is_empty() && order.is_empty() && scope.is_empty();
        let selected = if direct {
            let (start, end) = frame::bounds(sel, index.count)?;
            let first = index.groups.partition_point(|g| g.past <= start);
            let past = index.groups.partition_point(|g| g.first < end);
            &index.groups[first..past]
        } else {
            &index.groups[..]
        };
        let first = selected.first().map_or(0, |g| g.first);
        let mut count = 0;
        let mut groups = Vec::with_capacity(selected.len());
        let mut sources = Vec::new();
        for group in selected {
            let start = sources.len();
            for (id, vrf) in &group.lookups {
                let f = t.function(id).expect("function in this twin");
                let any: &dyn Any = f.as_ref();
                let lookup = any
                    .downcast_ref::<RouteLookup>()
                    .expect("indexed route lookup");
                let (vrf, fib) = lookup.tables.get_key_value(vrf).expect("indexed VRF");
                let vrf = vrf.as_str();
                let device = f.device().map(|d| d.as_str());
                let function = f.id().as_str();
                if !scope.iter().all(|(name, cs)| {
                    let val = match *name {
                        "device" => device,
                        "function" => Some(function),
                        _ => Some(vrf),
                    };
                    val.is_some_and(|s| cs.iter().all(|c| c.holds(s, None)))
                }) {
                    continue;
                }
                count += fib.len();
                sources.push(Source {
                    device,
                    vrf,
                    function,
                    fib,
                });
            }
            if start != sources.len() {
                groups.push(start..sources.len());
            }
        }
        if direct {
            count = index.count;
        }
        Ok(Self {
            sources,
            first,
            groups,
            count,
            filters,
            order,
        })
    }

    fn walk(
        &self,
        mut skip: usize,
        mut take: usize,
        mut f: impl FnMut(Handle) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut ordinal = skip;
        skip -= self.first;
        for range in &self.groups {
            if take == 0 {
                break;
            }
            let tables = &self.sources[range.clone()];
            let count = tables.iter().map(|s| s.fib.len()).sum::<usize>();
            if skip >= count {
                skip -= count;
                continue;
            }
            let n = take.min(count - skip);
            if let [s] = tables {
                for prefix in s.fib.prefixes().skip(skip).take(n) {
                    f(Handle {
                        ordinal,
                        source: range.start,
                        prefix,
                    })?;
                    ordinal += 1;
                }
            } else {
                let mut walks: Vec<_> = tables.iter().map(|s| s.fib.prefixes()).collect();
                let mut next: BTreeSet<_> = walks
                    .iter_mut()
                    .enumerate()
                    .filter_map(|(i, w)| Some((w.next()?, i)))
                    .collect();
                for index in 0..skip + n {
                    let (prefix, i) = next.pop_first().expect("one prefix per route");
                    if index >= skip {
                        f(Handle {
                            ordinal,
                            source: range.start + i,
                            prefix,
                        })?;
                        ordinal += 1;
                    }
                    if let Some(p) = walks[i].next() {
                        next.insert((p, i));
                    }
                }
            }
            take -= n;
            skip = 0;
        }
        Ok(())
    }

    fn matches(&self, h: Handle) -> bool {
        if self.filters.is_empty() {
            return true;
        }
        let s = &self.sources[h.source];
        let route = LazyCell::new(|| s.fib.get(&h.prefix).expect("prefix of this table"));
        self.filters.iter().all(|(name, conds)| {
            let value = s.value(h.prefix, name, || &route);
            conds.iter().all(|c| match &value {
                Value::String(t) => c.holds(t, None),
                Value::Array(v) => v
                    .iter()
                    .any(|t| t.as_str().is_some_and(|s| c.holds(s, None))),
                _ => false,
            })
        })
    }

    fn ranks(&self, h: Handle) -> Vec<Rank> {
        let s = &self.sources[h.source];
        let route = LazyCell::new(|| s.fib.get(&h.prefix).expect("prefix of this table"));
        self.order
            .iter()
            .map(|(name, desc)| {
                let text = match s.value(h.prefix, name, || &route) {
                    Value::Null => None,
                    Value::String(t) => Some(t),
                    value => Some(value.to_string()),
                };
                if *desc {
                    Rank::Descending(std::cmp::Reverse(text))
                } else {
                    Rank::Ascending(text)
                }
            })
            .collect()
    }

    // Deep offsets and sorted exports keep only coordinates. Never grow
    // the heap of owned sort values in proportion to an arbitrary cursor.
    fn ordered(
        &self,
        start: usize,
        end: usize,
        mut visit: impl FnMut(Handle) -> Result<(), String>,
    ) -> Result<usize, String> {
        let mut total = 0;
        if self.order.is_empty() {
            if self.filters.is_empty() {
                self.walk(start, end - start, visit)?;
                return Ok(self.count);
            }
            self.walk(0, self.count, |h| {
                if self.matches(h) {
                    if (start..end).contains(&total) {
                        visit(h)?
                    }
                    total += 1;
                }
                Ok(())
            })?;
        } else if end <= frame::MAX_ROWS {
            let mut best = std::collections::BinaryHeap::new();
            self.walk(0, self.count, |h| {
                if self.matches(h) {
                    total += 1;
                    let pair = (self.ranks(h), h);
                    if best.len() < end {
                        best.push(pair)
                    } else if let Some(mut worst) = best.peek_mut()
                        && pair < *worst
                    {
                        *worst = pair
                    }
                }
                Ok(())
            })?;
            for (_, h) in best.into_sorted_vec().into_iter().skip(start) {
                visit(h)?
            }
        } else {
            let mut handles = Vec::new();
            self.walk(0, self.count, |h| {
                if self.matches(h) {
                    handles.push(h)
                }
                Ok(())
            })?;
            total = handles.len();
            let cmp = |x: &Handle, y: &Handle| {
                self.ranks(*x)
                    .cmp(&self.ranks(*y))
                    .then(x.ordinal.cmp(&y.ordinal))
            };
            let (lo, hi) = (start.min(total), end.min(total));
            if hi < total {
                handles.select_nth_unstable_by(hi, cmp);
            }
            if lo > 0 && lo < hi {
                handles[..hi].select_nth_unstable_by(lo, cmp);
            }
            handles[lo..hi].sort_unstable_by(cmp);
            for &h in &handles[lo..hi] {
                visit(h)?
            }
        }
        Ok(total)
    }

    fn row(&self, h: Handle, columns: &[String]) -> Vec<Value> {
        self.sources[h.source].row(h.prefix, columns)
    }
}

pub(super) fn page(t: &Loaded, def: &TableDef, sel: &Selection) -> Result<frame::Page, String> {
    let scan = Scan::new(t, def, sel, true)?;
    let (columns, _) = frame::projection(def, sel)?;
    let (start, end) = frame::bounds(sel, scan.count)?;
    let mut rows = Vec::with_capacity(end - start);
    let total = scan.ordered(start, end, |h| {
        rows.push(scan.row(h, &columns));
        Ok(())
    })?;
    let (_, end) = frame::bounds(sel, total)?;
    Ok(frame::Page {
        columns,
        rows,
        total,
        next: (end < total).then(|| format!("o{end}")),
    })
}

mod export;
pub(super) use export::write;
#[cfg(test)]
mod tests;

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
                    if vrf == "red" {
                        "2001:db8:1::/48"
                    } else {
                        "2001:db8:2::/48"
                    },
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
    let inventory = t.tables.fib.get(&t);
    assert_eq!(inventory.groups.len(), 4);
    assert_eq!(inventory.count, 30);
    // The ninth offset is the last blue route before the red default.
    for (offset, vrf, prefix) in [
        (9, "blue", "2001:db8:2::/48"),
        (19, "red", "2001:db8:1::/48"),
    ] {
        let mut selection = Selection {
            columns: Some(
                ["device", "vrf", "prefix", "function", "kind"]
                    .map(String::from)
                    .into(),
            ),
            cursor: Some(format!("o{offset}")),
            limit: Some(1),
            ..Default::default()
        };
        let row = page(&t, def, &selection).unwrap();
        assert_eq!(
            json!(row.rows),
            json!([["r1", vrf, prefix, "r1/policy", "unknown"]])
        );
        assert_eq!(row.next, Some(format!("o{}", offset + 1)));
        selection.cursor = row.next;
        let next = page(&t, def, &selection).unwrap();
        let (device, vrf, function) = if offset == 9 {
            ("r1", "red", "r1/main")
        } else {
            ("r2", "blue", "r2/main")
        };
        assert_eq!(
            json!(next.rows),
            json!([[device, vrf, "0.0.0.0/0", function, "null"]])
        );
    }
    for (offset, expected) in [(0, 2), (9, 4), (19, 3), (20, 1), (29, 1), (30, 0)] {
        let selection = Selection {
            cursor: Some(format!("o{offset}")),
            limit: Some(2),
            ..Default::default()
        };
        let scan = Scan::new(&t, def, &selection, true).unwrap();
        assert_eq!(scan.sources.len(), expected, "offset {offset}");
        assert_eq!(
            page(&t, def, &selection).unwrap().rows,
            frame::show(def, &reference, &selection).unwrap().rows
        );
        assert!(Arc::ptr_eq(&inventory, &t.tables.fib.get(&t)));
    }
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

#[test]
fn conditional_fib_pages_keep_the_route_exclusive_to_each_assignment() {
    use rsim_core::SourceSpan;
    use rsim_engine::{LinkAssignment, TwinBuilder};
    use rsim_functions::{Ingress, Meta, RouteKind, VrfSelection};
    let graph = |active| {
        let mut b = TwinBuilder::new();
        let meta = |name| Meta::new(name, "r1", &rsim_topologies::generic_router());
        b.add(Ingress {
            meta: meta("r1/in"),
            interface: "eth0".into(),
            next: "r1/vrf".into(),
        });
        b.add(VrfSelection {
            meta: meta("r1/vrf"),
            by_interface: BTreeMap::new(),
            default_vrf: Some("red".into()),
            next: "r1/route".into(),
        });
        let mut table = Fib::new();
        for p in [
            "192.0.2.0/24",
            if active { "10.0.0.0/8" } else { "10.0.0.0/16" },
        ] {
            table.insert(
                p.parse().unwrap(),
                Route::new(
                    RouteKind::Null,
                    Vec::new(),
                    vec![SourceSpan::line("r1/routes", 2)],
                ),
            );
        }
        b.add(RouteLookup {
            meta: meta("r1/route"),
            tables: BTreeMap::from([("red".into(), table)]),
            fallback: None,
            local: None,
        });
        b
    };
    let choice = |active| LinkAssignment {
        links: vec![("r1".into(), "Po1".into(), active)],
        spans: vec![SourceSpan::line("r1/member", 4)],
        reason: "unread role".into(),
    };
    let mut b = graph(true);
    b.select_links(choice(true), vec![(choice(false), graph(false))]);
    let mut t = crate::commands::load("leaf-spine").unwrap();
    t.twin = b.build().unwrap();
    let sel = Selection {
        columns: Some(vec!["prefix".into(), "reason".into(), "provenance".into()]),
        ..Default::default()
    };
    let page = super::show("conditional", &t, "fib", &sel).unwrap();
    assert_eq!(page.rows.len(), 3);
    for (p, role) in [("10.0.0.0/8", "up"), ("10.0.0.0/16", "down")] {
        let row = page.rows.iter().find(|r| r[0] == p).unwrap();
        assert_eq!(row[1], format!("installed when r1:Po1 {role}"));
        assert_eq!(row[2], json!(["r1/routes:2-2", "r1/member:4-4"]));
    }
    assert!(
        page.rows
            .iter()
            .any(|r| r[0] == "192.0.2.0/24" && r[1].is_null())
    );
    let (csv, _) = super::export(&t, "fib", "csv", &sel).unwrap();
    let csv = String::from_utf8(csv).unwrap();
    for state in ["down", "up"] {
        assert_eq!(
            csv.matches(&format!("installed when r1:Po1 {state}"))
                .count(),
            1
        );
    }
}
