use super::*;
use crate::tables;

#[test]
fn filters_order_and_streaming_exports_match_the_frame_without_caching_one() {
    let t = crate::commands::load("leaf-spine").unwrap();
    let def = tables::def("fib").unwrap();
    let (reference, _) = tables::build(&t, def).unwrap();
    for typed in [
        None,
        Some(("prefix.in_prefix", "0.0.0.0/0")),
        Some(("next_hops.contains", "e")),
        Some(("reason.prefix", "missing")),
    ] {
        let typed = typed
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect::<BTreeMap<_, _>>();
        for order in [
            "",
            "prefix",
            "-prefix",
            "next_hops",
            "-provenance",
            "reason",
            "kind",
            "device",
        ] {
            let mut sel = Selection {
                columns: Some(vec![
                    "prefix".into(),
                    "reason".into(),
                    "provenance".into(),
                    "function".into(),
                ]),
                typed: typed.clone(),
                sort: (!order.is_empty()).then(|| vec![order.into(), "-device".into()]),
                ..Default::default()
            };
            let e = frame::export(def, &reference, &sel).unwrap();
            let csv = frame::csv(&reference, &e);
            assert_eq!(tables::export(&t, "fib", "csv", &sel).unwrap().0, csv);
            let parquet = frame::parquet(&reference, &e).unwrap();
            assert!(tables::export(&t, "fib", "parquet", &sel).unwrap().0 == parquet);
            for (kind, len) in [("csv", csv.len()), ("parquet", parquet.len())] {
                assert!(tables::export_bounded(&t, "fib", kind, &sel, len).is_ok());
                assert!(tables::export_bounded(&t, "fib", kind, &sel, len - 1).is_err());
            }
            sel.limit = Some(3);
            loop {
                let expected = frame::show(def, &reference, &sel).unwrap();
                let actual = page(&t, def, &sel).unwrap();
                assert_eq!(actual.rows, expected.rows, "{order}");
                assert_eq!(actual.columns, expected.columns);
                assert_eq!(actual.total, expected.total);
                assert_eq!(actual.next, expected.next);
                sel.cursor = expected.next;
                if sel.cursor.is_none() {
                    break;
                }
            }
        }
    }
    assert!(t.tables.frames.iter().all(|v| v.get().is_none()));
}

#[test]
fn route_counts_on_either_side_of_page_boundaries() {
    use rsim_core::FunctionId;
    use rsim_functions::{Meta, RouteKind};
    let mut t = crate::commands::load("leaf-spine").unwrap();
    let def = tables::def("fib").unwrap();
    let mut previous: Option<Arc<Inventory>> = None;
    for n in [0usize, 99, 100, 101, 9999, 10000, 10001, 63700] {
        let mut builder = rsim_engine::TwinBuilder::new();
        let mut fib = Fib::new();
        for i in 0..n as u32 {
            let p = if i % 3 == 0 {
                Prefix::host(std::net::Ipv6Addr::from(i as u128).into())
            } else {
                Prefix::host(std::net::Ipv4Addr::from(i).into())
            };
            fib.insert(p, Route::new(RouteKind::Null, Vec::new(), vec![]));
        }
        let meta = |id: &str| Meta::new(id, "r1", &rsim_topologies::generic_router());
        builder.add(rsim_functions::Ingress {
            meta: meta("in"),
            interface: "port".into(),
            next: FunctionId::new("vrf"),
        });
        builder.add(rsim_functions::VrfSelection {
            meta: meta("vrf"),
            by_interface: BTreeMap::new(),
            default_vrf: Some("red".into()),
            next: FunctionId::new("route"),
        });
        builder.add(RouteLookup {
            meta: meta("route"),
            tables: BTreeMap::from([("red".into(), fib)]),
            fallback: None,
            local: None,
        });
        t.twin = builder.build().unwrap();
        if let Some(retired) = previous.take() {
            assert!(
                retired.owner.upgrade().is_none(),
                "inventory retained an obsolete revision"
            );
        }
        let inventory = t.tables.fib.get(&t);
        assert_eq!(inventory.count, n);
        let (reference, _) = tables::build(&t, def).unwrap();
        let mut sel = Selection {
            columns: Some(vec!["prefix".into()]),
            limit: Some(10_000),
            ..Default::default()
        };
        let mut listed = 0;
        loop {
            let actual = page(&t, def, &sel).unwrap();
            let expected = frame::show(def, &reference, &sel).unwrap();
            assert!(Arc::ptr_eq(&inventory, &t.tables.fib.get(&t)));
            assert_eq!(actual.total, n);
            assert_eq!(actual.rows, expected.rows);
            assert_eq!(actual.next, expected.next);
            listed += actual.rows.len();
            sel.cursor = actual.next;
            if sel.cursor.is_none() {
                break;
            }
            assert_eq!(sel.cursor, Some(format!("o{listed}")));
        }
        assert_eq!(listed, n);
        previous = Some(inventory);
        for offset in [0, n / 2, n.saturating_sub(100)] {
            let sel = Selection {
                columns: Some(vec!["prefix".into()]),
                sort: Some(vec!["-prefix".into()]),
                limit: Some(100),
                cursor: Some(format!("o{offset}")),
                ..Default::default()
            };
            let expected = frame::show(def, &reference, &sel).unwrap();
            let actual = page(&t, def, &sel).unwrap();
            assert_eq!(actual.total, n);
            assert_eq!(actual.rows, expected.rows);
            assert_eq!(actual.next, expected.next);
        }
    }
}
