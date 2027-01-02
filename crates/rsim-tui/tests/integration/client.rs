//! The client against `rsim-api` with no inventory on a loopback port: a
//! request of each route of the table view and of the search, and the table
//! view of each table of `GET /v1/tables` on the fixture `leaf-spine`.

#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use crate::common::*;
use rsim_api::handler::State;
use rsim_contract::table::{SearchOut, SummarizeOut, TableOut, UniqueOut};
use rsim_tui::catalog::{Catalog, TwinList};
use rsim_tui::client::{Api, ApiError, Http};
use rsim_tui::env::ClientEnv;
use serde_json::Value;

#[test]
fn the_client_reads_each_route_of_the_table_view_over_http() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    rt.spawn(rsim_api::server::serve(
        listener,
        Arc::new(State::new(settings(addr))),
    ));
    let env = ClientEnv {
        url: format!("http://{addr}"),
        token: None,
        ca_file: None,
    };
    let api = Api::new(Arc::new(Http::new(&env).unwrap()));
    let base = format!("/v1/twins/{TWIN}");
    let q = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };

    let twins: TwinList = api.json("/v1/twins", &[]).unwrap();
    assert!(twins.entry(TWIN).is_some());
    let twin: Value = api.json(&base, &[]).unwrap();
    assert!(twin.is_object());
    let catalog: Catalog = api.json("/v1/tables", &[]).unwrap();
    for t in &catalog.tables {
        let out: TableOut = api
            .json(&format!("{base}/tables/{}/rows", t.name), &[])
            .unwrap();
        let names: Vec<&str> = t.columns.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(out.columns, names, "{}", t.name);
    }
    let fib = format!("{base}/tables/fib");
    let s: SummarizeOut = api.json(&format!("{fib}/summary"), &[]).unwrap();
    assert!(s.total > 0);
    let u: UniqueOut = api
        .json(&format!("{fib}/unique"), &q(&[("columns", "device")]))
        .unwrap();
    assert_eq!(u.columns, ["device", "count"]);
    let top: TableOut = api
        .json(
            &format!("{fib}/top"),
            &q(&[("column", "prefix"), ("count", "2")]),
        )
        .unwrap();
    let routes = |table: &TableOut| {
        assert_eq!(&table.columns[..3], ["device", "vrf", "prefix"]);
        table
            .rows
            .iter()
            .map(|r| serde_json::json!(&r[..3]))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        routes(&top),
        [
            serde_json::json!(["leaf1", "default", "192.0.2.4/32"]),
            serde_json::json!(["leaf2", "default", "192.0.2.4/32"]),
        ]
    );
    let rows: TableOut = api
        .json(
            &format!("{fib}/rows"),
            &q(&[("device", "leaf1"), ("limit", "2")]),
        )
        .unwrap();
    assert_eq!(
        routes(&rows),
        [
            serde_json::json!(["leaf1", "default", "192.0.2.1/32"]),
            serde_json::json!(["leaf1", "default", "192.0.2.2/32"]),
        ]
    );
    let lpm: TableOut = api
        .json(&format!("{fib}/lpm"), &q(&[("address", "10.1.0.10")]))
        .unwrap();
    assert_eq!(
        routes(&lpm),
        ["leaf1", "leaf2", "leaf3", "leaf4"].map(|d| serde_json::json!([
            d,
            "tenant",
            "10.1.0.0/24"
        ]))
    );
    assert_eq!(lpm.rows[0][3], "connected");
    assert_eq!(lpm.rows[0][5], serde_json::json!(["eth9"]));
    let found: SearchOut = api
        .json(&format!("{base}/search"), &q(&[("q", "leaf1")]))
        .unwrap();
    assert_eq!(found.groups[0].table, "devices");
    let to = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rsim-tui-export-{}.csv", std::process::id()));
    let _ = std::fs::remove_file(&to);
    let n = api
        .download(&format!("{fib}/export"), &q(&[("format", "csv")]), &to)
        .unwrap();
    let csv = std::fs::read_to_string(&to).unwrap();
    assert_eq!(n, csv.len() as u64);
    assert!(csv.starts_with("device,"), "{csv}");
    let again = api.download(&format!("{fib}/export"), &q(&[("format", "csv")]), &to);
    assert!(matches!(again, Err(ApiError::Failed(e)) if e.contains("exists")));
    assert_eq!(std::fs::read(&to).unwrap(), csv.as_bytes());
    std::fs::remove_file(&to).unwrap();
    // Successful headers followed by an interrupted response must leave no partial file.
    struct Interrupted;
    impl std::io::Read for Interrupted {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("stream ended early"))
        }
    }
    impl rsim_tui::client::Transport for Interrupted {
        fn get(&self, _: &str, _: &[(String, String)]) -> Result<rsim_tui::client::Reply, String> {
            use std::io::Read;
            Ok(rsim_tui::client::Reply {
                status: 200,
                content_type: Some("text/csv".into()),
                retry_after: None,
                body: Box::new(b"device,vrf\n".as_slice().chain(Interrupted)),
            })
        }
    }
    let failure = Api::new(Arc::new(Interrupted)).download(
        &format!("{fib}/export"),
        &q(&[("format", "csv")]),
        &to,
    );
    assert!(
        matches!(failure,Err(ApiError::Failed(ref e)) if e.contains("stream ended early")),
        "{failure:?}"
    );
    assert!(!to.exists());
    let missing = api.json::<Value>(&format!("{base}/tables/nope/rows"), &[]);
    assert!(
        matches!(&missing, Err(ApiError::Problem { status: 404, .. })),
        "{missing:?}"
    );
    let column = rows.columns.iter().position(|c| c == "provenance").unwrap();
    let span = rows.rows[0][column][0].as_str().unwrap();
    assert_eq!(span, "leaf1.conf:12-12");
    let (file, lines) = rsim_tui::app::span_range(span).unwrap();
    let r = api.json::<Value>(
        &format!("{base}/sources"),
        &q(&[("file", file.as_str()), ("lines", lines.as_str())]),
    );
    assert!(
        matches!(&r,Err(ApiError::Problem{status:404,code,..}) if code=="no_source_text"),
        "{r:?}"
    );

    let mut a = app(false);
    let jobs = a.start();
    run(&mut a, &api, jobs);
    for t in &catalog.tables {
        let jobs = a.command(&format!("{} show", t.name));
        run(&mut a, &api, jobs);
        assert_eq!(a.error, None, "{}", t.name);
        let g = a.view.as_ref().unwrap().grid.as_ref().unwrap();
        assert_eq!(g.columns.len(), t.columns.len(), "{}", t.name);
        let text = rows_text(&mut a);
        assert!(text.contains(&format!(" {} ", t.name)), "{}", t.name);
    }
    rt.shutdown_background();
}

fn rows_text(a: &mut rsim_tui::app::App) -> String {
    rows(&draw(a, 120, 20)).join("\n")
}
