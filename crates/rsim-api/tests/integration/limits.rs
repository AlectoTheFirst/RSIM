//! The permit pools of a real server on a loopback port.

use std::io::{Read, Write};
use std::sync::{Arc, Barrier};

use rsim_api::handler::{Settings, State};
use rsim_api::server::MAX_PARALLEL;

/// The paths of one page of the UI: the files, the sign-in check, the twin
/// list, the table rows and the topology.
const PAGE: [&str; 6] = [
    "/",
    "/assets/app.js",
    "/v1/auth/me",
    "/v1/twins",
    "/v1/twins/builtin.mini-enterprise/tables/devices/rows",
    "/v1/twins/builtin.mini-enterprise/topology",
];

#[test]
#[allow(clippy::disallowed_types)]
fn parallel_requests_above_the_query_limit_get_no_503() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let s = Arc::new(State::new(Settings {
        listen: addr,
        store: None,
        allow_origins: Vec::new(),
        max_body: 1024,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    }));
    rt.spawn(rsim_api::server::serve(listener, s));
    let n = 4 * MAX_PARALLEL;
    let start = Arc::new(Barrier::new(n));
    let clients: Vec<_> = (0..n)
        .map(|i| {
            let start = Arc::clone(&start);
            let path = PAGE[i % PAGE.len()];
            std::thread::spawn(move || {
                let mut c = std::net::TcpStream::connect(addr).unwrap();
                c.set_read_timeout(Some(std::time::Duration::from_secs(120)))
                    .unwrap();
                start.wait();
                write!(
                    c,
                    "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
                let mut out = Vec::new();
                c.read_to_end(&mut out).unwrap();
                (path, out)
            })
        })
        .collect();
    for c in clients {
        let (path, bytes) = c.join().unwrap();
        let sep = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("complete response headers");
        let head = std::str::from_utf8(&bytes[..sep]).unwrap();
        let body = &bytes[sep + 4..];
        let mut line = head.lines().next().unwrap().split_whitespace();
        assert_eq!(line.next(), Some("HTTP/1.1"), "{path}");
        let status = line.next().unwrap();
        assert_ne!(status, "503", "{path}");
        let length = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .unwrap()
            .1;
        assert_eq!(
            length.trim().parse::<usize>().unwrap(),
            body.len(),
            "{path}"
        );
        let missing_app = path == "/assets/app.js" && !rsim_api::ui::built();
        assert_eq!(
            status,
            if path == "/v1/auth/me" || missing_app {
                "404"
            } else {
                "200"
            },
            "{path}: {head}"
        );
        if path == "/" || (path == "/assets/app.js" && !missing_app) {
            assert!(!body.is_empty());
            assert_eq!(body, rsim_api::ui::get(path).unwrap().body, "{path}");
            continue;
        }
        let v: serde_json::Value = serde_json::from_slice(body).unwrap();
        match path {
            "/assets/app.js" => assert_eq!(v["code"], "not_found"),
            "/v1/auth/me" => assert_eq!(v["code"], "no_inventory"),
            "/v1/twins" => {
                assert_eq!(v["kind"], "twins");
                assert!(
                    v["twins"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|t| t["id"] == "builtin.mini-enterprise")
                );
            }
            "/v1/twins/builtin.mini-enterprise/tables/devices/rows" => {
                assert_eq!(v["kind"], "table_rows");
                assert_eq!(v["twin"]["id"], "builtin.mini-enterprise");
                assert_eq!(v["table"], "devices");
                assert!(!v["rows"].as_array().unwrap().is_empty());
            }
            "/v1/twins/builtin.mini-enterprise/topology" => {
                assert_eq!(v["kind"], "topology");
                assert_eq!(v["twin"]["id"], "builtin.mini-enterprise");
                assert!(!v["nodes"].as_array().unwrap().is_empty());
            }
            _ => panic!("unverified route {path}"),
        }
    }
    rt.shutdown_background();
}
