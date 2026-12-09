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
                let head = String::from_utf8_lossy(&out)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                (path, head)
            })
        })
        .collect();
    for c in clients {
        let (path, head) = c.join().unwrap();
        assert!(!head.contains(" 503"), "{path}: {head}");
        if path.starts_with("/v1/twins") {
            assert!(head.starts_with("HTTP/1.1 200"), "{path}: {head}");
        }
    }
    rt.shutdown_background();
}
