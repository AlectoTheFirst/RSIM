//! A real server whose inventory database gives no answer or refuses each
//! connection, behind a TCP relay in the test. The tests need
//! `RSIM_TEST_DATABASE_URL`; with it unset they print that they are skipped
//! and pass.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_api::inventory::{InventoryHandle, connection_limits, statement_limit};
use rsim_api::server::{MAX_PARALLEL, Timing};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// The time limit of each call of the inventory database.
const DB_LIMIT: Duration = Duration::from_millis(500);

/// The longest time of the requests of the outage: 2 rounds of
/// `MAX_PARALLEL` requests with `DB_LIMIT` each, and a reserve.
const OUTAGE: Duration = Duration::from_secs(4);

const SEARCH: &str = "/v1/twins/builtin.leaf-spine/search?q=leaf1";

/// The state of the database behind the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// The relay passes the bytes of each connection.
    Up,
    /// The relay accepts each connection and passes no byte. A change of
    /// the mode closes the connection.
    Hung,
    /// The relay closes each connection.
    Down,
}

async fn relay_one(
    mut client: TcpStream,
    upstream: (String, u16),
    mut mode: watch::Receiver<Mode>,
) {
    let now = *mode.borrow_and_update();
    if now == Mode::Up {
        let Ok(mut server) = TcpStream::connect((upstream.0.as_str(), upstream.1)).await else {
            return;
        };
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut client, &mut server) => return,
            _ = mode.changed() => {}
        }
        if *mode.borrow_and_update() != Mode::Hung {
            return;
        }
        let _ = mode.changed().await;
    } else if now == Mode::Hung {
        let _ = mode.changed().await;
    }
}

async fn relay(listener: TcpListener, upstream: (String, u16), mode: watch::Receiver<Mode>) {
    while let Ok((client, _)) = listener.accept().await {
        tokio::spawn(relay_one(client, upstream.clone(), mode.clone()));
    }
}

fn request(addr: SocketAddr, method: &str, path: &str) -> Request {
    let mut headers = BTreeMap::from([("host".to_string(), addr.to_string())]);
    if method != "GET" {
        headers.insert("origin".into(), format!("http://{addr}"));
        headers.insert("content-type".into(), "application/json".into());
    }
    Request {
        method: method.into(),
        path: path.into(),
        query: Vec::new(),
        headers,
        body: Vec::new(),
        peer: Some([127, 0, 0, 1].into()),
    }
}

fn json_of(r: &Response) -> Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|e| panic!("{e}: {:?}", String::from_utf8_lossy(&r.body)))
}

/// Makes the first admin and gives an API token of that user for the
/// search route.
fn token(s: &State, addr: SocketAddr) -> String {
    let mut setup = request(addr, "POST", "/v1/auth/setup");
    setup.body = json!({"name": "admin", "password": "a long test password"})
        .to_string()
        .into_bytes();
    let r = handle(s, &setup);
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    let session = r
        .header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut new = request(addr, "POST", "/v1/auth/tokens");
    new.headers.insert("cookie".into(), session);
    new.body = json!({"name": "t", "scopes": [rsim_inventory::SCOPE_TWIN_TABLES]})
        .to_string()
        .into_bytes();
    let r = handle(s, &new);
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    json_of(&r)["token"].as_str().unwrap().to_string()
}

/// Sends `GET SEARCH` with the token and gives the status and the whole
/// response text.
fn search(addr: SocketAddr, token: &str) -> (u16, String) {
    let mut c = std::net::TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    write!(
        c,
        "GET {SEARCH} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, text)
}

fn check_search(text: &str) {
    let v: Value = serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(v["kind"], "search");
    assert_eq!(v["twin"]["id"], "builtin.leaf-spine");
    assert_eq!(v["q"], "leaf1");
    let devices = v["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["table"] == "devices")
        .unwrap();
    assert_eq!(devices["total"], 1);
    assert_eq!(devices["rows"].as_array().unwrap().len(), 1);
    assert_eq!(devices["rows"][0][0], "leaf1");
}

/// Serves the API on a database behind the relay, holds the database in
/// the mode `outage` while `MAX_PARALLEL + 8` query requests run, and then
/// sets the database up again.
fn a_new_request_is_served_after(name: &str, outage: Mode) {
    let Ok(url) = std::env::var(rsim_inventory::TEST_URL_VAR) else {
        eprintln!("skipped {name}: RSIM_TEST_DATABASE_URL is not set");
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    // `test_database` makes the schema `t_<name>_<process id>`.
    rt.block_on(rsim_inventory::test_database(name))
        .expect("the test database");
    let direct: tokio_postgres::Config = url.parse().unwrap();
    let host = match direct.get_hosts() {
        [tokio_postgres::config::Host::Tcp(h)] => h.clone(),
        hosts => panic!("the test database needs 1 TCP host: {hosts:?}"),
    };
    let port = direct.get_ports().first().copied().unwrap_or(5432);

    let front = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let relay_port = front.local_addr().unwrap().port();
    let (set_mode, mode) = watch::channel(Mode::Up);
    rt.spawn(relay(front, (host, port), mode));

    let mut config = tokio_postgres::Config::new();
    config
        .host("127.0.0.1")
        .port(relay_port)
        .user(direct.get_user().unwrap())
        .dbname(direct.get_dbname().unwrap())
        .options(format!("-c search_path=t_{name}_{}", std::process::id()));
    if let Some(p) = direct.get_password() {
        config.password(p);
    }
    connection_limits(&mut config, DB_LIMIT);
    statement_limit(&mut config, DB_LIMIT);
    let db = rsim_inventory::Db::with_config(config, None).unwrap();

    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    let inventory =
        InventoryHandle::new(Arc::new(db), rt.handle().clone()).with_time_limit(DB_LIMIT);
    let s = Arc::new(
        State::new(Settings {
            listen: addr,
            store: None,
            allow_origins: Vec::new(),
            max_body: 64 * 1024,
            public_origins: Vec::new(),
            trusted_proxies: Vec::new(),
        })
        .with_inventory(inventory),
    );
    let token = token(&s, addr);
    rt.spawn(rsim_api::server::serve_with(
        listener,
        Arc::clone(&s),
        Timing::default(),
    ));
    let (status, text) = search(addr, &token);
    assert_eq!(status, 200, "{text}");
    check_search(&text);

    set_mode.send(outage).unwrap();
    let n = MAX_PARALLEL + 8;
    let start = Arc::new(Barrier::new(n));
    let sent = Instant::now();
    let clients: Vec<_> = (0..n)
        .map(|_| {
            let start = Arc::clone(&start);
            let token = token.clone();
            std::thread::spawn(move || {
                start.wait();
                search(addr, &token)
            })
        })
        .collect();
    for c in clients {
        let (status, text) = c.join().unwrap();
        assert_eq!(status, 503, "{text}");
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        let hints: Vec<_> = headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
            .map(|(_, v)| v.trim())
            .collect();
        assert_eq!(hints, ["1"], "{text}");
        let problem: Value = serde_json::from_str(body).unwrap();
        assert_eq!(problem["code"], "inventory_unavailable");
        assert_eq!(problem["status"], 503);
    }
    assert!(sent.elapsed() < OUTAGE, "{:?}", sent.elapsed());

    let resumed = Instant::now();
    set_mode.send(Mode::Up).unwrap();
    let mut last = (0, String::new());
    for _ in 0..40 {
        last = search(addr, &token);
        if last.0 == 200 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(last.0, 200, "{}", last.1);
    check_search(&last.1);
    assert!(resumed.elapsed() < OUTAGE, "{:?}", resumed.elapsed());
    rt.shutdown_background();
}

#[test]
fn a_new_request_is_served_after_a_database_that_gave_no_answer() {
    a_new_request_is_served_after("api_outage_hung", Mode::Hung);
}

#[test]
fn a_new_request_is_served_after_a_database_that_closed_each_connection() {
    a_new_request_is_served_after("api_outage_down", Mode::Down);
}
