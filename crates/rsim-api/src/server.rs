//! The HTTP/1.1 server: it reads each request, runs the handler on a
//! worker thread, and writes the response.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod output;
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use output::{Frames, Socket};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::handler::{self, Request, Response, State};
use crate::problem::problem;

/// The number of requests of [`Pool::Queries`] that run at the same time.
pub const MAX_PARALLEL: usize = 16;

/// The number of requests of [`Pool::Reads`] that run at the same time.
pub const MAX_READS: usize = 64;

/// The longest wait of a request for a permit of its pool. After it, the
/// request gets 503 with `Retry-After`.
pub const PERMIT_WAIT: Duration = Duration::from_secs(5);

/// The default of the longest wait for the handler of a request. After
/// it, the request gets 503 with `Retry-After`.
pub const REQUEST_LIMIT: Duration = Duration::from_secs(60);

/// The number of open connections. Above it, the server accepts a new
/// connection only after another connection closes.
pub const MAX_CONNECTIONS: usize = 512;

/// The number of `/readyz` probes that run at the same time. Above it, a
/// probe gets the answer of the last probe that ran, or 503 before the
/// first one.
pub const MAX_PROBES: usize = 2;

/// The longest wait for the head of a request. It also closes an idle
/// connection.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The time to read the body of a request. Above it, the request gets 408.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The wait before the next accept after an accept error that is not an
/// error of one connection, such as the limit of open files.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The permit pool of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pool {
    /// A file of the UI, served from memory with no permit.
    Files,
    /// A request that runs the engine on a twin: a query, a claim, a suite,
    /// an impact report, a blast radius, a sweep, a search, the coverage, a
    /// difference, an export or an MCP message.
    Queries,
    /// Each other request.
    Reads,
}

/// The pool of a request with the method `method` and the path `path`.
pub fn pool(method: &str, path: &str) -> Pool {
    let segs: Vec<&str> = path.trim_end_matches('/').split('/').skip(1).collect();
    match segs.as_slice() {
        [] | ["index.html"] | ["assets", _] | ["fonts", _] if method == "GET" => Pool::Files,
        ["mcp"] => Pool::Queries,
        ["v1", "twins", _, "queries" | "claims" | "suites", ..]
        | [
            "v1",
            "twins",
            _,
            "impact" | "blast-radius" | "sweep" | "search" | "coverage" | "batch",
        ]
        | ["v1", "twins", _, "tables", _, "diff" | "export"] => Pool::Queries,
        _ => Pool::Reads,
    }
}

/// The time limits of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// The longest wait for the head of a request.
    pub header_read: Duration,
    /// The longest wait of a request for a permit of its pool.
    pub permit_wait: Duration,
    /// The longest wait for the handler of a request.
    pub request: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            header_read: HEADER_READ_TIMEOUT,
            permit_wait: PERMIT_WAIT,
            request: REQUEST_LIMIT,
        }
    }
}

/// The semaphores of the server.
struct Limits {
    queries: Arc<Semaphore>,
    reads: Arc<Semaphore>,
    /// The longest wait for a permit of `queries` or `reads`.
    wait: Duration,
    /// The longest wait for the handler of a request.
    request: Duration,
    probes: Arc<Semaphore>,
    /// The answer of the last `/readyz` probe that ran.
    ready: Arc<std::sync::Mutex<Option<Response>>>,
}

impl Limits {
    fn new(queries: usize, reads: usize, wait: Duration) -> Self {
        Limits {
            queries: Arc::new(Semaphore::new(queries)),
            reads: Arc::new(Semaphore::new(reads)),
            wait,
            request: REQUEST_LIMIT,
            probes: Arc::new(Semaphore::new(MAX_PROBES)),
            ready: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    fn with_request(mut self, request: Duration) -> Self {
        self.request = request;
        self
    }

    /// Waits for the handler `work` of a request, at most `request`. After
    /// it, return 503 and cancel queued work. A blocking handler that
    /// already started retains its permit until it finishes.
    async fn answer(&self, mut work: tokio::task::JoinHandle<Response>) -> Response {
        match tokio::time::timeout(self.request, &mut work).await {
            Ok(r) => r.unwrap_or_else(|_| {
                problem(500, "internal", "the handler failed".into()).response()
            }),
            Err(_) => {
                work.abort();
                problem(
                    503,
                    "time_limit",
                    format!(
                        "the request did not end in {} s",
                        self.request.as_secs_f64()
                    ),
                )
                .response()
            }
        }
    }

    /// A permit of the pool `pool`, or none for [`Pool::Files`]. With no
    /// free permit in `wait`, the response 503 `too_many_queries`.
    async fn admit(&self, pool: Pool) -> Result<Option<OwnedSemaphorePermit>, Response> {
        let (sem, detail) = match pool {
            Pool::Files => return Ok(None),
            Pool::Queries => (&self.queries, "too many queries run now"),
            Pool::Reads => (&self.reads, "too many requests run now"),
        };
        match tokio::time::timeout(self.wait, Arc::clone(sem).acquire_owned()).await {
            Ok(Ok(p)) => Ok(Some(p)),
            _ => Err(problem(503, "too_many_queries", detail.into()).response()),
        }
    }
}

fn to_hyper(r: Response) -> hyper::Response<Frames> {
    let mut b = hyper::Response::builder().status(r.status);
    for (k, v) in &r.headers {
        b = b.header(k, v);
    }
    b.body(Frames(Bytes::from(r.body)))
        .unwrap_or_else(|_| hyper::Response::new(Frames(Bytes::new())))
}

/// Run one protected HTTP exchange. A connection cannot carry a second
/// request under the first request's lease. The handler must still authorize
/// the action and record its release intent before returning the response.
#[cfg(target_os = "linux")]
pub async fn leased_exchange<F, R>(
    stream: tokio::net::TcpStream,
    lease: rsim_inventory::lease::Lease,
    handler: F,
) -> std::io::Result<()>
where
    F: Fn(hyper::Request<Incoming>) -> R,
    R: Future<Output = std::io::Result<Response>>,
{
    if lease.service() != "rsim_api"
        || lease.key().purpose != rsim_inventory::custody::Purpose::Store
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    exchange(stream, lease.clone(), lease.cancelled(), handler).await
}

#[cfg(any(test, target_os = "linux"))]
async fn exchange<P, F, R>(
    stream: tokio::net::TcpStream,
    lease: P,
    cancelled: impl Future<Output = ()>,
    handler: F,
) -> std::io::Result<()>
where
    P: output::Permit + Unpin + Clone,
    F: Fn(hyper::Request<Incoming>) -> R,
    R: Future<Output = std::io::Result<Response>>,
{
    use output::Permit;
    Permit::check(&lease)?;
    let socket = TokioIo::new(Socket(stream, lease.clone()));
    let svc = service_fn(|req| async {
        Permit::check(&lease)?;
        let answer = handler(req).await?;
        Permit::check(&lease)?;
        Ok::<_, std::io::Error>(to_hyper(answer))
    });
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_buf_size(64 * 1024);
    tokio::select! {
        biased;
        _ = cancelled => Err(ErrorKind::PermissionDenied.into()),
        result = builder.serve_connection(socket, svc) =>
            result.map_err(|_| ErrorKind::ConnectionAborted.into()),
    }
}

/// True for the resource of a query, `/v1/twins/{twin}/queries/{qid}`,
/// which runs the query or answers 304 from the cache of the client.
fn is_query_answer(req: &Request) -> bool {
    req.method == "GET"
        && matches!(
            req.path
                .trim_start_matches('/')
                .split('/')
                .collect::<Vec<_>>()[..],
            ["v1", "twins", _, "queries", _]
        )
}

/// Adds the `Server-Timing` header to the response of a query resource:
/// `engine;dur=<ms>` with the time of the handler for an answer, or
/// `cache;desc=hit` for 304. The body does not change.
pub fn add_server_timing(req: &Request, res: &mut Response, elapsed: Duration) {
    if !is_query_answer(req) {
        return;
    }
    let value = match res.status {
        200 => format!("engine;dur={:.1}", elapsed.as_secs_f64() * 1000.0),
        304 => "cache;desc=hit".to_string(),
        _ => return,
    };
    res.headers.push(("server-timing".into(), value));
}

fn query_pairs(q: Option<&str>) -> Vec<(String, String)> {
    let hex = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
    let decode = |s: &str| -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%'
                && i + 2 < b.len()
                && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
            {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    q.unwrap_or_default()
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

async fn serve_one(
    state: Arc<State>,
    limits: Arc<Limits>,
    peer: std::net::IpAddr,
    req: hyper::Request<Incoming>,
) -> Result<hyper::Response<Frames>, Infallible> {
    let (parts, body) = req.into_parts();
    let max = state.settings.max_body;
    let collect = Limited::new(body, max).collect();
    let body = match tokio::time::timeout(BODY_READ_TIMEOUT, collect).await {
        Ok(Ok(b)) => b.to_bytes().to_vec(),
        Err(_) => {
            let secs = BODY_READ_TIMEOUT.as_secs();
            return Ok(to_hyper(
                problem(
                    408,
                    "request_timeout",
                    format!("the body did not arrive in {secs} s"),
                )
                .response(),
            ));
        }
        Ok(Err(_)) => {
            return Ok(to_hyper(
                problem(
                    413,
                    "too_large",
                    format!("the body is larger than {max} bytes"),
                )
                .response(),
            ));
        }
    };
    if parts.method == hyper::Method::GET && matches!(parts.uri.path(), "/healthz" | "/readyz") {
        let request = Request {
            method: "GET".into(),
            path: parts.uri.path().to_string(),
            peer: Some(peer),
            ..Request::default()
        };
        // `/healthz` reads no database and runs on the connection task.
        if request.path == "/healthz" {
            let mut r =
                crate::auth::probe(&state, &request, false).unwrap_or_else(|p| p.response());
            r.headers
                .push(("x-content-type-options".into(), "nosniff".into()));
            return Ok(to_hyper(r));
        }
        let Ok(permit) = Arc::clone(&limits.probes).try_acquire_owned() else {
            let last = limits.ready.lock().ok().and_then(|g| g.clone());
            return Ok(to_hyper(last.unwrap_or_else(|| {
                problem(503, "too_many_probes", "too many probes run now".into()).response()
            })));
        };
        let ready = Arc::clone(&limits.ready);
        let work = tokio::task::spawn_blocking(move || {
            let r = handler::handle(&state, &request);
            if let Ok(mut g) = ready.lock() {
                *g = Some(r.clone());
            }
            drop(permit);
            r
        });
        return Ok(to_hyper(limits.answer(work).await));
    }
    let kind = pool(parts.method.as_str(), parts.uri.path());
    let permit = match limits.admit(kind).await {
        Ok(p) => p,
        Err(r) => return Ok(to_hyper(r)),
    };
    let headers: BTreeMap<String, String> = parts
        .headers
        .iter()
        .filter_map(|(k, v)| {
            Some((
                k.as_str().to_ascii_lowercase(),
                v.to_str().ok()?.to_string(),
            ))
        })
        .collect();
    let request = Request {
        method: parts.method.as_str().to_string(),
        path: parts.uri.path().to_string(),
        query: query_pairs(parts.uri.query()),
        headers,
        body,
        peer: Some(peer),
    };
    let work = tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        let mut r = handler::handle(&state, &request);
        add_server_timing(&request, &mut r, start.elapsed());
        drop(permit);
        r
    });
    Ok(to_hyper(limits.answer(work).await))
}

/// True for an accept error of one connection. The next accept follows at
/// once.
fn connection_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted
    )
}

/// Serves the connections of a listener until the process ends. An accept
/// error is logged, and the server goes on. The runtime needs the time
/// driver.
pub async fn serve(listener: TcpListener, state: Arc<State>) -> std::io::Result<()> {
    serve_with_header_timeout(listener, state, HEADER_READ_TIMEOUT).await
}

/// Like [`serve`], with an explicit timeout for reading the head of a
/// request.
pub async fn serve_with_header_timeout(
    listener: TcpListener,
    state: Arc<State>,
    header_read_timeout: Duration,
) -> std::io::Result<()> {
    let timing = Timing {
        header_read: header_read_timeout,
        ..Timing::default()
    };
    serve_with(listener, state, timing).await
}

/// Like [`serve`], with the time limits `timing`.
pub async fn serve_with(
    listener: TcpListener,
    state: Arc<State>,
    timing: Timing,
) -> std::io::Result<()> {
    let limits = Arc::new(
        Limits::new(MAX_PARALLEL, MAX_READS, timing.permit_wait).with_request(timing.request),
    );
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let conn = Arc::clone(&connections)
            .acquire_owned()
            .await
            .expect("the connection semaphore is never closed");
        let (stream, addr) = match listener.accept().await {
            Ok(a) => a,
            Err(e) => {
                eprintln!("rsim-api: accept failed: {e}");
                if !connection_error(&e) {
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
                continue;
            }
        };
        let peer = addr.ip();
        let io = TokioIo::new(Socket(stream, output::Legacy));
        let state = Arc::clone(&state);
        let limits = Arc::clone(&limits);
        tokio::spawn(async move {
            let svc = service_fn(move |req| {
                serve_one(Arc::clone(&state), Arc::clone(&limits), peer, req)
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(timing.header_read)
                .serve_connection(io, svc)
                .await;
            drop(conn);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_request_kind_has_its_pool() {
        let cases = [
            ("GET", "/", Pool::Files),
            ("GET", "/index.html", Pool::Files),
            ("GET", "/assets/app.js", Pool::Files),
            ("GET", "/assets/app.css", Pool::Files),
            ("GET", "/fonts/inter.woff2", Pool::Files),
            ("POST", "/", Pool::Reads),
            ("POST", "/v1/auth/login", Pool::Reads),
            ("GET", "/v1/auth/me", Pool::Reads),
            ("GET", "/v1/twins", Pool::Reads),
            ("GET", "/v1/twins/store", Pool::Reads),
            ("GET", "/v1/twins/store/tables/devices/rows", Pool::Reads),
            ("GET", "/v1/twins/store/topology", Pool::Reads),
            ("GET", "/v1/inventory/devices", Pool::Reads),
            ("GET", "/v1/scenarios", Pool::Reads),
            ("GET", "/v1/suites", Pool::Reads),
            ("POST", "/v1/twins/store/queries", Pool::Queries),
            ("GET", "/v1/twins/store/queries/q1", Pool::Queries),
            ("GET", "/v1/twins/store/queries/q1/topology", Pool::Queries),
            ("GET", "/v1/twins/store/claims/c1", Pool::Queries),
            ("GET", "/v1/twins/store/suites/s1", Pool::Queries),
            ("GET", "/v1/twins/store/impact", Pool::Queries),
            ("POST", "/v1/twins/store/blast-radius", Pool::Queries),
            ("POST", "/v1/twins/store/sweep", Pool::Queries),
            ("GET", "/v1/twins/store/search", Pool::Queries),
            ("GET", "/v1/twins/store/coverage", Pool::Queries),
            ("GET", "/v1/twins/store/tables/devices/diff", Pool::Queries),
            (
                "GET",
                "/v1/twins/store/tables/devices/export",
                Pool::Queries,
            ),
            ("POST", "/mcp", Pool::Queries),
        ];
        for (method, path, want) in cases {
            assert_eq!(pool(method, path), want, "{method} {path}");
        }
    }

    #[tokio::test]
    async fn reads_above_the_query_limit_get_a_permit() {
        let limits = Limits::new(MAX_PARALLEL, MAX_READS, Duration::from_millis(50));
        let mut held = Vec::new();
        for _ in 0..MAX_PARALLEL {
            held.push(limits.admit(Pool::Queries).await.unwrap());
        }
        for _ in 0..MAX_READS {
            held.push(limits.admit(Pool::Reads).await.unwrap());
        }
        for _ in 0..4 * MAX_READS {
            assert!(limits.admit(Pool::Files).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn a_request_waits_for_a_permit_that_frees_inside_the_wait() {
        let limits = Arc::new(Limits::new(1, 1, Duration::from_secs(5)));
        let first = limits.admit(Pool::Queries).await.unwrap();
        let waiting = tokio::spawn({
            let limits = Arc::clone(&limits);
            async move { limits.admit(Pool::Queries).await.map(|p| p.is_some()) }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(first);
        assert!(matches!(waiting.await.unwrap(), Ok(true)));
    }

    #[tokio::test]
    async fn a_flood_of_queries_gets_503_with_retry_after_after_the_wait() {
        let wait = Duration::from_millis(100);
        let limits = Limits::new(MAX_PARALLEL, MAX_READS, wait);
        let mut held = Vec::new();
        for _ in 0..MAX_PARALLEL {
            held.push(limits.admit(Pool::Queries).await.unwrap());
        }
        let start = Instant::now();
        let r = limits.admit(Pool::Queries).await.unwrap_err();
        assert!(start.elapsed() >= wait);
        assert_eq!(r.status, 503);
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "retry-after" && v == "1")
        );
        let body = String::from_utf8(r.body).unwrap();
        assert!(body.contains("too_many_queries"), "{body}");
        assert!(limits.admit(Pool::Reads).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn one_expired_waiter_does_not_discard_a_shared_build() {
        let limits = Limits::new(2, 1, PERMIT_WAIT).with_request(Duration::from_millis(20));
        let cache = Arc::new(rsim_mcp::tools::Recent::new(1));
        let (start, started) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let builder = cache.clone();
        let permit = limits.admit(Pool::Queries).await.unwrap();
        let shared = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            builder
                .get_or_load("snapshot", || {
                    start.send(()).unwrap();
                    wait.recv().unwrap();
                    Ok::<_, ()>(42)
                })
                .unwrap()
        });
        started.await.unwrap();
        let permit = limits.admit(Pool::Queries).await.unwrap();
        let waiter = cache.clone();
        let (start, started) = tokio::sync::oneshot::channel();
        let expired = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            start.send(()).unwrap();
            let value = waiter.get_or_load("snapshot", || Ok::<_, ()>(0)).unwrap();
            Response {
                status: 200,
                headers: vec![],
                body: vec![*value],
            }
        });
        started.await.unwrap();
        let response = limits.answer(expired).await;
        assert_eq!(response.status, 503);
        assert_eq!(limits.queries.available_permits(), 0);
        release.send(()).unwrap();
        let answer = shared.await.unwrap();
        let _first = limits.admit(Pool::Queries).await.unwrap();
        let _second = limits.admit(Pool::Queries).await.unwrap();
        let cached = cache.get_or_load("snapshot", || Ok::<_, ()>(0)).unwrap();
        assert_eq!(*answer, 42);
        assert!(Arc::ptr_eq(&answer, &cached));
    }

    #[tokio::test]
    async fn a_running_query_keeps_its_permit_while_readers_continue() {
        let limits = Limits::new(1, 2, PERMIT_WAIT).with_request(Duration::from_millis(20));
        let permit = limits.admit(Pool::Queries).await.unwrap();
        let (start, started) = tokio::sync::oneshot::channel();
        let (finish, wait) = std::sync::mpsc::channel::<()>();
        let work = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            start.send(()).unwrap();
            let _ = wait.recv();
            Response {
                status: 200,
                headers: Vec::new(),
                body: Vec::new(),
            }
        });
        started.await.unwrap();
        let first = limits.admit(Pool::Reads).await.unwrap();
        assert_eq!(limits.answer(work).await.status, 503);
        let second = limits.admit(Pool::Reads).await.unwrap();
        assert_eq!(limits.queries.available_permits(), 0);
        assert_eq!(limits.reads.available_permits(), 0);
        finish.send(()).unwrap();
        let recovered = limits.admit(Pool::Queries).await.unwrap();
        drop((first, second, recovered));
        assert_eq!(limits.queries.available_permits(), 1);
        assert_eq!(limits.reads.available_permits(), 2);
    }

    #[test]
    fn queued_handler_does_not_start_after_its_deadline() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let limits = Limits::new(1, 1, PERMIT_WAIT).with_request(Duration::from_millis(20));
            let (start, started) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                start.send(()).unwrap();
                let _ = wait.recv();
            });
            started.await.unwrap();
            let permit = limits.admit(Pool::Queries).await.unwrap();
            let (ran, check) = std::sync::mpsc::channel();
            let queued = tokio::task::spawn_blocking(move || {
                ran.send(()).unwrap();
                drop(permit);
                Response {
                    status: 200,
                    headers: vec![],
                    body: vec![],
                }
            });
            let response = limits.answer(queued).await;
            release.send(()).unwrap();
            blocker.await.unwrap();
            let _permit = limits.admit(Pool::Queries).await.unwrap();
            assert_eq!(response.status, 503);
            assert!(check.try_recv().is_err(), "expired handler ran");
        });
    }

    #[tokio::test]
    async fn a_handler_above_the_request_limit_gets_503_and_keeps_its_permit_to_its_end() {
        let limits =
            Limits::new(1, 1, Duration::from_secs(5)).with_request(Duration::from_millis(50));
        let permit = limits.admit(Pool::Queries).await.unwrap();
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let work = tokio::task::spawn_blocking(move || {
            let _ = ended.recv();
            drop(permit);
            Response {
                status: 200,
                headers: Vec::new(),
                body: Vec::new(),
            }
        });
        let r = limits.answer(work).await;
        assert_eq!(r.status, 503);
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "retry-after" && v == "1")
        );
        let body = String::from_utf8(r.body).unwrap();
        assert!(body.contains("time_limit"), "{body}");
        assert_eq!(limits.queries.available_permits(), 0);
        drop(end);
        assert!(limits.admit(Pool::Queries).await.unwrap().is_some());
    }
}
