//! The HTTP/1.1 server: it reads each request, runs the handler on a
//! worker thread, and writes the response.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::handler::{self, Request, Response, State};
use crate::problem::problem;

/// The number of requests of [`Pool::Queries`] that run at the same time.
pub const MAX_PARALLEL: usize = 16;

/// The number of requests of [`Pool::Reads`] that run at the same time.
pub const MAX_READS: usize = 64;

/// A query reserves room for a complete atomic response. The smaller
/// read pool remains available while clients drain large query results.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const PAGE: usize = 4096;
const QUERY_PAGES: usize = 8 * MAX_RESPONSE_BYTES / PAGE;
const READ_PAGES: usize = 2 * MAX_RESPONSE_BYTES / PAGE;

thread_local! {
    static ENCODING: std::cell::RefCell<Option<Encoding>> = const { std::cell::RefCell::new(None) };
    static CANCEL: std::cell::RefCell<Option<Arc<Cancellation>>> = const { std::cell::RefCell::new(None) };
}

#[derive(Default)]
struct Cancellation {
    stopped: AtomicBool,
    wake: Notify,
}

impl Cancellation {
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.wake.notify_one();
    }
}

/// Transport cancellation is independent of a shared producer's demand.
pub(crate) fn cancelled() -> bool {
    CANCEL.with_borrow(|flag| {
        flag.as_ref()
            .is_some_and(|flag| flag.stopped.load(Ordering::Acquire))
    })
}

struct Encoding {
    limits: Arc<Limits>,
    kind: Pool,
    pages: Option<OwnedSemaphorePermit>,
}

/// A direct handler call has no HTTP response budget. Requests that already
/// hold a complete reservation never need a second traversal.
pub(crate) fn needs_size() -> bool {
    #[cfg(test)]
    if memory_tests::baseline() {
        return false;
    }
    ENCODING.with_borrow(|state| state.as_ref().is_some_and(|s| s.pages.is_none()))
}

pub(crate) fn begin_encoding() -> Result<(), Response> {
    reserve_encoding(MAX_RESPONSE_BYTES)
}

/// A REST lookup receipt contains a scenario name of at most 63 bytes, its
/// revision number and fixed JSON fields. Its bounded buffer fits one page.
pub(crate) fn begin_layer_response(lookup: bool) -> Result<(), Response> {
    reserve_encoding(if lookup { PAGE } else { MAX_RESPONSE_BYTES })
}

/// Acquire all required pages at once. A blocked worker can leave the queue
/// when its HTTP request disappears, without interrupting any shared build.
pub(crate) fn reserve_encoding(bytes: usize) -> Result<(), Response> {
    let stopped = || problem(503, "time_limit", "request cancelled".into()).response();
    ENCODING.with_borrow_mut(|current| {
        if let Some(state) = current
            && state.pages.is_none()
        {
            if cancelled() {
                return Err(stopped());
            }
            let token = CANCEL.with_borrow(Clone::clone);
            let take = state.limits.reserve_bytes(state.kind, bytes);
            #[cfg(test)]
            let take = memory_tests::observe_page_wait(take);
            #[cfg(test)]
            let start = Instant::now();
            let held = tokio::runtime::Handle::current().block_on(async {
                if let Some(token) = token {
                    tokio::select! {
                        biased;
                        _ = token.wake.notified() => Err(stopped()),
                        result = take => result,
                    }
                } else {
                    take.await
                }
            })?;
            #[cfg(test)]
            memory_tests::reserved(
                start.elapsed(),
                held.as_ref().map_or(0, OwnedSemaphorePermit::num_permits),
            );
            if cancelled() {
                return Err(stopped());
            }
            state.pages = held;
        }
        Ok(())
    })
}

struct Running {
    abort: tokio::task::AbortHandle,
    cancelled: Arc<Cancellation>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.cancelled.stop();
        self.abort.abort();
    }
}

struct BodyOwner {
    bytes: Vec<u8>,
    _charge: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for BodyOwner {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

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

/// A cold load, a comparison or an edit can run convergence even on
/// a metadata endpoint. Classify them before starting the blocking task.
fn work_pool(req: &Request, cold: bool) -> Pool {
    let decoded = crate::inventory::decode(&req.path).ok();
    let path = decoded
        .as_deref()
        .unwrap_or(&req.path)
        .trim_end_matches('/');
    let kind = pool(&req.method, path);
    if kind != Pool::Reads {
        return kind;
    }
    let builds = (path.starts_with("/v1/twins/") || path == "/v1/twins")
        && (cold
            || path.contains('~')
            || path.to_ascii_lowercase().contains("%7e")
            || req
                .query
                .iter()
                .any(|(key, _)| matches!(key.as_str(), "down" | "against")));
    let scenario = path == "/v1/scenarios" || path.starts_with("/v1/scenarios/");
    let write = req.method != "GET"
        && (scenario
            || path == "/v1/drafts"
            || path.starts_with("/v1/drafts/")
            || path.starts_with("/v1/github-sources/")
            || path == "/v1/github-sources"
            || path.starts_with("/v1/webhooks/github/"));
    // Reading a Git-backed scenario by name can trigger a rebase.
    let rebase = scenario && path.split('/').count() == 4;
    if builds || write || rebase {
        Pool::Queries
    } else {
        kind
    }
}

/// A layer add reserves its full response in the handler before the store
/// can publish. The same endpoint also serves read-only receipt lookups.
fn defer_reservation(req: &Request) -> bool {
    let path = req.path.trim_end_matches('/');
    (req.method == "GET"
        && (matches!(path, "/v1" | "/v1/tables" | "/v1/claims" | "/v1/twins")
            || path.starts_with("/v1/twins/")))
        || (req.method == "POST"
            && path
                .strip_prefix("/v1/scenarios/")
                .and_then(|v| v.strip_suffix("/layers"))
                .is_some_and(rsim_contract::scenario::is_scenario_name))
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
struct Shutdown(Arc<AtomicBool>);
impl Drop for Shutdown {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct Limits {
    shutdown: Arc<AtomicBool>,
    queries: Arc<Semaphore>,
    reads: Arc<Semaphore>,
    query_pages: Arc<Semaphore>,
    read_pages: Arc<Semaphore>,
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
            shutdown: Arc::default(),
            queries: Arc::new(Semaphore::new(queries)),
            reads: Arc::new(Semaphore::new(reads)),
            query_pages: Arc::new(Semaphore::new(QUERY_PAGES)),
            read_pages: Arc::new(Semaphore::new(READ_PAGES)),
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

    async fn reserve(&self, kind: Pool) -> Result<Option<OwnedSemaphorePermit>, Response> {
        self.reserve_bytes(kind, MAX_RESPONSE_BYTES).await
    }

    async fn reserve_bytes(
        &self,
        kind: Pool,
        bytes: usize,
    ) -> Result<Option<OwnedSemaphorePermit>, Response> {
        if bytes > MAX_RESPONSE_BYTES {
            return Err(problem(
                503,
                "resource_limit",
                "response exceeds 64 MiB, narrow the request".into(),
            )
            .response());
        }
        let sem = match kind {
            Pool::Queries => &self.query_pages,
            Pool::Reads => &self.read_pages,
            Pool::Files => return Ok(None),
        };
        match tokio::time::timeout(
            self.wait,
            Arc::clone(sem).acquire_many_owned(bytes.div_ceil(PAGE).max(1) as u32),
        )
        .await
        {
            Ok(Ok(p)) => Ok(Some(p)),
            _ => Err(problem(
                503,
                "resource_limit",
                "buffered responses are at capacity".into(),
            )
            .response()),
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

fn to_hyper(r: Response) -> hyper::Response<Full<Bytes>> {
    charged(r, None)
}

fn charged(mut r: Response, permit: Option<OwnedSemaphorePermit>) -> hyper::Response<Full<Bytes>> {
    if let Some(hold) = &permit
        && (r.body.len() > MAX_RESPONSE_BYTES || r.body.len() > hold.num_permits() * PAGE)
    {
        r = problem(
            503,
            "resource_limit",
            "response exceeds 64 MiB, narrow the request".into(),
        )
        .response();
    }
    let mut b = hyper::Response::builder().status(r.status);
    for (k, v) in &r.headers {
        b = b.header(k, v);
    }
    let body = if let Some(mut hold) = permit {
        if r.body.capacity() > hold.num_permits() * PAGE {
            r.body = r.body.into_boxed_slice().into_vec();
        }
        let pages = r.body.capacity().div_ceil(PAGE);
        // Hyper may retain an unsent slice after dropping the HTTP body.
        // The last Bytes reference owns the actual reservation.
        let charge = hold.split(pages).expect("reserved complete response");
        Bytes::from_owner(BodyOwner {
            bytes: r.body,
            _charge: charge,
        })
    } else {
        Bytes::from(r.body)
    };
    b.body(Full::new(body))
        .unwrap_or_else(|_| hyper::Response::new(Full::new(Bytes::new())))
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
) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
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
    let kind = work_pool(&request, state.models().cold_store());
    let permit = match limits.admit(kind).await {
        Ok(p) => p,
        Err(r) => return Ok(to_hyper(r)),
    };
    let deferred = defer_reservation(&request);
    let reservation = if deferred {
        None
    } else {
        match limits.reserve(kind).await {
            Ok(p) => p,
            Err(r) => return Ok(to_hyper(r)),
        }
    };
    let encoding = Arc::clone(&limits);
    let cancel = Arc::new(Cancellation::default());
    let flag = Arc::clone(&cancel);
    let shutdown = Arc::clone(&limits.shutdown);
    // A disconnect cannot release permits still in use by the worker.
    let (send, receive) = tokio::sync::oneshot::channel();
    let work = tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        let worker = flag.clone();
        let demand = rsim_cli::work::Stop::when(move || {
            flag.stopped.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire)
        });
        CANCEL.set(Some(worker));
        ENCODING.set(Some(Encoding {
            limits: encoding,
            kind,
            pages: reservation,
        }));
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                CANCEL.set(None);
                ENCODING.set(None);
            }
        }
        let _clear = Clear;
        let mut r = match demand.run(|| handler::handle(&state, &request)) {
            Ok(response) => response,
            Err(_) => return problem(503, "time_limit", "request cancelled".into()).response(),
        };
        add_server_timing(&request, &mut r, start.elapsed());
        drop(permit);
        // Redirects, empty results and small problems need no bulk encoder.
        let pages = ENCODING.take().and_then(|state| state.pages);
        if deferred && pages.is_none() && !r.body.is_empty() && r.status < 400 {
            return problem(500, "internal", "missing response reservation".into()).response();
        }
        let _ = send.send(pages);
        r
    });
    let _running = Running {
        abort: work.abort_handle(),
        cancelled: cancel,
    };
    let response = limits.answer(work).await;
    // A timeout or panic returns its small problem immediately. The
    // unfinished worker continues to own the reserved pages.
    let mut receive = receive;
    Ok(charged(response, receive.try_recv().ok().flatten()))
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
    // Dropping the accept future revokes all HTTP demand. The runtime
    // drains the blocking workers, which retain their permits until exit.
    let _shutdown = Shutdown(limits.shutdown.clone());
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
        let io = TokioIo::new(stream);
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
        let mut waiting = std::pin::pin!(limits.admit(Pool::Queries));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(limits.queries.available_permits(), 0);
        drop(first);
        let permit = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
        assert!(permit.is_some());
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
        let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["code"], "too_many_queries");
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
        let (entered, started) = tokio::sync::oneshot::channel();
        let work = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            let _ = ended.recv();
            drop(permit);
            Response {
                status: 200,
                headers: Vec::new(),
                body: Vec::new(),
            }
        });
        started.await.unwrap();
        let r = limits.answer(work).await;
        assert_eq!(r.status, 503);
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "retry-after" && v == "1")
        );
        let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["code"], "time_limit");
        assert_eq!(limits.queries.available_permits(), 0);
        drop(end);
        assert!(limits.admit(Pool::Queries).await.unwrap().is_some());
    }
}

#[cfg(test)]
mod response_tests {
    use super::*;
    #[test]
    fn admission_includes_implicit_builds() {
        let mut request = Request {
            method: "GET".into(),
            path: "/v1/twins/store/topology".into(),
            ..Default::default()
        };
        assert_eq!(work_pool(&request, true), Pool::Queries);
        assert_eq!(work_pool(&request, false), Pool::Reads);
        request.query.push(("down".into(), "a:eth0".into()));
        assert_eq!(work_pool(&request, false), Pool::Queries);
        request.query.clear();
        request.path = "/v1/twins/base~edit~1/tables/devices/rows".into();
        assert_eq!(work_pool(&request, false), Pool::Queries);
        request.method = "POST".into();
        for path in [
            "/v1/drafts",
            "/v1/drafts/id/layers",
            "/v1/%64rafts/id/promote",
            "/v1/github-sources/name/sync",
            "/v1/webhooks/github/name",
        ] {
            request.path = path.into();
            assert_eq!(work_pool(&request, false), Pool::Queries, "{path}");
        }
        request.method = "GET".into();
        request.path = "/v1/drafts".into();
        assert_eq!(work_pool(&request, false), Pool::Reads);
    }

    #[tokio::test]
    async fn retry_after_a_post_commit_timeout_returns_the_original_revision() {
        use serde_json::json;
        let (root, _) = rsim_test_support::fixture_store::temporary();
        let dir = root.path().join("triangle");
        rsim_test_support::fixture_store::write_triangle(&dir);
        let tools = rsim_mcp::tools::Tools::with_store(dir.display().to_string())
            .with_scenarios(rsim_cli::scenarios::Scenarios::memory());
        let call = move || {
            let client = tools.clone();
            move |name: &str, args: serde_json::Value| {
                let answer = client.call(name, args.as_object().unwrap()).unwrap();
                assert!(!answer.is_error, "{}", answer.json);
                serde_json::from_str::<serde_json::Value>(&answer.json).unwrap()
            }
        };
        let request = json!({"scenario":"a","receipt":true,"idempotency_key":"pending",
            "edits":[{"kind":"state","text":"link-down r1:Ethernet1/1"}]});
        let (published, committed) = tokio::sync::oneshot::channel();
        let (release, drain) = std::sync::mpsc::channel();
        let limits =
            Limits::new(1, 1, Duration::from_secs(2)).with_request(Duration::from_millis(10));
        let permit = limits.admit(Pool::Queries).await.unwrap();
        let first = call();
        let args = request.clone();
        let work = tokio::task::spawn_blocking(move || {
            assert_eq!(
                first("create_scenario", json!({"scenario":"a"}))["revision"],
                "r1"
            );
            let out = first("add_layer", args);
            published.send(out).unwrap();
            drain.recv_timeout(Duration::from_secs(15)).unwrap();
            drop(permit);
            Response {
                status: 200,
                headers: vec![],
                body: Vec::new(),
            }
        });
        let receipt = committed.await.unwrap();
        assert_eq!(limits.answer(work).await.status, 503);
        assert_eq!(limits.queries.available_permits(), 0);
        release.send(()).unwrap();
        let _next = limits.admit(Pool::Queries).await.unwrap();
        let retry = call();
        tokio::task::spawn_blocking(move || {
            assert_eq!(retry("add_layer", request), receipt);
            let current = retry("get_scenario", json!({"scenario":"a"}));
            assert_eq!(current["revision"], "r2");
            assert_eq!(current["layers"].as_array().unwrap().len(), 1);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_blocked_response_pool_leaves_metadata_and_compute_capacity_available() {
        let limits = Arc::new(Limits::new(16, 64, Duration::from_millis(10)));
        let all = Arc::clone(&limits.query_pages)
            .acquire_many_owned(QUERY_PAGES as u32)
            .await
            .unwrap();
        let other = Arc::clone(&limits);
        let work = tokio::task::spawn_blocking(move || {
            ENCODING.set(Some(Encoding {
                limits: other,
                kind: Pool::Queries,
                pages: None,
            }));
            let result = begin_encoding();
            ENCODING.take();
            result
        });
        let mut permits = Vec::new();
        for _ in 0..16 {
            permits.push(limits.admit(Pool::Queries).await.unwrap());
        }
        assert!(limits.reserve(Pool::Reads).await.is_ok());
        assert_eq!(work.await.unwrap().unwrap_err().status, 503);
        drop((all, permits));
        assert_eq!(limits.queries.available_permits(), 16);
        assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES);
    }

    #[tokio::test]
    async fn slow_readers_hold_only_unsent_body_allocations_and_release_on_disconnect() {
        let limits = Limits::new(16, 64, Duration::from_millis(5));
        let mut stalled = Vec::new();
        for _ in 0..18 {
            let permits = limits.reserve(Pool::Queries).await.unwrap();
            let response = charged(
                Response {
                    status: 200,
                    headers: Vec::new(),
                    body: vec![7; PAGE + 1],
                },
                permits,
            );
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            stalled.push(bytes.slice(PAGE..));
        }
        assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES - 36);
        stalled.truncate(9);
        assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES - 18);
        let hold = limits
            .query_pages
            .clone()
            .acquire_many_owned((QUERY_PAGES - 18) as u32)
            .await
            .unwrap();
        let err = limits.reserve(Pool::Queries).await.unwrap_err();
        assert_eq!(err.status, 503);
        assert_eq!(err.header("retry-after"), Some("1"));
        assert!(limits.reserve(Pool::Reads).await.is_ok());
        drop(hold);
        drop(stalled);
        assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES);
    }
}

#[cfg(test)]
pub(crate) mod memory_tests;
