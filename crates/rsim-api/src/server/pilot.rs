//! Single-request TLS connections for standalone installation and queries.
//! The permit guards the socket below TLS, including buffered ciphertext.
use super::{Frames, Request, Response, Socket, output::Permit};
use crate::{
    install::{Pilot, Reply, UnixExchange, refusal},
    twins::Twins,
};
use http_body_util::{BodyExt, Limited};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use rsim_inventory::{Db, custody::Purpose, lease::Lease, security::Fault};
use rustix::time::{DynamicClockId, clock_gettime_dynamic};
use std::io::{self, ErrorKind};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, OwnedRwLockReadGuard, RwLock, watch},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroize;

#[cfg(test)]
mod tests;

/// The publisher of the watch channel installs a new lease only after the
/// corresponding verified twin pair is ready. Enrollment needs no store.
pub struct PilotService {
    pilot: Pilot,
    authority: UnixExchange,
    db: Db,
    twins: Arc<RwLock<Arc<Twins>>>,
    lease: watch::Receiver<Option<Lease>>,
    max_connections: usize,
}

impl PilotService {
    pub fn new(
        pilot: Pilot,
        authority: UnixExchange,
        db: Db,
        twins: Arc<Twins>,
        lease: watch::Receiver<Option<Lease>>,
        max_connections: usize,
    ) -> io::Result<Self> {
        if !(1..=super::MAX_CONNECTIONS).contains(&max_connections) {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            pilot,
            authority,
            db,
            twins: Arc::new(RwLock::new(twins)),
            lease,
            max_connections,
        })
    }
    /// Stage a new pair off the admission path. During a scheduled refresh
    /// drain old requests, including their final audit writes, before changing
    /// either the selected pair or the lease. A control-plane invalidation
    /// always cancels the old lease without waiting for this lock.
    pub async fn install_reader(
        &self,
        tx: &watch::Sender<Option<Lease>>,
        journal: &rsim_inventory::authority::Journal,
        prior: Option<&Lease>,
        lease: &Lease,
        next: Arc<Twins>,
    ) -> Result<(), Fault> {
        if !self.lease.same_channel(&tx.subscribe())
            || lease.service() != "rsim_api"
            || lease.key().purpose != Purpose::Store
        {
            return Err(Fault::Forbidden);
        }
        let mut current = self.twins.write().await;
        if let Some(old) = prior {
            old.check()?;
            if !old.renewal_due()?
                || old.lease_id() == lease.lease_id()
                || old.tuple() != lease.tuple()
                || old.key() != lease.key()
                || old.instance() != lease.instance()
                || old.boot() != lease.boot()
                || old.service() != lease.service()
                || !current.ready_for(old)
            {
                return Err(Fault::Authority);
            }
        }
        if Arc::ptr_eq(&current, &next) || !next.ready_for(lease) || lease.renewal_due()? {
            return Err(Fault::Authority);
        }
        rsim_inventory::witness::verify_authority(
            &self.db,
            journal,
            lease.instance(),
            lease.boot(),
        )
        .await?;
        // Serialize the last check against an identity commit cancelling
        // the selected lease. No async wait follows this check.
        let installed = tx.send_if_modified(|published| {
            if published.as_ref().map(Lease::lease_id) != prior.map(Lease::lease_id)
                || prior.is_some_and(|old| !current.ready_for(old))
                || !next.ready_for(lease)
                || lease.renewal_due() != Ok(false)
            {
                return false;
            }
            *published = Some(lease.clone());
            true
        });
        if !installed {
            return Err(Fault::Authority);
        }
        let old = std::mem::replace(&mut *current, next);
        drop(current);
        old.invalidate();
        if let Some(lease) = prior {
            lease.cancel();
        }
        Ok(())
    }

    pub fn retire_reader(&self, tx: &watch::Sender<Option<Lease>>) {
        if self.lease.same_channel(&tx.subscribe()) {
            if let Some(old) = tx.send_replace(None) {
                old.cancel();
            }
            if let Ok(held) = self.twins.try_read() {
                held.invalidate();
            }
        }
    }
}

fn denied<T>(_: T) -> io::Error {
    ErrorKind::PermissionDenied.into()
}

fn boottime() -> io::Result<Duration> {
    clock_gettime_dynamic(DynamicClockId::Boottime)
        .map_err(denied)?
        .try_into()
        .map_err(denied)
}

struct Active {
    twins: OwnedRwLockReadGuard<Arc<Twins>>,
    selection: watch::Receiver<Option<Lease>>,
    lease: Lease,
}

struct Gate<'pilot> {
    deadline: Duration,
    selection: &'pilot watch::Receiver<Option<Lease>>,
    active: OnceLock<Active>,
    reply: OnceLock<Reply<'pilot>>,
    releasing: Notify,
}

impl<'pilot> Gate<'pilot> {
    fn new(service: &'pilot PilotService) -> io::Result<Self> {
        Ok(Self {
            deadline: boottime()?
                .checked_add(super::REQUEST_LIMIT)
                .ok_or(ErrorKind::TimedOut)?,
            selection: &service.lease,
            active: OnceLock::new(),
            reply: OnceLock::new(),
            releasing: Notify::new(),
        })
    }

    fn activate(&self, twins: OwnedRwLockReadGuard<Arc<Twins>>) -> Result<&Active, Fault> {
        let mut selection = self.selection.clone();
        let lease = selection
            .borrow_and_update()
            .clone()
            .ok_or(Fault::Authority)?;
        if lease.service() != "rsim_api" || lease.key().purpose != Purpose::Store {
            return Err(Fault::Forbidden);
        }
        lease.check()?;
        self.active
            .set(Active {
                selection,
                lease,
                twins,
            })
            .map_err(|_| Fault::Authority)?;
        self.check().map_err(|_| Fault::Authority)?;
        self.active.get().ok_or(Fault::Authority)
    }

    async fn cancelled(&self) {
        self.releasing.notified().await;
        if let Some(active) = self.active.get() {
            let mut selected = active.selection.clone();
            tokio::select! {
                _ = selected.changed() => (),
                _ = active.lease.cancelled() => (),
            }
        }
    }
}

impl Permit for &Gate<'_> {
    fn check(&self) -> io::Result<()> {
        if boottime()? >= self.deadline || self.selection.has_changed().is_err() {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if let Some(active) = self.active.get() {
            if active.selection.has_changed().map_err(denied)? {
                return Err(ErrorKind::PermissionDenied.into());
            }
            active.lease.check().map_err(denied)?;
        }
        if let Some(reply) = self.reply.get() {
            reply.check().map_err(denied)?;
        }
        Ok(())
    }

    fn accepted(&self, n: usize) {
        if let Some(active) = self.active.get() {
            active.lease.record_handoff(n);
        }
    }
}

struct Input(Request);
impl Drop for Input {
    fn drop(&mut self) {
        self.0.body.zeroize();
        for value in self.0.headers.values_mut() {
            value.zeroize();
        }
    }
}

async fn read(request: hyper::Request<Incoming>, peer: std::net::IpAddr) -> Result<Input, Fault> {
    let (parts, body) = request.into_parts();
    if parts.version != hyper::Version::HTTP_11
        || parts.uri.authority().is_some()
        || parts.uri.query().is_some()
        || parts.uri.scheme().is_some()
        || parts.headers.contains_key("transfer-encoding")
        || parts.headers.contains_key("expect")
        || parts.headers.contains_key("upgrade")
    {
        return Err(Fault::Forbidden);
    }
    let mut request = Input(Request {
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        peer: Some(peer),
        ..Request::default()
    });
    for (name, value) in &parts.headers {
        let value = value.to_str().map_err(|_| Fault::Forbidden)?;
        if request
            .0
            .headers
            .insert(name.as_str().to_owned(), value.to_owned())
            .is_some()
        {
            return Err(Fault::Forbidden);
        }
    }
    let limit = if request.0.path == "/v1/auth/federation/callback" {
        1_048_576
    } else if request.0.path == "/v1/auth/access" {
        14_336
    } else if request.0.path.starts_with("/v1/auth/") {
        8192
    } else {
        1_048_576
    };
    let read = Limited::new(body, limit).collect();
    let data = tokio::time::timeout(super::BODY_READ_TIMEOUT, read)
        .await
        .map_err(|_| Fault::Authority)?
        .map_err(|_| Fault::Oversize)?;
    if data.trailers().is_some() {
        return Err(Fault::Forbidden);
    }
    request.0.body = data.to_bytes().to_vec();
    Ok(request)
}

async fn dispatch<'pilot>(
    incoming: hyper::Request<Incoming>,
    peer: std::net::IpAddr,
    service: &'pilot PilotService,
    gate: &Gate<'pilot>,
) -> io::Result<Response> {
    let request = match read(incoming, peer).await {
        Ok(request) => request,
        Err(error) => return Ok(refusal(error)),
    };
    gate.check()?;
    let request = &request.0;
    // The only unauthenticated GETs are the immutable files embedded at
    // compile time. No dynamic routing, directory reads, query or SPA fallback.
    if request.method == "GET"
        && request.body.is_empty()
        && !request.headers.contains_key("authorization")
        && !request.headers.contains_key("range")
        && service.pilot.page_origin(request)
        && let Some(file) = crate::ui::get(&request.path)
    {
        return Ok(Response {
            status: 200,
            body: file.body.to_vec(),
            headers: vec![
                ("Content-Type".into(), file.content_type.into()),
                (
                    "Content-Security-Policy".into(),
                    crate::ui::CONTENT_SECURITY_POLICY.into(),
                ),
                ("Cross-Origin-Opener-Policy".into(), "same-origin".into()),
                ("Cross-Origin-Resource-Policy".into(), "same-origin".into()),
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Cache-Control".into(), "no-store".into()),
                ("Referrer-Policy".into(), "no-referrer".into()),
                (
                    "Strict-Transport-Security".into(),
                    "max-age=31536000".into(),
                ),
            ],
        });
    }
    if matches!(
        request.path.as_str(),
        "/v1/auth/setup"
            | "/v1/auth/login"
            | "/v1/auth/logout"
            | "/v1/auth/access"
            | "/v1/auth/federation/start"
            | "/v1/auth/federation/callback"
            | "/v1/auth/federation/removal"
    ) {
        let result = service.pilot.exchange(&service.authority, request).await;
        if request.path != "/v1/auth/federation/start"
            && result.as_ref().is_ok_and(|r| r.status != 202)
        {
            // Identity commits change the authority tuple. Retire the selected
            // reader before acknowledging the change, so the very next request
            // cannot start on the old lease while the reader is refreshing.
            let previous = service.lease.borrow();
            if let Some(lease) = previous.as_ref() {
                lease.cancel();
            }
        }
        return Ok(result.unwrap_or_else(refusal));
    }
    let reader = service.twins.clone().read_owned().await;
    let active = match gate.activate(reader) {
        Ok(active) => active,
        Err(error) => return Ok(refusal(error)),
    };
    let mut pending = match service
        .pilot
        .query(&service.db, &active.lease, &active.twins, request)
        .await
    {
        Ok(reply) => reply,
        // A late refusal must never clear a newer session in this browser.
        Err(error) => return Ok(refusal(error)),
    };
    let response = match pending
        .revalidate()
        .await
        .and_then(|_| pending.take_response())
    {
        Ok(response) => response,
        Err(_) => {
            pending.finish(false).await.map_err(denied)?;
            return Err(ErrorKind::PermissionDenied.into());
        }
    };
    gate.reply.set(pending).map_err(denied)?;
    gate.releasing.notify_one();
    gate.check()?;
    Ok(response)
}

fn response(r: Response) -> io::Result<hyper::Response<Frames>> {
    let mut out = hyper::Response::builder().status(r.status);
    for (name, mut value) in r.headers {
        let mut field = hyper::header::HeaderValue::from_str(&value).map_err(denied)?;
        if name.eq_ignore_ascii_case("set-cookie") {
            field.set_sensitive(true);
            value.zeroize();
        }
        out = out.header(name, field);
    }
    out.body(Frames(r.body.into())).map_err(denied)
}

fn validate(tls: &rustls::ServerConfig) -> io::Result<()> {
    if tls.max_early_data_size != 0
        || tls.send_half_rtt_data
        || tls.alpn_protocols.iter().any(|p| p != b"http/1.1")
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(())
}

async fn connection<'pilot>(
    stream: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    service: &'pilot PilotService,
    gate: &Gate<'pilot>,
) -> io::Result<()> {
    let peer = stream.peer_addr()?.ip();
    let handshake = TlsAcceptor::from(tls).accept(Socket(stream, gate));
    let encrypted = tokio::time::timeout(super::HEADER_READ_TIMEOUT, handshake)
        .await
        .map_err(|_| ErrorKind::TimedOut)?
        .map_err(denied)?;
    if !service
        .pilot
        .matches_server_name(encrypted.get_ref().1.server_name())
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let handler = service_fn(|request| async move {
        gate.check()?;
        // Keep the largest installed operation out of every HTTP connection
        // frame. Dropping this request still cancels it and its audit guard.
        let answer = Box::pin(dispatch(request, peer, service, gate)).await?;
        gate.check()?;
        response(answer)
    });
    let mut http = http1::Builder::new();
    http.keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(super::HEADER_READ_TIMEOUT)
        .max_headers(64)
        .max_buf_size(64 * 1024);
    tokio::select! {
        biased;
        _ = gate.cancelled() => Err(ErrorKind::PermissionDenied.into()),
        result = http.serve_connection(TokioIo::new(encrypted),handler) =>
            result.map_err(|_| ErrorKind::ConnectionAborted.into()),
    }
}

/// Serve one TLS request and retain its audit reservation until shutdown.
pub async fn query_exchange(
    stream: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    service: &PilotService,
) -> io::Result<()> {
    // TLS, HTTP and the completion guard must survive each suspension. Keep
    // this per-connection state out of the caller's task and its parent.
    Box::pin(serve_request(stream, tls, service)).await
}

async fn serve_request(
    stream: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    service: &PilotService,
) -> io::Result<()> {
    validate(&tls)?;
    let gate = Gate::new(service)?;
    let result = tokio::time::timeout(
        super::REQUEST_LIMIT,
        connection(stream, tls, service, &gate),
    )
    .await
    .unwrap_or(Err(ErrorKind::TimedOut.into()));
    if let Some(reply) = gate.reply.into_inner() {
        tokio::time::timeout(super::PERMIT_WAIT, reply.finish(result.is_ok()))
            .await
            .map_err(|_| ErrorKind::TimedOut)?
            .map_err(denied)?;
    }
    result
}

/// Dropping the lease publisher stops admission. A bounded task set owns
/// every handshake and request, including connections waiting for headers.
pub async fn serve_pilot(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    service: Arc<PilotService>,
) -> io::Result<()> {
    validate(&tls)?;
    let mut selected = service.lease.clone();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed = selected.changed() => if changed.is_err() { break; },
            done = tasks.join_next(), if !tasks.is_empty() => {
                if matches!(done,Some(Err(_))) {
                    return Err(ErrorKind::ConnectionAborted.into());
                }
            },
            accepted = listener.accept(), if tasks.len() < service.max_connections => {
                let (stream,_) = accepted?;
                let tls = tls.clone();
                let service = service.clone();
                tasks.spawn(async move { let _ = query_exchange(stream,tls,&service).await; });
            }
        }
    }
    drop(listener);
    while let Some(done) = tasks.join_next().await {
        done.map_err(|_| ErrorKind::ConnectionAborted)?;
    }
    Err(ErrorKind::PermissionDenied.into())
}
