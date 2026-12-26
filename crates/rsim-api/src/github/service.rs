//! Separate entry points, database roles, receivers and authority sockets.
//! The Git worker has no inbound listener. The callback worker never calls
//! a remote endpoint or accepts a browser session.
use super::installed::{callback, sync_once};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{
    Request, Response, Version,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rsim_inventory::{
    Db,
    authority::peer::Endpoint,
    custody::{FileProvider, Inventory, KeyRef, Pin, Status},
    installation::IntegrationWorker,
    lease::{self, Lease},
    pilot::{self, HostWatchdog},
    runtime::{MountConfig, Version as KeyVersion},
    scoped::Use,
    security::{Digest, Fault, InstallationId, InstanceId, LEASE_LIMIT},
};
use serde::Deserialize;
use std::{convert::Infallible, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Fault>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    endpoint: Endpoint,
    mount: MountConfig,
    key: KeyVersion,
    #[serde(default)]
    listen: Option<SocketAddr>,
    #[serde(default)]
    host: Option<String>,
}
struct Worker {
    endpoint: Endpoint,
    db: Arc<Db>,
    provider: Arc<FileProvider>,
    watchdog: Arc<HostWatchdog>,
    request: lease::Request,
}
fn unavailable<T>(_: T) -> Fault {
    Fault::Authority
}
impl Worker {
    async fn start(role: &str, usage: Use) -> Result<(Self, Option<(SocketAddr, String)>)> {
        let profile = pilot::role(role)?;
        let db = Arc::new(pilot::database(&profile)?);
        db.verify_schema().await.map_err(unavailable)?;
        let cfg: Settings = serde_json::from_value(profile.settings).map_err(unavailable)?;
        let listener = match (usage, cfg.listen, cfg.host) {
            (Use::Webhook, Some(address), Some(host))
                if address.port() != 0
                    && !host.is_empty()
                    && host.len() <= 255
                    && host.split('.').all(|s| {
                        !s.is_empty()
                            && s.bytes()
                                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                    }) =>
            {
                Some((address, host))
            }
            (Use::Git, None, None) => None,
            _ => return Err(Fault::Forbidden),
        };
        if cfg.mount.path != Path::new("/run/rsim/keys") {
            return Err(Fault::Forbidden);
        }
        let endpoint = cfg.endpoint;
        let instance = InstanceId(endpoint.instance);
        let key = KeyRef {
            installation: InstallationId(endpoint.site),
            recipient: instance,
            purpose: usage.purpose(),
            id: cfg.key.id,
            version: cfg.key.version,
        };
        let mut inventory = Inventory::new(key.installation);
        inventory
            .register(
                Pin {
                    key,
                    fingerprint: Digest(cfg.key.fingerprint),
                },
                Status::Active,
            )
            .map_err(unavailable)?;
        let provider =
            Arc::new(FileProvider::open(cfg.mount.into(), inventory).map_err(unavailable)?);
        provider.recipient(key).map_err(unavailable)?;
        let watchdog = Arc::new(HostWatchdog::new(role, &endpoint)?);
        let request = lease::Request {
            service: usage.service(),
            instance,
            boot: InstanceId(endpoint.boot),
            key,
            max_age: LEASE_LIMIT,
        };
        Ok((
            Self {
                endpoint,
                db,
                provider,
                watchdog,
                request,
            },
            listener,
        ))
    }
    async fn cycle(&self, listener: Option<&Listener>) -> Result<()> {
        let endpoint = self.endpoint.clone();
        let journal = tokio::task::spawn_blocking(move || endpoint.open())
            .await
            .map_err(unavailable)??;
        let lease = lease::acquire_lease(
            &self.db,
            &journal,
            self.provider.clone(),
            self.watchdog.clone(),
            self.request,
        )
        .await?;
        let worker = IntegrationWorker::new(&self.db, &lease, &self.provider)?;
        if let Some(listener) = listener {
            listener.serve(self, &lease).await?;
        } else {
            while !lease.renewal_due()? {
                if !sync_once(&worker).await? {
                    sleep(Duration::from_secs(2)).await
                }
            }
        }
        lease.cancel();
        Ok(())
    }
}
struct Listener {
    tcp: TcpListener,
    tls: TlsAcceptor,
    host: String,
}
impl Listener {
    async fn serve(&self, worker: &Worker, lease: &Lease) -> Result<()> {
        let mut active = JoinSet::new();
        while !lease.renewal_due()? {
            tokio::select! {
                _=lease.cancelled()=>return Err(Fault::Authority),
                _=sleep(Duration::from_secs(1))=>{},
                Some(_)=active.join_next(),if !active.is_empty()=>{},
                stream=self.tcp.accept(),if active.len()<16=>{
                    let (stream,_)=stream.map_err(unavailable)?;
                    let (db,lease,provider,host,tls)=(worker.db.clone(),lease.clone(),worker.provider.clone(),
                        self.host.clone(),self.tls.clone());
                    active.spawn(async move{
                        let _=timeout(Duration::from_secs(10),async move{
                            let Ok(encrypted)=tls.accept(stream).await else{return};
                            if encrypted.get_ref().1.server_name()!=Some(&host){return}
                            let service=service_fn(|req|{
                                let (db,lease,provider,host)=(db.clone(),lease.clone(),provider.clone(),host.clone());
                                async move{
                                    let result=accept(&db,&lease,&provider,&host,req).await;
                                    let mut response=Response::new(Empty::<Bytes>::new());
                                    *response.status_mut()=if matches!(result,Ok(true)){hyper::StatusCode::ACCEPTED}
                                        else{hyper::StatusCode::FORBIDDEN};
                                    response.headers_mut().insert("cache-control",hyper::header::HeaderValue::from_static("no-store"));
                                    Ok::<_,Infallible>(response)
                                }
                            });
                            let _=http1::Builder::new().keep_alive(false).max_headers(40).max_buf_size(16384)
                                .timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(3))
                                .serve_connection(TokioIo::new(encrypted),service).await;
                        }).await;
                    });
                }
            }
        }
        while active.join_next().await.is_some() {}
        Ok(())
    }
}
async fn accept(
    db: &Db,
    lease: &Lease,
    provider: &FileProvider,
    host: &str,
    req: Request<Incoming>,
) -> Result<bool> {
    let (meta, body) = req.into_parts();
    let headers = &meta.headers;
    let field = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if meta.method != hyper::Method::POST
        || meta.version != Version::HTTP_11
        || meta.uri.authority().is_some()
        || meta.uri.query().is_some()
        || field("host") != Some(host)
        || field("content-type") != Some("application/json")
        || headers.keys().any(|k| {
            headers.get_all(k).iter().count() != 1
                || k.as_str().starts_with("x-forwarded-")
                || matches!(
                    k.as_str(),
                    "cookie"
                        | "origin"
                        | "authorization"
                        | "transfer-encoding"
                        | "expect"
                        | "upgrade"
                        | "forwarded"
                        | "content-encoding"
                )
        })
        || !field("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .is_some_and(|n| (1..=1048576).contains(&n))
    {
        return Err(Fault::Forbidden);
    }
    let handle = meta
        .uri
        .path()
        .strip_prefix("/v1/webhooks/github/")
        .ok_or(Fault::Forbidden)?;
    let signature = field("x-hub-signature-256").ok_or(Fault::Forbidden)?;
    let data = Limited::new(body, 1_048_576)
        .collect()
        .await
        .map_err(unavailable)?;
    if data.trailers().is_some() {
        return Err(Fault::Forbidden);
    }
    let bytes = Zeroizing::new(data.to_bytes().to_vec());
    let worker = IntegrationWorker::new(db, lease, provider)?;
    callback(&worker, handle, &bytes, signature).await
}

pub async fn run(usage: Use) -> Result<()> {
    let role = match usage {
        Use::Git => "git",
        Use::Webhook => "webhook",
        _ => return Err(Fault::Forbidden),
    };
    let (worker, server) = Worker::start(role, usage).await?;
    let listener = match server {
        Some((addr, host)) => Some(Listener {
            tcp: TcpListener::bind(addr).await.map_err(unavailable)?,
            tls: TlsAcceptor::from(crate::install::tls()?),
            host,
        }),
        None => None,
    };
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(unavailable)?;
    loop {
        tokio::select! {
            _=stop.recv()=>return Ok(()),
            result=worker.cycle(listener.as_ref())=>{
                if result.is_err(){
                    eprintln!("integration paused");
                    sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }
}
