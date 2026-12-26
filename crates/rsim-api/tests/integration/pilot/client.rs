//! Each request traverses the actual TLS listener, HTTP service and lease
//! gate. The setup, login and logout calls cross the Unix identity channel.
#[path = "relogin.rs"]
mod relogin;
#[path = "renewal.rs"]
mod renewal;
use super::*;
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use rsim_api::{
    install::{Pilot, UnixExchange},
    server::{PilotService, query_exchange},
    twins::Twins,
};
use rsim_contract::twin::snapshot_name;
use rsim_inventory::{
    audit::{Admission, Capacity},
    lease::Lease,
};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use std::os::unix::fs::MetadataExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener},
    sync::watch,
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

pub(super) struct Api {
    tls: Arc<ServerConfig>,
    connector: TlsConnector,
    listener: TcpListener,
    identity: UnixListener,
    service: PilotService,
    twins: Arc<Twins>,
    lease: watch::Sender<Option<Lease>>,
    _directory: tempfile::TempDir,
}

impl Api {
    pub async fn new(db: &Db) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["pilot.example".to_owned()]).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let versions = &[&rustls::version::TLS13];
        let mut trust = RootCertStore::empty();
        trust.add(cert.cert.der().clone()).unwrap();
        let mut tls = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        tls.alpn_protocols.push(b"http/1.1".to_vec());
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(trust)
            .with_no_client_auth();
        let directory = tempfile::tempdir().unwrap();
        let socket = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("identity.sock");
        let identity = UnixListener::bind(&socket).unwrap();
        rsim_test_support::security::installation::identity_socket(&socket).unwrap();
        let uid = socket.metadata().unwrap().uid();
        let authority = UnixExchange::new(socket, uid).unwrap();
        let limits = Admission::new(|_| Capacity {
            connections: 4,
            max_bytes: 1_048_576,
            max_weight: 4,
            per_source: 2,
            per_subject: 2,
        })
        .unwrap();
        let twins = Arc::new(Twins::default());
        let (lease, selected) = watch::channel(None);
        let service = PilotService::new(
            Pilot::new("pilot.example", limits).unwrap(),
            authority,
            db.reopen(),
            twins.clone(),
            selected,
            4,
        )
        .unwrap();
        Self {
            tls: Arc::new(tls),
            connector: TlsConnector::from(Arc::new(client)),
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            identity,
            service,
            twins,
            lease,
            _directory: directory,
        }
    }

    async fn request(
        &self,
        route: &str,
        body: Value,
        cookie: Option<&str>,
        expected: u16,
    ) -> (Option<String>, Value, [u8; 32]) {
        let addr = self.listener.local_addr().unwrap();
        let server = async {
            let (stream, _) = self.listener.accept().await.unwrap();
            query_exchange(stream, self.tls.clone(), &self.service)
                .await
                .unwrap();
        };
        let client = async {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let socket = self
                .connector
                .connect("pilot.example".try_into().unwrap(), tcp)
                .await
                .unwrap();
            let (mut client, connection) = http1::handshake(TokioIo::new(socket)).await.unwrap();
            let task = tokio::spawn(connection);
            let mut req = Request::post(format!("/v1/{route}"))
                .header("Host", "pilot.example")
                .header("Origin", "https://pilot.example")
                .header("Content-Type", "application/json")
                .header("Connection", "close");
            if let Some(value) = cookie {
                req = req.header("Cookie", value);
            }
            let bytes = if body.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&body).unwrap()
            };
            let response = client
                .send_request(req.body(Full::new(Bytes::from(bytes))).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), expected, "{route}");
            assert_eq!(response.headers()["cache-control"], "no-store");
            let returned = response.headers().get("set-cookie").map(|value| {
                let raw = value.to_str().unwrap();
                for flag in ["Secure", "HttpOnly", "SameSite=Strict"] {
                    assert!(raw.contains(flag));
                }
                raw.split(';').next().unwrap().to_owned()
            });
            assert_eq!(
                returned.is_some(),
                matches!(route, "auth/login" | "auth/logout")
            );
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            drop(client);
            task.await.unwrap().unwrap();
            let data = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            };
            (returned, data, sha256(&bytes))
        };
        tokio::join!(server, client).1
    }

    pub async fn authenticate(
        &self,
        site: &Site,
        log: &mut Journal,
        route: &str,
        body: Value,
        cookie: Option<&str>,
    ) -> Option<String> {
        self.exchange(&site.authority, log, route, body, cookie)
            .await
    }

    pub async fn exchange(
        &self,
        db: &Db,
        log: &mut Journal,
        route: &str,
        body: Value,
        cookie: Option<&str>,
    ) -> Option<String> {
        let authority = async {
            let (mut socket, _) = self.identity.accept().await.unwrap();
            let length = socket.read_u32().await.unwrap() as usize;
            assert!((1..=16_384).contains(&length));
            let mut packet = Zeroizing::new(vec![0; length]);
            socket.read_exact(&mut packet).await.unwrap();
            let reply = installation::channel::exchange(db, log, &packet)
                .await
                .unwrap();
            socket.write_u32(reply.len() as u32).await.unwrap();
            socket.write_all(&reply).await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(12), async {
            let (_, response) = tokio::join!(authority, self.request(route, body, cookie, 204));
            response.0
        })
        .await
        .unwrap()
    }

    pub async fn load(&self, site: &Site, journal: &Journal, boot: u8) {
        self.retire();
        let live = super::open(site, journal, boot, PinKind::Read).await;
        self.install(live).await;
    }

    pub async fn install(&self, live: Live) {
        let lease = live.pin.lease().clone();
        self.twins
            .preload(live.pin, live.store, live.access)
            .await
            .unwrap();
        self.lease.send(Some(lease)).unwrap();
    }

    pub fn retire(&self) {
        if let Some(old) = self.lease.send_replace(None) {
            old.cancel();
        }
        self.twins.invalidate();
    }

    pub async fn denied(&self, cookie: Option<&str>) {
        self.request("twins/status", Value::Null, cookie, 401).await;
    }

    pub async fn verify(&self, cookie: &str, estate: &Value, count: usize) -> Vec<[u8; 32]> {
        let rows = &estate["answers"].as_array().unwrap()[..count];
        let name = |row: &Value| snapshot_name(row["time_ms"].as_u64().unwrap());
        let current = rows.last().map(name);
        let previous = rows.iter().rev().nth(1).map(name);
        let cookie = Some(cookie);
        let (_, status, status_digest) =
            self.request("twins/status", Value::Null, cookie, 200).await;
        assert_eq!(
            status,
            json!({"current":current,"previous":previous,"newest":current,"stale":false})
        );
        let mut commitments = vec![status_digest];
        if count == 0 {
            self.request("twins/query", json!({"query":estate["query"]}), cookie, 404)
                .await;
        }
        for row in rows.iter().rev().take(2) {
            for neighbor in [false, true] {
                let mut query = estate["query"].clone();
                if neighbor {
                    query["destination.ip"] = estate["neighbor"]["destination.ip"].clone();
                }
                let body = json!({"query":query,"snapshot":name(row)});
                let (_, point, point_digest) = self.request("twins/query", body, cookie, 200).await;
                assert_eq!(point["served"], name(row));
                assert_eq!(point["stale"], false);
                let branches = point["answer"]["answer"]["branches"].as_array().unwrap();
                assert_eq!(branches.len(), 1);
                let branch = &branches[0];
                assert_eq!(
                    &branch["verdict"]["kind"],
                    if neighbor {
                        &estate["neighbor"]["verdict"]
                    } else {
                        &row["verdict"]
                    }
                );
                if !neighbor {
                    assert!(branch["steps"].as_array().unwrap().iter().any(|step| {
                        step["provenance"].as_array().is_some_and(|spans| {
                            spans.iter().any(|span| {
                                span["file"]
                                    .as_str()
                                    .is_some_and(|file| file.starts_with("r1/config@"))
                                    && span["first_line"] == row["line"]
                                    && span["last_line"] == row["line"]
                            })
                        })
                    }));
                }
                commitments.push(point_digest);
            }
        }
        commitments
    }
}
