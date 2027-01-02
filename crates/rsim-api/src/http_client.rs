//! The outbound HTTP/1.1 client of the SSO flows and of the Git sync: one
//! request on its own connection, with no redirect, a limit of the response
//! body and a timeout of the connect and the exchange.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::{Host, Url};

/// The timeout of the connect and of the exchange of one request.
pub const TIMEOUT: Duration = Duration::from_secs(15);

/// The `User-Agent` of each request.
const USER_AGENT: &str = concat!("rsim-api/", env!("CARGO_PKG_VERSION"));

/// The roots that a TLS server certificate must chain to.
#[derive(Clone, Copy, Debug)]
pub enum Trust<'a> {
    /// The roots of `webpki-roots`.
    Public,
    /// The certificates of a PEM file.
    File(&'a str),
    /// The certificates of a PEM text.
    Pem(&'a str),
}

/// The URLs that a request can go to.
#[derive(Clone, Copy, Debug)]
pub enum Policy<'a> {
    /// HTTPS to any host, and plain HTTP to a loopback host.
    Any,
    /// HTTPS to the host `host` only, which is no loopback, link-local or
    /// private IP address. With `test`, a loopback host is allowed, also
    /// over plain HTTP.
    Pinned { host: &'a str, test: bool },
}

/// One request.
#[derive(Clone, Debug)]
pub struct Call<'a> {
    pub method: &'a str,
    pub url: &'a str,
    /// Extra headers. An `accept` header replaces `application/json`.
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Option<Vec<u8>>,
    pub trust: Trust<'a>,
    pub policy: Policy<'a>,
    /// The largest response body in bytes.
    pub max_body: usize,
}

/// One response, with the header names in lower case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// True for a loopback host: `localhost`, `127.0.0.0/8` or `::1`.
fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(a) => a.is_loopback(),
        Host::Ipv6(a) => a.is_loopback(),
    }
}

/// True for an address that a pinned request does not go to: loopback,
/// link-local, private, shared, unspecified or broadcast, and the IPv6
/// unique local addresses and the IPv4-mapped forms of these.
pub fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [b0, b1, ..] = a.octets();
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || (b0 == 100 && (64..128).contains(&b1))
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_internal(IpAddr::V4(v4));
            }
            let s0 = a.segments()[0];
            a.is_loopback()
                || a.is_unspecified()
                || (s0 & 0xfe00) == 0xfc00
                || (s0 & 0xffc0) == 0xfe80
        }
    }
}

/// Refuses a URL that `policy` does not allow. True for a URL of HTTPS.
pub fn check(url: &Url, policy: Policy<'_>) -> Result<bool, String> {
    let host = url
        .host()
        .ok_or_else(|| "the URL has no host".to_string())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the URL has a user or a password".into());
    }
    match policy {
        Policy::Any => match url.scheme() {
            "https" => Ok(true),
            "http" if is_loopback(&host) => Ok(false),
            "http" => Err("plain HTTP is only permitted for loopback hosts".into()),
            other => Err(format!("unsupported URL scheme {other}")),
        },
        Policy::Pinned { host: pinned, test } => {
            let name = url.host_str().unwrap_or_default();
            if !name.eq_ignore_ascii_case(pinned) {
                return Err(format!("the host {name} is not the host {pinned}"));
            }
            let tls = match url.scheme() {
                "https" => true,
                "http" if test && is_loopback(&host) => false,
                other => return Err(format!("the scheme {other} is not https")),
            };
            if test && is_loopback(&host) {
                return Ok(tls);
            }
            let ip = match host {
                Host::Ipv4(a) => Some(IpAddr::V4(a)),
                Host::Ipv6(a) => Some(IpAddr::V6(a)),
                Host::Domain(d) if d.eq_ignore_ascii_case("localhost") => {
                    return Err("the host localhost is a loopback host".into());
                }
                Host::Domain(_) => None,
            };
            if let Some(ip) = ip.filter(|ip| is_internal(*ip)) {
                return Err(format!("the address {ip} is internal"));
            }
            Ok(tls)
        }
    }
}

fn tls_connector(trust: Trust<'_>) -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    let pem = match trust {
        Trust::Public => None,
        Trust::File(path) => {
            let pem =
                std::fs::read(path).map_err(|e| format!("failed to read ca_file {path}: {e}"))?;
            Some((pem, path.to_string()))
        }
        Trust::Pem(text) => Some((text.as_bytes().to_vec(), "the CA PEM".to_string())),
    };
    match pem {
        Some((pem, what)) => {
            let mut added = 0usize;
            for cert in CertificateDer::pem_slice_iter(&pem) {
                let der = cert.map_err(|e| format!("invalid PEM certificate in {what}: {e}"))?;
                roots
                    .add(der)
                    .map_err(|e| format!("invalid CA certificate in {what}: {e}"))?;
                added += 1;
            }
            if added == 0 {
                return Err(format!("no certificates found in {what}"));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS protocol config error: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Sends one request and reads its response.
pub async fn send(call: &Call<'_>) -> Result<Reply, String> {
    let parsed = Url::parse(call.url).map_err(|e| format!("invalid URL: {e}"))?;
    let use_tls = check(&parsed, call.policy)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL has no host".to_string())?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "URL has no port".to_string())?;
    let authority = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let mut path_and_query = parsed.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let req_method = hyper::Method::from_bytes(call.method.as_bytes())
        .map_err(|e| format!("invalid method: {e}"))?;
    let has = |name: &str| {
        call.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    };
    let mut builder = hyper::Request::builder()
        .method(req_method)
        .uri(&path_and_query)
        .header("host", &authority)
        .header("connection", "close");
    if !has("accept") {
        builder = builder.header("accept", "application/json");
    }
    if !has("user-agent") {
        builder = builder.header("user-agent", USER_AGENT);
    }
    for (k, v) in call.headers {
        builder = builder.header(*k, *v);
    }
    let payload = call.body.clone().unwrap_or_default();
    if !payload.is_empty() {
        builder = builder.header("content-length", payload.len().to_string());
    }
    let request = builder
        .body(Full::new(Bytes::from(payload)))
        .map_err(|e| format!("failed to build HTTP request: {e}"))?;

    // An IPv6 literal keeps its brackets in the address of the connect.
    let addr = match parsed.host() {
        Some(Host::Ipv6(a)) => format!("[{a}]:{port}"),
        _ => format!("{host}:{port}"),
    };
    let max = call.max_body;
    let trust = call.trust;
    let work = async {
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("TCP connect to {addr} failed: {e}"))?;
        let resp = if use_tls {
            let connector = tls_connector(trust)?;
            let name = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let server_name = ServerName::try_from(name)
                .map_err(|e| format!("invalid TLS server name {host}: {e}"))?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("TLS handshake to {addr} failed: {e}"))?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| format!("HTTP/1.1 handshake failed: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(request)
                .await
                .map_err(|e| format!("HTTP request failed: {e}"))?
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| format!("HTTP/1.1 handshake failed: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(request)
                .await
                .map_err(|e| format!("HTTP request failed: {e}"))?
        };
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                Some((
                    k.as_str().to_ascii_lowercase(),
                    v.to_str().ok()?.to_string(),
                ))
            })
            .collect();
        let body = Limited::new(resp.into_body(), max)
            .collect()
            .await
            .map_err(|_| format!("the response body is larger than {max} bytes or broken"))?
            .to_bytes()
            .to_vec();
        Ok::<Reply, String>(Reply {
            status,
            headers,
            body,
        })
    };

    tokio::time::timeout(TIMEOUT, work)
        .await
        .map_err(|_| "outbound HTTP request timed out".to_string())?
}

/// The largest response body of an OIDC discovery, JWKS, token and
/// userinfo request.
const MAX_SSO_BODY: usize = 2 * 1024 * 1024;

/// Sends one request of an SSO flow under [`Policy::Any`], with the CA
/// certificates of the PEM file `ca_file` or the public roots.
pub(crate) async fn sso_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
    ca_file: Option<&str>,
) -> Result<(u16, Vec<u8>), String> {
    let trust = match ca_file.map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => Trust::File(path),
        None => Trust::Public,
    };
    let reply = send(&Call {
        method,
        url,
        headers,
        body,
        trust,
        policy: Policy::Any,
        max_body: MAX_SSO_BODY,
    })
    .await?;
    Ok((reply.status, reply.body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn the_policy_any_allows_https_and_plain_http_to_loopback() {
        assert_eq!(
            check(&url("https://idp.example.com/x"), Policy::Any),
            Ok(true)
        );
        assert_eq!(check(&url("http://127.0.0.1:9/x"), Policy::Any), Ok(false));
        assert_eq!(check(&url("http://localhost/x"), Policy::Any), Ok(false));
        assert!(check(&url("http://idp.example.com/x"), Policy::Any).is_err());
        assert!(check(&url("ftp://idp.example.com/x"), Policy::Any).is_err());
    }

    #[test]
    fn a_pinned_request_goes_only_to_its_host_over_https() {
        crate::cases::check!(
            a_pinned_request_goes_only_to_its_host_over_https_case,
            a_pinned_request_in_test_mode_allows_plain_http_to_loopback,
        );
    }

    fn a_pinned_request_goes_only_to_its_host_over_https_case() {
        let p = Policy::Pinned {
            host: "api.github.com",
            test: false,
        };
        assert_eq!(check(&url("https://api.github.com/repos"), p), Ok(true));
        assert_eq!(check(&url("https://API.github.com/repos"), p), Ok(true));
        assert!(check(&url("http://api.github.com/repos"), p).is_err());
        assert!(check(&url("https://evil.example.com/repos"), p).is_err());
        assert!(check(&url("https://user:pw@api.github.com/repos"), p).is_err());
        for internal in [
            "https://127.0.0.1/",
            "https://10.1.2.3/",
            "https://172.16.0.1/",
            "https://192.168.1.1/",
            "https://169.254.169.254/",
            "https://100.64.0.1/",
            "https://0.0.0.0/",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://[fd00::1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://localhost/",
        ] {
            let u = url(internal);
            let host = u.host_str().unwrap().to_string();
            let p = Policy::Pinned {
                host: &host,
                test: false,
            };
            assert!(check(&u, p).is_err(), "{internal}");
        }
        let doc = url("https://203.0.113.7/");
        let p = Policy::Pinned {
            host: "203.0.113.7",
            test: false,
        };
        assert_eq!(check(&doc, p), Ok(true));
    }

    fn a_pinned_request_in_test_mode_allows_plain_http_to_loopback() {
        let p = Policy::Pinned {
            host: "127.0.0.1",
            test: true,
        };
        assert_eq!(check(&url("http://127.0.0.1:8080/x"), p), Ok(false));
        assert_eq!(check(&url("https://127.0.0.1:8443/x"), p), Ok(true));
        let p = Policy::Pinned {
            host: "169.254.169.254",
            test: true,
        };
        assert!(check(&url("https://169.254.169.254/x"), p).is_err());
        assert!(check(&url("http://127.0.0.2:8080/x"), p).is_err());
        let p = Policy::Pinned {
            host: "192.0.2.1",
            test: true,
        };
        assert!(check(&url("http://192.0.2.1/x"), p).is_err());
    }

    #[test]
    fn a_request_reads_the_status_the_headers_and_a_limited_body() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut s, _) = listener.accept().await.unwrap();
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap();
                    let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    assert!(head.contains("user-agent: rsim-api/"), "{head}");
                    assert!(head.contains("accept: application/vnd.test"), "{head}");
                    let body = "0123456789";
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"abc\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    s.write_all(reply.as_bytes()).await.unwrap();
                }
            });
            let u = format!("http://{addr}/x");
            let call = Call {
                method: "GET",
                url: &u,
                headers: &[("accept", "application/vnd.test")],
                body: None,
                trust: Trust::Public,
                policy: Policy::Pinned {
                    host: "127.0.0.1",
                    test: true,
                },
                max_body: 64,
            };
            let r = send(&call).await.unwrap();
            assert_eq!(r.status, 200);
            assert_eq!(r.header("etag"), Some("\"abc\""));
            assert_eq!(r.body, b"0123456789");
            let small = Call { max_body: 4, ..call };
            let e = send(&small).await.unwrap_err();
            assert!(e.contains("larger than 4 bytes"), "{e}");
        });
    }
}
