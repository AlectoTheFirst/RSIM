//! The driver negotiates PostgreSQL over an in-memory stream.

use super::{Config, MakeRustlsConnect, endpoint, tls};
use base64::{Engine, engine::general_purpose::STANDARD};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls::{CertificateError, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio_postgres::tls::MakeTlsConnect;
use tokio_rustls::TlsAcceptor;

const HOST: &str = "primary.example.test";

struct Authority {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
}

impl Authority {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let root = params.self_signed(&key).unwrap();
        let encoded = STANDARD.encode(root.der().as_ref());
        Self {
            issuer: Issuer::new(params, key),
            pem: format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n"),
        }
    }

    fn server(&self, name: &str, expired: bool) -> TlsAcceptor {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        if expired {
            params.not_before = date_time_ymd(2000, 1, 1);
            params.not_after = date_time_ymd(2001, 1, 1);
        }
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }
}

async fn startup(mut stream: DuplexStream, server: Option<TlsAcceptor>) -> bool {
    assert_eq!(stream.read_u32().await.unwrap(), 8);
    assert_eq!(stream.read_u32().await.unwrap(), 80_877_103);
    let Some(server) = server else {
        stream.write_all(b"N").await.unwrap();
        // When the server refuses TLS the client must close before StartupMessage.
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        return false;
    };
    stream.write_all(b"S").await.unwrap();
    let Ok(mut secure) = server.accept(stream).await else {
        return false;
    };
    let length = secure.read_u32().await.unwrap();
    assert!((8..=4096).contains(&length));
    assert_eq!(secure.read_u32().await.unwrap(), 0x0003_0000);
    let mut params = vec![0; length as usize - 8];
    secure.read_exact(&mut params).await.unwrap();
    assert!(params.split(|b| *b == 0).any(|p| p == b"fixture_reader"));
    // AuthenticationOk and ReadyForQuery.
    secure
        .write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")
        .await
        .unwrap();
    secure.flush().await.unwrap();
    true
}

async fn handshake(
    connector: &mut MakeRustlsConnect,
    server: Option<TlsAcceptor>,
) -> Result<(), tokio_postgres::Error> {
    let mut config = Config::new();
    config.user("fixture_reader").host(HOST).dbname("fixture");
    let config = endpoint(config).unwrap();
    let tls = MakeTlsConnect::<DuplexStream>::make_tls_connect(connector, HOST).unwrap();
    let (client, peer) = duplex(64 * 1024);
    let (result, started) = tokio::join!(config.connect_raw(client, tls), startup(peer, server));
    assert_eq!(result.is_ok(), started);
    result.map(|_| ())
}

fn rejection(error: tokio_postgres::Error) -> CertificateError {
    let source = error.into_source().unwrap();
    let io = source.downcast_ref::<std::io::Error>().unwrap();
    let tls = io
        .get_ref()
        .unwrap()
        .downcast_ref::<rustls::Error>()
        .unwrap();
    let rustls::Error::InvalidCertificate(reason) = tls else {
        panic!("expected a certificate error");
    };
    reason.clone()
}

#[tokio::test]
async fn each_reconnect_checks_the_name_and_validity_of_the_new_certificate() {
    let ca = Authority::new("primary root");
    let mut connector = tls(Some(&ca.pem)).unwrap();
    handshake(&mut connector, Some(ca.server(HOST, false)))
        .await
        .unwrap();
    let wrong = ca.server("other.example.test", false);
    let error = handshake(&mut connector, Some(wrong)).await.unwrap_err();
    assert!(matches!(
        rejection(error),
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
    ));
    let error = handshake(&mut connector, Some(ca.server(HOST, true)))
        .await
        .unwrap_err();
    assert!(matches!(
        rejection(error),
        CertificateError::Expired | CertificateError::ExpiredContext { .. }
    ));
    handshake(&mut connector, Some(ca.server(HOST, false)))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_new_root_requires_a_new_trust_bundle() {
    let previous = Authority::new("previous root");
    let current = Authority::new("current root");
    let mut connector = tls(Some(&current.pem)).unwrap();
    handshake(&mut connector, Some(current.server(HOST, false)))
        .await
        .unwrap();
    let old = previous.server(HOST, false);
    let error = handshake(&mut connector, Some(old.clone()))
        .await
        .unwrap_err();
    assert_eq!(rejection(error), CertificateError::UnknownIssuer);
    let mut previous_connector = tls(Some(&previous.pem)).unwrap();
    handshake(&mut previous_connector, Some(old)).await.unwrap();
}

#[tokio::test]
async fn a_server_without_tls_receives_no_startup_message() {
    let ca = Authority::new("fixture root");
    let mut connector = tls(Some(&ca.pem)).unwrap();
    handshake(&mut connector, Some(ca.server(HOST, false)))
        .await
        .unwrap();
    let error = handshake(&mut connector, None).await.unwrap_err();
    assert_eq!(
        error.into_source().unwrap().to_string(),
        "server does not support TLS"
    );
}
