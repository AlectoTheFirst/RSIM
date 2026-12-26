use rsim_inventory::{pilot, security::Fault};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{path::Path, sync::Arc};
fn lost<T>(_: T) -> Fault {
    Fault::Authority
}
pub fn tls() -> Result<Arc<ServerConfig>, Fault> {
    let chain = pilot::credential(Path::new("/run/rsim/tls/chain.pem"))?;
    let key = pilot::credential(Path::new("/run/rsim/tls/key.pem"))?;
    let mut tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(lost)?
    .with_no_client_auth()
    .with_single_cert(
        CertificateDer::pem_slice_iter(&chain)
            .collect::<Result<Vec<_>, _>>()
            .map_err(lost)?,
        PrivateKeyDer::from_pem_slice(&key).map_err(lost)?,
    )
    .map_err(lost)?;
    tls.send_tls13_tickets = 0;
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(tls))
}
