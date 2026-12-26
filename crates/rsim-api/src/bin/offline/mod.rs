use rsim_api::recovery::Plan;
use rsim_inventory::{pilot, security::Fault};
use rsim_store::codec::sha256;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::Deserialize;
use std::{
    net::{SocketAddr, TcpStream},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub type Result<T> = std::result::Result<T, Fault>;

pub fn lost<T>(_: T) -> Fault {
    Fault::Authority
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub address: SocketAddr,
    pub peer: [u8; 32],
    pub approver: [u8; 32],
    pub plan: [u8; 32],
}

pub struct Identity {
    pub roots: RootCertStore,
    pub certs: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub plan: Plan,
}

pub fn check_window(plan: &Plan, until: u64) -> Result<()> {
    let c = plan.controls();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(lost)?
        .as_micros();
    if c.expires_us > until.saturating_mul(1_000_000)
        || !(u128::from(c.not_before_us)..u128::from(c.expires_us)).contains(&now)
    {
        return Err(Fault::Forbidden);
    }
    Ok(())
}

impl Endpoint {
    pub fn identity(&self, directory: &str, plan_file: &str) -> Result<Identity> {
        if self.address.port() != 8787
            || self.peer == [0; 32]
            || self.approver == [0; 32]
            || self.address.ip().is_multicast()
        {
            return Err(Fault::Forbidden);
        }
        let plan = Plan::verify(&pilot::credential(Path::new(plan_file))?, self.approver)?;
        if plan.digest() != self.plan {
            return Err(Fault::Forbidden);
        }
        let read = |name: &str| pilot::credential(&Path::new(directory).join(name));
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&read("ca.pem")?) {
            roots.add(cert.map_err(lost)?).map_err(lost)?;
        }
        let certs = CertificateDer::pem_slice_iter(&read("chain.pem")?)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(lost)?;
        if roots.is_empty() || sha256(certs.first().ok_or(Fault::Forbidden)?.as_ref()) == self.peer
        {
            return Err(Fault::Forbidden);
        }
        let key = PrivateKeyDer::from_pem_slice(&read("key.pem")?).map_err(lost)?;
        Ok(Identity {
            roots,
            certs,
            key,
            plan,
        })
    }
    pub fn check(
        &self,
        peer: Option<&[CertificateDer<'_>]>,
        protocol: Option<&[u8]>,
    ) -> Result<()> {
        let cert = peer.and_then(|c| c.first()).ok_or(Fault::Forbidden)?;
        if sha256(cert.as_ref()) != self.peer || protocol != Some(PROTOCOL) {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }
}
pub const PROTOCOL: &[u8] = b"rsim-verify/2";
pub fn limit(socket: &TcpStream, seconds: u64) -> Result<()> {
    socket
        .set_read_timeout(Some(Duration::from_secs(seconds)))
        .map_err(lost)?;
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(lost)
}
