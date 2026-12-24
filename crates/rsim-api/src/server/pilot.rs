//! Serve a single authorized request from the isolated TLS terminator.
//! The query permit stays live through the last nonblocking socket write.
use super::{Request, exchange, output::Permit};
use crate::{
    install::{Pilot, Reply, refusal},
    twins::Twins,
};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use rsim_inventory::{Db, lease::Lease, security::Fault};
use std::io::{self, ErrorKind};
use std::sync::OnceLock;
use tokio::net::TcpStream;

#[derive(Clone, Copy)]
struct Writer<'a, 'pilot> {
    lease: &'a Lease,
    reply: &'a OnceLock<Reply<'pilot>>,
}

impl Permit for Writer<'_, '_> {
    fn check(&self) -> io::Result<()> {
        self.lease
            .check()
            .map_err(|_| ErrorKind::PermissionDenied)?;
        if let Some(reply) = self.reply.get() {
            reply.check().map_err(|_| ErrorKind::PermissionDenied)?;
        }
        Ok(())
    }
    fn accepted(&self, n: usize) {
        self.lease.record_handoff(n);
    }
}

async fn read(request: hyper::Request<Incoming>, peer: std::net::IpAddr) -> Result<Request, Fault> {
    let (parts, body) = request.into_parts();
    if parts.uri.authority().is_some()
        || parts.uri.query().is_some()
        || parts.uri.scheme().is_some()
    {
        return Err(Fault::Forbidden);
    }
    let mut headers = std::collections::BTreeMap::new();
    for (name, value) in &parts.headers {
        let value = value.to_str().map_err(|_| Fault::Forbidden)?;
        if headers
            .insert(name.as_str().to_owned(), value.to_owned())
            .is_some()
        {
            return Err(Fault::Forbidden);
        }
    }
    let input = Limited::new(body, 1_048_576).collect();
    let body = tokio::time::timeout(super::BODY_READ_TIMEOUT, input)
        .await
        .map_err(|_| Fault::Authority)?
        .map_err(|_| Fault::Oversize)?
        .to_bytes()
        .to_vec();
    Ok(Request {
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        query: vec![],
        headers,
        body,
        peer: Some(peer),
    })
}

/// Only the query and status policy uses this connection. The listener must
/// separately verify its TLS boundary and enforce the connection budget.
pub async fn query_exchange(
    stream: TcpStream,
    pilot: &Pilot,
    db: &Db,
    lease: &Lease,
    twins: &Twins,
) -> io::Result<()> {
    if lease.service() != "rsim_api"
        || lease.key().purpose != rsim_inventory::custody::Purpose::Store
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let peer = stream.peer_addr()?.ip();
    let reply = OnceLock::new();
    let gate = Writer {
        lease,
        reply: &reply,
    };
    let result = exchange(stream, gate, lease.cancelled(), |incoming| async {
        let request = match read(incoming, peer).await {
            Ok(request) => request,
            Err(error) => return Ok(refusal(error)),
        };
        gate.check()?;
        let mut pending = match pilot.query(db, lease, twins, &request).await {
            Ok(reply) => reply,
            Err(error) => return Ok(refusal(error)),
        };
        let response = match pending
            .revalidate()
            .await
            .and_then(|_| pending.take_response())
        {
            Ok(response) => response,
            Err(_) => {
                let _ = pending.finish(false).await;
                return Err(ErrorKind::PermissionDenied.into());
            }
        };
        reply.set(pending).map_err(|_| ErrorKind::InvalidData)?;
        gate.check()?;
        Ok(response)
    })
    .await;
    if let Some(pending) = reply.into_inner() {
        pending
            .finish(result.is_ok())
            .await
            .map_err(|_| ErrorKind::ConnectionAborted)?;
    }
    result
}
