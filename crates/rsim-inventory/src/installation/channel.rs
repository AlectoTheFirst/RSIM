//! Private one-request identity channel. The authority owns the SQL login
//! and the journal. Only the API's authenticated local peer may use it.
use super::*;
use rsim_store::codec::cbor::{Decoder, Encoder};
use std::io::{Read, Write};

fn field<'a>(input: &mut Decoder<'a>, limit: usize) -> Result<&'a str> {
    std::str::from_utf8(input.bytes(limit).map_err(|_| Error::Forbidden)?)
        .map_err(|_| Error::Forbidden)
}

pub async fn exchange(db: &Db, journal: &mut Journal, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Box::pin(exchange_with_approvals(db, journal, bytes, None)).await
}

pub async fn exchange_with_approvals(
    db: &Db,
    journal: &mut Journal,
    bytes: &[u8],
    approvals: Option<&approvals::Approvals>,
) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() > 16384 {
        return Err(Error::Oversize);
    }
    let mut input = Decoder::new(bytes).map_err(|_| Error::Forbidden)?;
    input.record(70, 8).map_err(|_| Error::Forbidden)?;
    let source = Source(input.fixed().map_err(|_| Error::Forbidden)?);
    let op = input.uint().map_err(|_| Error::Forbidden)?;
    let name = field(&mut input, 256)?;
    let password = field(
        &mut input,
        if matches!(op, 20 | 21) { 14_336 } else { 4096 },
    )?;
    let credential = field(&mut input, 128)?;
    let nonce: [u8; 32] = input.fixed().map_err(|_| Error::Forbidden)?;
    input.finish().map_err(|_| Error::Forbidden)?;
    if nonce == [0; 32] || source.0 == [0; 32] {
        return Err(Error::Forbidden);
    }
    if matches!(op, 20 | 21) {
        // Allocate only the selected ceremony. Password and logout frames
        // never need space for federation metadata or a WebAuthn exchange.
        let reply = if op == 21 && credential.is_empty() {
            Box::pin(federation::exchange(db, journal, name, password.as_bytes())).await
        } else if op == 20 {
            Box::pin(access::exchange(
                db,
                journal,
                source,
                name,
                credential,
                password.as_bytes(),
                approvals,
            ))
            .await
        } else {
            return Err(Error::Forbidden);
        };
        let mut out = Encoder(Vec::with_capacity(16_384));
        out.record(71, 5);
        out.bytes(&nonce);
        match reply {
            Ok(data) => {
                out.uint(200);
                out.bytes(&data);
            }
            Err(error) => {
                out.uint(u64::from(error.http_status()));
                out.bytes(&[]);
            }
        }
        return Ok(Zeroizing::new(out.0));
    }
    let result = match op {
        10 if !credential.is_empty() => enroll(db, journal, source, credential, name, password)
            .await
            .map(|_| None),
        11 if credential.is_empty() => sign_in(db, journal, source, name, password).await.map(Some),
        12 if name.is_empty() && password.is_empty() && !credential.is_empty() => {
            logout(db, journal, source, credential).await.map(|()| None)
        }
        _ => Err(Error::Forbidden),
    };
    let (status, secret) = match result {
        Ok(v) => (204, v),
        Err(Error::MissingIdentity) => (401, None),
        Err(Error::Forbidden) => (403, None),
        Err(Error::Limited) => (429, None),
        Err(_) => (503, None),
    };
    let mut out = Encoder(Vec::with_capacity(128));
    out.record(71, 5);
    out.bytes(&nonce);
    out.uint(status);
    out.bytes(secret.as_ref().map_or("", Secret::expose).as_bytes());
    Ok(Zeroizing::new(out.0))
}

pub fn read(reader: &mut impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut size = [0; 4];
    reader.read_exact(&mut size).map_err(lost)?;
    let n = u32::from_be_bytes(size) as usize;
    if !(1..=16384).contains(&n) {
        return Err(Error::Oversize);
    }
    let mut buf = Zeroizing::new(vec![0; n]);
    reader.read_exact(&mut buf).map_err(lost)?;
    Ok(buf)
}

pub fn write(writer: &mut impl Write, response: &[u8]) -> Result<()> {
    if response.is_empty() || response.len() > 16384 {
        return Err(Error::Oversize);
    }
    writer
        .write_all(&(response.len() as u32).to_be_bytes())
        .map_err(lost)?;
    writer.write_all(response).map_err(lost)?;
    writer.flush().map_err(lost)
}
