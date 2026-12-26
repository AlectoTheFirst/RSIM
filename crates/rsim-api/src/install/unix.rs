//! One credential exchange per private socket. Check the kernel peer before
//! sending any credential. A reply is valid only on its originating request.
use super::{Credentials, Exchange, Fault, Result, Secret, Source};
use aws_lc_rs::rand::{SystemRandom, generate};
use rsim_store::codec::cbor::{Decoder, Encoder};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

pub struct UnixExchange {
    path: PathBuf,
    uid: u32,
}

fn unavailable<T>(_: T) -> Fault {
    Fault::Authority
}

impl UnixExchange {
    pub fn new(path: PathBuf, uid: u32) -> io::Result<Self> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self { path, uid })
    }

    async fn request(
        &self,
        source: Source,
        credentials: Credentials<'_>,
    ) -> Result<Option<Secret>> {
        let (action, name, password, credential) = match credentials {
            Credentials::Setup {
                credential,
                name,
                password,
            } => (10, name, Some(password), credential),
            Credentials::SignIn { name, password } => (11, name, Some(password), ""),
            Credentials::SignOut { session } => (12, "", None, session),
        };
        let (nonce, reply) = self
            .roundtrip(source, action, name, password, credential)
            .await?;
        decode(&reply, action, nonce)
    }

    async fn roundtrip(
        &self,
        source: Source,
        action: u64,
        name: &str,
        body: Option<&str>,
        credential: &str,
    ) -> Result<([u8; 32], Zeroizing<Vec<u8>>)> {
        let path = self.path.clone();
        let uid = self.uid;
        let allowed = tokio::task::spawn_blocking(move || {
            let metadata = std::fs::symlink_metadata(&path).map_err(unavailable)?;
            if !metadata.file_type().is_socket()
                || metadata.uid() != uid
                || metadata.mode() & 0o007 != 0
                || path.canonicalize().map_err(unavailable)? != path
            {
                return Err(Fault::Authority);
            }
            Ok(())
        })
        .await
        .map_err(unavailable)?;
        allowed?;
        let mut stream = UnixStream::connect(&self.path).await.map_err(unavailable)?;
        if stream.peer_cred().map_err(unavailable)?.uid() != uid {
            return Err(Fault::Authority);
        }
        let nonce: [u8; 32] = generate(&SystemRandom::new())
            .map_err(unavailable)?
            .expose();
        let body = body.map(str::as_bytes).unwrap_or_default();
        // A single reserved allocation keeps the secret fields in the
        // buffer that is cleared on cancellation and completion.
        if name.len() > 256
            || body.len()
                > (if matches!(action, 20 | 21) {
                    14_336
                } else {
                    4096
                })
            || credential.len() > 128
        {
            return Err(Fault::Oversize);
        }
        let mut e = Encoder(Vec::with_capacity(16 * 1024));
        e.record(70, 8);
        e.bytes(&source.digest());
        e.uint(action);
        e.bytes(name.as_bytes());
        e.bytes(body);
        e.bytes(credential.as_bytes());
        e.bytes(&nonce);
        let wire = Zeroizing::new(e.0);
        stream
            .write_u32(wire.len() as u32)
            .await
            .map_err(unavailable)?;
        stream.write_all(&wire).await.map_err(unavailable)?;
        drop(wire);
        stream.shutdown().await.map_err(unavailable)?;
        let len = stream.read_u32().await.map_err(unavailable)? as usize;
        if !(1..=if matches!(action, 20 | 21) {
            16_384
        } else {
            256
        })
            .contains(&len)
        {
            return Err(Fault::Authority);
        }
        let mut reply = Zeroizing::new(vec![0; len]);
        stream.read_exact(&mut reply).await.map_err(unavailable)?;
        Ok((nonce, reply))
    }
}

fn decode(reply: &[u8], action: u64, nonce: [u8; 32]) -> Result<Option<Secret>> {
    let mut d = Decoder::new(reply).map_err(unavailable)?;
    d.record(71, 5).map_err(unavailable)?;
    if d.fixed::<32>().map_err(unavailable)? != nonce {
        return Err(Fault::Authority);
    }
    let status = d.uint().map_err(unavailable)?;
    let value = d.bytes(64).map_err(unavailable)?;
    d.finish().map_err(unavailable)?;
    match (status, action, value.is_empty()) {
        (204, 11, false) => Secret::from_session(std::str::from_utf8(value).map_err(unavailable)?)
            .map(Some)
            .map_err(unavailable),
        (204, 10 | 12, true) => Ok(None),
        (401, _, true) => Err(Fault::MissingIdentity),
        (403, _, true) => Err(Fault::Forbidden),
        (429, _, true) => Err(Fault::Limited),
        _ => Err(Fault::Authority),
    }
}

impl Exchange for UnixExchange {
    async fn control(
        &self,
        source: Source,
        origin: &str,
        credential: &str,
        body: &[u8],
        action: u64,
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        if !matches!(action, 20 | 21) {
            return Err(Fault::Forbidden);
        }
        let request = std::str::from_utf8(body).map_err(|_| Fault::Forbidden)?;
        let (nonce, reply) = tokio::time::timeout(
            Duration::from_secs(10),
            self.roundtrip(source, action, origin, Some(request), credential),
        )
        .await
        .map_err(unavailable)??;
        let mut d = Decoder::new(&reply).map_err(unavailable)?;
        d.record(71, 5).map_err(unavailable)?;
        if d.fixed::<32>().map_err(unavailable)? != nonce {
            return Err(Fault::Authority);
        }
        let status = d.uint().map_err(unavailable)?;
        let bytes = d.bytes(15_000).map_err(unavailable)?;
        d.finish().map_err(unavailable)?;
        match status {
            200 => crate::sso::claims::object(bytes).ok_or(Fault::Authority),
            401 => Err(Fault::MissingIdentity),
            403 => Err(Fault::Forbidden),
            429 => Err(Fault::Limited),
            _ => Err(Fault::Authority),
        }
    }

    async fn authenticate(
        &self,
        source: Source,
        credentials: Credentials<'_>,
    ) -> Result<Option<Secret>> {
        tokio::time::timeout(Duration::from_secs(10), self.request(source, credentials))
            .await
            .map_err(unavailable)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    fn response(nonce: [u8; 32], status: u64, body: &[u8]) -> Vec<u8> {
        let mut e = Encoder(Vec::new());
        e.record(71, 5);
        e.bytes(&nonce);
        e.uint(status);
        e.bytes(body);
        e.0
    }

    #[test]
    fn credentials_only_on_matching_login_success() {
        let nonce = generate(&SystemRandom::new()).unwrap().expose();
        let value = [b'a'; 64];
        let reply = response(nonce, 204, &value);
        assert!(decode(&reply, 11, nonce).unwrap().is_some());
        let mut wrong = nonce;
        wrong[0] ^= 1;
        assert!(decode(&reply, 11, wrong).is_err());
        assert!(decode(&reply, 10, nonce).is_err());
        assert!(decode(&reply, 12, nonce).is_err());
        assert!(decode(&response(nonce, 204, &[b'x'; 64]), 11, nonce).is_err());
        assert!(decode(&response(nonce, 204, &[]), 11, nonce).is_err());
        assert!(decode(&response(nonce, 403, &value), 11, nonce).is_err());
        assert!(matches!(
            decode(&response(nonce, 429, &[]), 11, nonce),
            Err(Fault::Limited)
        ));
    }

    #[tokio::test]
    async fn private_socket_binds_source_and_nonce() {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().canonicalize().unwrap().join("exchange");
        let listener = UnixListener::bind(&path).unwrap();
        // Keep the process umask shared by concurrent tests unchanged.
        rustix::fs::chmodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::Mode::from_raw_mode(0o660),
            rustix::fs::AtFlags::empty(),
        )
        .unwrap();
        let uid = path.metadata().unwrap().uid();
        let source = Source::peer("192.0.2.1".parse().unwrap());
        let client = UnixExchange::new(path.clone(), uid).unwrap();
        let (password, _) = rsim_inventory::new_secret("").unwrap();
        let login = || Credentials::SignIn {
            name: "fixture",
            password: &password,
        };
        let other = UnixExchange::new(path, uid.wrapping_add(1)).unwrap();
        assert!(matches!(
            other.authenticate(source, login()).await,
            Err(Fault::Authority)
        ));
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let size = stream.read_u32().await.unwrap() as usize;
            assert!(size <= 16384);
            let mut bytes = vec![0; size];
            stream.read_exact(&mut bytes).await.unwrap();
            let mut d = Decoder::new(&bytes).unwrap();
            d.record(70, 8).unwrap();
            assert_eq!(d.fixed::<32>().unwrap(), source.digest());
            assert_eq!(d.uint().unwrap(), 11);
            assert_eq!(d.bytes(32).unwrap(), b"fixture");
            assert_eq!(d.bytes(64).unwrap(), password.as_bytes());
            assert!(d.bytes(0).unwrap().is_empty());
            let nonce = d.fixed::<32>().unwrap();
            d.finish().unwrap();
            let out = response(nonce, 204, &[b'a'; 64]);
            stream.write_u32(out.len() as u32).await.unwrap();
            stream.write_all(&out).await.unwrap();
        };
        let (reply, ()) = tokio::join!(client.authenticate(source, login()), server);
        assert!(reply.unwrap().is_some());
    }
}
