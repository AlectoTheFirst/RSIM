use super::*;
use crate::{
    Db,
    db::witness::{connect, read},
    security::{AuthorityTuple, State},
};
use rsim_store::codec::sha256;
use serde::Deserialize;
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

fn unavailable<T>(_: T) -> Error {
    Error::Unavailable
}

pub struct Socket {
    endpoint: PathBuf,
    uid: u32,
    until: u64,
}

impl Socket {
    pub fn new(endpoint: PathBuf, uid: u32, until: u64) -> Result<Self> {
        if !endpoint.is_absolute() || [0, rustix::process::geteuid().as_raw()].contains(&uid) {
            return Err(Error::Invalid);
        }
        let socket = Self {
            endpoint,
            uid,
            until,
        };
        socket.check()?;
        Ok(socket)
    }
    fn check(&self) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(unavailable)?
            .as_secs();
        if now == 0 || now >= self.until {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

impl Receiver for Socket {
    async fn submit(&mut self, record: &Record) -> Result<[u8; 64]> {
        self.check()?;
        let mut stream = UnixStream::connect(&self.endpoint)
            .await
            .map_err(unavailable)?;
        if stream.peer_cred().map_err(unavailable)?.uid() != self.uid {
            return Err(Error::Integrity);
        }
        let bytes = record.encoded();
        stream
            .write_u32(bytes.len().try_into().map_err(unavailable)?)
            .await
            .map_err(unavailable)?;
        stream.write_all(bytes).await.map_err(unavailable)?;
        let mut signature = [0; 64];
        stream
            .read_exact(&mut signature)
            .await
            .map_err(unavailable)?;
        self.check()?;
        Ok(signature)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub endpoint: PathBuf,
    pub uid: u32,
    pub sink: [u8; 32],
    pub batch: u16,
}

impl Relay {
    pub fn delivery(&self, site: InstallationId, until: u64) -> Result<Delivery<Socket>> {
        if self.sink == [0; 32] || !(1..=256).contains(&self.batch) {
            return Err(Error::Invalid);
        }
        Ok(Delivery::new(
            site,
            self.sink,
            Socket::new(self.endpoint.clone(), self.uid, until)?,
        ))
    }

    /// The recovery audit identity has no authority login or journal key.
    pub async fn queue(&self, db: &Db, head: AuthorityTuple, until: u64) -> Result<[u8; 32]> {
        let mut worker = self.delivery(head.installation, until)?;
        worker
            .reconcile(db, head, self.batch, |socket| socket.check())
            .await
    }
}

impl<S: Receiver> Delivery<S> {
    /// Confirm both positions at the same witnessed recovery head after
    /// the receiver has durably acknowledged every item.
    pub async fn reconcile(
        &mut self,
        db: &Db,
        head: AuthorityTuple,
        batch: u16,
        check: impl Fn(&S) -> Result<()>,
    ) -> Result<[u8; 32]> {
        if head.state != State::Recovery
            || self.site != head.installation
            || !(1..=256).contains(&batch)
        {
            return Err(Error::Invalid);
        }
        check(&self.sink)?;
        let mut client = connect(db).await.map_err(unavailable)?;
        let mut report = b"rsim.recovery.queue.v2\0".to_vec();
        report.extend(crate::authority::initial_record(head));
        report.extend(self.verification_key);
        for lane in [Stream::Denial, Stream::Activity] {
            loop {
                check(&self.sink)?;
                if read(&client, head).await.map_err(unavailable)?.0 != head {
                    return Err(Error::Stale);
                }
                if self.deliver(&mut client, lane, batch).await? == 0 {
                    break;
                }
            }
            let cursor = progress(&client, head.installation, lane).await?;
            cursor.check(true)?;
            if cursor.reserved != 0 || cursor.alert()? {
                return Err(Error::Unconfirmed);
            }
            report.push(lane as u8);
            for n in [
                cursor.tail,
                cursor.acknowledged,
                cursor.reclaimed,
                cursor.last_confirmed_us,
            ] {
                report.extend(n.to_be_bytes());
            }
        }
        if read(&client, head).await.map_err(unavailable)?.0 != head {
            return Err(Error::Stale);
        }
        check(&self.sink)?;
        Ok(sha256(&report))
    }
}
