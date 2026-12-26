//! An independent audit receiver retains an exact event and lane position
//! before returning the message that the sink signs.
use super::{Error, InstallationId, Record, Result};
use crate::custody::Mount;
use rsim_store::codec::{cbor::Decoder, sha256};

pub struct Retention {
    mount: Mount,
    site: InstallationId,
    _lock: std::fs::File,
}

struct Index {
    lane: Vec<u8>,
    sequence: u64,
    event: Option<[u8; 16]>,
    heartbeat: Option<u64>,
}

fn invalid<T>(_: T) -> Error {
    Error::Integrity
}
fn required(value: bool) -> Result<()> {
    if value { Ok(()) } else { Err(Error::Integrity) }
}

fn positive(d: &mut Decoder<'_>) -> Result<u64> {
    let n = d.uint().map_err(invalid)?;
    required(n > 0 && n <= i64::MAX as u64)?;
    Ok(n)
}

fn event_id(d: &mut Decoder<'_>) -> Result<[u8; 16]> {
    let id = d.fixed().map_err(invalid)?;
    required(id != [0; 16])?;
    Ok(id)
}

impl Index {
    fn parse(site: InstallationId, bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes).map_err(invalid)?;
        let mut lane = site.0.to_vec();
        let kind = match bytes.first() {
            Some(0x92) => {
                d.record(30, 18).map_err(invalid)?;
                30
            }
            Some(0x87) => {
                d.record(32, 7).map_err(invalid)?;
                32
            }
            Some(0x8f) => {
                d.record(33, 15).map_err(invalid)?;
                d.record(34, 8).map_err(invalid)?;
                33
            }
            _ => return Err(Error::Integrity),
        };
        required(d.fixed::<16>().map_err(invalid)? == site.0)?;
        let stream = positive(&mut d)?;
        let result = if kind == 33 {
            let ns = d.fixed::<16>().map_err(invalid)?;
            required(stream <= 3 && ((stream == 1) == (ns == [0; 16])))?;
            let epoch = positive(&mut d)?;
            let capacity = positive(&mut d)?;
            let key = d.fixed::<32>().map_err(invalid)?;
            required(key != [0; 32] && (2..=u32::MAX as u64).contains(&capacity))?;
            lane.push(33);
            lane.push(stream as u8);
            lane.extend(ns);
            lane.extend(epoch.to_be_bytes());
            lane.extend(key);
            let sequence = positive(&mut d)?;
            required(sequence <= capacity && d.fixed::<32>().map_err(invalid)? != [0; 32])?;
            let event = event_id(&mut d)?;
            event_id(&mut d)?;
            let phase = positive(&mut d)?;
            required(phase <= 6 && !(stream == 1 && phase == 6))?;
            let context = d.fixed::<32>().map_err(invalid)?;
            let actor = d.fixed::<16>().map_err(invalid)?;
            let resource = d.fixed::<32>().map_err(invalid)?;
            let action = positive(&mut d)?;
            let permission = d.uint().map_err(invalid)?;
            let reason = d.uint().map_err(invalid)?;
            required(action <= 65535 && permission <= 65535 && reason <= 65535)?;
            let mut target = Vec::new();
            super::delivery::id(&mut target, &actor);
            super::delivery::hash(&mut target, &resource);
            super::delivery::uint(&mut target, action);
            super::delivery::uint(&mut target, permission);
            required(sha256(&target) == context)?;
            positive(&mut d)?;
            Index {
                lane,
                sequence,
                event: Some(event),
                heartbeat: None,
            }
        } else {
            required(stream <= 2)?;
            lane.push(30);
            lane.push(stream as u8);
            let sequence = positive(&mut d)?;
            if kind == 32 {
                let tail = d.uint().map_err(invalid)?;
                required(tail <= i64::MAX as u64 && d.fixed::<32>().map_err(invalid)? != [0; 32])?;
                Index {
                    lane,
                    sequence,
                    event: None,
                    heartbeat: Some(tail),
                }
            } else {
                let event = event_id(&mut d)?;
                event_id(&mut d)?;
                positive(&mut d)?;
                positive(&mut d)?;
                required(positive(&mut d)? <= 9)?;
                d.fixed::<16>().map_err(invalid)?;
                required(matches!(d.bytes(16).map_err(invalid)?.len(), 0 | 16))?;
                d.fixed::<32>().map_err(invalid)?;
                required(positive(&mut d)? <= i32::MAX as u64)?;
                required(d.uint().map_err(invalid)? <= i32::MAX as u64)?;
                let action = positive(&mut d)?;
                required(action <= 8 && (stream == 2) == (action == 2))?;
                required(d.uint().map_err(invalid)? <= i32::MAX as u64)?;
                match d.array(2).map_err(invalid)? {
                    0 => {}
                    2 => {
                        required(positive(&mut d)? <= i32::MAX as u64)?;
                        positive(&mut d)?;
                    }
                    _ => return Err(Error::Integrity),
                }
                Index {
                    lane,
                    sequence,
                    event: Some(event),
                    heartbeat: None,
                }
            }
        };
        d.finish().map_err(invalid)?;
        Ok(result)
    }

    fn key(&self, position: u64) -> Vec<u8> {
        [self.lane.as_slice(), &position.to_be_bytes()].concat()
    }
}

impl Retention {
    pub fn open(mount: Mount, site: InstallationId) -> Result<Self> {
        required(site.0 != [0; 16])?;
        let dir = mount.directory().map_err(invalid)?;
        dir.try_lock().map_err(|_| Error::Unavailable)?;
        Ok(Self {
            mount,
            site,
            _lock: dir,
        })
    }

    pub fn receive(&self, bytes: Vec<u8>) -> Result<Vec<u8>> {
        required(bytes.len() <= 1024)?;
        let index = Index::parse(self.site, &bytes)?;
        let previous = index.heartbeat.unwrap_or(index.sequence - 1);
        if previous > 0 {
            required(
                self.mount
                    .retained_record(b"audit-position", &index.key(previous))
                    .map_err(invalid)?
                    .is_some(),
            )?;
        }
        let id = index.key(index.sequence);
        if let Some(event) = index.event {
            let event_id = [self.site.0.as_slice(), &event].concat();
            let hash = sha256(&bytes);
            if let Some(existing) = self
                .mount
                .retained_record(b"audit-position", &id)
                .map_err(invalid)?
            {
                required(existing == hash)?;
            }
            self.mount
                .retain_record(b"audit-event", &event_id, &bytes)
                .map_err(invalid)?;
            self.mount
                .retain_record(b"audit-position", &id, &hash)
                .map_err(invalid)?;
        } else {
            self.mount
                .retain_record(b"audit-heartbeat", &id, &bytes)
                .map_err(invalid)?;
        }
        Ok(Record { bytes }.receipt_message())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        audit::delivery::{hash, id, uint},
        custody::fixture_mount,
    };
    fn event(site: InstallationId, id_byte: u8, position: u64) -> Vec<u8> {
        let mut bytes = vec![0x92, 0x18, 30, 2];
        id(&mut bytes, &site.0);
        uint(&mut bytes, 1);
        uint(&mut bytes, position);
        id(&mut bytes, &[id_byte; 16]);
        id(&mut bytes, &[4; 16]);
        for n in [2, 100, 1] {
            uint(&mut bytes, n);
        }
        id(&mut bytes, &[5; 16]);
        bytes.push(0x40);
        hash(&mut bytes, &[6; 32]);
        for n in [2, 1, 1, 0] {
            uint(&mut bytes, n);
        }
        bytes.push(0x80);
        bytes
    }

    #[test]
    fn receiver_acknowledges_only_contiguous_and_identical_events() {
        let dir = tempfile::tempdir().unwrap();
        let site = InstallationId([2; 16]);
        let mount = fixture_mount(dir.path().into());
        let receiver = Retention::open(mount.clone(), site).unwrap();
        let first = event(site, 3, 1);
        let second = event(site, 4, 2);
        assert!(receiver.receive(second.clone()).is_err());
        assert!(
            receiver
                .receive(event(InstallationId([7; 16]), 3, 1))
                .is_err()
        );
        let msg = receiver.receive(first.clone()).unwrap();
        assert_eq!(
            msg,
            Record {
                bytes: first.clone()
            }
            .receipt_message()
        );
        drop(receiver);
        let receiver = Retention::open(mount, site).unwrap();
        assert_eq!(receiver.receive(first).unwrap(), msg);
        assert!(receiver.receive(event(site, 8, 1)).is_err());
        assert!(receiver.receive(event(site, 3, 2)).is_err());
        let mut heartbeat = vec![0x87, 0x18, 32, 2];
        id(&mut heartbeat, &site.0);
        for n in [1, 1, 2] {
            uint(&mut heartbeat, n);
        }
        hash(&mut heartbeat, &[8; 32]);
        assert!(receiver.receive(heartbeat.clone()).is_err());
        receiver.receive(second).unwrap();
        receiver.receive(heartbeat.clone()).unwrap();
        heartbeat.push(0);
        assert!(receiver.receive(heartbeat).is_err());
    }
}
