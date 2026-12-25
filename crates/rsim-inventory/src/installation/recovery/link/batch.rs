//! Ordered database decisions and response commitments sent to the independent
//! witness after retirement. No credential, query or result body is exported.
use super::{Decoder, Encoder, Error, Result, audit::Checkpoint, hash};
type Digest = [u8; 32];

pub struct Batch {
    plan: Digest,
    retired: Digest,
    checks: Vec<Checkpoint>,
    replies: Vec<(u16, Digest)>,
}

fn invalid<T>(_: T) -> Error {
    Error::Integrity
}

impl Batch {
    pub(super) fn begin(plan: Digest) -> Self {
        Self {
            plan,
            retired: [0; 32],
            checks: Vec::new(),
            replies: Vec::new(),
        }
    }

    pub(super) fn checkpoint(&mut self, checkpoint: Checkpoint) {
        self.checks.push(checkpoint);
    }

    pub(super) fn respond(&mut self, status: u16, digest: Digest, count: u64) -> Result<()> {
        let i = self.replies.len();
        let wanted = match (count, i) {
            (2, 1) => 404,
            (6, 5) => 410,
            (2 | 3 | 5 | 6, _) if i < count as usize => 200,
            _ => return Err(Error::Integrity),
        };
        if status != wanted
            || digest == [0; 32]
            || (status != 200 && digest != hash(&[&status.to_be_bytes()]))
        {
            return Err(Error::Integrity);
        }
        self.replies.push((status, digest));
        Ok(())
    }

    pub(super) fn finish(mut self, retired: Digest) -> Result<Self> {
        self.retired = retired;
        let n = self.replies.len();
        if self.plan == [0; 32]
            || retired == [0; 32]
            || !matches!(n, 2 | 3 | 5 | 6)
            || self.checks.len() != n + 3
            || self.checks[0].position == 0
        {
            return Err(Error::Integrity);
        }
        for (i, c) in self.checks.iter().enumerate() {
            if c.digest == [0; 32] || self.checks[..i].iter().any(|old| old.digest == c.digest) {
                return Err(Error::Audit);
            }
            if i > 0 {
                // Initial grant and denial, first outcome, remaining grant and
                // outcome pairs, then the four retirement events.
                let delta = if i == n + 2 {
                    4
                } else if i == 2 {
                    1
                } else {
                    2
                };
                if self.checks[i - 1].position.checked_add(delta) != Some(c.position) {
                    return Err(Error::Audit);
                }
            }
        }
        Ok(self)
    }

    pub fn revocation(&self) -> Digest {
        self.retired
    }
    pub fn answers(&self) -> Digest {
        self.replies
            .iter()
            .fold(self.plan, |prior, (status, digest)| {
                hash(&[&prior, &status.to_be_bytes(), digest])
            })
    }

    /// The reader samples at startup, after the wrong-target denial, on
    /// either side of each approved read and after the retired-token denial.
    pub fn observations(&self, plan: Digest) -> Result<Vec<(Checkpoint, Digest)>> {
        if self.plan != plan
            || self.checks.len() != self.replies.len() + 3
            || self.retired == [0; 32]
        {
            return Err(Error::Forbidden);
        }
        let mut positions = vec![(self.checks[0], plan), (self.checks[1], plan)];
        let mut answers = plan;
        for (i, (status, digest)) in self.replies.iter().enumerate() {
            positions.push((self.checks[i + 1], answers));
            answers = hash(&[&answers, &status.to_be_bytes(), digest]);
            positions.push((self.checks[i + 2], answers));
        }
        positions.push((self.checks[self.replies.len() + 2], answers));
        Ok(positions)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Encoder(Vec::with_capacity(768));
        w.record(79, 6);
        w.bytes(&self.plan);
        w.bytes(&self.retired);
        w.array(self.checks.len());
        for c in &self.checks {
            w.array(2);
            w.uint(c.position);
            w.bytes(&c.digest);
        }
        w.array(self.replies.len());
        for (status, digest) in &self.replies {
            w.array(2);
            w.uint((*status).into());
            w.bytes(digest);
        }
        w.finish().map_err(invalid)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Decoder::new(bytes).map_err(invalid)?;
        r.record(79, 6).map_err(invalid)?;
        let mut batch = Self::begin(r.fixed().map_err(invalid)?);
        let retired = r.fixed().map_err(invalid)?;
        for _ in 0..r.array(9).map_err(invalid)? {
            if r.array(2).map_err(invalid)? != 2 {
                return Err(Error::Integrity);
            }
            batch.checkpoint(Checkpoint {
                position: r.uint().map_err(invalid)?,
                digest: r.fixed().map_err(invalid)?,
            });
        }
        let n = r.array(6).map_err(invalid)?;
        for _ in 0..n {
            if r.array(2).map_err(invalid)? != 2 {
                return Err(Error::Integrity);
            }
            let status = r.uint().map_err(invalid)?.try_into().map_err(invalid)?;
            batch.respond(status, r.fixed().map_err(invalid)?, n as u64)?;
        }
        r.finish().map_err(invalid)?;
        batch.finish(retired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn empty(positions: [u64; 5]) -> Batch {
        let mut batch = Batch::begin([1; 32]);
        for (i, position) in positions.into_iter().enumerate() {
            batch.checkpoint(Checkpoint {
                position,
                digest: [i as u8 + 10; 32],
            });
        }
        batch.respond(200, [4; 32], 2).unwrap();
        batch
            .respond(404, hash(&[&404u16.to_be_bytes()]), 2)
            .unwrap();
        batch
    }

    #[test]
    fn exact_audit_positions_and_response_types() {
        let batch = empty([2, 4, 5, 7, 11]).finish([6; 32]).unwrap();
        let mut bytes = batch.encode().unwrap();
        let decoded = Batch::decode(&bytes).unwrap();
        let trace = decoded.observations([1; 32]).unwrap();
        assert_eq!(
            trace.iter().map(|(cp, _)| cp.position).collect::<Vec<_>>(),
            [2, 4, 4, 5, 5, 7, 11]
        );
        assert_eq!(trace[6].1, batch.answers());
        assert_eq!(decoded.revocation(), [6; 32]);
        assert!(decoded.observations([2; 32]).is_err());
        bytes.push(0);
        assert!(Batch::decode(&bytes).is_err());
        assert!(empty([2, 4, 5, 7, 10]).finish([6; 32]).is_err());
        let mut batch = Batch::begin([1; 32]);
        assert!(batch.respond(404, [5; 32], 2).is_err());
        batch.respond(200, [4; 32], 2).unwrap();
        assert!(batch.respond(200, [4; 32], 2).is_err());
        assert!(batch.respond(404, [3; 32], 2).is_err());
    }
}
