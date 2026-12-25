//! Historical review reads only a completed transcript. It cannot issue a
//! grant, sign a new outcome or advance the controller.
use super::{Challenge, Evidence, Fault, Observation, Result, Review};
use rsim_inventory::{
    authority::read_frame,
    installation::link::Batch,
    pilot,
    recovery::{Outcome, Step},
};

impl Review<'_> {
    pub fn inspect(mut self, file: &mut impl std::io::Read, witness: [u8; 32]) -> Result<Evidence> {
        let mut next = || read_frame(file)?.ok_or(Fault::Integrity);
        if !self.trace.is_empty()
            || witness == self.plan.controls().monitor_key
            || next()? != b"rsim.recovery.witness.v2"
            || next()? != self.plan.digest()
            || next()? != self.reset
        {
            return Err(Fault::Forbidden);
        }
        while self.remaining() > 0 {
            self.observe(
                &Challenge::decode(&next()?)?,
                Observation::decode(&next()?)?,
            )?;
        }
        let request = next()?;
        if request.len() <= 33 || request[0] != Step::Verify as u8 || request[1..33] != self.reset {
            return Err(Fault::Integrity);
        }
        let batch = Batch::decode(&request[33..])?;
        let receipt = Evidence::decode(&next()?)?;
        let signature = next()?;
        let digest = receipt.digest();
        pilot::verified(
            &witness,
            b"rsim.recovery.retained.v2\0",
            &digest,
            &signature,
        )
        .ok_or(Fault::Forbidden)?;
        if next()? != digest {
            return Err(Fault::Integrity);
        }
        let outcome = Outcome::from_response(Step::Verify, self.reset, &next()?)?;
        if read_frame(file)?.is_some() {
            return Err(Fault::Integrity);
        }
        // Check the signed event at the time of its final observation. A
        // live review separately requires the current clock and an open grant.
        let expected = self.verify(&batch, &receipt, self.reset, receipt.time_us)?;
        let message = expected.message()?;
        if message != outcome.message()? {
            return Err(Fault::Integrity);
        }
        pilot::verified(&witness, &[], &message, &outcome.signature).ok_or(Fault::Forbidden)?;
        Ok(receipt)
    }
}
