//! The record schemas use unsigned integers, byte strings and definite arrays.
//! No decoder operation recurses into unknown input.

use super::*;

pub(super) struct Encoder(pub Vec<u8>);

impl Encoder {
    fn argument(&mut self, major: u8, value: u64) {
        match value {
            0..=23 => self.0.push(major | value as u8),
            24..=255 => self.0.extend_from_slice(&[major | 24, value as u8]),
            256..=65535 => {
                self.0.push(major | 25);
                self.0.extend_from_slice(&(value as u16).to_be_bytes());
            }
            65536..=4294967295 => {
                self.0.push(major | 26);
                self.0.extend_from_slice(&(value as u32).to_be_bytes());
            }
            _ => {
                self.0.push(major | 27);
                self.0.extend_from_slice(&value.to_be_bytes());
            }
        }
    }

    pub fn uint(&mut self, n: u64) {
        self.argument(0, n);
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.argument(0x40, v.len() as u64);
        self.0.extend_from_slice(v);
    }
    pub fn array(&mut self, n: usize) {
        self.argument(0x80, n as u64);
    }
    pub fn record(&mut self, kind: u64, len: usize) {
        self.array(len);
        self.uint(kind);
        self.uint(2);
    }
    pub fn reference(&mut self, r: &Reference) {
        self.record(1, 8);
        self.uint(r.purpose as u64);
        self.bytes(&r.object);
        self.uint(r.length);
        self.bytes(&r.digest);
        self.uint(r.wrap_version);
        self.bytes(&r.wrap_digest);
    }
    pub fn finish(self) -> Result<Vec<u8>> {
        if self.0.len() > MAX_PLAINTEXT {
            return Err(Error::Oversize);
        }
        Ok(self.0)
    }
}

pub(super) struct Decoder<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_PLAINTEXT {
            return Err(Error::Oversize);
        }
        Ok(Self(bytes))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(n).ok_or(Error::Invalid)?;
        self.0 = rest;
        Ok(value)
    }
    fn argument(&mut self, major: u8) -> Result<u64> {
        let initial = self.take(1)?[0];
        if initial & 0xe0 != major {
            return Err(Error::Invalid);
        }
        let (size, minimum) = match initial & 31 {
            n @ 0..=23 => return Ok(u64::from(n)),
            24 => (1, 24),
            25 => (2, 256),
            26 => (4, 65536),
            27 => (8, 4294967296),
            _ => return Err(Error::Invalid),
        };
        let mut bytes = [0; 8];
        bytes[8 - size..].copy_from_slice(self.take(size)?);
        let value = u64::from_be_bytes(bytes);
        if value < minimum {
            return Err(Error::Invalid);
        }
        Ok(value)
    }

    pub fn uint(&mut self) -> Result<u64> {
        self.argument(0)
    }
    pub fn bytes(&mut self, limit: usize) -> Result<&'a [u8]> {
        let n = usize::try_from(self.argument(0x40)?).map_err(|_| Error::Oversize)?;
        if n > limit {
            return Err(Error::Oversize);
        }
        self.take(n)
    }
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.bytes(N)?.try_into().map_err(|_| Error::Invalid)
    }
    pub fn array(&mut self, limit: usize) -> Result<usize> {
        let len = usize::try_from(self.argument(0x80)?).map_err(|_| Error::Oversize)?;
        if len > limit || len > self.0.len() {
            return Err(Error::Invalid);
        }
        Ok(len)
    }
    pub fn record(&mut self, kind: u64, len: usize) -> Result<()> {
        if self.array(len)? != len || self.uint()? != kind || self.uint()? != 2 {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
    pub fn reference(&mut self) -> Result<Reference> {
        self.record(1, 8)?;
        let r = Reference {
            purpose: self.uint()?.try_into()?,
            object: self.fixed()?,
            length: self.uint()?,
            digest: self.fixed()?,
            wrap_version: self.uint()?,
            wrap_digest: self.fixed()?,
        };
        r.plaintext_length()?;
        Ok(r)
    }
    pub fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}

impl Reference {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.plaintext_length()?;
        let mut e = Encoder(Vec::new());
        e.reference(self);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes)?;
        let r = d.reference()?;
        d.finish()?;
        Ok(r)
    }
}
