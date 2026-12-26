//! Record 10 binds one device observation, its ordered sections and table ranges.
use super::{
    cbor::{Decoder, Encoder},
    *,
};
use crate::{
    CaptureBgp, Class, DeviceManifest, Format, HaSetting, Hash, HostKeyPin, SectionEntry,
    SectionStatus, TableRef,
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_LIST: usize = 4096;
const MAX_STRING: usize = 64 * 1024;

pub struct Observation {
    pub manifest: DeviceManifest,
    pub site: Option<String>,
    pub trust_revision: u64,
    pub trust_digest: Digest,
    pub evidence: Vec<SectionEvidence>,
}

pub fn device_key(naming: &Digest, device: &str) -> Digest {
    let mut name = blake3::Hasher::new_keyed(naming);
    name.update(b"rsim.device.v2\0");
    name.update(device.as_bytes());
    *name.finalize().as_bytes()
}

fn text(e: &mut Encoder, value: &str) -> Result<()> {
    if value.len() > MAX_STRING {
        return Err(Error::Oversize);
    }
    e.bytes(value.as_bytes());
    Ok(())
}

fn read(d: &mut Decoder<'_>) -> Result<String> {
    std::str::from_utf8(d.bytes(MAX_STRING)?)
        .map(str::to_owned)
        .map_err(|_| Error::Invalid)
}

fn optional_text(e: &mut Encoder, value: &Option<String>) -> Result<()> {
    e.array(usize::from(value.is_some()));
    if let Some(value) = value {
        text(e, value)?;
    }
    Ok(())
}

fn optional(d: &mut Decoder<'_>) -> Result<Option<String>> {
    (d.array(1)? == 1).then(|| read(d)).transpose()
}

fn hash(d: &mut Decoder<'_>) -> Result<Option<Hash>> {
    (d.array(1)? == 1).then(|| d.fixed().map(Hash)).transpose()
}

fn section(
    e: &mut Encoder,
    s: &SectionEntry,
    evidence: &SectionEvidence,
    logical: bool,
) -> Result<()> {
    e.array(9);
    text(e, &s.name)?;
    text(e, &s.command)?;
    e.uint(match s.class {
        Class::Configuration => 1,
        Class::Observation => 2,
        Class::Volatile => 3,
    });
    e.uint(match s.format {
        Format::Json => 1,
        Format::Text => 2,
    });
    for value in [s.change_hash, s.blob] {
        e.array(usize::from(value.is_some()));
        if let Some(h) = value {
            e.bytes(&h.0);
        }
    }
    let (tag, message) = match &s.status {
        SectionStatus::Fresh => (1, None),
        SectionStatus::Old { error } => (2, Some(error)),
        SectionStatus::Missing { error } => (3, Some(error)),
        SectionStatus::Absent { reason } => (4, Some(reason)),
    };
    e.array(1 + usize::from(message.is_some()));
    e.uint(tag);
    if let Some(message) = message {
        text(e, message)?;
    }
    e.array(usize::from(s.collected_at.is_some()));
    if let Some(time) = s.collected_at {
        e.uint(time);
    }
    if logical {
        e.array(3);
        e.bytes(&evidence.classifier);
        e.bytes(&evidence.extractor);
        e.array(usize::from(evidence.capture.is_some()));
        if let Some(capture) = &evidence.capture {
            e.bytes(&capture.digest);
        }
    } else {
        e.bytes(&evidence.encode(s)?);
    }
    Ok(())
}

fn read_section(d: &mut Decoder<'_>, budget: usize) -> Result<(SectionEntry, SectionEvidence)> {
    if d.array(9)? != 9 {
        return Err(Error::Invalid);
    }
    let entry = SectionEntry {
        name: read(d)?,
        command: read(d)?,
        class: match d.uint()? {
            1 => Class::Configuration,
            2 => Class::Observation,
            3 => Class::Volatile,
            _ => return Err(Error::Invalid),
        },
        format: match d.uint()? {
            1 => Format::Json,
            2 => Format::Text,
            _ => return Err(Error::Invalid),
        },
        change_hash: hash(d)?,
        blob: hash(d)?,
        status: match (d.array(2)?, d.uint()?) {
            (1, 1) => SectionStatus::Fresh,
            (2, 2) => SectionStatus::Old { error: read(d)? },
            (2, 3) => SectionStatus::Missing { error: read(d)? },
            (2, 4) => SectionStatus::Absent { reason: read(d)? },
            _ => return Err(Error::Invalid),
        },
        collected_at: (d.array(1)? == 1).then(|| d.uint()).transpose()?,
    };
    let ev = SectionEvidence::decode(d.bytes(MAX_PLAINTEXT)?, &entry, budget)?;
    Ok((entry, ev))
}

impl Observation {
    fn check(&self) -> Result<()> {
        let m = &self.manifest;
        if m.device.is_empty()
            || m.vendor.is_empty()
            || self.trust_digest == [0; 32]
            || m.sections.len() != self.evidence.len()
            || m.sections.len() > MAX_LIST
            || m.other_names.len() > MAX_LIST
            || m.tables.len() > MAX_LIST
        {
            return Err(Error::Invalid);
        }
        let mut names = BTreeSet::new();
        for entry in &m.sections {
            if entry.name.is_empty() || !names.insert(&entry.name) {
                return Err(Error::Invalid);
            }
        }
        for (name, range) in &m.tables {
            if crate::table(name)
                .and_then(|t| t.columns_of(range.version))
                .is_none()
                || range.first_row.checked_add(range.rows).is_none()
            {
                return Err(Error::Invalid);
            }
        }
        if m.ssh_host_key.as_ref().is_some_and(|p| {
            p.port == 0 || p.address.is_empty() || p.key_type.is_empty() || p.fingerprint.is_empty()
        }) {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.record(false)
    }

    /// The logical name stays stable across changes to physical wrap references.
    pub fn logical_name(&self, naming: &Digest) -> Result<Hash> {
        Ok(Hash(
            *blake3::keyed_hash(naming, &self.record(true)?).as_bytes(),
        ))
    }

    fn record(&self, logical: bool) -> Result<Vec<u8>> {
        self.check()?;
        let m = &self.manifest;
        let mut e = Encoder(Vec::new());
        e.record(10, 15);
        text(&mut e, &m.device)?;
        text(&mut e, &m.vendor)?;
        e.uint(m.collected_at);
        e.array(m.sections.len());
        for (s, ev) in m.sections.iter().zip(&self.evidence) {
            section(&mut e, s, ev, logical)?;
            if e.0.len() > MAX_PLAINTEXT {
                return Err(Error::Oversize);
            }
        }
        e.array(m.tables.len());
        for (name, r) in &m.tables {
            e.array(5);
            text(&mut e, name)?;
            for v in [r.cycle, u64::from(r.version), r.first_row, r.rows] {
                e.uint(v);
            }
        }
        optional_text(&mut e, &m.management_address)?;
        e.array(if m.ssh_host_key.is_some() { 4 } else { 0 });
        if let Some(p) = &m.ssh_host_key {
            text(&mut e, &p.address)?;
            e.uint(p.port.into());
            text(&mut e, &p.key_type)?;
            text(&mut e, &p.fingerprint)?;
        }
        e.array(m.other_names.len());
        for name in &m.other_names {
            text(&mut e, name)?;
            if e.0.len() > MAX_PLAINTEXT {
                return Err(Error::Oversize);
            }
        }
        e.uint(match m.ha {
            HaSetting::None => 0,
            HaSetting::All => 1,
            HaSetting::One => 2,
        });
        e.uint(match m.capture_bgp {
            None => 0,
            Some(CaptureBgp::Off) => 1,
            Some(CaptureBgp::Sessions) => 2,
            Some(CaptureBgp::All) => 3,
        });
        optional_text(&mut e, &self.site)?;
        e.uint(self.trust_revision);
        e.bytes(&self.trust_digest);
        e.finish()
    }

    pub fn decode(bytes: &[u8], budget: usize) -> Result<Self> {
        if bytes
            .len()
            .checked_mul(6)
            .and_then(|n| n.checked_add(4096))
            .is_none_or(|n| n > budget)
        {
            return Err(Error::Oversize);
        }
        let mut d = Decoder::new(bytes)?;
        d.record(10, 15)?;
        let device = read(&mut d)?;
        let vendor = read(&mut d)?;
        let collected_at = d.uint()?;
        let n = d.array(MAX_LIST)?;
        if n > bytes.len() / 64 {
            return Err(Error::Invalid);
        }
        let mut sections = Vec::with_capacity(n);
        let mut evidence = Vec::with_capacity(n);
        for _ in 0..n {
            let (entry, ev) = read_section(&mut d, budget)?;
            sections.push(entry);
            evidence.push(ev);
        }
        let mut tables = BTreeMap::new();
        for _ in 0..d.array(MAX_LIST)? {
            if d.array(5)? != 5 {
                return Err(Error::Invalid);
            }
            let name = read(&mut d)?;
            if tables.last_key_value().is_some_and(|(key, _)| key >= &name) {
                return Err(Error::Invalid);
            }
            tables.insert(
                name,
                TableRef {
                    cycle: d.uint()?,
                    version: d.uint()?.try_into().map_err(|_| Error::Invalid)?,
                    first_row: d.uint()?,
                    rows: d.uint()?,
                },
            );
        }
        let management_address = optional(&mut d)?;
        let ssh_host_key = match d.array(4)? {
            0 => None,
            4 => Some(HostKeyPin {
                address: read(&mut d)?,
                port: d.uint()?.try_into().map_err(|_| Error::Invalid)?,
                key_type: read(&mut d)?,
                fingerprint: read(&mut d)?,
            }),
            _ => return Err(Error::Invalid),
        };
        let mut other_names = Vec::new();
        for _ in 0..d.array(MAX_LIST)? {
            other_names.push(read(&mut d)?);
        }
        let ha = match d.uint()? {
            0 => HaSetting::None,
            1 => HaSetting::All,
            2 => HaSetting::One,
            _ => return Err(Error::Invalid),
        };
        let capture_bgp = match d.uint()? {
            0 => None,
            1 => Some(CaptureBgp::Off),
            2 => Some(CaptureBgp::Sessions),
            3 => Some(CaptureBgp::All),
            _ => return Err(Error::Invalid),
        };
        let record = Self {
            manifest: DeviceManifest {
                device,
                vendor,
                collected_at,
                sections,
                tables,
                management_address,
                ssh_host_key,
                other_names,
                ha,
                capture_bgp,
            },
            evidence,
            site: optional(&mut d)?,
            trust_revision: d.uint()?,
            trust_digest: d.fixed()?,
        };
        d.finish()?;
        record.check()?;
        Ok(record)
    }
}
