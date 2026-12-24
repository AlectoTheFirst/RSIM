use super::cbor::{Decoder, Encoder};
use super::graph::{MAX_ENTRIES, count, distinct};
use super::*;
use crate::{SectionEntry, SectionStatus, SnapshotManifest, TableRef};

/// Row coordinates refer to the full logical table for the cycle.
pub struct TablePart {
    pub first_row: u64,
    pub rows: u64,
    pub reference: Reference,
}

pub struct TablePage {
    pub table: String,
    pub cycle: u64,
    pub schema: u32,
    pub rows: u64,
    pub parts: Vec<TablePart>,
}

impl TablePage {
    pub fn check(&self) -> Result<()> {
        if self.parts.len() > MAX_ENTRIES
            || self.table.len() > 128
            || crate::table(&self.table)
                .and_then(|schema| schema.columns_of(self.schema))
                .is_none()
        {
            return Err(Error::Invalid);
        }
        distinct(
            self.parts.iter().map(|part| &part.reference),
            Purpose::TablePart,
        )?;
        let mut first = 0u64;
        for part in &self.parts {
            if part.first_row != first || part.rows == 0 || part.reference.plaintext_length()? == 0
            {
                return Err(Error::Invalid);
            }
            first = first.checked_add(part.rows).ok_or(Error::Oversize)?;
        }
        if first != self.rows {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Check the table identity and select the contiguous slice of intersecting parts.
    pub fn select(&self, table: &str, range: &TableRef) -> Result<&[TablePart]> {
        self.check()?;
        let end = range
            .first_row
            .checked_add(range.rows)
            .ok_or(Error::Oversize)?;
        if self.table != table
            || self.cycle != range.cycle
            || self.schema != range.version
            || end > self.rows
        {
            return Err(Error::Context);
        }
        if range.rows == 0 {
            return Ok(&[]);
        }
        let start = self
            .parts
            .partition_point(|p| p.first_row + p.rows <= range.first_row);
        let last = self.parts.partition_point(|p| p.first_row < end);
        Ok(&self.parts[start..last])
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut e = Encoder(Vec::new());
        e.record(7, 7);
        e.bytes(self.table.as_bytes());
        e.uint(self.cycle);
        e.uint(self.schema.into());
        e.uint(self.rows);
        e.array(self.parts.len());
        for p in &self.parts {
            e.array(3);
            e.uint(p.first_row);
            e.uint(p.rows);
            e.reference(&p.reference);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8], budget: usize) -> Result<Self> {
        let mut d = Decoder::new(bytes)?;
        d.record(7, 7)?;
        let table = std::str::from_utf8(d.bytes(128.min(budget))?).map_err(|_| Error::Invalid)?;
        let cycle = d.uint()?;
        let schema = d.uint()?.try_into().map_err(|_| Error::Invalid)?;
        let rows = d.uint()?;
        let n = count::<TablePart>(&mut d, budget - table.len())?;
        let mut parts = Vec::with_capacity(n);
        for _ in 0..n {
            if d.array(3)? != 3 {
                return Err(Error::Invalid);
            }
            parts.push(TablePart {
                first_row: d.uint()?,
                rows: d.uint()?,
                reference: d.reference()?,
            });
        }
        d.finish()?;
        let page = Self {
            table: table.to_owned(),
            cycle,
            schema,
            rows,
            parts,
        };
        page.check()?;
        Ok(page)
    }
}

/// Each device observation binds the applicable rule revisions to the captured bytes.
/// Missing and absent observations have no capture.
pub struct SectionEvidence {
    pub classifier: Digest,
    pub extractor: Digest,
    pub capture: Option<Capture>,
}

impl SectionEvidence {
    fn check(&self, section: &SectionEntry) -> Result<()> {
        let present = matches!(
            section.status,
            SectionStatus::Fresh | SectionStatus::Old { .. }
        );
        if self.classifier == [0; 32]
            || self.extractor == [0; 32]
            || self.capture.is_some() != present
            || section.blob != self.capture.as_ref().map(|c| c.logical_name)
            || (!present && section.change_hash.is_some())
        {
            return Err(Error::Context);
        }
        Ok(())
    }

    pub fn encode(&self, section: &SectionEntry) -> Result<Vec<u8>> {
        self.check(section)?;
        let mut e = Encoder(Vec::new());
        e.record(8, 5);
        e.bytes(&self.classifier);
        e.bytes(&self.extractor);
        e.array(usize::from(self.capture.is_some()));
        if let Some(capture) = &self.capture {
            e.bytes(&capture.encode()?);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8], section: &SectionEntry, budget: usize) -> Result<Self> {
        let mut d = Decoder::new(bytes)?;
        d.record(8, 5)?;
        let record = Self {
            classifier: d.fixed()?,
            extractor: d.fixed()?,
            capture: if d.array(1)? == 1 {
                Some(Capture::decode(d.bytes(MAX_PLAINTEXT)?, budget)?)
            } else {
                None
            },
        };
        d.finish()?;
        record.check(section)?;
        Ok(record)
    }
}

/// The extension authenticates both collections of links and the incremental parent.
pub struct SnapshotGraph {
    pub devices: Reference,
    pub tables: Reference,
    pub parent: Option<Reference>,
}

impl SnapshotGraph {
    fn check(&self, snapshot: &SnapshotManifest) -> Result<()> {
        self.devices.require(Purpose::IndexPage)?;
        self.tables.require(Purpose::IndexPage)?;
        if self.devices.object == self.tables.object && self.devices != self.tables {
            return Err(Error::Integrity);
        }
        if snapshot.checkpoint {
            if self.parent.is_some() {
                return Err(Error::Invalid);
            }
        } else {
            if snapshot.cycle == 0
                || snapshot.parent != snapshot.cycle.checked_sub(1)
                || snapshot.cycle.is_multiple_of(crate::CHECKPOINT_INTERVAL)
            {
                return Err(Error::Invalid);
            }
            let parent = self.parent.ok_or(Error::Invalid)?;
            if !matches!(
                parent.purpose,
                Purpose::SnapshotManifest | Purpose::Checkpoint
            ) || parent.object == self.devices.object
                || parent.object == self.tables.object
            {
                return Err(Error::Context);
            }
            parent.plaintext_length()?;
        }
        Ok(())
    }

    pub fn encode(&self, snapshot: &SnapshotManifest) -> Result<Vec<u8>> {
        self.check(snapshot)?;
        let mut e = Encoder(Vec::new());
        e.record(9, 6);
        e.uint(snapshot.cycle);
        e.reference(&self.devices);
        e.reference(&self.tables);
        e.array(usize::from(self.parent.is_some()));
        if let Some(parent) = self.parent {
            e.reference(&parent);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8], snapshot: &SnapshotManifest) -> Result<Self> {
        let mut d = Decoder::new(bytes)?;
        d.record(9, 6)?;
        if d.uint()? != snapshot.cycle {
            return Err(Error::Context);
        }
        let graph = Self {
            devices: d.reference()?,
            tables: d.reference()?,
            parent: if d.array(1)? == 1 {
                Some(d.reference()?)
            } else {
                None
            },
        };
        d.finish()?;
        graph.check(snapshot)?;
        Ok(graph)
    }
}
