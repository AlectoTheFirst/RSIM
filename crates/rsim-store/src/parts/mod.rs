//! Complete Parquet parts on a bounded worker. Only authenticated bytes enter the decoder.
//! The caller supplies the installation's trusted executable and one shared memory budget.

use crate::codec::{
    self, Generation, MAX_PLAINTEXT, Purpose, Reference, Sealed, TablePage, TablePart, WRAP_LENGTH,
};
use crate::{Cell, ColType, Column, Hash, PREFIX_COLUMNS, Row, TableRef, TableSchema};
use arrow_array::RecordBatch;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

mod memory;
mod wire;
mod writer;
pub use memory::{Budget, Request};
pub use writer::{InputRow, StagedPage, Writer};

const MIB: usize = 1024 * 1024;
const PARTS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Authority,
    Capacity,
    Integrity,
    Oversize,
    Storage,
    Worker,
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<codec::Error> for Error {
    fn from(error: codec::Error) -> Self {
        match error {
            codec::Error::Oversize => Self::Oversize,
            codec::Error::Entropy => Self::Worker,
            _ => Self::Integrity,
        }
    }
}

/// Each call checks the lease at the point of use. Readers provide the
/// complete files and reject trailing bytes in the underlying storage.
pub trait Source {
    fn check(&self) -> Result<()>;
    fn read(
        &self,
        reference: &Reference,
        payload: &mut [u8],
        wrap: &mut [u8; WRAP_LENGTH],
    ) -> Result<()>;
    fn generation(&self, id: [u8; 32]) -> Result<Generation<'_>>;
}

pub trait Stage {
    fn check(&self) -> Result<()>;
    fn generation(&self) -> Result<Generation<'_>>;
    fn stage(&mut self, part: &Sealed) -> Result<()>;
}

impl<S: Stage> Stage for &mut S {
    fn check(&self) -> Result<()> {
        (**self).check()
    }
    fn generation(&self) -> Result<Generation<'_>> {
        (**self).generation()
    }
    fn stage(&mut self, part: &Sealed) -> Result<()> {
        (**self).stage(part)
    }
}

/// The path is fixed during installation and never taken from a stored record.
pub struct Decoder(PathBuf);

struct Job<'a> {
    mode: u8,
    table: &'a TableSchema,
    version: u32,
    rows: usize,
    offset: usize,
    length: usize,
}

fn worker_error<T>(_: T) -> Error {
    Error::Worker
}

impl Decoder {
    pub fn installed(path: PathBuf) -> Result<Self> {
        if !cfg!(target_os = "linux")
            || !path.is_absolute()
            || path.file_name().and_then(|s| s.to_str()) != Some("rsim-table-decoder")
            || !path.symlink_metadata().map_err(worker_error)?.is_file()
        {
            return Err(Error::Worker);
        }
        Ok(Self(path))
    }

    fn execute(&self, job: Job<'_>, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut child = Command::new(&self.0)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(worker_error)?;
        let result = (|| {
            let mut pipe = child.stdin.take().ok_or(Error::Worker)?;
            let name = job.table.name.as_bytes();
            pipe.write_all(&[job.mode, name.len() as u8])
                .map_err(worker_error)?;
            pipe.write_all(name).map_err(worker_error)?;
            for value in [
                job.version as usize,
                job.rows,
                job.offset,
                job.length,
                bytes.len(),
            ] {
                pipe.write_all(
                    &u32::try_from(value)
                        .map_err(|_| Error::Oversize)?
                        .to_be_bytes(),
                )
                .map_err(worker_error)?;
            }
            pipe.write_all(bytes).map_err(worker_error)?;
            drop(pipe);
            let mut output = child.stdout.take().ok_or(Error::Worker)?;
            let mut length = [0; 4];
            output.read_exact(&mut length).map_err(worker_error)?;
            let n = u32::from_be_bytes(length) as usize;
            let limit = if job.mode == wire::ENCODE {
                MAX_PLAINTEXT
            } else {
                wire::MAX_WIRE
            };
            if n == 0 || n > limit {
                return Err(Error::Oversize);
            }
            let mut value = Zeroizing::new(vec![0; n]);
            output.read_exact(&mut value).map_err(worker_error)?;
            if output.read(&mut [0]).map_err(worker_error)? != 0 {
                return Err(Error::Integrity);
            }
            Ok(value)
        })();
        drop(child.stdin.take());
        drop(child.stdout.take());
        let status = child.wait().map_err(worker_error)?;
        match status.code() {
            Some(0) => result,
            Some(wire::TOO_LARGE) => Err(Error::Oversize),
            Some(1) => Err(Error::Integrity),
            _ => Err(Error::Worker),
        }
    }
}

impl Request {
    /// Upgrade each selected file, then compact the intersecting rows.
    /// The returned batches are in logical row order and keep their charges.
    pub fn read(
        &self,
        decoder: &Decoder,
        source: &impl Source,
        page: &TablePage,
        table: &'static TableSchema,
        range: &TableRef,
    ) -> Result<Vec<RecordBatch>> {
        source.check()?;
        let _index = self.reserve(MIB, false)?;
        let selected = page.select(table.name, range)?;
        let end = range
            .first_row
            .checked_add(range.rows)
            .ok_or(Error::Oversize)?;
        let mut batches = Vec::with_capacity(selected.len());
        for part in selected {
            let from = range.first_row.max(part.first_row);
            let to = end.min(
                part.first_row
                    .checked_add(part.rows)
                    .ok_or(Error::Oversize)?,
            );
            let length = usize::try_from(to - from).map_err(|_| Error::Oversize)?;
            let rows = usize::try_from(part.rows).map_err(|_| Error::Oversize)?;
            if rows > wire::MAX_ROWS || length == 0 {
                return Err(Error::Oversize);
            }
            let job = Job {
                mode: wire::DECODE,
                table,
                version: page.schema,
                rows,
                offset: usize::try_from(from - part.first_row).map_err(|_| Error::Oversize)?,
                length,
            };
            let reference = &part.reference;
            let n = reference.plaintext_length()?;
            let mut frame = self.reserve(wire::CHILD_LIMIT + 2 * n + MIB + wire::MAX_WIRE, true)?;
            let mut payload = vec![0; n + codec::PAYLOAD_OVERHEAD];
            let mut wrap = [0; WRAP_LENGTH];
            source.check()?;
            source.read(reference, &mut payload, &mut wrap)?;
            source.check()?;
            let generation = source.generation(reference.generation_id(&wrap)?)?;
            source.check()?;
            let parquet = generation.open(reference, &payload, &wrap, n)?;
            source.check()?;
            let output = decoder.execute(job, &parquet)?;
            source.check()?;
            drop(payload);
            drop(parquet);
            frame.worker_finished(wire::MAX_WIRE + wire::MAX_BATCH)?;
            let batch =
                wire::batch(table, table.version, length, &output).ok_or(Error::Integrity)?;
            self.retain(&batch)?;
            batches.push(batch);
        }
        source.check()?;
        Ok(batches)
    }
}
