use super::*;
use wire::Value;

/// The index is the ordinal in the source section, independent of file boundaries.
pub struct InputRow<'a> {
    pub device: &'a str,
    pub blob: Hash,
    pub index: u64,
    pub cells: &'a Row,
}

impl InputRow<'_> {
    fn size(&self, columns: &[Column]) -> Result<usize> {
        if self.device.is_empty() || self.cells.len() != columns.len() {
            return Err(Error::Integrity);
        }
        let mut bytes = self
            .device
            .len()
            .checked_add(5 + 64 + 5 + 9)
            .ok_or(Error::Oversize)?;
        for (c, v) in columns.iter().zip(self.cells) {
            let size = match (c.ty, v) {
                (_, Cell::Null) if c.nullable => 1,
                (ColType::Str, Cell::Str(s)) => s.len().checked_add(5).ok_or(Error::Oversize)?,
                (ColType::U64, Cell::U64(_)) => 9,
                (ColType::Bool, Cell::Bool(_)) => 2,
                _ => return Err(Error::Integrity),
            };
            bytes = bytes.checked_add(size).ok_or(Error::Oversize)?;
        }
        if bytes > wire::MAX_WIRE {
            return Err(Error::Oversize);
        }
        Ok(bytes)
    }

    fn append(self, out: &mut Vec<u8>) -> Result<()> {
        Value::Str(self.device).write(out).ok_or(Error::Oversize)?;
        Value::Str(&self.blob.to_string())
            .write(out)
            .ok_or(Error::Oversize)?;
        Value::U64(self.index).write(out).ok_or(Error::Oversize)?;
        for v in self.cells {
            match v {
                Cell::Null => Value::Null,
                Cell::Str(s) => Value::Str(s),
                Cell::U64(n) => Value::U64(*n),
                Cell::Bool(b) => Value::Bool(*b),
            }
            .write(out)
            .ok_or(Error::Oversize)?;
        }
        Ok(())
    }
}

pub struct StagedPage {
    page: TablePage,
    _credit: memory::Credit,
}

impl StagedPage {
    pub fn page(&self) -> &TablePage {
        &self.page
    }
}

/// The writer has no publication operation. A failed stage leaves unreachable objects only.
pub struct Writer<'a, S> {
    request: &'a Request,
    decoder: &'a Decoder,
    stage: S,
    buffer_limit: usize,
    table: &'static TableSchema,
    staged: StagedPage,
    bytes: Zeroizing<Vec<u8>>,
    offsets: Vec<usize>,
    target_rows: usize,
    failed: bool,
    _scratch: memory::Credit,
}

impl<'a, S: Stage> Writer<'a, &'a mut S> {
    pub fn new(
        request: &'a Request,
        decoder: &'a Decoder,
        stage: &'a mut S,
        table: &'static TableSchema,
        cycle: u64,
        schema: u32,
        target_rows: usize,
    ) -> Result<Self> {
        Self::start(
            request,
            decoder,
            stage,
            table,
            cycle,
            schema,
            (target_rows, wire::MAX_WIRE),
        )
    }
}
impl<'a, S: Stage> Writer<'a, S> {
    /// Share a bounded page builder across all devices in one collection.
    pub fn packed(
        request: &'a Request,
        decoder: &'a Decoder,
        stage: S,
        table: &'static TableSchema,
        cycle: u64,
        schema: u32,
        target_rows: usize,
    ) -> Result<Self> {
        Self::start(
            request,
            decoder,
            stage,
            table,
            cycle,
            schema,
            (target_rows, MIB),
        )
    }
    pub fn rows(&self) -> Result<u64> {
        if self.failed {
            return Err(Error::Integrity);
        }
        self.staged
            .page
            .rows
            .checked_add(self.offsets.len() as u64)
            .ok_or(Error::Oversize)
    }
    fn start(
        request: &'a Request,
        decoder: &'a Decoder,
        stage: S,
        table: &'static TableSchema,
        cycle: u64,
        schema: u32,
        (target_rows, buffer_limit): (usize, usize),
    ) -> Result<Self> {
        stage.check()?;
        if target_rows == 0
            || target_rows > wire::MAX_ROWS
            || crate::table(table.name) != Some(table)
            || table.columns_of(schema).is_none()
        {
            return Err(Error::Integrity);
        }
        let scratch = request.reserve(buffer_limit + MIB, false)?;
        let credit = request.reserve(MIB, false)?;
        Ok(Self {
            request,
            decoder,
            stage,
            table,
            staged: StagedPage {
                page: TablePage {
                    table: table.name.into(),
                    cycle,
                    schema,
                    rows: 0,
                    parts: Vec::with_capacity(PARTS),
                },
                _credit: credit,
            },
            buffer_limit,
            bytes: Zeroizing::new(Vec::with_capacity(buffer_limit)),
            offsets: Vec::with_capacity(target_rows + 1),
            target_rows,
            failed: false,
            _scratch: scratch,
        })
    }

    pub fn push(&mut self, row: InputRow<'_>) -> Result<()> {
        if self.failed {
            return Err(Error::Integrity);
        }
        self.failed = true;
        self.stage.check()?;
        let columns = self
            .table
            .columns_of(self.staged.page.schema)
            .ok_or(Error::Integrity)?;
        let size = row.size(columns)?;
        if self.offsets.len() == self.target_rows || self.bytes.len() + size > self.buffer_limit {
            self.flush()?;
        }
        if size > self.buffer_limit {
            // An unusually large row is encoded on its own. Reserve its
            // complete wire representation before allocating the buffer.
            let _extra = self.request.reserve(size, false)?;
            let mut large = Zeroizing::new(Vec::with_capacity(size));
            row.append(&mut large)?;
            std::mem::swap(&mut self.bytes, &mut large);
            self.offsets.push(0);
            let result = self.flush();
            std::mem::swap(&mut self.bytes, &mut large);
            result?;
        } else {
            self.offsets.push(self.bytes.len());
            row.append(&mut self.bytes)?;
        }
        self.failed = false;
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        let rows = self.offsets.len();
        if rows == 0 {
            return Ok(());
        }
        self.offsets.push(self.bytes.len());
        self.write(0, rows)?;
        self.offsets.clear();
        use zeroize::Zeroize;
        self.bytes.as_mut_slice().zeroize();
        self.bytes.clear();
        Ok(())
    }

    fn write(&mut self, start: usize, end: usize) -> Result<()> {
        self.stage.check()?;
        if self.staged.page.parts.len() >= PARTS {
            return Err(Error::Oversize);
        }
        let rows = end - start;
        let job = Job {
            mode: wire::ENCODE,
            table: self.table,
            version: self.staged.page.schema,
            rows,
            offset: 0,
            length: rows,
        };
        let reserved = self
            .request
            .reserve(wire::CHILD_LIMIT + 4 * MAX_PLAINTEXT + MIB, true)?;
        let slice = &self.bytes[self.offsets[start]..self.offsets[end]];
        let parquet = match self.decoder.execute(job, slice) {
            Err(Error::Oversize) if rows > 1 => {
                drop(reserved);
                let middle = start + rows / 2;
                self.write(start, middle)?;
                return self.write(middle, end);
            }
            other => other?,
        };
        self.stage.check()?;
        let generation = self.stage.generation()?;
        self.stage.check()?;
        let sealed = generation.seal(Purpose::TablePart, &parquet)?;
        self.stage.check()?;
        self.stage.stage(&sealed)?;
        self.stage.check()?;
        let page = &mut self.staged.page;
        page.parts.push(TablePart {
            first_row: page.rows,
            rows: rows as u64,
            reference: sealed.reference,
        });
        page.rows = page.rows.checked_add(rows as u64).ok_or(Error::Oversize)?;
        Ok(())
    }

    pub fn finish(mut self) -> Result<StagedPage> {
        if self.failed {
            return Err(Error::Integrity);
        }
        self.flush()?;
        self.stage.check()?;
        self.staged.page.check()?;
        Ok(self.staged)
    }
}
