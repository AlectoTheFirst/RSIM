//! Range offsets are per original file. Keep only the union of approved
//! ranges, once, in source order. No typed cell, source index or span is
//! reconstructed from the current vendor extractor.
use super::*;
use arrow_array::{Array, BooleanArray, RecordBatch, StringArray, UInt64Array};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use rsim_store::{
    Cell, ColType, Column, TableRef,
    codec::{TablePage, TablePart},
    parts::{InputRow, Writer},
};

type PageId = (String, u64);
type RangeId = (u64, u64, String);

pub(super) struct Tables {
    pages: BTreeMap<PageId, Reference>,
    ranges: BTreeMap<(PageId, RangeId), u64>,
    pub rows: u64,
}

impl Tables {
    pub fn reference(&self, name: &str, cycle: u64) -> Result<Reference> {
        self.pages
            .get(&(name.into(), cycle))
            .copied()
            .ok_or(Integrity)
    }
    pub fn translate(&self, device: &str, name: &str, range: &mut TableRef) -> Result<()> {
        let key = (
            (name.into(), range.cycle),
            (range.first_row, range.rows, device.into()),
        );
        range.first_row = *self.ranges.get(&key).ok_or(Integrity)?;
        Ok(())
    }
}

struct Rows<I> {
    source: I,
    current: Option<RecordBatch>,
    row: usize,
    offset: u64,
}
impl<I: Iterator<Item = std::result::Result<RecordBatch, E>>, E> Rows<I> {
    fn next(&mut self, expected: u64) -> Result<(&RecordBatch, usize)> {
        require(expected >= self.offset, Integrity)?;
        loop {
            if let Some(b) = &self.current {
                let left = b.num_rows() - self.row;
                let skip = (expected - self.offset).min(left as u64) as usize;
                self.row += skip;
                self.offset += skip as u64;
                if self.row < b.num_rows() {
                    break;
                }
            }
            self.current = Some(
                self.source
                    .next()
                    .ok_or(Integrity)?
                    .map_err(|_| Integrity)?,
            );
            self.row = 0;
        }
        let row = self.row;
        self.row += 1;
        self.offset += 1;
        Ok((self.current.as_ref().ok_or(Integrity)?, row))
    }
}

fn column<T: 'static>(batch: &RecordBatch, index: usize) -> Result<&T> {
    batch
        .columns()
        .get(index)
        .and_then(|a| a.as_any().downcast_ref::<T>())
        .ok_or(Integrity)
}
fn cell(b: &RecordBatch, pos: usize, i: usize, c: &Column) -> Result<Cell> {
    if b.column(pos).is_null(i) {
        require(c.nullable, Integrity)?;
        return Ok(Cell::Null);
    }
    Ok(match c.ty {
        ColType::Str => Cell::Str(column::<StringArray>(b, pos)?.value(i).to_owned()),
        ColType::U64 => Cell::U64(column::<UInt64Array>(b, pos)?.value(i)),
        ColType::Bool => Cell::Bool(column::<BooleanArray>(b, pos)?.value(i)),
    })
}

#[derive(Serialize, Deserialize)]
struct Done {
    page: Vec<u8>,
    physical: Physical,
}

pub(super) fn build<A: Access>(
    out: &Target<'_, A>,
    source: &SourceStore,
    history: &History,
    blobs: &BTreeMap<Id, Rekeyed>,
) -> Result<Tables> {
    let mut result = Tables {
        pages: BTreeMap::new(),
        ranges: BTreeMap::new(),
        rows: 0,
    };
    for (id, ranges) in &history.ranges {
        out.access.check().map_err(|_| Admission)?;
        let (name, cycle) = id;
        let table = rsim_store::table(name).ok_or(Integrity)?;
        let version = ranges.values().next().ok_or(Integrity)?.original.version;
        let schema = table.arrow_schema_of_version(version).ok_or(Rules)?;
        let columns = table.columns_of(version).ok_or(Rules)?;
        let mut count = 0u64;
        for key in ranges.keys() {
            result.ranges.insert((id.clone(), key.clone()), count);
            count = count.checked_add(key.1).ok_or(Budget)?;
        }
        result.rows = result.rows.checked_add(count).ok_or(Budget)?;
        let label = format!("table/{cycle:020}/{name}");
        if let Some(done) = out.journal.get::<Done>(label.as_bytes())? {
            let page =
                TablePage::decode(&done.page, done.page.len() * 3 + 4096).map_err(|_| Integrity)?;
            require(
                page.cycle == *cycle
                    && page.table == *name
                    && page.schema == version
                    && page.rows == count,
                Integrity,
            )?;
            for part in page.parts {
                out.check(&part.reference)?;
            }
            result
                .pages
                .insert(id.clone(), done.physical.verify(out, Purpose::TablePart)?);
            continue;
        }

        let path = source
            .dir()
            .join("tables")
            .join(table.name)
            .join(format!("{cycle:020}.parquet"));
        let file = legacy::regular(&path, legacy::MAX_FILE)?;
        let reader = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|_| Integrity)?;
        require(reader.schema() == &schema, Integrity)?;
        let size =
            u64::try_from(reader.metadata().file_metadata().num_rows()).map_err(|_| Integrity)?;
        let mut rows = Rows {
            source: reader
                .with_batch_size(1024)
                .build()
                .map_err(|_| Integrity)?,
            current: None,
            row: 0,
            offset: 0,
        };
        let (budget, decoder) = out.access.table_reader().map_err(|_| Admission)?;
        let mut stage = out.store.table_stage(out.access, out.generation);
        let mut writer = Writer::new(budget, decoder, &mut stage, table, *cycle, version, 1024)
            .map_err(|_| Budget)?;
        for ((start, n, device), range) in ranges {
            let end = start.checked_add(*n).ok_or(Budget)?;
            require(end <= size, Integrity)?;
            for row in *start..end {
                let (batch, i) = rows.next(row)?;
                require(
                    batch.schema() == schema
                        && !(0..3).any(|p| batch.column(p).is_null(i))
                        && column::<StringArray>(batch, 0)?.value(i) == device,
                    Integrity,
                )?;
                let old = column::<StringArray>(batch, 1)?
                    .value(i)
                    .parse::<Id>()
                    .map_err(|_| Integrity)?;
                require(range.blobs.contains(&old), Integrity)?;
                let blob = blobs.get(&old).ok_or(Integrity)?.new;
                let index = column::<UInt64Array>(batch, 2)?.value(i);
                let cells = columns
                    .iter()
                    .enumerate()
                    .map(|(p, c)| cell(batch, p + 3, i, c))
                    .collect::<Result<Vec<_>>>()?;
                writer
                    .push(InputRow {
                        device,
                        blob,
                        index,
                        cells: &cells,
                    })
                    .map_err(|_| Integrity)?;
            }
        }
        let staged = writer.finish().map_err(|_| Integrity)?;
        let page = staged.page();
        require(page.rows == count, Integrity)?;
        for TablePart { reference, .. } in &page.parts {
            out.check(reference)?;
        }
        let encoded = page.encode().map_err(|_| Integrity)?;
        let reference = out.seal(Purpose::TablePart, &encoded)?;
        out.journal.put(
            label.as_bytes(),
            &Done {
                page: encoded,
                physical: reference.into(),
            },
        )?;
        result.pages.insert(id.clone(), reference);
    }
    Ok(result)
}
