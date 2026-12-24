use arrow_array::{Array, BooleanArray, RecordBatch, StringArray, UInt64Array};
use parquet::arrow::{ArrowWriter, arrow_reader::ParquetRecordBatchReaderBuilder};
use parquet::basic::{Compression, Encoding, Type};
use parquet::column::page::Page;
use parquet::file::properties::WriterProperties;
use parquet::file::{metadata::ColumnChunkMetaData, serialized_reader::SerializedPageReader};
use rsim_store::{ColType, Column, PREFIX_COLUMNS, TableSchema, codec::MAX_PLAINTEXT};
use rustix::process::{Resource, Rlimit, setrlimit};
use std::io::{Read, Write};
use std::sync::Arc;

#[path = "wire.rs"]
mod wire;

use wire::{MAX_BATCH, MAX_ROWS, MAX_WIRE, TOO_LARGE, Value};
type Result<T> = std::result::Result<T, u8>;
const INVALID: u8 = 1;
fn invalid<T>(_: T) -> u8 {
    INVALID
}

fn cap(resource: Resource, limit: u64) -> Result<()> {
    setrlimit(
        resource,
        Rlimit {
            current: Some(limit),
            maximum: Some(limit),
        },
    )
    .map_err(invalid)
}

// Reject writes that cross the file cap, including the footer.
#[derive(Default)]
struct Encoded {
    bytes: Vec<u8>,
    full: bool,
}

impl Write for Encoded {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.full || data.len() > MAX_PLAINTEXT - self.bytes.len() {
            self.full = true;
            return Err(std::io::Error::other("part size limit"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode(table: &TableSchema, version: u32, rows: usize, bytes: &[u8]) -> Result<Vec<u8>> {
    let batch = wire::batch(table, version, rows, bytes).ok_or(INVALID)?;
    let props = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .set_dictionary_enabled(false)
        .set_created_by("rsim-store".into())
        .build();
    let mut buffer = Encoded::default();
    let written =
        ArrowWriter::try_new(&mut buffer, batch.schema(), Some(props)).and_then(|mut writer| {
            writer.write(&batch)?;
            writer.close()
        });
    if buffer.full {
        return Err(TOO_LARGE as u8);
    }
    written.map_err(invalid)?;
    Ok(buffer.bytes)
}

fn flatten(table: &TableSchema, batch: &RecordBatch) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for row in 0..batch.num_rows() {
        for (c, a) in table.all_columns().zip(batch.columns()) {
            let value = if a.is_null(row) {
                if !c.nullable {
                    return Err(INVALID);
                }
                Value::Null
            } else {
                match c.ty {
                    ColType::Str => Value::Str(
                        a.as_any()
                            .downcast_ref::<StringArray>()
                            .ok_or(INVALID)?
                            .value(row),
                    ),
                    ColType::U64 => Value::U64(
                        a.as_any()
                            .downcast_ref::<UInt64Array>()
                            .ok_or(INVALID)?
                            .value(row),
                    ),
                    ColType::Bool => Value::Bool(
                        a.as_any()
                            .downcast_ref::<BooleanArray>()
                            .ok_or(INVALID)?
                            .value(row),
                    ),
                }
            };
            value.write(&mut out).ok_or(TOO_LARGE as u8)?;
        }
    }
    Ok(out)
}

// Dictionary indices are tiny even when every row expands to a long string.
// Bound the largest possible expansion before asking Arrow to materialize it.
fn dictionary_bound(
    file: &bytes::Bytes,
    column: &ColumnChunkMetaData,
    rows: usize,
) -> Result<usize> {
    if column.column_type() != Type::BYTE_ARRAY {
        return Ok(0);
    }
    for encoding in column.encodings() {
        match encoding {
            Encoding::PLAIN | Encoding::RLE => {}
            Encoding::RLE_DICTIONARY | Encoding::PLAIN_DICTIONARY
                if column.dictionary_page_offset().is_some() => {}
            _ => return Err(INVALID),
        }
    }
    if column.dictionary_page_offset().is_none() {
        return Ok(0);
    }
    let mut pages =
        SerializedPageReader::new(Arc::new(file.clone()), column, rows, None).map_err(invalid)?;
    let Page::DictionaryPage {
        buf,
        num_values,
        encoding: Encoding::PLAIN | Encoding::PLAIN_DICTIONARY,
        ..
    } = pages.next().ok_or(INVALID)?.map_err(invalid)?
    else {
        return Err(INVALID);
    };
    let mut remaining = buf.as_ref();
    let mut longest = 0usize;
    for _ in 0..num_values {
        let (size, values) = remaining.split_at_checked(4).ok_or(INVALID)?;
        let n = u32::from_le_bytes(size.try_into().map_err(invalid)?) as usize;
        remaining = values.get(n..).ok_or(INVALID)?;
        longest = longest.max(n);
    }
    if !remaining.is_empty() {
        return Err(INVALID);
    }
    longest.checked_mul(rows).ok_or(TOO_LARGE as u8)
}

fn decode(
    table: &TableSchema,
    version: u32,
    rows: usize,
    offset: usize,
    length: usize,
    bytes: Vec<u8>,
) -> Result<Vec<u8>> {
    if length == 0
        || offset.checked_add(length).is_none_or(|n| n > rows)
        || !bytes.starts_with(b"PAR1")
        || !bytes.ends_with(b"PAR1")
        || bytes.len() < 12
    {
        return Err(INVALID);
    }
    let end = bytes.len() - 8;
    let footer = u32::from_le_bytes(bytes[end..end + 4].try_into().map_err(invalid)?) as usize;
    let data_end = end.checked_sub(footer).ok_or(INVALID)?;
    let expected = table.arrow_schema_of_version(version).ok_or(INVALID)?;
    let file = bytes::Bytes::from(bytes);
    let reader = ParquetRecordBatchReaderBuilder::try_new(file.clone()).map_err(invalid)?;
    let metadata = reader.metadata();
    if metadata.num_row_groups() != 1
        || metadata.file_metadata().num_rows() != rows as i64
        || *reader.schema() != expected
    {
        return Err(INVALID);
    }
    let group = metadata.row_group(0);
    if group.num_rows() != rows as i64 || group.num_columns() != expected.fields().len() {
        return Err(INVALID);
    }
    let mut expanded = 0usize;
    // Include offsets, validity, fixed-width values and any new upgrade columns.
    let mut decoded = (rows * 10 + 512)
        .checked_mul(table.all_columns().count())
        .ok_or(INVALID)?;
    let mut last = 4usize;
    for column in group.columns() {
        let start = usize::try_from(
            column
                .dictionary_page_offset()
                .unwrap_or_else(|| column.data_page_offset()),
        )
        .map_err(invalid)?;
        let compressed = usize::try_from(column.compressed_size()).map_err(invalid)?;
        let plain = usize::try_from(column.uncompressed_size()).map_err(invalid)?;
        let stop = start.checked_add(compressed).ok_or(INVALID)?;
        let data = usize::try_from(column.data_page_offset()).map_err(invalid)?;
        if column.file_path().is_some()
            || column.compression() != Compression::SNAPPY
            || start < last
            || stop > data_end
            || !(start..stop).contains(&data)
            || column.num_values() != rows as i64
            || plain == 0
        {
            return Err(INVALID);
        }
        expanded = expanded.checked_add(plain).ok_or(INVALID)?;
        if expanded > MAX_BATCH {
            return Err(TOO_LARGE as u8);
        }
        let dictionary = dictionary_bound(&file, column, rows)?;
        if column.column_type() == Type::BYTE_ARRAY {
            decoded = decoded
                .checked_add(plain)
                .and_then(|n| n.checked_add(dictionary))
                .ok_or(INVALID)?;
            if decoded > MAX_BATCH {
                return Err(TOO_LARGE as u8);
            }
        }
        last = stop;
    }
    if group.total_byte_size() != expanded as i64 {
        return Err(INVALID);
    }
    let mut reader = reader.with_batch_size(rows).build().map_err(invalid)?;
    let raw = reader.next().ok_or(INVALID)?.map_err(invalid)?;
    if raw.num_rows() != rows || raw.schema() != expected || reader.next().is_some() {
        return Err(INVALID);
    }
    if raw.get_array_memory_size() > MAX_BATCH {
        return Err(TOO_LARGE as u8);
    }
    let current = table.upgrade(&raw).map_err(invalid)?;
    if current.get_array_memory_size() > MAX_BATCH {
        return Err(TOO_LARGE as u8);
    }
    flatten(table, &current.slice(offset, length))
}

pub fn run() -> Result<()> {
    cap(Resource::Core, 0)?;
    cap(Resource::As, wire::CHILD_LIMIT as u64)?;
    cap(Resource::Cpu, 30)?;
    let mut stdin = std::io::stdin().lock();
    let mut mode = [0; 2];
    stdin.read_exact(&mut mode).map_err(invalid)?;
    let mut name = [0; 128];
    let name = name.get_mut(..mode[1] as usize).ok_or(INVALID)?;
    stdin.read_exact(name).map_err(invalid)?;
    let table = rsim_store::table(std::str::from_utf8(name).map_err(invalid)?).ok_or(INVALID)?;
    let mut number = || {
        let mut bytes = [0; 4];
        stdin.read_exact(&mut bytes).map_err(invalid)?;
        Ok::<u32, u8>(u32::from_be_bytes(bytes))
    };
    let version = number()?;
    let rows = number()? as usize;
    let offset = number()? as usize;
    let length = number()? as usize;
    let size = number()? as usize;
    if size == 0 || size > MAX_WIRE || rows == 0 || rows > MAX_ROWS {
        return Err(INVALID);
    }
    let mut bytes = vec![0; size];
    stdin.read_exact(&mut bytes).map_err(invalid)?;
    if stdin.read(&mut [0]).map_err(invalid)? != 0 {
        return Err(INVALID);
    }
    let output = match mode[0] {
        wire::ENCODE if offset == 0 && length == rows => encode(table, version, rows, &bytes)?,
        wire::DECODE if size <= MAX_PLAINTEXT => {
            decode(table, version, rows, offset, length, bytes)?
        }
        _ => return Err(INVALID),
    };
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&(output.len() as u32).to_be_bytes())
        .map_err(invalid)?;
    stdout.write_all(&output).map_err(invalid)?;
    stdout.flush().map_err(invalid)
}
