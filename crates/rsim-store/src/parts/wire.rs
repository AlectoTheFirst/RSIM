//! A flat pipe format for the three column types. A cell starts with a
//! presence byte. A present string has a four-byte length in big-endian order.

use super::{ColType, Column, PREFIX_COLUMNS, TableSchema};
use arrow_array::{
    ArrayRef, RecordBatch,
    builder::{BooleanBuilder, StringBuilder, UInt64Builder},
};
use std::sync::Arc;

pub const MAX_ROWS: usize = 65_536;
pub const MAX_BATCH: usize = 64 * 1024 * 1024;
pub const MAX_WIRE: usize = 48 * 1024 * 1024;
pub const CHILD_LIMIT: usize = 384 * 1024 * 1024;
pub const ENCODE: u8 = 1;
pub const DECODE: u8 = 2;
pub const TOO_LARGE: i32 = 42;

pub enum Value<'a> {
    Null,
    Str(&'a str),
    U64(u64),
    Bool(bool),
}

impl Value<'_> {
    pub fn write(&self, out: &mut Vec<u8>) -> Option<()> {
        let bytes = match self {
            Self::Null => 1,
            Self::Str(s) => 5usize.checked_add(s.len())?,
            Self::U64(_) => 9,
            Self::Bool(_) => 2,
        };
        if bytes > MAX_WIRE.checked_sub(out.len())? {
            return None;
        }
        out.push(u8::from(!matches!(self, Self::Null)));
        match self {
            Self::Null => {}
            Self::Str(s) => {
                out.extend_from_slice(&(s.len() as u32).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            Self::U64(n) => out.extend_from_slice(&n.to_be_bytes()),
            Self::Bool(b) => out.push(u8::from(*b)),
        }
        Some(())
    }
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (a, b) = input.split_at_checked(len)?;
    *input = b;
    Some(a)
}

fn cell<'a>(input: &mut &'a [u8], col: &Column) -> Option<Value<'a>> {
    match take(input, 1)?[0] {
        0 if col.nullable => return Some(Value::Null),
        1 => {}
        _ => return None,
    }
    Some(match col.ty {
        ColType::Str => {
            let n = u32::from_be_bytes(take(input, 4)?.try_into().ok()?) as usize;
            Value::Str(std::str::from_utf8(take(input, n)?).ok()?)
        }
        ColType::U64 => Value::U64(u64::from_be_bytes(take(input, 8)?.try_into().ok()?)),
        ColType::Bool => Value::Bool(match take(input, 1)?[0] {
            0 => false,
            1 => true,
            _ => return None,
        }),
    })
}

enum Builder {
    Str(StringBuilder),
    U64(UInt64Builder),
    Bool(BooleanBuilder),
}

/// The first pass bounds allocation, including per-row offsets and validity.
pub fn batch(table: &TableSchema, version: u32, rows: usize, bytes: &[u8]) -> Option<RecordBatch> {
    if rows == 0 || rows > MAX_ROWS || bytes.len() > MAX_WIRE {
        return None;
    }
    let schema = table.arrow_schema_of_version(version)?;
    let fields = PREFIX_COLUMNS
        .iter()
        .chain(table.columns_of(version)?.iter());
    let mut lengths = vec![0usize; schema.fields.len()];
    let mut input = bytes;
    for _ in 0..rows {
        for (c, n) in fields.clone().zip(&mut lengths) {
            if let Value::Str(s) = cell(&mut input, c)? {
                *n = n.checked_add(s.len())?;
            }
        }
    }
    let overhead = rows
        .checked_mul(10)?
        .checked_add(512)?
        .checked_mul(lengths.len())?;
    if !input.is_empty()
        || lengths
            .iter()
            .try_fold(overhead, |n, v| n.checked_add(*v))?
            > MAX_BATCH
    {
        return None;
    }
    let mut builders: Vec<_> = fields
        .clone()
        .zip(lengths)
        .map(|(c, n)| match c.ty {
            ColType::Str => Builder::Str(StringBuilder::with_capacity(rows, n)),
            ColType::U64 => Builder::U64(UInt64Builder::with_capacity(rows)),
            ColType::Bool => Builder::Bool(BooleanBuilder::with_capacity(rows)),
        })
        .collect();
    input = bytes;
    for _ in 0..rows {
        for (c, b) in fields.clone().zip(&mut builders) {
            match (b, cell(&mut input, c)?) {
                (Builder::Str(b), Value::Null) => b.append_null(),
                (Builder::Str(b), Value::Str(v)) => b.append_value(v),
                (Builder::U64(b), Value::Null) => b.append_null(),
                (Builder::U64(b), Value::U64(v)) => b.append_value(v),
                (Builder::Bool(b), Value::Null) => b.append_null(),
                (Builder::Bool(b), Value::Bool(v)) => b.append_value(v),
                _ => return None,
            }
        }
    }
    let columns: Vec<ArrayRef> = builders
        .iter_mut()
        .map(|b| -> ArrayRef {
            match b {
                Builder::Str(b) => Arc::new(b.finish()),
                Builder::U64(b) => Arc::new(b.finish()),
                Builder::Bool(b) => Arc::new(b.finish()),
            }
        })
        .collect();
    let batch = RecordBatch::try_new(schema, columns).ok()?;
    (batch.get_array_memory_size() <= MAX_BATCH).then_some(batch)
}
