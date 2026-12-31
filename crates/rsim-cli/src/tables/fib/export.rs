//! Emit one projected row at a time for CSV and one Arrow batch at a time
//! for Parquet. Both writers consume the same ordered walk as a page.
use super::{Loaded, Scan, Selection, TableDef, Value, frame};
use crate::{QueryError, tables::invalid};
use arrow_array::{
    ArrayRef, RecordBatch,
    builder::{ListBuilder, StringBuilder},
};
use rsim_contract::table::ColumnType;
use std::{io::Write, sync::Arc};

enum Column {
    Text(StringBuilder),
    List(ListBuilder<StringBuilder>),
}

impl Column {
    fn append(&mut self, cell: Value) {
        match self {
            Self::Text(b) => b.append_option(cell.as_str()),
            Self::List(b) => {
                if let Some(items) = cell.as_array() {
                    for item in items {
                        b.values().append_option(item.as_str());
                    }
                }
                b.append(!cell.is_null());
            }
        }
    }
    fn finish(&mut self) -> ArrayRef {
        match self {
            Self::Text(b) => Arc::new(b.finish()),
            Self::List(b) => Arc::new(b.finish()),
        }
    }
}

fn csv(out: &mut impl Write, row: impl IntoIterator<Item = Value>) -> std::io::Result<()> {
    for (i, v) in row.into_iter().enumerate() {
        if i > 0 {
            out.write_all(b",")?;
        }
        match v {
            Value::Null => {}
            Value::String(t) => frame::csv_field(out, &t)?,
            list => frame::csv_field(out, &list.to_string())?,
        }
    }
    out.write_all(b"\r\n")
}

pub(in crate::tables) fn write(
    t: &Loaded,
    def: &TableDef,
    sel: &Selection,
    format: &str,
    out: &mut (impl Write + Send),
) -> Result<Result<&'static str, String>, QueryError> {
    if sel.limit.is_some() || sel.cursor.is_some() {
        return Err(invalid("an export takes no limit and no cursor".into()));
    }
    let scan = Scan::new(t, def, sel, false).map_err(invalid)?;
    let (columns, index) = frame::projection(def, sel).map_err(invalid)?;
    let write = || -> Result<_, String> {
        if format == "csv" {
            csv(out, columns.iter().cloned().map(Value::String)).map_err(|e| e.to_string())?;
            scan.ordered(0, scan.count, |h| {
                csv(out, scan.row(h, &columns)).map_err(|e| e.to_string())
            })?;
            return Ok("text/csv; charset=utf-8");
        }
        let fields = index
            .iter()
            .map(|&i| (def.columns[i].name, def.columns[i].kind));
        let (mut writer, schema) = frame::parquet_columns(out, fields.clone())?;
        let mut arrays: Vec<_> = fields
            .map(|(_, kind)| match kind {
                ColumnType::List => Column::List(ListBuilder::new(StringBuilder::new())),
                _ => Column::Text(StringBuilder::new()),
            })
            .collect();
        let mut flush = |a: &mut [Column]| {
            let batch =
                RecordBatch::try_new(schema.clone(), a.iter_mut().map(Column::finish).collect())
                    .map_err(|e| e.to_string())?;
            writer.write(&batch).map_err(|e| e.to_string())
        };
        let mut count = 0;
        scan.ordered(0, scan.count, |h| {
            for (b, cell) in arrays.iter_mut().zip(scan.row(h, &columns)) {
                b.append(cell)
            }
            count += 1;
            if count == frame::CHUNK {
                flush(&mut arrays)?;
                count = 0;
            }
            Ok(())
        })?;
        if count > 0 {
            flush(&mut arrays)?
        }
        writer.close().map_err(|e| e.to_string())?;
        Ok("application/vnd.apache.parquet")
    };
    Ok(write())
}
