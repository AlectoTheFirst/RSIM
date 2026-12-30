//! Stage rows with bounded memory while devices finish out of order.
//! A temporary file belongs to this cycle only. Its encrypted fragments
//! never become a store format. Publication writes regular Parquet files.
use super::*;
use std::io::{Read, Seek, SeekFrom};

const RESIDENT: usize = 8 * 1024 * 1024;
const BATCH: usize = 1024 * 1024;

#[derive(Debug)]
enum Data {
    Memory(Vec<Row>),
    Disk { position: u64, length: usize },
}

#[derive(Debug)]
struct Part {
    blob: String,
    offset: u64,
    count: u64,
    data: Data,
}

#[derive(Debug, Default)]
pub(super) struct Rows {
    resident: usize,
    spool: Option<fs::File>,
    devices: BTreeMap<String, BTreeMap<String, Vec<Part>>>,
}

fn row_bytes(row: &Row) -> usize {
    std::mem::size_of::<Row>()
        + row.capacity() * std::mem::size_of::<crate::Cell>()
        + row
            .iter()
            .map(|v| match v {
                crate::Cell::Str(s) => s.capacity(),
                _ => 0,
            })
            .sum::<usize>()
}

impl Rows {
    pub(super) fn remove(&mut self, device: &str) {
        self.devices.remove(device);
    }

    fn stash(&mut self, store: &Store, rows: Vec<Row>, bytes: usize) -> Result<Data, StoreError> {
        if bytes <= RESIDENT - self.resident {
            self.resident += bytes;
            return Ok(Data::Memory(rows));
        }
        let io = |e| StoreError::io(&store.dir, e);
        if self.spool.is_none() {
            self.spool = Some(tempfile::tempfile_in(&store.dir).map_err(io)?);
        }
        let file = self.spool.as_mut().expect("opened the spool");
        let position = file.stream_position().map_err(io)?;
        let plain = serde_json::to_vec(&rows)?;
        let encrypted = Context::new("stage", &position.to_string())
            .seal(store.keys.encryption_key(), &plain)?;
        file.write_all(&encrypted).map_err(io)?;
        Ok(Data::Disk {
            position,
            length: encrypted.len(),
        })
    }

    pub(super) fn add(
        &mut self,
        store: &Store,
        device: &str,
        tables: BTreeMap<String, Vec<(Hash, Vec<Row>)>>,
        mut next: impl FnMut() -> Result<Option<Vec<Row>>, StoreError>,
    ) -> Result<(), StoreError> {
        let before = self.resident;
        let staged = self.stage(store, tables, &mut next);
        match staged {
            Ok(parts) => {
                self.devices.insert(device.into(), parts);
                Ok(())
            }
            Err(error) => {
                self.resident = before;
                Err(error)
            }
        }
    }

    fn stage(
        &mut self,
        store: &Store,
        tables: BTreeMap<String, Vec<(Hash, Vec<Row>)>>,
        next: &mut impl FnMut() -> Result<Option<Vec<Row>>, StoreError>,
    ) -> Result<BTreeMap<String, Vec<Part>>, StoreError> {
        let mut staged = BTreeMap::new();
        for (name, sections) in tables {
            let schema = crate::table(&name)
                .ok_or_else(|| StoreError::Invalid("unknown table in device update".into()))?;
            let mut parts = Vec::new();
            for (blob, rows) in sections {
                let mut offset = 0;
                let mut batch = Some(rows);
                while let Some(rows) = batch {
                    schema.check(&rows)?;
                    let mut rows = rows.into_iter().peekable();
                    while rows.peek().is_some() {
                        let mut group = Vec::new();
                        let mut bytes = 0;
                        while let Some(row) =
                            rows.next_if(|row| bytes == 0 || bytes + row_bytes(row) <= BATCH)
                        {
                            bytes += row_bytes(&row);
                            group.push(row);
                        }
                        bytes += (group.capacity() - group.len()) * std::mem::size_of::<Row>();
                        let count = group.len() as u64;
                        parts.push(Part {
                            blob: blob.to_string(),
                            offset,
                            count,
                            data: self.stash(store, group, bytes)?,
                        });
                        offset += count;
                    }
                    batch = next()?;
                }
            }
            staged.insert(name, parts);
        }
        Ok(staged)
    }

    pub(super) fn write(
        &mut self,
        store: &Store,
        cycle: u64,
        manifests: &mut BTreeMap<String, DeviceManifest>,
    ) -> Result<(), StoreError> {
        for t in TABLES {
            if !self
                .devices
                .values()
                .any(|tables| tables.contains_key(t.name))
            {
                continue;
            }
            let props = WriterProperties::builder()
                .set_compression(Compression::SNAPPY)
                .set_max_row_group_bytes(Some(RESIDENT))
                .set_created_by("rsim-store".into())
                .build();
            let path = store.table_path(t.name, cycle);
            let io = |e| StoreError::io(&path, e);
            let mut tmp = tempfile::NamedTempFile::new_in(&store.dir).map_err(io)?;
            let output = SegmentWriter::new(
                tmp.as_file_mut(),
                store.keys.encryption_key(),
                Context::new("table", &table_name(t.name, cycle)),
            )
            .map_err(io)?;
            let mut writer = ArrowWriter::try_new(output, t.arrow_schema(), Some(props))?;
            let mut first = 0;
            for (d, tables) in &mut self.devices {
                let Some(parts) = tables.remove(t.name) else {
                    continue;
                };
                let rows = parts.iter().map(|part| part.count).sum();
                manifests
                    .get_mut(d)
                    .expect("a manifest for each staged device")
                    .tables
                    .insert(
                        t.name.to_string(),
                        TableRef {
                            cycle,
                            version: t.version,
                            first_row: first,
                            rows,
                        },
                    );
                first += rows;
                for part in parts {
                    let data = match part.data {
                        Data::Memory(rows) => rows,
                        Data::Disk { position, length } => {
                            let file = self.spool.as_mut().expect("staged file");
                            file.seek(SeekFrom::Start(position)).map_err(io)?;
                            let mut bytes = vec![0; length];
                            file.read_exact(&mut bytes).map_err(io)?;
                            let bytes = Context::new("stage", &position.to_string())
                                .open(store.keys.encryption_key(), bytes)?;
                            serde_json::from_slice(&bytes)?
                        }
                    };
                    let input = std::iter::once((d.as_str(), part.blob.as_str(), data.as_slice()));
                    let batch = if part.offset == 0 {
                        t.batch(input)?
                    } else {
                        t.batch_at(input, part.offset)?
                    };
                    writer.write(&batch)?;
                }
            }
            writer
                .into_inner()?
                .finish()
                .map_err(io)?
                .sync_all()
                .map_err(io)?;
            tmp.persist_noclobber(&path).map_err(|e| {
                if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                    StoreError::Conflict(format!(
                        "{} exists: another writer wrote the same cycle",
                        file_id(&path)
                    ))
                } else {
                    io(e.error)
                }
            })?;
        }
        Ok(())
    }
}
