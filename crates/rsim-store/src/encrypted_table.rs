//! Parquet offsets refer to the plaintext file. Each cursor has its own
//! position and shares the authenticated segment reader.

use std::fs::File;
use std::io::{self, Read};
use std::sync::Arc;

use bytes::Bytes;
use parquet::errors::{ParquetError, Result};
use parquet::file::reader::{ChunkReader, Length};

use crate::segments::{Context, SegmentReader};

pub(crate) struct EncryptedTable(Arc<SegmentReader>);

impl EncryptedTable {
    pub(crate) fn open(file: File, key: &[u8; 32], context: Context<'_>) -> io::Result<Self> {
        Ok(Self(Arc::new(SegmentReader::open(file, key, context)?)))
    }
}

impl Length for EncryptedTable {
    fn len(&self) -> u64 {
        self.0.len()
    }
}

pub(crate) struct Cursor {
    reader: Arc<SegmentReader>,
    position: u64,
}

impl Read for Cursor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.reader.read_at(self.position, buf)?;
        self.position += n as u64;
        Ok(n)
    }
}

impl ChunkReader for EncryptedTable {
    type T = Cursor;

    fn get_read(&self, start: u64) -> Result<Cursor> {
        if start > self.len() {
            return Err(ParquetError::EOF("offset past the table".into()));
        }
        Ok(Cursor {
            reader: Arc::clone(&self.0),
            position: start,
        })
    }

    fn get_bytes(&self, start: u64, length: usize) -> Result<Bytes> {
        let mut reader = self.get_read(start)?;
        if length as u64 > self.len() - start {
            return Err(ParquetError::EOF("range past the table".into()));
        }
        let mut buf = vec![0; length];
        reader.read_exact(&mut buf)?;
        Ok(buf.into())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::{Seek, SeekFrom, Write};

    use arrow_array::{ArrayRef, BinaryArray, RecordBatch};
    use parquet::arrow::ArrowWriter;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use parquet::basic::Compression;
    use parquet::file::properties::{EnabledStatistics, WriterProperties};

    use super::*;
    use crate::envelope;
    use crate::segments::{Context, SEGMENT_SIZE, SegmentWriter};

    fn batch(value: &[u8]) -> RecordBatch {
        let data: ArrayRef = Arc::new(BinaryArray::from(vec![value]));
        RecordBatch::try_from_iter([("payload", data)]).unwrap()
    }

    #[test]
    fn encrypted_parquet_reopens_and_authenticates_the_selected_row_group() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("table.parquet");
        let (seed, sealed) = envelope::provision().unwrap();
        let context = Context {
            key_version: 1,
            kind: "table",
            name: "routes/7",
        };
        let marker = b"synthetic-route-in-second-group";
        let expected = batch(marker);
        {
            let keys = envelope::open(&seed[..], &sealed).unwrap();
            let file = File::create_new(&path).unwrap();
            let output = SegmentWriter::new(file, keys.encryption_key(), context).unwrap();
            let props = WriterProperties::builder()
                .set_compression(Compression::SNAPPY)
                .set_statistics_enabled(EnabledStatistics::None)
                .set_dictionary_enabled(false)
                .build();
            let mut writer = ArrowWriter::try_new(output, expected.schema(), Some(props)).unwrap();
            // The first group spans several segments even after compression.
            let mut bytes = vec![0; 5 * SEGMENT_SIZE];
            getrandom::fill(&mut bytes).unwrap();
            writer.write(&batch(&bytes)).unwrap();
            writer.flush().unwrap();
            writer.write(&expected).unwrap();
            writer
                .into_inner()
                .unwrap()
                .finish()
                .unwrap()
                .sync_all()
                .unwrap();
        }
        let ciphertext = fs::read(&path).unwrap();
        assert!(!ciphertext.windows(marker.len()).any(|w| w == marker));
        assert!(!ciphertext.ends_with(b"PAR1"));

        let keys = envelope::open(&seed[..], &sealed).unwrap();
        let reopen = || {
            let file = File::open(&path).unwrap();
            let reader = SegmentReader::open(file, keys.encryption_key(), context).unwrap();
            EncryptedTable(Arc::new(reader))
        };
        let select = |index| -> Result<Vec<RecordBatch>> {
            ParquetRecordBatchReaderBuilder::try_new(reopen())?
                .with_row_groups(vec![index])
                .build()?
                .map(|batch| batch.map_err(ParquetError::from))
                .collect()
        };
        let table = reopen();
        assert_eq!(table.get_bytes(0, 4).unwrap().as_ref(), b"PAR1");
        assert!(table.get_bytes(u64::MAX, 1).is_err());
        assert!(table.get_bytes(table.len(), usize::MAX).is_err());
        assert_eq!(select(0).unwrap()[0].num_rows(), 1);
        assert_eq!(
            select(1).unwrap().as_slice(),
            std::slice::from_ref(&expected)
        );

        // Damage a segment inside group 0. Selecting group 1 must skip it.
        let offset = 2 * SEGMENT_SIZE;
        let mut file = File::options().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(offset as u64)).unwrap();
        file.write_all(&[ciphertext[offset] ^ 1]).unwrap();
        drop(file);
        assert_eq!(select(1).unwrap(), [expected]);
        assert!(select(0).is_err());
    }
}
