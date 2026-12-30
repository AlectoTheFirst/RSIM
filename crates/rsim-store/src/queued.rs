//! Encrypted, single-use scratch space for payloads waiting for a worker.
//! The anonymous file disappears on drop and is never part of a snapshot.
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, Write};

use crate::segments::{Context, SegmentWriter};
use crate::{Hash, Store, StoreError};

#[derive(Debug)]
pub struct QueuedBytes {
    file: File,
    parts: VecDeque<(Hash, usize)>,
}

impl Store {
    /// Stage a sequence in an anonymous file inside the store directory.
    /// Keep each block's identity in memory so reads preserve input order.
    pub fn stage_bytes(
        &self,
        blocks: impl IntoIterator<Item = Result<Vec<u8>, StoreError>>,
    ) -> Result<QueuedBytes, StoreError> {
        self.require_writer()?;
        let io = |e| StoreError::io(self.dir(), e);
        let mut file = tempfile::tempfile_in(self.dir()).map_err(io)?;
        let mut parts = VecDeque::new();
        let mut start = 0;
        for block in blocks {
            let bytes = block?;
            let key = self.keys().hash(&bytes);
            let mut writer = SegmentWriter::new(
                &mut file,
                self.keys().encryption_key(),
                Context::new("queue", &key.to_string()),
            )
            .map_err(io)?;
            writer.write_all(&bytes).map_err(io)?;
            writer.finish().map_err(io)?;
            let end = file.stream_position().map_err(io)?;
            let size = usize::try_from(end - start)
                .map_err(|_| StoreError::Invalid("queue block too large".into()))?;
            parts.push_back((key, size));
            start = end;
        }
        file.rewind().map_err(io)?;
        Ok(QueuedBytes { file, parts })
    }
}

impl QueuedBytes {
    /// Read and authenticate the next block in the order it was staged.
    pub fn read(&mut self, store: &Store) -> Result<Vec<u8>, StoreError> {
        let (key, size) = self
            .parts
            .pop_front()
            .ok_or_else(|| StoreError::Invalid("missing queue block".into()))?;
        let mut encrypted = vec![0; size];
        self.file
            .read_exact(&mut encrypted)
            .map_err(|e| StoreError::io(store.dir(), e))?;
        Context::new("queue", &key.to_string()).open(store.keys().encryption_key(), encrypted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keys;

    #[test]
    fn queued_blocks_reopen_in_order_and_reject_a_damaged_block() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Keys::new([1; 32], [2; 32])).unwrap();
        let blocks = [Vec::new(), vec![7; 160_000], vec![1; 100]];
        let mut queued = store.stage_bytes(blocks.iter().cloned().map(Ok)).unwrap();
        for bytes in blocks {
            assert_eq!(queued.read(&store).unwrap(), bytes);
        }
        assert!(queued.read(&store).is_err());
        let mut queued = store.stage_bytes([Ok(vec![1; 100])]).unwrap();
        queued.file.set_len(1).unwrap();
        assert!(queued.read(&store).is_err());
        assert_eq!(store.head().unwrap(), None);
    }
}
