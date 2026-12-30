//! Exercise both readers against the original encoder and the store writer.

use super::*;
use crate::segments::{SEGMENT_SIZE, SegmentReader};

#[test]
fn old_and_incremental_blob_readers_agree_across_segment_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Keys::new([1; 32], [2; 32]);
    let store = Store::open(dir.path(), keys.clone()).unwrap();
    for size in [
        0,
        1,
        SEGMENT_SIZE - 1,
        SEGMENT_SIZE,
        SEGMENT_SIZE + 1,
        3 * SEGMENT_SIZE,
    ] {
        let input: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
        let hash = store.put_blob(&input).unwrap();
        assert_eq!(store.read_blob(&hash).unwrap(), input);
        let mut legacy = tempfile::tempfile().unwrap();
        legacy
            .write_all(&blob::seal(&keys, &hash, &input).unwrap())
            .unwrap();
        for file in [legacy, fs::File::open(store.blob_path(&hash)).unwrap()] {
            let reader = SegmentReader::open(
                file,
                keys.encryption_key(),
                Context::new("blob", &hash.to_string()),
            )
            .unwrap();
            assert_eq!(reader.len(), size as u64);
            let mut chunk = [0; 4093];
            let mut at = 0;
            while at < size {
                let read = reader.read_at(at as u64, &mut chunk).unwrap();
                assert!(read > 0);
                assert_eq!(&chunk[..read], &input[at..at + read]);
                at += read;
            }
            assert_eq!(reader.read_at(at as u64, &mut chunk).unwrap(), 0);
        }
    }
}
