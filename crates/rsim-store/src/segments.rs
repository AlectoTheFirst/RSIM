//! Tink AES-GCM-HKDF streaming for immutable snapshot files.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Mutex;

use agrafe_crypto::Key;
use agrafe_crypto::streaming::{self, Decryptor, Encryptor, HEADER_LEN, Header, Layout};

use crate::StoreError;
use crate::error::file_id;

pub(crate) const SEGMENT_SIZE: usize = 64 * 1024;

fn layout() -> Layout {
    Layout::new(SEGMENT_SIZE).expect("a 64 KiB segment holds the header and tag")
}

#[derive(Clone, Copy)]
pub(crate) struct Context<'a> {
    pub(crate) key_version: u32,
    pub(crate) kind: &'a str,
    pub(crate) name: &'a str,
}

impl<'a> Context<'a> {
    pub(crate) fn new(kind: &'a str, name: &'a str) -> Self {
        Self {
            key_version: 1,
            kind,
            name,
        }
    }

    fn aad(self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(&(
            "rsim-snapshot-v1",
            SEGMENT_SIZE,
            self.key_version,
            self.kind,
            self.name,
        ))
    }

    pub(crate) fn seal(self, key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, StoreError> {
        streaming::encrypt(&Key::from_bytes(*key), &self.aad()?, layout(), plain)
            .map_err(|_| StoreError::Integrity(format!("encrypt {}", file_id(self.name.as_ref()))))
    }

    pub(crate) fn open(self, key: &[u8; 32], mut bytes: Vec<u8>) -> Result<Vec<u8>, StoreError> {
        let len =
            streaming::decrypt_in_place(&Key::from_bytes(*key), &self.aad()?, layout(), &mut bytes)
                .map_err(|_| {
                    StoreError::Integrity(format!("authenticate {}", file_id(self.name.as_ref())))
                })?;
        bytes.truncate(len);
        Ok(bytes)
    }
}

fn invalid(error: agrafe_crypto::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

pub(crate) struct SegmentWriter<W> {
    output: W,
    encryptor: Encryptor,
    sealed: Vec<u8>,
    failed: bool,
}

impl<W: Write> SegmentWriter<W> {
    pub(crate) fn new(mut output: W, key: &[u8; 32], context: Context<'_>) -> io::Result<Self> {
        let encryptor = Encryptor::new(&Key::from_bytes(*key), &context.aad()?, layout());
        output.write_all(encryptor.header().as_bytes())?;
        Ok(Self {
            output,
            encryptor,
            sealed: Vec::new(),
            failed: false,
        })
    }

    // An interrupted stream cannot resume after a partial ciphertext write.
    fn check(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("snapshot write failed"));
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<W> {
        self.check()?;
        self.encryptor.finish(&mut self.sealed).map_err(invalid)?;
        self.output.write_all(&self.sealed)?;
        self.output.flush()?;
        Ok(self.output)
    }
}

impl<W: Write> Write for SegmentWriter<W> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.failed = true;
        let n = input.len().min(layout().plaintext_per_segment());
        self.encryptor
            .update(&input[..n], &mut self.sealed)
            .map_err(invalid)?;
        self.output.write_all(&self.sealed)?;
        self.sealed.clear();
        self.failed = false;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        self.failed = true;
        self.output.flush()?;
        self.failed = false;
        Ok(())
    }
}

pub(crate) struct SegmentReader {
    len: u64,
    decryptor: Decryptor,
    current: Mutex<Segment>,
}

struct Segment {
    file: File,
    index: Option<u64>,
    bytes: Vec<u8>,
}

impl SegmentReader {
    pub(crate) fn open(mut file: File, key: &[u8; 32], context: Context<'_>) -> io::Result<Self> {
        let len = layout()
            .plaintext_len(file.metadata()?.len())
            .map_err(invalid)?;
        let mut bytes = [0; HEADER_LEN];
        file.rewind()?;
        file.read_exact(&mut bytes)?;
        let header = Header::parse(&bytes).map_err(invalid)?;
        let decryptor = Decryptor::new(&Key::from_bytes(*key), &context.aad()?, &header, layout());
        let mut segment = Segment {
            file,
            index: None,
            bytes: Vec::new(),
        };
        // Authenticate the length and context even for an empty file.
        segment.load(&decryptor, len, layout().segment_count(len) - 1)?;
        Ok(Self {
            len,
            decryptor,
            current: Mutex::new(segment),
        })
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn read_at(&self, mut offset: u64, output: &mut [u8]) -> io::Result<usize> {
        let mut segment = self
            .current
            .lock()
            .map_err(|_| io::Error::other("snapshot reader failed"))?;
        let mut copied = 0;
        while offset < self.len && copied < output.len() {
            let index = layout().segment_of(offset);
            segment.load(&self.decryptor, self.len, index)?;
            let start = (offset - layout().plaintext_start(index)) as usize;
            let source = &segment.bytes[start..];
            let n = source.len().min(output.len() - copied);
            output[copied..copied + n].copy_from_slice(&source[..n]);
            copied += n;
            offset += n as u64;
        }
        Ok(copied)
    }
}

impl Segment {
    fn load(&mut self, decryptor: &Decryptor, len: u64, index: u64) -> io::Result<()> {
        if self.index == Some(index) {
            return Ok(());
        }
        self.index = None;
        let range = layout().ciphertext_range(index, len);
        self.file.seek(SeekFrom::Start(range.start))?;
        self.bytes.resize((range.end - range.start) as usize, 0);
        self.file.read_exact(&mut self.bytes)?;
        let last = layout().is_last(index, len);
        let size = decryptor
            .open_in_place(index, &mut self.bytes, last)
            .map_err(invalid)?;
        self.bytes.truncate(size);
        self.index = Some(index);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const TABLE: Context<'_> = Context {
        key_version: 1,
        kind: "table",
        name: "routes/42.parquet",
    };

    fn encrypt(input: &[u8]) -> Vec<u8> {
        let mut writer = SegmentWriter::new(Vec::new(), &KEY, TABLE).unwrap();
        writer.write_all(input).unwrap();
        writer.finish().unwrap()
    }

    fn open(ciphertext: &[u8], key: &[u8; 32], context: Context<'_>) -> io::Result<SegmentReader> {
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(ciphertext)?;
        SegmentReader::open(file.reopen()?, key, context)
    }

    #[test]
    fn each_retry_has_a_fresh_header_and_authenticates_the_expected_file() {
        let bytes = encrypt(b"synthetic configuration");
        let retry = encrypt(b"synthetic configuration");
        assert_ne!(&bytes[..HEADER_LEN], &retry[..HEADER_LEN]);
        assert!(open(&bytes, &[8; 32], TABLE).is_err());
        for context in [
            Context {
                key_version: 2,
                ..TABLE
            },
            Context {
                kind: "blob",
                ..TABLE
            },
            Context {
                name: "routes/43.parquet",
                ..TABLE
            },
        ] {
            assert!(open(&bytes, &KEY, context).is_err());
        }
    }

    #[test]
    fn a_partial_write_cannot_be_finalized() {
        let mut sink = [0; HEADER_LEN + 1];
        let mut writer = SegmentWriter::new(&mut sink[..], &KEY, TABLE).unwrap();
        assert!(writer.write_all(&vec![4; SEGMENT_SIZE]).is_err());
        assert!(writer.finish().is_err());
    }

    #[test]
    fn authenticated_lengths_include_empty_and_full_final_segments() {
        let boundary = layout().first_segment_plaintext();
        for size in [
            0,
            boundary,
            boundary + 1,
            boundary + layout().plaintext_per_segment(),
        ] {
            let plain: Vec<_> = (0..size).map(|i| i as u8).collect();
            let bytes = encrypt(&plain);
            let reader = open(&bytes, &KEY, TABLE).unwrap();
            assert_eq!(reader.len(), size as u64);
            let mut out = vec![0; size + 1];
            assert_eq!(reader.read_at(0, &mut out).unwrap(), size);
            assert_eq!(&out[..size], plain);
            assert_eq!(reader.read_at(size as u64, &mut out).unwrap(), 0);
            assert!(open(&bytes[..bytes.len() - 1], &KEY, TABLE).is_err());
            if bytes.len() > SEGMENT_SIZE {
                assert!(open(&bytes[..SEGMENT_SIZE], &KEY, TABLE).is_err());
            }
        }
    }

    #[test]
    fn a_damaged_middle_segment_fails_only_when_read() {
        let mut bytes = encrypt(&vec![4; 2 * SEGMENT_SIZE]);
        bytes[SEGMENT_SIZE] ^= 1;
        let reader = open(&bytes, &KEY, TABLE).unwrap();
        let mut out = [0; 1];
        assert_eq!(reader.read_at(0, &mut out).unwrap(), 1);
        assert!(reader.read_at(SEGMENT_SIZE as u64, &mut out).is_err());
        assert_eq!(reader.read_at(0, &mut out).unwrap(), 1);
        assert_eq!(out, [4]);
    }

    #[test]
    fn streams_and_buffers_open_each_others_files() {
        for size in [0, 7, layout().first_segment_plaintext(), 2 * SEGMENT_SIZE] {
            let plain: Vec<_> = (0..size).map(|i| i as u8).collect();
            let bytes = TABLE.seal(&KEY, &plain).unwrap();
            let reader = open(&bytes, &KEY, TABLE).unwrap();
            let mut out = vec![0; size];
            assert_eq!(reader.read_at(0, &mut out).unwrap(), size);
            assert_eq!(out, plain);
            assert_eq!(TABLE.open(&KEY, encrypt(&plain)).unwrap(), plain);
        }
    }

    #[test]
    fn failed_authentication_omits_the_logical_name_and_plaintext() {
        let marker = "synthetic-configuration";
        let context = Context {
            name: marker,
            ..TABLE
        };
        let mut bytes = context.seal(&KEY, marker.as_bytes()).unwrap();
        bytes.pop();
        let error = context.open(&KEY, bytes).unwrap_err();
        assert!(matches!(error, StoreError::Integrity(_)));
        assert!(error.to_string().contains(&file_id(marker.as_ref())));
        assert!(!error.to_string().contains(marker));
        assert!(!format!("{error:?}").contains(marker));
    }
}
