use std::fmt;

/// An error of the snapshot store.
#[derive(Debug)]
pub enum StoreError {
    /// A file operation failed.
    Io { path: String, error: std::io::Error },
    /// A manifest or a JSON section is not valid JSON.
    Json(String),
    /// A Parquet or Arrow operation failed.
    Table(String),
    /// A blob does not decrypt with the keys, or its content does not have
    /// its name.
    Integrity(String),
    /// A table file has a schema version that this build does not read.
    SchemaVersion {
        table: String,
        found: u32,
        expected: u32,
    },
    /// A file that a manifest names does not exist.
    NotFound(String),
    /// A value is not valid for its field.
    Invalid(String),
    /// A file of the cycle exists, because another writer took the same
    /// cycle number. The cycle publishes nothing. A prune also fails with it
    /// while another writer has the store open.
    Conflict(String),
}

pub(crate) fn file_id(path: &std::path::Path) -> String {
    let digest = blake3::hash(path.as_os_str().as_encoded_bytes());
    format!("file {}", &digest.to_hex()[..16])
}

impl StoreError {
    pub(crate) fn io(path: &std::path::Path, error: std::io::Error) -> StoreError {
        StoreError::Io {
            path: file_id(path),
            error: error.kind().into(),
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io { path, error } => write!(f, "I/O on {path}: {error}"),
            StoreError::Json(e) => write!(f, "json: {e}"),
            StoreError::Table(e) => write!(f, "table: {e}"),
            StoreError::Integrity(e) => write!(f, "integrity: {e}"),
            StoreError::SchemaVersion {
                table,
                found,
                expected,
            } => write!(
                f,
                "table {table} has schema version {found}, this build reads version {expected}"
            ),
            StoreError::NotFound(e) => write!(f, "not found: {e}"),
            StoreError::Invalid(e) => write!(f, "invalid: {e}"),
            StoreError::Conflict(e) => write!(f, "conflict: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Json(format!(
            "{:?} error at line {}, column {}",
            e.classify(),
            e.line(),
            e.column()
        ))
    }
}

impl From<parquet::errors::ParquetError> for StoreError {
    fn from(_: parquet::errors::ParquetError) -> Self {
        StoreError::Table("the Parquet operation failed".into())
    }
}

impl From<arrow_schema::ArrowError> for StoreError {
    fn from(_: arrow_schema::ArrowError) -> Self {
        StoreError::Table("the Arrow operation failed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn file_and_decoder_errors_omit_input() {
        let secret = "synthetic-credential";
        let json = serde_json::from_value::<u64>(serde_json::json!(secret)).unwrap_err();
        let path = Path::new(secret);
        let io = StoreError::io(path, std::io::Error::other(secret));
        assert!(io.to_string().contains(&file_id(path)));
        for error in [
            io,
            StoreError::from(json),
            StoreError::from(parquet::errors::ParquetError::General(secret.into())),
            StoreError::from(arrow_schema::ArrowError::InvalidArgumentError(
                secret.into(),
            )),
        ] {
            assert!(!error.to_string().contains(secret));
            assert!(!format!("{error:?}").contains(secret));
        }
    }
}
