//! The export file of a table. This module is the only module that writes a
//! file.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::io::Read;
use std::path::Path;

/// Writes `body` to the new file `to` and gives its length. An existing file
/// is refused. After a failed write, the file is removed.
pub fn write(to: &Path, body: &mut dyn Read) -> Result<u64, String> {
    let shown = to.display();
    let mut file = std::fs::File::create_new(to).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!("the file {shown} exists"),
        _ => format!("the file {shown} cannot be made: {e}"),
    })?;
    let written = std::io::copy(body, &mut file).and_then(|n| file.sync_all().map(|()| n));
    match written {
        Ok(n) => Ok(n),
        Err(e) => {
            drop(file);
            let _ = std::fs::remove_file(to);
            Err(format!("the file {shown} is not complete: {e}"))
        }
    }
}
