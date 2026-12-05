//! The scenario folder: one file `<name>.json` for each scenario. A write
//! holds the lock of the file `.<name>.lock`, writes the file
//! `.<name>.tmp` and renames it.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{ScenarioMeta, is_scenario_name};

use crate::file::File;
use crate::store::{Change, ScenarioStore, Stored, exists, not_a_name, unknown};

/// A scenario folder.
#[derive(Clone, Debug)]
pub struct Folder {
    path: PathBuf,
}

fn error(detail: impl Into<String>) -> QueryError {
    QueryError::new(ErrorCode::ScenarioStore, detail)
}

/// The path `path` with `~/` replaced by the home folder `home`.
fn expand(path: &str, home: Option<&str>) -> PathBuf {
    match (path.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => Path::new(home).join(rest),
        _ => PathBuf::from(path),
    }
}

/// The absolute path of `path`, which is relative to the folder `current`,
/// with no `.`, no `..` and each link of its part that exists resolved.
fn real(path: &Path, current: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in current.join(path).components() {
        match c {
            Component::Prefix(_) | Component::RootDir => out.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => {
                let next = out.join(name);
                out = next.canonicalize().unwrap_or(next);
            }
        }
    }
    out
}

/// A file that only its owner reads and writes.
fn owner_file(path: &Path, truncate: bool) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(truncate);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

impl Folder {
    /// The scenario folder `path`. `data` is the data folder of the store.
    /// A folder in the data folder is refused.
    pub fn open(path: &str, data: Option<&str>) -> Result<Folder, QueryError> {
        let current = std::env::current_dir().map_err(|e| error(format!("{path}: {e}")))?;
        let home = std::env::var("HOME").ok();
        Folder::open_from(path, data, &current, home.as_deref())
    }

    /// [`Folder::open`] with the folder `current` of the relative paths and
    /// the home folder `home` of `~/`.
    fn open_from(
        path: &str,
        data: Option<&str>,
        current: &Path,
        home: Option<&str>,
    ) -> Result<Folder, QueryError> {
        let folder = real(&expand(path, home), current);
        if let Some(data) = data
            && folder.starts_with(real(&expand(data, home), current))
        {
            return Err(error(format!(
                "the scenario folder {path} is in the data folder {data}"
            )));
        }
        Ok(Folder { path: folder })
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(format!("{name}.json"))
    }

    /// The scenario `name`, or `None` if the folder has no such file.
    fn find(&self, name: &str) -> Result<Option<File>, QueryError> {
        let path = self.file(name);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(&path, e)),
        };
        let file: File =
            serde_json::from_str(&text).map_err(|e| error(format!("{}: {e}", path.display())))?;
        file.check()
            .map_err(|e| error(format!("{}: {e}", path.display())))?;
        if file.name != name {
            return Err(error(format!(
                "{}: the file holds the scenario {}",
                path.display(),
                file.name
            )));
        }
        Ok(Some(file))
    }

    /// Takes the lock of the file `.<name>.lock`. The lock ends when the
    /// value is dropped.
    fn lock(&self, name: &str) -> Result<std::fs::File, QueryError> {
        if !is_scenario_name(name) {
            return Err(not_a_name(name));
        }
        std::fs::create_dir_all(&self.path).map_err(|e| io(&self.path, e))?;
        let path = self.path.join(format!(".{name}.lock"));
        let lock = owner_file(&path, false).map_err(|e| io(&path, e))?;
        lock.lock().map_err(|e| io(&path, e))?;
        Ok(lock)
    }

    /// Writes the file `.<name>.tmp` and renames it to `<name>.json`.
    fn write(&self, name: &str, file: &File) -> Result<(), QueryError> {
        let mut text =
            serde_json::to_string_pretty(file).map_err(|e| error(format!("{name}: {e}")))?;
        text.push('\n');
        let tmp = self.path.join(format!(".{name}.tmp"));
        let mut out = owner_file(&tmp, true).map_err(|e| io(&tmp, e))?;
        out.write_all(text.as_bytes()).map_err(|e| io(&tmp, e))?;
        out.sync_all().map_err(|e| io(&tmp, e))?;
        let path = self.file(name);
        std::fs::rename(&tmp, &path).map_err(|e| io(&path, e))
    }

    /// Removes the file `<name>.json`. False if it does not exist.
    fn remove(&self, name: &str) -> Result<bool, QueryError> {
        let path = self.file(name);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io(&path, e)),
        }
    }
}

fn io(path: &Path, e: std::io::Error) -> QueryError {
    error(format!("{}: {e}", path.display()))
}

impl ScenarioStore for Folder {
    /// The names of the scenario files, in order. A folder that does not
    /// exist has none.
    fn names(&self) -> Result<Vec<String>, QueryError> {
        let entries = match std::fs::read_dir(&self.path) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io(&self.path, e)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| io(&self.path, e))?;
            let name = entry.file_name();
            if let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".json"))
                && is_scenario_name(stem)
            {
                names.push(stem.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    fn read(&self, name: &str) -> Result<Stored, QueryError> {
        if !is_scenario_name(name) {
            return Err(unknown(name));
        }
        let file = self.find(name)?.ok_or_else(|| unknown(name))?;
        Ok(Stored {
            file,
            meta: ScenarioMeta::default(),
        })
    }

    fn update(&self, name: &str, _author: &str, change: &mut Change<'_>) -> Result<(), QueryError> {
        let _lock = self.lock(name)?;
        if let Some(file) = change(self.find(name)?)? {
            self.write(name, &file)?;
        }
        Ok(())
    }

    fn delete(&self, name: &str, _author: &str) -> Result<bool, QueryError> {
        if !is_scenario_name(name) {
            return Ok(false);
        }
        let _lock = self.lock(name)?;
        self.remove(name)
    }

    /// Takes the locks of both names in name order.
    fn rename(&self, from: &str, to: &str, _author: &str) -> Result<(), QueryError> {
        if !is_scenario_name(from) {
            return Err(unknown(from));
        }
        let (first, second) = if from < to { (from, to) } else { (to, from) };
        let _first = self.lock(first)?;
        let _second = (first != second).then(|| self.lock(second)).transpose()?;
        if self.find(to)?.is_some() {
            return Err(exists(to));
        }
        let file = self.find(from)?.ok_or_else(|| unknown(from))?.renamed(to)?;
        self.write(to, &file)?;
        self.remove(from)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "snapshot-2026-11-22-140512";

    /// A folder path below the temporary folder that no other test uses.
    fn dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("rsim-scenario-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn create(folder: &Folder, name: &str) {
        folder
            .update(name, "ann", &mut |_| {
                File::create(name, BASE, "ann").map(Some)
            })
            .unwrap();
    }

    #[test]
    fn a_folder_keeps_the_rules_of_a_store_and_writes_files_of_mode_0600() {
        let path = dir("write");
        let folder = Folder::open(path.to_str().unwrap(), None).unwrap();
        crate::store::tests::a_store_writes_reads_renames_and_deletes(&folder);
        assert!(path.join("b.json").exists());
        assert!(!path.join("c.json").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path.join("b.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_file_that_is_not_a_scenario_is_an_error_and_not_in_the_names() {
        let path = dir("bad");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("x.json"), "{}").unwrap();
        std::fs::write(path.join("Not-A-Name.json"), "{}").unwrap();
        std::fs::write(path.join("notes.txt"), "").unwrap();
        let folder = Folder::open(path.to_str().unwrap(), None).unwrap();
        assert_eq!(folder.names().unwrap(), ["x"]);
        assert_eq!(folder.read("x").unwrap_err().code, ErrorCode::ScenarioStore);
        // A file with the name of another scenario.
        create(&folder, "a");
        std::fs::copy(path.join("a.json"), path.join("b.json")).unwrap();
        assert_eq!(folder.read("b").unwrap_err().code, ErrorCode::ScenarioStore);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_scenario_folder_in_the_data_folder_is_refused() {
        let data = dir("data");
        std::fs::create_dir_all(data.join("store")).unwrap();
        let d = data.to_str().unwrap();
        for inside in [
            d.to_string(),
            format!("{d}/store"),
            format!("{d}/scenarios/new"),
            format!("{d}/store/../x"),
        ] {
            let e = Folder::open(&inside, Some(d)).unwrap_err();
            assert_eq!(e.code, ErrorCode::ScenarioStore, "{inside}");
        }
        assert!(Folder::open(&format!("{d}-scenarios"), Some(d)).is_ok());
        // A folder that leaves the data folder through a folder that does
        // not exist, and one that enters it through such a folder.
        assert!(Folder::open(&format!("{d}/new/../../outside"), Some(d)).is_ok());
        let e = Folder::open(
            &format!("{d}-other/new/../../{}/x", name_of(&data)),
            Some(d),
        );
        assert_eq!(e.unwrap_err().code, ErrorCode::ScenarioStore);
        std::fs::remove_dir_all(&data).unwrap();
    }

    fn name_of(path: &Path) -> &str {
        path.file_name().unwrap().to_str().unwrap()
    }

    #[test]
    fn a_relative_folder_and_a_home_folder_are_checked_as_absolute_paths() {
        let data = dir("relative");
        std::fs::create_dir_all(data.join("store")).unwrap();
        let d = data.to_str().unwrap();
        let parent = data.parent().unwrap();
        let home = parent.to_str().unwrap();
        let name = name_of(&data);
        let refused = |path: &str, of: &str, current: &Path| {
            let e = Folder::open_from(path, Some(of), current, Some(home)).unwrap_err();
            assert_eq!(e.code, ErrorCode::ScenarioStore, "{path} {of}");
        };
        // A relative folder that does not exist, from the data folder.
        refused("scen", d, &data);
        refused("./a/b", d, &data);
        refused("scen", ".", &data);
        refused(&format!("{name}/scen"), name, parent);
        // A data folder and a scenario folder below the home folder.
        refused(&format!("{d}/scen"), &format!("~/{name}"), parent);
        refused(&format!("~/{name}/scen"), d, parent);
        let f = Folder::open_from("scen", Some(d), parent, Some(home)).unwrap();
        assert_eq!(f.path, real(parent, parent).join("scen"));
        let f = Folder::open_from("~/scen", Some(d), &data, Some(home)).unwrap();
        assert_eq!(f.path, real(parent, parent).join("scen"));
        std::fs::remove_dir_all(&data).unwrap();
    }

    #[test]
    fn two_writers_of_one_scenario_write_one_after_the_other() {
        let path = dir("lock");
        let folder = Folder::open(path.to_str().unwrap(), None).unwrap();
        crate::store::tests::writes_of_one_scenario_take_turns(&folder);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn two_renames_in_opposite_directions_end() {
        let path = dir("rename");
        let folder = Folder::open(path.to_str().unwrap(), None).unwrap();
        create(&folder, "a");
        create(&folder, "b");
        std::thread::scope(|s| {
            s.spawn(|| {
                let _ = folder.rename("a", "b", "ann");
            });
            s.spawn(|| {
                let _ = folder.rename("b", "a", "ann");
            });
        });
        assert_eq!(folder.names().unwrap(), ["a", "b"]);
        std::fs::remove_dir_all(&path).unwrap();
    }
}
