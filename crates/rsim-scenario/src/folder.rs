//! The scenario folder: one file `<name>.json` for each scenario. A write
//! holds the lock of the file `.<name>.lock`, writes the file
//! `.<name>.tmp` and renames it.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::is_scenario_name;

use crate::file::File;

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

    /// The names of the scenarios, in order. A folder that does not exist
    /// has none.
    pub fn names(&self) -> Result<Vec<String>, QueryError> {
        let entries = match std::fs::read_dir(&self.path) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(error(format!("{}: {e}", self.path.display()))),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| error(format!("{}: {e}", self.path.display())))?;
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

    /// The scenario `name`, or `None` if the folder has no such file.
    fn find(&self, name: &str) -> Result<Option<File>, QueryError> {
        let path = self.file(name);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(error(format!("{}: {e}", path.display()))),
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

    /// The scenario `name`.
    pub fn read(&self, name: &str) -> Result<File, QueryError> {
        let unknown = || QueryError::new(ErrorCode::UnknownScenario, format!("no scenario {name}"));
        if !is_scenario_name(name) {
            return Err(unknown());
        }
        self.find(name)?.ok_or_else(unknown)
    }

    /// Runs `change` on the scenario `name`, or on `None` if the folder
    /// has no such file, and writes the file that it returns. No other
    /// writer of the folder reads or writes the scenario in that time.
    pub fn update<T>(
        &self,
        name: &str,
        change: impl FnOnce(Option<File>) -> Result<(Option<File>, T), QueryError>,
    ) -> Result<T, QueryError> {
        if !is_scenario_name(name) {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                format!(
                    "{name:?} is not a scenario name: 1 to 63 lower-case letters, digits and '-'"
                ),
            ));
        }
        let io = |path: &Path, e: std::io::Error| error(format!("{}: {e}", path.display()));
        std::fs::create_dir_all(&self.path).map_err(|e| io(&self.path, e))?;
        let lock_path = self.path.join(format!(".{name}.lock"));
        let lock = owner_file(&lock_path, false).map_err(|e| io(&lock_path, e))?;
        lock.lock().map_err(|e| io(&lock_path, e))?;
        let (file, value) = change(self.find(name)?)?;
        if let Some(file) = file {
            let mut text =
                serde_json::to_string_pretty(&file).map_err(|e| error(format!("{name}: {e}")))?;
            text.push('\n');
            let tmp = self.path.join(format!(".{name}.tmp"));
            let mut out = owner_file(&tmp, true).map_err(|e| io(&tmp, e))?;
            out.write_all(text.as_bytes()).map_err(|e| io(&tmp, e))?;
            out.sync_all().map_err(|e| io(&tmp, e))?;
            let path = self.file(name);
            std::fs::rename(&tmp, &path).map_err(|e| io(&path, e))?;
        }
        Ok(value)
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

    fn create(folder: &Folder, name: &str) -> Result<(), QueryError> {
        folder.update(name, |old| {
            assert!(old.is_none());
            Ok((Some(File::create(name, BASE, "ann")?), ()))
        })
    }

    #[test]
    fn a_write_makes_the_file_and_a_refused_change_writes_nothing() {
        let path = dir("write");
        let folder = Folder::open(path.to_str().unwrap(), None).unwrap();
        assert_eq!(folder.names().unwrap(), Vec::<String>::new());
        create(&folder, "b").unwrap();
        create(&folder, "a").unwrap();
        assert_eq!(folder.names().unwrap(), ["a", "b"]);
        let before = std::fs::read(path.join("a.json")).unwrap();
        let refused: Result<(), _> = folder.update("a", |old| {
            let mut f = old.unwrap();
            f.revert("ann", "base")?;
            Err(QueryError::new(ErrorCode::LayerConflict, "layer 1"))
        });
        assert_eq!(refused.unwrap_err().code, ErrorCode::LayerConflict);
        assert_eq!(std::fs::read(path.join("a.json")).unwrap(), before);
        folder
            .update("a", |old| {
                let mut f = old.unwrap();
                f.revert("ann", "base")?;
                Ok((Some(f), ()))
            })
            .unwrap();
        assert_eq!(folder.read("a").unwrap().revisions.len(), 2);
        assert_eq!(
            folder.read("c").unwrap_err().code,
            ErrorCode::UnknownScenario
        );
        assert_eq!(
            folder.read("../a").unwrap_err().code,
            ErrorCode::UnknownScenario
        );
        let bad: Result<(), _> = folder.update("../a", |_| Ok((None, ())));
        assert_eq!(bad.unwrap_err().code, ErrorCode::InvalidQuery);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path.join("a.json"))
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
        create(&folder, "a").unwrap();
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
        create(&folder, "a").unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let folder = Folder::open(path.to_str().unwrap(), None).unwrap();
                    for _ in 0..5 {
                        folder
                            .update("a", |old| {
                                let mut f = old.unwrap();
                                f.revert("ann", "base")?;
                                Ok((Some(f), ()))
                            })
                            .unwrap();
                    }
                });
            }
        });
        assert_eq!(folder.read("a").unwrap().revisions.len(), 41);
        std::fs::remove_dir_all(&path).unwrap();
    }
}
