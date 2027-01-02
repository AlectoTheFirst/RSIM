//! The scenario folder. The JSON file commits the current history. A write
//! holds the lock of the file `.<name>.lock`, writes the file
//! `.<name>.tmp` and renames it.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

mod journal;
use crate::history::{self, Select, View};
use crate::store::RevisionWrite;
use journal::StoredFile;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use rsim_contract::error::{ErrorCode, QueryError};
use rsim_contract::scenario::{ScenarioMeta, is_scenario_name};

use crate::file::File;
use crate::store::{
    Change, LayerWrite, ScenarioStore, Stored, check_destination, exists, not_a_name, unknown,
};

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
        let folder = Folder { path: folder };
        if folder.path.try_exists().map_err(|e| io(&folder.path, e))? {
            folder.publication_lock()?;
        }
        Ok(folder)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(format!("{name}.json"))
    }

    /// The scenario `name`, or `None` if the folder has no such file.
    fn find(&self, name: &str) -> Result<Option<File>, QueryError> {
        self.stored(name)?
            .map(|old| match old {
                StoredFile::Inline(file) => Ok(file),
                StoredFile::Indexed(mut log) => log.materialize(),
            })
            .transpose()
    }

    fn require_existing(&self, name: &str) -> Result<(), QueryError> {
        if !is_scenario_name(name) {
            return Err(unknown(name));
        }
        let path = self.file(name);
        if !path.try_exists().map_err(|e| io(&path, e))? {
            // Recover an interrupted rename before treating its destination
            // as missing. Avoid creating lock files for unknown names.
            if !self.path.try_exists().map_err(|e| io(&self.path, e))? {
                return Err(unknown(name));
            }
            let _dir = self.publication_lock()?;
            if !path.try_exists().map_err(|e| io(&path, e))? {
                return Err(unknown(name));
            }
        }
        Ok(())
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

    /// Serialize only visibility changes, including recovery after a writer
    /// stopped. Validation holds the per-name locks, never this lock.
    fn publication_lock(&self) -> Result<std::fs::File, QueryError> {
        let lock = std::fs::File::open(&self.path).map_err(|e| io(&self.path, e))?;
        lock.lock().map_err(|e| io(&self.path, e))?;
        self.recover(&lock)?;
        Ok(lock)
    }

    fn sync(&self, dir: &std::fs::File) -> Result<(), QueryError> {
        dir.sync_all().map_err(|e| io(&self.path, e))
    }

    fn stage(&self, path: &Path, data: &[u8]) -> Result<(), QueryError> {
        let mut out = owner_file(path, true).map_err(|e| io(path, e))?;
        out.write_all(data)
            .and_then(|()| out.sync_all())
            .map_err(|e| io(path, e))
    }

    /// The presence of .rename means the move is committed. Never remove
    /// the source until the destination is durable. A repeated recovery
    /// can finish from either file and leaves just the destination.
    fn recover(&self, dir: &std::fs::File) -> Result<(), QueryError> {
        let journal = self.path.join(".rename");
        let text = match std::fs::read_to_string(&journal) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io(&journal, e)),
        };
        let (from, to) = text
            .split_once(' ')
            .filter(|(a, b)| is_scenario_name(a) && is_scenario_name(b) && a != b)
            .ok_or_else(|| error("invalid scenario rename journal"))?;
        let tmp = self.path.join(".rename.pending");
        let dst = self.file(to);
        if tmp.try_exists().map_err(|e| io(&tmp, e))? {
            std::fs::rename(&tmp, &dst).map_err(|e| io(&dst, e))?;
        }
        self.find(to)?
            .ok_or_else(|| error("the pending scenario has no destination"))?;
        self.sync(dir)?;
        self.remove(from)?;
        self.sync(dir)?;
        self.discard_data(from)?;
        std::fs::remove_file(&journal).map_err(|e| io(&journal, e))?;
        self.sync(dir)
    }

    fn write(
        &self,
        dir: &std::fs::File,
        from: &str,
        to: &str,
        file: &File,
    ) -> Result<(), QueryError> {
        let mut text =
            serde_json::to_string_pretty(file).map_err(|e| error(format!("{to}: {e}")))?;
        text.push('\n');
        if from == to {
            let tmp = self.path.join(format!(".{to}.tmp"));
            self.stage(&tmp, text.as_bytes())?;
            let path = self.file(to);
            std::fs::rename(&tmp, &path).map_err(|e| io(&path, e))?;
        } else {
            self.stage(&self.path.join(".rename.pending"), text.as_bytes())?;
            let tmp = self.path.join(".rename.prepare");
            self.stage(&tmp, format!("{from} {to}").as_bytes())?;
            self.sync(dir)?;
            let journal = self.path.join(".rename");
            std::fs::rename(&tmp, &journal).map_err(|e| io(&journal, e))?;
            self.sync(dir)?;
            self.recover(dir)?;
        }
        self.sync(dir)?;
        self.discard_data(to)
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
        if !self.path.try_exists().map_err(|e| io(&self.path, e))? {
            return Ok(Vec::new());
        }
        let _dir = self.publication_lock()?;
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
        if !self.path.try_exists().map_err(|e| io(&self.path, e))? {
            return Err(unknown(name));
        }
        let _dir = self.publication_lock()?;
        let file = self.find(name)?.ok_or_else(|| unknown(name))?;
        Ok(Stored {
            file,
            meta: ScenarioMeta::default(),
        })
    }

    fn update(&self, name: &str, author: &str, change: &mut Change<'_>) -> Result<(), QueryError> {
        self.publish(name, name, author, change).map(drop)
    }

    fn publish(
        &self,
        from: &str,
        to: &str,
        _author: &str,
        change: &mut Change<'_>,
    ) -> Result<ScenarioMeta, QueryError> {
        let (first, second) = if from < to { (from, to) } else { (to, from) };
        let _first = self.lock(first)?;
        let _second = (first != second).then(|| self.lock(second)).transpose()?;
        let old = {
            let _dir = self.publication_lock()?;
            if from != to && self.find(to)?.is_some() {
                return Err(exists(to));
            }
            self.find(from)?
        };
        if (from != to || old.is_none()) && rsim_contract::scenario::is_draft_name(to) {
            return Err(not_a_name(to));
        }
        if let Some(file) = change(old)? {
            check_destination(&file, to)?;
            let dir = self.publication_lock()?;
            if from != to && self.find(to)?.is_some() {
                return Err(exists(to));
            }
            self.write(&dir, from, to, &file)?;
        }
        Ok(ScenarioMeta::default())
    }

    fn select(&self, name: &str, request: Select<'_>) -> Result<View, QueryError> {
        match self.current(name)? {
            StoredFile::Inline(file) => {
                history::legacy_view(&file, request, ScenarioMeta::default())
            }
            StoredFile::Indexed(mut log) => log.select(request).map(|p| p.0),
        }
    }

    fn summaries(&self) -> Result<Vec<rsim_contract::scenario::ScenarioBrief>, QueryError> {
        let mut out = vec![];
        for name in self.names()? {
            let view = match self.select(&name, Select::default()) {
                Ok(v) => v,
                Err(e) if e.code == ErrorCode::UnknownScenario => continue,
                Err(e) => return Err(e),
            };
            let mut brief = crate::layers::brief(&view.file)?;
            brief.revision = format!("r{}", view.total);
            out.push(brief);
        }
        Ok(out)
    }

    fn publish_revision(
        &self,
        name: &str,
        to: &str,
        author: &str,
        request: Select<'_>,
        change: &mut RevisionWrite<'_>,
    ) -> Result<ScenarioMeta, QueryError> {
        let meta = ScenarioMeta::default();
        if name != to {
            // A rename uses the two-name journal and carries all history.
            return self.publish(name, to, author, &mut |old| {
                history::legacy_change(
                    old.ok_or_else(|| unknown(name))?,
                    request,
                    meta.clone(),
                    to,
                    change,
                )
            });
        }
        self.require_existing(name)?;
        let _writer = self.lock(name)?;
        match self.current(name)? {
            StoredFile::Inline(file) => {
                if let Some(next) = history::legacy_change(file, request, meta.clone(), to, change)?
                {
                    check_destination(&next, to)?;
                    let bytes = serde_json::to_vec(&next).map_err(|e| error(e.to_string()))?;
                    // A stored revision may use retired syntax. Keep it
                    // intact if we cannot derive all the historical hashes.
                    let promote = bytes.len() > 4096 && history::can_index(&next);
                    let dir = self.publication_lock()?;
                    if promote {
                        self.promote(&dir, next)?;
                    } else {
                        self.write(&dir, name, name, &next)?;
                    }
                }
            }
            StoredFile::Indexed(mut log) => {
                let (view, source) = log.select(request)?;
                if let Some(next) = change(view)? {
                    let data = source.prepare(next, to)?.parameters();
                    let dir = self.publication_lock()?;
                    log.commit(self, &dir, data)?;
                }
            }
        }
        Ok(meta)
    }

    fn publish_layer(
        &self,
        name: &str,
        author: &str,
        change: &mut LayerWrite<'_>,
    ) -> Result<ScenarioMeta, QueryError> {
        self.require_existing(name)?;
        self.publish(name, name, author, &mut |old| {
            change(old.ok_or_else(|| unknown(name))?, &ScenarioMeta::default())
        })
    }

    fn delete(&self, name: &str, _author: &str) -> Result<bool, QueryError> {
        if !is_scenario_name(name) {
            return Ok(false);
        }
        let _lock = self.lock(name)?;
        let dir = self.publication_lock()?;
        let removed = self.remove(name)?;
        if removed {
            self.sync(&dir)?;
            self.discard_data(name)?;
        }
        Ok(removed)
    }

    fn rename(&self, from: &str, to: &str, author: &str) -> Result<(), QueryError> {
        if !is_scenario_name(from) {
            return Err(unknown(from));
        }
        if rsim_contract::scenario::is_draft_name(to) {
            return Err(not_a_name(to));
        }
        self.publish(from, to, author, &mut |old| {
            old.ok_or_else(|| unknown(from))?.renamed(to).map(Some)
        })
        .map(drop)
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
    fn a_folder_checks_the_layer_response_before_writing() {
        let path = dir("layer-response");
        let folder = Folder::open(path.to_str().unwrap(), None).unwrap();
        crate::store::tests::layer_response_precedes_publication(&folder, "a");
        std::fs::remove_dir_all(path).unwrap();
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
        let files = || ["a", "b"].map(|name| folder.read(name).unwrap().file);
        let before = files();
        let results = std::thread::scope(|s| {
            let one = s.spawn(|| folder.rename("a", "b", "ann"));
            let two = s.spawn(|| folder.rename("b", "a", "ann"));
            [one.join().unwrap(), two.join().unwrap()]
        });
        for result in results {
            assert_eq!(result.unwrap_err().code, ErrorCode::ScenarioExists);
        }
        assert_eq!(files(), before);
        assert_eq!(folder.names().unwrap(), ["a", "b"]);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn reopening_reconciles_every_stage_of_a_rename() {
        for stage in 0..4 {
            let path = dir(&format!("restart-{stage}"));
            let open = || Folder::open(path.to_str().unwrap(), None).unwrap();
            let folder = open();
            create(&folder, "a");
            let old = folder.read("a").unwrap().file;
            let mut next = old.renamed("b").unwrap();
            next.describe(Some("new"), None).unwrap();
            let pending = path.join(".rename.pending");
            folder
                .stage(&pending, &serde_json::to_vec(&next).unwrap())
                .unwrap();
            if stage >= 1 {
                folder.stage(&path.join(".rename"), b"a b").unwrap();
            }
            if stage >= 2 {
                std::fs::rename(&pending, folder.file("b")).unwrap();
            }
            if stage >= 3 {
                folder.remove("a").unwrap();
            }
            for _ in 0..2 {
                let recovered = open();
                let expected = if stage == 0 { &old } else { &next };
                assert_eq!(recovered.names().unwrap(), [expected.name.as_str()]);
                assert_eq!(&recovered.read(&expected.name).unwrap().file, expected);
            }
            std::fs::remove_dir_all(&path).unwrap();
        }
    }
}
