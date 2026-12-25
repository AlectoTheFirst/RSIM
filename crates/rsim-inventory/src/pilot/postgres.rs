//! Admission for an existing primary. No initialization, configuration
//! fallback or access to the cluster API is available to the database user.
use super::{Profile, read, sha256};
use serde::Deserialize;
use std::{fs, os::unix::fs::MetadataExt, path::Path};

const DATA: &str = "/var/lib/postgresql/data";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    data_device: u64,
    data_inode: u64,
    configuration: [u8; 32],
    access: [u8; 32],
    cluster: Option<Cluster>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cluster {
    namespace: String,
    database: String,
    claim: String,
    claim_uid: String,
    class: String,
    database_evidence: [u8; 32],
    storage_evidence: [u8; 32],
}

fn evidence(value: &[u8; 32]) -> Option<String> {
    if *value == [0; 32] {
        return None;
    }
    use std::fmt::Write;
    let mut digest = String::from("sha256:");
    for byte in value {
        write!(digest, "{byte:02x}").ok()?;
    }
    Some(digest)
}

impl Cluster {
    fn check(&self, deployment: &[u8; 32]) -> Option<()> {
        for (name, value) in [
            ("RSIM_NAMESPACE", &self.namespace),
            ("RSIM_DATABASE_NAME", &self.database),
            ("RSIM_DATABASE_CLAIM", &self.claim),
            ("RSIM_DATABASE_CLAIM_UID", &self.claim_uid),
            ("RSIM_DATABASE_CLASS", &self.class),
        ] {
            if value.is_empty() || std::env::var(name).ok()?.as_str() != value {
                return None;
            }
        }
        for (name, value) in [
            ("RSIM_EVIDENCE_DEPLOYMENT", deployment),
            ("RSIM_EVIDENCE_DATABASE", &self.database_evidence),
            ("RSIM_EVIDENCE_STORAGE", &self.storage_evidence),
        ] {
            if std::env::var(name).ok()? != evidence(value)? {
                return None;
            }
        }
        Some(())
    }
}

fn directory(path: &Path, uid: u32) -> Option<fs::Metadata> {
    let meta = fs::symlink_metadata(path).ok()?;
    (meta.is_dir() && meta.uid() == uid && meta.mode() & 0o7777 == 0o700).then_some(meta)
}

impl Settings {
    fn primary(&self, root: &Path, uid: u32) -> Option<()> {
        let data = directory(root, uid)?;
        if data.dev() != self.data_device || data.ino() != self.data_inode {
            return None;
        }
        for child in ["pg_wal", "pg_tblspc"] {
            if directory(&root.join(child), uid)?.dev() != data.dev() {
                return None;
            }
        }
        if fs::read_dir(root.join("pg_tblspc")).ok()?.next().is_some() {
            return None;
        }
        for file in ["standby.signal", "recovery.signal"] {
            if !matches!(fs::symlink_metadata(root.join(file)), Err(e) if e.kind()==std::io::ErrorKind::NotFound)
            {
                return None;
            }
        }
        let contents = |name: &str, max| {
            let path = root.join(name);
            let meta = fs::symlink_metadata(&path).ok()?;
            if !meta.is_file()
                || meta.uid() != uid
                || meta.nlink() != 1
                || meta.dev() != data.dev()
                || meta.len() > max
            {
                return None;
            }
            read(path.to_str()?, max)
        };
        if contents("PG_VERSION", 3)? != b"17\n" {
            return None;
        }
        // PostgreSQL loads ALTER SYSTEM settings even with an explicit config.
        let overrides = contents("postgresql.auto.conf", 65536)?;
        std::str::from_utf8(&overrides)
            .ok()?
            .lines()
            .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
            .then_some(())
    }
}

pub(super) fn check(profile: &Profile) -> Option<()> {
    let settings: Settings = serde_json::from_value(profile.settings.clone()).ok()?;
    if profile.uid != 999 || profile.database.is_some() {
        return None;
    }
    let dir = match &settings.cluster {
        Some(config) => {
            config.check(&profile.deployment)?;
            "/etc/rsim-postgres"
        }
        None if std::env::var_os("RSIM_DATABASE_CLAIM").is_some()
            || std::env::var_os("RSIM_NAMESPACE").is_some() =>
        {
            return None;
        }
        None => "/etc/rsim",
    };
    let config = read(&format!("{dir}/postgresql.conf"), 65536)?;
    let access = read(&format!("{dir}/pg_hba.conf"), 65536)?;
    if sha256(&config) != settings.configuration || sha256(&access) != settings.access {
        return None;
    }
    if let Some(cluster) = &settings.cluster {
        let lines: Vec<_> = std::str::from_utf8(&access).ok()?.lines().collect();
        let [local, plain, rule, other] = lines.as_slice() else {
            return None;
        };
        let fields: Vec<_> = rule.split_ascii_whitespace().collect();
        if *local != "local all all reject"
            || *plain != "hostnossl all all all reject"
            || *other != "host all all all reject"
            || !matches!(fields.as_slice(), ["hostssl", db, roles, "all", "scram-sha-256", "clientcert=verify-full"]
                if *db==cluster.database && roles.split(',').all(|name|name.starts_with("rsim_")))
        {
            return None;
        }
    }
    settings.primary(Path::new(DATA), profile.uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn primary_binds_the_directory_and_refuses_configuration_overrides() {
        let volume = tempfile::tempdir().unwrap();
        let data = volume.path();
        for path in [data.to_owned(), data.join("pg_wal"), data.join("pg_tblspc")] {
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let auto = data.join("postgresql.auto.conf");
        fs::write(&auto, b"# No overrides\n").unwrap();
        fs::write(data.join("PG_VERSION"), b"17\n").unwrap();
        let meta = fs::metadata(data).unwrap();
        let mut settings = Settings {
            data_device: meta.dev(),
            data_inode: meta.ino(),
            configuration: [1; 32],
            access: [2; 32],
            cluster: None,
        };
        let uid = meta.uid();
        assert!(settings.primary(data, uid).is_some());
        settings.data_inode ^= 1;
        assert!(settings.primary(data, uid).is_none());
        settings.data_inode = meta.ino();
        fs::write(&auto, b"ssl = off\n").unwrap();
        assert!(settings.primary(data, uid).is_none());
        fs::write(&auto, b"# No overrides\n").unwrap();
        fs::write(data.join("pg_tblspc/other"), b"").unwrap();
        assert!(settings.primary(data, uid).is_none());
    }
}
