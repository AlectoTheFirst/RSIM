//! The pinned PostgreSQL client receives a short-lived, read-only login.
//! Its stdout is a pipe, never a path. No inherited libpq settings apply.
use super::*;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;
use tokio::process::{Child, Command};

pub struct Dump<'a> {
    pub executable: &'a Path,
    pub ca: &'a Path,
    pub passfile: &'a Path,
}

impl Dump<'_> {
    pub(super) async fn launch(&self, cut: &Cut) -> Result<Child> {
        let meta = self.passfile.symlink_metadata().map_err(unavailable)?;
        if !self.executable.is_absolute()
            || !self.ca.is_absolute()
            || !self.passfile.is_absolute()
            || !meta.is_file()
            || meta.mode() & 0o7777 != 0o400
            || meta.nlink() != 1
            || meta.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(Fault::Forbidden);
        }
        let row = cut
            .client
            .query_one(
                "SELECT current_database()::text,host(inet_server_addr()),inet_server_port()::text,
             current_setting('server_version_num')::integer / 10000",
                &[],
            )
            .await
            .map_err(unavailable)?;
        let database: &str = row.try_get(0).map_err(invalid)?;
        let address: &str = row.try_get(1).map_err(invalid)?;
        let port: &str = row.try_get(2).map_err(invalid)?;
        if row.try_get::<_, i32>(3).map_err(invalid)? != 17 {
            return Err(Fault::Integrity);
        }
        cut.pin.lease().check()?;
        let mut command = Command::new(self.executable);
        command.env_clear();
        if crate::db::transport::client_auth().map_err(invalid)? {
            let (cert, key) =
                crate::db::transport::client_files(self.passfile, "dump").map_err(invalid)?;
            crate::pilot::credential(&cert)?;
            crate::pilot::credential(&key)?;
            command.env("PGSSLCERT", cert).env("PGSSLKEY", key);
        }
        command
            .env("PGHOST", &cut.host)
            .env("PGHOSTADDR", address)
            .env("PGPORT", port)
            .env("PGDATABASE", database)
            .env("PGUSER", "rsim_dump")
            .env("PGSSLMODE", "verify-full")
            .env("PGSSLROOTCERT", self.ca)
            .env("PGPASSFILE", self.passfile)
            .env("PGCONNECT_TIMEOUT", "5")
            .env("PGGSSENCMODE", "disable")
            .args([
                "--no-owner",
                "--no-acl",
                "--no-password",
                "--data-only",
                "--schema=public",
                "--exclude-table=public.schema_migrations",
                "--no-large-objects",
                "--format=custom",
                "--compress=none",
                "--snapshot",
                &cut.snapshot,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(unavailable)
    }
}
