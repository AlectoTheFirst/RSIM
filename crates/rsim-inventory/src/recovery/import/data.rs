use super::{Error, Result, db};
use aws_lc_rs::digest::{Context, SHA256};
use futures_util::SinkExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, ErrorKind},
    path::Path,
    process::Stdio,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, Command},
};
use tokio_postgres::{Row, Transaction};
use zeroize::Zeroizing;

const MAX_LINE: u64 = 64 * 1024 * 1024;
const MAX_TOC: u64 = 128 * 1024;
const SEQUENCES: [&str; 8] = [
    "access_tiers_id_seq",
    "api_tokens_id_seq",
    "audit_log_id_seq",
    "auth_events_id_seq",
    "group_mappings_id_seq",
    "login_failures_id_seq",
    "sso_providers_id_seq",
    "users_id_seq",
];

pub(super) struct Inventory {
    headers: BTreeMap<String, String>,
}

impl Inventory {
    pub(super) fn new(rows: &[Row]) -> Result<Self> {
        let mut headers = BTreeMap::new();
        for row in rows {
            let name: String = row.try_get(0).map_err(db("table"))?;
            let header: String = row.try_get(1).map_err(db("columns"))?;
            if name.is_empty()
                || name.len() > 50
                || !name.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                || headers.insert(header, name).is_some()
            {
                return Err(Error::Inventory);
            }
        }
        if headers.is_empty() {
            return Err(Error::Inventory);
        }
        Ok(Self { headers })
    }

    fn check(&self, bytes: &[u8]) -> Result<()> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Inventory)?;
        let mut tables: BTreeSet<_> = self.headers.values().map(String::as_str).collect();
        let mut sequences: BTreeSet<_> = SEQUENCES.into_iter().collect();
        for line in text.lines() {
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            let cells: Vec<_> = line.split_ascii_whitespace().collect();
            let accepted = match cells.as_slice() {
                [_, _, _, "TABLE", "DATA", "public", name, "rsim_owner"] => tables.remove(*name),
                [_, _, _, "SEQUENCE", "SET", "public", name, "rsim_owner"] => {
                    sequences.remove(*name)
                }
                _ => false,
            };
            if !accepted {
                return Err(Error::Inventory);
            }
        }
        if !tables.is_empty() || !sequences.is_empty() {
            return Err(Error::Inventory);
        }
        Ok(())
    }
}

pub(super) struct Sequences {
    pub positions: Vec<i64>,
    pub called: Vec<bool>,
}

fn sequence(command: &str) -> Result<(usize, i64, bool)> {
    let (name, values) = command
        .strip_prefix("SELECT pg_catalog.setval('public.")
        .and_then(|s| s.strip_suffix(");"))
        .and_then(|s| s.split_once("', "))
        .ok_or(Error::Sequence)?;
    let index = SEQUENCES
        .iter()
        .position(|seq| *seq == name)
        .ok_or(Error::Sequence)?;
    let (value, used) = values.split_once(", ").ok_or(Error::Sequence)?;
    let value = value.parse::<i64>().map_err(|_| Error::Sequence)?;
    if value <= 0 || value == i64::MAX {
        return Err(Error::Sequence);
    }
    let called = used.parse::<bool>().map_err(|_| Error::Sequence)?;
    Ok((index, value, called))
}

fn launch(path: &Path, flags: &[&str]) -> Result<Child> {
    if !path.is_absolute() {
        return Err(Error::Program);
    }
    Command::new(path)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .arg("--format=custom")
        .arg("--exit-on-error")
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| Error::Program)
}

async fn pump(
    mut source: impl AsyncRead + Unpin,
    mut catalog: ChildStdin,
    mut restore: ChildStdin,
    expected_length: u64,
    digest: [u8; 32],
) -> Result<()> {
    let mut buffer = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut checksum = Context::new(&SHA256);
    let mut length = 0u64;
    let mut reading = true;
    loop {
        let n = source.read(&mut buffer).await.map_err(|_| Error::Source)?;
        if n == 0 {
            break;
        }
        length = length
            .checked_add(n as u64)
            .filter(|n| *n <= expected_length)
            .ok_or(Error::Source)?;
        let block = &buffer[..n];
        checksum.update(block);
        // --list exits after the custom archive header. The complete input
        // still goes to the data reader and the independent digest check.
        if reading && let Err(e) = catalog.write_all(block).await {
            if e.kind() != ErrorKind::BrokenPipe {
                return Err(Error::Program);
            }
            reading = false;
        }
        restore.write_all(block).await.map_err(|_| Error::Program)?;
    }
    if length != expected_length || checksum.finish().as_ref() != digest {
        return Err(Error::Source);
    }
    Ok(())
}

async fn catalog(mut child: Child, inventory: &Inventory) -> Result<()> {
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .ok_or(Error::Program)?
        .take(MAX_TOC + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| Error::Program)?;
    if bytes.len() as u64 > MAX_TOC {
        return Err(Error::Inventory);
    }
    if !child.wait().await.map_err(|_| Error::Program)?.success() {
        return Err(Error::Program);
    }
    inventory.check(&bytes)
}

async fn line(input: &mut (impl AsyncBufRead + Unpin)) -> Result<Option<Vec<u8>>> {
    let mut row = Vec::new();
    let n = input
        .take(MAX_LINE + 1)
        .read_until(b'\n', &mut row)
        .await
        .map_err(|_| Error::Program)?;
    if n == 0 {
        return Ok(None);
    }
    if n as u64 > MAX_LINE || !row.ends_with(b"\n") {
        return Err(Error::Copy);
    }
    Ok(Some(row))
}

async fn rows(
    input: &mut (impl AsyncBufRead + Unpin),
    tx: &Transaction<'_>,
    name: &str,
) -> Result<()> {
    // Only the pinned destination inventory can supply the identifier.
    let copy = format!("COPY pg_temp.incoming_{name} FROM STDIN");
    let sink = tx
        .copy_in::<_, Cursor<Vec<u8>>>(&copy)
        .await
        .map_err(db("copy"))?;
    tokio::pin!(sink);
    loop {
        let row = line(input).await?.ok_or(Error::Copy)?;
        if row == b"\\.\n" {
            break;
        }
        sink.as_mut()
            .send(Cursor::new(row))
            .await
            .map_err(db("row"))?;
    }
    sink.as_mut().finish().await.map_err(db("end copy"))?;
    Ok(())
}

async fn data(mut child: Child, inventory: &Inventory, tx: &Transaction<'_>) -> Result<Sequences> {
    let mut headers = inventory.headers.clone();
    let mut sequences = Sequences {
        positions: vec![0; SEQUENCES.len()],
        called: vec![false; SEQUENCES.len()],
    };
    let mut input = BufReader::new(child.stdout.take().ok_or(Error::Program)?);
    let mut restrict = None;
    while let Some(bytes) = line(&mut input).await? {
        let command = std::str::from_utf8(&bytes[..bytes.len() - 1]).map_err(|_| Error::Copy)?;
        if command.is_empty() || command.starts_with("--") {
            continue;
        }
        if let Some(name) = headers.remove(command) {
            rows(&mut input, tx, &name).await?;
        } else if command.starts_with("SELECT pg_catalog.setval(") {
            let (index, position, called) = sequence(command)?;
            if sequences.positions[index] != 0 {
                return Err(Error::Sequence);
            }
            sequences.positions[index] = position;
            sequences.called[index] = called;
        } else if let Some(key) = command.strip_prefix("\\restrict ") {
            if key.is_empty()
                || !key.bytes().all(|b| b.is_ascii_alphanumeric())
                || restrict.replace(key.to_owned()).is_some()
            {
                return Err(Error::Copy);
            }
        } else if let Some(key) = command.strip_prefix("\\unrestrict ") {
            if restrict.take().as_deref() != Some(key) {
                return Err(Error::Copy);
            }
        } else if !matches!(
            command,
            "SET statement_timeout = 0;"
                | "SET lock_timeout = 0;"
                | "SET idle_in_transaction_session_timeout = 0;"
                | "SET transaction_timeout = 0;"
                | "SET client_encoding = 'UTF8';"
                | "SET client_encoding = 'SQL_ASCII';"
                | "SET standard_conforming_strings = on;"
                | "SELECT pg_catalog.set_config('search_path', '', false);"
                | "SET check_function_bodies = false;"
                | "SET xmloption = content;"
                | "SET client_min_messages = warning;"
                | "SET row_security = off;"
        ) {
            return Err(Error::Copy);
        }
    }
    if !child.wait().await.map_err(|_| Error::Program)?.success() {
        return Err(Error::Program);
    }
    if !headers.is_empty() || restrict.is_some() || sequences.positions.contains(&0) {
        return Err(Error::Inventory);
    }
    Ok(sequences)
}

pub(super) async fn load(
    tx: &Transaction<'_>,
    executable: &Path,
    source: impl AsyncRead + Unpin,
    length: u64,
    digest: [u8; 32],
    inventory: Inventory,
) -> Result<Sequences> {
    let mut list = launch(executable, &["--list"])?;
    let mut restore = launch(
        executable,
        &[
            "--data-only",
            "--no-owner",
            "--no-acl",
            "--no-comments",
            "--no-security-labels",
            "--no-publications",
            "--no-subscriptions",
            "--file=-",
        ],
    )?;
    let catalog_in = list.stdin.take().ok_or(Error::Program)?;
    let restore_in = restore.stdin.take().ok_or(Error::Program)?;
    let (_, _, sequences) = tokio::try_join!(
        pump(source, catalog_in, restore_in, length, digest),
        catalog(list, &inventory),
        data(restore, &inventory, tx)
    )?;
    Ok(sequences)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_data_inventory() {
        let input = Inventory {
            headers: BTreeMap::from([(String::from("header"), String::from("users"))]),
        };
        let mut list = String::from("; archive\n1; 0 123 TABLE DATA public users rsim_owner\n");
        assert!(input.check(list.as_bytes()).is_err());
        for seq in SEQUENCES {
            list.push_str(&format!("2; 0 0 SEQUENCE SET public {seq} rsim_owner\n"));
        }
        input.check(list.as_bytes()).unwrap();
        for extra in [
            "2; 0 456 TABLE DATA public users rsim_owner",
            "3; 0 0 ACL public users rsim_owner",
            "4; 0 0 TABLE DATA public unknown rsim_owner",
        ] {
            assert!(input.check(format!("{list}{extra}\n").as_bytes()).is_err());
        }
    }

    #[test]
    fn sequence_state_requires_a_known_positive_counter() {
        let state = |name: &str, v: i64| {
            sequence(&format!(
                "SELECT pg_catalog.setval('public.{name}', {v}, false);"
            ))
        };
        assert_eq!(state("users_id_seq", 1).unwrap(), (7, 1, false));
        assert!(state("unknown", 1).is_err());
        assert!(state("users_id_seq", -1).is_err());
        assert!(state("users_id_seq", i64::MAX).is_err());
    }
}
