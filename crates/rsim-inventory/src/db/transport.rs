//! Every inventory connection authenticates the same configured server.

use super::{Config, Error, MakeRustlsConnect, Result};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_postgres::config::{Host, SslMode, TargetSessionAttrs};
use zeroize::Zeroizing;

const PASSWORD_FILE: &str = "RSIM_INVENTORY_PASSWORD_FILE";
const PASSWORD_LIMIT: usize = 4096;

fn endpoint(mut config: Config) -> Result<Config> {
    if config.get_password().is_some() {
        return Err(Error::Invalid(
            "the inventory endpoint must omit the password".into(),
        ));
    }
    if config.get_ssl_mode() == SslMode::Disable {
        return Err(Error::Invalid("the inventory requires TLS".into()));
    }
    if !matches!(config.get_hosts(), [Host::Tcp(host)] if ServerName::try_from(host.as_str()).is_ok())
        || config.get_ports().len() > 1
        || config.get_hostaddrs().len() > 1
        || config.get_user().is_none_or(str::is_empty)
        || config.get_dbname().is_none_or(str::is_empty)
    {
        return Err(Error::Invalid(
            "the inventory endpoint requires one TCP host, a login and a database".into(),
        ));
    }
    config
        .ssl_mode(SslMode::Require)
        .target_session_attrs(TargetSessionAttrs::ReadWrite);
    Ok(config)
}

pub(crate) const CLIENT_AUTH: &str = "RSIM_INVENTORY_CLIENT_AUTH";

pub(crate) fn client_auth() -> Result<bool> {
    match std::env::var_os(CLIENT_AUTH) {
        None => Ok(false),
        Some(value) if value == "required" => Ok(true),
        _ => Err(Error::Invalid(
            "invalid inventory client authentication mode".into(),
        )),
    }
}

/// Keep each login's certificate and key on its own private mount.
#[cfg(target_os = "linux")]
pub(crate) fn client_files(password: &Path, stem: &str) -> Result<(PathBuf, PathBuf)> {
    let dir = password.parent().ok_or_else(invalid_file)?;
    let cert = dir.join(format!("{stem}.pem"));
    let key = dir.join(format!("{stem}.key"));
    Ok((cert, key))
}

fn tls(ca_pem: Option<&str>) -> Result<MakeRustlsConnect> {
    build_tls(ca_pem, None)
}

fn build_tls(ca_pem: Option<&str>, identity: Option<&Path>) -> Result<MakeRustlsConnect> {
    let invalid = || Error::Invalid("the inventory requires a valid CA bundle".into());
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.ok_or_else(invalid)?.as_bytes()) {
        roots
            .add(cert.map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    }
    if roots.is_empty() {
        return Err(invalid());
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| Error::Invalid("inventory TLS configuration failed".into()))?
    .with_root_certificates(roots);
    let mut config = match identity {
        None => builder.with_no_client_auth(),
        #[cfg(target_os = "linux")]
        Some(path) => {
            use rustls::pki_types::PrivateKeyDer;
            let (cert, key) = client_files(path, "client")?;
            let read = |file: &Path| {
                crate::pilot::credential(file)
                    .map_err(|_| Error::Invalid("private database identity unavailable".into()))
            };
            let invalid = || Error::Invalid("invalid database client identity".into());
            let certificates = CertificateDer::pem_slice_iter(&read(&cert)?)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| invalid())?;
            let key = PrivateKeyDer::from_pem_slice(&read(&key)?).map_err(|_| invalid())?;
            builder
                .with_client_auth_cert(certificates, key)
                .map_err(|_| invalid())?
        }
        #[cfg(not(target_os = "linux"))]
        Some(_) => {
            return Err(Error::Invalid(
                "database identity requires a private Linux mount".into(),
            ));
        }
    };
    // Check the server certificate again on every reconnect.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(MakeRustlsConnect::new(config))
}

fn invalid_file() -> Error {
    Error::Invalid(format!("{PASSWORD_FILE} must name a private password file"))
}

#[cfg(unix)]
pub(super) fn password(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use rustix::fs::{Mode, OFlags, open, openat};
    use std::fs::File;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(invalid_file());
    }
    let Some(Component::Normal(name)) = components.next_back() else {
        return Err(invalid_file());
    };
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let directory = flags | OFlags::DIRECTORY;
    let mut dir = open("/", directory, Mode::empty()).map_err(|_| invalid_file())?;
    for component in components {
        let Component::Normal(part) = component else {
            return Err(invalid_file());
        };
        dir = openat(&dir, part, directory, Mode::empty()).map_err(|_| invalid_file())?;
    }
    let file = File::from(openat(&dir, name, flags, Mode::empty()).map_err(|_| invalid_file())?);
    let meta = file.metadata().map_err(|_| invalid_file())?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
        || meta.nlink() != 1
        || !(1..=PASSWORD_LIMIT as u64 + 2).contains(&meta.len())
    {
        return Err(invalid_file());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(PASSWORD_LIMIT + 3));
    file.take((PASSWORD_LIMIT + 3) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid_file())?;
    if bytes.len() as u64 != meta.len() {
        return Err(invalid_file());
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.is_empty()
        || bytes.len() > PASSWORD_LIMIT
        || bytes.iter().any(|b| matches!(b, 0 | b'\n' | b'\r'))
    {
        return Err(invalid_file());
    }
    Ok(bytes)
}

#[cfg(not(unix))]
pub(super) fn password(_: &Path) -> Result<Zeroizing<Vec<u8>>> {
    Err(invalid_file())
}

pub(super) fn password_file() -> Result<PathBuf> {
    std::env::var_os(PASSWORD_FILE)
        .map(PathBuf::from)
        .ok_or_else(invalid_file)
}

pub(super) fn settings(
    config: Config,
    ca_pem: Option<&str>,
    password: &Path,
) -> Result<(Config, MakeRustlsConnect)> {
    let config = endpoint(config)?;
    let connector = if client_auth()? {
        build_tls(ca_pem, Some(password))?
    } else {
        tls(ca_pem)?
    };
    Ok((config, connector))
}

pub(super) fn credentials(mut config: Config, path: &Path) -> Result<Config> {
    config.password(password(path)?.as_slice());
    Ok(config)
}

/// Prepares a single connection for a job that uses the PostgreSQL driver directly.
pub fn verified_connection(
    config: Config,
    ca_pem: Option<&str>,
) -> Result<(Config, MakeRustlsConnect)> {
    let path = password_file()?;
    let (config, tls) = settings(config, ca_pem, &path)?;
    Ok((credentials(config, &path)?, tls))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_server_requires_tls_and_preserves_session_limits() {
        let mut config: Config = "postgres://reader@localhost/test".parse().unwrap();
        config.options("-c search_path=test -c statement_timeout=500");
        let secure = endpoint(config).unwrap();
        assert_eq!(secure.get_ssl_mode(), SslMode::Require);
        assert_eq!(
            secure.get_target_session_attrs(),
            TargetSessionAttrs::ReadWrite
        );
        assert_eq!(
            secure.get_options(),
            Some("-c search_path=test -c statement_timeout=500")
        );
        for url in [
            "postgres://reader@localhost/test?sslmode=disable",
            "postgres://reader:fixture@localhost/test",
            "postgres://reader@localhost/test?password=fixture",
            "postgres://reader@localhost,other/test",
            "postgres://localhost/test",
            "hostaddr=127.0.0.1 user=reader dbname=test",
        ] {
            let error = endpoint(url.parse().unwrap()).unwrap_err();
            assert!(!error.to_string().contains("fixture"));
        }
    }

    #[test]
    fn missing_or_invalid_roots_fail_before_connecting() {
        for pem in [
            None,
            Some(""),
            Some("fixture"),
            Some("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"),
        ] {
            assert!(matches!(tls(pem), Err(Error::Invalid(_))));
        }
    }

    #[cfg(unix)]
    #[test]
    fn every_password_read_checks_the_open_file_and_its_path() {
        use std::fs::{self, Permissions};
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let file = base.join("credential");
        assert!(password(&file).is_err());
        assert!(password(&base).is_err());
        assert!(password(Path::new("credential")).is_err());
        fs::write(&file, b"fixture\n").unwrap();
        for mode in [0o640, 0o644, 0o700, 0o4600] {
            fs::set_permissions(&file, Permissions::from_mode(mode)).unwrap();
            assert!(password(&file).is_err());
        }
        for mode in [0o400, 0o600] {
            fs::set_permissions(&file, Permissions::from_mode(mode)).unwrap();
            assert!(password(&file).unwrap().as_slice() == b"fixture");
        }
        for value in [
            b"".as_slice(),
            b"a\nb",
            b"a\0b",
            b"\r\n",
            &[b'x'; PASSWORD_LIMIT + 1],
        ] {
            fs::write(&file, value).unwrap();
            assert!(password(&file).is_err());
        }
        fs::write(&file, b"replacement\r\n").unwrap();
        assert!(password(&file).unwrap().as_slice() == b"replacement");
        symlink(&file, base.join("link")).unwrap();
        assert!(password(&base.join("link")).is_err());
        symlink(&base, base.join("dir")).unwrap();
        assert!(password(&base.join("dir/credential")).is_err());
        fs::hard_link(&file, base.join("alias")).unwrap();
        assert!(password(&file).is_err());
    }
}

#[cfg(test)]
mod certificates;
