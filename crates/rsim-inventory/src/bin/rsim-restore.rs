//! Isolated PostgreSQL data importer. The key job runs under a separate UID.
#[cfg(target_os = "linux")]
mod offline;

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn run() -> offline::Result<()> {
    use rsim_inventory::{
        pilot,
        recovery::import::handoff::{RESTORE, Target},
    };
    use std::{os::unix::net::UnixStream, path::Path};
    let p = offline::profile("restore", RESTORE)?;
    let target: Target = serde_json::from_value(p.settings.clone()).map_err(offline::failed)?;
    offline::check(&p, &target)?;
    let db = pilot::database(&p)?;
    let socket = offline::wait(&target, || UnixStream::connect(offline::SOCKET))?;
    offline::check(&p, &target)?;
    let restored = target
        .receive(
            socket,
            &db,
            Path::new("/usr/lib/postgresql/17/bin/pg_restore"),
        )
        .await
        .map_err(offline::failed)?;
    println!(
        "restore committed in isolation at publication {}",
        restored.head().publication.revision
    );
    Ok(())
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("restore unconfirmed. Reconcile the destination before retrying.");
    std::process::ExitCode::FAILURE
}
