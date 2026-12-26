//! The installed migrator accepts only an admitted, signed installation.
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn apply() -> Option<()> {
    use rsim_inventory::pilot;
    if std::env::args_os().count() != 1 {
        return None;
    }
    let profile = pilot::load("migrator").ok()?;
    let database = pilot::database(&profile).ok()?;
    let applied = database.migrate_installation().await.ok()?;
    println!("Schema current. Applied {} migrations.", applied.len());
    Some(())
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if apply().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Migration refused. Check admission, credentials and schema state.");
    std::process::ExitCode::FAILURE
}
