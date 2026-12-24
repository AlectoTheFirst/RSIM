//! Apply the embedded schema to a dedicated PostgreSQL installation.
use clap::Parser;
use rsim_inventory::{CA_FILE_VAR, Db, URL_VAR};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
struct Cli {
    /// PostgreSQL endpoint with the rsim_migrator user and no password.
    #[arg(long, env = URL_VAR, hide_env_values = true)]
    database: String,
    /// Trusted CA bundle for the database.
    #[arg(long, env = CA_FILE_VAR)]
    ca_file: PathBuf,
}

async fn apply(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let ca = std::fs::read_to_string(cli.ca_file)?;
    let db = Db::new(&cli.database, Some(&ca))?;
    for version in db.migrate_installation().await? {
        println!("applied migration {version}");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match apply(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
