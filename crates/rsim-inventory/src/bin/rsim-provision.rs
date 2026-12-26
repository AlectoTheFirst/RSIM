//! An operator runs one signed provisioning action under its assigned identity.
#[cfg(target_os = "linux")]
mod provision;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if provision::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Provisioning stopped. Check the key version and its independent archive record.");
    std::process::ExitCode::FAILURE
}
