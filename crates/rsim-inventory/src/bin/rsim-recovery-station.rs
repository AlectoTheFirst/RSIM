//! Independent recovery approvals and checkpoint retention.
#[cfg(target_os = "linux")]
mod station;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if station::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!(
        "The station could not confirm the requested action. Keep the installation isolated."
    );
    std::process::ExitCode::FAILURE
}
