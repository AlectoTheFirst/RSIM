//! Linux pilot admission. A mounted profile alone cannot start a service.
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if rsim_inventory::pilot::launch().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("pilot admission unavailable");
    std::process::ExitCode::FAILURE
}
