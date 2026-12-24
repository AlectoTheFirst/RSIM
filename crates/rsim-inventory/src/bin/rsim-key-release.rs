//! Authenticated one-shot archive transfer to the isolated importer.
#[cfg(target_os = "linux")]
mod offline;
#[cfg(target_os = "linux")]
#[path = "offline/release.rs"]
mod release;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if release::run().is_ok() {
        println!("key-release transfer complete. Await independent commit evidence.");
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("key-release unavailable. Check isolation, approval and custody status.");
    std::process::ExitCode::FAILURE
}
