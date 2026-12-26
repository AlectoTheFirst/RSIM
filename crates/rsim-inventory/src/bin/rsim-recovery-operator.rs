//! Record the independent operator's decisions without a database login.
#[cfg(target_os = "linux")]
mod operator;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if operator::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("recovery remains isolated. Check the retained operation and its last checkpoint.");
    std::process::ExitCode::FAILURE
}
