//! Run one independently approved demonstration publication against recorded replies.
//! There is no network transport in the demonstration publisher.
#[cfg(all(
    target_os = "linux",
    feature = "nxos",
    feature = "iosxe",
    feature = "iosxr"
))]
#[path = "collector/recorded.rs"]
mod recorded;
fn main() -> std::process::ExitCode {
    #[cfg(all(
        target_os = "linux",
        feature = "nxos",
        feature = "iosxe",
        feature = "iosxr"
    ))]
    if recorded::run("demo-seed").is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("collection unconfirmed");
    std::process::ExitCode::FAILURE
}
