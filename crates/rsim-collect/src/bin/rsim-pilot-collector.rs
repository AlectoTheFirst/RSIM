//! Run one independently approved pilot dispatch against recorded replies.
//! There is no network transport in the pilot collector.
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
    if recorded::run("collector").is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("collection unconfirmed");
    std::process::ExitCode::FAILURE
}
