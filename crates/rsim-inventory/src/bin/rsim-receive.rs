//! Receiver identities keep retention and signing keys outside the senders.
#[cfg(target_os = "linux")]
mod receiver;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if receiver::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Retention unconfirmed. Keep the sender's pending records.");
    std::process::ExitCode::FAILURE
}
