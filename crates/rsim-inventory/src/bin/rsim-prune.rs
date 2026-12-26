//! One signed retirement or receiver-confirmed audit reclamation.
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn run() -> Option<()> {
    use rsim_inventory::{pilot, publication::retention::Plan};
    let profile = pilot::role("prune").ok()?;
    let db = pilot::database(&profile).ok()?;
    let plan: Plan = serde_json::from_value(profile.settings).ok()?;
    plan.run(&db).await.ok()
}
fn main() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("retirement unconfirmed")));
    #[cfg(target_os = "linux")]
    if run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("retirement unconfirmed");
    std::process::ExitCode::FAILURE
}
