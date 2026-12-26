//! Sign a reviewed order on the offline owner's workstation. Only the
//! detached signature crosses back. No serving keys or legacy files.
#[cfg(target_os = "linux")]
fn main_checked() -> Option<()> {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use rsim_inventory::{
        installation::cutover::{Order, now},
        pilot::credential,
    };
    use std::{io::Write, path::Path};
    let root = Path::new("/run/rsim/owner");
    let mut args = std::env::args_os().skip(1);
    let (owner, message) = match (args.next(), args.next()) {
        (None, None) => {
            let order: Order =
                serde_json::from_slice(&credential(&root.join("order.json")).ok()?).ok()?;
            order.check(now().ok()?).ok()?;
            (order.owner, order.message().ok()?)
        }
        (Some(mode), None) if mode == "assess-rollback" => {
            use rsim_inventory::installation::cutover::rollback::Assessment;
            let a: Assessment =
                serde_json::from_slice(&credential(&root.join("rollback.json")).ok()?).ok()?;
            (a.order.owner, a.message(now().ok()?).ok()?)
        }
        _ => return None,
    };
    let seed = credential(&root.join("approval.seed")).ok()?;
    let signer = Ed25519KeyPair::from_seed_unchecked(&seed).ok()?;
    if signer.public_key().as_ref() != owner.0 {
        return None;
    }
    let signature = signer.sign(&message);
    let mut output = std::io::stdout().lock();
    if std::io::IsTerminal::is_terminal(&output) {
        return None;
    }
    output.write_all(signature.as_ref()).ok()?;
    output.flush().ok()
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if main_checked().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Offline approval refused.");
    std::process::ExitCode::FAILURE
}
