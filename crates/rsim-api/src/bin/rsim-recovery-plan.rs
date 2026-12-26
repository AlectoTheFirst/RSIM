//! Prepare an independent signing request or assemble a verified, fixed batch.
#[cfg(target_os = "linux")]
mod host {
    use rsim_api::recovery::{Controls, Expected, Plan};
    use rsim_inventory::{pilot, recovery::import::handoff::Target};
    use serde::Deserialize;
    use std::{
        io::{IsTerminal, Write},
        path::PathBuf,
    };

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        target: Target,
        isolation: [u8; 16],
        approver: [u8; 32],
        monitor_key: [u8; 32],
        not_before_us: u64,
        expires_us: u64,
        history_count: u64,
        query: serde_json::Map<String, serde_json::Value>,
        neighbor_ip: String,
        device: String,
        section: String,
        interface: String,
        answers: Vec<Expected>,
    }

    impl Request {
        fn controls(self) -> Option<Controls> {
            let t = self.target;
            t.check().ok()?;
            if self.expires_us > t.expires_at.checked_mul(1_000_000)?
                || self.approver == [0; 32]
                || self.approver == self.monitor_key
                || self.history_count > t.counter
            {
                return None;
            }
            Some(Controls {
                installation: t.site,
                set: t.set,
                operation: t.operation,
                destination: t.primary,
                primary: t.primary,
                isolation: self.isolation,
                recovery_epoch: t.recovery_epoch,
                publication_counter: t.counter,
                publication_digest: t.successor,
                marker: t.marker,
                not_before_us: self.not_before_us,
                expires_us: self.expires_us,
                monitor_key: self.monitor_key,
                history_count: self.history_count,
                query: serde_json::to_vec(&self.query).ok()?,
                neighbor_ip: self.neighbor_ip,
                device: self.device,
                section: self.section,
                interface: self.interface,
                answers: self.answers,
            })
        }
    }

    pub(super) fn run() -> Option<()> {
        let mut args = std::env::args_os().skip(1);
        let mode = args.next()?.into_string().ok()?;
        let path = PathBuf::from(args.next()?);
        let request: Request = serde_json::from_slice(&pilot::credential(&path).ok()?).ok()?;
        let issuer = request.approver;
        let controls = request.controls()?;
        let bytes = match mode.as_str() {
            "request" => controls.signing_message().ok()?,
            "assemble" | "summary" => {
                let signature = pilot::credential(&PathBuf::from(args.next()?)).ok()?;
                let signed = controls
                    .sign(|message| {
                        pilot::verified(&issuer, &[], message, &signature)
                            .ok_or(rsim_inventory::security::Fault::Forbidden)?;
                        signature
                            .as_slice()
                            .try_into()
                            .map_err(|_| rsim_inventory::security::Fault::Integrity)
                    })
                    .ok()?;
                let plan = Plan::verify(&signed, issuer).ok()?;
                if mode == "summary" {
                    if args.next().is_some() {
                        return None;
                    }
                    return serde_json::to_writer(
                        std::io::stdout().lock(),
                        &serde_json::json!({"plan":plan.digest(),"requests":plan.request_count()}),
                    )
                    .ok();
                }
                signed
            }
            _ => return None,
        };
        let mut output = std::io::stdout().lock();
        if args.next().is_some() || output.is_terminal() {
            return None;
        }
        output.write_all(&bytes).ok()?;
        output.flush().ok()
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if host::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!(
        "The offline verification plan is unavailable. Check the target, controls and signature."
    );
    std::process::ExitCode::FAILURE
}
