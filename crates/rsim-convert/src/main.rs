//! The installed image contains this one job and no server or legacy CLI.
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn run() -> Result<(), rsim_convert::Failure> {
    use rsim_convert::{
        Failure::*,
        journal::Journal,
        legacy::{self, Evidence},
        translation::{self, Target},
    };
    use rsim_inventory::{pilot, runtime::Conversion};
    use rsim_store::{Hash as Id, Keys, Store, codec::sha256};
    use std::{io::Read, os::unix::fs::MetadataExt, path::Path};
    use zeroize::Zeroizing;

    let job = Conversion::admit().map_err(|_| Admission)?;
    let database = pilot::database(&job.profile).map_err(|_| Admission)?;
    database.verify_schema().await.map_err(|_| Destination)?;
    let cfg = &job.profile.settings;
    let reviewer: [u8; 32] =
        serde_json::from_value(cfg["reviewer"].clone()).map_err(|_| Admission)?;
    let approved: Id = serde_json::from_value(cfg["evidence"].clone()).map_err(|_| Admission)?;
    let trust = job.initial.trust();
    if [
        job.profile.supervisor,
        trust.publication_key,
        trust.registry_key,
        pilot::signing_root().ok_or(Admission)?,
    ]
    .contains(&reviewer)
    {
        return Err(Admission);
    }

    let credentials = Path::new("/run/rsim/migration");
    let file = legacy::regular(&credentials.join("evidence.json"), 64 * 1024 * 1024)?;
    let info = file.metadata().map_err(|_| Provenance)?;
    if info.uid() != job.profile.uid || info.mode() & 0o7777 != 0o400 {
        return Err(Admission);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(info.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Provenance)?;
    if bytes.len() as u64 != info.len() || sha256(&bytes) != approved.0 {
        return Err(Provenance);
    }
    let signature = pilot::credential(&credentials.join("evidence.sig")).map_err(|_| Admission)?;
    pilot::verified(&reviewer, b"rsim.convert.review.v1\0", &bytes, &signature)
        .ok_or(Provenance)?;

    let report = match cfg.get("mode") {
        Some(v) if v.as_str() == Some("incident") => {
            let case: translation::incident::Incident =
                serde_json::from_slice(&bytes).map_err(|_| Provenance)?;
            case.validate()?;
            case.plan
                .validate(trust.installation, job.initial.descriptor().digest())?;
            let key = pilot::credential(&credentials.join("journal.key")).map_err(|_| Admission)?;
            let secret =
                Zeroizing::new(<[u8; 32]>::try_from(key.as_slice()).map_err(|_| Admission)?);
            if *secret == [0; 32] {
                return Err(Admission);
            }
            let binding = sha256(
                &[
                    b"rsim.convert.incident.v1\0".as_slice(),
                    &trust.installation,
                    &approved.0,
                    &reviewer,
                    &job.initial.descriptor().digest(),
                    &job.generation,
                    &job.index,
                ]
                .concat(),
            );
            let journal = Journal::open(Path::new("/var/lib/rsim/migration"), secret, binding)?;
            case.run(&job, &journal)?
        }
        None => {
            let plan: Evidence = serde_json::from_slice(&bytes).map_err(|_| Provenance)?;
            plan.validate(trust.installation, job.initial.descriptor().digest())?;
            let key = pilot::credential(&credentials.join("journal.key")).map_err(|_| Admission)?;
            let old = pilot::credential(&credentials.join("legacy.keys")).map_err(|_| Admission)?;
            let text = std::str::from_utf8(&old).map_err(|_| Admission)?;
            let keys = Keys::from_hex(text).map_err(|_| Admission)?;
            let secret =
                Zeroizing::new(<[u8; 32]>::try_from(key.as_slice()).map_err(|_| Admission)?);
            if text
                .lines()
                .any(|line| line.trim() == Id(*secret).to_string())
            {
                return Err(Admission);
            }
            let binding = sha256(
                &[
                    b"rsim.convert.binding.v1\0".as_slice(),
                    &trust.installation,
                    &approved.0,
                    &reviewer,
                    &job.initial.descriptor().digest(),
                    &job.generation,
                    &job.index,
                    &keys.hash(b"rsim.convert.legacy.v1").0,
                ]
                .concat(),
            );
            let journal = Journal::open(Path::new("/var/lib/rsim/migration"), secret, binding)?;
            let source = Store::open_read("/var/lib/rsim/legacy", keys).map_err(|_| Source)?;
            let target = Target {
                access: &job.keys,
                store: &job.store,
                initial: &job.initial,
                generation: job.generation,
                index: job.index,
                journal: &journal,
            };
            let report = translation::convert(&plan, &source, &target, |d| {
                job.sign(d).map_err(|_| Destination)
            })?;
            rsim_convert::cutover::export(&job, &plan, &report, &journal)?;
            report
        }
        _ => return Err(Admission),
    };
    println!(
        "Verified {} snapshots, {} distinct captures and {} retained rows. {} cycles quarantined. Publication remains closed.",
        report.snapshots,
        report.blobs,
        report.rows,
        report.excluded.len()
    );
    Ok(())
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    match run() {
        Ok(()) => return std::process::ExitCode::SUCCESS,
        Err(fault) => eprintln!("Conversion stopped at {fault:?}. No serving access granted."),
    }
    #[cfg(not(target_os = "linux"))]
    eprintln!("Conversion requires the isolated Linux profile.");
    std::process::ExitCode::FAILURE
}
