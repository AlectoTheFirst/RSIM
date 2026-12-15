//! Keep one generated snapshot and compare all answers across processes.
//! Only the seed phase writes to the store. A complete run needs every
//! phase, including the two scenario builds in the held process.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use rsim_cli::commands::{self, Loaded};
use rsim_ingest::scenario::Layer;

use super::{combined::Estate, phase, reports, seed};

// Store one frame per answer. Comparing in chunks keeps a second copy
// of the largest claim out of the measured heap.
fn checkpoint(path: &Path, write: bool, frames: &[Vec<u8>]) {
    if write {
        let mut file = BufWriter::new(File::create_new(path).unwrap());
        for frame in frames {
            file.write_all(&(frame.len() as u64).to_le_bytes()).unwrap();
            file.write_all(frame).unwrap();
        }
        file.flush().unwrap();
        return;
    }
    let mut file = BufReader::new(File::open(path).unwrap());
    for (i, frame) in frames.iter().enumerate() {
        let size = (frame.len() as u64).to_le_bytes();
        for mut remaining in [size.as_slice(), frame.as_slice()] {
            while !remaining.is_empty() {
                let buf = file.fill_buf().unwrap();
                let n = remaining.len().min(buf.len());
                assert!(n > 0 && buf[..n] == remaining[..n], "{path:?} frame {i}");
                remaining = &remaining[n..];
                file.consume(n);
            }
        }
    }
    assert!(file.fill_buf().unwrap().is_empty(), "{path:?} extra data");
}

fn verify(folder: &Path, name: &str, write: bool, twin: &Loaded, mut answers: Vec<Vec<u8>>) {
    let source = &twin.source.as_ref().unwrap().snapshot;
    assert_eq!(source.manifest.devices.len(), source.devices.len());
    assert!(source.manifest.parent.is_none());
    checkpoint(
        &folder.join("snapshot"),
        false,
        &[serde_json::to_vec(&source.manifest).unwrap()],
    );
    // All Control fields have derived Debug and stable vector order.
    // These records are compared only within one binary and snapshot.
    answers.push(format!("{:?}", twin.control).into_bytes());
    answers.push(serde_json::to_vec(&twin.identity).unwrap());
    checkpoint(&folder.join(name), write, &answers);
}

pub(super) fn run(output: &Path, stage: &str, estate: &Estate) {
    let path = output.join("generated");
    let folder = path.to_str().unwrap();
    let topology = format!("{}{folder}", commands::STORE_PREFIX);
    println!("stage={stage}");
    if stage == "seed" {
        fs::create_dir(&path).unwrap();
        phase("seed", || seed(&path, Some(estate), false));
        let snapshot = commands::open_store(folder)
            .unwrap()
            .latest()
            .unwrap()
            .unwrap();
        checkpoint(
            &path.join("snapshot"),
            true,
            &[serde_json::to_vec(&snapshot.manifest).unwrap()],
        );
        println!("stage_complete={stage}");
        return;
    }
    let full = match stage {
        "full" => true,
        "held" => false,
        _ => panic!("expected seed, full or held"),
    };
    let base = phase(if full { "base" } else { "reload" }, || {
        commands::load_store(folder).unwrap()
    });
    let cycle = base.source.as_ref().unwrap().snapshot.manifest.cycle;
    phase("check", || estate.check(&base, true));
    let before = estate.queries(&topology, &base, true);
    phase("base_checkpoint", || {
        verify(&path, "before", full, &base, before)
    });

    let layers = [Layer::parse("link-down edge0:Ethernet1/49").unwrap()];
    for _ in 0..if full { 1 } else { 2 } {
        let twin = if full {
            phase("full", || {
                commands::load_store_at(folder, Some(cycle), &layers).unwrap()
            })
        } else {
            phase("held", || {
                commands::load_on(&base, folder, &layers, None).unwrap()
            })
        };
        phase("check", || estate.check(&twin, false));
        let answers = reports(
            &topology,
            &twin,
            &base,
            estate.queries(&topology, &twin, false),
            true,
        );
        phase("scenario_checkpoint", || {
            verify(&path, "after", full, &twin, answers)
        });
    }
    phase("release_base", || drop(base));
    println!("stage_complete={stage}");
}
