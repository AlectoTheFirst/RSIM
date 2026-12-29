//! Generate device inventories and command replies for the two demo networks.
//! Run from the repository root to replace the fixed collection cycles.
//!
//! ```sh
//! cargo run --locked -p rsim-collect --example demo_enterprise -- demos/enterprise
//! cargo run --locked -p rsim-collect --example demo_enterprise -- demos/global global
//! ```
//!
//! `rsim-collect --data <data> seed --demo <folder>` replays the replies into an empty store.

#[path = "demo_enterprise/mod.rs"]
mod demo_enterprise;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (out, result) = match args.as_slice() {
        [out] => (out, demo_enterprise::generate(std::path::Path::new(out))),
        [out, estate] if estate == "global" => (
            out,
            demo_enterprise::generate_global(std::path::Path::new(out)),
        ),
        [out, estate, option, count] if estate == "global" && option == "--endpoints" => (
            out,
            demo_enterprise::generate_scaled(std::path::Path::new(out), count),
        ),
        _ => {
            eprintln!(
                "usage: demo_enterprise <output folder> [global [--endpoints 100|1000|10000|50000]]"
            );
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("error: {out}: {e}");
        std::process::exit(1);
    }
}
