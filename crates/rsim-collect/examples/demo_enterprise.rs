//! Writes the command replies of a demo estate into a folder.
//! `cargo run -p rsim-collect --example demo_enterprise -- demo` writes the
//! top-level folder `demo/` of the repository, and
//! `cargo run -p rsim-collect --example demo_enterprise -- demo-global global`
//! writes the folder `demo-global/` of the global estate.
//! `rsim-collect seed --demo <folder>` writes a folder into a new store.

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
        _ => {
            eprintln!("usage: demo_enterprise <output folder> [global]");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("error: {out}: {e}");
        std::process::exit(1);
    }
}
