//! `rsim-mcp`: a Model Context Protocol server on stdio for path queries on
//! the newest built snapshot of the store of `--store <data folder>`, the
//! topology `store`. A tool call on the store reads the newest snapshot of
//! the store, and a newer snapshot builds on its own thread while the
//! current twin answers. It writes only protocol messages to stdout and its
//! log to stderr. With `--scenarios <folder>`, it has the tools of the named
//! scenarios, which write scenario files in that folder.

#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

use rsim_mcp::{server, tools};

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!(
        "rsim-mcp {}: MCP revisions {} and {} on stdio",
        env!("CARGO_PKG_VERSION"),
        server::MODERN,
        server::LEGACY
    );
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || {
        eprintln!(
            "usage: rsim-mcp [--store <data folder>] [--model-budget <bytes>] [--scenarios <folder>] [--suites <folder>]"
        );
        ExitCode::FAILURE
    };
    let (mut store, mut scenarios, mut suites) = (None, None, None);
    let mut budget = None;
    for pair in args.chunks(2) {
        match pair {
            [flag, value] if flag == "--model-budget" && budget.is_none() => {
                let Ok(bytes) = value.parse::<usize>() else {
                    return usage();
                };
                budget = Some(bytes);
            }
            [flag, folder] if flag == "--store" && store.is_none() => store = Some(folder.clone()),
            [flag, folder] if flag == "--scenarios" && scenarios.is_none() => {
                scenarios = Some(folder.clone());
            }
            [flag, folder] if flag == "--suites" && suites.is_none() => {
                suites = Some(folder.clone());
            }
            _ => return usage(),
        }
    }
    let mut tools = match &store {
        Some(folder) => tools::Tools::from_application(rsim_cli::application::Application {
            models: rsim_cli::lifecycle::Models::with_store_budget(
                folder.clone(),
                budget.unwrap_or(rsim_cli::lifecycle::CACHE_BYTES),
            ),
            ..Default::default()
        })
        .reload_store(),
        None => tools::Tools::default(),
    };
    if let Some(folder) = &scenarios {
        match rsim_cli::scenarios::Scenarios::open(folder, store.as_deref()) {
            Ok(s) => tools = tools.with_scenarios(s),
            Err(e) => {
                eprintln!("rsim-mcp: {}", e.detail);
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(folder) = &suites {
        tools = tools.with_suites(rsim_cli::suites::Suites::open(folder));
    }
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    match server::Server::new(tools).serve(stdin, stdout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rsim-mcp: stdio error: {e}");
            ExitCode::FAILURE
        }
    }
}
