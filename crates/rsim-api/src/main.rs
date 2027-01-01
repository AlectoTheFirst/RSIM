//! `rsim-api`: the REST API of rsim. With no inventory database it has no
//! sign-in and listens only on a loopback address. With the inventory
//! database, each route except the open routes needs a session or an API
//! token, and the server can listen on any address.

use std::io::Write;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rsim_api::drafts::Drafts;
use rsim_api::handler::{Settings, State};
use rsim_api::inventory::InventoryHandle;
use rsim_api::whatif_store::{PgScenarioStore, PgSuiteStore};
use rsim_cli::scenarios::{MemoryStore, Scenarios};
use rsim_contract::scenario::ScenarioOrigin;

const USAGE: &str = "usage: rsim-api [--listen <address:port>] [--store <data folder>] [--scenarios <folder>] [--suites <folder>] [--allow-origin <origin>]... [--public-origin <origin>]... [--trusted-proxy <address[/length]>]... [--max-body <bytes>] [--model-budget <bytes>] [--request-timeout <seconds>] [--db-timeout <seconds>] [--inventory <postgres URL>] [--inventory-ca-file <PEM file>] [--env <env file>] | rsim-api --openapi";

/// An origin `scheme://host[:port]` of HTTP or HTTPS with no path, in
/// lower case.
fn origin(v: &str) -> Option<String> {
    let v = v.trim_end_matches('/').to_ascii_lowercase();
    let (scheme, host) = v.split_once("://")?;
    let ok = matches!(scheme, "http" | "https")
        && !host.is_empty()
        && !host.contains(['/', '?', '#', '@', ' ']);
    ok.then_some(v)
}

/// A time limit of 1 s to 3,600 s from its whole seconds.
fn seconds(v: &str) -> Option<Duration> {
    let n: u64 = v.parse().ok()?;
    (1..=3600).contains(&n).then_some(Duration::from_secs(n))
}

/// Waits for SIGINT or, on Unix, SIGTERM, the stop signal of a container.
async fn stop_signal() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn main() -> ExitCode {
    let mut listen: SocketAddr = ([127, 0, 0, 1], 8787).into();
    let mut store = None;
    let mut scenarios = None;
    let mut suites = None;
    let mut inventory = std::env::var(rsim_inventory::URL_VAR).ok();
    let mut inventory_ca = std::env::var(rsim_inventory::CA_FILE_VAR).ok();
    let mut env_file = None;
    let mut origins = Vec::new();
    let mut public_origins = Vec::new();
    let mut trusted_proxies = Vec::new();
    let mut model_budget = rsim_cli::lifecycle::CACHE_BYTES;
    let mut max_body = 1 << 20;
    let mut request_limit = rsim_api::server::REQUEST_LIMIT;
    let mut db_limit = rsim_api::inventory::DB_CALL_LIMIT;
    if std::env::args().nth(1).as_deref() == Some("--openapi") {
        let doc = rsim_api::openapi::document();
        match serde_json::to_string_pretty(&doc) {
            Ok(t) => println!("{t}"),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        }
        return ExitCode::SUCCESS;
    }
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = args.next();
        let ok = match (a.as_str(), v) {
            ("--listen", Some(v)) => v.parse().map(|x| listen = x).is_ok(),
            ("--store", Some(v)) => {
                store = Some(v);
                true
            }
            ("--scenarios", Some(v)) => {
                scenarios = Some(v);
                true
            }
            ("--suites", Some(v)) => {
                suites = Some(v);
                true
            }
            ("--allow-origin", Some(v)) => {
                origins.push(v);
                true
            }
            ("--public-origin", Some(v)) => match origin(&v) {
                Some(o) => {
                    public_origins.push(o);
                    true
                }
                None => false,
            },
            ("--trusted-proxy", Some(v)) => match rsim_api::auth::Prefix::parse(&v) {
                Some(p) => {
                    trusted_proxies.push(p);
                    true
                }
                None => false,
            },
            ("--model-budget", Some(v)) => v.parse().map(|x| model_budget = x).is_ok(),
            ("--max-body", Some(v)) => v.parse().map(|x| max_body = x).is_ok(),
            ("--request-timeout", Some(v)) => seconds(&v).map(|x| request_limit = x).is_some(),
            ("--db-timeout", Some(v)) => seconds(&v).map(|x| db_limit = x).is_some(),
            ("--inventory", Some(v)) => {
                inventory = Some(v);
                true
            }
            ("--inventory-ca-file", Some(v)) => {
                inventory_ca = Some(v);
                true
            }
            ("--env", Some(v)) => {
                env_file = Some(v);
                true
            }
            _ => false,
        };
        if !ok {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    if public_origins.iter().any(|o| o.starts_with("https://")) && trusted_proxies.is_empty() {
        eprintln!(
            "error: an https public origin needs --trusted-proxy with the address of the proxy that ends TLS; with no trusted proxy the session cookie is not Secure and each client has the address of the proxy"
        );
        return ExitCode::from(2);
    }
    let scenarios = match scenarios
        .map(|f: String| Scenarios::open(&f, store.as_deref()))
        .transpose()
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {}", e.detail);
            return ExitCode::from(2);
        }
    };
    if !listen.ip().is_loopback() && trusted_proxies.is_empty() {
        eprintln!(
            "warning: {listen} is not a loopback address and no --trusted-proxy is set: the session cookie is not Secure, so publish the port only on a loopback address of the host or put a proxy with TLS in front"
        );
    }
    if !listen.ip().is_loopback() && inventory.is_none() {
        eprintln!(
            "error: {listen} is not a loopback address; with no inventory database the API has no sign-in, so it listens only on a loopback address"
        );
        return ExitCode::from(2);
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let r = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(listen).await?;
        let listen = listener.local_addr()?;
        eprintln!("rsim-api listens on http://{listen}");
        let mut state = State::with_model_budget(
            Settings {
                listen,
                store,
                allow_origins: origins,
                max_body,
                public_origins,
                trusted_proxies,
            },
            model_budget,
        );
        let mut scenarios = scenarios;
        let mut suites = suites.as_deref().map(rsim_cli::suites::Suites::open);
        let mut drafts = None;
        if let Some(url) = &inventory {
            let ca = inventory_ca
                .as_deref()
                .map(|p| {
                    std::fs::read_to_string(p)
                        .map_err(|e| std::io::Error::other(format!("{p}: {e}")))
                })
                .transpose()?;
            let start = rsim_api::inventory::migration_database(url, ca.as_deref(), db_limit)
                .map_err(std::io::Error::other)?;
            for v in start.migrate().await.map_err(std::io::Error::other)? {
                eprintln!("applied inventory migration {v}");
            }
            drop(start);
            let db = rsim_api::inventory::database(url, ca.as_deref(), db_limit)
                .map_err(std::io::Error::other)?;
            eprintln!("rsim-api serves the inventory at /v1/inventory, with sign-in");
            if db.setup_open().await.map_err(std::io::Error::other)? {
                eprintln!("no user exists: open the UI to make the first admin");
            }
            let rt = tokio::runtime::Handle::current();
            let store = PgScenarioStore::new(&db, rt.clone()).with_time_limit(db_limit);
            if scenarios.is_none() {
                scenarios = Some(Scenarios::with_store(Arc::new(store.clone())));
                eprintln!("rsim-api keeps the named scenarios in the inventory database");
            }
            drafts = Some(Drafts::Database(store));
            let prune = db.reopen();
            tokio::spawn(async move {
                let mut every = tokio::time::interval(Duration::from_secs(600));
                loop {
                    every.tick().await;
                    let pruned = tokio::time::timeout(db_limit, prune.prune_expired_drafts());
                    let e = match pruned.await {
                        Ok(Ok(_)) => continue,
                        Ok(Err(e)) => e.to_string(),
                        Err(_) => format!("no answer in {} s", db_limit.as_secs_f64()),
                    };
                    let _ = writeln!(std::io::stderr(), "error: the prune of the drafts: {e}");
                }
            });
            if suites.is_none() {
                let store = PgSuiteStore::new(&db, rt.clone()).with_time_limit(db_limit);
                suites = Some(rsim_cli::suites::Suites::with_store(Arc::new(store)));
            }
            let mut handle = InventoryHandle::new(Arc::new(db), rt).with_time_limit(db_limit);
            let env = match &env_file {
                Some(p) => rsim_inventory::env::parse_env(
                    &std::fs::read_to_string(p)
                        .map_err(|e| std::io::Error::other(format!("{p}: {e}")))?,
                ),
                None => Default::default(),
            };
            match rsim_inventory::SecretKey::from_env(&env).map_err(std::io::Error::other)? {
                Some(key) => {
                    eprintln!("RSIM_SECRET_KEY present");
                    handle = handle.with_secret_key(key);
                }
                None => eprintln!(
                    "no RSIM_SECRET_KEY: a write of the secret of a managed credential is refused"
                ),
            }
            state = state.with_inventory(handle);
        }
        state = state.with_scenarios(scenarios.unwrap_or_else(Scenarios::memory));
        state = state
            .with_drafts(drafts.unwrap_or_else(|| {
                Drafts::Memory(MemoryStore::with_origin(ScenarioOrigin::Draft))
            }));
        if let Some(s) = suites {
            state = state.with_suites(s);
        }
        let state = Arc::new(state);
        let timing = rsim_api::server::Timing {
            request: request_limit,
            ..Default::default()
        };
        if inventory.is_some() {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut every = tokio::time::interval(Duration::from_secs(30));
                every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = every.tick() => {}
                        _ = st.github().notified() => {}
                    }
                    let s = Arc::clone(&st);
                    let done = tokio::task::spawn_blocking(move || rsim_api::github::run_due(&s));
                    for (slug, r) in done.await.unwrap_or_default() {
                        if let Err(e) = r {
                            let _ = writeln!(
                                std::io::stderr(),
                                "error: the sync of the Git source {slug}: {e}"
                            );
                        }
                    }
                }
            });
        }
        tokio::select! {
            r = rsim_api::server::serve_with(listener, state, timing) => r,
            _ = stop_signal() => {
                eprintln!("rsim-api stops");
                Ok(())
            }
        }
    });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
