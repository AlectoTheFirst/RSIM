//! `rsim-tui`: the terminal client of `rsim-api`.

#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event};
mod remote;
use remote::Remote;
use rsim_tui::app::{App, Done, Job, Options};
use rsim_tui::theme::{Depth, Scheme, Theme};

/// The wait of the event loop while an animation runs or a request runs.
const FRAME: Duration = Duration::from_millis(33);

/// The number of threads that run the requests.
const WORKERS: usize = 4;

#[derive(Parser)]
#[command(
    name = "rsim-tui",
    version,
    about = "The terminal client of the rsim REST API"
)]
struct Args {
    /// An absolute path to the owner-only connection profile.
    #[arg(long)]
    profile: PathBuf,
    /// The animations
    #[arg(long, value_parser = ["on", "off"], default_value = "on")]
    motion: String,
    /// The colour scheme. With NO_COLOR set, the default is mono, else dark.
    #[arg(long, value_parser = ["light", "dark", "darcula", "mono"])]
    scheme: Option<String>,
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("rsim-tui: request aborted")));
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(e)
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            let _ = e.print();
            return ExitCode::SUCCESS;
        }
        Err(_) => {
            eprintln!("{}", rsim_client::MIGRATION);
            return ExitCode::from(2);
        }
    };
    let http = match Remote::connect(&args.profile) {
        Ok(client) => Arc::new(client),
        Err(e) => {
            eprintln!("rsim-tui: {}", e.detail());
            return ExitCode::from(if e == rsim_client::Failure::Profile {
                2
            } else {
                1
            });
        }
    };
    let scheme = match args.scheme.as_deref().and_then(Scheme::parse) {
        Some(s) => s,
        None if std::env::var_os("NO_COLOR").is_some() => Scheme::Mono,
        None => Scheme::Dark,
    };
    let depth = Depth::of_colorterm(std::env::var("COLORTERM").ok().as_deref());
    let mut app = App::new(Options {
        theme: Theme::new(scheme, depth),
        motion: args.motion == "on",
        instance: "RSIM".into(),
        twin: Some("store".into()),
    });
    let result = run(&mut app, http);
    match (result, &app.fatal) {
        (Err(_), _) => {
            eprintln!("rsim-tui: terminal unavailable");
            ExitCode::from(1)
        }
        (Ok(()), Some(_)) => {
            eprintln!("rsim-tui: access unavailable");
            ExitCode::from(1)
        }
        (Ok(()), None) => ExitCode::SUCCESS,
    }
}

/// Starts the threads of the requests and runs the event loop on the
/// terminal.
fn run(app: &mut App, api: Arc<Remote>) -> std::io::Result<()> {
    let (job_tx, job_rx) = mpsc::channel::<Job>();
    let (done_tx, done_rx) = mpsc::channel::<Done>();
    let job_rx = Arc::new(Mutex::new(job_rx));
    for _ in 0..WORKERS {
        let (rx, tx, api) = (Arc::clone(&job_rx), done_tx.clone(), api.clone());
        std::thread::spawn(move || {
            loop {
                let job = match rx.lock() {
                    Ok(r) => r.recv(),
                    Err(_) => return,
                };
                let Ok(job) = job else {
                    return;
                };
                if tx.send(api.execute(job)).is_err() {
                    return;
                }
            }
        });
    }
    let mut terminal = ratatui::init();
    let mouse = ratatui::crossterm::execute!(std::io::stdout(), EnableMouseCapture);
    let out = mouse.and_then(|()| event_loop(&mut terminal, app, &job_tx, &done_rx));
    let _ = ratatui::crossterm::execute!(std::io::stdout(), DisableMouseCapture);
    ratatui::restore();
    out
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    app: &mut App,
    jobs: &Sender<Job>,
    done: &Receiver<Done>,
) -> std::io::Result<()> {
    let send = |list: Vec<Job>| {
        for j in list {
            let _ = jobs.send(j);
        }
    };
    send(app.start());
    let mut last = Instant::now();
    loop {
        terminal.draw(|f| app.draw(f))?;
        let wait = if app.loading() || app.animating() || app.waiting() {
            FRAME
        } else {
            app.until_poll()
        };
        if event::poll(wait)? {
            match event::read()? {
                Event::Key(k) => send(app.key(k)),
                Event::Mouse(m) => send(app.mouse(m)),
                _ => {}
            }
        }
        while let Ok(d) = done.try_recv() {
            match d {
                Done::Json {
                    result: Err(rsim_tui::client::ApiError::Unauthorized { .. }),
                    ..
                }
                | Done::Download {
                    result: Err(rsim_tui::client::ApiError::Unauthorized { .. }),
                    ..
                } => {
                    app.fatal = Some("Access unavailable".into());
                    terminal.clear()?;
                    return Ok(());
                }
                Done::Json {
                    id,
                    result: Ok(ref value),
                } if value["rsim_private_handle"].is_string() => {
                    let _ = app.done(Done::Download {
                        id,
                        result: Ok(value["length"].as_u64().unwrap_or(0)),
                    });
                    app.note = Some(format!(
                        "{} available for 60 seconds",
                        value["rsim_private_handle"].as_str().unwrap_or_default()
                    ));
                }
                _ => send(app.done(d)),
            }
        }
        let now = Instant::now();
        send(app.tick(now - last));
        last = now;
        if app.quit {
            return Ok(());
        }
    }
}
