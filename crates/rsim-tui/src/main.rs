//! `rsim-tui`: the terminal client of `rsim-api`.

#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event};
use rsim_tui::app::{self, App, Done, Job, Options};
use rsim_tui::client::{Api, Http};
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
    /// The env file with RSIM_URL, RSIM_TOKEN and RSIM_CA_FILE. The default
    /// is .env in the current folder.
    #[arg(long)]
    env_file: Option<PathBuf>,
    /// The twin of the start: store or an id of GET /v1/twins
    #[arg(long)]
    twin: Option<String>,
    /// The animations
    #[arg(long, value_parser = ["on", "off"], default_value = "on")]
    motion: String,
    /// The colour scheme. With NO_COLOR set, the default is mono, else dark.
    #[arg(long, value_parser = ["light", "dark", "darcula", "mono"])]
    scheme: Option<String>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let process = |k: &str| std::env::var(k).ok();
    let (path, required) = match &args.env_file {
        Some(p) => (p.clone(), true),
        None => (PathBuf::from(".env"), false),
    };
    let env = match rsim_tui::env::load(&path, required, &process) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("rsim-tui: {e}");
            return ExitCode::from(2);
        }
    };
    let http = match Http::new(&env) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("rsim-tui: {e}");
            return ExitCode::from(2);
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
        instance: env.url.clone(),
        twin: args.twin,
    });
    let result = run(&mut app, Api::new(Arc::new(http)));
    match (result, &app.fatal) {
        (Err(e), _) => {
            eprintln!("rsim-tui: {e}");
            ExitCode::from(1)
        }
        (Ok(()), Some(title)) => {
            eprintln!("rsim-tui: {title}");
            ExitCode::from(1)
        }
        (Ok(()), None) => ExitCode::SUCCESS,
    }
}

/// Starts the threads of the requests and runs the event loop on the
/// terminal.
fn run(app: &mut App, api: Api) -> std::io::Result<()> {
    let (job_tx, job_rx) = mpsc::sync_channel::<Job>(WORKERS);
    let (done_tx, done_rx) = mpsc::sync_channel::<Done>(WORKERS);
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
                if tx.send(app::run(&api, job)).is_err() {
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

// A path map can ask for one neighbourhood per drawn device.
const QUEUE_LIMIT: usize = rsim_tui::topology::MAX_DRAWN + 32;

#[derive(Default)]
struct Requests {
    queued: VecDeque<Job>,
    running: usize,
}

impl Requests {
    fn dispatch(&mut self, app: &mut App, jobs: &SyncSender<Job>) -> std::io::Result<()> {
        self.queued.retain(|job| app.keep_job(job));
        while self.queued.len() > QUEUE_LIMIT {
            if let Some(job) = self.queued.pop_back() {
                app.refuse_job(&job);
            }
        }
        while self.running < WORKERS {
            let Some(job) = self.queued.pop_front() else {
                break;
            };
            jobs.send(job)
                .map_err(|_| std::io::Error::other("The request workers stopped."))?;
            self.running += 1;
        }
        Ok(())
    }
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    app: &mut App,
    jobs: &SyncSender<Job>,
    done: &Receiver<Done>,
) -> std::io::Result<()> {
    let mut requests = Requests::default();
    requests.queued.extend(app.start());
    let mut last = Instant::now();
    loop {
        requests.dispatch(app, jobs)?;
        terminal.draw(|f| app.draw(f))?;
        let wait = if app.loading() || app.animating() || app.waiting() {
            FRAME
        } else {
            app.until_poll()
        };
        if event::poll(wait)? {
            match event::read()? {
                Event::Key(k) => requests.queued.extend(app.key(k)),
                Event::Mouse(m) => requests.queued.extend(app.mouse(m)),
                _ => {}
            }
        }
        while let Ok(d) = done.try_recv() {
            requests.running -= 1;
            requests.queued.extend(app.done(d));
        }
        let now = Instant::now();
        requests.queued.extend(app.tick(now - last));
        last = now;
        if app.quit {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_busy_workers_only_receive_the_latest_waiting_query() {
        let mut app = App::new(Options {
            theme: Theme::new(Scheme::Dark, Depth::True),
            motion: false,
            instance: "http://127.0.0.1:8787".into(),
            twin: None,
        });
        app.pinned = Some("builtin.ecmp".into());
        app.catalog = Some(rsim_tui::catalog::Catalog { tables: Vec::new() });
        let mut requests = Requests::default();
        let (jobs, worker) = mpsc::sync_channel(WORKERS);
        for n in 1..=200 {
            requests.queued.extend(app.command(&format!(
                "path --source.ip 192.0.2.{n} --destination.ip 198.51.100.1"
            )));
            requests.dispatch(&mut app, &jobs).unwrap();
            assert_eq!(requests.queued.len(), usize::from(n > WORKERS));
        }
        let busy: Vec<_> = worker.try_iter().collect();
        assert_eq!(busy.len(), WORKERS);
        for job in busy.into_iter().rev() {
            let Job::Post { id, .. } = job else {
                panic!("expected POST")
            };
            assert!(
                app.done(Done::Json {
                    id,
                    result: Err(rsim_tui::client::ApiError::Failed("late".into()))
                })
                .is_empty()
            );
            requests.running -= 1;
            requests.dispatch(&mut app, &jobs).unwrap();
        }
        assert!(app.error.is_none());
        let Job::Post { body, .. } = worker.try_recv().unwrap() else {
            panic!("expected POST")
        };
        assert_eq!(body["source.ip"], "192.0.2.200");
        assert!(worker.try_recv().is_err());
    }
}
