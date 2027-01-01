//! The helpers of the tests: the transport on the request handler of
//! `rsim-api` with no socket, the app on the fixture `leaf-spine`, the
//! stores of `fixture_store.rs` of `rsim-cli`, the run of the jobs, and the
//! text of a frame with its styles.

#![allow(dead_code, clippy::disallowed_methods)]

pub use rsim_test_support::fixture_store;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Color, Modifier};
use rsim_api::handler::{Request, Settings, State};
use rsim_tui::app::{self, App, Job, Options};
use rsim_tui::client::{Api, Reply, Transport};
use rsim_tui::frame::Tab;
use rsim_tui::theme::{Depth, Scheme, Theme};

pub const TWIN: &str = "builtin.leaf-spine";

pub fn settings(listen: std::net::SocketAddr) -> Settings {
    Settings {
        listen,
        store: None,
        allow_origins: Vec::new(),
        max_body: 1 << 20,
        public_origins: Vec::new(),
        trusted_proxies: Vec::new(),
    }
}

/// The request handler of `rsim-api` with no inventory, called with no
/// socket.
pub struct Local {
    state: State,
}

impl Local {
    pub fn new() -> Local {
        Local {
            state: State::new(settings("127.0.0.1:8787".parse().unwrap())),
        }
    }

    /// The request handler on the data folder `dir`, after the build of
    /// the newest snapshot of its store.
    pub fn with_store(dir: &Path) -> Local {
        let mut s = settings("127.0.0.1:8787".parse().unwrap());
        s.store = Some(dir.display().to_string());
        let local = Local {
            state: State::new(s),
        };
        local.get("/v1/twins/store", &[]).unwrap();
        local.wait_store();
        local
    }

    pub fn with_scenarios(mut self, named: rsim_cli::scenarios::Scenarios) -> Self {
        self.state = self.state.with_scenarios(named);
        self
    }

    /// Waits for the build of the newest snapshot of the store.
    pub fn wait_store(&self) {
        self.state.wait_store();
    }
}

impl Local {
    fn send(&self, req: &Request) -> Reply {
        let res = rsim_api::handler::handle(&self.state, req);
        Reply {
            status: res.status,
            content_type: res.header("content-type").map(str::to_string),
            retry_after: res.header("retry-after").and_then(|s| s.parse().ok()),
            body: Box::new(std::io::Cursor::new(res.body)),
        }
    }
}

impl Transport for Local {
    fn get(&self, path: &str, query: &[(String, String)]) -> Result<Reply, String> {
        Ok(self.send(&Request {
            method: "GET".into(),
            path: path.into(),
            query: query.to_vec(),
            ..Request::default()
        }))
    }

    fn post(&self, path: &str, query: &[(String, String)], body: &[u8]) -> Result<Reply, String> {
        Ok(self.send(&Request {
            method: "POST".into(),
            path: path.into(),
            query: query.to_vec(),
            body: body.to_vec(),
            ..Request::default()
        }))
    }
}

pub fn local() -> Api {
    static LOCAL: std::sync::OnceLock<Arc<dyn Transport>> = std::sync::OnceLock::new();
    let transport = LOCAL.get_or_init(|| {
        let local: Arc<dyn Transport> = Arc::new(Local::new());
        local
    });
    Api::new(Arc::clone(transport))
}

/// The empty folder `rsim-tui-<name>` in the temporary folder of the
/// tests.
pub fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rsim-tui-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Writes a snapshot of the second after the newest snapshot of the store
/// in `dir` with the device `device` removed, and gives its name.
pub fn remove_device(dir: &Path, device: &str) -> String {
    let store = rsim_store::Store::open(dir.join("store"), fixture_store::keys(dir)).unwrap();
    let newest = store.head_manifest().unwrap().unwrap().time;
    let mut c = store.begin(newest / 1000 * 1000 + 1000).unwrap();
    c.remove(device);
    let time = c
        .prepare()
        .unwrap()
        .expect("the cycle removes the device")
        .publish()
        .unwrap()
        .manifest
        .time;
    rsim_contract::twin::snapshot_name(time)
}

/// The request handler on a store of `fixture_store::write` with 2
/// snapshots: the first one, and the second one with the console `site1`
/// removed. The store holds the second one and the previous one.
pub fn two_snapshots(name: &str) -> (Local, PathBuf) {
    let dir = folder(name);
    fixture_store::write(&dir);
    let local = Local::with_store(&dir);
    remove_device(&dir, "site1");
    local.get("/v1/twins", &[]).unwrap();
    local.wait_store();
    local.get("/v1/twins/store", &[]).unwrap();
    local.wait_store();
    (local, dir)
}

/// The app with no start twin on a transport, after the twin list and the
/// catalogs arrived.
pub fn started_on(local: Local, motion: bool) -> (App, Api) {
    started_arc(Arc::new(local), motion)
}

/// The app with no start twin on a shared transport, after the twin list
/// and the catalogs arrived.
pub fn started_arc(local: Arc<Local>, motion: bool) -> (App, Api) {
    let api = Api::new(local);
    let mut a = App::new(Options {
        theme: Theme::new(Scheme::Dark, Depth::True),
        motion,
        instance: "http://127.0.0.1:8787".into(),
        twin: None,
    });
    let jobs = a.start();
    run(&mut a, &api, jobs);
    a.select_tab(Tab::Tables);
    (a, api)
}

/// The app after a command and its requests on an API.
pub fn command(a: &mut App, api: &Api, text: &str) {
    let jobs = a.command(text);
    run(a, api, jobs);
    assert_eq!(a.error, None, "{text}");
}

/// The app on the twin `builtin.leaf-spine` with the scheme `dark` in
/// 24-bit colours.
pub fn app(motion: bool) -> App {
    App::new(Options {
        theme: Theme::new(Scheme::Dark, Depth::True),
        motion,
        instance: "http://127.0.0.1:8787".into(),
        twin: Some(TWIN.into()),
    })
}

/// Runs the jobs and the jobs of their answers, in order.
pub fn run(app: &mut App, api: &Api, jobs: Vec<Job>) {
    let mut queue: VecDeque<Job> = jobs.into();
    while let Some(j) = queue.pop_front() {
        let more = app.done(app::run(api, j));
        queue.extend(more);
    }
}

/// The app after the twin list and the catalog arrived, on the Tables tab.
pub fn started(motion: bool) -> (App, Api) {
    let (mut a, api) = started_trace(motion);
    a.select_tab(Tab::Tables);
    (a, api)
}

/// The app after the twin list and the catalog arrived, on the Trace tab
/// of the start.
pub fn started_trace(motion: bool) -> (App, Api) {
    let api = local();
    let mut a = app(motion);
    let jobs = a.start();
    run(&mut a, &api, jobs);
    (a, api)
}

/// The app after a command and its requests.
pub fn after(motion: bool, command: &str) -> (App, Api) {
    let (mut a, api) = started(motion);
    let jobs = a.command(command);
    run(&mut a, &api, jobs);
    assert_eq!(a.error, None, "{command}");
    (a, api)
}

pub fn press(app: &mut App, code: KeyCode) -> Vec<Job> {
    app.key(KeyEvent::new(code, KeyModifiers::NONE))
}

pub fn press_run(app: &mut App, api: &Api, code: KeyCode) {
    let jobs = press(app, code);
    run(app, api, jobs);
}

pub fn draw(app: &mut App, width: u16, height: u16) -> Buffer {
    let mut t = Terminal::new(TestBackend::new(width, height)).unwrap();
    t.draw(|f| app.draw(f)).unwrap();
    t.backend().buffer().clone()
}

const MARKS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// The text of a frame: the symbols of each row, `--`, a mark of the style
/// of each cell, `--`, and the style of each mark.
pub fn frame_text(buf: &Buffer) -> String {
    let a = buf.area;
    let mut styles: Vec<(Color, Color, Modifier)> = Vec::new();
    let mut text = String::new();
    let mut marks = String::new();
    for y in a.y..a.bottom() {
        for x in a.x..a.right() {
            let c = buf.cell((x, y)).unwrap();
            text.push_str(c.symbol());
            let key = (c.fg, c.bg, c.modifier);
            let i = match styles.iter().position(|s| *s == key) {
                Some(i) => i,
                None => {
                    styles.push(key);
                    styles.len() - 1
                }
            };
            assert!(i < MARKS.len(), "more than {} styles", MARKS.len());
            marks.push(char::from(MARKS[i]));
        }
        text.push('\n');
        marks.push('\n');
    }
    let legend: String = styles
        .iter()
        .enumerate()
        .map(|(i, (fg, bg, m))| {
            format!(
                "{} fg={fg:?} bg={bg:?} modifier={m:?}\n",
                char::from(MARKS[i])
            )
        })
        .collect();
    format!("{text}--\n{marks}--\n{legend}")
}

/// Compares a frame with `tests/frames/<name>.txt`. With `RSIM_BLESS=1`,
/// the test writes the file. On a difference, the test prints each line of
/// the frame between `FRAME|` and `|`.
pub fn check(name: &str, buf: &Buffer) {
    check_all(&[(name.to_string(), buf.clone())]);
}

/// Compares each frame as `check` does, and fails after the last frame.
pub fn check_all(frames: &[(String, Buffer)]) {
    let differ: Vec<&str> = frames
        .iter()
        .filter(|(name, buf)| !same(name, buf))
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        differ.is_empty(),
        "the frames {differ:?} differ from tests/frames/"
    );
}

/// True if a frame is the stored frame. A different frame is printed.
fn same(name: &str, buf: &Buffer) -> bool {
    let actual = frame_text(buf);
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/frames")
        .join(format!("{name}.txt"));
    if std::env::var_os("RSIM_BLESS").is_some() {
        std::fs::write(&path, &actual).unwrap();
        return true;
    }
    let stored = std::fs::read_to_string(&path).unwrap_or_default();
    if stored != actual {
        let mut out = format!("FRAME-BEGIN {name}\n");
        for l in actual.lines() {
            out.push_str(&format!("FRAME|{l}|\n"));
        }
        out.push_str(&format!("FRAME-END {name}\n"));
        eprintln!("{out}");
        return false;
    }
    true
}

/// The text of the rows of a frame.
pub fn rows(buf: &Buffer) -> Vec<String> {
    let a = buf.area;
    (a.y..a.bottom())
        .map(|y| {
            (a.x..a.right())
                .map(|x| buf.cell((x, y)).unwrap().symbol().to_string())
                .collect()
        })
        .collect()
}
