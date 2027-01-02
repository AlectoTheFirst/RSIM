//! The state of the client: the views, the keys, the requests that the
//! views need and their answers, and the time of the animations. The app
//! does no I/O. It gives each request as a `Job`, and the event loop or a
//! test runs the job and gives the result back as a `Done`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use ratatui::crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::Rect;
use rsim_contract::source::SourceLinesOut;
use rsim_contract::table::{ColumnType, SummarizeOut, TableOut, UniqueOut};
use serde_json::Value;
use tachyonfx::{EffectTimer, Interpolation};

use crate::catalog::{Catalog, ClaimCatalog, ClaimEntry, TableEntry, TwinList};
use crate::claim::{ClaimStage, ClaimView};
use crate::client::{Api, ApiError};
use crate::command::{self, Command, Form, Format, Sel};
use crate::diff::DiffView;
use crate::line::{self, History, Names};
use crate::query::{QueryView, Stage};
use crate::search::SearchView;
use crate::theme::Theme;
use crate::topology::{Piece, TopologyView};

/// The time between 2 reads of `GET /v1/twins`.
pub const POLL: Duration = Duration::from_secs(60);

/// The time of the slide of a panel, in ms.
pub const SLIDE_MS: u32 = 150;

/// The time of the fade of the changed rows, in ms.
pub const FADE_MS: u32 = 400;

/// The largest number of spans of a row whose source lines the row panel
/// gets.
pub const MAX_SPANS: usize = 8;

/// A request of the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Job {
    Json {
        id: u64,
        path: String,
        query: Vec<(String, String)>,
    },
    Download {
        id: u64,
        path: String,
        query: Vec<(String, String)>,
        to: PathBuf,
    },
    /// A POST request with query parameters and a JSON body.
    Post {
        id: u64,
        path: String,
        query: Vec<(String, String)>,
        body: Value,
    },
}

impl Job {
    fn id(&self) -> u64 {
        match self {
            Self::Json { id, .. } | Self::Post { id, .. } | Self::Download { id, .. } => *id,
        }
    }
}

/// The result of a job.
#[derive(Clone, Debug)]
pub enum Done {
    Json {
        id: u64,
        result: Result<Value, ApiError>,
    },
    Download {
        id: u64,
        result: Result<u64, ApiError>,
    },
}

/// Runs a job on the API.
pub fn run(api: &Api, job: Job) -> Done {
    match job {
        Job::Json { id, path, query } => Done::Json {
            id,
            result: api.json(&path, &query),
        },
        Job::Download {
            id,
            path,
            query,
            to,
        } => Done::Download {
            id,
            result: api.download(&path, &query, &to),
        },
        Job::Post {
            id,
            path,
            query,
            body,
        } => Done::Json {
            id,
            result: api.post_query(&path, &query, &body),
        },
    }
}

/// What a running request is for.
#[derive(Clone, Debug)]
pub(crate) enum Want {
    Twins {
        repin: bool,
    },
    Catalog,
    Claims,
    Page {
        generation: u64,
    },
    Source {
        generation: u64,
        span: String,
    },
    Export {
        to: PathBuf,
    },
    Query {
        generation: u64,
        stage: Stage,
    },
    Claim {
        generation: u64,
        stage: ClaimStage,
    },
    Diff {
        generation: u64,
    },
    Topology {
        generation: u64,
        piece: Piece,
    },
    Search {
        generation: u64,
    },
    /// The completion of a field of the query form.
    Complete {
        generation: u64,
        field: usize,
    },
}

/// The view of the main area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Tables,
    Table,
    Twins,
    Query,
    /// The claim catalog.
    Claims,
    /// The result of a claim.
    Claim,
    /// The difference of a table, a query or a claim.
    Diff,
    /// The topology of a scope or the drawing of the paths of a query.
    Topology,
    /// The groups of a search of the tables.
    Search,
}

/// The region with the keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Focus {
    Main,
    Panel,
    Line,
}

/// What the text of the command line is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Command,
    Filter,
    /// The device field of a topology scope with too many devices.
    Device,
}

/// The text of the command line with its cursor, as a char index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineEdit {
    pub text: String,
    pub cursor: usize,
}

impl LineEdit {
    pub fn new(text: &str) -> LineEdit {
        LineEdit {
            text: text.to_string(),
            cursor: text.chars().count(),
        }
    }

    fn byte(&self, char_index: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_index)
            .map_or(self.text.len(), |(i, _)| i)
    }

    /// Applies an edit key. True if the key is an edit key.
    fn key(&mut self, code: KeyCode) -> bool {
        let len = self.text.chars().count();
        match code {
            KeyCode::Char(c) => {
                let at = self.byte(self.cursor);
                self.text.insert(at, c);
                self.cursor += 1;
            }
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                let at = self.byte(self.cursor);
                self.text.remove(at);
            }
            KeyCode::Delete if self.cursor < len => {
                let at = self.byte(self.cursor);
                self.text.remove(at);
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(len),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = len,
            KeyCode::Backspace | KeyCode::Delete => {}
            _ => return false,
        }
        true
    }
}

/// The rows of an answer as a grid.
#[derive(Clone, Debug, PartialEq)]
pub struct Grid {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    /// The number of rows of the selection, for a page of `rows`.
    pub total: Option<usize>,
    /// The cursor of the next page.
    pub next: Option<String>,
    /// The column that shows its values as bars.
    pub bar: Option<usize>,
}

/// A move to the rows of a table with filters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Go {
    pub table: String,
    pub filters: Vec<(String, String)>,
    /// Open the row panel of the first row.
    pub open_row: bool,
}

/// The table view: one form of a table with its selection and its page.
#[derive(Clone, Debug, PartialEq)]
pub struct TableView {
    pub table: String,
    pub form: Form,
    pub sel: Sel,
    /// The cursor of each page after the first.
    pub cursors: Vec<String>,
    /// The index of the first row of each page after the first.
    pub starts: Vec<usize>,
    pub grid: Option<Grid>,
    pub row: usize,
    pub col: usize,
    /// The first row on the screen.
    pub top: usize,
    /// The first column on the screen.
    pub left: usize,
    pub open_row: bool,
    /// The rows of the page that differ from the rows of the page before
    /// the load of a newer snapshot.
    pub changed: Vec<usize>,
    /// The rows of the page before the load of a newer snapshot.
    pub(crate) compare: Option<Vec<Vec<Value>>>,
}

impl TableView {
    pub fn new(table: &str, form: Form, sel: Sel) -> TableView {
        TableView {
            table: table.to_string(),
            form,
            sel,
            cursors: Vec::new(),
            starts: Vec::new(),
            grid: None,
            row: 0,
            col: 0,
            top: 0,
            left: 0,
            open_row: false,
            changed: Vec::new(),
            compare: None,
        }
    }

    /// The index of the first row of the page.
    pub fn start(&self) -> usize {
        self.starts.last().copied().unwrap_or(0)
    }
}

/// The state of the source lines of a span in the row panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lines {
    Loading,
    Lines(Vec<(u32, String)>),
    Refused(String),
}

/// One item of the row panel.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    Value {
        column: String,
        value: Value,
        reason: Option<Value>,
        go: Option<Go>,
    },
    /// A table with the column `device`, filtered to the device of the row.
    Table { go: Go },
    /// A source span of the row.
    Span { span: String },
}

impl Item {
    pub fn go(&self) -> Option<&Go> {
        match self {
            Item::Value { go, .. } => go.as_ref(),
            Item::Table { go } => Some(go),
            Item::Span { .. } => None,
        }
    }
}

/// The row panel of a selected row.
#[derive(Clone, Debug, PartialEq)]
pub struct Panel {
    pub title: String,
    pub items: Vec<Item>,
    pub selected: usize,
    pub top: usize,
    pub lines: BTreeMap<String, Lines>,
}

/// A saved table view, for `Esc` after a move.
#[derive(Clone, Debug, PartialEq)]
struct Saved {
    view: TableView,
    panel: Option<Panel>,
}

/// The settings of the app.
#[derive(Clone, Debug)]
pub struct Options {
    pub theme: Theme,
    pub motion: bool,
    /// The instance in the status line.
    pub instance: String,
    /// The twin of the start, else `store` or the first twin.
    pub twin: Option<String>,
}

/// The screen regions of the last frame, for the mouse.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hits {
    /// The rows of the main list or table, and the index of the first row.
    pub body: Rect,
    pub body_first: usize,
    /// The items of the panel.
    pub panel: Rect,
    /// The tabs of the top row, in the order of `frame::TABS`.
    pub tabs: [Rect; 5],
}

/// The state of the client.
pub struct App {
    pub theme: Theme,
    pub motion: bool,
    pub instance: String,
    pub(crate) start_twin: Option<String>,
    pub twins: Option<TwinList>,
    /// The twin that the person selected: `store` or a twin of the list.
    pub chosen: Option<String>,
    /// The twin of the requests: the snapshot name of `store`, else
    /// `chosen`.
    pub pinned: Option<String>,
    /// The held snapshot of the store when it is newer than `pinned`.
    pub newer: Option<String>,
    pub catalog: Option<Catalog>,
    /// The claim names of `GET /v1/claims`.
    pub claims: Vec<String>,
    /// The claims of `GET /v1/claims`.
    pub claim_defs: Vec<ClaimEntry>,
    pub claims_selected: usize,
    /// The result of the last run of each claim.
    pub claim_results: std::collections::BTreeMap<String, rsim_contract::claim::ClaimResult>,
    pub claims_top: usize,
    /// The view that `Esc` of the claim catalog goes back to.
    pub claims_back: Screen,
    /// The last screen of each tab, in the order of `frame::TABS`.
    pub tab_screens: [Option<Screen>; 5],
    pub claim: Option<ClaimView>,
    pub(crate) claim_gen: u64,
    pub diff: Option<DiffView>,
    pub(crate) diff_gen: u64,
    pub topology: Option<TopologyView>,
    pub(crate) topo_gen: u64,
    pub search: Option<SearchView>,
    pub(crate) search_gen: u64,
    /// The view that `Esc` of a table view with no moves before it goes
    /// back to: the table list or the search view.
    pub table_back: Screen,
    /// The link-down layers `<device>:<interface>` of the session, in
    /// order.
    pub layers: Vec<String>,
    /// The twin identifier of the scenario of the layers, from the last
    /// answer.
    pub scenario: Option<String>,
    pub screen: Screen,
    pub focus: Focus,
    pub line: Option<(LineKind, LineEdit)>,
    /// The commands that ran.
    pub history: History,
    /// The names that fit the word of the last completion.
    pub completions: Vec<String>,
    pub keys_open: bool,
    /// The first row of the key list on the screen.
    pub keys_top: usize,
    pub list_filter: String,
    pub list_selected: usize,
    pub list_top: usize,
    pub twin_selected: usize,
    pub view: Option<TableView>,
    pub panel: Option<Panel>,
    moves: Vec<Saved>,
    pub query: Option<QueryView>,
    /// The view that `Esc` of the query view goes back to.
    pub query_back: Screen,
    /// The query form of the Trace tab.
    pub form: crate::form::QueryForm,
    /// The queries of the session, the newest first.
    pub recent: Vec<crate::form::Recent>,
    pub(crate) query_gen: u64,
    pub note: Option<String>,
    pub error: Option<String>,
    pub(crate) pending: BTreeMap<u64, Want>,
    pub(crate) next_id: u64,
    generation: u64,
    /// The time since the oldest running request started.
    pub busy: Duration,
    /// The slide of the panel.
    pub slide: Option<EffectTimer>,
    /// The fade of the changed rows.
    pub fade: Option<EffectTimer>,
    since_poll: Duration,
    pub quit: bool,
    /// The problem title of a 401.
    pub fatal: Option<String>,
    pub hits: Hits,
    /// The screens whose cached answer belongs to an earlier twin or layer set.
    /// Indexed by `view_slot`: Table, Query, Claim, Diff, Topology, Search.
    stale_views: [bool; 6],
    /// The row of the panel items on the screen: the index of the item of
    /// each row from `hits.panel.y`.
    pub panel_rows: Vec<usize>,
}

impl App {
    pub fn new(o: Options) -> App {
        App {
            theme: o.theme,
            motion: o.motion,
            instance: o.instance,
            start_twin: o.twin,
            twins: None,
            chosen: None,
            pinned: None,
            newer: None,
            catalog: None,
            claims: Vec::new(),
            claim_defs: Vec::new(),
            claims_selected: 0,
            claim_results: std::collections::BTreeMap::new(),
            claims_top: 0,
            claims_back: Screen::Tables,
            tab_screens: [None; 5],
            claim: None,
            claim_gen: 0,
            diff: None,
            diff_gen: 0,
            topology: None,
            topo_gen: 0,
            search: None,
            search_gen: 0,
            table_back: Screen::Tables,
            layers: Vec::new(),
            scenario: None,
            screen: Screen::Query,
            focus: Focus::Main,
            line: None,
            history: History::default(),
            completions: Vec::new(),
            keys_open: false,
            keys_top: 0,
            list_filter: String::new(),
            list_selected: 0,
            list_top: 0,
            twin_selected: 0,
            view: None,
            panel: None,
            moves: Vec::new(),
            query: None,
            query_back: Screen::Tables,
            form: crate::form::QueryForm::default(),
            recent: Vec::new(),
            query_gen: 0,
            note: None,
            error: None,
            pending: BTreeMap::new(),
            next_id: 0,
            generation: 0,
            busy: Duration::ZERO,
            slide: None,
            fade: None,
            since_poll: Duration::ZERO,
            quit: false,
            fatal: None,
            hits: Hits::default(),
            stale_views: [false; 6],
            panel_rows: Vec::new(),
        }
    }

    /// The requests of the start: the twin list, the table catalog and the
    /// claim catalog.
    pub fn start(&mut self) -> Vec<Job> {
        vec![
            self.json(Want::Twins { repin: false }, "/v1/twins".into(), Vec::new()),
            self.json(Want::Catalog, "/v1/tables".into(), Vec::new()),
            self.json(Want::Claims, "/v1/claims".into(), Vec::new()),
        ]
    }

    /// True while a request runs.
    pub fn loading(&self) -> bool {
        !self.pending.is_empty()
    }

    /// True while an animation runs.
    pub fn animating(&self) -> bool {
        self.motion
            && (self.loading() || self.slide.is_some() || self.fade.is_some() || self.replaying())
    }

    /// True while a delayed request waits: the completion of the query
    /// form or the device panel of the map.
    pub fn waiting(&self) -> bool {
        self.form.pending.is_some()
            || self
                .topology
                .as_ref()
                .is_some_and(|v| v.card_wait.is_some())
    }

    /// The time until the next read of the twin list.
    pub fn until_poll(&self) -> Duration {
        POLL.saturating_sub(self.since_poll)
    }

    pub(crate) fn json(&mut self, want: Want, path: String, query: Vec<(String, String)>) -> Job {
        if matches!(want, Want::Twins { .. }) {
            self.pending.retain(|_, w| !matches!(w, Want::Twins { .. }));
        }
        self.next_id += 1;
        self.pending.insert(self.next_id, want);
        Job::Json {
            id: self.next_id,
            path,
            query,
        }
    }

    pub(crate) fn post(
        &mut self,
        want: Want,
        path: String,
        query: Vec<(String, String)>,
        body: Value,
    ) -> Job {
        self.next_id += 1;
        self.pending.insert(self.next_id, want);
        Job::Post {
            id: self.next_id,
            path,
            query,
            body,
        }
    }

    /// The parameter `down` of each link-down layer, in order.
    pub(crate) fn down(&self) -> Vec<(String, String)> {
        self.layers
            .iter()
            .map(|l| ("down".to_string(), l.clone()))
            .collect()
    }

    /// Starts the fade of the changed rows.
    pub(crate) fn start_fade(&mut self) {
        self.fade = self
            .motion
            .then(|| EffectTimer::from_ms(FADE_MS, Interpolation::QuadOut));
    }

    /// Advances the time of the animations and of the poll of the twin list.
    pub fn tick(&mut self, dt: Duration) -> Vec<Job> {
        if self.loading() {
            self.busy += dt;
        } else {
            self.busy = Duration::ZERO;
        }
        if let Some(t) = &mut self.slide {
            let _ = t.process(tachyonfx::Duration::from(dt));
            if t.done() {
                self.slide = None;
            }
        }
        if let Some(t) = &mut self.fade {
            let _ = t.process(tachyonfx::Duration::from(dt));
            if t.done() {
                self.fade = None;
            }
        }
        self.query_tick(dt);
        let mut jobs = self.form_tick(dt);
        jobs.extend(self.topology_tick(dt));
        self.since_poll += dt;
        let polling = self
            .pending
            .values()
            .any(|w| matches!(w, Want::Twins { .. }));
        if self.since_poll >= POLL && !polling {
            self.since_poll = Duration::ZERO;
            jobs.push(self.json(Want::Twins { repin: false }, "/v1/twins".into(), Vec::new()));
        }
        jobs
    }

    /// The table entry of the open table view.
    pub fn entry(&self) -> Option<&TableEntry> {
        let v = self.view.as_ref()?;
        self.catalog.as_ref()?.table(&v.table)
    }

    /// The tables of the list after the filter, in the order of the groups
    /// of the sidebar and then of the catalog.
    pub fn listed(&self) -> Vec<&TableEntry> {
        let Some(c) = &self.catalog else {
            return Vec::new();
        };
        let f = self.list_filter.to_lowercase();
        let mut out: Vec<&TableEntry> = c
            .tables
            .iter()
            .filter(|t| {
                f.is_empty()
                    || t.name.to_lowercase().contains(&f)
                    || t.description.to_lowercase().contains(&f)
            })
            .collect();
        out.sort_by_key(|t| crate::catalog::table_group(&t.name).0);
        out
    }

    /// The same identity check applies before dispatch and on success or failure.
    fn current(&self, id: u64, want: &Want) -> bool {
        match want {
            Want::Page { generation } | Want::Source { generation, .. } => {
                *generation == self.generation
            }
            Want::Query { generation, stage } => {
                *generation == self.query_gen
                    && self
                        .query
                        .as_ref()
                        .is_some_and(|q| q.current(id, *stage, self.pinned.as_deref()))
            }
            Want::Claim { generation, .. } => *generation == self.claim_gen,
            Want::Diff { generation } => *generation == self.diff_gen,
            Want::Topology { generation, piece } => {
                *generation == self.topo_gen
                    && self
                        .topology
                        .as_ref()
                        .is_some_and(|v| v.current(id, *piece))
            }
            Want::Search { generation } => *generation == self.search_gen,
            Want::Complete { generation, field } => {
                *generation == self.form.generation
                    && self.form.item == crate::form::Item::Field(*field)
            }
            _ => true,
        }
    }

    /// Discard a superseded job while it still waits for a worker.
    pub fn keep_job(&mut self, job: &Job) -> bool {
        let id = job.id();
        if self.pending.get(&id).is_some_and(|w| self.current(id, w)) {
            return true;
        }
        self.pending.remove(&id);
        false
    }

    pub fn refuse_job(&mut self, job: &Job) {
        self.pending.remove(&job.id());
        self.error = Some("The request queue is full. Retry the request.".into());
    }

    // The answers.

    pub fn done(&mut self, d: Done) -> Vec<Job> {
        let (id, result) = match d {
            Done::Json { id, result } => (id, result),
            Done::Download { id, result } => {
                if let Some(Want::Export { to }) = self.pending.remove(&id) {
                    match result {
                        Ok(n) => self.note = Some(format!("{}: {n} bytes", to.display())),
                        Err(e) => return self.failed(e),
                    }
                }
                return Vec::new();
            }
        };
        let Some(want) = self.pending.remove(&id) else {
            return Vec::new();
        };
        if !self.current(id, &want) {
            return Vec::new();
        }
        let value = match result {
            Ok(v) => v,
            Err(e) => return self.request_failed(want, e),
        };
        if self.bind_query_reference(&want, &value).is_none() {
            self.error = Some("The query reference does not match this request.".into());
            return Vec::new();
        }
        if (self.query_resource(&want)
            || matches!(
                want,
                Want::Claim {
                    stage: ClaimStage::Run,
                    ..
                }
            ))
            && !self.query_answer_matches(&want, &value)
        {
            self.error = Some("The query answer belongs to another twin or resource.".into());
            return Vec::new();
        }
        if matches!(
            want,
            Want::Page { .. }
                | Want::Query {
                    stage: Stage::Steps | Stage::Full | Stage::WithDrawing | Stage::Step { .. },
                    ..
                }
                | Want::Claim {
                    stage: ClaimStage::Run,
                    ..
                }
                | Want::Diff { .. }
                | Want::Topology { .. }
                | Want::Search { .. }
        ) && !self.layers.is_empty()
            && let Some(id) = scenario_id(&value)
        {
            self.scenario = Some(id);
        }
        match want {
            Want::Twins { repin } => self.got_twins(value, repin),
            Want::Catalog => {
                match serde_json::from_value::<Catalog>(value) {
                    Ok(c) => self.catalog = Some(c),
                    Err(e) => self.error = Some(format!("the table catalog is not readable: {e}")),
                }
                Vec::new()
            }
            Want::Claims => {
                match serde_json::from_value::<ClaimCatalog>(value) {
                    Ok(c) => {
                        self.claims = c.claims.iter().map(|d| d.name.clone()).collect();
                        self.claim_defs = c.claims;
                    }
                    Err(e) => self.error = Some(format!("the claim catalog is not readable: {e}")),
                }
                Vec::new()
            }
            Want::Query { generation, stage } => self.query_done(generation, stage, value),
            Want::Claim { generation, stage } => self.claim_done(generation, stage, value),
            Want::Diff { generation } => self.diff_done(generation, value),
            Want::Topology { generation, piece } => self.topology_done(generation, piece, value),
            Want::Search { generation } => self.search_done(generation, value),
            Want::Complete { generation, field } => self.complete_done(generation, field, value),
            Want::Page { generation } if generation == self.generation => self.got_page(value),
            Want::Source { generation, span } if generation == self.generation => {
                let lines = match serde_json::from_value::<SourceLinesOut>(value) {
                    Ok(s) if self.pinned.as_deref() != Some(s.twin.id.as_str()) => {
                        Lines::Refused("The source belongs to another twin.".into())
                    }
                    Ok(s) => Lines::Lines(
                        s.source
                            .lines
                            .into_iter()
                            .map(|l| (l.number, l.text))
                            .collect(),
                    ),
                    Err(e) => Lines::Refused(e.to_string()),
                };
                if let Some(p) = &mut self.panel {
                    p.lines.insert(span, lines);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn failed(&mut self, e: ApiError) -> Vec<Job> {
        if let ApiError::Unauthorized { title } = &e {
            self.fatal = Some(title.clone());
            self.quit = true;
            return Vec::new();
        }
        self.error = Some(e.to_string());
        Vec::new()
    }

    fn request_failed(&mut self, want: Want, e: ApiError) -> Vec<Job> {
        if self.query_resource(&want)
            && (matches!(e, ApiError::Problem { status: 410, .. })
                || e.code() == "snapshot_replaced")
        {
            let message = format!(
                "The query reference on {} expired. Select a current twin to run a new query.",
                self.pinned.as_deref().unwrap_or("the selected twin")
            );
            if matches!(
                want,
                Want::Query {
                    stage: Stage::Step { .. },
                    ..
                }
            ) && let Some(step) = self.query.as_mut().and_then(|q| q.step.as_mut())
            {
                step.error = Some(message.clone());
            }
            self.error = Some(message);
            return Vec::new();
        }
        if let Want::Query { generation, stage } = want {
            if let Some(jobs) = self.query_failed(generation, stage, &e) {
                return jobs;
            }
            return self.failed(e);
        }
        match want {
            Want::Claim { generation, .. } if generation != self.claim_gen => Vec::new(),
            Want::Diff { generation } if generation != self.diff_gen => Vec::new(),
            Want::Claim { .. } | Want::Diff { .. } if e.code() == "snapshot_replaced" => {
                self.replaced()
            }
            Want::Topology { generation, .. } if generation != self.topo_gen => Vec::new(),
            Want::Topology { .. } if e.code() == "snapshot_replaced" => self.replaced(),
            Want::Topology {
                piece: Piece::Twin, ..
            } if crate::topology::node_count(&e).is_some() => self.topology_too_many(&e),
            Want::Topology { piece, .. } if !matches!(e, ApiError::Unauthorized { .. }) => {
                self.topology_failed(piece, &e)
            }
            Want::Search { generation } if generation != self.search_gen => Vec::new(),
            Want::Complete { .. } => Vec::new(),
            Want::Search { .. } if e.code() == "snapshot_replaced" => self.replaced(),
            Want::Source { generation, span } if generation == self.generation => {
                if matches!(e, ApiError::Unauthorized { .. }) {
                    return self.failed(e);
                }
                if let Some(p) = &mut self.panel {
                    let message = if matches!(e, ApiError::Problem { status: 410, .. }) {
                        "The source reference expired.".into()
                    } else {
                        e.to_string()
                    };
                    p.lines.insert(span, Lines::Refused(message));
                }
                Vec::new()
            }
            Want::Page { generation } if generation == self.generation => {
                if e.code() == "snapshot_replaced" {
                    return self.replaced();
                }
                if let Some(v) = &mut self.view {
                    v.grid = None;
                }
                self.failed(e)
            }
            Want::Page { .. } | Want::Source { .. } => Vec::new(),
            _ => self.failed(e),
        }
    }

    /// The note of a 410 `snapshot_replaced` and the read of the twin list.
    fn replaced(&mut self) -> Vec<Job> {
        self.note = Some(format!(
            "snapshot {} replaced",
            self.pinned.clone().unwrap_or_default()
        ));
        vec![self.json(Want::Twins { repin: true }, "/v1/twins".into(), Vec::new())]
    }

    fn got_twins(&mut self, value: Value, repin: bool) -> Vec<Job> {
        let list = match serde_json::from_value::<TwinList>(value) {
            Ok(l) => l,
            Err(e) => {
                self.error = Some(format!("the twin list is not readable: {e}"));
                return Vec::new();
            }
        };
        let first = self.chosen.is_none();
        if first {
            let chosen = self.start_twin.clone().or_else(|| list.first());
            match chosen {
                Some(c) if list.selectable(&c) => {
                    self.pinned = Some(list.pin(&c).unwrap_or_else(|| c.clone()));
                    self.chosen = Some(c);
                }
                Some(c) => self.error = Some(format!("the instance has no twin {c}")),
                None => self.error = Some("the instance has no twin".into()),
            }
        }
        let repinned =
            repin && !self.query_view(self.screen) && self.chosen.as_deref() == Some("store");
        if repinned {
            self.keep_rows();
            if let Some(h) = list.pin("store") {
                self.note = Some(format!(
                    "snapshot {} replaced by {h}",
                    self.pinned.clone().unwrap_or_default()
                ));
                self.pinned = Some(h);
            }
        }
        self.newer = self
            .pinned
            .as_deref()
            .filter(|_| self.chosen.as_deref() == Some("store"))
            .and_then(|p| list.newer_than(p));
        // `reload` reads the new list through `App::against`.
        self.twins = Some(list);
        if repinned || (first && self.screen == Screen::Table) {
            self.reload()
        } else {
            Vec::new()
        }
    }

    fn got_page(&mut self, value: Value) -> Vec<Job> {
        let bar = self.bar_column();
        let Some(v) = &mut self.view else {
            return Vec::new();
        };
        let grid = match &v.form {
            Form::Summarize => serde_json::from_value::<SummarizeOut>(value).map(|s| Grid {
                columns: ["column", "distinct", "nulls", "top"]
                    .map(String::from)
                    .to_vec(),
                rows: s
                    .columns
                    .into_iter()
                    .map(|c| {
                        let top = c
                            .top
                            .iter()
                            .map(|(v, n)| format!("{} ({n})", crate::view::plain(v)))
                            .collect::<Vec<_>>()
                            .join(", ");
                        vec![
                            Value::from(c.column),
                            Value::from(c.distinct),
                            Value::from(c.nulls),
                            Value::from(top),
                        ]
                    })
                    .collect(),
                total: Some(s.total),
                next: None,
                bar: Some(1),
            }),
            Form::Unique { .. } => serde_json::from_value::<UniqueOut>(value).map(|u| Grid {
                bar: u.columns.iter().position(|c| c == "count"),
                columns: u.columns,
                rows: u.rows,
                total: None,
                next: None,
            }),
            _ => serde_json::from_value::<TableOut>(value).map(|t| {
                if self.pinned.as_deref() == Some("store") {
                    self.pinned = Some(t.twin.base.clone());
                }
                let bar = bar.and_then(|name| t.columns.iter().position(|c| *c == name));
                Grid {
                    columns: t.columns,
                    rows: t.rows,
                    total: Some(t.total),
                    next: t.next_cursor,
                    bar,
                }
            }),
        };
        match grid {
            Ok(g) => {
                v.row = v.row.min(g.rows.len().saturating_sub(1));
                v.col = v.col.min(g.columns.len().saturating_sub(1));
                v.changed = match v.compare.take() {
                    Some(old) => (0..g.rows.len())
                        .filter(|&i| !old.contains(&g.rows[i]))
                        .collect(),
                    None => Vec::new(),
                };
                let fade = !v.changed.is_empty();
                let open = v.open_row && !g.rows.is_empty();
                v.open_row = false;
                v.grid = Some(g);
                if fade {
                    self.start_fade();
                }
                if open {
                    return self.open_panel();
                }
                Vec::new()
            }
            Err(e) => {
                self.error = Some(format!("the answer is not readable: {e}"));
                Vec::new()
            }
        }
    }

    /// The column of `top` when it is an integer column.
    fn bar_column(&self) -> Option<String> {
        let v = self.view.as_ref()?;
        let Form::Top { column, .. } = &v.form else {
            return None;
        };
        let c = self.entry()?.column(column)?;
        (c.kind == ColumnType::Integer).then(|| column.clone())
    }

    // The requests of the views.

    /// The request of the page of the table view.
    fn request_page(&mut self) -> Vec<Job> {
        self.generation += 1;
        self.error = None;
        let Some(twin) = self.pinned.clone() else {
            return Vec::new();
        };
        let Some(v) = &self.view else {
            return Vec::new();
        };
        let Some(route) = v.form.route() else {
            let grid = self.describe(&v.table);
            if let Some(v) = &mut self.view {
                v.grid = grid;
            }
            return Vec::new();
        };
        let path = format!("/v1/twins/{twin}/tables/{}/{route}", v.table);
        let mut query = v.form.query(&v.sel);
        if v.form == Form::Show
            && let Some(c) = v.cursors.last()
        {
            query.push(("cursor".into(), c.clone()));
        }
        query.extend(self.down());
        let generation = self.generation;
        self.clear_stale(Screen::Table);
        vec![self.json(Want::Page { generation }, path, query)]
    }

    fn view_slot(screen: Screen) -> Option<usize> {
        match screen {
            Screen::Table => Some(0),
            Screen::Query => Some(1),
            Screen::Claim => Some(2),
            Screen::Diff => Some(3),
            Screen::Topology => Some(4),
            Screen::Search => Some(5),
            _ => None,
        }
    }

    fn mark_other_views_stale(&mut self) {
        // Even a hidden view can still have an in-flight response from
        // the previous model. Catalogues and explicit exports are independent.
        self.pending
            .retain(|_, w| matches!(w, Want::Catalog | Want::Claims | Want::Export { .. }));
        self.form.generation += 1;
        self.form.pending = None;
        self.form.popup = None;
        self.claim_results.clear();
        self.scenario = None;
        self.stale_views = [
            self.view.is_some(),
            self.query.is_some(),
            self.claim.is_some(),
            self.diff.is_some(),
            self.topology.is_some(),
            self.search.is_some(),
        ];
        if let Some(slot) = Self::view_slot(self.screen) {
            self.stale_views[slot] = false;
        }
    }

    pub(crate) fn clear_stale(&mut self, screen: Screen) {
        if let Some(slot) = Self::view_slot(screen) {
            self.stale_views[slot] = false;
        }
    }

    pub(crate) fn refresh_if_stale(&mut self, screen: Screen) -> Vec<Job> {
        let Some(slot) = Self::view_slot(screen) else {
            return Vec::new();
        };
        if !self.stale_views[slot] {
            return Vec::new();
        }
        self.stale_views[slot] = false;
        match screen {
            Screen::Table => {
                if let Some(v) = &mut self.view {
                    v.cursors.clear();
                    v.starts.clear();
                }
                self.request_page()
            }
            Screen::Query => self.rerun_query(),
            Screen::Claim => self.rerun_claim(),
            Screen::Diff => self.rerun_diff(),
            Screen::Topology => self.rerun_topology(),
            Screen::Search => self.rerun_search(),
            _ => Vec::new(),
        }
    }

    /// The grid of `describe`: the columns of the catalog.
    fn describe(&self, table: &str) -> Option<Grid> {
        let t = self.catalog.as_ref()?.table(table)?;
        let text = |s: &str| Value::from(s);
        Some(Grid {
            columns: [
                "column",
                "type",
                "semantic",
                "unit",
                "refers_to",
                "description",
            ]
            .map(String::from)
            .to_vec(),
            rows: t
                .columns
                .iter()
                .map(|c| {
                    vec![
                        text(&c.name),
                        serde_json::to_value(c.kind).unwrap_or(Value::Null),
                        text(&c.semantic),
                        c.unit.as_deref().map_or(Value::Null, text),
                        c.refers_to
                            .as_ref()
                            .map_or(Value::Null, |(t, c)| Value::from(format!("{t}.{c}"))),
                        text(&c.description),
                    ]
                })
                .collect(),
            total: None,
            next: None,
            bar: None,
        })
    }

    /// Requests the current view again, on the pinned twin, and marks each
    /// other populated view as stale so switching back to its tab re-runs it.
    fn reload(&mut self) -> Vec<Job> {
        if let Some(v) = &mut self.view {
            v.cursors.clear();
            v.starts.clear();
        }
        self.panel = None;
        if self.focus == Focus::Panel {
            self.focus = Focus::Main;
        }
        self.error = None;
        self.mark_other_views_stale();
        match self.screen {
            Screen::Table => self.request_page(),
            Screen::Query => self.rerun_query(),
            Screen::Claim => self.rerun_claim(),
            Screen::Diff => self.rerun_diff(),
            Screen::Topology => self.rerun_topology(),
            Screen::Search => self.rerun_search(),
            _ => Vec::new(),
        }
    }

    /// Keeps the rows of the current view for the comparison with the rows
    /// of a newer snapshot.
    fn keep_rows(&mut self) {
        match self.screen {
            Screen::Table => {
                if let Some(v) = &mut self.view
                    && v.cursors.is_empty()
                {
                    v.compare = v.grid.as_ref().map(|g| g.rows.clone());
                }
            }
            Screen::Claim => {
                if let Some(c) = &mut self.claim {
                    c.compare = c.out.as_ref().map(|o| o.rows().cloned().collect());
                }
            }
            _ => {}
        }
    }

    /// Reloads the current view after a change of the link-down layers.
    fn layers_changed(&mut self) -> Vec<Job> {
        self.reload()
    }

    /// Opens a table view with no moves before it and requests its first
    /// page.
    pub(crate) fn open_table(&mut self, view: TableView) -> Vec<Job> {
        self.moves.clear();
        self.table_back = Screen::Tables;
        self.open_view(view)
    }

    /// Opens a table view and requests its first page.
    fn open_view(&mut self, view: TableView) -> Vec<Job> {
        self.view = Some(view);
        self.panel = None;
        self.focus = Focus::Main;
        self.screen = Screen::Table;
        self.request_page()
    }

    /// Opens the row panel of the selected row and requests the source
    /// lines of its spans.
    fn open_panel(&mut self) -> Vec<Job> {
        let Some(panel) = self.row_panel() else {
            return Vec::new();
        };
        self.show_panel(panel)
    }

    /// Opens a panel and requests the source lines of its spans.
    pub(crate) fn show_panel(&mut self, panel: Panel) -> Vec<Job> {
        let spans: Vec<String> = panel
            .items
            .iter()
            .filter_map(|i| match i {
                Item::Span { span } => Some(span.clone()),
                _ => None,
            })
            .collect();
        self.pending
            .retain(|_, want| !matches!(want, Want::Source { .. }));
        self.panel = Some(panel);
        self.focus = Focus::Panel;
        self.slide = self
            .motion
            .then(|| EffectTimer::from_ms(SLIDE_MS, Interpolation::QuadOut));
        let mut jobs = Vec::new();
        let Some(twin) = self.pinned.clone() else {
            return jobs;
        };
        for span in spans {
            let Some((file, lines)) = span_range(&span) else {
                continue;
            };
            let generation = self.generation;
            if let Some(p) = &mut self.panel {
                p.lines.insert(span.clone(), Lines::Loading);
            }
            let query = vec![("file".into(), file), ("lines".into(), lines)];
            jobs.push(self.json(
                Want::Source { generation, span },
                format!("/v1/twins/{twin}/sources"),
                query,
            ));
        }
        jobs
    }

    /// The row panel of the selected row of the table view.
    fn row_panel(&self) -> Option<Panel> {
        let v = self.view.as_ref()?;
        let g = v.grid.as_ref()?;
        let row = g.rows.get(v.row)?;
        let entry = self.entry();
        let semantic = |name: &str| {
            entry
                .and_then(|t| t.column(name))
                .map(|c| c.semantic.as_str())
        };
        let mut items = Vec::new();
        let mut spans = Vec::new();
        for i in shown_columns(g) {
            let name = &g.columns[i];
            let value = row.get(i).cloned().unwrap_or(Value::Null);
            let reason = reason_of(g, row, name);
            if semantic(name) == Some("source_span") {
                spans.extend(span_texts(&value));
            }
            items.push(Item::Value {
                column: name.clone(),
                go: self.go_of(g, row, i),
                value,
                reason,
            });
        }
        let device = if v.table == "devices" {
            cell(g, row, "device").and_then(|d| d.as_str().map(str::to_string))
        } else {
            None
        };
        if let (Some(d), Some(c)) = (device, &self.catalog) {
            for t in c.device_tables() {
                items.push(Item::Table {
                    go: Go {
                        table: t.name.clone(),
                        filters: vec![("device".into(), d.clone())],
                        open_row: false,
                    },
                });
            }
        }
        for span in spans.into_iter().take(MAX_SPANS) {
            items.push(Item::Span { span });
        }
        let key: Vec<String> = entry
            .map(|t| t.key.clone())
            .unwrap_or_default()
            .iter()
            .filter_map(|k| cell(g, row, k))
            .map(crate::view::plain)
            .collect();
        let title = if key.is_empty() {
            v.table.clone()
        } else {
            key.join(" ")
        };
        Some(Panel {
            title,
            items,
            selected: 0,
            top: 0,
            lines: BTreeMap::new(),
        })
    }

    /// The move of a cell by the semantic type of its column.
    pub fn go_of(&self, g: &Grid, row: &[Value], col: usize) -> Option<Go> {
        let v = self.view.as_ref()?;
        if matches!(v.form, Form::Summarize | Form::Describe) {
            return None;
        }
        let name = g.columns.get(col)?;
        let semantic = self.entry()?.column(name)?.semantic.as_str();
        let text = row.get(col)?.as_str()?.to_string();
        if text.is_empty() {
            return None;
        }
        let go = match semantic {
            "device" => Go {
                table: "devices".into(),
                filters: vec![("device".into(), text)],
                open_row: true,
            },
            "function" => Go {
                table: "functions".into(),
                filters: vec![("function".into(), text)],
                open_row: true,
            },
            "mac" => Go {
                table: "mac".into(),
                filters: vec![("mac".into(), text)],
                open_row: false,
            },
            "interface" => {
                let device = cell(g, row, "device")?.as_str()?.to_string();
                Go {
                    table: "interfaces".into(),
                    filters: vec![("device".into(), device), ("interface".into(), text)],
                    open_row: true,
                }
            }
            _ => return None,
        };
        let same = go.table == v.table && v.form == Form::Show && go.filters == v.sel.filters;
        (!same).then_some(go)
    }

    /// Follows a move and saves the current view for `Esc`.
    fn follow(&mut self, go: Go) -> Vec<Job> {
        if let Some(view) = self.view.clone() {
            self.moves.push(Saved {
                view,
                panel: self.panel.clone(),
            });
        }
        let mut view = TableView::new(&go.table, Form::Show, Sel::filtered(go.filters));
        view.open_row = go.open_row;
        self.open_view(view)
    }

    /// Goes back along the moves, then to the view of `table_back`: the
    /// search view or the table list.
    fn back(&mut self) {
        self.slide = None;
        if let Some(s) = self.moves.pop() {
            self.generation += 1;
            self.view = Some(s.view);
            self.focus = if s.panel.is_some() {
                Focus::Panel
            } else {
                Focus::Main
            };
            self.panel = s.panel;
            return;
        }
        self.panel = None;
        self.focus = Focus::Main;
        if self.table_back == Screen::Search && self.search.is_some() {
            self.screen = Screen::Search;
            return;
        }
        let table = self.view.as_ref().map(|v| v.table.clone());
        self.screen = Screen::Tables;
        if let Some(t) = table {
            if !self.listed().iter().any(|e| e.name == t) {
                self.list_filter.clear();
            }
            let at = self.listed().iter().position(|e| e.name == t);
            if let Some(i) = at {
                self.list_selected = i;
            }
        }
    }

    // The keys.

    /// The keys of the current view, each as the key and the action name.
    pub fn keys(&self) -> Vec<(&'static str, &'static str)> {
        let mut k: Vec<(&'static str, &'static str)> = Vec::new();
        if self.keys_open {
            return vec![("Up Down", "scroll"), ("Esc", "close")];
        }
        match (self.focus, self.screen) {
            (Focus::Line, _) => {
                return match self.line.as_ref().map(|(k, _)| *k) {
                    Some(LineKind::Command) => vec![
                        ("Enter", "run"),
                        ("Tab", "complete"),
                        ("Up Down", "history"),
                        ("Esc", "cancel"),
                    ],
                    _ => vec![("Enter", "run"), ("Esc", "cancel")],
                };
            }
            (Focus::Panel, _) => k.extend([("Enter", "open"), ("Esc", "close")]),
            (Focus::Main, Screen::Tables) => k.extend([
                ("Enter", "open"),
                ("f", "filter"),
                ("/", "search"),
                ("w", "twins"),
            ]),
            (Focus::Main, Screen::Table) => k.extend([
                ("Enter", "open"),
                ("Space", "row"),
                ("Tab", "form"),
                ("f", "filter"),
                ("s", "sort"),
                ("n", "next page"),
                ("N", "previous page"),
                ("e", "export"),
                ("Esc", "back"),
            ]),
            (Focus::Main, Screen::Twins) => k.extend([("Enter", "select"), ("Esc", "back")]),
            (Focus::Main, Screen::Query) if self.form.active && self.form.open => {
                return self.form_keys();
            }
            (Focus::Main, Screen::Query) => k.extend(self.query_keys()),
            (Focus::Main, Screen::Claims) => k.extend([("Enter", "run"), ("Esc", "back")]),
            (Focus::Main, Screen::Claim) => {
                k.extend([("Space", "row"), ("d", "diff"), ("Esc", "back")])
            }
            (Focus::Main, Screen::Diff) => k.extend(self.diff_keys()),
            (Focus::Main, Screen::Topology) => k.extend(self.topology_keys()),
            (Focus::Main, Screen::Search) => k.extend(self.search_keys()),
        }
        if self.newer.is_some() {
            k.push(("L", "load newest"));
        }
        k.extend([(":", "command"), ("?", "keys"), ("q", "quit")]);
        k
    }

    pub fn key(&mut self, k: KeyEvent) -> Vec<Job> {
        if k.kind != KeyEventKind::Press {
            return Vec::new();
        }
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            self.quit = true;
            return Vec::new();
        }
        if self.focus == Focus::Line {
            return self.line_key(k.code);
        }
        if self.screen == Screen::Query
            && self.focus == Focus::Main
            && self.form.active
            && self.form.open
            && !self.keys_open
            && let Some(jobs) = self.form_key(k.code)
        {
            return jobs;
        }
        if self.keys_open {
            match k.code {
                KeyCode::Esc | KeyCode::Char('?') => self.keys_open = false,
                c => self.keys_top = step(self.keys_top, crate::view::KEY_LIST.len(), c, 10),
            }
            return Vec::new();
        }
        match k.code {
            KeyCode::Char('?') => {
                self.keys_open = true;
                self.keys_top = 0;
                return Vec::new();
            }
            KeyCode::Char('q') => {
                self.quit = true;
                return Vec::new();
            }
            KeyCode::Char(':') => {
                self.edit(LineKind::Command, "");
                return Vec::new();
            }
            KeyCode::Char(c @ '1'..='5') => {
                let i = usize::from(c as u8 - b'1');
                return self.select_tab(crate::frame::TABS[i].0);
            }
            KeyCode::Char('T') => {
                self.screen = Screen::Tables;
                self.panel = None;
                self.focus = Focus::Main;
                return Vec::new();
            }
            KeyCode::Char('w') => {
                self.screen = Screen::Twins;
                self.panel = None;
                self.focus = Focus::Main;
                return Vec::new();
            }
            KeyCode::Char('L') if self.newer.is_some() => {
                self.keep_rows();
                self.pinned = self.newer.take();
                self.note = None;
                return self.reload();
            }
            _ => {}
        }
        match (self.focus, self.screen) {
            (_, Screen::Query) => self.query_key(k.code),
            (_, Screen::Topology) => self.topology_key(k.code),
            (Focus::Panel, _) => self.panel_key(k.code),
            (_, Screen::Tables) => self.list_key(k.code),
            (_, Screen::Table) => self.table_key(k.code),
            (_, Screen::Twins) => self.twins_key(k.code),
            (_, Screen::Claims) => self.claims_key(k.code),
            (_, Screen::Claim) => self.claim_key(k.code),
            (_, Screen::Diff) => self.diff_key(k.code),
            (_, Screen::Search) => self.search_key(k.code),
        }
    }

    pub(crate) fn edit(&mut self, kind: LineKind, text: &str) {
        self.line = Some((kind, LineEdit::new(text)));
        self.focus = Focus::Line;
        self.error = None;
        self.note = None;
        self.completions.clear();
        self.history.reset();
    }

    fn end_edit(&mut self) {
        self.line = None;
        self.completions.clear();
        self.history.reset();
        self.focus = if self.panel.is_some() {
            Focus::Panel
        } else {
            Focus::Main
        };
    }

    fn line_key(&mut self, code: KeyCode) -> Vec<Job> {
        let Some((kind, edit)) = &mut self.line else {
            self.focus = Focus::Main;
            return Vec::new();
        };
        let kind = *kind;
        match code {
            KeyCode::Esc => {
                if kind == LineKind::Filter {
                    self.list_filter.clear();
                }
                self.end_edit();
                Vec::new()
            }
            KeyCode::Enter => {
                let text = edit.text.clone();
                self.end_edit();
                match kind {
                    LineKind::Filter => Vec::new(),
                    LineKind::Device => self.topology_device(&text),
                    LineKind::Command => {
                        self.history.push(&text);
                        self.command(&text)
                    }
                }
            }
            KeyCode::Up | KeyCode::Down if kind == LineKind::Command => {
                let text = if code == KeyCode::Up {
                    self.history.up(&edit.text)
                } else {
                    self.history.down()
                };
                if let Some(t) = text {
                    *edit = LineEdit::new(&t);
                }
                self.completions.clear();
                Vec::new()
            }
            KeyCode::Tab if kind == LineKind::Command => {
                let names = Names {
                    catalog: self.catalog.as_ref(),
                    claims: &self.claims,
                    current: self.view.as_ref().map(|v| v.table.as_str()),
                    layers: &self.layers,
                };
                let c = line::complete(&edit.text, edit.cursor, &names);
                edit.text = c.text;
                edit.cursor = c.cursor;
                self.completions = c.candidates;
                Vec::new()
            }
            c => {
                self.completions.clear();
                edit.key(c);
                if kind == LineKind::Filter {
                    self.list_filter = edit.text.clone();
                    self.list_selected = 0;
                    self.list_top = 0;
                }
                Vec::new()
            }
        }
    }

    /// Runs a command of the command line.
    pub fn command(&mut self, text: &str) -> Vec<Job> {
        let Some(catalog) = &self.catalog else {
            self.error = Some("the table catalog is not loaded".into());
            return Vec::new();
        };
        let current = self.view.as_ref().map(|v| v.table.clone());
        let cmd = match command::parse(text, catalog, current.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                self.error = Some(e);
                return Vec::new();
            }
        };
        match cmd {
            Command::Quit => {
                self.quit = true;
                Vec::new()
            }
            Command::Tables => {
                self.screen = Screen::Tables;
                self.panel = None;
                self.focus = Focus::Main;
                Vec::new()
            }
            Command::Twins => {
                self.screen = Screen::Twins;
                self.panel = None;
                self.focus = Focus::Main;
                Vec::new()
            }
            Command::Twin(id) => self.choose_twin(&id),
            Command::View { table, form, sel } => {
                self.open_table(TableView::new(&table, form, sel))
            }
            Command::Export {
                table,
                sel,
                format,
                to,
            } => self.export(&table, &sel, format, PathBuf::from(to)),
            Command::Query { set, body, flags } => self.run_query(set, body, flags),
            Command::Claims => {
                if self.screen != Screen::Claims {
                    self.claims_back = self.screen;
                }
                self.screen = Screen::Claims;
                self.panel = None;
                self.focus = Focus::Main;
                Vec::new()
            }
            Command::Claim {
                claim,
                diff: false,
                params,
                query,
            } => self.claim_command(claim, params, query),
            Command::Claim {
                claim,
                diff: true,
                params,
                ..
            } => self.open_diff(crate::diff::DiffOf::Claim { claim, params }),
            Command::Diff => self.diff_command(),
            Command::TableDiff { table, sel } => {
                self.open_diff(crate::diff::DiffOf::Table { table, sel })
            }
            Command::Down(l) => {
                if self.layers.contains(&l) {
                    self.error = Some(format!("{l} is down"));
                    return Vec::new();
                }
                self.layers.push(l);
                self.layers_changed()
            }
            Command::Up(l) => {
                let Some(i) = self.layers.iter().position(|x| *x == l) else {
                    self.error = Some(format!("{l} is not down"));
                    return Vec::new();
                };
                self.layers.remove(i);
                self.layers_changed()
            }
            Command::Topology(scope) => self.topology_command(scope),
            Command::Search(q) => self.search_command(q),
        }
    }

    fn export(&mut self, table: &str, sel: &Sel, format: Format, to: PathBuf) -> Vec<Job> {
        let Some(twin) = self.pinned.clone() else {
            return Vec::new();
        };
        let mut query = sel.filter_query();
        query.push(("format".into(), format.name().into()));
        if let Some(c) = &sel.columns {
            query.push(("columns".into(), c.join(",")));
        }
        if let Some(s) = &sel.sort {
            query.push(("sort".into(), s.join(",")));
        }
        query.extend(self.down());
        self.next_id += 1;
        self.pending
            .insert(self.next_id, Want::Export { to: to.clone() });
        vec![Job::Download {
            id: self.next_id,
            path: format!("/v1/twins/{twin}/tables/{table}/export"),
            query,
            to,
        }]
    }

    fn choose_twin(&mut self, id: &str) -> Vec<Job> {
        let pin = self.twins.as_ref().and_then(|l| {
            l.selectable(id)
                .then(|| l.pin(id).unwrap_or_else(|| id.to_string()))
        });
        let Some(pin) = pin else {
            self.error = Some(format!("the instance has no twin {id}"));
            return Vec::new();
        };
        self.chosen = Some(id.to_string());
        self.pinned = Some(pin);
        self.newer = None;
        self.moves.clear();
        self.view = None;
        self.claim_results.clear();
        self.panel = None;
        self.focus = Focus::Main;
        self.screen = Screen::Tables;
        self.mark_other_views_stale();
        Vec::new()
    }

    fn list_key(&mut self, code: KeyCode) -> Vec<Job> {
        let n = self.listed().len();
        match code {
            KeyCode::Char('f') => {
                let f = self.list_filter.clone();
                self.edit(LineKind::Filter, &f);
            }
            KeyCode::Char('/') => self.edit(LineKind::Command, "search "),
            KeyCode::Esc => {
                self.list_filter.clear();
            }
            KeyCode::Enter => {
                let name = self
                    .listed()
                    .get(self.list_selected)
                    .map(|t| t.name.clone());
                if let Some(name) = name {
                    return self.open_table(TableView::new(&name, Form::Show, Sel::default()));
                }
            }
            c => self.list_selected = step(self.list_selected, n, c, 10),
        }
        Vec::new()
    }

    fn twins_key(&mut self, code: KeyCode) -> Vec<Job> {
        let ids: Vec<String> = self
            .twins
            .as_ref()
            .map(|l| l.twins.iter().map(|t| t.id.clone()).collect())
            .unwrap_or_default();
        match code {
            KeyCode::Esc => self.screen = Screen::Tables,
            KeyCode::Enter => {
                if let Some(id) = ids.get(self.twin_selected) {
                    let id = id.clone();
                    return self.choose_twin(&id);
                }
            }
            c => self.twin_selected = step(self.twin_selected, ids.len(), c, 10),
        }
        Vec::new()
    }

    fn table_key(&mut self, code: KeyCode) -> Vec<Job> {
        let names: Vec<String> = self
            .entry()
            .map(|t| t.columns.iter().map(|c| c.name.clone()).collect())
            .unwrap_or_default();
        let Some(v) = &mut self.view else {
            return Vec::new();
        };
        let rows = v.grid.as_ref().map_or(0, |g| g.rows.len());
        match code {
            KeyCode::Esc => {
                self.back();
                Vec::new()
            }
            KeyCode::Left | KeyCode::Right => {
                if let Some(g) = &v.grid {
                    let cols = shown_columns(g);
                    let at = cols.iter().position(|&i| i == v.col).unwrap_or(0);
                    let at = if code == KeyCode::Left {
                        at.saturating_sub(1)
                    } else {
                        (at + 1).min(cols.len().saturating_sub(1))
                    };
                    if let Some(&i) = cols.get(at) {
                        v.col = i;
                    }
                }
                Vec::new()
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let column = v
                    .grid
                    .as_ref()
                    .and_then(|g| g.columns.get(v.col))
                    .filter(|c| names.contains(c))
                    .or(names.first())
                    .cloned();
                let forms = forms(&v.form, column);
                let at = forms.iter().position(|f| *f == v.form).unwrap_or(0);
                let next = if code == KeyCode::Tab {
                    (at + 1) % forms.len()
                } else {
                    (at + forms.len() - 1) % forms.len()
                };
                v.form = forms[next].clone();
                v.cursors.clear();
                v.starts.clear();
                v.row = 0;
                v.col = 0;
                v.top = 0;
                v.left = 0;
                v.grid = None;
                self.panel = None;
                self.request_page()
            }
            KeyCode::Enter => {
                let (row, col) = (v.row, v.col);
                let go = self.view.as_ref().and_then(|v| {
                    let g = v.grid.as_ref()?;
                    self.go_of(g, g.rows.get(row)?, col)
                });
                match go {
                    Some(go) => self.follow(go),
                    None => self.open_panel(),
                }
            }
            KeyCode::Char(' ') => self.open_panel(),
            KeyCode::Char('f') => {
                let text = v.form.text(&v.sel);
                self.edit(LineKind::Command, &format!("{text} "));
                Vec::new()
            }
            KeyCode::Char('e') => {
                let mut text = format!("export --as csv --to {}.csv", v.table);
                let flags = v.sel.flags();
                if !flags.is_empty() {
                    text = format!("{text} {flags}");
                }
                self.edit(LineKind::Command, &text);
                Vec::new()
            }
            KeyCode::Char('s') if v.form == Form::Show => {
                let Some(column) = v.grid.as_ref().and_then(|g| g.columns.get(v.col).cloned())
                else {
                    return Vec::new();
                };
                v.sel.sort = Some(vec![if v.sel.sort.as_deref()
                    == Some(std::slice::from_ref(&column))
                {
                    format!("-{column}")
                } else {
                    column
                }]);
                v.cursors.clear();
                v.starts.clear();
                v.row = 0;
                v.top = 0;
                self.request_page()
            }
            KeyCode::Char('n') => {
                let Some(next) = v.grid.as_ref().and_then(|g| g.next.clone()) else {
                    return Vec::new();
                };
                let start = v.start() + rows;
                v.cursors.push(next);
                v.starts.push(start);
                v.row = 0;
                v.top = 0;
                self.request_page()
            }
            KeyCode::Char('N') if !v.cursors.is_empty() => {
                v.cursors.pop();
                v.starts.pop();
                v.row = 0;
                v.top = 0;
                self.request_page()
            }
            c => {
                v.row = step(v.row, rows, c, 10);
                Vec::new()
            }
        }
    }

    fn panel_key(&mut self, code: KeyCode) -> Vec<Job> {
        let Some(p) = &mut self.panel else {
            self.focus = Focus::Main;
            return Vec::new();
        };
        match code {
            KeyCode::Esc => {
                self.panel = None;
                self.slide = None;
                self.focus = Focus::Main;
                Vec::new()
            }
            KeyCode::Enter => {
                let go = p.items.get(p.selected).and_then(Item::go).cloned();
                match go {
                    Some(go) => self.follow(go),
                    None => Vec::new(),
                }
            }
            c => {
                p.selected = step(p.selected, p.items.len(), c, 10);
                Vec::new()
            }
        }
    }

    // The mouse.

    pub fn mouse(&mut self, m: MouseEvent) -> Vec<Job> {
        let inside = |r: Rect| {
            m.column >= r.x && m.column < r.x + r.width && m.row >= r.y && m.row < r.y + r.height
        };
        let (body, first, panel) = (self.hits.body, self.hits.body_first, self.hits.panel);
        if matches!(m.kind, MouseEventKind::Down(MouseButton::Left))
            && let Some(i) = self.hits.tabs.iter().position(|&r| inside(r))
        {
            return self.select_tab(crate::frame::TABS[i].0);
        }
        if self.screen == Screen::Query
            && self.form.open
            && matches!(m.kind, MouseEventKind::Down(MouseButton::Left))
            && let Some(item) = self
                .form
                .rows
                .iter()
                .find(|(_, r)| inside(*r))
                .map(|(i, _)| *i)
        {
            self.form.active = true;
            self.form.item = item;
            self.form.popup = None;
            self.focus = Focus::Main;
            return Vec::new();
        }
        let code = match m.kind {
            MouseEventKind::ScrollUp => Some(KeyCode::Up),
            MouseEventKind::ScrollDown => Some(KeyCode::Down),
            _ => None,
        };
        if self.screen == Screen::Query && self.focus == Focus::Main {
            return self.query_mouse(m);
        }
        if self.screen == Screen::Topology && self.focus == Focus::Main {
            return self.topology_mouse(m);
        }
        if let Some(code) = code {
            for _ in 0..3 {
                match self.focus {
                    Focus::Panel => {
                        self.panel_key(code);
                    }
                    Focus::Main => match self.screen {
                        Screen::Tables => {
                            self.list_key(code);
                        }
                        Screen::Table => {
                            self.table_key(code);
                        }
                        Screen::Twins => {
                            self.twins_key(code);
                        }
                        Screen::Claims => {
                            self.claims_key(code);
                        }
                        Screen::Claim => {
                            self.claim_key(code);
                        }
                        Screen::Diff => {
                            self.diff_key(code);
                        }
                        Screen::Search => {
                            self.search_key(code);
                        }
                        Screen::Query | Screen::Topology => {}
                    },
                    Focus::Line => {}
                }
            }
            return Vec::new();
        }
        if m.kind != MouseEventKind::Down(MouseButton::Left) || self.focus == Focus::Line {
            return Vec::new();
        }
        if self.panel.is_some() && inside(panel) {
            let at = usize::from(m.row - panel.y);
            if let (Some(&i), Some(p)) = (self.panel_rows.get(at), &mut self.panel) {
                p.selected = i;
                self.focus = Focus::Panel;
            }
            return Vec::new();
        }
        if inside(body) {
            let i = first + usize::from(m.row - body.y);
            self.focus = Focus::Main;
            match self.screen {
                Screen::Tables => {
                    if i < self.listed().len() {
                        self.list_selected = i;
                    }
                }
                Screen::Table => {
                    if let Some(v) = &mut self.view {
                        let n = v.grid.as_ref().map_or(0, |g| g.rows.len());
                        if i < n {
                            v.row = i;
                        }
                    }
                }
                Screen::Twins => {
                    let n = self.twins.as_ref().map_or(0, |l| l.twins.len());
                    if i < n {
                        self.twin_selected = i;
                    }
                }
                Screen::Claims => {
                    if i < self.claim_defs.len() {
                        self.claims_selected = i;
                    }
                }
                Screen::Claim => {
                    if let Some(c) = &mut self.claim {
                        let n = c.out.as_ref().map_or(0, |o| o.rows().count());
                        if i < n {
                            c.row = i;
                        }
                    }
                }
                Screen::Diff => {
                    if let Some(d) = &mut self.diff {
                        let n = d.lines.as_ref().map_or(0, Vec::len);
                        if i < n {
                            d.row = i;
                        }
                    }
                }
                Screen::Search => self.search_click(i),
                Screen::Query | Screen::Topology => {}
            }
        }
        Vec::new()
    }
}

/// The forms of the tabs: `show`, `summarize`, `unique` and `top`, with
/// `unique` and `top` on the column `column`, and the form `current` when
/// it is `lpm` or `describe`.
pub fn forms(current: &Form, column: Option<String>) -> Vec<Form> {
    let tab = |f: &Form| std::mem::discriminant(f);
    let column = column.unwrap_or_default();
    let mut out = vec![
        Form::Show,
        Form::Summarize,
        Form::Unique {
            columns: vec![column.clone()],
        },
        Form::Top {
            column,
            count: None,
            ascending: false,
        },
    ];
    match out.iter().position(|f| tab(f) == tab(current)) {
        Some(i) => out[i] = current.clone(),
        None => out.push(current.clone()),
    }
    out
}

/// The index after a move key in a list of `n` items.
pub(crate) fn step(at: usize, n: usize, code: KeyCode, page: usize) -> usize {
    let last = n.saturating_sub(1);
    match code {
        KeyCode::Up => at.saturating_sub(1),
        KeyCode::Down => (at + 1).min(last),
        KeyCode::PageUp => at.saturating_sub(page),
        KeyCode::PageDown => (at + page).min(last),
        KeyCode::Home => 0,
        KeyCode::End => last,
        _ => at.min(last),
    }
}

/// The indices of the columns that the table view and the row panel show:
/// omit reason columns and collection details on twins without a store.
pub fn shown_columns(g: &Grid) -> Vec<usize> {
    shown_rows(&g.columns, &g.rows)
}

pub(crate) fn shown_rows(columns: &[String], rows: &[Vec<Value>]) -> Vec<usize> {
    let mut shown = shown_of(columns);
    if let Some(status) = columns.iter().position(|name| name == "collection_state")
        && columns.iter().any(|name| name == "store_device")
        && !rows.is_empty()
        && rows
            .iter()
            .all(|row| row.get(status).is_none_or(Value::is_null))
    {
        shown.retain(|&i| {
            !matches!(
                columns[i].as_str(),
                "collection_state" | "config_collected_at" | "failed_sections" | "acl_validation"
            )
        });
    }
    shown
}

/// The indices of the columns other than a column `<name>_reason` of a
/// column `<name>` of `columns`.
pub fn shown_of(columns: &[String]) -> Vec<usize> {
    columns
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            !c.strip_suffix("_reason")
                .is_some_and(|n| columns.iter().any(|x| x == n))
        })
        .map(|(i, _)| i)
        .collect()
}

/// The twin identifier of an answer on a scenario: an answer whose twin has
/// layers.
fn scenario_id(v: &Value) -> Option<String> {
    let twin = v.get("twin")?;
    if twin.get("layers")?.as_array()?.is_empty() {
        return None;
    }
    twin.get("id")?.as_str().map(str::to_string)
}

/// The value of a column of a row.
pub fn cell<'a>(g: &Grid, row: &'a [Value], name: &str) -> Option<&'a Value> {
    let i = g.columns.iter().position(|c| c == name)?;
    row.get(i)
}

/// The value of the column `<name>_reason` of a row, when the value of
/// `name` is null.
pub fn reason_of(g: &Grid, row: &[Value], name: &str) -> Option<Value> {
    if !cell(g, row, name)?.is_null() {
        return None;
    }
    cell(g, row, &format!("{name}_reason"))
        .filter(|r| !r.is_null())
        .cloned()
}

/// The span texts `<file>:<first>-<last>` of a value of a column of the
/// semantic type `source_span`.
fn span_texts(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// The file and the line range of a span text, or `None` for a row span.
pub fn span_range(span: &str) -> Option<(String, String)> {
    let (file, lines) = span.rsplit_once(':')?;
    if file.ends_with("#row") || !lines.contains('-') {
        return None;
    }
    Some((file.to_string(), lines.to_string()))
}
