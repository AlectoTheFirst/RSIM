//! The query view: a path query or a set query with the path list or the
//! part table, the hop list of the selected path with its reply, the step
//! panel and the packet replay on the hop list and on the map.

mod reference;

use std::collections::BTreeSet;
use std::time::Duration;

use ratatui::crossterm::event::{KeyCode, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use rsim_contract::json::{PathAnswerOut, PathBriefOut, SetAnswerOut, SetBriefOut, StepOut};
use rsim_contract::topology::TopologyOut;
use serde_json::{Map, Value};
use tachyonfx::{EffectTimer, Interpolation};

use crate::answer::{Answer, Entry, ForwardingGroup, Hop, Path, PathRef, ResultPart, step_entries};
use crate::app::{App, Focus, Job, SLIDE_MS, Screen, Want, step};
use crate::client::ApiError;

/// The time of one step of the packet replay.
pub const REPLAY_STEP: Duration = Duration::from_millis(300);

/// The request of a query view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// `POST .../queries`
    Post,
    /// The brief form `steps`.
    Steps,
    /// The full form.
    Full,
    /// The full form with the drawing from the same execution.
    WithDrawing,
    /// The step resource of a row of the hop list.
    Step { row: usize },
}

/// The region of the query view with the keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Region {
    Paths,
    Hops,
    Step,
}

/// A row of the hop list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HopRow {
    /// A step of the forward path, by its index in the hops of the path.
    Forward(usize),
    /// The head of the reply.
    Head(String),
    /// The reason why the reply did not run.
    Note(String),
    /// A step of the reply path.
    Reply(usize),
}

/// The step panel of a row of the hop list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepPanel {
    request: u64,
    twin: String,
    qid: String,
    resource: (usize, usize, Option<usize>),
    /// The row of the hop list.
    pub row: usize,
    pub title: String,
    /// The entries, or `None` while the step resource loads.
    pub entries: Option<Vec<Entry>>,
    pub error: Option<String>,
    /// The first line on the screen.
    pub top: usize,
}

/// The packet replay: the place of the mark in the steps of the replay and
/// the time since the mark came there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    pub at: usize,
    pub playing: bool,
    pub elapsed: Duration,
}

/// The screen regions of the last frame of the query view, for the mouse.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryHits {
    pub paths: Rect,
    pub paths_first: usize,
    pub result_lines: usize,
    pub hops: Rect,
    pub hops_first: usize,
}

/// The state of the query view.
#[derive(Clone, Debug)]
pub struct QueryView {
    requested_twin: String,
    pub(crate) served_twin: Option<String>,
    pub(crate) drawing: Option<TopologyOut>,
    pub(crate) inline_pending: bool,
    pub set: bool,
    /// The flags of the command.
    pub flags: String,
    /// The body of `POST .../queries`.
    pub body: Map<String, Value>,
    pub qid: Option<String>,
    pub answer: Option<Answer>,
    /// The selected row of the path list or the part table.
    pub selected: usize,
    pub list_top: usize,
    /// The selected row of the hop list.
    pub hop: usize,
    pub hop_top: usize,
    pub region: Region,
    pub step: Option<StepPanel>,
    pub replay: Option<Replay>,
    pub hits: QueryHits,
    /// True while the topology view draws the paths of the query.
    pub map: bool,
    /// The verdict that the path list shows, or all verdicts.
    pub outcome: Option<String>,
    /// The open forwarding group, with selection relative to its raw paths.
    pub group: Option<usize>,
    before_filter: usize,
}

impl QueryView {
    pub fn new(set: bool, body: Map<String, Value>, flags: String) -> QueryView {
        QueryView {
            requested_twin: String::new(),
            served_twin: None,
            drawing: None,
            inline_pending: true,
            set,
            flags,
            body,
            qid: None,
            answer: None,
            selected: 0,
            list_top: 0,
            hop: 0,
            hop_top: 0,
            region: Region::Paths,
            step: None,
            replay: None,
            hits: QueryHits::default(),
            map: false,
            outcome: None,
            group: None,
            before_filter: 0,
        }
    }

    pub(crate) fn current(&self, id: u64, stage: Stage, twin: Option<&str>) -> bool {
        // A concurrent claim can resolve the same cold alias first. Its
        // new pin still has to match the returned query reference.
        if twin != Some(self.requested_twin.as_str())
            && !(stage == Stage::Post
                && self.requested_twin == "store"
                && twin
                    .and_then(rsim_contract::twin::snapshot_second)
                    .is_some())
        {
            return false;
        }
        match stage {
            Stage::Step { row } => self.step.as_ref().is_some_and(|p| {
                id == p.request
                    && p.row == row
                    && self.qid.as_ref() == Some(&p.qid)
                    && self.step_ref(row) == Some(p.resource)
                    && self.served_twin.as_ref() == Some(&p.twin)
            }),
            _ => true,
        }
    }

    /// The command of the view.
    pub fn command(&self) -> String {
        let verb = if self.set { "set" } else { "path" };
        if self.flags.is_empty() {
            verb.to_string()
        } else {
            format!("{verb} {}", self.flags)
        }
    }

    pub fn group_rows(&self) -> &[ForwardingGroup] {
        if self.outcome.is_some() || self.group.is_some() {
            return &[];
        }
        self.answer.as_ref().map_or(&[], |a| a.groups.as_slice())
    }

    pub fn selected_group(&self) -> Option<&ForwardingGroup> {
        self.group_rows().get(self.selected)
    }

    fn set_group(&mut self, group: Option<usize>) {
        self.selected = self.group.unwrap_or(0);
        self.group = group;
        self.list_top = 0;
        self.hop = 0;
        self.hop_top = 0;
        self.step = None;
        self.replay = None;
    }

    pub fn path_rows(&self) -> Vec<PathRef> {
        let Some(a) = &self.answer else {
            return Vec::new();
        };
        if self.outcome.is_some() || !self.group_rows().is_empty() {
            return Vec::new();
        }
        let mut rows = a.path_rows();
        if let Some(g) = self.group.and_then(|i| a.groups.get(i)) {
            rows.retain(|at| g.branches.binary_search(&a.paths[at.forward].index).is_ok());
        }
        rows
    }

    /// The outcome filter selects original domains, including those with no listed path.
    pub fn result_rows(&self) -> Vec<&ResultPart> {
        self.answer
            .iter()
            .flat_map(|a| &a.results)
            .filter(|p| match &self.outcome {
                None => self.group.is_none() && p.separate,
                Some(kind) => p.kind == *kind,
            })
            .collect()
    }

    pub fn selected_result(&self) -> Option<&ResultPart> {
        let paths = self.group_rows().len() + self.path_rows().len();
        let i = self.selected.checked_sub(paths)?;
        self.result_rows().get(i).copied()
    }

    pub(crate) fn row_count(&self) -> usize {
        self.group_rows().len() + self.path_rows().len() + self.result_rows().len()
    }

    /// Counts summary parts within one direction.
    pub fn outcomes(&self) -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = Vec::new();
        for p in self.answer.iter().flat_map(|a| &a.results) {
            if p.reply_of.is_some() {
                continue;
            }
            match out.iter_mut().find(|(v, _)| *v == p.kind) {
                Some((_, n)) => *n += 1,
                None => out.push((p.kind.clone(), 1)),
            }
        }
        out
    }

    fn filters(&self) -> Vec<String> {
        let mut kinds = Vec::new();
        for p in self.answer.iter().flat_map(|a| &a.results) {
            if !kinds.contains(&p.kind) {
                kinds.push(p.kind.clone());
            }
        }
        kinds
    }

    /// The selected row of the path list.
    pub fn selected_path(&self) -> Option<PathRef> {
        self.path_rows().get(self.selected).copied()
    }

    /// The rows of the hop list of the selected path: the steps of the
    /// forward path, then the head of its reply and the steps of the reply
    /// path of the selected row, the first one for a forward row.
    pub fn hop_rows(&self) -> Vec<HopRow> {
        let (Some(a), Some(at)) = (&self.answer, self.selected_path()) else {
            return Vec::new();
        };
        let Some(fwd) = a.paths.get(at.forward) else {
            return Vec::new();
        };
        let mut out: Vec<HopRow> = (0..fwd.hops.len()).map(HopRow::Forward).collect();
        let Some(r) = a.reply_of(at.forward) else {
            return out;
        };
        if !r.ran {
            out.push(HopRow::Head("Reply".into()));
            out.push(HopRow::Note(
                r.not_run.clone().unwrap_or_else(|| "not run".into()),
            ));
            return out;
        }
        let j = at.reply.unwrap_or(0);
        if let Some(p) = r.paths.get(j) {
            let number = Answer::number(PathRef {
                forward: at.forward,
                reply: Some(j),
            });
            out.push(HopRow::Head(format!("Reply {number}")));
            out.extend((0..p.hops.len()).map(HopRow::Reply));
        }
        out
    }

    /// The forward path and the reply path of the selected row.
    fn legs(&self) -> Option<(&Path, Option<&Path>)> {
        let a = self.answer.as_ref()?;
        let at = self.selected_path()?;
        let fwd = a.paths.get(at.forward)?;
        let reply = a
            .reply_of(at.forward)
            .and_then(|r| r.paths.get(at.reply.unwrap_or(0)));
        Some((fwd, reply))
    }

    /// The verdict of the forward path or of the reply path of the
    /// selected row.
    pub fn leg_verdict(&self, reply: bool) -> String {
        self.legs()
            .and_then(|(f, r)| if reply { r } else { Some(f) })
            .map(|p| p.verdict.clone())
            .unwrap_or_default()
    }

    /// The hop of a row of the hop list, with true for a step of the reply.
    pub fn hop_at(&self, row: usize) -> Option<(&Hop, bool)> {
        let (fwd, reply) = self.legs()?;
        match self.hop_rows().get(row)? {
            HopRow::Forward(i) => Some((fwd.hops.get(*i)?, false)),
            HopRow::Reply(i) => Some((reply?.hops.get(*i)?, true)),
            _ => None,
        }
    }

    /// The path of the step resource of a row: the branch, the step and
    /// the forward branch of a reply.
    fn step_ref(&self, row: usize) -> Option<(usize, usize, Option<usize>)> {
        let (fwd, reply) = self.legs()?;
        match self.hop_rows().get(row)? {
            HopRow::Forward(i) => Some((fwd.index, fwd.hops.get(*i)?.index, None)),
            HopRow::Reply(i) => {
                let r = reply?;
                Some((r.index, r.hops.get(*i)?.index, Some(fwd.index)))
            }
            _ => None,
        }
    }

    /// The rows of the hop list that the replay goes through: the forward
    /// path, then the reply.
    pub fn replay_rows(&self) -> Vec<usize> {
        self.hop_rows()
            .iter()
            .enumerate()
            .filter(|(_, r)| matches!(r, HopRow::Forward(_) | HopRow::Reply(_)))
            .map(|(i, _)| i)
            .collect()
    }

    /// The row of the hop list with the mark of the replay.
    pub fn replay_row(&self) -> Option<usize> {
        let r = self.replay.as_ref()?;
        self.replay_rows().get(r.at).copied()
    }

    /// True if the mark of the replay is on a path of the path list: on
    /// each forward path with the step of the mark, and on each path of
    /// the reply of the selected forward path with the step of the mark.
    pub fn replay_on(&self, at: PathRef) -> bool {
        let (Some(a), Some(sel), Some(row)) =
            (&self.answer, self.selected_path(), self.replay_row())
        else {
            return false;
        };
        match (self.hop_rows().get(row), at.reply) {
            (Some(HopRow::Forward(i)), None) => {
                (self.group.is_none() || at.forward == sel.forward)
                    && a.paths.get(at.forward).is_some_and(|p| p.hops.len() > *i)
            }
            (Some(HopRow::Reply(i)), Some(j)) => {
                at.forward == sel.forward
                    && a.reply_of(at.forward)
                        .and_then(|r| r.paths.get(j))
                        .is_some_and(|p| p.hops.len() > *i)
            }
            _ => false,
        }
    }

    /// The devices with the mark of the replay: the device of the step of
    /// the mark on each forward path with that step, or on each path of
    /// the reply of the selected forward path with that step.
    pub fn replay_devices(&self) -> BTreeSet<String> {
        let (Some(a), Some(sel), Some(row)) =
            (&self.answer, self.selected_path(), self.replay_row())
        else {
            return BTreeSet::new();
        };
        let at = |paths: &[Path], i: usize| -> BTreeSet<String> {
            paths
                .iter()
                .filter_map(|p| p.hops.get(i)?.device.clone())
                .collect()
        };
        match self.hop_rows().get(row) {
            Some(HopRow::Forward(i)) if self.group.is_some() => {
                at(&a.paths[sel.forward..=sel.forward], *i)
            }
            Some(HopRow::Forward(i)) => at(&a.paths, *i),
            Some(HopRow::Reply(i)) => a
                .reply_of(sel.forward)
                .map(|r| at(&r.paths, *i))
                .unwrap_or_default(),
            _ => BTreeSet::new(),
        }
    }

    /// Takes a new answer and keeps the selection in its rows.
    fn take(&mut self, a: Answer) {
        let keep = self.answer.as_ref().map(|old| old.paths.len()) == Some(a.paths.len());
        if self.group.is_some_and(|i| i >= a.groups.len()) {
            self.group = None;
        }
        self.answer = Some(a);
        let n = self.row_count();
        self.selected = self.selected.min(n.saturating_sub(1));
        if !keep {
            self.replay = None;
        }
        let rows = self.hop_rows();
        self.hop = self.hop.min(rows.len().saturating_sub(1));
        if self
            .step
            .as_ref()
            .is_some_and(|p| self.step_ref(p.row) != Some(p.resource))
        {
            self.step = None;
            if self.region == Region::Step {
                self.region = Region::Hops;
            }
        }
        if let Some(r) = &mut self.replay {
            r.at = r.at.min(rows.len().saturating_sub(1));
        }
    }

    /// Moves the selection of the hop list by a key, over the rows of the
    /// steps.
    fn move_hop(&mut self, code: KeyCode) {
        if self.selected_result().is_some() || self.selected_group().is_some() {
            self.hop = step(self.hop, self.hits.result_lines, code, 10);
            return;
        }
        let steps = self.replay_rows();
        if steps.is_empty() {
            return;
        }
        let at = steps.iter().position(|&r| r >= self.hop).unwrap_or(0);
        self.hop = steps[step(at, steps.len(), code, 10)];
    }
}

impl App {
    /// Runs a path query or a set query: the `POST` of the query.
    pub(crate) fn run_query(
        &mut self,
        set: bool,
        body: Map<String, Value>,
        flags: String,
    ) -> Vec<Job> {
        let Some(twin) = self.pinned.clone() else {
            self.error = Some("no twin is selected".into());
            return Vec::new();
        };
        if self.screen != Screen::Query {
            self.query_back = self.screen;
        }
        self.query_gen += 1;
        if let Some(view) = &mut self.topology
            && view.source == crate::topology::Source::Query
        {
            self.topo_gen += 1;
            view.layout = None;
            view.card = None;
            view.issues.clear();
        }
        self.form.fill(set, &body);
        self.form.open = false;
        self.form.active = false;
        self.form.popup = None;
        self.form.pending = None;
        self.recent.retain(|r| r.set != set || r.flags != flags);
        self.recent.insert(
            0,
            crate::form::Recent {
                set,
                body: body.clone(),
                flags: flags.clone(),
                generation: self.query_gen,
                outcome: None,
            },
        );
        self.recent.truncate(crate::form::RECENT);
        self.form.recent_at = 0;
        let mut view = QueryView::new(set, body.clone(), flags);
        view.requested_twin.clone_from(&twin);
        self.query = Some(view);
        self.clear_stale(Screen::Query);
        self.screen = Screen::Query;
        self.panel = None;
        self.focus = Focus::Main;
        self.slide = None;
        self.error = None;
        let generation = self.query_gen;
        let down = self.down();
        vec![self.post(
            Want::Query {
                generation,
                stage: Stage::Post,
            },
            format!("/v1/twins/{twin}/queries"),
            down,
            Value::Object(body),
        )]
    }

    /// Runs the query of the view again, on the pinned twin. The map of the
    /// query stays open.
    pub(crate) fn rerun_query(&mut self) -> Vec<Job> {
        let Some(q) = self.query.take() else {
            return Vec::new();
        };
        let map = q.map && self.screen == Screen::Topology;
        let back = self.query_back;
        let jobs = self.run_query(q.set, q.body, q.flags);
        self.query_back = back;
        if map {
            if let Some(v) = &mut self.query {
                v.map = true;
            }
            self.screen = Screen::Topology;
        }
        jobs
    }

    /// The answer of a request of the query view.
    pub(crate) fn query_done(&mut self, generation: u64, stage: Stage, value: Value) -> Vec<Job> {
        if generation != self.query_gen {
            return Vec::new();
        }
        let Some(twin) = self.pinned.clone() else {
            return Vec::new();
        };
        let down = self.down();
        let form = |f: &str| {
            let mut q = vec![("form".to_string(), f.to_string())];
            q.extend(down.iter().cloned());
            q
        };
        let Some(q) = &mut self.query else {
            return Vec::new();
        };
        if matches!(stage, Stage::Steps | Stage::WithDrawing | Stage::Full) {
            let served = value["twin"]["id"].as_str();
            if q.served_twin.is_some() && q.served_twin.as_deref() != served {
                self.error = Some("The query answer belongs to another twin.".into());
                return Vec::new();
            }
            q.served_twin = served.map(String::from);
        }
        let unreadable = |e: serde_json::Error| format!("the answer is not readable: {e}");
        match stage {
            Stage::Post => {
                let Some(qid) = q.qid.as_deref() else {
                    return Vec::new();
                };
                let map = q.map;
                let path = format!("/v1/twins/{twin}/queries/{qid}");
                let mut jobs = vec![self.json(
                    Want::Query {
                        generation,
                        stage: Stage::Steps,
                    },
                    path,
                    form("steps"),
                )];
                if map {
                    jobs.extend(self.map_jobs());
                }
                jobs
            }
            Stage::Steps => {
                let a = if q.set {
                    serde_json::from_value::<SetBriefOut>(value)
                        .map(|o| Answer::from_brief(&o.answer))
                } else {
                    serde_json::from_value::<PathBriefOut>(value)
                        .map(|o| Answer::from_brief(&o.answer))
                };
                match a {
                    Ok(a) => {
                        if let Some(r) = self.recent.iter_mut().find(|r| r.generation == generation)
                        {
                            r.outcome = Some(a.recent_outcome());
                        }
                        q.take(a)
                    }
                    Err(e) => {
                        self.error = Some(unreadable(e));
                        return Vec::new();
                    }
                }
                let Some(qid) = q.qid.clone() else {
                    return Vec::new();
                };
                let mut params = form("full");
                params.push(("drawing".into(), "true".into()));
                vec![self.json(
                    Want::Query {
                        generation,
                        stage: Stage::WithDrawing,
                    },
                    format!("/v1/twins/{twin}/queries/{qid}"),
                    params,
                )]
            }
            Stage::WithDrawing | Stage::Full => {
                let mut value = value;
                let drawing = value.as_object_mut().and_then(|o| o.remove("drawing"));
                let a = if q.set {
                    serde_json::from_value::<SetAnswerOut>(value)
                        .map(|o| Answer::from_full(&o.answer))
                } else {
                    serde_json::from_value::<PathAnswerOut>(value)
                        .map(|o| Answer::from_full(&o.answer))
                };
                match a {
                    Ok(a) => {
                        if let Some(r) = self.recent.iter_mut().find(|r| r.generation == generation)
                        {
                            r.outcome = Some(a.recent_outcome());
                        }
                        q.take(a);
                    }
                    Err(e) => self.error = Some(unreadable(e)),
                }
                if stage == Stage::WithDrawing {
                    q.inline_pending = false;
                    if let Some(value) = drawing {
                        match serde_json::from_value::<TopologyOut>(value) {
                            Ok(out) if q.served_twin.as_ref() == Some(&out.twin.id) => {
                                q.drawing = Some(out)
                            }
                            Ok(_) => {
                                self.error = Some("The drawing belongs to another twin.".into())
                            }
                            Err(e) => self.error = Some(unreadable(e)),
                        }
                    }
                }
                if stage == Stage::WithDrawing || q.drawing.is_some() {
                    self.query_map_ready()
                } else {
                    Vec::new()
                }
            }
            Stage::Step { row } => {
                if let Some(p) = q.step.as_mut().filter(|p| p.row == row) {
                    match serde_json::from_value::<StepOut>(value) {
                        Ok(o)
                            if o.twin.id == p.twin
                                && (o.branch, o.step, o.reply_of) == p.resource =>
                        {
                            p.entries = Some(step_entries(&o));
                        }
                        Ok(_) => p.error = Some("The explanation belongs to another step.".into()),
                        Err(e) => p.error = Some(unreadable(e)),
                    }
                }
                Vec::new()
            }
        }
    }

    /// The error of a request of the query view. Gives the jobs that follow,
    /// or `None` for an error that `App::failed` shows.
    pub(crate) fn query_failed(
        &mut self,
        generation: u64,
        stage: Stage,
        e: &ApiError,
    ) -> Option<Vec<Job>> {
        if generation != self.query_gen {
            return Some(Vec::new());
        }
        if stage == Stage::WithDrawing
            && matches!(
                e,
                ApiError::TooLarge { .. }
                    | ApiError::Problem {
                        status: 403 | 413 | 422,
                        ..
                    }
            )
        {
            // The token may lack topology access, the server may predate
            // inline drawings, or the combined response may be too large.
            let twin = self.pinned.clone()?;
            let q = self.query.as_mut()?;
            q.inline_pending = false;
            let qid = q.qid.as_deref()?;
            let path = format!("/v1/twins/{twin}/queries/{qid}");
            let mut params = vec![("form".into(), "full".into())];
            params.extend(self.down());
            let mut jobs = vec![self.json(
                Want::Query {
                    generation,
                    stage: Stage::Full,
                },
                path,
                params,
            )];
            jobs.extend(self.query_map_ready());
            return Some(jobs);
        }
        if stage == Stage::Full
            && matches!(
                e,
                ApiError::TooLarge { .. } | ApiError::Problem { status: 413, .. }
            )
        {
            self.error = Some(e.to_string());
            return Some(
                if self.query.as_ref().is_some_and(|q| q.drawing.is_some()) {
                    self.query_map_ready()
                } else {
                    Vec::new()
                },
            );
        }
        if let (Stage::Step { row }, Some(q)) = (stage, &mut self.query)
            && !matches!(e, ApiError::Unauthorized { .. })
        {
            if let Some(p) = q.step.as_mut().filter(|p| p.row == row) {
                p.error = Some(e.to_string());
            }
            return Some(Vec::new());
        }
        None
    }

    /// Opens the step panel of the selected row of the hop list and
    /// requests its step resource with the source lines.
    fn open_step(&mut self) -> Vec<Job> {
        let (Some(twin), Some(q)) = (self.pinned.clone(), &mut self.query) else {
            return Vec::new();
        };
        let row = q.hop;
        let (Some((branch, s, reply_of)), Some(qid)) = (q.step_ref(row), q.qid.clone()) else {
            return Vec::new();
        };
        let title = q
            .hop_at(row)
            .map(|(h, _)| h.function.clone())
            .unwrap_or_default();
        let opening = q.step.is_none();
        let Some(served) = q.served_twin.clone() else {
            return Vec::new();
        };
        q.step = Some(StepPanel {
            request: self.next_id + 1,
            twin: served,
            qid: qid.clone(),
            resource: (branch, s, reply_of),
            row,
            title,
            entries: None,
            error: None,
            top: 0,
        });
        if opening {
            self.slide = self
                .motion
                .then(|| EffectTimer::from_ms(SLIDE_MS, Interpolation::QuadOut));
        }
        let mut query = vec![("source_lines".to_string(), "true".to_string())];
        if let Some(r) = reply_of {
            query.push(("reply_of".into(), r.to_string()));
        }
        query.extend(self.down());
        let generation = self.query_gen;
        vec![self.json(
            Want::Query {
                generation,
                stage: Stage::Step { row },
            },
            format!("/v1/twins/{twin}/queries/{qid}/branches/{branch}/steps/{s}"),
            query,
        )]
    }

    /// The keys of the query view.
    pub(crate) fn query_keys(&self) -> Vec<(&'static str, &'static str)> {
        let Some(q) = &self.query else {
            return Vec::new();
        };
        let replay = if q.replay.as_ref().is_some_and(|r| r.playing) {
            "pause"
        } else {
            "replay"
        };
        let mut more = vec![("e", "edit query"), ("r", "run again")];
        if q.outcomes().len() > 1 || !q.result_rows().is_empty() || !q.group_rows().is_empty() {
            more.push(("o", "outcome"));
        }
        match q.region {
            Region::Paths if q.selected_group().is_some() => [
                vec![("Enter", "paths"), ("Tab", "packets")],
                more,
                vec![("Esc", "form")],
            ]
            .concat(),
            Region::Paths => [
                vec![("Enter", "open"), ("Tab", "region"), ("p", replay)],
                more,
                vec![("Esc", if q.group.is_some() { "groups" } else { "form" })],
            ]
            .concat(),
            Region::Hops => vec![
                ("Enter", "step"),
                ("Tab", "region"),
                ("p", replay),
                (".", "next"),
                (",", "previous"),
                ("Esc", "back"),
            ],
            Region::Step => vec![("Up Down", "scroll"), ("Tab", "region"), ("Esc", "close")],
        }
    }

    /// A key of the query view.
    pub(crate) fn query_key(&mut self, code: KeyCode) -> Vec<Job> {
        if code == KeyCode::Char('e')
            || (self.query.is_none()
                && matches!(code, KeyCode::Enter | KeyCode::Tab | KeyCode::BackTab))
        {
            self.form.open = true;
            self.form.active = true;
            return Vec::new();
        }
        if code == KeyCode::Char('r') && self.query.is_some() {
            return self.rerun_query();
        }
        let Some(q) = &mut self.query else {
            return Vec::new();
        };
        match code {
            KeyCode::Char('o') if !q.filters().is_empty() => {
                let list = q.filters();
                let at = q
                    .outcome
                    .as_ref()
                    .and_then(|o| list.iter().position(|v| v == o));
                if q.outcome.is_none() {
                    q.before_filter = q.selected;
                }
                q.outcome = match at {
                    None => list.first().cloned(),
                    Some(i) => list.get(i + 1).cloned(),
                };
                q.selected = if q.outcome.is_none() {
                    q.before_filter
                } else {
                    0
                };
                q.list_top = 0;
                q.hop = 0;
                q.hop_top = 0;
                q.step = None;
                q.replay = None;
                Vec::new()
            }
            KeyCode::Esc => {
                match q.region {
                    Region::Step => {
                        q.step = None;
                        q.region = Region::Hops;
                        self.slide = None;
                    }
                    Region::Hops if q.step.is_some() => {
                        q.step = None;
                        self.slide = None;
                    }
                    Region::Hops => q.region = Region::Paths,
                    Region::Paths if q.step.is_some() => {
                        q.step = None;
                        self.slide = None;
                    }
                    Region::Paths if q.outcome.is_some() => {
                        q.outcome = None;
                        q.selected = q.before_filter;
                        q.list_top = 0;
                        q.hop = 0;
                        q.hop_top = 0;
                    }
                    Region::Paths if q.group.is_some() => q.set_group(None),
                    Region::Paths => {
                        self.form.open = true;
                        self.form.active = true;
                    }
                }
                Vec::new()
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let mut order = vec![Region::Paths, Region::Hops];
                if q.step.is_some() {
                    order.push(Region::Step);
                }
                let at = order.iter().position(|r| *r == q.region).unwrap_or(0);
                let n = order.len();
                q.region = if code == KeyCode::Tab {
                    order[(at + 1) % n]
                } else {
                    order[(at + n - 1) % n]
                };
                Vec::new()
            }
            KeyCode::Char('p') | KeyCode::Char('.') | KeyCode::Char(',') => self.replay_key(code),
            KeyCode::Enter | KeyCode::Char(' ') => match q.region {
                Region::Paths if q.selected_group().is_some() => {
                    q.set_group(Some(q.selected));
                    Vec::new()
                }
                Region::Paths => {
                    q.region = Region::Hops;
                    if q.selected_result().is_none() && !q.replay_rows().contains(&q.hop) {
                        q.move_hop(KeyCode::Home);
                    }
                    Vec::new()
                }
                Region::Hops => self.open_step(),
                Region::Step => Vec::new(),
            },
            c => match q.region {
                Region::Paths => {
                    let n = q.row_count();
                    let next = step(q.selected, n, c, 10);
                    if next != q.selected {
                        q.selected = next;
                        q.hop = 0;
                        q.hop_top = 0;
                        q.replay = None;
                        q.step = None;
                        self.slide = None;
                    }
                    Vec::new()
                }
                Region::Hops => {
                    let before = q.hop;
                    q.move_hop(c);
                    if q.hop != before && q.step.is_some() {
                        return self.open_step();
                    }
                    Vec::new()
                }
                Region::Step => {
                    if let Some(p) = &mut q.step {
                        p.top = match c {
                            KeyCode::Up => p.top.saturating_sub(1),
                            KeyCode::Down => p.top + 1,
                            KeyCode::PageUp => p.top.saturating_sub(10),
                            KeyCode::PageDown => p.top + 10,
                            KeyCode::Home => 0,
                            KeyCode::End => usize::MAX,
                            _ => p.top,
                        };
                    }
                    Vec::new()
                }
            },
        }
    }

    /// A key of the packet replay: `p` starts and pauses it, `.` and `,` go
    /// one step forward and back.
    pub(crate) fn replay_key(&mut self, code: KeyCode) -> Vec<Job> {
        let motion = self.motion;
        let Some(q) = &mut self.query else {
            return Vec::new();
        };
        let n = q.replay_rows().len();
        if n == 0 {
            return Vec::new();
        }
        if code == KeyCode::Char('p') {
            let r = q.replay.get_or_insert(Replay {
                at: n - 1,
                playing: false,
                elapsed: Duration::ZERO,
            });
            if r.playing {
                r.playing = false;
            } else {
                if r.at + 1 >= n || !motion {
                    r.at = if motion { 0 } else { n - 1 };
                }
                r.playing = motion;
                r.elapsed = Duration::ZERO;
            }
            return Vec::new();
        }
        let Some(r) = &mut q.replay else {
            q.replay = Some(Replay {
                at: 0,
                playing: false,
                elapsed: Duration::ZERO,
            });
            return Vec::new();
        };
        r.playing = false;
        r.elapsed = Duration::ZERO;
        r.at = if code == KeyCode::Char('.') {
            (r.at + 1).min(n - 1)
        } else {
            r.at.saturating_sub(1)
        };
        Vec::new()
    }

    /// Advances the packet replay by the time step `dt`.
    pub(crate) fn query_tick(&mut self, dt: Duration) {
        let Some(q) = &mut self.query else {
            return;
        };
        let n = q.replay_rows().len();
        let Some(r) = &mut q.replay else {
            return;
        };
        if !r.playing {
            return;
        }
        r.elapsed += dt;
        while r.elapsed >= REPLAY_STEP && r.at + 1 < n {
            r.elapsed -= REPLAY_STEP;
            r.at += 1;
        }
        if r.at + 1 >= n {
            r.playing = false;
            r.elapsed = Duration::ZERO;
        }
    }

    /// True while the packet replay plays in the query view or on its map.
    pub(crate) fn replaying(&self) -> bool {
        let map = self.screen == Screen::Topology
            && self
                .topology
                .as_ref()
                .is_some_and(|v| v.source == crate::topology::Source::Query);
        (self.screen == Screen::Query || map)
            && self
                .query
                .as_ref()
                .and_then(|q| q.replay.as_ref())
                .is_some_and(|r| r.playing)
    }

    /// A click or a wheel turn in the query view.
    pub(crate) fn query_mouse(&mut self, m: MouseEvent) -> Vec<Job> {
        let Some(q) = &mut self.query else {
            return Vec::new();
        };
        let inside = |r: Rect| {
            m.column >= r.x && m.column < r.x + r.width && m.row >= r.y && m.row < r.y + r.height
        };
        let code = match m.kind {
            MouseEventKind::ScrollUp => Some(KeyCode::Up),
            MouseEventKind::ScrollDown => Some(KeyCode::Down),
            _ => None,
        };
        if let Some(code) = code {
            let mut jobs = Vec::new();
            for _ in 0..3 {
                jobs.extend(self.query_key(code));
            }
            return jobs;
        }
        if m.kind != MouseEventKind::Down(MouseButton::Left) {
            return Vec::new();
        }
        let h = q.hits;
        if inside(h.paths) {
            let i = h.paths_first + usize::from(m.row - h.paths.y);
            q.region = Region::Paths;
            if i < q.group_rows().len() {
                q.set_group(Some(i));
            } else if i < q.row_count() && i != q.selected {
                q.selected = i;
                q.hop = 0;
                q.hop_top = 0;
                q.replay = None;
                q.step = None;
                self.slide = None;
            }
        } else if inside(h.hops) {
            let i = h.hops_first + usize::from(m.row - h.hops.y);
            q.region = Region::Hops;
            if q.replay_rows().contains(&i) && i != q.hop {
                q.hop = i;
                if q.step.is_some() {
                    return self.open_step();
                }
            }
        }
        Vec::new()
    }
}
