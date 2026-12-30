//! The difference view: the changed rows of a table, the changed branches
//! of a query and the changed evidence rows of a claim, from the previous
//! snapshot of the store to the pinned twin.

use ratatui::crossterm::event::KeyCode;
use rsim_contract::claim::{ClaimResult, Evidence};
use rsim_contract::diff::{BranchSide, ClaimDiffOut, QueryDiffOut, ReplyChange};
use rsim_contract::table::{DiffCounts, RowChange, TableDiffOut};
use serde_json::Value;

use crate::app::{App, Focus, Job, Screen, Want, step};
use crate::command::{Form, Sel};

/// What a difference view compares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffOf {
    /// The rows of a table with a selection.
    Table { table: String, sel: Sel },
    /// The answer of a query, with the command of the query.
    Query { qid: String, command: String },
    /// A claim on the twin or on the devices of the parameter `device`,
    /// with the parameters `device` and `min`.
    Claim {
        claim: String,
        params: Vec<(String, String)>,
    },
}

/// A line of the difference view.
#[derive(Clone, Debug, PartialEq)]
pub struct DiffLine {
    /// The change of the row, or `None` for the line with the values before
    /// a changed row.
    pub change: Option<RowChange>,
    pub cells: Vec<Value>,
    /// True for each cell of a changed row whose value differs from the
    /// value before.
    pub differs: Vec<bool>,
}

/// The state of the difference view.
#[derive(Clone, Debug)]
pub struct DiffView {
    pub of: DiffOf,
    /// The twin of the parameter `against`.
    pub against: String,
    pub columns: Vec<String>,
    /// The lines, or `None` while the difference loads.
    pub lines: Option<Vec<DiffLine>>,
    pub counts: DiffCounts,
    pub notice: String,
    /// The result of the claim and the result of the compared twin.
    pub results: Option<(ClaimResult, ClaimResult)>,
    /// The cursor of each page after the first, for a table.
    pub cursors: Vec<String>,
    /// The cursor of the next page, for a table.
    pub next: Option<String>,
    /// The selected line.
    pub row: usize,
    /// The first line on the screen.
    pub top: usize,
    /// The view that `Esc` goes back to.
    pub back: Screen,
}

impl DiffView {
    /// The command of the view.
    pub fn command(&self) -> String {
        match &self.of {
            DiffOf::Table { table, sel } => {
                let flags = sel.flags();
                if flags.is_empty() {
                    format!("{table} diff")
                } else {
                    format!("{table} diff {flags}")
                }
            }
            DiffOf::Query { command, .. } => command.clone(),
            DiffOf::Claim { claim, params } => {
                let mut words = vec![format!("claim diff {claim}")];
                for (k, v) in params {
                    words.push(format!("--{k} {v}"));
                }
                words.join(" ")
            }
        }
    }

    /// The title of the block of the view.
    pub fn title(&self) -> String {
        match &self.of {
            DiffOf::Table { table, .. } => table.clone(),
            DiffOf::Query { .. } => "Query".into(),
            DiffOf::Claim { claim, .. } => claim.clone(),
        }
    }
}

/// The parts of a difference answer that the view shows.
struct Read {
    columns: Vec<String>,
    lines: Vec<DiffLine>,
    counts: DiffCounts,
    notice: String,
    results: Option<(ClaimResult, ClaimResult)>,
    next: Option<String>,
}

/// The line of a row with its change and, for a changed row, the line of
/// the values before.
fn lines_of(change: RowChange, row: Vec<Value>, before: Option<Vec<Value>>) -> Vec<DiffLine> {
    let differs = match &before {
        Some(b) => row
            .iter()
            .enumerate()
            .map(|(i, v)| b.get(i) != Some(v))
            .collect(),
        None => vec![false; row.len()],
    };
    let mut out = vec![DiffLine {
        change: Some(change),
        cells: row,
        differs,
    }];
    if let Some(b) = before {
        let n = b.len();
        out.push(DiffLine {
            change: None,
            cells: b,
            differs: vec![false; n],
        });
    }
    out
}

fn table_read(o: TableDiffOut) -> Read {
    Read {
        columns: o.columns,
        lines: o
            .rows
            .into_iter()
            .flat_map(|r| lines_of(r.change, r.row, r.before))
            .collect(),
        counts: o.counts,
        notice: String::new(),
        results: None,
        next: o.next_cursor,
    }
}

/// The columns of the difference of a query.
pub const QUERY_COLUMNS: [&str; 6] = ["Branch", "Outcome", "Reason", "Step", "Function", "Reply"];

/// The columns of the difference of a claim.
pub const CLAIM_COLUMNS: [&str; 6] = [
    "Subject", "Result", "Expected", "Observed", "Reason", "Detail",
];

/// The values of a branch: the number of the branch, the outcome, the
/// reason code, the first step that differs with its function, and the
/// change of the reply.
fn branch_cells(s: &BranchSide, first: Option<usize>, reply: String) -> Vec<Value> {
    vec![
        Value::from(s.index + 1),
        Value::from(s.verdict.kind.clone()),
        Value::from(
            s.verdict
                .reason
                .as_ref()
                .map(|r| r.code.clone())
                .unwrap_or_default(),
        ),
        first.map_or_else(|| Value::from(""), Value::from),
        Value::from(
            s.step
                .as_ref()
                .map(|t| t.function.clone())
                .unwrap_or_default(),
        ),
        Value::from(reply),
    ]
}

/// The texts of the change of a reply on the twin and on the compared
/// twin.
fn reply_texts(r: Option<&ReplyChange>) -> (String, String) {
    let status = |ran: bool, why: &Option<String>| {
        if ran {
            "ran".to_string()
        } else {
            why.as_deref().unwrap_or("not run").to_string()
        }
    };
    match r {
        Some(r) if r.ran != r.before_ran || r.before_not_run_reason != r.not_run_reason => (
            status(r.ran, &r.not_run_reason),
            status(r.before_ran, &r.before_not_run_reason),
        ),
        Some(r) if r.diff.as_ref().is_some_and(|d| d.ingress_changed) => {
            ("ingress changed".into(), String::new())
        }
        Some(r)
            if r.diff.as_ref().is_some_and(|d| {
                d.counts != DiffCounts::default()
                    || !d.added_parts.is_empty()
                    || !d.removed_parts.is_empty()
                    || !d.incomplete.is_empty()
            }) =>
        {
            ("changed".into(), String::new())
        }
        _ => (String::new(), String::new()),
    }
}

fn query_read(o: QueryDiffOut) -> Read {
    let mut notice = String::new();
    if o.diff.ingress_changed {
        notice.push_str("Ingress changed  ");
    }
    // A cut or empty branch list can hide a change to the overall outcome.
    if (o.diff.branches.is_empty() || !o.diff.incomplete.is_empty())
        && (!o.diff.added_parts.is_empty() || !o.diff.removed_parts.is_empty())
    {
        notice.push_str("Summary changed  ");
    }
    if !o.diff.incomplete.is_empty() {
        notice.push_str("Truncated ");
        notice.push_str(&o.diff.incomplete.join(", "));
        notice.push_str("  ");
    }
    let lines = o
        .diff
        .branches
        .iter()
        .flat_map(|b| {
            let (after, before) = reply_texts(b.reply.as_ref());
            lines_of(
                b.change,
                branch_cells(&b.branch, b.first_step, after),
                b.before
                    .as_ref()
                    .map(|x| branch_cells(x, b.first_step, before)),
            )
        })
        .collect();
    Read {
        columns: QUERY_COLUMNS.map(String::from).to_vec(),
        lines,
        counts: o.diff.counts,
        notice,
        results: None,
        next: None,
    }
}

/// The values of an evidence row.
fn evidence_cells(e: &Evidence) -> Vec<Value> {
    vec![
        Value::from(e.subject.clone()),
        serde_json::to_value(e.result).unwrap_or(Value::Null),
        e.expected.clone().unwrap_or(Value::Null),
        e.observed.clone().unwrap_or(Value::Null),
        Value::from(e.reason.clone()),
        Value::from(e.detail.clone()),
    ]
}

fn claim_read(o: ClaimDiffOut) -> Read {
    Read {
        columns: CLAIM_COLUMNS.map(String::from).to_vec(),
        lines: o
            .rows
            .iter()
            .flat_map(|r| {
                lines_of(
                    r.change,
                    evidence_cells(&r.row),
                    r.before.as_ref().map(evidence_cells),
                )
            })
            .collect(),
        counts: o.counts,
        notice: String::new(),
        results: Some((o.result, o.before)),
        next: None,
    }
}

impl App {
    /// The twin of the parameter `against`: the previous snapshot of the
    /// store when it is older than the pinned snapshot.
    pub(crate) fn against(&self) -> Result<String, String> {
        let pinned = self.pinned.clone().ok_or("no twin is selected")?;
        self.twins
            .as_ref()
            .and_then(|l| l.previous_of(&pinned))
            .ok_or_else(|| format!("the instance holds no snapshot before {pinned}"))
    }

    /// The command `diff`: the difference of the table view, the query view
    /// or the claim view.
    pub(crate) fn diff_command(&mut self) -> Vec<Job> {
        let of = match self.screen {
            Screen::Table => {
                let Some(v) = &self.view else {
                    return Vec::new();
                };
                let sel = if v.form == Form::Show {
                    Sel {
                        columns: v.sel.columns.clone(),
                        limit: v.sel.limit,
                        ..Sel::default()
                    }
                } else {
                    Sel::default()
                };
                DiffOf::Table {
                    table: v.table.clone(),
                    sel,
                }
            }
            Screen::Query => {
                let Some(q) = &self.query else {
                    return Vec::new();
                };
                let Some(qid) = q.qid.clone() else {
                    self.error = Some("the query has no answer".into());
                    return Vec::new();
                };
                DiffOf::Query {
                    qid,
                    command: q.command(),
                }
            }
            Screen::Claim => {
                let Some(c) = &self.claim else {
                    return Vec::new();
                };
                if c.query.is_some() {
                    self.error = Some("a claim on a query has no difference".into());
                    return Vec::new();
                }
                DiffOf::Claim {
                    claim: c.claim.clone(),
                    params: c.params.clone(),
                }
            }
            Screen::Diff => return self.rerun_diff(),
            _ => {
                self.error = Some("diff needs a table, a query or a claim".into());
                return Vec::new();
            }
        };
        self.open_diff(of)
    }

    /// Opens the difference view and requests the difference against the
    /// previous snapshot.
    pub(crate) fn open_diff(&mut self, of: DiffOf) -> Vec<Job> {
        let against = match self.against() {
            Ok(a) => a,
            Err(e) => {
                self.error = Some(e);
                return Vec::new();
            }
        };
        let back = match (self.screen, &self.diff) {
            (Screen::Diff, Some(d)) => d.back,
            (s, _) => s,
        };
        self.diff = Some(DiffView {
            of,
            against,
            columns: Vec::new(),
            lines: None,
            counts: DiffCounts::default(),
            notice: String::new(),
            results: None,
            cursors: Vec::new(),
            next: None,
            row: 0,
            top: 0,
            back,
        });
        self.clear_stale(Screen::Diff);
        self.screen = Screen::Diff;
        self.panel = None;
        self.focus = Focus::Main;
        self.slide = None;
        self.error = None;
        self.diff_request()
    }

    /// Requests the difference of the view again, against the previous
    /// snapshot of the pinned twin.
    pub(crate) fn rerun_diff(&mut self) -> Vec<Job> {
        let against = match self.against() {
            Ok(a) => a,
            Err(e) => {
                self.error = Some(e);
                return Vec::new();
            }
        };
        if let Some(d) = &mut self.diff {
            d.against = against;
            d.cursors.clear();
            d.row = 0;
            d.top = 0;
        }
        self.diff_request()
    }

    /// The request of the difference resource of the view.
    fn diff_request(&mut self) -> Vec<Job> {
        self.diff_gen += 1;
        let generation = self.diff_gen;
        let down = self.down();
        let (Some(twin), Some(d)) = (self.pinned.clone(), &self.diff) else {
            return Vec::new();
        };
        let (path, mut query) = match &d.of {
            DiffOf::Table { table, sel } => {
                let mut q = sel.query();
                if let Some(c) = d.cursors.last() {
                    q.push(("cursor".into(), c.clone()));
                }
                (format!("/v1/twins/{twin}/tables/{table}/diff"), q)
            }
            DiffOf::Query { qid, .. } => {
                (format!("/v1/twins/{twin}/queries/{qid}/diff"), Vec::new())
            }
            DiffOf::Claim { claim, params } => (
                format!("/v1/twins/{twin}/claims/{claim}/diff"),
                params.clone(),
            ),
        };
        query.push(("against".into(), d.against.clone()));
        query.extend(down);
        vec![self.json(Want::Diff { generation }, path, query)]
    }

    /// The answer of the difference resource.
    pub(crate) fn diff_done(&mut self, generation: u64, value: Value) -> Vec<Job> {
        if generation != self.diff_gen {
            return Vec::new();
        }
        let Some(d) = &mut self.diff else {
            return Vec::new();
        };
        let read = match &d.of {
            DiffOf::Table { .. } => serde_json::from_value::<TableDiffOut>(value).map(table_read),
            DiffOf::Query { .. } => serde_json::from_value::<QueryDiffOut>(value).map(query_read),
            DiffOf::Claim { .. } => serde_json::from_value::<ClaimDiffOut>(value).map(claim_read),
        };
        match read {
            Ok(r) => {
                d.columns = r.columns;
                d.row = d.row.min(r.lines.len().saturating_sub(1));
                let fade = !r.lines.is_empty();
                d.lines = Some(r.lines);
                d.counts = r.counts;
                d.notice = r.notice;
                d.results = r.results;
                d.next = r.next;
                if fade {
                    self.start_fade();
                }
            }
            Err(e) => self.error = Some(format!("the answer is not readable: {e}")),
        }
        Vec::new()
    }

    /// The keys of the difference view.
    pub(crate) fn diff_keys(&self) -> Vec<(&'static str, &'static str)> {
        let mut k = Vec::new();
        if let Some(d) = &self.diff {
            if d.next.is_some() {
                k.push(("n", "next page"));
            }
            if !d.cursors.is_empty() {
                k.push(("N", "previous page"));
            }
        }
        k.push(("Esc", "back"));
        k
    }

    /// A key of the difference view.
    pub(crate) fn diff_key(&mut self, code: KeyCode) -> Vec<Job> {
        let Some(d) = &mut self.diff else {
            return Vec::new();
        };
        let n = d.lines.as_ref().map_or(0, Vec::len);
        match code {
            KeyCode::Esc => {
                self.screen = d.back;
                self.focus = Focus::Main;
                Vec::new()
            }
            KeyCode::Char('n') => {
                let Some(next) = d.next.clone() else {
                    return Vec::new();
                };
                d.cursors.push(next);
                d.row = 0;
                d.top = 0;
                self.diff_request()
            }
            KeyCode::Char('N') if !d.cursors.is_empty() => {
                d.cursors.pop();
                d.row = 0;
                d.top = 0;
                self.diff_request()
            }
            c => {
                d.row = step(d.row, n, c, 10);
                Vec::new()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_contract::diff::AnswerDiff;
    use rsim_contract::json::{PacketSetJson, PartJson, SummaryResultJson};
    use rsim_contract::twin::TwinJson;

    #[test]
    fn a_changed_reply_cause_is_visible_in_both_cells() {
        let change = ReplyChange {
            ran: false,
            before_ran: false,
            before_not_run_reason: Some("no reply ingress".into()),
            not_run_reason: Some("reply over the node budget 1".into()),
            diff: None,
        };
        assert_eq!(
            reply_texts(Some(&change)),
            (
                "reply over the node budget 1".into(),
                "no reply ingress".into()
            )
        );
        assert_eq!(reply_texts(None), (String::new(), String::new()));
    }

    #[test]
    fn an_empty_branch_diff_does_not_hide_summary_changes_or_cuts() {
        let mut query = QueryDiffOut {
            rsim_json: 2,
            kind: "query_diff".into(),
            topology: "ecmp".into(),
            twin: TwinJson::snapshot(2000),
            against: TwinJson::snapshot(1000),
            qid: "q".into(),
            diff: AnswerDiff {
                ingress_changed: false,
                added_parts: vec![],
                removed_parts: vec![],
                counts: DiffCounts::default(),
                branches: vec![],
                incomplete: vec![],
            },
        };
        assert!(query_read(query.clone()).notice.is_empty());
        query.diff.ingress_changed = true;
        assert!(query_read(query.clone()).notice.contains("Ingress changed"));
        query.diff.ingress_changed = false;
        query.diff.incomplete.push("after replies".into());
        assert!(
            query_read(query.clone())
                .notice
                .contains("Truncated after replies")
        );
        query.diff.added_parts.push(PartJson {
            packets: PacketSetJson { members: vec![] },
            result: SummaryResultJson {
                kind: "mixed".into(),
                verdict: None,
                verdict_kind: None,
                verdict_kinds: Vec::new(),
            },
        });
        let read = query_read(query);
        assert!(read.notice.contains("Summary changed"));
        assert!(read.notice.contains("Truncated"));
        assert!(read.lines.is_empty());
    }
}
