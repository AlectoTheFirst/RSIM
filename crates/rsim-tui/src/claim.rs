//! The claim catalog and the claim view: the result of a claim on the twin,
//! on the devices of `--device` or on a path query, with its counts, its
//! detail and its evidence rows.

use std::collections::BTreeMap;

use ratatui::crossterm::event::KeyCode;
use rsim_contract::claim::{ClaimOut, Evidence};
use serde_json::{Map, Value};

use crate::app::{App, Focus, Item, Job, LineKind, Panel, Screen, Want, step};

/// The request of a claim view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimStage {
    /// `POST .../queries` of the path query of the command.
    Post,
    /// The claim resource.
    Run,
}

/// The state of the claim view.
#[derive(Clone, Debug)]
pub struct ClaimView {
    pub claim: String,
    /// The parameters `device` and `min`, in order.
    pub params: Vec<(String, String)>,
    /// The body and the flags of the path query of the scope `query`.
    pub query: Option<(Map<String, Value>, String)>,
    /// The query identifier of the scope `query`.
    pub qid: Option<String>,
    pub out: Option<ClaimOut>,
    /// The selected evidence row.
    pub row: usize,
    /// The first evidence row on the screen.
    pub top: usize,
    /// The view that `Esc` goes back to.
    pub back: Screen,
    /// The evidence rows that differ from the rows before the load of a
    /// newer snapshot.
    pub changed: Vec<usize>,
    /// The evidence rows before the load of a newer snapshot.
    pub(crate) compare: Option<Vec<Evidence>>,
}

impl ClaimView {
    /// The command of the view.
    pub fn command(&self) -> String {
        let mut words = vec!["claim".to_string(), "run".into(), self.claim.clone()];
        for (k, v) in &self.params {
            words.push(format!("--{k} {v}"));
        }
        if let Some((_, flags)) = &self.query
            && !flags.is_empty()
        {
            words.push(flags.clone());
        }
        words.join(" ")
    }

    /// The query parameters of the claim resource: `device` and `min`.
    fn params(&self) -> Vec<(String, String)> {
        self.params
            .iter()
            .filter(|(k, _)| self.qid.is_none() || k != "device")
            .cloned()
            .collect()
    }
}

impl App {
    /// Runs `claim run`. With no flag of a path query, a claim in the query
    /// view runs on the query of the view.
    pub(crate) fn claim_command(
        &mut self,
        claim: String,
        params: Vec<(String, String)>,
        query: Option<(Map<String, Value>, String)>,
    ) -> Vec<Job> {
        let devices = params.iter().any(|(k, _)| k == "device");
        let (query, qid) = match (&self.query, query) {
            (_, Some(q)) => (Some(q), None),
            (Some(v), None) if self.screen == Screen::Query && !devices => {
                (Some((v.body.clone(), v.flags.clone())), v.qid.clone())
            }
            _ => (None, None),
        };
        self.run_claim(claim, params, query, qid)
    }

    /// Opens the claim view of a claim and requests its result.
    pub(crate) fn run_claim(
        &mut self,
        claim: String,
        params: Vec<(String, String)>,
        query: Option<(Map<String, Value>, String)>,
        qid: Option<String>,
    ) -> Vec<Job> {
        if self.pinned.is_none() {
            self.error = Some("no twin is selected".into());
            return Vec::new();
        }
        let back = match (self.screen, &self.claim) {
            (Screen::Claim, Some(c)) => c.back,
            (s, _) => s,
        };
        self.claim = Some(ClaimView {
            claim,
            params,
            query,
            qid,
            out: None,
            row: 0,
            top: 0,
            back,
            changed: Vec::new(),
            compare: None,
        });
        self.screen = Screen::Claim;
        self.panel = None;
        self.focus = Focus::Main;
        self.slide = None;
        self.error = None;
        self.claim_request()
    }

    /// Requests the claim of the view again, on the pinned twin.
    pub(crate) fn rerun_claim(&mut self) -> Vec<Job> {
        self.claim_request()
    }

    /// The request of the claim view: `POST .../queries` of a path query
    /// with no query identifier, else the claim resource.
    fn claim_request(&mut self) -> Vec<Job> {
        self.claim_gen += 1;
        self.clear_stale(Screen::Claim);
        let generation = self.claim_gen;
        let down = self.down();
        let (Some(twin), Some(c)) = (self.pinned.clone(), &mut self.claim) else {
            return Vec::new();
        };
        self.error = None;
        c.out = None;
        c.changed.clear();
        self.claim_results.remove(&c.claim);
        let post = match (&c.query, &c.qid) {
            (Some((body, _)), None) => Some(Value::Object(body.clone())),
            _ => None,
        };
        let path = match &c.qid {
            Some(qid) => format!("/v1/twins/{twin}/queries/{qid}/claims/{}", c.claim),
            None => format!("/v1/twins/{twin}/claims/{}", c.claim),
        };
        let mut query = c.params();
        if let Some(body) = post {
            return vec![self.post(
                Want::Claim {
                    generation,
                    stage: ClaimStage::Post,
                },
                format!("/v1/twins/{twin}/queries"),
                down,
                body,
            )];
        }
        query.extend(down);
        vec![self.json(
            Want::Claim {
                generation,
                stage: ClaimStage::Run,
            },
            path,
            query,
        )]
    }

    /// The answer of a request of the claim view.
    pub(crate) fn claim_done(
        &mut self,
        generation: u64,
        stage: ClaimStage,
        value: Value,
    ) -> Vec<Job> {
        if generation != self.claim_gen {
            return Vec::new();
        }
        let Some(c) = &mut self.claim else {
            return Vec::new();
        };
        match stage {
            ClaimStage::Post => {
                let Some(qid) = value.get("qid").and_then(Value::as_str) else {
                    self.error = Some("the answer of the query has no qid".into());
                    return Vec::new();
                };
                c.qid = Some(qid.to_string());
                self.claim_request()
            }
            ClaimStage::Run => {
                match serde_json::from_value::<ClaimOut>(value) {
                    Ok(o) => {
                        c.changed = match c.compare.take() {
                            Some(old) => (0..o.evidence.len())
                                .filter(|&i| !old.contains(&o.evidence[i]))
                                .collect(),
                            None => Vec::new(),
                        };
                        c.row = c.row.min(o.evidence.len().saturating_sub(1));
                        let fade = !c.changed.is_empty();
                        self.claim_results.insert(c.claim.clone(), o.result);
                        c.out = Some(o);
                        if fade {
                            self.start_fade();
                        }
                    }
                    Err(e) => self.error = Some(format!("the answer is not readable: {e}")),
                }
                Vec::new()
            }
        }
    }

    /// A key of the claim catalog.
    pub(crate) fn claims_key(&mut self, code: KeyCode) -> Vec<Job> {
        let n = self.claim_defs.len();
        match code {
            KeyCode::Esc => {
                self.screen = self.claims_back;
                Vec::new()
            }
            KeyCode::Enter => {
                let Some(d) = self.claim_defs.get(self.claims_selected).cloned() else {
                    return Vec::new();
                };
                if d.scopes.iter().any(|s| s == "twin") {
                    return self.run_claim(d.name, Vec::new(), None, None);
                }
                self.edit(LineKind::Command, &format!("claim run {} ", d.name));
                Vec::new()
            }
            c => {
                self.claims_selected = step(self.claims_selected, n, c, 10);
                Vec::new()
            }
        }
    }

    /// A key of the claim view.
    pub(crate) fn claim_key(&mut self, code: KeyCode) -> Vec<Job> {
        let Some(c) = &mut self.claim else {
            self.screen = Screen::Tables;
            return Vec::new();
        };
        let n = c.out.as_ref().map_or(0, |o| o.evidence.len());
        match code {
            KeyCode::Esc => {
                self.screen = c.back;
                self.focus = Focus::Main;
                Vec::new()
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                let Some(panel) = evidence_panel(c) else {
                    return Vec::new();
                };
                self.show_panel(panel)
            }
            KeyCode::Char('d') => self.diff_command(),
            k => {
                c.row = step(c.row, n, k, 10);
                Vec::new()
            }
        }
    }
}

/// The panel of the selected evidence row: its values and its source spans.
fn evidence_panel(c: &ClaimView) -> Option<Panel> {
    let e = c.out.as_ref()?.evidence.get(c.row)?;
    let value = |column: &str, value: Value| Item::Value {
        column: column.to_string(),
        value,
        reason: None,
        go: None,
    };
    let mut items = vec![
        value("subject", Value::from(e.subject.clone())),
        value(
            "result",
            serde_json::to_value(e.result).unwrap_or(Value::Null),
        ),
        value("expected", e.expected.clone().unwrap_or(Value::Null)),
        value("observed", e.observed.clone().unwrap_or(Value::Null)),
        value("reason", Value::from(e.reason.clone())),
        value("detail", Value::from(e.detail.clone())),
    ];
    for span in e.provenance.iter().take(crate::app::MAX_SPANS) {
        items.push(Item::Span { span: span.clone() });
    }
    Some(Panel {
        title: e.subject.clone(),
        items,
        selected: 0,
        top: 0,
        lines: BTreeMap::new(),
    })
}
