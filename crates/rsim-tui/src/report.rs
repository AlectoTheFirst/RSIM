//! The drawing of the claim catalog, the claim view and the difference view.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::Widget;
use rsim_contract::claim::ClaimResult;
use rsim_contract::table::RowChange;
use serde_json::Value;

use crate::app::{App, Focus, shown_of};
use crate::theme::Theme;
use crate::trace::{Cell, Row, draw_list};
use crate::view::{GAP, HATCH, Shown, put, wrap};

/// The largest number of lines of the detail of a claim.
pub const DETAIL_LINES: usize = 3;

/// The text and the style of a claim result. `unknown` has a dashed
/// outline.
pub fn result_cell(r: ClaimResult, t: &Theme) -> Cell {
    match r {
        ClaimResult::Confirmed => ("confirmed".into(), Style::new().fg(t.deliver)),
        ClaimResult::Refuted => ("refuted".into(), Style::new().fg(t.drop)),
        ClaimResult::Unknown => ("╎unknown╎".into(), Style::new().fg(t.ink_muted)),
    }
}

/// The cell of a value: the text in `style`, or the hatch in `control` and
/// the reason in `ink-muted`.
fn value_cell(v: &Value, reason: Option<&Value>, style: Style, t: &Theme) -> Cell {
    match Shown::of(v, reason) {
        Shown::Text(s) => (s, style),
        Shown::Hatch(r) => (format!("{HATCH} {r}"), style.fg(t.control)),
    }
}

/// The rectangles of the rows `rows` of a list drawn by `draw_list` in
/// `area` from the row `top`, other than the row `selected`.
fn list_rows(area: Rect, top: usize, selected: usize, rows: &[usize]) -> Vec<Rect> {
    let body = usize::from(area.height.saturating_sub(1));
    rows.iter()
        .filter(|&&k| k != selected && (top..top + body).contains(&k))
        .map(|&k| {
            Rect::new(
                area.x,
                area.y + 1 + (k - top) as u16,
                area.width.saturating_sub(1),
                1,
            )
        })
        .collect()
}

impl App {
    /// Draws the claim catalog.
    pub(crate) fn draw_claims(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let selected = self
            .claim_defs
            .get(self.claims_selected)
            .map(|d| d.name.clone());
        let evidence = self
            .claim
            .as_ref()
            .is_some_and(|c| c.out.is_some() && Some(&c.claim) == selected.as_ref());
        let area = if evidence && area.height >= 20 {
            let top_h = (self.claim_defs.len() as u16 + 3).min(area.height / 2);
            let below = Rect::new(area.x, area.y + top_h, area.width, area.height - top_h);
            let focus = self.focus;
            self.focus = Focus::Panel;
            self.draw_claim(buf, below);
            self.focus = focus;
            Rect::new(area.x, area.y, area.width, top_h)
        } else {
            area
        };
        let block = self.block("Claims", self.focus == Focus::Main);
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height < 2 || inner.width < 4 {
            return;
        }
        let rows: Vec<Row> = self
            .claim_defs
            .iter()
            .map(|d| {
                let result = self
                    .claim_results
                    .get(&d.name)
                    .map_or((String::new(), Style::new()), |r| result_cell(*r, &t));
                Row::Cells(vec![
                    (d.name.clone(), Style::new().fg(t.ink)),
                    result,
                    (d.description.clone(), Style::new().fg(t.ink_muted)),
                    (d.scopes.join(", "), Style::new().fg(t.ink_muted)),
                ])
            })
            .collect();
        self.claims_selected = self.claims_selected.min(rows.len().saturating_sub(1));
        let top = draw_list(
            buf,
            inner,
            &["Claim", "Result", "Description", "Scopes"],
            &rows,
            Some(self.claims_selected),
            self.claims_top,
            &t,
        );
        if rows.is_empty() {
            put(
                buf,
                inner.x + 1,
                inner.y + 1,
                inner.right() - 1,
                "no claim",
                Style::new().fg(t.ink_muted),
            );
        }
        self.claims_top = top;
        self.hits.body = Rect::new(inner.x, inner.y + 1, inner.width - 1, inner.height - 1);
        self.hits.body_first = top;
    }

    /// Draws the claim view: the command, the result with the scope and the
    /// counts, the detail and the evidence rows.
    pub(crate) fn draw_claim(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let Some(c) = self.claim.clone() else {
            return;
        };
        let block = self.block(&c.claim, self.focus == Focus::Main);
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height < 3 || inner.width < 4 {
            return;
        }
        let right = inner.right() - 1;
        let mut y = inner.y;
        put(
            buf,
            inner.x + 1,
            y,
            right,
            &c.command(),
            Style::new().fg(t.parameter),
        );
        y += 1;
        let Some(o) = &c.out else {
            return;
        };
        let muted = Style::new().fg(t.ink_muted);
        let (text, style) = result_cell(o.result, &t);
        let x = put(
            buf,
            inner.x + 1,
            y,
            right,
            &text,
            style.add_modifier(Modifier::BOLD),
        );
        let x = put(buf, x + GAP, y, right, &format!("scope {}", o.scope), muted);
        let counts = format!(
            "{} confirmed  {} refuted  {} unknown",
            o.counts.confirmed, o.counts.refuted, o.counts.unknown
        );
        put(buf, x + GAP, y, right, &counts, muted);
        y += 1;
        if !o.detail.is_empty() {
            for part in wrap(&o.detail, usize::from(inner.width) - 2)
                .into_iter()
                .take(DETAIL_LINES)
            {
                if y >= inner.bottom() {
                    break;
                }
                put(buf, inner.x + 1, y, right, &part, Style::new().fg(t.ink));
                y += 1;
            }
        }
        if y + 2 > inner.bottom() {
            return;
        }
        let list = Rect::new(inner.x, y, inner.width, inner.bottom() - y);
        let ink = Style::new().fg(t.ink);
        let rows: Vec<Row> = o
            .rows()
            .enumerate()
            .map(|(index, e)| {
                let subject = if index < o.evidence.len() {
                    e.subject.clone()
                } else {
                    format!("validation {}", e.subject)
                };
                Row::Cells(vec![
                    (subject, ink),
                    result_cell(e.result, &t),
                    value_cell(e.expected.as_ref().unwrap_or(&Value::Null), None, ink, &t),
                    value_cell(e.observed.as_ref().unwrap_or(&Value::Null), None, ink, &t),
                    (e.reason.clone(), ink),
                    (e.detail.clone(), muted),
                ])
            })
            .collect();
        let head = [
            "Subject", "Result", "Expected", "Observed", "Reason", "Detail",
        ];
        let top = draw_list(buf, list, &head, &rows, Some(c.row), c.top, &t);
        if rows.is_empty() {
            put(buf, list.x + 1, list.y + 1, right, "no evidence row", muted);
        }
        self.fade_rows(buf, &list_rows(list, top, c.row, &c.changed));
        if let Some(view) = &mut self.claim {
            view.top = top;
        }
        self.hits.body = Rect::new(list.x, list.y + 1, list.width - 1, list.height - 1);
        self.hits.body_first = top;
    }

    /// Draws the difference view: the command, the counts, the results of a
    /// claim and a line for each changed row, with the values before a
    /// changed row on the line below it.
    pub(crate) fn draw_diff(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let Some(d) = self.diff.clone() else {
            self.draw_empty(buf, area, "Changes", "no difference");
            return;
        };
        let muted = Style::new().fg(t.ink_muted);
        let block = self
            .block(&d.title(), self.focus == Focus::Main)
            .title_top(Line::styled(format!(" against {} ", d.against), muted).right_aligned());
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height < 4 || inner.width < 4 {
            return;
        }
        let right = inner.right() - 1;
        let mut y = inner.y;
        put(
            buf,
            inner.x + 1,
            y,
            right,
            &d.command(),
            Style::new().fg(t.parameter),
        );
        y += 1;
        let Some(lines) = &d.lines else {
            return;
        };
        let mut x = inner.x + 1;
        if let Some((after, before)) = d.results {
            let (text, style) = result_cell(after, &t);
            x = put(buf, x, y, right, &text, style.add_modifier(Modifier::BOLD));
            x = put(buf, x + GAP, y, right, "before", muted);
            let (text, style) = result_cell(before, &t);
            x = put(buf, x + 1, y, right, &text, style) + GAP;
        }
        let counts = format!(
            "{}{} added  {} removed  {} changed",
            d.notice, d.counts.added, d.counts.removed, d.counts.changed
        );
        put(buf, x, y, right, &counts, muted);
        y += 1;
        let list = Rect::new(inner.x, y, inner.width, inner.bottom() - y);
        let shown = shown_of(&d.columns);
        let head: Vec<&str> = std::iter::once("Change")
            .chain(shown.iter().map(|&i| d.columns[i].as_str()))
            .collect();
        let rows: Vec<Row> = lines
            .iter()
            .map(|l| {
                let change: Cell = match l.change {
                    Some(RowChange::Added) => ("+".into(), Style::new().fg(t.deliver)),
                    Some(RowChange::Removed) => ("-".into(), Style::new().fg(t.drop)),
                    Some(RowChange::Changed) => ("~".into(), Style::new().fg(t.action_ink)),
                    None => ("before".into(), muted),
                };
                let mut cells = vec![change];
                for &i in &shown {
                    let v = l.cells.get(i).unwrap_or(&Value::Null);
                    let reason_column = format!("{}_reason", d.columns[i]);
                    let reason = d
                        .columns
                        .iter()
                        .position(|c| *c == reason_column)
                        .and_then(|r| l.cells.get(r))
                        .filter(|r| v.is_null() && !r.is_null());
                    let style = if l.change.is_none() {
                        muted
                    } else if l.differs.get(i) == Some(&true) {
                        Style::new().fg(t.ink).add_modifier(Modifier::BOLD)
                    } else {
                        Style::new().fg(t.ink)
                    };
                    let result = d.results.is_some() && d.columns[i] == "Result";
                    match serde_json::from_value::<ClaimResult>(v.clone()) {
                        Ok(r) if result => {
                            let (text, own) = result_cell(r, &t);
                            let style = if l.change.is_none() {
                                muted
                            } else {
                                own.add_modifier(style.add_modifier)
                            };
                            cells.push((text, style));
                        }
                        _ => cells.push(value_cell(v, reason, style, &t)),
                    }
                }
                Row::Cells(cells)
            })
            .collect();
        let top = draw_list(buf, list, &head, &rows, Some(d.row), d.top, &t);
        if rows.is_empty() {
            put(buf, list.x + 1, list.y + 1, right, "no change", muted);
        }
        let all: Vec<usize> = (0..rows.len()).collect();
        self.fade_rows(buf, &list_rows(list, top, d.row, &all));
        if let Some(view) = &mut self.diff {
            view.top = top;
        }
        self.hits.body = Rect::new(list.x, list.y + 1, list.width - 1, list.height - 1);
        self.hits.body_first = top;
    }
}
