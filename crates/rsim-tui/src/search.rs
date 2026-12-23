//! The search view (`Screen::Search`): the groups of `GET
//! /v1/twins/{twin}/search` with the filters of each group and its first
//! rows. Enter on the head or a filter of a group opens the table with one
//! filter, and Enter on a row opens the row in its table.

use ratatui::buffer::Buffer;
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::Widget;
use rsim_contract::table::{SearchFilter, SearchGroup, SearchOp, SearchOut};
use serde_json::Value;

use crate::app::{App, Focus, Job, Screen, TableView, Want, shown_rows, step};
use crate::command::{Form, Sel};
use crate::view::{GAP, HATCH, Shown, put, scrollbar, scrolled, width};

/// A line of the search view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchLine {
    /// The head of a group: the table and the count of its matching rows.
    Head { group: usize },
    /// A filter of a group.
    Filter { group: usize, filter: usize },
    /// The column names of the rows of a group.
    Columns { group: usize },
    /// A row of a group.
    Row { group: usize, row: usize },
}

impl SearchLine {
    /// True for a line that Enter opens.
    pub fn opens(self) -> bool {
        !matches!(self, SearchLine::Columns { .. })
    }
}

/// The state of the search view.
#[derive(Clone, Debug)]
pub struct SearchView {
    /// The search text.
    pub q: String,
    pub out: Option<SearchOut>,
    /// The index of the selected line.
    pub selected: usize,
    /// The first line on the screen.
    pub top: usize,
    /// The view that `Esc` goes back to.
    pub back: Screen,
}

impl SearchView {
    /// The lines of the answer: for each group, the head, the filters, the
    /// column names and the rows.
    pub fn lines(&self) -> Vec<SearchLine> {
        let Some(o) = &self.out else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (g, group) in o.groups.iter().enumerate() {
            out.push(SearchLine::Head { group: g });
            for f in 0..group.filters.len() {
                out.push(SearchLine::Filter {
                    group: g,
                    filter: f,
                });
            }
            if !group.rows.is_empty() {
                out.push(SearchLine::Columns { group: g });
            }
            for r in 0..group.rows.len() {
                out.push(SearchLine::Row { group: g, row: r });
            }
        }
        out
    }

    /// The selected line.
    pub fn line(&self) -> Option<SearchLine> {
        self.lines().get(self.selected).copied()
    }
}

/// The count of rows: "1 row" or "<n> rows".
fn rows_text(n: usize) -> String {
    if n == 1 {
        "1 row".into()
    } else {
        format!("{n} rows")
    }
}

/// The text of the op of a filter.
pub fn op_text(op: SearchOp) -> &'static str {
    match op {
        SearchOp::Eq => "=",
        SearchOp::Contains => "contains",
        SearchOp::InPrefix => "in_prefix",
        SearchOp::Lpm => "lpm",
    }
}

/// The table view of a filter of a search: the rows of `.../rows` with the
/// filter, or the rows of `.../lpm` for the op `lpm`.
pub fn filter_view(table: &str, f: &SearchFilter) -> TableView {
    let (form, filters) = match f.op {
        SearchOp::Eq => (Form::Show, vec![(f.column.clone(), f.value.clone())]),
        SearchOp::Contains => (
            Form::Show,
            vec![(format!("{}.contains", f.column), f.value.clone())],
        ),
        SearchOp::InPrefix => (
            Form::Show,
            vec![(format!("{}.in_prefix", f.column), f.value.clone())],
        ),
        SearchOp::Lpm => (
            Form::Lpm {
                address: f.value.clone(),
                column: Some(f.column.clone()),
            },
            Vec::new(),
        ),
    };
    TableView::new(table, form, Sel::filtered(filters))
}

/// The table view of a row of a group: the table filtered to the values of
/// its key columns, with the row panel of the first row. A key column with
/// a null value or a list value has no filter.
pub fn row_view(group: &SearchGroup, row: &[Value], key: &[String]) -> TableView {
    let filters = key
        .iter()
        .filter_map(|k| {
            let i = group.columns.iter().position(|c| c == k)?;
            let text = match row.get(i)? {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => return None,
            };
            Some((k.clone(), text))
        })
        .collect();
    let mut view = TableView::new(&group.table, Form::Show, Sel::filtered(filters));
    view.open_row = true;
    view
}

impl App {
    /// Opens the search view of a text and requests the search.
    pub(crate) fn search_command(&mut self, q: String) -> Vec<Job> {
        if self.pinned.is_none() {
            self.error = Some("no twin is selected".into());
            return Vec::new();
        }
        let back = match (self.screen, &self.search) {
            (Screen::Search, Some(s)) => s.back,
            (s, _) => s,
        };
        self.table_back = Screen::Tables;
        self.search = Some(SearchView {
            q,
            out: None,
            selected: 0,
            top: 0,
            back,
        });
        self.screen = Screen::Search;
        self.panel = None;
        self.focus = Focus::Main;
        self.slide = None;
        self.error = None;
        self.search_request()
    }

    /// Requests the search of the view again, on the pinned twin.
    pub(crate) fn rerun_search(&mut self) -> Vec<Job> {
        self.search_request()
    }

    /// The request of the search view: `GET .../search` with `q` and the
    /// link-down layers.
    fn search_request(&mut self) -> Vec<Job> {
        self.search_gen += 1;
        self.clear_stale(Screen::Search);
        let generation = self.search_gen;
        let (Some(twin), Some(s)) = (self.pinned.clone(), &self.search) else {
            return Vec::new();
        };
        let mut query = vec![("q".to_string(), s.q.clone())];
        query.extend(self.down());
        vec![self.json(
            Want::Search { generation },
            format!("/v1/twins/{twin}/search"),
            query,
        )]
    }

    /// The answer of the search.
    pub(crate) fn search_done(&mut self, generation: u64, value: Value) -> Vec<Job> {
        if generation != self.search_gen {
            return Vec::new();
        }
        let Some(s) = &mut self.search else {
            return Vec::new();
        };
        match serde_json::from_value::<SearchOut>(value) {
            Ok(o) => {
                s.out = Some(o);
                let n = s.lines().len();
                s.selected = s.selected.min(n.saturating_sub(1));
                if s.line().is_some_and(|l| !l.opens()) {
                    s.selected = s.selected.saturating_sub(1);
                }
            }
            Err(e) => self.error = Some(format!("the answer is not readable: {e}")),
        }
        Vec::new()
    }

    /// The keys of the search view.
    pub(crate) fn search_keys(&self) -> Vec<(&'static str, &'static str)> {
        vec![("Enter", "open"), ("Esc", "back")]
    }

    /// A key of the search view.
    pub(crate) fn search_key(&mut self, code: KeyCode) -> Vec<Job> {
        let Some(s) = &mut self.search else {
            self.screen = Screen::Tables;
            return Vec::new();
        };
        match code {
            KeyCode::Esc => {
                self.screen = s.back;
                self.focus = Focus::Main;
                Vec::new()
            }
            KeyCode::Enter => {
                let Some(view) = self.search_open() else {
                    return Vec::new();
                };
                let jobs = self.open_table(view);
                self.table_back = Screen::Search;
                jobs
            }
            c => {
                let lines = s.lines();
                let open: Vec<usize> = (0..lines.len()).filter(|&i| lines[i].opens()).collect();
                let at = open.iter().position(|&i| i >= s.selected).unwrap_or(0);
                if let Some(&i) = open.get(step(at, open.len(), c, 10)) {
                    s.selected = i;
                }
                Vec::new()
            }
        }
    }

    /// The table view of the selected line of the search view.
    fn search_open(&self) -> Option<TableView> {
        let s = self.search.as_ref()?;
        let o = s.out.as_ref()?;
        match s.line()? {
            SearchLine::Head { group } => {
                let g = o.groups.get(group)?;
                Some(filter_view(&g.table, g.filters.first()?))
            }
            SearchLine::Filter { group, filter } => {
                let g = o.groups.get(group)?;
                Some(filter_view(&g.table, g.filters.get(filter)?))
            }
            SearchLine::Row { group, row } => {
                let g = o.groups.get(group)?;
                let key = self.catalog.as_ref()?.table(&g.table)?.key.clone();
                Some(row_view(g, g.rows.get(row)?, &key))
            }
            SearchLine::Columns { .. } => None,
        }
    }

    /// Selects the line at the index `i` of the lines of the search view,
    /// for a click.
    pub(crate) fn search_click(&mut self, i: usize) {
        if let Some(s) = &mut self.search {
            let lines = s.lines();
            if lines.get(i).is_some_and(|l| l.opens()) {
                s.selected = i;
            }
        }
    }

    /// Draws the search view: the command, the kind of the text, and the
    /// lines of each group.
    pub(crate) fn draw_search(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let Some(s) = self.search.clone() else {
            return;
        };
        let block = self.block("Search", self.focus == Focus::Main);
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height < 3 || inner.width < 4 {
            return;
        }
        let right = inner.right() - 1;
        let muted = Style::new().fg(t.ink_muted);
        let x = put(
            buf,
            inner.x + 1,
            inner.y,
            right,
            &format!("search {}", s.q),
            Style::new().fg(t.parameter),
        );
        let Some(o) = &s.out else {
            return;
        };
        let kind = serde_json::to_value(o.text_kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        put(buf, x + GAP, inner.y, right, &kind, muted);
        let list = Rect::new(inner.x, inner.y + 1, inner.width, inner.height - 1);
        if o.groups.is_empty() {
            put(buf, list.x + 1, list.y, right, "no match", muted);
            return;
        }
        let lines = s.lines();
        // The shown columns and their widths of each group.
        let columns: Vec<(Vec<usize>, Vec<u16>)> = o
            .groups
            .iter()
            .map(|g| {
                let shown = shown_rows(&g.columns, &g.rows);
                let widths = shown
                    .iter()
                    .map(|&i| {
                        g.rows
                            .iter()
                            .map(|r| cell(g, r, i).width())
                            .chain([width(&g.columns[i])])
                            .max()
                            .unwrap_or(0) as u16
                    })
                    .collect();
                (shown, widths)
            })
            .collect();
        let body = usize::from(list.height);
        let top = scrolled(s.top, s.selected, body);
        let bold = Style::new().fg(t.ink).add_modifier(Modifier::BOLD);
        for (k, line) in lines.iter().enumerate().skip(top).take(body) {
            let y = list.y + (k - top) as u16;
            let selected = k == s.selected;
            let bg = if selected { t.selected } else { t.surface };
            buf.set_style(Rect::new(list.x, y, list.width - 1, 1), Style::new().bg(bg));
            let st = Style::new().bg(bg);
            match *line {
                SearchLine::Head { group } => {
                    let g = &o.groups[group];
                    let x = put(buf, list.x + 1, y, right, &g.table, bold.bg(bg));
                    put(
                        buf,
                        x + GAP,
                        y,
                        right,
                        &rows_text(g.total),
                        st.fg(t.ink_muted),
                    );
                }
                SearchLine::Filter { group, filter } => {
                    let f = &o.groups[group].filters[filter];
                    let x = put(buf, list.x + 3, y, right, &f.column, st.fg(t.action_ink));
                    let x = put(buf, x + 1, y, right, op_text(f.op), st.fg(t.ink_muted));
                    let x = put(buf, x + 1, y, right, &f.value, st.fg(t.parameter));
                    put(
                        buf,
                        x + GAP,
                        y,
                        right,
                        &rows_text(f.rows),
                        st.fg(t.ink_muted),
                    );
                }
                SearchLine::Columns { group } => {
                    let g = &o.groups[group];
                    let (shown, widths) = &columns[group];
                    let mut x = list.x + 3;
                    for (&i, w) in shown.iter().zip(widths) {
                        put(buf, x, y, right, &g.columns[i], bold.bg(bg));
                        x = x.saturating_add(w + GAP);
                    }
                }
                SearchLine::Row { group, row } => {
                    let g = &o.groups[group];
                    let (shown, widths) = &columns[group];
                    let mut x = list.x + 3;
                    for (&i, w) in shown.iter().zip(widths) {
                        match cell(g, &g.rows[row], i) {
                            Shown::Text(text) => {
                                put(buf, x, y, right, &text, st.fg(t.ink));
                            }
                            Shown::Hatch(reason) => {
                                let hx = put(buf, x, y, right, HATCH, st.fg(t.control));
                                put(buf, hx + 1, y, right, &reason, st.fg(t.ink_muted));
                            }
                        }
                        x = x.saturating_add(w + GAP);
                    }
                }
            }
        }
        scrollbar(
            buf,
            list.right() - 1,
            list.y,
            list.height,
            lines.len(),
            top,
            &t,
        );
        if let Some(v) = &mut self.search {
            v.top = top;
        }
        self.hits.body = Rect::new(list.x, list.y, list.width - 1, list.height);
        self.hits.body_first = top;
    }
}

/// The shown value of the column `i` of a row of a group, with the reason
/// of a null value from its column `<column>_reason`.
fn cell(g: &SearchGroup, row: &[Value], i: usize) -> Shown {
    let v = row.get(i).unwrap_or(&Value::Null);
    let reason_column = format!("{}_reason", g.columns[i]);
    let reason = g
        .columns
        .iter()
        .position(|c| *c == reason_column)
        .and_then(|r| row.get(r))
        .filter(|r| v.is_null() && !r.is_null());
    Shown::of(v, reason)
}
