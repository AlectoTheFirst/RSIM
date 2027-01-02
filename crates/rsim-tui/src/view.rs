//! The drawing of the screen: the tab row, the main area with the table
//! list, the table view, the twin list, the query view, the claim catalog,
//! the claim view, the difference view, the topology view or the search
//! view, the row panel at the right, the key line, the gauge row and the
//! command palette.

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Widget};
use serde_json::Value;
use tachyonfx::ColorSpace;

use crate::app::{self, App, Focus, Hits, Item, Lines, Screen};
use crate::theme::{Depth, nearest};

/// The hatch of a value that is not known or not available.
pub const HATCH: &str = "╱╱╱";

/// The cells of a bar of `top` at the largest value.
pub const BAR: usize = 20;

/// The gap between 2 columns.
pub(crate) const GAP: u16 = 2;

/// The width of the sidebar of the table groups.
pub const SIDEBAR_W: u16 = 36;

/// The keys of all views: the key, the view and the action name.
pub const KEY_LIST: &[(&str, &str, &str)] = &[
    ("Up Down", "all", "move"),
    ("PageUp PageDown", "all", "move by 10"),
    ("Home End", "all", "first and last"),
    ("1 to 5", "all", "tabs"),
    ("T", "all", "tables"),
    ("w", "all", "twins"),
    ("L", "all", "load newest"),
    (":", "all", "command"),
    ("?", "all", "keys"),
    ("q", "all", "quit"),
    ("Enter", "tables", "open"),
    ("f", "tables", "filter"),
    ("/", "tables", "search"),
    ("Esc", "tables", "clear filter"),
    ("Enter", "table", "open"),
    ("Space", "table", "row"),
    ("Tab", "table", "next form"),
    ("Shift Tab", "table", "previous form"),
    ("Left Right", "table", "column"),
    ("f", "table", "filter"),
    ("s", "table", "sort"),
    ("n", "table", "next page"),
    ("N", "table", "previous page"),
    ("e", "table", "export"),
    ("Esc", "table", "back"),
    ("Enter", "row", "open"),
    ("Esc", "row", "close"),
    ("Enter", "twins", "select"),
    ("Esc", "twins", "back"),
    ("Enter", "paths", "open"),
    ("Tab", "query", "next region"),
    ("Shift Tab", "query", "previous region"),
    ("p", "query", "replay or pause"),
    (".", "query", "next replay step"),
    (",", "query", "previous replay step"),
    ("Esc", "query", "back"),
    ("Enter", "hops", "step"),
    ("Up Down", "step", "scroll"),
    ("Esc", "step", "close"),
    ("Enter", "command", "run"),
    ("Tab", "command", "complete"),
    ("Up Down", "command", "history"),
    ("Esc", "command", "cancel"),
    ("Enter", "claims", "run"),
    ("Esc", "claims", "back"),
    ("Space", "claim", "row"),
    ("d", "claim", "diff"),
    ("Esc", "claim", "back"),
    ("n", "diff", "next page"),
    ("N", "diff", "previous page"),
    ("Esc", "diff", "back"),
    ("Enter", "map", "open device"),
    ("p", "map", "replay or pause"),
    (".", "map", "next replay step"),
    (",", "map", "previous replay step"),
    ("Esc", "map", "back"),
    ("Enter", "search", "open"),
    ("Esc", "search", "back"),
];

/// The text of a value: a text as itself, a list as its items joined by
/// `, `, and null as `null`.
pub fn plain(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(a) => a.iter().map(plain).collect::<Vec<_>>().join(", "),
        Value::Object(_) => v.to_string(),
    }
}

/// The display width of a text.
pub fn width(s: &str) -> usize {
    Span::raw(s).width()
}

/// The text of a cell, or the text after the hatch of a null value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shown {
    Text(String),
    Hatch(String),
}

impl Shown {
    pub fn of(v: &Value, reason: Option<&Value>) -> Shown {
        match v {
            Value::Null => Shown::Hatch(reason.map_or_else(|| "not available".into(), plain)),
            _ => Shown::Text(plain(v)),
        }
    }

    pub fn width(&self) -> usize {
        match self {
            Shown::Text(t) => width(t),
            Shown::Hatch(t) => width(HATCH) + 1 + width(t),
        }
    }
}

pub(crate) fn put(buf: &mut Buffer, x: u16, y: u16, right: u16, text: &str, style: Style) -> u16 {
    if x >= right {
        return x;
    }
    buf.set_stringn(x, y, text, usize::from(right - x), style).0
}

/// Draws a shown value and gives the x after it.
fn put_shown(
    buf: &mut Buffer,
    x: u16,
    y: u16,
    right: u16,
    shown: &Shown,
    text: Style,
    t: &crate::theme::Theme,
) -> u16 {
    match shown {
        Shown::Text(s) => put(buf, x, y, right, s, text),
        Shown::Hatch(s) => {
            let x = put(buf, x, y, right, HATCH, text.fg(t.control));
            let x = put(buf, x, y, right, " ", text);
            put(buf, x, y, right, s, text.fg(t.ink_muted))
        }
    }
}

/// The text cut into lines of at most `w` cells.
pub(crate) fn wrap(text: &str, w: usize) -> Vec<String> {
    let w = w.max(1);
    let mut out = vec![String::new()];
    let mut used = 0;
    for ch in text.chars() {
        let cw = width(ch.encode_utf8(&mut [0; 4]));
        if used + cw > w && used > 0 {
            out.push(String::new());
            used = 0;
        }
        if let Some(l) = out.last_mut() {
            l.push(ch);
        }
        used += cw;
    }
    out
}

/// The index of the first row on the screen that keeps `at` on a screen of
/// `rows` rows.
pub(crate) fn scrolled(top: usize, at: usize, rows: usize) -> usize {
    if rows == 0 {
        return at;
    }
    if at < top {
        at
    } else if at >= top + rows {
        at + 1 - rows
    } else {
        top
    }
}

/// Draws a scrollbar in the column `x` from `y` for `rows` rows of `n`
/// rows with the first row `top`.
pub(crate) fn scrollbar(
    buf: &mut Buffer,
    x: u16,
    y: u16,
    rows: u16,
    n: usize,
    top: usize,
    t: &crate::theme::Theme,
) {
    let h = usize::from(rows);
    if n <= h || h == 0 {
        return;
    }
    let size = (h * h / n).max(1);
    let at = top * (h - size) / (n - h);
    for i in 0..h {
        let (sym, fg) = if i >= at && i < at + size {
            ("┃", t.control)
        } else {
            ("│", t.rule)
        };
        buf.set_string(x, y + i as u16, sym, Style::new().fg(fg));
    }
}

impl App {
    /// Fades the background of each row of `rows` from `selected` to its
    /// colour, at the time of the fade of the changed rows. The foreground
    /// stays.
    pub(crate) fn fade_rows(&self, buf: &mut Buffer, rows: &[Rect]) {
        let Some(timer) = self.fade else {
            return;
        };
        let t = self.theme;
        for row in rows {
            let area = row.intersection(buf.area);
            if area.is_empty() {
                continue;
            }
            let mut tmp = Buffer::empty(area);
            for y in area.top()..area.bottom() {
                for x in area.left()..area.right() {
                    if let (Some(src), Some(dst)) = (buf.cell((x, y)), tmp.cell_mut((x, y))) {
                        *dst = src.clone();
                    }
                }
            }
            let mut fx = tachyonfx::fx::fade_from(t.ink, t.selected, timer)
                .with_color_space(ColorSpace::Rgb);
            let _ = fx.process(tachyonfx::Duration::ZERO, &mut tmp, area);
            for y in area.top()..area.bottom() {
                for x in area.left()..area.right() {
                    if let (Some(src), Some(dst)) = (tmp.cell((x, y)), buf.cell_mut((x, y))) {
                        dst.bg = match (src.bg, t.depth) {
                            (Color::Rgb(r, g, b), Depth::Indexed) => {
                                Color::Indexed(nearest(r, g, b))
                            }
                            (c, _) => c,
                        };
                    }
                }
            }
        }
    }

    pub(crate) fn block(&self, title: &str, focused: bool) -> Block<'static> {
        let t = &self.theme;
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(if focused { t.action } else { t.rule }))
            .style(Style::new().bg(t.surface).fg(t.ink))
            .title(Line::styled(
                format!(" {title} "),
                Style::new().fg(t.ink).add_modifier(Modifier::BOLD),
            ))
    }

    /// Draws the screen.
    pub fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let cursor = self.draw_buffer(f.buffer_mut(), area);
        if let Some(c) = cursor {
            f.set_cursor_position(c);
        }
    }

    /// Draws the screen on a buffer and gives the cursor of the command
    /// line.
    pub fn draw_buffer(&mut self, buf: &mut Buffer, area: Rect) -> Option<(u16, u16)> {
        let t = self.theme;
        buf.set_style(area, Style::new().bg(t.ground).fg(t.ink));
        self.hits = Hits::default();
        self.panel_rows.clear();
        if area.height < 5 || area.width < 24 {
            return None;
        }
        let top = Rect::new(area.x, area.y, area.width, 1);
        // Keep one editable row between the borders on a five-line terminal.
        let compact = area.height == 5;
        let footer = if compact { 1 } else { 2 };
        let main = Rect::new(area.x, area.y + 1, area.width, area.height - 1 - footer);
        let row = |i: u16| Rect::new(area.x, area.y + area.height - footer + i, area.width, 1);
        let tables = matches!(self.screen, Screen::Tables | Screen::Table) && main.width >= 80;
        let side_w = if tables {
            SIDEBAR_W.min(main.width / 2)
        } else {
            0
        };
        let side = Rect::new(main.x, main.y, side_w, main.height);
        let main_all = main;
        let main = Rect::new(main.x + side_w, main.y, main.width - side_w, main.height);
        let panel_w = (main.width / 2)
            .clamp(32, 64)
            .min(main.width.saturating_sub(24));
        let below = self.screen == Screen::Table && main.height >= 30;
        let with_panel = self.panel.is_some()
            && matches!(self.screen, Screen::Table | Screen::Claim)
            && (below || panel_w >= 16);
        let panel_h = main.height * 2 / 5;
        let left = match (with_panel, below) {
            (true, true) => Rect::new(main.x, main.y, main.width, main.height - panel_h),
            (true, false) => Rect::new(main.x, main.y, main.width - panel_w, main.height),
            _ => main,
        };
        match self.screen {
            Screen::Tables if tables => {
                let focus = self.focus;
                self.focus = Focus::Panel;
                if self.view.is_some() {
                    self.draw_table(buf, left);
                } else {
                    self.draw_empty(buf, left, "Table", "no table");
                }
                self.focus = focus;
                self.draw_list(buf, side, true);
            }
            Screen::Table if tables => {
                let focus = self.focus;
                self.focus = Focus::Panel;
                self.draw_list(buf, side, true);
                self.focus = focus;
                self.draw_table(buf, left);
            }
            Screen::Tables => self.draw_list(buf, left, false),
            Screen::Table => self.draw_table(buf, left),
            Screen::Twins => self.draw_twins(buf, left),
            Screen::Query => self.draw_query(buf, left),
            Screen::Claims => self.draw_claims(buf, left),
            Screen::Claim => self.draw_claim(buf, left),
            Screen::Diff => self.draw_diff(buf, left),
            Screen::Topology => self.draw_topology(buf, left),
            Screen::Search => self.draw_search(buf, left),
        }
        if with_panel && below {
            let r = Rect::new(main.x, main.bottom() - panel_h, main.width, panel_h);
            self.draw_sliding_panel(buf, r);
        } else if with_panel {
            let right = Rect::new(main.x + main.width - panel_w, main.y, panel_w, main.height);
            self.draw_sliding_panel(buf, right);
        }
        let main = main_all;
        self.draw_top(buf, top);
        if compact && (self.error.is_some() || self.note.is_some()) {
            self.draw_gauge(buf, row(0));
        } else {
            self.draw_keys(buf, row(0));
            if !compact {
                self.draw_gauge(buf, row(1));
            }
        }
        if self.keys_open {
            self.draw_key_list(buf, main);
        }
        let form = (self.screen == Screen::Query && self.form.active && self.form.open)
            .then_some(self.form.cursor_at)
            .flatten();
        self.draw_palette(buf, main).or(form)
    }

    /// Draws the table list: in the sidebar the group of the first table of
    /// each group and the names, else the names and the descriptions.
    fn draw_list(&mut self, buf: &mut Buffer, area: Rect, sidebar: bool) {
        let t = self.theme;
        let mut block = self.block("Tables", self.focus == Focus::Main);
        if !self.list_filter.is_empty() {
            block = block.title_top(
                Line::styled(
                    format!(" {} ", self.list_filter),
                    Style::new().fg(t.parameter),
                )
                .right_aligned(),
            );
        }
        let inner = block.inner(area);
        block.render(area, buf);
        let names: Vec<(String, String)> = self
            .listed()
            .iter()
            .map(|e| (e.name.clone(), e.description.clone()))
            .collect::<Vec<_>>()
            .into_iter()
            .scan(None, |last: &mut Option<&'static str>, (name, desc)| {
                if !sidebar {
                    return Some((name, desc));
                }
                let (_, group) = crate::catalog::table_group(&name);
                let first = *last != Some(group);
                *last = Some(group);
                Some((
                    if first {
                        group.to_string()
                    } else {
                        String::new()
                    },
                    name,
                ))
            })
            .collect();
        if inner.height == 0 || inner.width < 2 {
            return;
        }
        if names.is_empty() && self.catalog.is_some() {
            put(
                buf,
                inner.x + 1,
                inner.y,
                inner.right(),
                "no table",
                Style::new().fg(t.ink_muted),
            );
            return;
        }
        let rows = usize::from(inner.height);
        self.list_selected = self.list_selected.min(names.len().saturating_sub(1));
        self.list_top = scrolled(self.list_top, self.list_selected, rows);
        let name_w = names.iter().map(|(n, _)| width(n)).max().unwrap_or(0) as u16;
        let right = inner.right() - 1;
        for (k, (name, desc)) in names.iter().enumerate().skip(self.list_top).take(rows) {
            let y = inner.y + (k - self.list_top) as u16;
            let bg = if k == self.list_selected {
                t.selected
            } else if k % 2 == 1 {
                t.raise
            } else {
                t.surface
            };
            buf.set_style(
                Rect::new(inner.x, y, inner.width - 1, 1),
                Style::new().bg(bg),
            );
            let s = Style::new().bg(bg);
            let (first, second) = if sidebar {
                (t.ink_muted, t.ink)
            } else {
                (t.ink, t.ink_muted)
            };
            let x = put(buf, inner.x + 1, y, right, name, s.fg(first));
            let x = x.max(inner.x + 1 + name_w) + GAP;
            put(buf, x, y, right, desc, s.fg(second));
        }
        scrollbar(
            buf,
            inner.right() - 1,
            inner.y,
            inner.height,
            names.len(),
            self.list_top,
            &t,
        );
        self.hits.body = Rect::new(inner.x, inner.y, inner.width - 1, inner.height);
        self.hits.body_first = self.list_top;
    }

    fn draw_twins(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let block = self.block("Twins", self.focus == Focus::Main);
        let inner = block.inner(area);
        block.render(area, buf);
        let Some(list) = self.twins.clone() else {
            return;
        };
        if inner.height < 2 {
            return;
        }
        let head = ["Twin", "Held", "Newest", "Loading", "Reload error"];
        let rows: Vec<[String; 5]> = list
            .twins
            .iter()
            .map(|e| {
                let error = e
                    .reload_error
                    .as_ref()
                    .and_then(|v| v.get("detail"))
                    .map(plain)
                    .unwrap_or_default();
                [
                    e.id.clone(),
                    e.held.clone().unwrap_or_default(),
                    e.newest.clone().unwrap_or_default(),
                    e.loading.clone().unwrap_or_default(),
                    error,
                ]
            })
            .collect();
        let mut widths: Vec<u16> = head.iter().map(|h| width(h) as u16).collect();
        for r in &rows {
            for (i, c) in r.iter().enumerate() {
                widths[i] = widths[i].max(width(c) as u16);
            }
        }
        let right = inner.right() - 1;
        let mut x = inner.x + 1;
        let bold = Style::new().fg(t.ink).add_modifier(Modifier::BOLD);
        for (i, h) in head.iter().enumerate() {
            put(buf, x, inner.y, right, h, bold);
            x += widths[i] + GAP;
        }
        let body = usize::from(inner.height - 1);
        self.twin_selected = self.twin_selected.min(rows.len().saturating_sub(1));
        for (k, r) in rows.iter().enumerate().take(body) {
            let y = inner.y + 1 + k as u16;
            let bg = if k == self.twin_selected {
                t.selected
            } else if k % 2 == 1 {
                t.raise
            } else {
                t.surface
            };
            buf.set_style(
                Rect::new(inner.x, y, inner.width - 1, 1),
                Style::new().bg(bg),
            );
            let mut x = inner.x + 1;
            for (i, c) in r.iter().enumerate() {
                let mut s = Style::new().bg(bg).fg(if i == 4 { t.drop } else { t.ink });
                if i == 0 && self.chosen.as_deref() == Some(c.as_str()) {
                    s = s.add_modifier(Modifier::BOLD);
                }
                put(buf, x, y, right, c, s);
                x += widths[i] + GAP;
            }
        }
        self.hits.body = Rect::new(inner.x, inner.y + 1, inner.width - 1, inner.height - 1);
        self.hits.body_first = 0;
    }

    fn draw_table(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let focused = self.focus == Focus::Main;
        let Some(v) = self.view.clone() else {
            return;
        };
        let mut block = self.block(&v.table, focused);
        if let (Some(g), crate::command::Form::Show) = (&v.grid, &v.form)
            && let Some(total) = g.total
            && !g.rows.is_empty()
        {
            let first = v.start() + 1;
            let last = v.start() + g.rows.len();
            block = block.title_top(
                Line::styled(
                    format!(" {first}-{last} of {total} "),
                    Style::new().fg(t.ink_muted),
                )
                .right_aligned(),
            );
        }
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height < 3 || inner.width < 4 {
            return;
        }
        let right = inner.right() - 1;
        let mut y = inner.y;
        // The tabs of the forms.
        let column = v.grid.as_ref().and_then(|g| g.columns.get(v.col).cloned());
        let mut x = inner.x + 1;
        for f in app::forms(&v.form, column) {
            let current = f == v.form;
            let s = if current {
                Style::new()
                    .fg(t.action_ink)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else {
                Style::new().fg(t.ink_muted)
            };
            x = put(buf, x, y, right, f.verb(), s) + GAP;
        }
        y += 1;
        let flags = match v.form {
            crate::command::Form::Show => v.sel.flags(),
            _ => crate::command::Sel::filtered(v.sel.filters.clone()).flags(),
        };
        if !flags.is_empty() {
            put(
                buf,
                inner.x + 1,
                y,
                right,
                &flags,
                Style::new().fg(t.parameter),
            );
            y += 1;
        }
        let Some(g) = &v.grid else {
            return;
        };
        if y >= inner.bottom() {
            return;
        }
        let shown: Vec<Vec<Shown>> = g
            .rows
            .iter()
            .map(|row| {
                g.columns
                    .iter()
                    .enumerate()
                    .map(|(i, name)| {
                        let value = row.get(i).unwrap_or(&Value::Null);
                        Shown::of(value, app::reason_of(g, row, name).as_ref())
                    })
                    .collect()
            })
            .collect();
        let mut widths: Vec<u16> = g.columns.iter().map(|c| width(c) as u16).collect();
        for r in &shown {
            for (i, s) in r.iter().enumerate() {
                let w = s.width() + if g.bar == Some(i) { BAR + 1 } else { 0 };
                widths[i] = widths[i].max(w as u16);
            }
        }
        let cols = app::shown_columns(g);
        let at = cols.iter().position(|&i| i == v.col).unwrap_or(0);
        let avail = right.saturating_sub(inner.x + 1);
        let mut left = v.left.min(at);
        while left < at {
            let used = cols[left..=at].iter().fold(0u16, |a, &i| {
                a.saturating_add(widths[i].saturating_add(GAP))
            });
            if used <= avail {
                break;
            }
            left += 1;
        }
        // The header row.
        let head = Style::new().fg(t.ink).add_modifier(Modifier::BOLD);
        let mut x = inner.x + 1;
        for &i in cols.iter().skip(left) {
            if x >= right {
                break;
            }
            put(buf, x, y, right, &g.columns[i], head);
            x = x.saturating_add(widths[i] + GAP);
        }
        y += 1;
        let body_rows = inner.bottom().saturating_sub(y);
        if g.rows.is_empty() {
            put(
                buf,
                inner.x + 1,
                y,
                right,
                "no rows",
                Style::new().fg(t.ink_muted),
            );
        }
        let top = scrolled(v.top, v.row, usize::from(body_rows));
        let max_bar = g.bar.map(|b| {
            g.rows
                .iter()
                .filter_map(|r| r.get(b).and_then(Value::as_f64))
                .fold(0.0_f64, f64::max)
        });
        for (k, row) in shown
            .iter()
            .enumerate()
            .skip(top)
            .take(usize::from(body_rows))
        {
            let ry = y + (k - top) as u16;
            let selected = k == v.row;
            let bg = if selected {
                t.selected
            } else if k % 2 == 1 {
                t.raise
            } else {
                t.surface
            };
            buf.set_style(
                Rect::new(inner.x, ry, inner.width - 1, 1),
                Style::new().bg(bg),
            );
            let mut x = inner.x + 1;
            for &i in cols.iter().skip(left) {
                if x >= right {
                    break;
                }
                let s = &row[i];
                let mut style = Style::new().bg(bg).fg(t.ink);
                if selected && i == v.col && focused {
                    style = style.fg(t.action_ink).add_modifier(Modifier::BOLD);
                }
                let mut cx = x;
                if g.bar == Some(i) {
                    let value = g.rows[k].get(i).and_then(Value::as_f64).unwrap_or(0.0);
                    let max = max_bar.unwrap_or(0.0);
                    let n = if max > 0.0 {
                        ((value / max) * BAR as f64).round() as usize
                    } else {
                        0
                    };
                    let bar = "█".repeat(n.min(BAR));
                    put(buf, cx, ry, right, &bar, style.fg(t.forward));
                    cx = cx.saturating_add((BAR + 1) as u16);
                }
                put_shown(buf, cx, ry, right, s, style, &t);
                x = x.saturating_add(widths[i] + GAP);
            }
        }
        scrollbar(buf, inner.right() - 1, y, body_rows, g.rows.len(), top, &t);
        let changed: Vec<Rect> = v
            .changed
            .iter()
            .filter(|&&k| k != v.row && (top..top + usize::from(body_rows)).contains(&k))
            .map(|&k| Rect::new(inner.x, y + (k - top) as u16, inner.width - 1, 1))
            .collect();
        self.fade_rows(buf, &changed);
        if let Some(view) = &mut self.view {
            view.left = left;
            view.top = top;
        }
        self.hits.body = Rect::new(inner.x, y, inner.width - 1, body_rows);
        self.hits.body_first = top;
    }

    /// Draws the panel. While the panel slides in, its frame is drawn off
    /// the screen and moved left by the alpha of the slide.
    fn draw_sliding_panel(&mut self, buf: &mut Buffer, area: Rect) {
        let alpha = self.slide.as_ref().map_or(1.0, |s| s.alpha());
        let offset = ((1.0 - alpha.clamp(0.0, 1.0)) * f32::from(area.width)).round() as u16;
        let local = Rect::new(0, 0, area.width, area.height);
        let mut tmp = Buffer::empty(local);
        let rows = self.draw_panel(&mut tmp, local);
        for y in 0..area.height {
            for x in 0..area.width.saturating_sub(offset) {
                if let (Some(src), Some(dst)) = (
                    tmp.cell((x, y)).cloned(),
                    buf.cell_mut((area.x + offset + x, area.y + y)),
                ) {
                    *dst = src;
                }
            }
        }
        let inner = Rect::new(
            area.x + 1,
            area.y + 1,
            area.width - 2,
            area.height.saturating_sub(2),
        );
        self.hits.panel = inner;
        self.panel_rows = rows;
    }

    /// Draws the row panel on a buffer at `area` and gives the item index
    /// of each row inside the border.
    fn draw_panel(&mut self, buf: &mut Buffer, area: Rect) -> Vec<usize> {
        let t = self.theme;
        let Some(p) = self.panel.clone() else {
            return Vec::new();
        };
        let block = self.block(&p.title, self.focus == Focus::Panel);
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height == 0 || inner.width < 8 {
            return Vec::new();
        }
        let label_w = p
            .items
            .iter()
            .filter_map(|i| match i {
                Item::Value { column, .. } => Some(width(column)),
                _ => None,
            })
            .max()
            .unwrap_or(0)
            .min(usize::from(inner.width) / 3);
        let value_w = usize::from(inner.width).saturating_sub(label_w + 3);
        // Each line: the item index and the spans of the line.
        let mut lines: Vec<(usize, Vec<(String, Style)>)> = Vec::new();
        let muted = Style::new().fg(t.ink_muted);
        let mut tables_head = false;
        let mut spans_head = false;
        for (i, item) in p.items.iter().enumerate() {
            match item {
                Item::Value {
                    column,
                    value,
                    reason,
                    go,
                } => {
                    let label = format!("{column:<label_w$}");
                    let shown = Shown::of(value, reason.as_ref());
                    let ink = if go.is_some() { t.action_ink } else { t.ink };
                    let (first, rest) = match &shown {
                        Shown::Text(s) => (s.clone(), String::new()),
                        Shown::Hatch(s) => (HATCH.to_string(), s.clone()),
                    };
                    let text = if rest.is_empty() {
                        first.clone()
                    } else {
                        format!("{first} {rest}")
                    };
                    for (k, part) in wrap(&text, value_w).into_iter().enumerate() {
                        let lead = if k == 0 {
                            label.clone()
                        } else {
                            " ".repeat(label_w)
                        };
                        let style = match shown {
                            Shown::Hatch(_) => Style::new().fg(t.control),
                            Shown::Text(_) => Style::new().fg(ink),
                        };
                        lines.push((i, vec![(lead, muted), ("  ".into(), muted), (part, style)]));
                    }
                }
                Item::Table { go } => {
                    if !tables_head {
                        tables_head = true;
                        lines.push((
                            i,
                            vec![("Tables".into(), Style::new().add_modifier(Modifier::BOLD))],
                        ));
                    }
                    lines.push((i, vec![(go.table.clone(), Style::new().fg(t.action_ink))]));
                }
                Item::Span { span } => {
                    if !spans_head {
                        spans_head = true;
                        lines.push((
                            i,
                            vec![(
                                "Source lines".into(),
                                Style::new().add_modifier(Modifier::BOLD),
                            )],
                        ));
                    }
                    for part in wrap(span, usize::from(inner.width) - 2) {
                        lines.push((i, vec![(part, muted)]));
                    }
                    match p.lines.get(span) {
                        Some(Lines::Lines(ls)) => {
                            for (n, text) in ls {
                                let num = format!("{n:>5} ");
                                for (k, part) in
                                    wrap(text, usize::from(inner.width).saturating_sub(8))
                                        .into_iter()
                                        .enumerate()
                                {
                                    let lead = if k == 0 {
                                        num.clone()
                                    } else {
                                        " ".repeat(num.len())
                                    };
                                    lines.push((
                                        i,
                                        vec![(lead, muted), (part, Style::new().fg(t.ink))],
                                    ));
                                }
                            }
                        }
                        Some(Lines::Refused(e)) => {
                            for part in wrap(&format!("{HATCH} {e}"), usize::from(inner.width) - 2)
                            {
                                lines.push((i, vec![(part, Style::new().fg(t.control))]));
                            }
                        }
                        Some(Lines::Loading) | None => {}
                    }
                }
            }
        }
        let rows = usize::from(inner.height);
        let first_line = lines
            .iter()
            .position(|(i, _)| *i == p.selected)
            .unwrap_or(0);
        let last_line = lines
            .iter()
            .rposition(|(i, _)| *i == p.selected)
            .unwrap_or(0);
        let mut top = scrolled(p.top, first_line, rows);
        if last_line >= top + rows && last_line - first_line < rows {
            top = last_line + 1 - rows;
        }
        if let Some(panel) = &mut self.panel {
            panel.top = top;
        }
        let right = inner.right() - 1;
        let mut map = Vec::new();
        for (k, (item, spans)) in lines.iter().enumerate().skip(top).take(rows) {
            let y = inner.y + (k - top) as u16;
            let selected = *item == p.selected && self.focus == Focus::Panel;
            let bg = if selected { t.selected } else { t.surface };
            buf.set_style(Rect::new(inner.x, y, inner.width, 1), Style::new().bg(bg));
            let mut x = inner.x + 1;
            for (text, style) in spans {
                x = put(buf, x, y, right, text, style.bg(bg));
            }
            map.push(*item);
        }
        scrollbar(
            buf,
            inner.right() - 1,
            inner.y,
            inner.height,
            lines.len(),
            top,
            &t,
        );
        map
    }

    fn draw_keys(&self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let right = area.right();
        let mut x = area.x + 1;
        for (k, a) in self.keys() {
            x = put(
                buf,
                x,
                area.y,
                right,
                k,
                Style::new().fg(t.action_ink).add_modifier(Modifier::BOLD),
            );
            x = put(buf, x, area.y, right, " ", Style::new());
            x = put(buf, x, area.y, right, a, Style::new().fg(t.ink_muted));
            x = x.saturating_add(GAP + 1);
        }
    }

    /// The load mark: a segment of 3 cells that moves along a track of 10
    /// cells, one cell each 60 ms. With no motion, the segment stays at the
    /// start.
    pub(crate) fn draw_load_mark(&self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let track = usize::from(area.width);
        let seg = 3;
        let at = if self.motion {
            (self.busy.as_millis() / 60) as usize % (track + seg)
        } else {
            seg
        };
        for i in 0..track {
            let on = i < at && i + seg >= at;
            let (sym, fg) = if on {
                ("━", t.action)
            } else {
                ("─", t.rule)
            };
            buf.set_string(
                area.x + i as u16,
                area.y,
                sym,
                Style::new().fg(fg).bg(t.ground),
            );
        }
    }

    fn draw_key_list(&self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let key_w = KEY_LIST
            .iter()
            .map(|(k, _, _)| width(k))
            .max()
            .unwrap_or(0)
            .max(3) as u16;
        let view_w = KEY_LIST
            .iter()
            .map(|(_, v, _)| width(v))
            .max()
            .unwrap_or(0)
            .max(4) as u16;
        let act_w = KEY_LIST
            .iter()
            .map(|(_, _, a)| width(a))
            .max()
            .unwrap_or(0)
            .max(6) as u16;
        let w = (key_w + view_w + act_w + 2 * GAP + 5).min(area.width);
        let h = (KEY_LIST.len() as u16 + 3).min(area.height);
        let r = Rect::new(
            area.x + (area.width - w) / 2,
            area.y + (area.height - h) / 2,
            w,
            h,
        );
        Clear.render(r, buf);
        let block = self.block("Keys", true);
        let inner = block.inner(r);
        block.render(r, buf);
        if inner.height == 0 {
            return;
        }
        let right = inner.right();
        let head = Style::new().fg(t.ink).add_modifier(Modifier::BOLD);
        let cols = [
            inner.x + 1,
            inner.x + 1 + key_w + GAP,
            inner.x + 1 + key_w + view_w + 2 * GAP,
        ];
        for (x, h) in cols.iter().zip(["Key", "View", "Action"]) {
            put(buf, *x, inner.y, right, h, head);
        }
        let rows = usize::from(inner.height) - 1;
        let top = self.keys_top.min(KEY_LIST.len().saturating_sub(rows));
        for (k, (key, view, action)) in KEY_LIST.iter().skip(top).take(rows).enumerate() {
            let y = inner.y + 1 + k as u16;
            put(
                buf,
                cols[0],
                y,
                right,
                key,
                Style::new().fg(t.action_ink).add_modifier(Modifier::BOLD),
            );
            put(buf, cols[1], y, right, view, Style::new().fg(t.ink_muted));
            put(buf, cols[2], y, right, action, Style::new().fg(t.ink));
        }
        scrollbar(
            buf,
            inner.right() - 1,
            inner.y + 1,
            inner.height - 1,
            KEY_LIST.len(),
            top,
            &t,
        );
    }
}
