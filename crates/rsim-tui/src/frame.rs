//! The frame of the screen: the tab row with the instance, the twin and the
//! snapshot, the gauge row with the load and the replay progress, and the
//! command palette.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Clear, LineGauge, Widget};

use crate::app::{App, Focus, Job, LineKind, Screen};
use crate::command::Scope;
use crate::topology::Source;
use crate::view::{GAP, HATCH, put, width};

/// A tab of the top row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Trace,
    Topology,
    Tables,
    Claims,
    Changes,
}

/// The tabs in the order of the top row, with their names. The key of a tab
/// is its position from 1.
pub const TABS: [(Tab, &str); 5] = [
    (Tab::Trace, "Trace"),
    (Tab::Topology, "Topology"),
    (Tab::Tables, "Tables"),
    (Tab::Claims, "Claims"),
    (Tab::Changes, "Changes"),
];

/// The largest number of completions in the palette.
pub const PALETTE_ROWS: usize = 8;

/// The width of the gauge at the right of the gauge row.
const GAUGE_W: u16 = 30;

/// The tab of a screen.
pub fn tab_of(s: Screen) -> Tab {
    match s {
        Screen::Query => Tab::Trace,
        Screen::Topology => Tab::Topology,
        Screen::Tables | Screen::Table | Screen::Search | Screen::Twins => Tab::Tables,
        Screen::Claims | Screen::Claim => Tab::Claims,
        Screen::Diff => Tab::Changes,
    }
}

/// The position of a tab in `TABS`.
pub fn tab_index(t: Tab) -> usize {
    TABS.iter().position(|(x, _)| *x == t).unwrap_or(0)
}

impl App {
    /// Draws a block with a label in `ink-muted` for a tab with no content.
    pub(crate) fn draw_empty(&self, buf: &mut Buffer, area: Rect, title: &str, label: &str) {
        let block = self.block(title, self.focus == Focus::Main);
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height > 0 && inner.width > 2 {
            put(
                buf,
                inner.x + 1,
                inner.y,
                inner.right() - 1,
                label,
                Style::new().fg(self.theme.ink_muted),
            );
        }
    }

    /// Shows the last screen of a tab. The first visit of Topology opens
    /// the topology of the twin.
    pub fn select_tab(&mut self, tab: Tab) -> Vec<Job> {
        let here = tab_of(self.screen);
        self.tab_screens[tab_index(here)] = Some(self.screen);
        if here == tab {
            return Vec::new();
        }
        self.panel = None;
        self.focus = Focus::Main;
        self.slide = None;
        self.error = None;
        let screen = self.tab_screens[tab_index(tab)].unwrap_or(match tab {
            Tab::Trace => Screen::Query,
            Tab::Topology => Screen::Topology,
            Tab::Tables => Screen::Tables,
            Tab::Claims => Screen::Claims,
            Tab::Changes => Screen::Diff,
        });
        if screen == Screen::Topology && self.topology.is_none() {
            return self.open_topology(Source::Twin(Scope::default()));
        }
        if screen == Screen::Claims {
            self.claims_back = self.screen;
        }
        self.screen = screen;
        self.refresh_if_stale(screen)
    }

    /// Draws the tab row: the tabs at the left, and the instance, the twin,
    /// the snapshot, the scenario twin, a newer snapshot and a reload error
    /// at the right. A row with no room for all of them leaves out the
    /// instance.
    pub(crate) fn draw_top(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        buf.set_style(area, Style::new().bg(t.raise).fg(t.ink));
        let s = Style::new().bg(t.raise);
        let right = area.right();
        let current = tab_of(self.screen);
        let mut x = area.x + 1;
        // On narrow terminals scroll the tab strip far enough to keep the selection visible.
        let mut first = 0;
        let active = tab_index(current);
        let mut needed = TABS[..=active]
            .iter()
            .map(|(_, label)| width(label) + 5)
            .sum::<usize>();
        while first < active && needed > usize::from(area.width) {
            needed -= width(TABS[first].1) + 5;
            self.hits.tabs[first] = Rect::default();
            first += 1;
        }
        for (i, (tab, name)) in TABS.iter().enumerate().skip(first) {
            let start = x;
            let on = *tab == current;
            let bg = if on { t.selected } else { t.raise };
            let key = s.bg(bg).fg(t.action_ink).add_modifier(Modifier::BOLD);
            let label = if on {
                s.bg(bg).fg(t.ink).add_modifier(Modifier::BOLD)
            } else {
                s.bg(bg).fg(t.ink_muted)
            };
            x = put(buf, x, area.y, right, " ", s.bg(bg));
            x = put(buf, x, area.y, right, &(i + 1).to_string(), key);
            x = put(buf, x, area.y, right, " ", s.bg(bg));
            x = put(buf, x, area.y, right, name, label);
            x = put(buf, x, area.y, right, " ", s.bg(bg));
            self.hits.tabs[i] = Rect::new(start, area.y, x.saturating_sub(start), 1);
            x = x.saturating_add(1);
        }
        let mut parts: Vec<(String, Style)> = vec![(self.instance.clone(), s.fg(t.ink))];
        if let Some(c) = &self.chosen {
            parts.push((c.clone(), s.fg(t.ink)));
        }
        if let Some(p) = &self.pinned
            && Some(p) != self.chosen.as_ref()
        {
            parts.push((p.clone(), s.fg(t.ink_muted)));
        }
        if let Some(id) = self.scenario.as_ref().filter(|_| !self.layers.is_empty()) {
            parts.push((id.clone(), s.fg(t.parameter)));
        }
        if let Some(n) = &self.newer {
            parts.push((format!("newer {n}"), s.fg(t.action_ink)));
        }
        if self.twins.as_ref().and_then(|l| l.reload_error()).is_some() {
            parts.push((format!("{HATCH} reload error"), s.fg(t.control)));
        }
        let total = |parts: &[(String, Style)]| {
            parts.iter().map(|(p, _)| width(p)).sum::<usize>() + usize::from(GAP) * parts.len()
        };
        let room = usize::from(right.saturating_sub(x.saturating_add(GAP + 1)));
        if total(&parts) > room && parts.len() > 1 {
            parts.remove(0);
        }
        let total = total(&parts);
        let start = right
            .saturating_sub(total as u16 + 1)
            .max(x.saturating_add(GAP));
        let mut x = start;
        for (text, style) in &parts {
            x = put(buf, x, area.y, right, text, *style) + GAP;
        }
    }

    /// Draws the gauge row: the error or the note at the left, and at the
    /// right the load mark while a request runs, else the progress of the
    /// packet replay in the Trace and Topology tabs.
    pub(crate) fn draw_gauge(&self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let gauge_w = GAUGE_W.min(area.width / 3);
        let text_right = area.right().saturating_sub(gauge_w + GAP);
        if let Some(e) = &self.error {
            put(
                buf,
                area.x + 1,
                area.y,
                text_right,
                e,
                Style::new().fg(t.drop),
            );
        } else if let Some(n) = &self.note {
            put(
                buf,
                area.x + 1,
                area.y,
                text_right,
                n,
                Style::new().fg(t.ink_muted),
            );
        }
        if gauge_w < 12 {
            return;
        }
        let gauge = Rect::new(area.right() - gauge_w - 1, area.y, gauge_w, 1);
        if self.loading() {
            self.draw_load_mark(buf, Rect::new(gauge.right() - 10, area.y, 10, 1));
            return;
        }
        if !matches!(self.screen, Screen::Query | Screen::Topology) {
            return;
        }
        let Some(q) = &self.query else {
            return;
        };
        let (Some(r), n) = (&q.replay, q.replay_rows().len()) else {
            return;
        };
        if n == 0 {
            return;
        }
        let at = (r.at + 1).min(n);
        LineGauge::default()
            .ratio(at as f64 / n as f64)
            .label(format!("{at} of {n}"))
            .filled_style(Style::new().fg(t.action))
            .unfilled_style(Style::new().fg(t.rule))
            .style(Style::new().fg(t.ink_muted))
            .render(gauge, buf);
    }

    /// Draws the command palette over the top of `main` while the line has
    /// the focus: the input line and the completions. Gives the cursor.
    pub(crate) fn draw_palette(&self, buf: &mut Buffer, main: Rect) -> Option<(u16, u16)> {
        let t = self.theme;
        let (Focus::Line, Some((kind, edit))) = (self.focus, &self.line) else {
            return None;
        };
        let w = main.width.saturating_sub(4).min(100);
        if w < 12 || main.height < 3 {
            return None;
        }
        let rows = self.completions.len().min(PALETTE_ROWS) as u16;
        let body = if rows > 0 { 2 + rows } else { 1 };
        let h = (body + 2).min(main.height);
        let r = Rect::new(
            main.x + (main.width - w) / 2,
            main.y + (main.height - h).min(1),
            w,
            h,
        );
        Clear.render(r, buf);
        let title = match kind {
            LineKind::Command => "Command",
            LineKind::Filter => "Filter",
            LineKind::Device => "Device",
        };
        let block = self.block(title, true);
        let inner = block.inner(r);
        block.render(r, buf);
        if inner.height == 0 || inner.width < 4 {
            return None;
        }
        let right = inner.right().saturating_sub(1);
        let mut x = inner.x + 1;
        if *kind == LineKind::Command {
            x = put(buf, x, inner.y, right, ":", Style::new().fg(t.action_ink));
        }
        put(buf, x, inner.y, right, &edit.text, Style::new().fg(t.ink));
        let before: String = edit.text.chars().take(edit.cursor).collect();
        let cx = (x + width(&before) as u16).min(right);
        if rows > 0 && inner.height >= 3 {
            let line = "─".repeat(usize::from(inner.width));
            put(
                buf,
                inner.x,
                inner.y + 1,
                inner.right(),
                &line,
                Style::new().fg(t.rule),
            );
            for (k, c) in self
                .completions
                .iter()
                .take(usize::from(inner.height - 2))
                .enumerate()
            {
                put(
                    buf,
                    inner.x + 1,
                    inner.y + 2 + k as u16,
                    right,
                    c,
                    Style::new().fg(t.ink_muted),
                );
            }
        }
        Some((cx, inner.y))
    }
}
