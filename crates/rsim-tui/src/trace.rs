//! The drawing of the query view: the path list or the part table, the hop
//! list of the selected path with its reply, and the step panel at the
//! right.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::Widget;

use crate::answer::{Answer, Entry, FieldText, PathRef};
use crate::app::App;
use crate::query::{HopRow, QueryHits, QueryView, Region, StepPanel};
use crate::theme::Theme;
use crate::view::{GAP, HATCH, put, scrollbar, scrolled, width, wrap};

/// The largest number of rows of the path list on the screen.
pub const PATH_ROWS: u16 = 8;

/// The mark of a step on the line of a path.
pub const MARK: &str = "●";

/// The mark of the packet replay.
pub const REPLAY_MARK: &str = "◉";

/// The fork of the line at the alternative of a forwarding choice.
pub const FORK: &str = "╮";

/// The branch of the line at the copy of a flood.
pub const COPY: &str = "┤";

/// A cell of a row: its text and its style.
pub(crate) type Cell = (String, Style);

/// A row of a list: cells in the columns, or one text over the row.
pub(crate) enum Row {
    Cells(Vec<Cell>),
    Span(Cell),
}

/// The text and the style of an outcome. `unknown` has a dashed outline.
pub fn outcome(kind: &str, t: &Theme) -> (String, Style) {
    match kind {
        "deliver" => (kind.into(), Style::new().fg(t.deliver)),
        "drop" => (kind.into(), Style::new().fg(t.drop)),
        "unknown" => ("╎unknown╎".into(), Style::new().fg(t.ink_muted)),
        "forward" => (kind.into(), Style::new().fg(t.ink_muted)),
        _ => (kind.into(), Style::new().fg(t.ink)),
    }
}

/// Draws the head row and the rows of a list in `area`, with the row
/// `selected` on the colour `selected` and the other rows in alternate
/// shades, and gives the first row on the screen.
pub(crate) fn draw_list(
    buf: &mut Buffer,
    area: Rect,
    head: &[&str],
    rows: &[Row],
    selected: Option<usize>,
    top: usize,
    t: &Theme,
) -> usize {
    if area.height < 2 || area.width < 4 {
        return top;
    }
    let mut widths: Vec<usize> = head.iter().map(|h| width(h)).collect();
    for r in rows {
        if let Row::Cells(cells) = r {
            for (i, (text, _)) in cells.iter().enumerate() {
                if let Some(w) = widths.get_mut(i) {
                    *w = (*w).max(width(text));
                }
            }
        }
    }
    let right = area.right() - 1;
    let bold = Style::new().fg(t.ink).add_modifier(Modifier::BOLD);
    let mut x = area.x + 1;
    for (h, w) in head.iter().zip(&widths) {
        put(buf, x, area.y, right, h, bold);
        x = x.saturating_add(*w as u16 + GAP);
    }
    let body = usize::from(area.height - 1);
    let top = scrolled(top, selected.unwrap_or(0), body);
    for (k, r) in rows.iter().enumerate().skip(top).take(body) {
        let y = area.y + 1 + (k - top) as u16;
        let bg = if Some(k) == selected {
            t.selected
        } else if k % 2 == 1 {
            t.raise
        } else {
            t.surface
        };
        buf.set_style(Rect::new(area.x, y, area.width - 1, 1), Style::new().bg(bg));
        match r {
            Row::Cells(cells) => {
                let mut x = area.x + 1;
                for ((text, style), w) in cells.iter().zip(&widths) {
                    put(buf, x, y, right, text, style.bg(bg));
                    x = x.saturating_add(*w as u16 + GAP);
                }
            }
            Row::Span((text, style)) => {
                put(buf, area.x + 1, y, right, text, style.bg(bg));
            }
        }
    }
    scrollbar(
        buf,
        area.right() - 1,
        area.y + 1,
        area.height - 1,
        rows.len(),
        top,
        t,
    );
    top
}

/// The rows of the path list of a path answer.
fn path_rows(q: &QueryView, a: &Answer, t: &Theme) -> Vec<Row> {
    a.path_rows()
        .into_iter()
        .filter_map(|at| {
            let p = a.path(at)?;
            let leg = if at.reply.is_some() {
                t.reply
            } else {
                t.forward
            };
            let mark = if q.replay_on(at) { MARK } else { "" };
            Some(Row::Cells(vec![
                (mark.into(), Style::new().fg(leg)),
                (Answer::number(at), Style::new().fg(leg)),
                outcome(&p.verdict, t),
                (p.devices().join(" "), Style::new().fg(t.ink)),
                (p.place.clone().unwrap_or_default(), Style::new().fg(t.ink)),
                (p.reason.clone().unwrap_or_default(), Style::new().fg(t.ink)),
            ]))
        })
        .collect()
}

/// The rows of the part table of a set answer.
fn part_rows(q: &QueryView, a: &Answer, t: &Theme) -> Vec<Row> {
    a.paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let at = PathRef {
                forward: i,
                reply: None,
            };
            let mark = if q.replay_on(at) { MARK } else { "" };
            let fields = a
                .parts
                .iter()
                .find(|x| x.branch == p.index)
                .map(|x| {
                    x.fields
                        .iter()
                        .map(|(k, v)| format!("{k} {v}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            Row::Cells(vec![
                (mark.into(), Style::new().fg(t.forward)),
                (Answer::number(at), Style::new().fg(t.forward)),
                (fields, Style::new().fg(t.parameter)),
                outcome(&p.verdict, t),
                (p.place.clone().unwrap_or_default(), Style::new().fg(t.ink)),
                (p.reason.clone().unwrap_or_default(), Style::new().fg(t.ink)),
            ])
        })
        .collect()
}

/// The rows of the hop list and true if a hop has a text in the column
/// `Kind`.
fn hop_rows(q: &QueryView, t: &Theme) -> (Vec<Row>, bool) {
    let rows = q.hop_rows();
    let replay = q.replay_row();
    let kinds =
        (0..rows.len()).any(|i| q.hop_at(i).is_some_and(|(h, _)| !h.kind_text().is_empty()));
    let out = rows
        .iter()
        .enumerate()
        .map(|(i, r)| match r {
            HopRow::Head(text) => Row::Span((
                text.clone(),
                Style::new().fg(t.reply).add_modifier(Modifier::BOLD),
            )),
            HopRow::Note(text) => Row::Span((text.clone(), Style::new().fg(t.ink_muted))),
            HopRow::Forward(_) | HopRow::Reply(_) => {
                let Some((h, reply)) = q.hop_at(i) else {
                    return Row::Span((String::new(), Style::new()));
                };
                let leg = if reply { t.reply } else { t.forward };
                let branch = if h.choice.is_some() {
                    FORK
                } else if h.copy.is_some() {
                    COPY
                } else {
                    " "
                };
                let line = if replay == Some(i) {
                    (
                        format!("{REPLAY_MARK}{branch}"),
                        Style::new().fg(t.action_ink).add_modifier(Modifier::BOLD),
                    )
                } else {
                    (format!("{MARK}{branch}"), Style::new().fg(leg))
                };
                let mut cells = vec![
                    line,
                    (h.index.to_string(), Style::new().fg(t.ink_muted)),
                    (h.device.clone().unwrap_or_default(), Style::new().fg(t.ink)),
                    (h.function.clone(), Style::new().fg(t.ink)),
                ];
                if kinds {
                    cells.push((h.kind_text(), Style::new().fg(t.ink)));
                }
                cells.push(outcome(&h.outcome, t));
                cells.push((h.reason.clone(), Style::new().fg(t.ink)));
                Row::Cells(cells)
            }
        })
        .collect();
    (out, kinds)
}

/// The lines of the step panel: the spans of each line.
fn step_lines(p: &StepPanel, w: usize, t: &Theme) -> Vec<Vec<Cell>> {
    let muted = Style::new().fg(t.ink_muted);
    let mut lines: Vec<Vec<Cell>> = Vec::new();
    if let Some(e) = &p.error {
        for part in wrap(e, w) {
            lines.push(vec![(part, Style::new().fg(t.drop))]);
        }
    }
    let Some(entries) = &p.entries else {
        return lines;
    };
    let label_w = entries
        .iter()
        .filter_map(|e| match e {
            Entry::Field { label, .. } => Some(width(label)),
            _ => None,
        })
        .max()
        .unwrap_or(0)
        .min(w / 3);
    let value_w = w.saturating_sub(label_w + 2);
    for e in entries {
        match e {
            Entry::Head(text) => lines.push(vec![(
                text.clone(),
                Style::new().fg(t.ink).add_modifier(Modifier::BOLD),
            )]),
            Entry::Field { label, value } => {
                let lead = format!("{label:<label_w$}  ");
                match value {
                    FieldText::NotKnown => lines.push(vec![
                        (lead, muted),
                        (HATCH.into(), Style::new().fg(t.control)),
                        (" not known".into(), muted),
                    ]),
                    FieldText::Text(text) => {
                        for (k, part) in wrap(text, value_w).into_iter().enumerate() {
                            let lead = if k == 0 {
                                lead.clone()
                            } else {
                                " ".repeat(label_w + 2)
                            };
                            lines.push(vec![(lead, muted), (part, Style::new().fg(t.ink))]);
                        }
                    }
                }
            }
            Entry::Span(span) => {
                for part in wrap(span, w) {
                    lines.push(vec![(part, muted)]);
                }
            }
            Entry::Line(n, text) => {
                let num = format!("{n:>5} ");
                for (k, part) in wrap(text, w.saturating_sub(6)).into_iter().enumerate() {
                    let lead = if k == 0 { num.clone() } else { " ".repeat(6) };
                    lines.push(vec![(lead, muted), (part, Style::new().fg(t.ink))]);
                }
            }
            Entry::Refused(detail) => {
                for part in wrap(&format!("{HATCH} {detail}"), w) {
                    lines.push(vec![(part, Style::new().fg(t.control))]);
                }
            }
        }
    }
    lines
}

impl App {
    /// Draws the query view in `area`.
    pub(crate) fn draw_query(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let Some(q) = self.query.clone() else {
            return;
        };
        let panel_w = (area.width / 2)
            .clamp(32, 64)
            .min(area.width.saturating_sub(24));
        let with_panel = q.step.is_some() && panel_w >= 16;
        let left = if with_panel {
            Rect::new(area.x, area.y, area.width - panel_w, area.height)
        } else {
            area
        };
        let n = q.path_rows().len();
        let list_h = (n.min(usize::from(PATH_ROWS)) as u16 + 5)
            .min(left.height / 2)
            .max(5_u16.min(left.height));
        let top_area = Rect::new(left.x, left.y, left.width, list_h);
        let hop_area = Rect::new(
            left.x,
            left.y + list_h,
            left.width,
            left.height.saturating_sub(list_h),
        );
        let mut hits = QueryHits::default();

        // The path list or the part table.
        let title = if q.set { "Parts" } else { "Paths" };
        let block = self.block(title, q.region == Region::Paths);
        let inner = block.inner(top_area);
        block.render(top_area, buf);
        let mut list_top = q.list_top;
        if inner.height >= 3 && inner.width >= 4 {
            put(
                buf,
                inner.x + 1,
                inner.y,
                inner.right() - 1,
                &q.command(),
                Style::new().fg(t.parameter),
            );
            let body = Rect::new(inner.x, inner.y + 1, inner.width, inner.height - 1);
            if let Some(a) = &q.answer {
                let (head, rows) = if q.set {
                    (
                        ["", "Part", "Fields", "Outcome", "Place", "Reason"],
                        part_rows(&q, a, &t),
                    )
                } else {
                    (
                        ["", "Path", "Outcome", "Devices", "Place", "Reason"],
                        path_rows(&q, a, &t),
                    )
                };
                list_top = draw_list(buf, body, &head, &rows, Some(q.selected), q.list_top, &t);
                if rows.is_empty() {
                    let none = if q.set { "no part" } else { "no path" };
                    put(
                        buf,
                        body.x + 1,
                        body.y + 1,
                        body.right() - 1,
                        none,
                        Style::new().fg(t.ink_muted),
                    );
                }
                hits.paths = Rect::new(
                    body.x,
                    body.y + 1,
                    body.width - 1,
                    body.height.saturating_sub(1),
                );
                hits.paths_first = list_top;
            }
        }

        // The hop list of the selected path with its reply.
        let title = match q.selected_path() {
            Some(at) if q.set => format!("Part {}", at.forward + 1),
            Some(at) => format!("Path {}", at.forward + 1),
            None => "Steps".to_string(),
        };
        let block = self.block(&title, q.region == Region::Hops);
        let inner = block.inner(hop_area);
        block.render(hop_area, buf);
        let mut hop_top = q.hop_top;
        if inner.height >= 2 && inner.width >= 4 && q.answer.is_some() {
            let (rows, kinds) = hop_rows(&q, &t);
            let head: Vec<&str> = if kinds {
                vec![
                    "", "Step", "Device", "Function", "Kind", "Outcome", "Reason",
                ]
            } else {
                vec!["", "Step", "Device", "Function", "Outcome", "Reason"]
            };
            let selected = (!rows.is_empty()).then_some(q.hop);
            hop_top = draw_list(buf, inner, &head, &rows, selected, q.hop_top, &t);
            hits.hops = Rect::new(
                inner.x,
                inner.y + 1,
                inner.width - 1,
                inner.height.saturating_sub(1),
            );
            hits.hops_first = hop_top;
        }

        // The step panel.
        let mut step_top = None;
        if let (true, Some(p)) = (with_panel, &q.step) {
            let right = Rect::new(area.x + area.width - panel_w, area.y, panel_w, area.height);
            step_top = Some(self.draw_step(buf, right, p, q.region == Region::Step));
        }
        if let Some(view) = &mut self.query {
            view.list_top = list_top;
            view.hop_top = hop_top;
            view.hits = hits;
            if let (Some(top), Some(p)) = (step_top, &mut view.step) {
                p.top = top;
            }
        }
    }

    /// Draws the step panel at `area`, moved right by the remaining share
    /// of the slide, and gives its first line on the screen.
    fn draw_step(&self, buf: &mut Buffer, area: Rect, p: &StepPanel, focused: bool) -> usize {
        let t = self.theme;
        let alpha = self.slide.as_ref().map_or(1.0, |s| s.alpha());
        let offset = ((1.0 - alpha.clamp(0.0, 1.0)) * f32::from(area.width)).round() as u16;
        let local = Rect::new(0, 0, area.width, area.height);
        let mut tmp = Buffer::empty(local);
        let block = self.block(&p.title, focused);
        let inner = block.inner(local);
        block.render(local, &mut tmp);
        let mut top = p.top;
        if inner.height > 0 && inner.width >= 8 {
            let w = usize::from(inner.width) - 2;
            let lines = step_lines(p, w, &t);
            let rows = usize::from(inner.height);
            top = top.min(lines.len().saturating_sub(rows));
            let right = inner.right() - 1;
            for (k, spans) in lines.iter().skip(top).take(rows).enumerate() {
                let y = inner.y + k as u16;
                let mut x = inner.x + 1;
                for (text, style) in spans {
                    x = put(&mut tmp, x, y, right, text, style.bg(t.surface));
                }
            }
            scrollbar(
                &mut tmp,
                inner.right() - 1,
                inner.y,
                inner.height,
                lines.len(),
                top,
                &t,
            );
        }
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
        top
    }
}
