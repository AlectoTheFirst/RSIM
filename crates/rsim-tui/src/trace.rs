//! The drawing of the query view: the path list or the part table, the hop
//! list of the selected path with its reply, and the step panel at the
//! right.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::Widget;

use crate::answer::{Answer, Entry, FieldText};
use crate::app::App;
use crate::ladder::{Ladder, Rung, ladder};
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

/// The mark of the source and of the end of a path in the ladder.
pub const END: char = '◆';

/// The width of the outcome bars in the Paths block.
pub const BARS_W: u16 = 30;

/// The cells of the longest outcome bar.
pub const BAR_CELLS: usize = 12;

/// The width of the Packet panel.
pub const PACKET_W: u16 = 40;

/// Draws a bar for each verdict with its count, the verdict of the filter
/// in bold on `selected`.
fn draw_bars(
    buf: &mut Buffer,
    area: Rect,
    outcomes: &[(String, usize)],
    filter: Option<&str>,
    t: &Theme,
) {
    let most = outcomes.iter().map(|(_, n)| *n).max().unwrap_or(1).max(1);
    let label_w = outcomes.iter().map(|(v, _)| width(v)).max().unwrap_or(0) as u16 + 1;
    let right = area.right();
    for (k, (verdict, n)) in outcomes.iter().enumerate().take(usize::from(area.height)) {
        let y = area.y + k as u16;
        let (text, style) = outcome(verdict, t);
        let style = if filter == Some(verdict.as_str()) {
            style.bg(t.selected).add_modifier(Modifier::BOLD)
        } else {
            style
        };
        put(buf, area.x + 1, y, right, &text, style);
        let cells = (n * BAR_CELLS).div_ceil(most).max(1);
        let x = put(
            buf,
            area.x + 1 + label_w,
            y,
            right,
            &"█".repeat(cells),
            Style::new().fg(style.fg.unwrap_or(t.ink)),
        );
        put(buf, x + 1, y, right, &n.to_string(), Style::new().fg(t.ink));
    }
}

/// A cell of a row: its text and its style.
pub(crate) type Cell = (String, Style);

/// A row of a list: cells in the columns, one text over the row, or the
/// spans of the first column and the cells of the other columns.
pub(crate) enum Row {
    Cells(Vec<Cell>),
    Span(Cell),
    Lead(Vec<Cell>, Vec<Cell>),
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
        let (lead, cells, first) = match r {
            Row::Cells(cells) => (0, cells, 0),
            Row::Lead(lead, cells) => (lead.iter().map(|(t, _)| width(t)).sum(), cells, 1),
            Row::Span(_) => continue,
        };
        if first == 1
            && let Some(w) = widths.first_mut()
        {
            *w = (*w).max(lead);
        }
        for (i, (text, _)) in cells.iter().enumerate() {
            if let Some(w) = widths.get_mut(i + first) {
                *w = (*w).max(width(text));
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
            Row::Lead(lead, cells) => {
                let mut x = area.x + 1;
                for (text, style) in lead {
                    x = put(buf, x, y, right, text, style.bg(bg));
                }
                let mut x = (area.x + 1).saturating_add(widths[0] as u16 + GAP);
                for ((text, style), w) in cells.iter().zip(&widths[1..]) {
                    put(buf, x, y, right, text, style.bg(bg));
                    x = x.saturating_add(*w as u16 + GAP);
                }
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
    q.path_rows()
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
    q.path_rows()
        .into_iter()
        .filter_map(|at| {
            let p = a.path(at)?;
            let leg = if at.reply.is_some() {
                t.reply
            } else {
                t.forward
            };
            let mark = if q.replay_on(at) { MARK } else { "" };
            let fields = a
                .parts
                .iter()
                .find(|x| at.reply.is_none() && x.branch == p.index)
                .map(|x| {
                    x.fields
                        .iter()
                        .map(|(k, v)| format!("{k} {v}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            Some(Row::Cells(vec![
                (mark.into(), Style::new().fg(leg)),
                (Answer::number(at), Style::new().fg(leg)),
                (fields, Style::new().fg(t.parameter)),
                outcome(&p.verdict, t),
                (p.place.clone().unwrap_or_default(), Style::new().fg(t.ink)),
                (p.reason.clone().unwrap_or_default(), Style::new().fg(t.ink)),
            ]))
        })
        .collect()
}

/// The head of the ladder: the label of each lane at the first column of
/// the lane.
fn lane_head(l: &Ladder) -> String {
    let mut out = String::new();
    for lane in &l.lanes {
        let pad = lane.x.saturating_sub(width(&out));
        out.push_str(&" ".repeat(pad));
        out.push_str(&lane.label);
    }
    out
}

/// The spans of the rung of a row: the line from the lane of the step
/// before, the mark of the step with the fork or the branch, and the line
/// to the end after the last step of a leg.
fn rung_spans(
    l: &Ladder,
    r: &Rung,
    (fork, verdict): (&str, &str),
    (leg, replay): (Style, bool),
    t: &Theme,
) -> Vec<Cell> {
    let mut cells: Vec<(char, Style)> = vec![(' ', Style::new()); l.width];
    let mut set = |x: usize, c: char, s: Style| {
        if let Some(cell) = cells.get_mut(x) {
            *cell = (c, s);
        }
    };
    let x = |lane: usize| l.lanes[lane].x;
    let at = x(r.lane);
    if let Some(f) = r.from {
        let from = x(f);
        let corner = if l.is_end(f) {
            END
        } else if f < r.lane {
            '╰'
        } else {
            '╯'
        };
        set(from, corner, leg);
        if from < at {
            for c in from + 1..at.saturating_sub(1) {
                set(c, '─', leg);
            }
            set(at - 1, '▶', leg);
        } else {
            for c in at + 2..from {
                set(c, '─', leg);
            }
            set(at + 1, '◀', leg);
        }
    }
    if let Some(e) = r.to {
        let end = x(e);
        let (_, ends) = outcome(verdict, t);
        if end > at {
            for c in at + 1..end.saturating_sub(1) {
                set(c, '─', leg);
            }
            set(end - 1, '▶', leg);
        } else {
            for c in end + 2..at {
                set(c, '─', leg);
            }
            set(end + 1, '◀', leg);
        }
        set(end, END, ends);
    }
    if replay {
        let s = Style::new().fg(t.action_ink).add_modifier(Modifier::BOLD);
        set(at, REPLAY_MARK.chars().next().unwrap_or('◉'), s);
    } else {
        set(at, MARK.chars().next().unwrap_or('●'), leg);
    }
    if let Some(c) = fork.chars().next().filter(|c| *c != ' ') {
        set(at + 1, c, leg);
    }
    let mut out: Vec<Cell> = Vec::new();
    for (c, s) in cells {
        match out.last_mut() {
            Some((text, style)) if *style == s => text.push(c),
            _ => out.push((c.to_string(), s)),
        }
    }
    out
}

/// The rows of the hop list, true if a hop has a text in the column
/// `Kind`, and the head of the ladder.
fn hop_rows(q: &QueryView, t: &Theme) -> (Vec<Row>, bool, Option<String>) {
    let rows = q.hop_rows();
    let replay = q.replay_row();
    let lad = ladder(q);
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
                let rung = lad
                    .as_ref()
                    .and_then(|l| Some((l, l.rungs.get(i)?.as_ref()?)));
                let verdict = q.leg_verdict(reply);
                let mut cells = vec![
                    (h.index.to_string(), Style::new().fg(t.ink_muted)),
                    (h.device.clone().unwrap_or_default(), Style::new().fg(t.ink)),
                    (h.function.clone(), Style::new().fg(t.ink)),
                ];
                if kinds {
                    cells.push((h.kind_text(), Style::new().fg(t.ink)));
                }
                cells.push(outcome(&h.outcome, t));
                cells.push((h.reason.clone(), Style::new().fg(t.ink)));
                match rung {
                    Some((l, r)) => {
                        let spans = rung_spans(
                            l,
                            r,
                            (branch, &verdict),
                            (Style::new().fg(leg), replay == Some(i)),
                            t,
                        );
                        Row::Lead(spans, cells)
                    }
                    None => {
                        cells.insert(0, line);
                        Row::Cells(cells)
                    }
                }
            }
        })
        .collect();
    (out, kinds, lad.as_ref().map(lane_head))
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
        let open = self.form.open || self.query.is_none();
        let form_h = if open {
            self.form_height().min(area.height)
        } else {
            3.min(area.height)
        };
        let form_area = Rect::new(area.x, area.y, area.width, form_h);
        let rest = Rect::new(
            area.x,
            area.y + form_h,
            area.width,
            area.height.saturating_sub(form_h),
        );
        if open {
            self.draw_form(buf, form_area);
        } else {
            self.draw_form_row(buf, form_area);
        }
        if rest.height >= 5 && self.query.is_some() {
            self.draw_answer(buf, rest);
        }
        if self.form.active && open {
            self.draw_form_popup(buf, area);
        }
    }

    /// Draws the answer of the query: the path list or the part table with
    /// the outcome bars, the hop list with the Packet panel, and the step
    /// panel.
    fn draw_answer(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let Some(q) = self.query.clone() else {
            return;
        };
        let here = !(self.form.active && self.form.open);
        let panel_w = (area.width / 2)
            .clamp(32, 64)
            .min(area.width.saturating_sub(24));
        let with_panel = q.step.is_some() && panel_w >= 16;
        let left = if with_panel {
            Rect::new(area.x, area.y, area.width - panel_w, area.height)
        } else {
            area
        };
        let n = q.row_count();
        let list_h = (n.min(usize::from(PATH_ROWS)) as u16 + 4)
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
        let title = if q.outcome.is_some() {
            "Results"
        } else if !q.group_rows().is_empty() {
            "Forwarding groups"
        } else if q.group.is_some() {
            "Group paths"
        } else if q.set {
            "Parts"
        } else {
            "Paths"
        };
        let warning;
        let title = if let Some(detail) = q.answer.as_ref().and_then(|a| a.acl_warning.as_deref()) {
            warning = format!("{title}  {detail}");
            &warning
        } else {
            title
        };
        let block = self.block(title, here && q.region == Region::Paths);
        let inner = block.inner(top_area);
        block.render(top_area, buf);
        let mut list_top = q.list_top;
        if inner.height >= 2 && inner.width >= 4 {
            let outcomes = q.outcomes();
            let bars_w = if outcomes.len() > 1 && inner.width >= 80 {
                BARS_W
            } else {
                0
            };
            let body = Rect::new(inner.x, inner.y, inner.width - bars_w, inner.height);
            if bars_w > 0 {
                let bars = Rect::new(inner.right() - bars_w, body.y, bars_w, body.height);
                draw_bars(buf, bars, &outcomes, q.outcome.as_deref(), &t);
            }
            if let Some(a) = &q.answer {
                let (head, mut rows) = if q.outcome.is_some() {
                    (["Direction", "Outcome", "", "", "", ""], Vec::new())
                } else if !q.group_rows().is_empty() {
                    let rows = q
                        .group_rows()
                        .iter()
                        .enumerate()
                        .map(|(i, g)| {
                            let path = &a.paths[g.branches[0]];
                            let via = if g.tunnels.is_empty() && path.verdict == "exit" {
                                "direct".to_string()
                            } else {
                                g.tunnels.join(", ")
                            };
                            let ink = Style::new().fg(t.ink);
                            Row::Cells(vec![
                                ((i + 1).to_string(), ink),
                                (g.branches.len().to_string(), ink),
                                outcome(&path.verdict, &t),
                                (path.place.clone().unwrap_or_default(), ink),
                                (via, ink),
                                (path.reason.clone().unwrap_or_default(), ink),
                            ])
                        })
                        .collect();
                    (
                        ["Group", "Paths", "Outcome", "Place", "Via", "Reason"],
                        rows,
                    )
                } else if q.set {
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
                for p in q.result_rows() {
                    let text = format!(
                        "{} summary   {}   {}",
                        p.direction(),
                        p.label(),
                        p.listing()
                    );
                    rows.push(Row::Span((text, outcome(&p.kind, &t).1)));
                }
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

        // The Packet panel at the right of the hop list.
        let packet = q
            .hop_at(q.hop)
            .map(|(h, _)| (h.index, h.packet.clone(), h.rewritten.clone()))
            .filter(|(_, p, _)| !p.is_empty());
        let hop_area = match packet {
            Some((index, fields, changed)) if !with_panel && hop_area.width >= 100 => {
                let w = PACKET_W;
                let r = Rect::new(hop_area.right() - w, hop_area.y, w, hop_area.height);
                self.draw_packet(buf, r, index, &fields, &changed);
                Rect::new(hop_area.x, hop_area.y, hop_area.width - w, hop_area.height)
            }
            _ => hop_area,
        };

        // The hop list of the selected path with its reply.
        let title = match q.selected_path() {
            Some(at) if q.group.is_some() => format!("Path {}", at.forward + 1),
            Some(at) if q.set => format!("Part {}", at.forward + 1),
            Some(at) => format!("Path {}", at.forward + 1),
            None if q.selected_result().is_some() || q.selected_group().is_some() => {
                "Original requests".into()
            }
            None => "Steps".to_string(),
        };
        let block = self.block(&title, here && q.region == Region::Hops);
        let inner = block.inner(hop_area);
        block.render(hop_area, buf);
        let mut hop_top = q.hop_top;
        if inner.height >= 2 && inner.width >= 4 && q.answer.is_some() {
            let (mut rows, kinds, lanes) = hop_rows(&q, &t);
            let lanes = lanes.unwrap_or_default();
            let originals = q
                .selected_group()
                .map(|g| &g.originals)
                .or_else(|| q.selected_result().map(|p| &p.originals));
            let head: Vec<&str> = if let Some(originals) = originals {
                let w = usize::from(inner.width.saturating_sub(2));
                let info = q
                    .selected_result()
                    .into_iter()
                    .flat_map(|p| [format!("{} {}", p.label(), p.detail), p.listing()]);
                let lines = info.chain(
                    originals
                        .iter()
                        .enumerate()
                        .map(|(i, text)| format!("Original {}  {text}", i + 1)),
                );
                rows = lines
                    .flat_map(|line| wrap(&line, w))
                    .map(|line| Row::Span((line, Style::new().fg(t.ink))))
                    .collect();
                hits.result_lines = rows.len();
                vec!["Summary"]
            } else if kinds {
                vec![
                    &lanes, "Step", "Device", "Function", "Kind", "Outcome", "Reason",
                ]
            } else {
                vec![&lanes, "Step", "Device", "Function", "Outcome", "Reason"]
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
            step_top = Some(self.draw_step(buf, right, p, here && q.region == Region::Step));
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

    /// Draws the Packet panel: the current header after the step, with the
    /// fields of the rewrite of the step in `action`.
    fn draw_packet(
        &self,
        buf: &mut Buffer,
        area: Rect,
        index: usize,
        fields: &[(String, FieldText)],
        changed: &[String],
    ) {
        let t = self.theme;
        let block = self.block(&format!("Packet at step {index}"), false);
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height == 0 || inner.width < 8 {
            return;
        }
        let label_w = fields.iter().map(|(k, _)| width(k)).max().unwrap_or(0) as u16;
        let right = inner.right() - 1;
        for (k, (name, value)) in fields.iter().enumerate().take(usize::from(inner.height)) {
            let y = inner.y + k as u16;
            let new = changed.contains(name);
            let label = if new {
                Style::new().fg(t.action_ink).add_modifier(Modifier::BOLD)
            } else {
                Style::new().fg(t.ink_muted)
            };
            put(buf, inner.x + 1, y, right, name, label);
            let x = inner.x + 1 + label_w + GAP;
            match value {
                FieldText::NotKnown => {
                    let x = put(buf, x, y, right, HATCH, Style::new().fg(t.control));
                    put(
                        buf,
                        x + 1,
                        y,
                        right,
                        "not known",
                        Style::new().fg(t.ink_muted),
                    );
                }
                FieldText::Text(v) => {
                    let style = if new {
                        Style::new().fg(t.action_ink)
                    } else {
                        Style::new().fg(t.ink)
                    };
                    put(buf, x, y, right, v, style);
                }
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
