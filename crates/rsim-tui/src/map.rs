//! The drawing of the topology view: the links on the canvas of `ratatui`
//! with Braille lines, the links of the paths of a query in `forward`, a
//! link that is down in a link-down layer as a dashed line in `drop`, and
//! a card with a round border for each device, the device panel of the
//! selected device and the minimap.

use std::collections::BTreeSet;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::Line;
use ratatui::widgets::canvas::{Canvas, Painter, Rectangle, Shape};
use ratatui::widgets::{Block, BorderType, Clear, Widget};

use crate::app::{App, Focus};
use crate::layout::{CARD_H, Card, LinkKind};
use crate::theme::Theme;
use crate::topology::{DeviceCard, Source};
use crate::trace::REPLAY_MARK;
use crate::view::{HATCH, put, width};

/// The width of the device panel.
pub const CARD_PANEL_W: u16 = 40;

/// The width and the height of the minimap.
pub const MINIMAP: (u16, u16) = (26, 9);

/// The dots of a dash and of the gap after it on a dashed line.
pub const DASH: i64 = 4;

/// A line between 2 dots of the Braille grid, with the dots counted from
/// the top left corner of the canvas.
struct Wire {
    from: (f64, f64),
    to: (f64, f64),
    /// The dots of the grid in each direction.
    size: (i64, i64),
    color: Color,
    dashed: bool,
}

/// The part of the segment from `a` to `b` in the box from `(0, 0)` to
/// `(w, h)`, as the parameters of its ends from 0 to 1.
fn clip(a: (f64, f64), b: (f64, f64), w: f64, h: f64) -> Option<(f64, f64)> {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;
    for (p, q) in [(-dx, a.0), (dx, w - a.0), (-dy, a.1), (dy, h - a.1)] {
        if p == 0.0 {
            if q < 0.0 {
                return None;
            }
            continue;
        }
        let r = q / p;
        if p < 0.0 {
            lo = lo.max(r);
        } else {
            hi = hi.min(r);
        }
        if lo > hi {
            return None;
        }
    }
    Some((lo, hi))
}

impl Shape for Wire {
    fn draw(&self, painter: &mut Painter<'_, '_>) {
        let (w, h) = self.size;
        if w <= 0 || h <= 0 {
            return;
        }
        let Some((lo, hi)) = clip(self.from, self.to, (w - 1) as f64, (h - 1) as f64) else {
            return;
        };
        let at = |t: f64| {
            (
                (self.from.0 + (self.to.0 - self.from.0) * t).round() as i64,
                (self.from.1 + (self.to.1 - self.from.1) * t).round() as i64,
            )
        };
        let (start, (x1, y1)) = (at(0.0), at(hi));
        let (mut x, mut y) = at(lo);
        // The steps from the start of the line, for the phase of the dashes.
        let mut k = (x - start.0).abs().max((y - start.1).abs());
        let dx = (x1 - x).abs();
        let dy = -(y1 - y).abs();
        let sx = if x < x1 { 1 } else { -1 };
        let sy = if y < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        loop {
            let on = !self.dashed || (k / DASH) % 2 == 0;
            if on && (0..w).contains(&x) && (0..h).contains(&y) {
                painter.paint(x as usize, y as usize, self.color);
            }
            if x == x1 && y == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x += sx;
            }
            if e2 <= dx {
                err += dx;
                y += sy;
            }
            k += 1;
        }
    }
}

/// The colour of a link and true for a dashed line.
fn link_style(kind: LinkKind, t: &Theme) -> (Color, bool) {
    match kind {
        LinkKind::Plain => (t.ink_muted, false),
        LinkKind::Path => (t.forward, false),
        LinkKind::Down => (t.drop, true),
    }
}

/// Draws a card at the cell `(x, y)` of the screen, with the cells outside
/// `clip_to` left out. The label of a `muted` card is `ink-muted`.
fn draw_card(
    buf: &mut Buffer,
    clip_to: Rect,
    (x, y): (i32, i32),
    c: &Card,
    (selected, marked, muted): (bool, bool, bool),
    t: &Theme,
) {
    let (Ok(w), Ok(h)) = (u16::try_from(c.w), u16::try_from(CARD_H)) else {
        return;
    };
    let local = Rect::new(0, 0, w, h);
    let mut tmp = Buffer::empty(local);
    let bg = if selected { t.selected } else { t.surface };
    let border = if marked {
        t.action
    } else if selected {
        t.action_ink
    } else {
        t.rule
    };
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border))
        .style(Style::new().bg(bg).fg(t.ink))
        .render(local, &mut tmp);
    let s = Style::new().bg(bg);
    if marked {
        put(
            &mut tmp,
            1,
            1,
            w - 1,
            REPLAY_MARK,
            s.fg(t.action_ink).add_modifier(Modifier::BOLD),
        );
    }
    let ink = if muted { t.ink_muted } else { t.ink };
    put(&mut tmp, 2, 1, w - 1, &c.label, s.fg(ink));
    for dy in 0..h {
        for dx in 0..w {
            let sx = x + i32::from(dx);
            let sy = y + i32::from(dy);
            let (Ok(sx), Ok(sy)) = (u16::try_from(sx), u16::try_from(sy)) else {
                continue;
            };
            let inside = (clip_to.x..clip_to.right()).contains(&sx)
                && (clip_to.y..clip_to.bottom()).contains(&sy);
            if !inside {
                continue;
            }
            if let (Some(src), Some(dst)) = (tmp.cell((dx, dy)).cloned(), buf.cell_mut((sx, sy))) {
                *dst = src;
            }
        }
    }
}

impl App {
    /// Draws the topology view in `area`.
    pub(crate) fn draw_topology(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let Some(v) = self.topology.clone() else {
            return;
        };
        let area = match &v.card {
            Some(card) if area.width >= 90 => {
                let w = CARD_PANEL_W;
                let r = Rect::new(area.right() - w, area.y, w, area.height);
                self.draw_card_panel(buf, r, card);
                Rect::new(area.x, area.y, area.width - w, area.height)
            }
            _ => area,
        };
        let scope = match &v.source {
            Source::Twin(s) => s.flags(),
            Source::Query => self.query.as_ref().map(|q| q.command()).unwrap_or_default(),
        };
        let mut block = self.block("Topology", self.focus == Focus::Main);
        // The scope shows when it fits beside " Topology ", the 2 corners
        // and 4 spaces.
        if !scope.is_empty() && scope.chars().count() + 16 <= usize::from(area.width) {
            block = block.title_top(
                Line::styled(format!(" {scope} "), Style::new().fg(t.parameter)).right_aligned(),
            );
        }
        if !v.issues.is_empty() {
            block = block.title_bottom(Line::styled(v.issues.join(". "), Style::new().fg(t.drop)));
        }
        let inner = block.inner(area);
        block.render(area, buf);
        if let Some(view) = &mut self.topology {
            view.area = inner;
        }
        if inner.width < 4 || inner.height < 3 {
            return;
        }
        let Some(l) = &v.layout else {
            return;
        };
        let (px, py) = v.pan_in(inner);
        let size = (i64::from(inner.width) * 2, i64::from(inner.height) * 4);
        // The dot of the centre of a card.
        let dot = |c: &Card| {
            let (cx, cy) = c.centre();
            (
                f64::from(cx - px) * 2.0 + 1.0,
                f64::from(cy - py) * 4.0 + 2.0,
            )
        };
        let is_active = |k: &crate::layout::Link| {
            v.selected
                .is_some_and(|s| k.kind == LinkKind::Plain && (k.a == s || k.b == s))
        };
        let mut order: Vec<&crate::layout::Link> = l.links.iter().collect();
        order.sort_by_key(|k| (k.kind, is_active(k)));
        let wires: Vec<Wire> = order
            .iter()
            .filter_map(|k| {
                let (a, b) = (l.cards.get(k.a)?, l.cards.get(k.b)?);
                let (mut color, dashed) = link_style(k.kind, &t);
                if is_active(k) {
                    color = t.action_ink;
                }
                Some(Wire {
                    from: dot(a),
                    to: dot(b),
                    size,
                    color,
                    dashed,
                })
            })
            .collect();
        Canvas::default()
            .marker(Marker::Braille)
            .background_color(t.surface)
            .x_bounds([0.0, (size.0 - 1) as f64])
            .y_bounds([0.0, (size.1 - 1) as f64])
            .paint(|ctx| {
                for w in &wires {
                    ctx.draw(w);
                }
            })
            .render(inner, buf);
        let marks: BTreeSet<String> = match (&v.source, &self.query) {
            (Source::Query, Some(q)) => q.replay_devices(),
            _ => BTreeSet::new(),
        };
        let on_paths: Option<BTreeSet<&str>> = v
            .paths
            .as_ref()
            .map(|g| g.nodes.iter().map(|n| n.id.as_str()).collect());
        let focused = self.focus == Focus::Main;
        for (i, c) in l.cards.iter().enumerate() {
            let at = (i32::from(inner.x) + c.x - px, i32::from(inner.y) + c.y - py);
            let selected = focused && v.selected == Some(i);
            let muted = on_paths
                .as_ref()
                .is_some_and(|p| !p.contains(c.id.as_str()));
            draw_card(
                buf,
                inner,
                at,
                c,
                (selected, marks.contains(&c.id), muted),
                &t,
            );
        }
        let bigger = l.width > i32::from(inner.width) || l.height > i32::from(inner.height);
        if bigger && inner.width >= 60 && inner.height >= 16 {
            let (w, h) = MINIMAP;
            let r = Rect::new(inner.right() - w, inner.bottom() - h, w, h);
            let view = (px, py, i32::from(inner.width), i32::from(inner.height));
            self.draw_minimap(buf, r, l, view);
        }
    }

    /// Draws the minimap: each card and the part of the layout on the screen
    /// on a `Canvas` with the marker `HalfBlock`.
    fn draw_minimap(
        &self,
        buf: &mut Buffer,
        area: Rect,
        l: &crate::layout::Layout,
        (px, py, vw, vh): (i32, i32, i32, i32),
    ) {
        let t = self.theme;
        Clear.render(area, buf);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(t.rule))
            .style(Style::new().bg(t.surface));
        let inner = block.inner(area);
        block.render(area, buf);
        let (lw, lh) = (f64::from(l.width.max(1)), f64::from(l.height.max(1)));
        let flip = |y: i32, h: i32| lh - f64::from(y) - f64::from(h);
        Canvas::default()
            .marker(Marker::HalfBlock)
            .background_color(t.surface)
            .x_bounds([0.0, lw])
            .y_bounds([0.0, lh])
            .paint(|ctx| {
                for c in &l.cards {
                    ctx.draw(&Rectangle {
                        x: f64::from(c.x),
                        y: flip(c.y, CARD_H),
                        width: f64::from(c.w),
                        height: f64::from(CARD_H),
                        color: t.ink_muted,
                    });
                }
                ctx.draw(&Rectangle {
                    x: f64::from(px),
                    y: flip(py, vh),
                    width: f64::from(vw),
                    height: f64::from(vh),
                    color: t.action,
                });
            })
            .render(inner, buf);
    }

    /// Draws the device panel: the values of the device in `devices`, its
    /// interfaces with their state, and its neighbours with the interfaces
    /// of each link.
    fn draw_card_panel(&self, buf: &mut Buffer, area: Rect, card: &DeviceCard) {
        let t = self.theme;
        let block = self.block(&card.device, false);
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height == 0 || inner.width < 8 {
            return;
        }
        let right = inner.right() - 1;
        let muted = Style::new().fg(t.ink_muted);
        let head = Style::new().fg(t.ink).add_modifier(Modifier::BOLD);
        let mut lines: Vec<Vec<(String, Style)>> = card
            .issues
            .iter()
            .map(|message| vec![(message.clone(), Style::new().fg(t.drop))])
            .collect();
        if let Some(facts) = &card.facts {
            let w = facts.iter().map(|(k, _)| width(k)).max().unwrap_or(0);
            for (k, v) in facts {
                lines.push(vec![
                    (format!("{k:<w$}  "), muted),
                    (v.clone(), Style::new().fg(t.ink)),
                ]);
            }
        }
        if let Some(ifs) = card.interfaces.as_ref().filter(|i| !i.is_empty()) {
            let w = ifs.iter().map(|i| width(&i[0])).max().unwrap_or(0);
            if !lines.is_empty() {
                lines.push(Vec::new());
            }
            lines.push(vec![("Interfaces".to_string(), head)]);
            for i in ifs {
                let state = if i[1].is_empty() {
                    format!("{HATCH} not known")
                } else {
                    i[1].clone()
                };
                let fg = match state.as_str() {
                    "up" => t.deliver,
                    "down" => t.drop,
                    _ => t.ink_muted,
                };
                lines.push(vec![
                    (format!("{:<w$}  ", i[0]), Style::new().fg(t.ink)),
                    (state, Style::new().fg(fg)),
                ]);
            }
            let peers: Vec<&[String; 4]> = ifs.iter().filter(|i| !i[2].is_empty()).collect();
            if !peers.is_empty() {
                lines.push(Vec::new());
                lines.push(vec![("Neighbours".to_string(), head)]);
                for i in peers {
                    let far = if i[3].is_empty() {
                        i[2].clone()
                    } else {
                        format!("{} {}", i[2], i[3])
                    };
                    lines.push(vec![
                        (far, Style::new().fg(t.ink)),
                        (format!("  on {}", i[0]), muted),
                    ]);
                }
            }
        }
        if lines.is_empty() && card.facts.is_some() && card.interfaces.is_some() {
            lines.push(vec![
                (HATCH.to_string(), Style::new().fg(t.control)),
                (" not available".to_string(), muted),
            ]);
        }
        for (k, spans) in lines.iter().take(usize::from(inner.height)).enumerate() {
            let y = inner.y + k as u16;
            let mut x = inner.x + 1;
            for (text, style) in spans {
                x = put(buf, x, y, right, text, *style);
            }
        }
    }
}
