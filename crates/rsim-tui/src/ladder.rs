//! The ladder of the hop list: one lane for the source, one lane for each
//! device of the selected path and its reply, and one lane for the end of
//! the path, with one rung for each row of a step.

use std::collections::BTreeMap;

use crate::query::{HopRow, QueryView};
use crate::view::width;

/// The smallest width of a lane: the mark, the fork and one cell of a line.
const LANE_MIN: usize = 3;

/// The columns between 2 lanes.
const LANE_GAP: usize = 2;

/// A lane: its label and its first column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lane {
    pub label: String,
    pub x: usize,
}

/// The rung of a row of a step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rung {
    /// The lane of the device of the step.
    pub lane: usize,
    /// The lane of the step before, when it differs from `lane`.
    pub from: Option<usize>,
    /// The lane of the end after the last step of a leg.
    pub to: Option<usize>,
}

/// The ladder of the selected path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ladder {
    pub lanes: Vec<Lane>,
    /// The lane of the source, at index 0.
    pub source: usize,
    /// The lane of the end of the forward path, the last lane.
    pub end: Option<usize>,
    /// The rung of each row of the hop list; none for a head and a note.
    pub rungs: Vec<Option<Rung>>,
    /// The columns of all lanes.
    pub width: usize,
}

impl Ladder {
    /// True if `lane` is the lane of the source or of the end.
    pub fn is_end(&self, lane: usize) -> bool {
        lane == self.source || Some(lane) == self.end
    }
}

/// The ladder of the selected path of `q` and of its reply.
pub fn ladder(q: &QueryView) -> Option<Ladder> {
    let a = q.answer.as_ref()?;
    let at = q.selected_path()?;
    let fwd = a.paths.get(at.forward)?;
    let reply = a
        .reply_of(at.forward)
        .filter(|r| r.ran)
        .and_then(|r| r.paths.get(at.reply.unwrap_or(0)));
    let source = q
        .body
        .get("source.ip")
        .and_then(|v| v.as_str())
        .unwrap_or("source")
        .to_string();
    let mut labels = vec![source];
    let mut device_lane: BTreeMap<String, usize> = BTreeMap::new();
    let devices = fwd
        .hops
        .iter()
        .chain(reply.iter().flat_map(|r| r.hops.iter()))
        .filter_map(|h| h.device.clone());
    for d in devices {
        if !device_lane.contains_key(&d) {
            device_lane.insert(d.clone(), labels.len());
            labels.push(d);
        }
    }
    let end = fwd.end().map(|label| {
        labels.push(label);
        labels.len() - 1
    });
    let mut lanes = Vec::new();
    let mut x = 0;
    for label in labels {
        let w = width(&label).max(LANE_MIN) + LANE_GAP;
        lanes.push(Lane { label, x });
        x += w;
    }
    let ends_in = |verdict: &str| matches!(verdict, "deliver" | "exit");
    let mut rungs = Vec::new();
    let mut prev: Option<usize> = None;
    for row in q.hop_rows() {
        let (hop, last, to) = match row {
            HopRow::Forward(i) => {
                if i == 0 {
                    prev = Some(0);
                }
                let to = end.filter(|_| ends_in(&fwd.verdict));
                (fwd.hops.get(i), i + 1 == fwd.hops.len(), to)
            }
            HopRow::Reply(i) => {
                let Some(r) = reply else {
                    rungs.push(None);
                    continue;
                };
                if i == 0 && fwd.verdict == "deliver" {
                    prev = end.or(prev);
                }
                let to = (r.verdict == "deliver").then_some(0);
                (r.hops.get(i), i + 1 == r.hops.len(), to)
            }
            HopRow::Head(_) | HopRow::Note(_) => {
                rungs.push(None);
                continue;
            }
        };
        let lane = hop
            .and_then(|h| h.device.as_ref())
            .and_then(|d| device_lane.get(d).copied())
            .or(prev);
        let Some(lane) = lane else {
            rungs.push(None);
            continue;
        };
        rungs.push(Some(Rung {
            lane,
            from: prev.filter(|&p| p != lane),
            to: to.filter(|_| last),
        }));
        prev = Some(lane);
    }
    Some(Ladder {
        lanes,
        source: 0,
        end,
        rungs,
        width: x,
    })
}
