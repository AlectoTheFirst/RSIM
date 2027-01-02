//! The masked source lines of a span of a twin. The file of a span of a
//! store twin is `<device>/<section>@<blob>`, a section blob of the snapshot
//! of the twin; its lines are the lines of the canonical form of the
//! section, with the secrets masked by the mask of the vendor. A section
//! with no mask for its vendor and format is not given. Only the lines that
//! lie inside a source span of a function of the twin are given. A row span
//! names the rows of a collected table, not lines of a text, and gives no
//! lines.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use rsim_contract::json::{CollectionJson, FailedSectionJson, SpanJson, StepOut};
use rsim_contract::source::{
    LineRangeJson, MAX_LINES, SourceLineJson, SourceLinesOut, SourceTextJson, StepSourceJson,
};
use rsim_contract::twin::utc_time;
use rsim_core::provenance::is_row_file;
use rsim_engine::Twin;
use rsim_ingest::mask::{Refusal, section_lines};
use rsim_store::{SectionStatus, Snapshot, Store};

use crate::commands::Loaded;
use crate::error::{ErrorCode, QueryError};
use crate::json::VERSION;

/// The store and the snapshot of a store twin. The store is open for
/// reading only.
pub struct SourceStore {
    /// Follows a validated change from construction through journal commit,
    /// cache insertion and the last reader, even if the value moves.
    pub(crate) model_pin: std::sync::Arc<()>,
    pub store: Store,
    pub snapshot: Snapshot,
    /// The line ranges of the source spans of the functions of the twin,
    /// built when a request first asks for source lines.
    pub spans: OnceLock<SpanIndex>,
    /// The count of [`SourceStore::changed_devices`], read once.
    changed: OnceLock<Option<usize>>,
    failed_devices: OnceLock<usize>,
    unread_sections: BTreeMap<String, BTreeSet<String>>,
}

impl SourceStore {
    pub fn new(store: Store, snapshot: Snapshot) -> Self {
        SourceStore {
            model_pin: std::sync::Arc::default(),
            store,
            snapshot,
            spans: OnceLock::new(),
            changed: OnceLock::new(),
            failed_devices: OnceLock::new(),
            unread_sections: BTreeMap::new(),
        }
    }

    pub(crate) fn with_unread(mut self, sections: BTreeMap<String, BTreeSet<String>>) -> Self {
        self.unread_sections = sections;
        self
    }

    /// Device manifests with a failed read, counted once per snapshot.
    pub fn failed_devices(&self) -> usize {
        *self.failed_devices.get_or_init(|| {
            self.snapshot
                .devices
                .iter()
                .filter(|(device, m)| {
                    self.unread_sections.contains_key(*device)
                        || m.sections.iter().any(|s| {
                            matches!(
                                s.status,
                                SectionStatus::Old { .. } | SectionStatus::Missing { .. }
                            ) || s.partial()
                        })
                })
                .count()
        })
    }

    /// The time of a retained section belongs to the last successful read.
    /// Collector errors may contain private details and stay in the store.
    pub(crate) fn collection(&self, device: &str) -> Option<CollectionJson> {
        let manifest = self.snapshot.devices.get(device)?;
        let mut failed_sections = Vec::new();
        let mut usable = false;
        for section in &manifest.sections {
            let state = match section.status {
                SectionStatus::Fresh => {
                    usable = true;
                    if section.partial() {
                        "partial"
                    } else if self
                        .unread_sections
                        .get(device)
                        .is_some_and(|s| s.contains(&section.name))
                    {
                        "unread"
                    } else {
                        continue;
                    }
                }
                SectionStatus::Absent { .. } => continue,
                SectionStatus::Old { .. } => "stale",
                SectionStatus::Missing { .. } => "missing",
            };
            failed_sections.push(FailedSectionJson {
                section: section.name.clone(),
                state: state.into(),
                last_success: section.collected_at.map(utc_time),
            });
        }
        let state = if failed_sections.is_empty() {
            if usable { "fresh" } else { "unavailable" }
        } else if !usable || failed_sections.iter().any(|s| s.section == "config") {
            "failed"
        } else {
            "partial"
        };
        Some(CollectionJson {
            acl_validation: Vec::new(),
            state: state.into(),
            manifest_time: utc_time(manifest.collected_at),
            config_collected_at: manifest
                .section("config")
                .and_then(|s| s.collected_at)
                .map(utc_time),
            failed_sections,
        })
    }

    /// The count of the devices of the snapshot that are new or changed
    /// since its parent snapshot. A snapshot with no parent counts all its
    /// devices. The manifest of a checkpoint lists all devices, so a
    /// checkpoint counts the devices whose manifest differs from the
    /// manifest in the parent snapshot. `None` if the parent snapshot of a
    /// checkpoint cannot be read.
    pub fn changed_devices(&self) -> Option<usize> {
        *self.changed.get_or_init(|| {
            let m = &self.snapshot.manifest;
            let Some(parent) = m.parent.filter(|_| m.checkpoint) else {
                return Some(m.devices.len());
            };
            let before = self.store.snapshot(parent).ok()?;
            Some(
                self.snapshot
                    .devices
                    .iter()
                    .filter(|(d, now)| before.devices.get(*d).is_none_or(|b| now.differs(b)))
                    .count(),
            )
        })
    }

    /// The count of the devices that leave the snapshot.
    pub fn removed_devices(&self) -> usize {
        self.snapshot.manifest.removed.len()
    }
}

/// The key of a file in the span index: the file with the blob name after
/// its last `@` cut to 12 characters, so the short and the full name of a
/// blob give one key.
fn file_key(file: &str) -> String {
    match file.rsplit_once('@') {
        Some((path, blob)) if blob.len() > 12 && blob.is_char_boundary(12) => {
            format!("{path}@{}", &blob[..12])
        }
        _ => file.to_string(),
    }
}

/// The sorted, merged line ranges of the source spans of all functions of
/// a twin, by file key.
#[derive(Debug, Default)]
pub struct SpanIndex(BTreeMap<String, Vec<(u32, u32)>>);

impl SpanIndex {
    /// The index of each span of text that a trace step of a function of
    /// the twin can name. A row span is not in the index.
    pub fn of(twin: &Twin) -> Self {
        let mut by_file: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
        for f in twin.functions() {
            f.each_span(&mut |s| {
                if s.is_row() {
                    return;
                }
                by_file
                    .entry(file_key(&s.file))
                    .or_default()
                    .push((s.first_line, s.last_line));
            });
        }
        for v in by_file.values_mut() {
            v.sort_unstable();
            let mut merged: Vec<(u32, u32)> = Vec::with_capacity(v.len());
            for &(a, b) in v.iter() {
                match merged.last_mut() {
                    Some(m) if a <= m.1.saturating_add(1) => m.1 = m.1.max(b),
                    _ => merged.push((a, b)),
                }
            }
            *v = merged;
        }
        SpanIndex(by_file)
    }

    /// The parts of the lines `first` to `last` of a file that lie inside a
    /// span, in order.
    pub fn covered(&self, file: &str, first: u32, last: u32) -> Vec<(u32, u32)> {
        if is_row_file(file) {
            return Vec::new();
        }
        let Some(v) = self.0.get(&file_key(file)) else {
            return Vec::new();
        };
        let start = v.partition_point(|r| r.1 < first);
        v[start..]
            .iter()
            .take_while(|r| r.0 <= last)
            .map(|r| (r.0.max(first), r.1.min(last)))
            .collect()
    }
}

/// The ranges of `first` to `last` that are not in `covered`.
fn gaps(covered: &[(u32, u32)], first: u32, last: u32) -> Vec<LineRangeJson> {
    let mut out = Vec::new();
    let mut next = first;
    for &(a, b) in covered {
        if a > next {
            out.push(LineRangeJson {
                first_line: next,
                last_line: a - 1,
            });
        }
        next = b.saturating_add(1);
    }
    if next <= last {
        out.push(LineRangeJson {
            first_line: next,
            last_line: last,
        });
    }
    out
}

fn ranges_text(r: &[LineRangeJson]) -> String {
    r.iter()
        .map(|x| {
            if x.first_line == x.last_line {
                x.first_line.to_string()
            } else {
                format!("{}-{}", x.first_line, x.last_line)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn invalid(detail: String) -> QueryError {
    QueryError::new(ErrorCode::InvalidQuery, detail)
}

/// The line range of a parameter `a-b`, or `a` for one line.
pub fn parse_range(text: &str) -> Result<(u32, u32), QueryError> {
    let num = |s: &str| {
        s.trim()
            .parse::<u32>()
            .map_err(|_| invalid(format!("lines {text} is not a range a-b of line numbers")))
    };
    let (first, last) = match text.split_once('-') {
        Some((a, b)) => (num(a)?, num(b)?),
        None => {
            let n = num(text)?;
            (n, n)
        }
    };
    if first == 0 || first > last {
        return Err(invalid(format!(
            "lines {text} is not a range a-b with 1 <= a <= b"
        )));
    }
    Ok((first, last))
}

/// The masked lines of a span of a twin that lie inside a source span of a
/// function of the twin: at most `MAX_LINES` lines from `first`, the ranges
/// that are left out, and the number of the lines after the limit. A span
/// with no line inside a source span of a function is refused before the
/// section is read; a span with such a line is answered, and a covered line
/// past the end of the section is not given and is in `left_out`, so the
/// status and `left_out` do not depend on the length of the section beyond
/// the lines that are given. A row span is refused.
pub fn text(
    twin: &Loaded,
    file: &str,
    first: u32,
    last: u32,
) -> Result<SourceTextJson, QueryError> {
    masked_text(twin, file, first, last, &mut BTreeMap::new())
}

fn masked_text(
    twin: &Loaded,
    file: &str,
    first: u32,
    last: u32,
    sections: &mut BTreeMap<String, Vec<String>>,
) -> Result<SourceTextJson, QueryError> {
    if first == 0 || first > last {
        return Err(invalid(format!(
            "lines {first}-{last} is not a range a-b with 1 <= a <= b"
        )));
    }
    let none = |d: String| QueryError::new(ErrorCode::NoSourceText, d);
    let Some(src) = &twin.source else {
        return Err(none(format!(
            "the twin {} has no source text",
            twin.identity.id
        )));
    };
    if is_row_file(file) {
        return Err(none(format!(
            "{file} names the rows of a collected table, not lines of a text, so it has no source text"
        )));
    }
    let not_here = || {
        none(format!(
            "{file} is not a section of the snapshot of the twin {}",
            twin.identity.id
        ))
    };
    let (path, short) = file.rsplit_once('@').ok_or_else(not_here)?;
    let (device, section) = path.rsplit_once('/').ok_or_else(not_here)?;
    let m = src.snapshot.devices.get(device).ok_or_else(not_here)?;
    let entry = m.section(section).ok_or_else(not_here)?;
    let blob = entry.blob.ok_or_else(not_here)?;
    let name = blob.to_string();
    if short.len() < 12 || !name.starts_with(short) {
        return Err(not_here());
    }
    let key = format!("{device}/{section}@{name}");
    let index = src.spans.get_or_init(|| SpanIndex::of(&twin.twin));
    let covered = index.covered(&key, first, last);
    let outside = || {
        QueryError::new(
            ErrorCode::NotASourceSpan,
            format!(
                "lines {first}-{last} of {file} are outside every source span of a function of the twin {}, so they are not given",
                twin.identity.id
            ),
        )
    };
    if covered.is_empty() {
        return Err(outside());
    }
    // This cache belongs to one masked request on one immutable snapshot.
    // Check each span even when another range already loaded the section.
    let lines = match sections.entry(key) {
        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::btree_map::Entry::Vacant(slot) => {
            let bytes = src
                .store
                .read_blob(&blob)
                .map_err(|e| QueryError::new(ErrorCode::Store, e.to_string()))?;
            let lines =
                section_lines(&m.vendor, section, entry.format, &bytes).map_err(|r| match r {
                    Refusal::NoMask { .. } => QueryError::new(
                        ErrorCode::NotMasked,
                        format!("{file}: {r}, so its lines are not given"),
                    ),
                    Refusal::Unreadable(_) => {
                        QueryError::new(ErrorCode::Store, format!("{file}: {r}"))
                    }
                })?;
            slot.insert(lines)
        }
    };
    Ok(serve(file, first, last, &covered, lines))
}

/// The answer of the lines `first` to `last` of a section with the masked
/// lines `lines`, of which the ranges `covered` lie inside a source span.
/// A covered line past the end of the section is in `left_out` with the
/// lines outside every span, so each line of the request that is not given
/// is in `left_out` or after the limit.
fn serve(
    file: &str,
    first: u32,
    last: u32,
    covered: &[(u32, u32)],
    lines: &[String],
) -> SourceTextJson {
    let count = u32::try_from(lines.len()).unwrap_or(u32::MAX);
    let shown = last.min(first.saturating_add(MAX_LINES - 1));
    let cut = last - shown;
    let end = count.min(shown);
    let present: Vec<(u32, u32)> = covered
        .iter()
        .filter(|r| r.0 <= end)
        .map(|&(a, b)| (a, b.min(end)))
        .collect();
    let left_out = gaps(&present, first, shown);
    let mut notes = Vec::new();
    if !left_out.is_empty() {
        notes.push(format!(
            "lines {} are outside every source span of a function of the twin or not in the section and are left out",
            ranges_text(&left_out)
        ));
    }
    if cut > 0 {
        notes.push(format!(
            "the answer has at most {MAX_LINES} lines; lines {} to {last} are cut",
            shown + 1
        ));
    }
    SourceTextJson {
        file: file.to_string(),
        first_line: first,
        last_line: last,
        lines: present
            .iter()
            .flat_map(|&(a, b)| a..=b.min(shown))
            .map(|n| SourceLineJson {
                number: n,
                text: lines[(n - 1) as usize].clone(),
            })
            .collect(),
        left_out,
        cut,
        note: (!notes.is_empty()).then(|| notes.join("; ")),
    }
}

/// The output object of the masked lines of a span.
pub fn lines(
    topology: &str,
    twin: &Loaded,
    file: &str,
    first: u32,
    last: u32,
) -> Result<SourceLinesOut, QueryError> {
    Ok(SourceLinesOut {
        rsim_json: VERSION,
        kind: "source_lines".into(),
        topology: topology.to_string(),
        twin: twin.identity.clone(),
        source: text(twin, file, first, last)?,
    })
}

/// The masked lines of each span, or the error that refuses them.
pub fn of_spans(twin: &Loaded, spans: &[SpanJson]) -> Vec<StepSourceJson> {
    let mut sections = BTreeMap::new();
    spans
        .iter()
        .map(
            |s| match masked_text(twin, &s.file, s.first_line, s.last_line, &mut sections) {
                Ok(t) => StepSourceJson::Lines(t),
                Err(error) => StepSourceJson::Refused {
                    file: s.file.clone(),
                    first_line: s.first_line,
                    last_line: s.last_line,
                    error,
                },
            },
        )
        .collect()
}

/// Adds the masked lines of each span of the step to a step output.
pub fn attach(out: &mut StepOut, twin: &Loaded) {
    out.source_lines = Some(of_spans(twin, &out.trace_step.provenance));
}

#[cfg(test)]
mod tests {
    use super::*;

    const COVERED: [(u32, u32); 2] = [(5, 10), (30, 35)];

    /// The answer of the lines 1-40 of a section of `n` lines.
    fn answer(n: usize) -> SourceTextJson {
        let lines: Vec<String> = (1..=n).map(|i| format!("line {i}")).collect();
        serve("d/s@x", 1, 40, &COVERED, &lines)
    }

    fn numbers(t: &SourceTextJson) -> Vec<u32> {
        t.lines.iter().map(|l| l.number).collect()
    }

    fn left(t: &SourceTextJson) -> Vec<u32> {
        t.left_out
            .iter()
            .flat_map(|r| r.first_line..=r.last_line)
            .collect()
    }

    #[test]
    fn sections_of_different_lengths_give_the_same_status_and_left_out() {
        let (a, b) = (answer(3), answer(4));
        assert!(a.lines.is_empty() && b.lines.is_empty());
        assert_eq!(a.left_out, b.left_out);
        assert_eq!(
            a.left_out,
            vec![LineRangeJson {
                first_line: 1,
                last_line: 40
            }]
        );
        let (a, b) = (answer(40), answer(90));
        assert_eq!(numbers(&a), numbers(&b));
        assert_eq!(a.left_out, b.left_out);
        let past = answer(7);
        assert_eq!(numbers(&past), vec![5, 6, 7]);
        assert_eq!(left(&past), (1..=4).chain(8..=40).collect::<Vec<_>>());
    }

    #[test]
    fn each_line_of_a_request_is_given_or_left_out_for_each_section_length() {
        for n in 0..=50 {
            let t = answer(n);
            let visible: Vec<_> = (1..=40)
                .filter(|&i| i as usize <= n && matches!(i, 5..=10 | 30..=35))
                .collect();
            let missing: Vec<_> = (1..=40).filter(|i| !visible.contains(i)).collect();
            assert_eq!(numbers(&t), visible, "length {n}");
            assert_eq!(left(&t), missing, "length {n}");
            for line in &t.lines {
                assert_eq!(line.text, format!("line {}", line.number), "length {n}");
            }
            let mut all: Vec<u32> = numbers(&t).into_iter().chain(left(&t)).collect();
            all.sort_unstable();
            assert_eq!(all, (1..=40).collect::<Vec<_>>(), "length {n}");
            assert_eq!(t.cut, 0);
        }
    }

    #[test]
    fn the_lines_after_the_cut_give_no_line_count() {
        let covered = [(5, 10), (250, 260)];
        let of = |n: usize| {
            let lines: Vec<String> = (1..=n).map(|i| format!("line {i}")).collect();
            serve("d/s@x", 1, 300, &covered, &lines)
        };
        let base = of(100);
        for n in [100, 255, 270, 400] {
            let t = of(n);
            assert_eq!(numbers(&t), (5..=10).collect::<Vec<_>>(), "length {n}");
            assert_eq!(
                left(&t),
                (1..=4).chain(11..=200).collect::<Vec<_>>(),
                "length {n}"
            );
            assert_eq!(t.cut, 100, "length {n}");
            assert_eq!(t.lines, base.lines, "length {n}");
            assert_eq!(t.note, base.note, "length {n}");
            assert_eq!(numbers(&t), numbers(&base), "{n}");
            assert_eq!(left(&t), left(&base), "{n}");
        }
        let mut seen = numbers(&base);
        seen.extend(left(&base));
        seen.sort_unstable();
        assert_eq!(seen, (1..=MAX_LINES).collect::<Vec<_>>());
    }
}
