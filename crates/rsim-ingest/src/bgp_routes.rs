//! The section `bgp_routes`: the received table, the accepted table and
//! the advertised table of each neighbour, with the outcome of the read of
//! each table.
//!
//! NX-OS and VyOS store one JSON object of VRF, address and direction,
//! where each direction is `{"answer": <answer>}` or `{"failed": <error>}`.
//! An NX-OS answer is the `TABLE_vrf` tree of HST `collectors/nxos.py`
//! `parse_bgp_paths`, and `{}` is an empty table. A VyOS answer is the FRR
//! form of HST `collectors/vyos.py`: the key `receivedRoutes`, `routes` or
//! `advertisedRoutes` with an object for each prefix (the received and the
//! advertised tables) or a list of paths (the accepted table). An FRR
//! answer with no table key, a key that is not an IPv4 prefix, or a prefix
//! counter (`totalPrefixCounter`, `numRoutes`) that does not agree with the
//! table is `Failed`.
//!
//! IOS-XE and IOS-XR store text with the line `NEIGHBOR: <vrf> <address>
//! <direction>` before each answer, or the same line with ` failed`. The
//! reader uses the columns of the header (`bgp_table.rs`). An empty table
//! needs a valid zero count for `CompleteEmpty`. A missing counter gives
//! `Failed` without rows and `Partial` with readable rows. A blank reply,
//! a line starting with `%`, invalid or inconsistent totals and a table
//! with only unreadable rows give `Failed`. The text tables hold no
//! communities.

mod coverage;
pub use coverage::{Capture, Command, Coverage};

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::bgp::{
    AsPath, AsSegment, Asn, AttributeEvidence, BgpOrigin, Community, SegmentKind,
};
use serde_json::Value;

use crate::bgp::{Answer, Outcome};

/// The section of the tables of the neighbours.
pub const ROUTES: &str = "bgp_routes";

/// The line before each answer of a text section.
pub const NEIGHBOR_LINE: &str = "NEIGHBOR: ";

/// The table of a neighbour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// The paths from the neighbour before the import policy.
    Received,
    /// The paths from the neighbour after the import policy.
    Accepted,
    /// The paths to the neighbour.
    Advertised,
}

impl Direction {
    pub const ALL: [Direction; 3] = [
        Direction::Received,
        Direction::Accepted,
        Direction::Advertised,
    ];

    /// The name of the direction in the section: `received-routes`,
    /// `routes` or `advertised-routes`.
    pub fn word(self) -> &'static str {
        match self {
            Direction::Received => "received-routes",
            Direction::Accepted => "routes",
            Direction::Advertised => "advertised-routes",
        }
    }

    pub fn of(word: &str) -> Option<Direction> {
        Direction::ALL.into_iter().find(|d| d.word() == word)
    }

    /// The FRR key of the table and the key of its prefix counter.
    fn frr_keys(self) -> (&'static str, &'static str) {
        match self {
            Direction::Received => ("receivedRoutes", "totalPrefixCounter"),
            Direction::Accepted => ("routes", "numRoutes"),
            Direction::Advertised => ("advertisedRoutes", "totalPrefixCounter"),
        }
    }
}

/// Evidence on the row itself, independent of selection and of whether
/// the command returned every row. The router can retain an old path
/// alongside current paths. Its presence does not establish a usable offer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PathStatus {
    #[default]
    Unreported,
    Valid,
    History,
    Removed,
    Damped,
    Invalid,
    Stale,
    Unread,
}

impl PathStatus {
    /// An explicit restriction on using this path as a current offer.
    /// No restriction here still requires all normal eligibility checks.
    pub fn detail(self) -> Option<&'static str> {
        match self {
            Self::Unreported | Self::Valid => None,
            Self::History => Some("history path"),
            Self::Removed => Some("removed path"),
            Self::Damped => Some("damped path"),
            Self::Invalid => Some("invalid path"),
            Self::Stale => Some("stale path"),
            Self::Unread => Some("unread path status"),
        }
    }

    pub fn uncertain(self) -> bool {
        self.detail().is_some()
    }

    fn codes(codes: &str) -> Self {
        // An uppercase I describes origin validation. A lower-case r
        // describes RIB installation. Neither invalidates a BGP offer.
        if codes.contains('h') {
            Self::History
        } else if codes.contains('d') {
            Self::Damped
        } else if codes.contains(['S', 'L']) {
            Self::Stale
        } else if codes.contains('*') {
            Self::Valid
        } else {
            Self::Unreported
        }
    }

    fn flags(path: &Value, valid: &str, flags: &[(&str, Self)]) -> Self {
        // A damped FRR path can retain the valid bit. Check the
        // exceptional states first, even if the row also says best.
        for &(name, status) in flags {
            if let Some(value) = path.get(name) {
                match flag(value) {
                    Some(true) => return status,
                    None => return Self::Unread,
                    Some(false) => {}
                }
            }
        }
        let Some(value) = path.get(valid) else {
            return Self::Unreported;
        };
        match flag(value) {
            Some(true) => Self::Valid,
            Some(false) => Self::Invalid,
            None => Self::Unread,
        }
    }

    fn nxos(path: &Value) -> Self {
        let flags = Self::flags(
            path,
            "pathvalid",
            &[
                ("pathhistory", Self::History),
                ("pathdeleted", Self::Removed),
                ("pathstaled", Self::Stale),
            ],
        );
        let code = Self::codes(
            text(path.get("statuscode"))
                .map(str::trim)
                .filter(|s| s.len() == 1)
                .unwrap_or_default(),
        );
        if code.uncertain() || flags == Self::Unreported {
            code
        } else {
            flags
        }
    }

    fn frr(path: &Value) -> Self {
        Self::flags(
            path,
            "valid",
            &[
                ("history", Self::History),
                ("removed", Self::Removed),
                ("damped", Self::Damped),
                ("stale", Self::Stale),
            ],
        )
    }
}

fn flag(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(v) => Some(*v),
        Value::String(v) => v.parse().ok(),
        _ => None,
    }
}

/// Independent observations about a path row. Eligibility is independent
/// of whether the command exposed its extended communities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowStatus {
    pub eligibility: PathStatus,
    /// FRR reports a valid multipath marker on an accepted external path.
    pub multipath: bool,
    pub extended: AttributeEvidence,
}

impl From<PathStatus> for RowStatus {
    fn from(eligibility: PathStatus) -> Self {
        Self {
            eligibility,
            multipath: false,
            extended: AttributeEvidence::Unread,
        }
    }
}

impl Default for RowStatus {
    fn default() -> Self {
        PathStatus::Unreported.into()
    }
}

impl PartialEq<PathStatus> for RowStatus {
    fn eq(&self, status: &PathStatus) -> bool {
        self.eligibility == *status
    }
}

impl RowStatus {
    pub fn detail(self) -> Option<&'static str> {
        self.eligibility.detail()
    }

    pub fn uncertain(self) -> bool {
        self.eligibility.uncertain()
    }
}

/// One path of a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathRow {
    pub prefix: Prefix,
    pub next_hop: Option<IpAddr>,
    /// `None` when the row has no AS path or a token of the AS path is not
    /// read. An empty AS path is `Some`.
    pub as_path: Option<AsPath>,
    /// The unparsed NX-OS column can distinguish two different unread
    /// paths when pairing received and accepted rows. It supplies no ASes.
    pub unread_as_path: Option<Box<str>>,
    pub origin: Option<BgpOrigin>,
    pub med: Option<u32>,
    /// An explicitly blank NX-OS metric differs from an unread column.
    pub med_absent: bool,
    /// Row identity within one NX-OS prefix, not a wire ADD-PATH ID.
    pub path_number: Option<u32>,
    pub local_pref: Option<u32>,
    pub weight: Option<u32>,
    /// `None` when the table holds no communities.
    pub communities: Option<BTreeSet<Community>>,
    pub status: RowStatus,
    /// True if the device marks the path best.
    pub best: bool,
    pub span: SourceSpan,
}

/// One table of a neighbour with the outcome of its read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub vrf: String,
    pub peer: IpAddr,
    pub direction: Direction,
    pub outcome: Outcome,
    /// The reason of an outcome other than `Complete` and `CompleteEmpty`.
    pub detail: Option<String>,
    pub rows: Vec<PathRow>,
}

impl Table {
    /// The legacy collectors issue a single unicast command for the
    /// address family of the peer. This describes the command's scope,
    /// not the set of NLRI families negotiated on the transport.
    pub fn command_family(&self) -> rsim_routing::bgp::Family {
        use rsim_routing::bgp::Family;
        if self.peer.is_ipv4() {
            Family::Ipv4Unicast
        } else {
            Family::Ipv6Unicast
        }
    }

    /// True if the table is read whole.
    pub fn complete(&self) -> bool {
        matches!(self.outcome, Outcome::Complete | Outcome::CompleteEmpty)
    }
}

/// The tables of the section of a device of a vendor. A section that is not
/// fresh gives no table.
pub fn read(vendor: &str, a: Answer<'_>) -> Vec<Table> {
    let Answer::Fresh(bytes, file) = a else {
        return Vec::new();
    };
    let mut tables = match vendor {
        "nxos" | "vyos" => json_tables(vendor, bytes, file),
        "iosxe" | "iosxr" => text_tables(&String::from_utf8_lossy(bytes), file),
        _ => Vec::new(),
    };
    for table in &mut tables {
        if table
            .rows
            .iter()
            .any(|r| r.prefix.is_ipv4() != table.peer.is_ipv4())
        {
            *table = failed(
                &table.vrf,
                table.peer,
                table.direction,
                "NLRI family differs from the collected command",
            );
        }
    }
    let mut seen = BTreeMap::new();
    let mut duplicates = BTreeSet::new();
    for (i, t) in tables.iter().enumerate() {
        if let Some(first) = seen.insert((&t.vrf, t.peer, t.command_family(), t.direction), i) {
            duplicates.extend([first, i]);
        }
    }
    for i in duplicates {
        let t = &mut tables[i];
        if t.outcome != Outcome::Failed {
            t.outcome = if t.rows.is_empty() {
                Outcome::Failed
            } else {
                Outcome::Partial
            };
            t.detail = Some(match t.detail.take() {
                Some(why) => format!("duplicate peer command, {why}"),
                None => "duplicate peer command".into(),
            });
        }
    }
    tables
}

/// The table of an outcome with no row.
fn failed(vrf: &str, peer: IpAddr, d: Direction, detail: impl Into<String>) -> Table {
    Table {
        vrf: vrf.to_string(),
        peer,
        direction: d,
        outcome: Outcome::Failed,
        detail: Some(detail.into()),
        rows: Vec::new(),
    }
}

/// The outcome of a table with `rows` read rows and `unread` row-shaped
/// parts that are not read.
fn outcome(rows: usize, unread: usize) -> (Outcome, Option<String>) {
    let detail = (unread > 0).then(|| format!("{unread} paths not read"));
    match (rows, unread) {
        (0, 0) => (Outcome::CompleteEmpty, None),
        (_, 0) => (Outcome::Complete, None),
        (0, _) => (Outcome::Failed, detail),
        _ => (Outcome::Partial, detail),
    }
}

/// Parse complete AS segments. A delimiter must close its own segment
/// before another starts. Empty input denotes the known empty path.
pub fn as_path(text: &str) -> Option<AsPath> {
    let mut segments: Vec<AsSegment> = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let (kind, close) = match rest.as_bytes()[0] {
            b'(' => (SegmentKind::ConfedSequence, ')'),
            b'[' => (SegmentKind::ConfedSet, ']'),
            b'{' => (SegmentKind::Set, '}'),
            _ => {
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                let asn = rest[..end].parse::<Asn>().ok()?;
                match segments.last_mut() {
                    Some(s) if s.kind == SegmentKind::Sequence => s.asns.push(asn),
                    _ => segments.push(AsSegment {
                        kind: SegmentKind::Sequence,
                        asns: vec![asn],
                    }),
                }
                rest = rest[end..].trim_start();
                continue;
            }
        };
        let (body, tail) = rest[1..].split_once(close)?;
        if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
            return None;
        }
        let asns = if kind == SegmentKind::ConfedSequence {
            body.split_whitespace()
                .map(|t| t.parse::<Asn>().ok())
                .collect::<Option<Vec<_>>>()?
        } else {
            body.split(',')
                .map(|t| t.trim().parse::<Asn>().ok())
                .collect::<Option<Vec<_>>>()?
        };
        if asns.is_empty() {
            return None;
        }
        segments.push(AsSegment { kind, asns });
        rest = tail.trim_start();
    }
    Some(AsPath { segments })
}

/// The origin of a word of a table.
fn origin(w: &str) -> Option<BgpOrigin> {
    match w {
        "i" | "igp" | "IGP" => Some(BgpOrigin::Igp),
        "e" | "egp" | "EGP" => Some(BgpOrigin::Egp),
        "?" | "incomplete" | "INCOMPLETE" | "Incomplete" => Some(BgpOrigin::Incomplete),
        _ => None,
    }
}

/// The communities of a text of `a:b` words.
fn communities(text: &str) -> Option<BTreeSet<Community>> {
    text.split_whitespace()
        .map(|c| c.parse::<Community>().ok())
        .collect()
}

// The text tables of IOS-XE and IOS-XR.

/// The tables of a text section.
fn text_tables(text: &str, file: &str) -> Vec<Table> {
    let lines: Vec<&str> = text.lines().collect();
    let heads: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with(NEIGHBOR_LINE))
        .map(|(i, _)| i)
        .collect();
    let mut out = Vec::new();
    for (k, &h) in heads.iter().enumerate() {
        let end = heads.get(k + 1).copied().unwrap_or(lines.len());
        let words: Vec<&str> = lines[h][NEIGHBOR_LINE.len()..].split_whitespace().collect();
        let (vrf, peer, d, is_failed) = match words.as_slice() {
            [v, a, d] => (*v, *a, *d, false),
            [v, a, d, "failed"] => (*v, *a, *d, true),
            _ => continue,
        };
        let (Ok(peer), Some(d)) = (peer.parse::<IpAddr>(), Direction::of(d)) else {
            continue;
        };
        if is_failed {
            out.push(failed(vrf, peer, d, "the command failed"));
            continue;
        }
        let body = lines[h + 1..end].join("\n");
        let offset = u32::try_from(h + 1).unwrap_or(u32::MAX);
        out.push(text_table(vrf, peer, d, &body, file, offset));
    }
    out
}

/// Validate every reported total. A missing counter is distinct from a
/// malformed counter or two answers that disagree.
fn check_totals(body: &str, prefixes: usize, paths: usize) -> Result<bool, String> {
    let mut counted = false;
    for line in body.lines().map(str::trim) {
        let mut words = line.split_whitespace();
        let malformed = || format!("invalid BGP table counter in {line}");
        let count = |word: Option<&str>| {
            word.and_then(|n| n.parse::<usize>().ok())
                .ok_or_else(malformed)
        };
        let n = match words.next() {
            Some("Total")
                if words.next() == Some("number")
                    && words.next() == Some("of")
                    && words.next() == Some("prefixes") =>
            {
                count(words.next())?
            }
            Some("Processed") => {
                let n = count(words.next())?;
                if !matches!(words.next(), Some("prefixes," | "prefix,")) {
                    return Err(malformed());
                }
                let m = count(words.next())?;
                if !matches!(words.next(), Some("path" | "paths")) {
                    return Err(malformed());
                }
                if m != paths {
                    return Err(format!(
                        "the answer states {m} paths and its table has {paths} ({line})"
                    ));
                }
                n
            }
            _ => continue,
        };
        counted = true;
        if n != prefixes {
            return Err(format!(
                "the answer states {n} prefixes and its table has {prefixes} ({line})"
            ));
        }
    }
    Ok(counted)
}

/// One text answer. `offset` is the line of the section before the first
/// line of `body`.
fn text_table(vrf: &str, peer: IpAddr, d: Direction, body: &str, file: &str, offset: u32) -> Table {
    if let Some(l) = body.lines().find(|l| l.trim_start().starts_with('%')) {
        return failed(vrf, peer, d, l.trim());
    }
    let mut rows = Vec::new();
    let mut unread = 0;
    let parsed = crate::bgp_table::path_rows(body);
    // A readable sibling must not turn a truncated row into proof of
    // absence. A wrapped prefix belongs to the range of its parsed row.
    let mut ranges = parsed.iter().map(|r| r.lines).peekable();
    for (i, line) in body.lines().enumerate() {
        let no = u32::try_from(i + 1).unwrap_or(u32::MAX);
        while ranges.peek().is_some_and(|&(_, end)| end < no) {
            ranges.next();
        }
        if ranges.peek().is_none_or(|&(start, _)| start > no)
            && crate::bgp_table::holds_path_rows(line)
        {
            unread += 1;
        }
    }
    for r in parsed {
        let Ok(prefix) = r.network.parse::<Prefix>() else {
            unread += 1;
            continue;
        };
        let status = r.status.as_deref().unwrap_or_default();
        rows.push(PathRow {
            prefix,
            next_hop: crate::bgp_table::next_hop_of(&r.next_hop),
            as_path: as_path(&r.as_path),
            unread_as_path: None,
            origin: origin(&r.origin.to_string()),
            med: r.metric,
            med_absent: false,
            path_number: None,
            local_pref: r.local_pref,
            weight: r.weight,
            communities: None,
            status: PathStatus::codes(status).into(),
            best: status.contains('>'),
            span: SourceSpan::new(
                file,
                offset.saturating_add(r.lines.0),
                offset.saturating_add(r.lines.1),
            ),
        });
    }
    if rows.is_empty() && unread > 0 {
        return failed(vrf, peer, d, "no path row of the answer is read");
    }
    let prefixes: BTreeSet<Prefix> = rows.iter().map(|r| r.prefix).collect();
    let (outcome, detail) = match check_totals(body, prefixes.len() + unread, rows.len() + unread) {
        Err(why) => return failed(vrf, peer, d, why),
        Ok(false) if rows.is_empty() => return failed(vrf, peer, d, "BGP table counter missing"),
        Ok(false) if unread == 0 => (Outcome::Partial, Some("BGP table counter missing".into())),
        Ok(_) => outcome(rows.len(), unread),
    };
    Table {
        vrf: vrf.to_string(),
        peer,
        direction: d,
        outcome,
        detail,
        rows,
    }
}

// The JSON tables of NX-OS and VyOS.

/// The tables of a JSON section.
fn json_tables(vendor: &str, bytes: &[u8], file: &str) -> Vec<Table> {
    let Ok(Value::Object(top)) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut index: u32 = 0;
    for (vrf, peers) in &top {
        let Some(peers) = peers.as_object() else {
            continue;
        };
        for (addr, dirs) in peers {
            let Ok(peer) = addr.parse::<IpAddr>() else {
                continue;
            };
            let Some(dirs) = dirs.as_object() else {
                continue;
            };
            for d in Direction::ALL {
                let Some(entry) = dirs.get(d.word()) else {
                    continue;
                };
                if let Some(e) = entry.get("failed") {
                    let why = e.as_str().unwrap_or("the command failed");
                    out.push(failed(vrf, peer, d, why));
                    continue;
                }
                let Some(answer) = entry.get("answer") else {
                    out.push(failed(vrf, peer, d, "the entry has no answer"));
                    continue;
                };
                let t = match vendor {
                    "nxos" => nxos_table(vrf, peer, d, answer, file, &mut index),
                    _ => frr_table(vrf, peer, d, answer, file, &mut index),
                };
                out.push(t);
            }
        }
    }
    out
}

/// The answer of a command that is not a JSON object: the first line of a
/// `%` text, else a reason.
fn text_answer(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    let t = s.trim();
    if t.starts_with('%') {
        return Some(t.lines().next().unwrap_or_default().to_string());
    }
    Some("the answer is not a JSON object".to_string())
}

/// A malformed subtree cannot stand for an empty answer. Retain the
/// readable siblings but exclude the table from complete coverage.
fn rows<'a>(v: &'a Value, name: &str, unread: &mut usize) -> &'a [Value] {
    match v
        .get(format!("TABLE_{name}"))
        .and_then(|t| t.get(format!("ROW_{name}")))
    {
        Some(Value::Array(a)) if !a.is_empty() || name == "prefix" => a,
        Some(o @ Value::Object(_)) => std::slice::from_ref(o),
        _ => {
            *unread += 1;
            &[]
        }
    }
}

/// A number as a JSON number or a string of digits.
fn num(v: Option<&Value>) -> Option<u32> {
    match v? {
        Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn text(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
}

fn truth(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        Some(Value::Object(o)) => truth(o.get("overall")),
        _ => false,
    }
}

fn next_row(index: &mut u32) -> u32 {
    *index = index.saturating_add(1);
    *index
}

/// One NX-OS answer: vrf, address family, sub-family, route
/// distinguisher, prefix and path. A sub-family with its prefixes and no
/// route distinguisher level is read too.
fn nxos_table(
    vrf: &str,
    peer: IpAddr,
    d: Direction,
    answer: &Value,
    file: &str,
    index: &mut u32,
) -> Table {
    if let Some(why) = text_answer(answer) {
        return failed(vrf, peer, d, why);
    }
    let Some(o) = answer.as_object() else {
        return failed(vrf, peer, d, "the answer is not a JSON object");
    };
    if !o.is_empty() && !o.contains_key("TABLE_vrf") {
        return failed(vrf, peer, d, "the answer has no TABLE_vrf");
    }
    let mut out = Vec::new();
    let mut unread = 0;
    for v in if o.is_empty() {
        &[][..]
    } else {
        rows(answer, "vrf", &mut unread)
    } {
        if let Some(name) = v.get("vrf-name-out")
            && name.as_str() != Some(vrf)
        {
            return failed(vrf, peer, d, "VRF differs from the collected command");
        }
        for afi in rows(v, "afi", &mut unread) {
            if afi.get("afi").is_some()
                && num(afi.get("afi")) != Some(if peer.is_ipv4() { 1 } else { 2 })
            {
                return failed(
                    vrf,
                    peer,
                    d,
                    "address family differs from the collected command",
                );
            }
            for safi in rows(afi, "safi", &mut unread) {
                if safi.get("safi").is_some() && num(safi.get("safi")) != Some(1) {
                    return failed(vrf, peer, d, "expected a unicast table");
                }
                let holders = if safi.get("TABLE_rd").is_some() {
                    rows(safi, "rd", &mut unread)
                } else {
                    std::slice::from_ref(safi)
                };
                for h in holders {
                    for p in rows(h, "prefix", &mut unread) {
                        let prefix = text(p.get("ipprefix")).and_then(|x| x.parse::<Prefix>().ok());
                        for path in rows(p, "path", &mut unread) {
                            let n = next_row(index);
                            if !path.is_object() {
                                unread += 1;
                                continue;
                            }
                            let Some(prefix) = prefix else {
                                unread += 1;
                                continue;
                            };
                            let Ok(next_hop) = hop_column(path.get("ipnexthop")) else {
                                unread += 1;
                                continue;
                            };
                            let column = text(path.get("aspath"));
                            let parsed = column.and_then(as_path);
                            out.push(PathRow {
                                prefix,
                                next_hop,
                                unread_as_path: column.filter(|_| parsed.is_none()).map(Box::from),
                                as_path: parsed,
                                origin: text(path.get("origin")).and_then(origin),
                                med: num(path.get("metric")),
                                med_absent: text(path.get("metric")) == Some(""),
                                path_number: num(path.get("pathnr")),
                                local_pref: num(path.get("localpref")),
                                weight: num(path.get("weight")),
                                communities: text(path.get("community")).and_then(communities),
                                status: RowStatus {
                                    eligibility: PathStatus::nxos(path),
                                    multipath: false,
                                    extended: match path.get("extended-communities") {
                                        Some(Value::Array(values)) if values.is_empty() => {
                                            AttributeEvidence::Known
                                        }
                                        Some(Value::Array(_)) => AttributeEvidence::Unsupported,
                                        _ => AttributeEvidence::Unread,
                                    },
                                },
                                best: truth(path.get("best"))
                                    || text(path.get("best")) == Some("bestpath"),
                                span: SourceSpan::row(file, n),
                            });
                        }
                    }
                }
            }
        }
    }
    let (outcome, detail) = outcome(out.len(), unread);
    Table {
        vrf: vrf.to_string(),
        peer,
        direction: d,
        outcome,
        detail,
        rows: out,
    }
}

/// The reason why an FRR answer is not a table that the reader reads
/// whole, after HST `_route_table_problem`: the table key of the direction
/// is an object, each key is an IPv4 prefix, each value is a path object or
/// a list of path objects with one path or more, and the prefix counter, if
/// the answer states one, is the number of prefixes. An empty received or
/// advertised table states the counter 0.
fn frr_problem(o: &serde_json::Map<String, Value>, d: Direction) -> Option<String> {
    let (key, counter) = d.frr_keys();
    let Some(table) = o.get(key) else {
        if o.is_empty() {
            return Some(format!(
                "the answer is an empty JSON object, with no {key} table"
            ));
        }
        return Some(format!("the answer has no {key} table"));
    };
    let Some(table) = table.as_object() else {
        return Some(format!(
            "the {key} table of the answer is not a JSON object"
        ));
    };
    let unread = table
        .iter()
        .filter(|(p, v)| {
            let v4 = p.parse::<Prefix>().is_ok_and(|x| x.is_ipv4());
            let ok = match v {
                Value::Object(_) => true,
                Value::Array(a) => !a.is_empty() && a.iter().all(Value::is_object),
                _ => false,
            };
            !(v4 && ok)
        })
        .count();
    if unread > 0 {
        return Some(format!(
            "{unread} of the {} prefixes of the {key} table are not read",
            table.len()
        ));
    }
    let alternate = (d == Direction::Accepted).then_some("totalPrefixCounter");
    for counter in std::iter::once(counter).chain(alternate) {
        if !o.contains_key(counter) {
            continue;
        }
        let Some(n) = num(o.get(counter)) else {
            return Some(format!("invalid {counter} in the {key} answer"));
        };
        if usize::try_from(n).ok() != Some(table.len()) {
            return Some(format!(
                "the answer states {counter} {n} and its {key} table has {} prefixes",
                table.len()
            ));
        }
    }
    if table.is_empty() && d != Direction::Accepted && !o.contains_key(counter) {
        return Some(format!(
            "the {key} table is empty and the answer states no {counter}"
        ));
    }
    None
}

/// Distinguish an omitted column from an explicitly malformed address.
fn hop_column(value: Option<&Value>) -> Result<Option<IpAddr>, ()> {
    match value {
        None => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => s.parse().map(Some).map_err(|_| ()),
        _ => Err(()),
    }
}

/// Prefer the used FRR hop. Without a mark the addresses must agree.
/// A malformed list cannot establish the peer as an implicit next hop.
fn frr_next_hop(path: &Value) -> Result<Option<IpAddr>, ()> {
    let direct = hop_column(path.get("nextHop"))?;
    let Some(value) = path.get("nexthops") else {
        return Ok(direct);
    };
    let hops = value.as_array().ok_or(())?;
    let mut used = None;
    let mut first = None;
    let mut different = false;
    for hop in hops {
        let ip = hop_column(hop.get("ip"))?.ok_or(())?;
        different |= *first.get_or_insert(ip) != ip;
        let selected = match hop.get("used") {
            None => false,
            Some(v) => flag(v).ok_or(())?,
        };
        if selected && *used.get_or_insert(ip) != ip {
            return Err(());
        }
    }
    if used.is_none() && different {
        return Err(());
    }
    let chosen = used.or(first).ok_or(())?;
    if direct.is_some_and(|ip| ip != chosen) {
        return Err(());
    }
    Ok(Some(chosen))
}

/// The AS path of an FRR path: `aspath.string`, `aspath` as a string, else
/// `path`. `None` when the path has none of these keys.
fn frr_as_path(path: &Value) -> Option<&str> {
    match path.get("aspath") {
        Some(Value::Object(o)) => text(o.get("string")),
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    }
    .or_else(|| text(path.get("path")))
}

fn frr_communities(path: &Value) -> Option<BTreeSet<Community>> {
    match path.get("community") {
        Some(Value::Object(o)) => text(o.get("string")).and_then(communities),
        Some(Value::String(s)) => communities(s),
        _ => None,
    }
}

/// One FRR answer.
fn frr_table(
    vrf: &str,
    peer: IpAddr,
    d: Direction,
    answer: &Value,
    file: &str,
    index: &mut u32,
) -> Table {
    if let Some(why) = text_answer(answer) {
        return failed(vrf, peer, d, why);
    }
    let Some(o) = answer.as_object() else {
        return failed(vrf, peer, d, "the answer is not a JSON object");
    };
    if let Some(why) = frr_problem(o, d) {
        return failed(vrf, peer, d, why);
    }
    // The VyOS collector discovers IPv4 peers and issues only IPv4
    // unicast route commands. Even an empty answer needs that scope.
    if !peer.is_ipv4() {
        return failed(vrf, peer, d, "VyOS route collection requires an IPv4 peer");
    }
    let (key, _) = d.frr_keys();
    let mut out = Vec::new();
    let mut unread = 0;
    for (p, v) in o.get(key).and_then(Value::as_object).into_iter().flatten() {
        let Ok(prefix) = p.parse::<Prefix>() else {
            continue;
        };
        let paths: Vec<&Value> = match v {
            Value::Array(a) => a.iter().collect(),
            other => vec![other],
        };
        for path in paths {
            let n = next_row(index);
            let Ok(next_hop) = frr_next_hop(path) else {
                unread += 1;
                continue;
            };
            let communities = frr_communities(path);
            let local_pref = num(path.get("locPrf"));
            // Omitted attributes are common in the compact table. A malformed
            // field or conflicting peer identity cannot attest to membership.
            let multipath = d == Direction::Accepted
                && path.get("multipath") == Some(&Value::Bool(true))
                && path.get("peerId").is_none_or(|v| {
                    v.as_str().and_then(|a| a.parse::<IpAddr>().ok()) == Some(peer)
                })
                && path.get("pathFrom").is_none_or(|v| v == "external")
                && (path.get("locPrf").is_none() || local_pref.is_some())
                && (path.get("community").is_none() || communities.is_some());
            out.push(PathRow {
                prefix,
                next_hop,
                as_path: frr_as_path(path).and_then(as_path),
                unread_as_path: None,
                origin: text(path.get("origin")).and_then(origin),
                med: num(path.get("metric")),
                med_absent: false,
                path_number: None,
                local_pref,
                weight: num(path.get("weight")),
                communities,
                status: RowStatus {
                    multipath,
                    ..PathStatus::frr(path).into()
                },
                best: truth(path.get("bestpath")) || truth(path.get("best")),
                span: SourceSpan::row(file, n),
            });
        }
    }
    let (outcome, detail) = outcome(out.len(), unread);
    Table {
        vrf: vrf.to_string(),
        peer,
        direction: d,
        outcome,
        detail,
        rows: out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_coverage_requires_the_command_vrf() {
        for name in ["BLUE", "RED"] {
            let body = serde_json::json!({"BLUE":{"192.0.2.1":{"routes":{"answer":{
                "TABLE_vrf":{"ROW_vrf":{"vrf-name-out":name,
                "TABLE_afi":{"ROW_afi":{"afi":1,"TABLE_safi":{"ROW_safi":{
                    "safi":1,"TABLE_prefix":{"ROW_prefix":[]}
                }}}}}}
            }}}}});
            let tables = read("nxos", Answer::Fresh(body.to_string().as_bytes(), "routes"));
            assert_eq!(tables.len(), 1);
            let table = &tables[0];
            assert_eq!(table.vrf, "BLUE");
            assert!(table.rows.is_empty());
            if name == "BLUE" {
                assert_eq!(table.outcome, Outcome::CompleteEmpty);
                assert!(table.detail.is_none());
            } else {
                assert_eq!(table.outcome, Outcome::Failed);
                assert_eq!(
                    table.detail.as_deref(),
                    Some("VRF differs from the collected command")
                );
            }
        }
    }

    fn truncated_siblings_do_not_prove_withdrawal() {
        use crate::bgp_table::{HEADER, print_row};
        for vendor in ["iosxe", "iosxr"] {
            for missing in ["198.51.100.0/24", "2001:db8:1::/64"] {
                let row = print_row(" *>", "10.0.0.0", "192.0.2.1", "0", "", "0", "64500 i");
                let text = format!(
                    "NEIGHBOR: default 192.0.2.1 routes\n{HEADER}\n{row}\n *>  {missing}\n"
                );
                let tables = read(vendor, Answer::Fresh(text.as_bytes(), "routes"));
                assert_eq!(tables[0].outcome, Outcome::Partial, "{vendor} {missing}");
                assert_eq!(tables[0].rows.len(), 1);
            }
        }
    }

    #[test]
    fn a_cut_address_cannot_prove_an_empty_or_complete_command() {
        crate::cases::check!(
            a_cut_address_cannot_prove_an_empty_or_complete_command_case,
            truncated_siblings_do_not_prove_withdrawal,
            first_octet_fragments_do_not_certify_absence,
        );
    }

    fn a_cut_address_cannot_prove_an_empty_or_complete_command_case() {
        use crate::bgp_table::{HEADER, print_row};
        let row = print_row(
            " *>",
            "198.51.100.128/25",
            "192.0.2.1",
            "0",
            "",
            "0",
            "64500 i",
        );
        for vendor in ["iosxe", "iosxr"] {
            for (body, expected) in [
                (" *>  198.51.".to_owned(), Outcome::Failed),
                (format!("{row}\n *>  198.51."), Outcome::Partial),
                (" *>  2001:db8:".to_owned(), Outcome::Failed),
                (
                    format!("{row}\nTotal number of prefixes 1"),
                    Outcome::Complete,
                ),
                (
                    "Total number of prefixes 0".to_owned(),
                    Outcome::CompleteEmpty,
                ),
            ] {
                let text = format!("NEIGHBOR: default 192.0.2.1 routes\n{HEADER}\n{body}\n");
                let tables = read(vendor, Answer::Fresh(text.as_bytes(), "routes"));
                assert_eq!(tables[0].outcome, expected, "{vendor} {body}");
            }
        }
    }

    fn first_octet_fragments_do_not_certify_absence() {
        use crate::bgp_table::{HEADER, print_row};
        let sibling = print_row(" *>", "192.0.2.0/24", "192.0.2.1", "0", "", "0", "64500 i");
        for vendor in ["iosxr", "iosxe"] {
            for cut in ["1", "19", "198", "198."] {
                for (other, outcome) in
                    [("", Outcome::Failed), (sibling.as_str(), Outcome::Partial)]
                {
                    let text = format!(
                        "NEIGHBOR: default 192.0.2.1 routes\n{HEADER}\n{other}\n *>  {cut}"
                    );
                    let tables = read(vendor, Answer::Fresh(text.as_bytes(), "routes"));
                    assert_eq!(tables[0].outcome, outcome, "{vendor} {text}");
                }
            }
        }
    }

    #[test]
    fn a_text_table_with_rows_and_no_counter_is_not_complete() {
        use crate::bgp_table::{HEADER, print_row};
        let row = print_row(
            " *>",
            "198.51.100.0/24",
            "192.0.2.1",
            "0",
            "",
            "0",
            "64500 i",
        );
        for (vendor, total) in [
            ("iosxe", "Total number of prefixes 1"),
            ("iosxr", "Processed 1 prefix, 1 path"),
        ] {
            let input = format!("NEIGHBOR: default 192.0.2.1 routes\n{HEADER}\n{row}\n");
            let cut = read(vendor, Answer::Fresh(input.as_bytes(), "routes"));
            assert_eq!(cut[0].outcome, Outcome::Partial);
            assert_eq!(cut[0].rows.len(), 1);
            let complete = format!("{input}{total}\n");
            let ok = read(vendor, Answer::Fresh(complete.as_bytes(), "routes"));
            assert_eq!(ok[0].outcome, Outcome::Complete);
            assert_eq!(cut[0].rows, ok[0].rows);
        }
    }

    #[test]
    fn text_coverage_distinguishes_cut_rows_from_wrapped_rows() {
        use crate::bgp_table::{HEADER, print_row};
        let wrapped = print_row(
            " *>",
            "198.51.100.128/25",
            "192.0.2.1",
            "0",
            "",
            "0",
            "64500 i",
        );
        for (body, expected) in [
            (
                format!("{wrapped}\n *>  203.0.113.0/24   192.0."),
                Outcome::Partial,
            ),
            (" *>  2001:db8:1::/64".to_string(), Outcome::Failed),
            (
                format!("{wrapped}\nProcessed 1 prefix, 1 path"),
                Outcome::Complete,
            ),
        ] {
            let text = format!("NEIGHBOR: default 192.0.2.1 routes\n{HEADER}\n{body}\n");
            let tables = read("iosxr", Answer::Fresh(text.as_bytes(), "routes"));
            assert_eq!(tables[0].outcome, expected, "{body}");
        }
    }

    #[test]
    fn a_text_section_gives_a_table_for_each_head() {
        use crate::bgp_table::{HEADER, print_row};
        let row = print_row(" *>", "10.0.0.0", "192.0.2.1", "0", "", "0", "64500 i");
        let text = format!(
            "NEIGHBOR: default 192.0.2.1 received-routes\n\
             % Inbound soft reconfiguration not enabled on 192.0.2.1\n\
             NEIGHBOR: default 192.0.2.1 routes\n\
             BGP table version is 4, local router ID is 192.0.2.9\n\
             {HEADER}\n\
             {row}\n\
             \n\
             Total number of prefixes 1 \n\
             NEIGHBOR: default 192.0.2.1 advertised-routes\n\
             \n\
             Total number of prefixes 0 \n\
             NEIGHBOR: RED 192.0.2.5 routes failed\n\
             NEIGHBOR: RED 192.0.2.5 advertised-routes\n\
             {HEADER}\n\
             {row}\n\
             \n\
             Total number of prefixes 2 \n"
        );
        let t = read("iosxe", Answer::Fresh(text.as_bytes(), "r1/bgp_routes"));
        let got: Vec<(&str, Direction, Outcome, usize)> = t
            .iter()
            .map(|x| (x.vrf.as_str(), x.direction, x.outcome, x.rows.len()))
            .collect();
        assert_eq!(
            got,
            [
                ("default", Direction::Received, Outcome::Failed, 0),
                ("default", Direction::Accepted, Outcome::Complete, 1),
                ("default", Direction::Advertised, Outcome::CompleteEmpty, 0),
                ("RED", Direction::Accepted, Outcome::Failed, 0),
                ("RED", Direction::Advertised, Outcome::Failed, 0),
            ]
        );
        let r = &t[1].rows[0];
        assert_eq!(r.prefix, "10.0.0.0/8".parse::<Prefix>().unwrap());
        assert_eq!(r.next_hop, Some(ip("192.0.2.1")));
        assert_eq!(r.as_path, Some(AsPath::sequence(&[64500])));
        assert!(r.best);
        assert_eq!(r.span, SourceSpan::new("r1/bgp_routes", 6, 6));
        assert!(
            t[4].detail
                .as_deref()
                .unwrap()
                .contains("states 2 prefixes")
        );
    }

    #[test]
    fn an_nxos_section_with_2_paths_an_empty_table_and_a_failed_command() {
        let json = r#"{"default":{"192.0.2.1":{
            "received-routes":{"answer":{}},
            "routes":{"answer":{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_afi":{"ROW_afi":[{"afi":"1","TABLE_safi":{"ROW_safi":[{"safi":"1","TABLE_prefix":{"ROW_prefix":[{"ipprefix":"198.51.100.0/24","TABLE_path":{"ROW_path":[
                {"pathnr":"0","ipnexthop":"192.0.2.1","aspath":"64500 64501","localpref":"100","metric":"5","origin":"i","weight":"0","best":"true","community":"64500:1"},
                {"pathnr":"1","ipnexthop":"192.0.2.2","aspath":"64502","localpref":"100","metric":"","origin":"e","weight":"0","best":"false"}]}}]}}]}}]}}]}}},
            "advertised-routes":{"failed":"timeout"}}}}"#;
        let t = read("nxos", Answer::Fresh(json.as_bytes(), "n1/bgp_routes"));
        assert_eq!(t.len(), 3);
        assert_eq!(t[0].outcome, Outcome::CompleteEmpty);
        assert_eq!(t[1].outcome, Outcome::Complete);
        assert_eq!(t[1].rows.len(), 2);
        assert_eq!(t[1].rows[0].med, Some(5));
        assert_eq!(t[1].rows[1].med, None);
        assert_eq!(t[1].rows[1].origin, Some(BgpOrigin::Egp));
        assert!(t[1].rows[0].best && !t[1].rows[1].best);
        assert_eq!(
            t[1].rows[0].communities,
            Some(BTreeSet::from([Community::new(64500, 1)]))
        );
        assert_eq!(t[1].rows[1].communities, None);
        assert_eq!(t[2].outcome, Outcome::Failed);
    }

    #[test]
    fn an_frr_path_with_no_community_or_an_unread_community_has_no_known_communities() {
        let path = |v: &str| serde_json::from_str::<Value>(v).unwrap();
        assert_eq!(frr_communities(&path(r#"{"path":"64500"}"#)), None);
        assert_eq!(
            frr_communities(&path(r#"{"community":{"string":"64500:1 no-such"}}"#)),
            None
        );
        assert_eq!(
            frr_communities(&path(r#"{"community":{"string":"64500:1"}}"#)),
            Some(BTreeSet::from([Community::new(64500, 1)]))
        );
    }

    #[test]
    fn a_json_path_with_no_as_path_key_has_no_known_as_path_and_an_empty_value_is_empty() {
        let json = r#"{"default":{"192.0.2.1":{
            "routes":{"answer":{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_afi":{"ROW_afi":[{"afi":"1","TABLE_safi":{"ROW_safi":[{"safi":"1","TABLE_prefix":{"ROW_prefix":[{"ipprefix":"198.51.100.0/24","TABLE_path":{"ROW_path":[
                {"pathnr":"0","ipnexthop":"192.0.2.1","aspath":"","origin":"i","best":"true"},
                {"pathnr":"1","ipnexthop":"192.0.2.2","origin":"i","best":"false"}]}}]}}]}}]}}]}}}}}}"#;
        let t = read("nxos", Answer::Fresh(json.as_bytes(), "n1/bgp_routes"));
        assert_eq!(t[0].outcome, Outcome::Complete);
        assert_eq!(t[0].rows[0].as_path, Some(AsPath::default()));
        assert_eq!(t[0].rows[1].as_path, None);
        let path = |v: &str| serde_json::from_str::<Value>(v).unwrap();
        assert_eq!(frr_as_path(&path(r#"{"origin":"IGP"}"#)), None);
        assert_eq!(frr_as_path(&path(r#"{"path":""}"#)), Some(""));
        assert_eq!(
            frr_as_path(&path(r#"{"aspath":{"string":""},"path":"64500"}"#)),
            Some("")
        );
    }

    #[test]
    fn an_frr_section_checks_the_table_and_the_prefix_counter() {
        let json = r#"{"default":{"192.0.2.1":{
            "received-routes":{"answer":{"receivedRoutes":{"10.1.0.0/16":{"network":"10.1.0.0/16","nextHop":"192.0.2.1","metric":0,"weight":0,"path":"64500","origin":"IGP"}},"totalPrefixCounter":1}},
            "routes":{"answer":{"routes":{"10.1.0.0/16":[{"valid":true,"bestpath":true,"path":"64500","origin":"IGP","nexthops":[{"ip":"192.0.2.1","used":true}]},{"valid":true,"path":"64501 64500","origin":"IGP","nexthops":[{"ip":"192.0.2.3"}]}]},"numRoutes":2}},
            "advertised-routes":{"answer":{"advertisedRoutes":{},"totalPrefixCounter":0}}},
          "192.0.2.5":{"received-routes":{"answer":{}},"routes":{"answer":{"routes":{}}},"advertised-routes":{"answer":{"advertisedRoutes":{}}}}}}"#;
        let t = read("vyos", Answer::Fresh(json.as_bytes(), "v1/bgp_routes"));
        let got: Vec<(&str, Direction, Outcome, usize)> = t
            .iter()
            .map(|x| (x.vrf.as_str(), x.direction, x.outcome, x.rows.len()))
            .collect();
        assert_eq!(
            got,
            [
                ("default", Direction::Received, Outcome::Complete, 1),
                ("default", Direction::Accepted, Outcome::Failed, 0),
                ("default", Direction::Advertised, Outcome::CompleteEmpty, 0),
                ("default", Direction::Received, Outcome::Failed, 0),
                ("default", Direction::Accepted, Outcome::CompleteEmpty, 0),
                ("default", Direction::Advertised, Outcome::Failed, 0),
            ]
        );
        assert!(t[1].detail.as_deref().unwrap().contains("numRoutes 2"));
        assert_eq!(t[0].rows[0].next_hop, Some(ip("192.0.2.1")));
        assert_eq!(t[0].rows[0].origin, Some(BgpOrigin::Igp));
    }

    #[test]
    fn malformed_next_hops_in_nxos_are_not_blank_columns() {
        use serde_json::json;
        let paths = json!([{"ipnexthop": {}}, {"ipnexthop": "192.0.2.1"}]);
        let mut row = json!({"ipprefix": "198.51.100.0/24", "TABLE_path": {"ROW_path": paths}});
        for key in ["prefix", "safi", "afi", "vrf"] {
            row = json!({format!("TABLE_{key}"): {format!("ROW_{key}"): [row]}});
        }
        let table = nxos_table(
            "default",
            "192.0.2.3".parse().unwrap(),
            Direction::Accepted,
            &row,
            "r/routes",
            &mut 0,
        );
        assert_eq!(table.outcome, Outcome::Partial);
        assert_eq!(table.rows.len(), 1);
        assert_eq!(table.rows[0].next_hop, Some("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn malformed_next_hops_cannot_turn_into_the_session_address() {
        use serde_json::json;
        for bad in [
            json!({"nextHop": 42}),
            json!({"nexthops": null}),
            json!({"nexthops": [{"used": true}]}),
            json!({"nexthops": [false, {"ip": "192.0.2.1"}]}),
            json!({"nexthops": [{"ip": "192.0.2.1"}, {"ip": "192.0.2.2"}]}),
            json!({"nexthops": [{"ip": "192.0.2.1", "used": true},
                                {"ip": "192.0.2.2", "used": true}]}),
        ] {
            let answer = json!({"routes": {
                "198.51.100.0/24": [bad],
                "203.0.113.0/24": [{"nexthops": [{"ip": "192.0.2.1"},
                                                {"ip": "192.0.2.2", "used": true}]}]
            }, "numRoutes": 2});
            let table = frr_table(
                "default",
                "192.0.2.3".parse().unwrap(),
                Direction::Accepted,
                &answer,
                "r/routes",
                &mut 0,
            );
            assert_eq!(table.outcome, Outcome::Partial, "{bad}");
            assert_eq!(table.rows.len(), 1);
            assert_eq!(table.rows[0].next_hop, Some("192.0.2.2".parse().unwrap()));
            assert_eq!(table.rows[0].span, SourceSpan::row("r/routes", 2));
        }
    }

    #[test]
    fn contradictory_or_malformed_counters_cannot_prove_absence() {
        for (vendor, body) in [
            ("iosxe", "Total number of prefixes n/a"),
            (
                "iosxe",
                "Total number of prefixes 0\nTotal number of prefixes 1",
            ),
            ("iosxr", "Processed 0 prefixes, 1 path"),
            ("iosxr", "Processed 0 prefixes, unknown paths"),
            ("iosxr", "Processed 18446744073709551616 prefixes, 0 paths"),
        ] {
            let text = format!("NEIGHBOR: default 192.0.2.1 routes\n{body}\n");
            let tables = read(vendor, Answer::Fresh(text.as_bytes(), "edge/routes"));
            assert_eq!(tables[0].outcome, Outcome::Failed, "{body}");
            assert!(
                tables[0]
                    .detail
                    .as_deref()
                    .unwrap()
                    .contains(body.lines().last().unwrap())
            );
        }
        let json = br#"{"default":{"192.0.2.1":{
            "routes":{"answer":{"routes":{},"numRoutes":"?"}},
            "received-routes":{"answer":{"receivedRoutes":{"198.51.100.0/24":{}},"totalPrefixCounter":-1}}
        }}}"#;
        let tables = read("vyos", Answer::Fresh(json, "edge/routes"));
        assert_eq!(tables.len(), 2);
        assert!(tables.iter().all(|t| t.outcome == Outcome::Failed));
    }

    #[test]
    fn broken_nxos_tables_cannot_prove_absence() {
        let json = br#"{"default":{"192.0.2.1":{
            "received-routes":{"answer":{"TABLE_vrf":null}},
            "routes":{"answer":{"TABLE_vrf":{"ROW_vrf":[{}]}}},
            "advertised-routes":{"answer":{"TABLE_vrf":{"ROW_vrf":false}}}
        }}}"#;
        let tables = read("nxos", Answer::Fresh(json, "edge/routes"));
        assert_eq!(tables.len(), 3);
        assert!(
            tables.iter().all(|t| t.outcome == Outcome::Failed),
            "{tables:?}"
        );
    }

    #[test]
    fn a_statusless_peer_row_does_not_assert_selection() {
        let body = b"NEIGHBOR: BLUE 192.0.2.1 routes\nNetwork Next Hop From AS Path\n198.51.100.0/24 192.0.2.1 192.0.2.5 64510 64511?\nProcessed 1 prefix, 1 path\n";
        let tables = read("iosxr", Answer::Fresh(body, "edge/routes"));
        assert_eq!(tables[0].outcome, Outcome::Complete);
        assert!(!tables[0].rows[0].best);
    }

    #[test]
    fn ambiguous_commands_cannot_supply_complete_coverage() {
        let body = b"NEIGHBOR: BLUE 192.0.2.1 routes\nTotal number of prefixes 0\nNEIGHBOR: BLUE 192.0.2.1 routes failed\nNEIGHBOR: GREEN 192.0.2.1 routes\nTotal number of prefixes 0\n";
        let tables = read("iosxe", Answer::Fresh(body, "edge/routes"));
        assert_eq!(tables.len(), 3);
        assert!(!tables[0].complete());
        assert_eq!(tables[1].outcome, Outcome::Failed);
        assert_eq!(tables[2].outcome, Outcome::CompleteEmpty);
    }

    #[test]
    fn empty_vyos_table_requires_a_collectable_peer() {
        let data = br#"{"RED":{
            "192.0.2.1":{"routes":{"answer":{"routes":{}}}},
            "2001:db8::1":{"routes":{"answer":{"routes":{}}}}
        }}"#;
        let tables = read("vyos", Answer::Fresh(data, "edge/table"));
        assert_eq!(tables.len(), 2);
        for t in tables {
            if t.peer.is_ipv4() {
                assert_eq!(t.outcome, Outcome::CompleteEmpty);
            } else {
                assert_eq!(t.outcome, Outcome::Failed);
                assert!(t.detail.as_deref().unwrap().contains("IPv4"));
            }
        }
    }

    #[test]
    fn legacy_commands_cannot_certify_cross_family_nlri_or_another_vrf() {
        use crate::bgp_table::{HEADER, print_row};
        use rsim_routing::bgp::Family;
        for (peer, prefix, hop, family) in [
            (
                "192.0.2.1",
                "2001:db8::/64",
                "2001:db8::1",
                Family::Ipv4Unicast,
            ),
            (
                "2001:db8::1",
                "192.0.2.0/24",
                "192.0.2.1",
                Family::Ipv6Unicast,
            ),
        ] {
            let row = print_row(" *>", prefix, hop, "0", "", "0", "64500 i");
            let body = format!(
                "NEIGHBOR: BLUE {peer} routes\n{HEADER}\n{row}\nTotal number of prefixes 1\nNEIGHBOR: RED {peer} routes\nTotal number of prefixes 0\nNEIGHBOR: BLUE {peer} received-routes failed\n"
            );
            for vendor in ["iosxe", "iosxr"] {
                let t = read(vendor, Answer::Fresh(body.as_bytes(), "edge/table"));
                assert_eq!(t.len(), 3);
                assert_eq!(t[0].vrf, "BLUE");
                assert_eq!(t[0].outcome, Outcome::Failed, "{t:?}");
                assert!(t[0].rows.is_empty());
                assert_eq!(t[1].vrf, "RED");
                assert_eq!(t[1].command_family(), family);
                assert_eq!(t[1].outcome, Outcome::CompleteEmpty);
                assert_eq!(t[2].outcome, Outcome::Failed);
                assert!(read(vendor, Answer::Failed("expired")).is_empty());
            }
        }
    }

    #[test]
    fn a_complete_table_only_covers_its_requested_nlri_family() {
        let v = serde_json::json!({"default":{"192.0.2.1":{"routes":{"answer":{
            "TABLE_vrf":{"ROW_vrf":{"TABLE_afi":{"ROW_afi":{"afi":"2","TABLE_safi":{"ROW_safi":{
                "safi":"1","TABLE_prefix":{"ROW_prefix":[]}
            }}}}}}
        }}}}});
        let tables = read(
            "nxos",
            Answer::Fresh(v.to_string().as_bytes(), "edge/table"),
        );
        assert_eq!(tables[0].outcome, Outcome::Failed);
        let text=b"NEIGHBOR: BLUE 192.0.2.1 routes\nNetwork Next Hop From AS Path\n2001:db8:1::/64 2001:db8::1 Local i\nProcessed 1 prefix, 1 path\n";
        let tables = read("iosxr", Answer::Fresh(text, "edge/table"));
        assert_eq!(tables[0].outcome, Outcome::Failed);
    }

    #[test]
    fn path_segments_keep_their_kind_boundaries_and_full_as_numbers() {
        let p = as_path("(64512 64513) 64500 {64501,64502}").unwrap();
        assert_eq!(p.len(), 2);
        let got: Vec<_> = p
            .segments
            .iter()
            .map(|s| (s.kind, s.asns.iter().map(|a| a.0).collect::<Vec<_>>()))
            .collect();
        assert_eq!(
            got,
            [
                (SegmentKind::ConfedSequence, vec![64512, 64513]),
                (SegmentKind::Sequence, vec![64500]),
                (SegmentKind::Set, vec![64501, 64502]),
            ]
        );
        let path =
            as_path("(1.10 65536) (64500) [64501, 64502] {64503, 65535.65535} 64504").unwrap();
        let segments: Vec<_> = path
            .segments
            .iter()
            .map(|s| (s.kind, s.asns.iter().map(|a| a.0).collect::<Vec<_>>()))
            .collect();
        assert_eq!(
            segments,
            vec![
                (SegmentKind::ConfedSequence, vec![65546, 65536]),
                (SegmentKind::ConfedSequence, vec![64500]),
                (SegmentKind::ConfedSet, vec![64501, 64502]),
                (SegmentKind::Set, vec![64503, u32::MAX]),
                (SegmentKind::Sequence, vec![64504]),
            ]
        );
        assert_eq!(path.len(), 2);
        assert!(path.contains_confed(Asn(64502)));
        assert_eq!(as_path(&path.to_string()), Some(path));
    }

    #[test]
    fn malformed_segments_do_not_become_known_paths() {
        assert_eq!(as_path(""), Some(AsPath::default()));
        assert_eq!(as_path("64500 x"), None);
        for text in [
            "(1 (2)",
            "(1 {2} 3)",
            "(1 2",
            "1)",
            "[]",
            "()",
            "{}",
            "{1,}",
            "[1,,2]",
            "4294967296",
            "65536.0",
            "1.65536",
            "1.2.3",
            "(1)2",
        ] {
            assert_eq!(as_path(text), None, "{text}");
        }
        assert_eq!(as_path(" "), Some(AsPath::default()));
    }

    #[test]
    fn frr_advertisement_does_not_assert_local_selection() {
        let data = br#"{"BLUE":{"192.0.2.1":{
            "advertised-routes":{"answer":{"advertisedRoutes":{
                "198.51.100.0/24":{"nextHop":"192.0.2.2","path":"64500"}
            },"totalPrefixCounter":1}}
        }}}"#;
        let tables = read("vyos", Answer::Fresh(data, "edge/table"));
        assert_eq!(tables[0].outcome, Outcome::Complete);
        assert_eq!(tables[0].direction, Direction::Advertised);
        assert!(!tables[0].rows[0].best);
    }

    #[test]
    fn path_status_is_independent_of_command_coverage_and_best_marker() {
        use crate::bgp_table::{HEADER, print_row};
        use PathStatus::*;
        for vendor in ["iosxr", "iosxe"] {
            for (marker, expected) in [
                (" h", History),
                (" d", Damped),
                (" S", Stale),
                (" *", Valid),
                (" I*", Valid),
                (" r", Unreported),
            ] {
                let row = print_row(
                    marker,
                    "198.51.100.0/24",
                    "192.0.2.1",
                    "0",
                    "",
                    "0",
                    "64500 i",
                );
                let body = format!(
                    "NEIGHBOR: BLUE 192.0.2.1 routes\n{HEADER}\n{row}\nProcessed 1 prefix, 1 path\n"
                );
                let tables = read(vendor, Answer::Fresh(body.as_bytes(), "edge/table"));
                assert_eq!(tables[0].outcome, Outcome::Complete, "{vendor} {marker}");
                let r = &tables[0].rows[0];
                assert_eq!(r.status, expected, "{vendor} {marker}");
                assert!(!r.best);
                assert_eq!(r.span, SourceSpan::new("edge/table", 3, 3));
            }
        }
        let json = br#"{"BLUE":{"192.0.2.1":{
            "routes":{"answer":{"routes":{"198.51.100.0/24":[
                {"valid":true,"bestpath":true,"damped":true},
                {"history":true},{"valid":false},{"valid":"unread"},{"valid":true},
                {"removed":true},{"stale":true},{"path":"64500"}
            ]},"numRoutes":1}}
        }}}"#;
        let tables = read("vyos", Answer::Fresh(json, "edge/table"));
        assert_eq!(tables[0].outcome, Outcome::Complete);
        assert!(tables[0].rows[0].best);
        assert_eq!(
            tables[0].rows.iter().map(|r| r.status).collect::<Vec<_>>(),
            [
                Damped, History, Invalid, Unread, Valid, Removed, Stale, Unreported
            ]
        );
        let json=br#"{"BLUE":{"192.0.2.1":{"received-routes":{"answer":{
            "TABLE_vrf":{"ROW_vrf":[{"TABLE_afi":{"ROW_afi":[{"TABLE_safi":{"ROW_safi":[{
                "TABLE_prefix":{"ROW_prefix":[{"ipprefix":"198.51.100.0/24","TABLE_path":{"ROW_path":[
                    {"pathhistory":"true"},{"pathdeleted":true},{"pathstaled":true},{"pathvalid":"false"},{"pathvalid":"true"},{"statuscode":"d"}
                ]}}]}
            }]}}]}}]}
        }}}}}"#;
        let tables = read("nxos", Answer::Fresh(json, "edge/table"));
        assert_eq!(tables[0].outcome, Outcome::Complete);
        assert_eq!(
            tables[0].rows.iter().map(|r| r.status).collect::<Vec<_>>(),
            [History, Removed, Stale, Invalid, Valid, Damped]
        );
    }
}
