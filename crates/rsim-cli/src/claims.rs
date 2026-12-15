//! The claims of a loaded twin: the evidence rows of each claim on its
//! scope.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};

use rsim_contract::claim::{self, ClaimArgs, ClaimOut, ClaimResult, ClaimsOut, Evidence};
use rsim_contract::twin::TwinJson;
use rsim_core::{MtuBound, NetFunction, PathMtu, SourceSpan, VerdictKind};
use rsim_engine::{Answer, ReplyResult};
use rsim_functions::{Egress, LinkFacts, PortEgress, RouteLookup};
use rsim_ingest::bgp::Outcome;
use rsim_ingest::links::{
    AddressValue, Asn, AsnValue, BgpFar, BgpPeer, BgpPeerFact, FarSide, PeerSource,
};
use serde_json::{Value, json};

use crate::commands::{self, Loaded};
use crate::error::{ErrorCode, QueryError};
use crate::json::VERSION;

/// The claim catalog.
pub fn catalog() -> ClaimsOut {
    ClaimsOut {
        rsim_json: VERSION,
        kind: "claims".into(),
        claims: claim::CLAIMS,
    }
}

fn spans(s: &[SourceSpan]) -> Vec<String> {
    s.iter()
        .map(|s| format!("{}:{}-{}", s.file, s.first_line, s.last_line))
        .collect()
}

fn invalid(d: String) -> QueryError {
    QueryError::new(ErrorCode::InvalidQuery, d)
}

/// The links of the functions that `keep` selects: the subject, the
/// device and the link facts, if the link has them.
fn links<'a>(
    t: &'a Loaded,
    keep: &dyn Fn(&dyn NetFunction) -> bool,
) -> Vec<(String, Option<&'a LinkFacts>)> {
    let mut out = Vec::new();
    for f in t.functions() {
        if !keep(f.as_ref()) {
            continue;
        }
        let any: &dyn Any = f.as_ref();
        if let Some(e) = any.downcast_ref::<Egress>() {
            for l in &e.links {
                if let Some(peer) = &l.peer {
                    out.push((format!("{} to {peer}", f.id()), l.facts.as_ref()));
                }
            }
        } else if let Some(p) = any.downcast_ref::<PortEgress>() {
            for peer in &p.peers {
                out.push((format!("{} to {}", f.id(), peer.target), peer.link.as_ref()));
            }
        }
    }
    out
}

pub(crate) fn speed_duplex(subject: String, facts: Option<&LinkFacts>) -> Evidence {
    let (local, remote) = match facts {
        Some(f) => (Some(&f.local), f.remote.as_ref()),
        None => (None, None),
    };
    let end = |e: Option<&rsim_functions::LinkEnd>| {
        e.map_or(
            Value::Null,
            |e| json!({"speed_mbps": e.speed_mbps, "full_duplex": e.full_duplex}),
        )
    };
    let pair = |a: Option<u64>, b: Option<u64>| (a, b);
    let (ls, rs) = pair(
        local.and_then(|e| e.speed_mbps),
        remote.and_then(|e| e.speed_mbps),
    );
    let (ld, rd) = (
        local.and_then(|e| e.full_duplex),
        remote.and_then(|e| e.full_duplex),
    );
    let mut mismatch = Vec::new();
    if let (Some(a), Some(b)) = (ls, rs)
        && a != b
    {
        mismatch.push(format!("speed {a} Mbit/s and {b} Mbit/s"));
    }
    if let (Some(a), Some(b)) = (ld, rd)
        && a != b
    {
        mismatch.push("full duplex and half duplex".to_string());
    }
    let known = ls.is_some() && rs.is_some() && ld.is_some() && rd.is_some();
    let (result, reason, detail) = if !mismatch.is_empty() {
        (ClaimResult::Refuted, "mismatch", mismatch.join("; "))
    } else if known {
        (ClaimResult::Confirmed, "match", String::new())
    } else {
        (
            ClaimResult::Unknown,
            "not_collected",
            "the speed or the duplex of an end is not collected".to_string(),
        )
    };
    Evidence {
        subject,
        result,
        expected: Some(end(local)),
        observed: Some(end(remote)),
        reason: reason.into(),
        detail,
        provenance: facts.map(|f| spans(&f.spans())).unwrap_or_default(),
    }
}

/// The row of `path-mtu` for a link: refuted if the 2 ends have different
/// MTUs or an end is below `min`, confirmed if both MTUs are known, else
/// unknown.
pub fn path_mtu(
    l: &crate::tables::TwinLink,
    mtu: &crate::tables::Mtus,
    min: Option<u64>,
) -> Evidence {
    let (local, remote) = l.mtu(mtu);
    let (a, b) = (local.and_then(|m| m.0), remote.and_then(|m| m.0));
    let mut refuted = Vec::new();
    let mut reason = "below_minimum";
    if let (Some(a), Some(b)) = (a, b)
        && a != b
    {
        refuted.push(format!("MTU {a} and {b}"));
        reason = "mismatch";
    }
    if let Some(m) = min {
        let mut low: Vec<u64> = [a, b].into_iter().flatten().filter(|v| *v < m).collect();
        low.dedup();
        for v in low {
            refuted.push(format!("MTU {v} is below {m}"));
        }
    }
    let (result, reason, detail) = if !refuted.is_empty() {
        (ClaimResult::Refuted, reason, refuted.join("; "))
    } else if a.is_some() && b.is_some() {
        (ClaimResult::Confirmed, "match", String::new())
    } else {
        (
            ClaimResult::Unknown,
            "not_collected",
            "the MTU of an end is not collected".to_string(),
        )
    };
    let mut provenance = spans(&l.spans);
    provenance.extend(local.iter().chain(remote.iter()).map(|(_, s)| s.clone()));
    Evidence {
        subject: format!("{} to {}", l.function, l.peer),
        result,
        expected: Some(json!({"mtu": a, "min": min})),
        observed: Some(json!({"mtu": b})),
        reason: reason.into(),
        detail,
        provenance,
    }
}

/// The row of `path-mtu` for an egress interface with no far end: refuted
/// if its MTU is below `min`, confirmed if its MTU is known, else unknown.
pub fn end_mtu(e: &crate::tables::OpenEnd, mtu: &crate::tables::Mtus, min: u64) -> Evidence {
    let row = e
        .device
        .as_ref()
        .and_then(|d| mtu.get(&(d.clone(), e.interface.clone())));
    let v = row.and_then(|m| m.0);
    let (result, reason, detail) = match v {
        Some(v) if v < min => (
            ClaimResult::Refuted,
            "below_minimum",
            format!("MTU {v} is below {min}"),
        ),
        Some(_) => (ClaimResult::Confirmed, "match", String::new()),
        None => (
            ClaimResult::Unknown,
            "not_collected",
            "the MTU of the interface is not collected".to_string(),
        ),
    };
    let mut provenance = spans(&e.spans);
    provenance.extend(row.map(|(_, s)| s.clone()));
    Evidence {
        subject: e.function.to_string(),
        result,
        expected: Some(json!({"min": min})),
        observed: Some(json!({"mtu": v})),
        reason: reason.into(),
        detail,
        provenance,
    }
}

/// The row of `path-mtu` for the path MTU of a branch. With `min`: refuted
/// if the MTU is below `min`, confirmed if it is a known value of at least
/// `min`, else unknown. With no `min`: refuted if the MTU inside a tunnel
/// is below the known MTU outside it, confirmed if both are known values,
/// else unknown.
pub fn branch_mtu(subject: String, m: &PathMtu, min: Option<u64>) -> Evidence {
    let all = m.all();
    let inside = m.inside_tunnel.as_ref();
    let outside = m.outside_tunnel.as_ref();
    let not_known = || {
        (
            ClaimResult::Unknown,
            "not_collected",
            "the MTU of a link or the bytes of an encapsulation are not collected".to_string(),
        )
    };
    let (result, reason, detail) = match min {
        Some(min) => match all.bytes {
            Some(v) if v < min => (
                ClaimResult::Refuted,
                "below_minimum",
                format!("path MTU {v} is below {min}"),
            ),
            Some(_) if !all.upper_bound => (ClaimResult::Confirmed, "match", String::new()),
            _ => not_known(),
        },
        None => match (
            inside.and_then(|i| i.bytes),
            outside.filter(|o| !o.upper_bound).and_then(|o| o.bytes),
        ) {
            (Some(i), Some(o)) if i < o => (
                ClaimResult::Refuted,
                "tunnel_overhead",
                format!("path MTU {i} inside the tunnel is below {o} outside it"),
            ),
            _ if all.bytes.is_some() && !all.upper_bound => {
                (ClaimResult::Confirmed, "match", String::new())
            }
            _ => not_known(),
        },
    };
    let bound = |b: Option<&MtuBound>| {
        b.map_or(
            Value::Null,
            |b| json!({"mtu": b.bytes, "upper_bound": b.upper_bound}),
        )
    };
    Evidence {
        subject,
        result,
        expected: Some(json!({"min": min, "outside_tunnel": bound(outside)})),
        observed: Some(json!({
            "mtu": all.bytes,
            "upper_bound": all.upper_bound,
            "inside_tunnel": bound(inside),
        })),
        reason: reason.into(),
        detail,
        provenance: Vec::new(),
    }
}

/// Preserve the first terminal edge of each shared reply. Identity is
/// used only for membership, never for iteration order or output.
fn unique_replies(a: &Answer) -> impl Iterator<Item = (usize, &Answer)> {
    let mut seen = BTreeSet::new();
    a.replies.iter().enumerate().filter_map(move |(i, reply)| {
        let ReplyResult::Ran(answer) = &reply.result else {
            return None;
        };
        seen.insert(std::sync::Arc::as_ptr(answer))
            .then_some((i, answer.as_ref()))
    })
}

/// Bound path-dependent evidence before expanding the DAG. A shared
/// reply can be rendered once per forward path reaching its terminal edge.
fn evidence_limit(a: &Answer) -> Option<Evidence> {
    const LIMIT: usize = 4096;
    let forward = a.branch_count();
    let replies = unique_replies(a)
        .map(|(_, answer)| answer.branch_count())
        .max()
        .unwrap_or(0);
    (forward.saturating_mul(replies.saturating_add(1)) > LIMIT).then(|| Evidence {
        subject: "path evidence".into(),
        result: ClaimResult::Unknown,
        expected: None,
        observed: Some(json!({"forward_paths":forward, "largest_reply":replies})),
        reason: "unknown".into(),
        detail: format!("path evidence abbreviated because expansion may exceed {LIMIT} branches"),
        provenance: Vec::new(),
    })
}

/// The rows of `path-mtu` for the branches of an answer and of its replies.
fn branch_mtus(a: &Answer, prefix: &str, min: Option<u64>, out: &mut Vec<Evidence>) {
    if let Some(row) = evidence_limit(a) {
        out.push(row);
        return;
    }
    for b in a.branches() {
        if let Some(m) = &b.mtu {
            out.push(branch_mtu(format!("{prefix}branch {}", b.index), m, min));
        }
    }
    for (i, r) in a.forward_replies() {
        if let ReplyResult::Ran(x) = r {
            branch_mtus(x, &format!("{prefix}reply of branch {} ", i), min, out);
        }
    }
}

/// The functions of the branches of an answer and of its replies.
fn path_functions<'a>(a: &'a Answer, out: &mut BTreeSet<&'a str>) {
    a.visit_steps(|s| {
        out.insert(s.function.as_str());
    });
    for (_, reply) in unique_replies(a) {
        path_functions(reply, out);
    }
}

// A summary may be unknown even when each trace has a definite verdict.
fn unknown_parts(a: &Answer, prefix: &str) -> impl Iterator<Item = Evidence> {
    a.summary.iter().enumerate().filter_map(move |(i, p)| {
        let unknown = match &p.summary {
            rsim_engine::Summary::Same(v) => v.kind() == VerdictKind::Unknown,
            rsim_engine::Summary::SameKind(k) => *k == VerdictKind::Unknown,
            rsim_engine::Summary::DependsOnPath(ks) => ks.contains(&VerdictKind::Unknown),
        };
        unknown.then(|| Evidence {
            subject: format!("{prefix}summary part {i}"),
            result: ClaimResult::Refuted,
            expected: Some(json!("deliver, exit or drop")),
            observed: Some(json!("unknown")),
            reason: "unknown".into(),
            detail: match p.summary.verdict() {
                Some(rsim_core::Verdict::Unknown(r)) => format!("{:?}: {}", r.code, r.detail),
                _ => String::new(),
            },
            provenance: Vec::new(),
        })
    })
}

fn no_unknown(a: &Answer, prefix: &str, out: &mut Vec<Evidence>) {
    if let Some(row) = evidence_limit(a) {
        // A single counterexample settles this universal claim even
        // when the complete path listing exceeds the evidence budget.
        let witness = unknown_parts(a, prefix).next().or_else(|| {
            unique_replies(a)
                .find_map(|(i, reply)| unknown_parts(reply, &format!("{prefix}reply {i} ")).next())
        });
        out.extend(witness);
        out.push(row);
        return;
    }
    out.extend(unknown_parts(a, prefix));
    for b in a.branches() {
        let (result, reason, detail) = match b.verdict {
            rsim_core::Verdict::Unknown(r) => (
                ClaimResult::Refuted,
                "unknown",
                format!("{:?}: {}", r.code, r.detail),
            ),
            v => (ClaimResult::Confirmed, "match", format!("{:?}", v.kind())),
        };
        out.push(Evidence {
            subject: format!("{prefix}branch {}", b.index),
            result,
            expected: Some(json!("deliver, exit or drop")),
            observed: Some(json!(match b.verdict.kind() {
                VerdictKind::Deliver => "deliver",
                VerdictKind::Exit => "exit",
                VerdictKind::Drop => "drop",
                VerdictKind::Unknown => "unknown",
            })),
            reason: reason.into(),
            detail,
            provenance: b
                .steps
                .last()
                .map(|s| spans(&s.provenance))
                .unwrap_or_default(),
        });
    }
    for (i, r) in a.forward_replies() {
        let subject = format!("{prefix}reply of branch {i}");
        match r {
            ReplyResult::Ran(x) => no_unknown(x, &format!("{subject} "), out),
            ReplyResult::NotRun(why) => out.push(Evidence {
                subject,
                result: ClaimResult::Unknown,
                expected: Some(json!("deliver, exit or drop")),
                observed: None,
                reason: "unknown".into(),
                detail: format!("the reply did not run: {why}"),
                provenance: Vec::new(),
            }),
        }
    }
}

/// The kinds of the verdicts of a summary part.
fn part_kinds(s: &rsim_engine::Summary) -> BTreeSet<VerdictKind> {
    match s {
        rsim_engine::Summary::Same(v) => BTreeSet::from([v.kind()]),
        rsim_engine::Summary::SameKind(k) => BTreeSet::from([*k]),
        rsim_engine::Summary::DependsOnPath(ks) => ks.clone(),
    }
}

fn kind_name(k: VerdictKind) -> &'static str {
    match k {
        VerdictKind::Deliver => "deliver",
        VerdictKind::Exit => "exit",
        VerdictKind::Drop => "drop",
        VerdictKind::Unknown => "unknown",
    }
}

/// The reason of the first branch of an answer with a verdict of the kind
/// `kind`, with the spans of its last step.
fn first_of(a: &Answer, kind: VerdictKind) -> (String, Vec<String>) {
    let Some((end, step)) = a.first_end(kind) else {
        return (String::new(), Vec::new());
    };
    let detail = match &end.verdict {
        rsim_core::Verdict::Unknown(r) => format!("{:?}: {}", r.code, r.detail),
        _ => step
            .map(|s| format!("{:?}: {}", s.reason.code, s.reason.detail))
            .unwrap_or_default(),
    };
    (
        detail,
        step.map(|s| spans(&s.provenance)).unwrap_or_default(),
    )
}

/// One row for each summary part of an answer. With `reach`, a part whose
/// paths deliver or exit is confirmed and a part with a path that drops is
/// refuted. Without it, a part whose paths drop is confirmed and a part
/// with a path that delivers or exits is refuted. Each other part with an
/// unknown path is unknown.
fn verdicts(a: &Answer, reach: bool, out: &mut Vec<Evidence>) {
    let arrives = |k: &VerdictKind| matches!(k, VerdictKind::Deliver | VerdictKind::Exit);
    for (i, p) in a.summary.iter().enumerate() {
        let kinds = part_kinds(&p.summary);
        let against = kinds.iter().copied().find(|k| {
            if reach {
                *k == VerdictKind::Drop
            } else {
                arrives(k)
            }
        });
        let (result, reason, kind) = match against {
            Some(k) => (ClaimResult::Refuted, "mismatch", Some(k)),
            None if kinds.contains(&VerdictKind::Unknown) => {
                (ClaimResult::Unknown, "unknown", Some(VerdictKind::Unknown))
            }
            None => (ClaimResult::Confirmed, "match", None),
        };
        let (detail, provenance) = match kind {
            Some(k) => first_of(a, k),
            None => (String::new(), Vec::new()),
        };
        let names: Vec<&str> = kinds.iter().map(|k| kind_name(*k)).collect();
        out.push(Evidence {
            subject: format!("summary part {i}"),
            result,
            expected: Some(json!(if reach { "deliver or exit" } else { "drop" })),
            observed: Some(json!(names)),
            reason: reason.into(),
            detail,
            provenance,
        });
    }
}

/// The devices of the steps of a branch that make a session, match a
/// session or translate an address.
fn stateful_devices(steps: &[&rsim_core::TraceStep]) -> BTreeSet<String> {
    use rsim_core::ReasonCode as C;
    steps
        .iter()
        .filter(|s| {
            matches!(
                s.reason.code,
                C::SessionCreated | C::SessionMatched | C::Translated
            )
        })
        .filter_map(|s| s.device.as_ref().map(|d| d.to_string()))
        .collect()
}

/// The stateful symmetry of an answer: one row for each forward branch
/// that delivers. The stateful devices of a branch are the devices of its
/// steps that make a session, match a session or translate an address.
/// The row is confirmed if each path of the reply delivers or exits with
/// the stateful devices of the forward branch. It is refuted with the
/// reason `reply_fails` if a path of the reply drops, and with
/// `asymmetric` if a path of the reply has other stateful devices. It is
/// unknown if the reply did not run or has an unknown path.
pub fn symmetry(a: &Answer) -> Vec<Evidence> {
    if let Some(row) = evidence_limit(a) {
        // A dropped reply refutes symmetry regardless of the stateful
        // devices along its request. Check each shared reply once before
        // giving up the per-branch comparison.
        for (i, reply) in unique_replies(a) {
            if reply
                .summary
                .iter()
                .any(|p| part_kinds(&p.summary).contains(&VerdictKind::Drop))
            {
                let (detail, provenance) = first_of(reply, VerdictKind::Drop);
                return vec![
                    Evidence {
                        subject: format!("reply {i}"),
                        result: ClaimResult::Refuted,
                        expected: None,
                        observed: Some(json!("drop")),
                        reason: "reply_fails".into(),
                        detail,
                        provenance,
                    },
                    row,
                ];
            }
        }
        return vec![row];
    }
    let mut out = Vec::new();
    for b in a.branches() {
        if b.verdict.kind() != VerdictKind::Deliver {
            continue;
        }
        let forward = stateful_devices(&b.steps);
        let expected = Some(json!(forward));
        let row = |result, reason: &str, observed, detail: String, provenance| Evidence {
            subject: format!("branch {}", b.index),
            result,
            expected: expected.clone(),
            observed,
            reason: reason.into(),
            detail,
            provenance,
        };
        let x = match a.reply_for(&b) {
            Some(ReplyResult::Ran(x)) => x,
            Some(ReplyResult::NotRun(why)) => {
                let d = format!("the reply did not run: {why}");
                out.push(row(ClaimResult::Unknown, "unknown", None, d, Vec::new()));
                continue;
            }
            None => {
                let d = "the query has no reply".to_string();
                out.push(row(ClaimResult::Unknown, "unknown", None, d, Vec::new()));
                continue;
            }
        };
        let kinds: BTreeSet<VerdictKind> = x
            .summary
            .iter()
            .flat_map(|p| part_kinds(&p.summary))
            .collect();
        let arrived: Vec<BTreeSet<String>> = x
            .branches()
            .filter(|rb| matches!(rb.verdict.kind(), VerdictKind::Deliver | VerdictKind::Exit))
            .map(|rb| stateful_devices(&rb.steps))
            .collect();
        out.push(match classify(&forward, &kinds, &arrived) {
            Symmetry::ReplyFails => {
                let (detail, provenance) = first_of(x, VerdictKind::Drop);
                row(
                    ClaimResult::Refuted,
                    "reply_fails",
                    None,
                    detail,
                    provenance,
                )
            }
            Symmetry::Asymmetric(d) => row(
                ClaimResult::Refuted,
                "asymmetric",
                Some(json!(d)),
                String::new(),
                Vec::new(),
            ),
            Symmetry::Unknown => {
                let (detail, provenance) = first_of(x, VerdictKind::Unknown);
                row(ClaimResult::Unknown, "unknown", None, detail, provenance)
            }
            Symmetry::Symmetric => row(
                ClaimResult::Confirmed,
                "match",
                Some(json!(forward)),
                String::new(),
                Vec::new(),
            ),
        });
    }
    out
}

/// The stateful symmetry of one forward branch.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Symmetry {
    Symmetric,
    /// The stateful devices of a path of the reply.
    Asymmetric(BTreeSet<String>),
    ReplyFails,
    Unknown,
}

/// The stateful symmetry of a forward branch with the stateful devices
/// `forward`, from the verdict kinds `kinds` of the summary of its reply
/// and the stateful devices of each path of the reply that delivers or
/// exits.
fn classify(
    forward: &BTreeSet<String>,
    kinds: &BTreeSet<VerdictKind>,
    arrived: &[BTreeSet<String>],
) -> Symmetry {
    if kinds.contains(&VerdictKind::Drop) {
        Symmetry::ReplyFails
    } else if let Some(d) = arrived.iter().find(|d| *d != forward) {
        Symmetry::Asymmetric(d.clone())
    } else if kinds.contains(&VerdictKind::Unknown) || arrived.is_empty() {
        Symmetry::Unknown
    } else {
        Symmetry::Symmetric
    }
}

/// True if a path of the answer is unknown.
fn has_unknown(a: &Answer) -> bool {
    a.summary
        .iter()
        .any(|p| part_kinds(&p.summary).contains(&VerdictKind::Unknown))
}

/// The detail of the stateful symmetry of an answer with no forward branch
/// that delivers: the reason of its first unknown path, if it has one.
fn no_delivery(a: &Answer) -> String {
    if has_unknown(a) {
        first_of(a, VerdictKind::Unknown).0
    } else {
        "no path of the request delivers".to_string()
    }
}

/// The state of the stateful symmetry of an answer with the rows `rows` of
/// [`symmetry`]. With no row, it is `unknown` if a path of the request is
/// unknown, else `not delivered`. Else it is the state of [`rows_state`].
pub fn symmetry_state(a: &Answer, rows: &[Evidence]) -> &'static str {
    match rows_state(rows) {
        Some(state) => state,
        None if has_unknown(a) => "unknown",
        None => "not delivered",
    }
}

/// The detail of the state of [`symmetry_state`]: the detail of the first
/// row that is not confirmed, or of the answer with no row.
pub fn symmetry_detail(a: &Answer, rows: &[Evidence]) -> String {
    if rows.is_empty() {
        return no_delivery(a);
    }
    let state = rows_state(rows);
    let reason = match state {
        Some("reply fails") => "reply_fails",
        Some("asymmetric") => "asymmetric",
        Some("unknown") => "unknown",
        _ => return String::new(),
    };
    rows.iter()
        .find(|e| e.reason == reason)
        .map(|e| e.detail.clone())
        .unwrap_or_default()
}

/// The state of the rows of [`symmetry`]: `reply fails`, `asymmetric`,
/// `unknown` or `symmetric`, the first that a row has. `None` with no row.
fn rows_state(rows: &[Evidence]) -> Option<&'static str> {
    let has = |reason: &str| rows.iter().any(|e| e.reason == reason);
    Some(if rows.is_empty() {
        return None;
    } else if has("reply_fails") {
        "reply fails"
    } else if has("asymmetric") {
        "asymmetric"
    } else if has("unknown") {
        "unknown"
    } else {
        "symmetric"
    })
}

/// Sets the result of each row of `bgp-peers-up` whose session has a state
/// from a layer of the scenario: a session that is down is refuted, and a
/// session with a state that is not known is unknown.
fn layer_sessions(control: &rsim_ingest::control::Control, evidence: &mut [Evidence]) {
    use rsim_ingest::control::SessionState;
    let by_subject: BTreeMap<String, &rsim_ingest::control::Session> = control
        .sessions
        .iter()
        .filter(|s| s.layer)
        .map(|s| (neighbour_subject(&s.device, &s.vrf, &s.peer), s))
        .collect();
    for e in evidence {
        let Some(s) = by_subject.get(&e.subject) else {
            continue;
        };
        let (result, reason) = match s.state {
            SessionState::Up => (ClaimResult::Confirmed, "match"),
            SessionState::Down => (ClaimResult::Refuted, "scenario"),
            SessionState::Unknown => (ClaimResult::Unknown, "unknown"),
        };
        e.result = result;
        e.reason = reason.into();
        e.observed = Some(json!(s.state.name()));
        e.detail = s.cause.clone();
    }
}

/// The BGP peer facts of each device.
pub type BgpFacts = BTreeMap<String, Vec<BgpPeerFact>>;

/// The neighbours that a BGP claim leaves out of its rows.
#[derive(Default)]
struct LeftOut {
    shutdown: usize,
    outside: usize,
}

impl LeftOut {
    /// The detail of the claim: the words `no BGP neighbour in scope` for a
    /// claim with no row, and the number of neighbours left out of each
    /// kind that the claim leaves out.
    fn detail(&self, rows: usize) -> String {
        let mut parts = Vec::new();
        if rows == 0 {
            parts.push("no BGP neighbour in scope".to_string());
        }
        let mut left = Vec::new();
        if self.shutdown > 0 {
            left.push(format!("{} with shutdown", self.shutdown));
        }
        if self.outside > 0 {
            left.push(format!("{} with the peer outside the twin", self.outside));
        }
        if !left.is_empty() {
            parts.push(format!("left out: {}", left.join(", ")));
        }
        parts.join("; ")
    }
}

/// The subject of the row of a BGP neighbour.
fn neighbour_subject(device: &str, vrf: &str, peer: &dyn std::fmt::Display) -> String {
    format!("{device} vrf {vrf} neighbour {peer}")
}

fn bgp_subject(f: &BgpPeerFact) -> String {
    neighbour_subject(&f.device, &f.vrf, &f.peer)
}

/// The spans of a fact, of its route lookup and of its session rows, each
/// once.
fn bgp_spans(f: &BgpPeerFact, out: &mut Vec<SourceSpan>) {
    let rows = f.sessions.iter().map(|r| &r.span);
    for s in f.spans.iter().chain(&f.source_spans).chain(rows) {
        if !out.contains(s) {
            out.push(s.clone());
        }
    }
}

/// The state words of the session rows of a fact.
fn states(f: &BgpPeerFact) -> Vec<String> {
    f.sessions.iter().map(|r| r.state.clone()).collect()
}

/// Each device of the twin, true if a route lookup of the device has a
/// table with at least 1 route.
pub fn route_tables(t: &rsim_engine::Twin) -> BTreeMap<String, bool> {
    let mut out: BTreeMap<String, bool> = BTreeMap::new();
    for f in t.functions() {
        let Some(device) = f.device() else {
            continue;
        };
        let routed = out.entry(device.to_string()).or_default();
        let any: &dyn Any = f.as_ref();
        if let Some(rl) = any.downcast_ref::<RouteLookup>() {
            *routed |= rl.tables.values().any(|fib| !fib.is_empty());
        }
    }
    out
}

/// The evidence rows of the RIB guard of the devices that `keep` selects,
/// one for each route, and the detail with the match rate. A match is
/// confirmed. A difference and a route of only one table are refuted. A
/// route that is not computed and a seed are unknown. The devices are the
/// devices of `named`, else each device of `guard` and of `unguarded`. A
/// VRF of `unguarded` with no guard row is unknown with the reason
/// `not_compared` and the reason of `unguarded` as its detail. A device of
/// `named` with no guard row and no VRF of `unguarded` is unknown with the
/// reason `not_compared` when `tables` holds it with no route table, and
/// with the reason `not_in_twin` when `tables` does not hold it.
pub fn rib_fib_agree(
    guard: &BTreeMap<String, Vec<rsim_guard::Row>>,
    unguarded: &BTreeMap<String, BTreeMap<String, String>>,
    tables: &BTreeMap<String, bool>,
    named: Option<&BTreeSet<&str>>,
    keep: &dyn Fn(&str) -> bool,
) -> (Vec<Evidence>, String) {
    use rsim_guard::Category;
    let view = |v: &Option<rsim_guard::View>| {
        v.as_ref()
            .map(|v| json!({"kind": v.kind, "next_hops": v.next_hops}))
    };
    let unknown = |subject: String, reason: &str, detail: &str| Evidence {
        subject,
        result: ClaimResult::Unknown,
        expected: None,
        observed: None,
        reason: reason.into(),
        detail: detail.into(),
        provenance: Vec::new(),
    };
    let devices: BTreeSet<&str> = match named {
        Some(n) => n.clone(),
        None => guard
            .keys()
            .chain(unguarded.keys())
            .map(String::as_str)
            .collect(),
    };
    let none = Vec::new();
    let no_vrfs = BTreeMap::new();
    let mut evidence = Vec::new();
    let mut all = Vec::new();
    let mut missing = 0;
    for device in devices.into_iter().filter(|d| keep(d)) {
        let rows = guard.get(device).unwrap_or(&none);
        for r in rows {
            all.push(r);
            let result = match r.category {
                Category::Match => ClaimResult::Confirmed,
                Category::Differ | Category::OnlyComputed | Category::OnlyCollected => {
                    ClaimResult::Refuted
                }
                Category::NotComputed | Category::Seeded => ClaimResult::Unknown,
            };
            let detail = if r.fields.is_empty() {
                r.reason.clone()
            } else {
                format!("{} differ", r.fields.join(" and "))
            };
            evidence.push(Evidence {
                subject: format!("{device} {} {}", r.vrf, r.prefix),
                result,
                expected: view(&r.computed),
                observed: view(&r.collected),
                reason: r.category.name().to_string(),
                detail,
                provenance: spans(&r.spans),
            });
        }
        let compared: BTreeSet<&str> = rows.iter().map(|r| r.vrf.as_str()).collect();
        let skipped: Vec<(&String, &String)> = unguarded
            .get(device)
            .unwrap_or(&no_vrfs)
            .iter()
            .filter(|(v, _)| !compared.contains(v.as_str()))
            .collect();
        for (vrf, why) in &skipped {
            missing += 1;
            evidence.push(unknown(format!("{device} {vrf}"), "not_compared", why));
        }
        if !rows.is_empty() || !skipped.is_empty() {
            continue;
        }
        match tables.get(device) {
            None => {
                missing += 1;
                evidence.push(unknown(
                    device.to_string(),
                    "not_in_twin",
                    "the twin has no device of this name",
                ));
            }
            Some(false) => {
                missing += 1;
                evidence.push(unknown(
                    device.to_string(),
                    "not_compared",
                    "device route table not collected",
                ));
            }
            Some(true) => {}
        }
    }
    let c = rsim_guard::Counts::of(all);
    let mut detail = match c.rate() {
        Some(rate) => format!(
            "match rate {rate}% of {} compared routes, {} not computed, {} seeded",
            c.compared(),
            c.not_computed,
            c.seeded
        ),
        None => format!(
            "no compared route, {} not computed, {} seeded",
            c.not_computed, c.seeded
        ),
    };
    if missing > 0 {
        detail = format!("{detail}, {missing} not compared");
    }
    (evidence, detail)
}

/// The rows of the claim `bgp-peers-up` on the devices that `keep`
/// selects: one for each configured neighbour and each dynamic peer of a
/// listen range, a peer outside the twin included, and the detail of the
/// claim. A neighbour with shutdown gives no row.
pub fn bgp_peers_up(bgp: &BgpFacts, keep: &dyn Fn(&str) -> bool) -> (Vec<Evidence>, String) {
    let mut left = LeftOut::default();
    let mut out = Vec::new();
    let gap = "an inheritance gap can hide a shutdown line";
    for f in bgp
        .iter()
        .filter(|(d, _)| keep(d))
        .flat_map(|(_, f)| f)
        .filter(|f| matches!(f.source, PeerSource::Configured | PeerSource::Dynamic(_)))
    {
        if f.shutdown == Some(true) {
            left.shutdown += 1;
            continue;
        }
        let section = f.section.outcome;
        let (result, reason, detail) = if let BgpPeer::Interface(i) = &f.peer {
            (
                ClaimResult::Unknown,
                "not_collected",
                format!("the session rows of the neighbour of the interface {i} are not joined"),
            )
        } else if !f.sessions.is_empty()
            && f.sessions.iter().all(|r| r.established)
            && let Some(family) = f.missing_session_family()
        {
            (
                ClaimResult::Unknown,
                "not_collected",
                format!("session state not collected for {family} in VRF {}", f.vrf),
            )
        } else if f.session_consensus() == Some(true) {
            (ClaimResult::Confirmed, "match", String::new())
        } else if !f.sessions.is_empty() {
            let words = states(f).join(", ");
            match f.shutdown {
                None => (
                    ClaimResult::Unknown,
                    "unknown",
                    format!("state {words}; {gap}"),
                ),
                Some(_) => (ClaimResult::Refuted, "mismatch", format!("state {words}")),
            }
        } else if matches!(
            section,
            Outcome::NotCaptured | Outcome::Failed | Outcome::Partial
        ) {
            let mut d = format!("not collected: the session section is {}", section.name());
            if let Some(why) = &f.section.detail {
                d.push_str(&format!("; {why}"));
            }
            (ClaimResult::Unknown, "not_collected", d)
        } else if !f.in_scope() {
            let families = if f.families.is_empty() {
                "no activated address family".to_string()
            } else {
                f.families.iter().cloned().collect::<Vec<_>>().join(", ")
            };
            (
                ClaimResult::Unknown,
                "not_collected",
                format!(
                    "address family not collected: the session section does not cover VRF {} with {families}",
                    f.vrf
                ),
            )
        } else if f.shutdown.is_none() {
            (
                ClaimResult::Unknown,
                "unknown",
                format!("not in session table; {gap}"),
            )
        } else {
            (
                ClaimResult::Refuted,
                "mismatch",
                "not in session table".to_string(),
            )
        };
        let mut provenance = Vec::new();
        bgp_spans(f, &mut provenance);
        out.push(Evidence {
            subject: bgp_subject(f),
            result,
            expected: Some(json!("established")),
            observed: (!f.sessions.is_empty()).then(|| json!(states(f))),
            reason: reason.into(),
            detail,
            provenance: spans(&provenance),
        });
    }
    let detail = left.detail(out.len());
    (out, detail)
}

fn asn_json(a: &Asn) -> Value {
    match &a.value {
        AsnValue::Known(v) => json!(v),
        AsnValue::Unknown(r) => json!({ "unknown": r }),
    }
}

/// The findings of the comparison of the 2 sides of a peering.
#[derive(Default)]
struct Findings {
    refuted: Vec<String>,
    unknown: Vec<String>,
    notes: Vec<String>,
}

impl Findings {
    /// The AS that `x` expects of its peer against the AS that `y`
    /// presents to it.
    fn asn(&mut self, x: &BgpPeerFact, y: &BgpPeerFact) {
        let list = |v: &[u32]| {
            v.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" or ")
        };
        match (&x.peer_asn.value, &y.local_asn.value) {
            (AsnValue::Known(e), AsnValue::Known(p)) => {
                if !e.iter().any(|a| p.contains(a)) {
                    self.refuted.push(format!(
                        "asn mismatch: {} expects the AS {} of {}, which presents the AS {}",
                        x.device,
                        list(e),
                        y.device,
                        list(p)
                    ));
                }
            }
            (AsnValue::Unknown(r), _) => self
                .unknown
                .push(format!("the AS of the peer of {}: {r}", x.device)),
            (_, AsnValue::Unknown(r)) => self
                .unknown
                .push(format!("the AS that {} presents: {r}", y.device)),
        }
    }

    /// The activated address families of the 2 sides: no common member
    /// refutes only when both sets are known in full.
    fn families(&mut self, a: &BgpPeerFact, b: &BgpPeerFact) {
        let list = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(", ");
        if a.families.is_empty() || b.families.is_empty() {
            let d = if a.families.is_empty() { a } else { b };
            self.unknown.push(format!(
                "{} activates no address family for the peer",
                d.device
            ));
        } else if a.families.is_disjoint(&b.families) {
            let text = format!(
                "no common address family: {} has {}, {} has {}",
                a.device,
                list(&a.families),
                b.device,
                list(&b.families)
            );
            let open: Vec<String> = [a, b]
                .iter()
                .filter_map(|f| f.open_families().map(|r| format!("{}: {r}", f.device)))
                .collect();
            if open.is_empty() {
                self.refuted.push(text);
            } else {
                self.unknown.push(format!(
                    "{text}; the address families are not known in full: {}",
                    open.join("; ")
                ));
            }
        } else if a.families != b.families {
            self.notes.push(format!(
                "the address families differ: {} has {}, {} has {}",
                a.device,
                list(&a.families),
                b.device,
                list(&b.families)
            ));
        }
    }

    /// Compare only like FRR counters. Summing families can hide equal
    /// and opposite differences and compares unrelated partial samples.
    fn prefix_counts(&mut self, a: &BgpPeerFact, b: &BgpPeerFact) {
        use rsim_ingest::bgp::{IPV4_UNICAST, IPV6_UNICAST, SessionRow};
        let (Some(_), Some(filters)) = (a.frr_count_filters, b.frr_count_filters) else {
            return;
        };
        for (family, filtered) in [(IPV4_UNICAST, filters.ipv4), (IPV6_UNICAST, filters.ipv6)] {
            if filtered || !a.families.contains(family) || !b.families.contains(family) {
                continue;
            }
            let count = |peer: &BgpPeerFact, read: fn(&SessionRow) -> Option<u64>| {
                let mut values = peer
                    .sessions
                    .iter()
                    .filter(|row| row.family.as_deref() == Some(family))
                    .filter_map(read);
                let first = values.next()?;
                Some((first, values.all(|v| v == first)))
            };
            let (Some((sent, one_sent)), Some((received, one_received))) = (
                count(a, |r| r.prefixes_sent),
                count(b, |r| r.prefixes_received),
            ) else {
                continue;
            };
            if !one_sent || !one_received {
                self.unknown.push(format!(
                    "conflicting prefix counts for {family} between {} and {}",
                    a.device, b.device
                ));
            } else if sent != received {
                let mut reason = format!(
                    "counts sampled at different times: {} sent {sent} prefixes, {} received {received}",
                    a.device, b.device
                );
                if a.families.len() > 1 || b.families.len() > 1 {
                    reason.push_str(" for ");
                    reason.push_str(family);
                }
                self.unknown.push(reason);
            }
        }
    }

    /// The session states and the prefix counts of the 2 sides, whose reads
    /// are seconds apart.
    fn sessions(&mut self, a: &BgpPeerFact, b: &BgpPeerFact) {
        for f in [a, b] {
            if !f.sessions.is_empty() && f.session_consensus().is_none() {
                self.unknown.push(format!(
                    "{} has incomplete or mixed address-family states",
                    f.device
                ));
            }
        }
        if let (Some(x), Some(y)) = (a.session_consensus(), b.session_consensus())
            && x != y
        {
            self.unknown.push(format!(
                "the session states differ: {} has {}, {} has {}; the reads are seconds apart",
                a.device,
                states(a).join(", "),
                b.device,
                states(b).join(", ")
            ));
        }
        self.prefix_counts(a, b);
        if b.shutdown == Some(true) {
            self.notes
                .push(format!("the neighbour of {} has shutdown", b.device));
        }
    }
}

/// The rows of the claim `bgp-peers-agree` on the devices that `keep`
/// selects: one for each configured neighbour whose peer address is an
/// address of another device of the twin, and the detail of the claim.
pub fn bgp_peers_agree(bgp: &BgpFacts, keep: &dyn Fn(&str) -> bool) -> (Vec<Evidence>, String) {
    let mut left = LeftOut::default();
    let mut out = Vec::new();
    for a in bgp
        .iter()
        .filter(|(d, _)| keep(d))
        .flat_map(|(_, f)| f)
        .filter(|f| f.source == PeerSource::Configured)
    {
        let Some(far) = &a.far else {
            continue;
        };
        if a.shutdown == Some(true) {
            left.shutdown += 1;
            continue;
        }
        let mut f = Findings::default();
        let mut provenance = Vec::new();
        bgp_spans(a, &mut provenance);
        let source = match &a.source_address {
            AddressValue::Known(x) => x.to_string(),
            AddressValue::Unknown(_) => "the source address".to_string(),
        };
        let mut observed = None;
        match far {
            BgpFar::Outside => {
                left.outside += 1;
                continue;
            }
            BgpFar::Ambiguous(at) => {
                let at: Vec<String> = at.iter().map(|(d, v)| format!("{d} vrf {v}")).collect();
                f.unknown.push(format!(
                    "the peer address is an address of the device itself or of more than one device: {}",
                    at.join(", ")
                ));
            }
            BgpFar::Device { device, vrf, side } => {
                let far_fact = |i: usize| bgp.get(device).and_then(|v| v.get(i));
                observed = Some(json!({"device": device, "vrf": vrf}));
                match side {
                    FarSide::Unresolved(r) => f.unknown.push(r.clone()),
                    FarSide::Absent { read: true } => f.refuted.push(format!(
                        "one-sided peering: {device} has no neighbour and no listen range for {source} in VRF {vrf}"
                    )),
                    FarSide::Absent { read: false } => f.unknown.push(format!(
                        "{device} has no neighbour and no listen range for {source} in VRF {vrf}, and its BGP config is not read in full"
                    )),
                    FarSide::OtherAddress(i) => match far_fact(*i) {
                        Some(b) => {
                            bgp_spans(b, &mut provenance);
                            observed = Some(
                                json!({"device": device, "vrf": vrf, "peer": b.peer.to_string()}),
                            );
                            f.refuted.push(format!(
                                "source address mismatch: the neighbour of {device} is {}, the source address of {} is {source}",
                                b.peer, a.device
                            ));
                        }
                        None => f.unknown.push(format!("{device} has no such BGP peer")),
                    },
                    FarSide::SourceMismatch(i) => match far_fact(*i) {
                        Some(b) => {
                            bgp_spans(b, &mut provenance);
                            let from = match &b.source_address {
                                AddressValue::Known(x) => x.to_string(),
                                AddressValue::Unknown(r) => r.clone(),
                            };
                            observed = Some(json!({
                                "device": device,
                                "vrf": vrf,
                                "peer": b.peer.to_string(),
                                "source": from,
                            }));
                            f.refuted.push(format!(
                                "source address mismatch: the neighbour {} of {device} sends from {from}, and {} peers with {}",
                                b.peer, a.device, a.peer
                            ));
                        }
                        None => f.unknown.push(format!("{device} has no such BGP peer")),
                    },
                    FarSide::Paired(i) => match far_fact(*i) {
                        Some(b) => {
                            bgp_spans(b, &mut provenance);
                            let mut o = json!({
                                "device": device,
                                "vrf": vrf,
                                "peer": b.peer.to_string(),
                                "local_asn": asn_json(&b.local_asn),
                                "peer_asn": asn_json(&b.peer_asn),
                            });
                            if let PeerSource::Dynamic(r) = &b.source {
                                o["listen_range"] = json!(r.to_string());
                            }
                            observed = Some(o);
                            f.asn(a, b);
                            f.asn(b, a);
                            f.families(a, b);
                            f.sessions(a, b);
                        }
                        None => f.unknown.push(format!("{device} has no such BGP peer")),
                    },
                }
            }
        }
        // A gap can hide a shutdown line, and a neighbour with shutdown
        // gives no row.
        if a.shutdown.is_none() {
            for r in std::mem::take(&mut f.refuted) {
                f.unknown
                    .push(format!("{r}; an inheritance gap can hide a shutdown line"));
            }
        }
        let (result, reason) = if !f.refuted.is_empty() {
            (ClaimResult::Refuted, "mismatch")
        } else if !f.unknown.is_empty() {
            (ClaimResult::Unknown, "unknown")
        } else {
            (ClaimResult::Confirmed, "match")
        };
        let detail: Vec<String> = f
            .refuted
            .into_iter()
            .chain(f.unknown)
            .chain(f.notes)
            .collect();
        out.push(Evidence {
            subject: bgp_subject(a),
            result,
            expected: Some(json!({
                "source": match &a.source_address {
                    AddressValue::Known(x) => json!(x.to_string()),
                    AddressValue::Unknown(r) => json!({ "unknown": r }),
                },
                "local_asn": asn_json(&a.local_asn),
                "peer_asn": asn_json(&a.peer_asn),
            })),
            observed,
            reason: reason.into(),
            detail: detail.join("; "),
            provenance: spans(&provenance),
        });
    }
    let detail = left.detail(out.len());
    (out, detail)
}

/// The output of a claim from its rows and its detail.
pub fn out(
    topology: &str,
    twin: TwinJson,
    claim: &str,
    scope: &str,
    evidence: Vec<Evidence>,
    detail: String,
) -> ClaimOut {
    let (result, counts) = claim::combine(&evidence);
    ClaimOut {
        rsim_json: VERSION,
        kind: "claim".into(),
        topology: topology.to_string(),
        twin,
        claim: claim.to_string(),
        scope: scope.into(),
        result,
        counts,
        detail,
        evidence,
    }
}

/// Runs a claim on its scope: a query answer with `query`, a set of
/// devices with `devices`, else the whole twin.
pub fn run(topology: &str, t: &Loaded, args: &ClaimArgs) -> Result<ClaimOut, QueryError> {
    let def = claim::claim(&args.claim).ok_or_else(|| {
        let names: Vec<&str> = claim::CLAIMS.iter().map(|c| c.name).collect();
        invalid(format!(
            "{} is not a claim; the claims are {}",
            args.claim,
            names.join(", ")
        ))
    })?;
    let scope = match (&args.query, &args.devices) {
        (Some(_), Some(_)) => {
            return Err(invalid("give a query or devices, not both".into()));
        }
        (Some(_), None) => "query",
        (None, Some(_)) => "devices",
        (None, None) => "twin",
    };
    if !def.scopes.contains(&scope) {
        return Err(invalid(format!(
            "{} runs on the scopes {}, not {scope}",
            def.name,
            def.scopes.join(", ")
        )));
    }
    let answer = match &args.query {
        Some(q) => {
            let mut q = q.clone();
            q.insert("topology".into(), json!(topology));
            let input = crate::args::query(&q, &[])?;
            Some(commands::run(&input, t)?)
        }
        None => None,
    };
    let on_path: Option<BTreeSet<&str>> = answer.as_ref().map(|a| {
        let mut s = BTreeSet::new();
        path_functions(a, &mut s);
        s
    });
    let devices: Option<BTreeSet<&str>> = args
        .devices
        .as_ref()
        .map(|d| d.iter().map(String::as_str).collect());
    let keep = |f: &dyn NetFunction| -> bool {
        on_path.as_ref().is_none_or(|s| s.contains(f.id().as_str()))
            && devices
                .as_ref()
                .is_none_or(|d| f.device().is_some_and(|x| d.contains(x.as_str())))
    };
    // The devices of the scope for the BGP claims: the devices of the
    // functions on the paths of the answer, the given devices, or each
    // device.
    let path_devices: Option<BTreeSet<String>> = on_path.as_ref().map(|s| {
        t.functions()
            .filter(|f| s.contains(f.id().as_str()))
            .filter_map(|f| f.device().map(|d| d.to_string()))
            .collect()
    });
    let in_scope = |d: &str| {
        path_devices.as_ref().is_none_or(|s| s.contains(d))
            && devices.as_ref().is_none_or(|s| s.contains(d))
    };
    let mut evidence = Vec::new();
    let mut detail = String::new();
    match def.name {
        "link-speed-duplex" => {
            for (subject, facts) in links(t, &keep) {
                evidence.push(speed_duplex(subject, facts));
            }
        }
        "no-unknown" => {
            if let Some(a) = &answer {
                no_unknown(a, "", &mut evidence);
            }
        }
        "reachable" | "isolated" => {
            if let Some(a) = &answer {
                verdicts(a, def.name == "reachable", &mut evidence);
            }
        }
        "stateful-symmetry" => {
            if let Some(a) = &answer {
                evidence = symmetry(a);
                if evidence.is_empty() {
                    detail = no_delivery(a);
                }
            }
        }
        "path-mtu" => {
            let mtu = crate::tables::collected_mtu(t)
                .map_err(|e| QueryError::new(ErrorCode::Store, e))?;
            for l in crate::tables::twin_links(t) {
                if t.function(&l.function).is_some_and(|f| keep(f.as_ref())) {
                    evidence.push(path_mtu(&l, &mtu, args.min));
                }
            }
            if let Some(min) = args.min {
                for e in crate::tables::open_ends(t) {
                    if t.function(&e.function).is_some_and(|f| keep(f.as_ref())) {
                        evidence.push(end_mtu(&e, &mtu, min));
                    }
                }
            }
            if let Some(a) = &answer {
                branch_mtus(a, "", args.min, &mut evidence);
            }
        }
        "bgp-peers-up" => {
            (evidence, detail) = bgp_peers_up(&t.bgp, &in_scope);
            layer_sessions(&t.control, &mut evidence);
        }
        "bgp-peers-agree" => (evidence, detail) = bgp_peers_agree(&t.bgp, &in_scope),
        "rib-fib-agree" => {
            let tables = route_tables(t);
            (evidence, detail) =
                rib_fib_agree(&t.guard, &t.unguarded, &tables, devices.as_ref(), &in_scope);
        }
        _ => {}
    }
    Ok(out(
        topology,
        t.identity.clone(),
        def.name,
        scope,
        evidence,
        detail,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_ingest::control::{Control, Session, SessionState};

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn bounded_claims_preserve_each_summary_counterexample() {
        use VerdictKind::{Deliver, Drop, Exit, Unknown};
        for stages in [2, 25] {
            let twin = rsim_topologies::fan_stages(stages, 2).build().unwrap();
            let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
            let q = rsim_engine::Query::path(&twin, &h).with_ingress("r1", "eth0");
            let mut answer = rsim_engine::Executor::new(&twin).run(&q).unwrap();
            assert_eq!(answer.branch_count(), 1 << stages);
            assert_eq!(answer.reply_of(0).unwrap().branch_count(), 1 << stages);
            // Hold graph size fixed and vary the verdict reduction independently.
            for mask in 1..16 {
                let kinds = [Deliver, Exit, Drop, Unknown]
                    .into_iter()
                    .enumerate()
                    .filter_map(|(i, k)| (mask & (1 << i) != 0).then_some(k))
                    .collect();
                answer.summary[0].summary = rsim_engine::Summary::DependsOnPath(kinds);
                for reach in [true, false] {
                    let mut rows = Vec::new();
                    verdicts(&answer, reach, &mut rows);
                    let bad = if reach { 4 } else { 3 };
                    let expected = if mask & bad != 0 {
                        ClaimResult::Refuted
                    } else if mask & 8 != 0 {
                        ClaimResult::Unknown
                    } else {
                        ClaimResult::Confirmed
                    };
                    assert_eq!(claim::combine(&rows).0, expected, "{mask} {reach}");
                }
            }
            answer.summary[0].summary = rsim_engine::Summary::SameKind(Deliver);
            let ReplyResult::Ran(reply) = &mut answer.replies[0].result else {
                panic!("no reply")
            };
            std::sync::Arc::make_mut(reply).summary[0].summary =
                rsim_engine::Summary::DependsOnPath([Deliver, Drop, Unknown].into());
            let rows = symmetry(&answer);
            assert_eq!(symmetry_state(&answer, &rows), "reply fails");
            assert_eq!(claim::combine(&rows).0, ClaimResult::Refuted);
            assert!(serde_json::to_vec(&rows).unwrap().len() < 2048);
        }
    }

    /// The answer of a TCP query from host1 to host2 of `leaf-spine`, with
    /// the MTU `access` on each egress to a host and the MTU `underlay` on
    /// each other egress.
    #[cfg(feature = "test-fixtures")]
    fn leaf_spine_mtu(access: u64, underlay: u64) -> Answer {
        let mut b = rsim_topologies::leaf_spine();
        b.replace(|f| {
            let any: &dyn Any = f;
            let e = any.downcast_ref::<Egress>()?;
            let mut e = e.clone();
            e.mtu = Some(if e.links.iter().any(|l| l.peer.is_some()) {
                underlay
            } else {
                access
            });
            Some(std::sync::Arc::new(e))
        });
        let twin = b.build().expect("the twin builds");
        let q = json!({
            "topology": "leaf-spine",
            "source.ip": "10.1.0.10",
            "destination.ip": "10.2.0.10",
            "network.transport": "tcp",
            "source.port": 40000,
            "destination.port": 22,
        });
        let input = crate::args::query(q.as_object().unwrap(), &[]).unwrap();
        commands::run(&input, &twin).unwrap()
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn an_unevaluated_reply_cannot_confirm_no_unknown() {
        let twin = rsim_topologies::fan_stages(1, 2).build().unwrap();
        let header = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let query = rsim_engine::Query::path(&twin, &header).with_ingress("r1", "eth0");
        let mut answer = rsim_engine::Executor::new(&twin).run(&query).unwrap();
        let why = "reply over the node budget 100";
        answer.replies[0].result = ReplyResult::NotRun(why.to_string());
        let mut rows = Vec::new();
        no_unknown(&answer, "", &mut rows);
        assert_eq!(claim::combine(&rows).0, ClaimResult::Unknown);
        assert_eq!(
            rows.iter()
                .filter(|r| r.result == ClaimResult::Unknown && r.detail.contains(why))
                .count(),
            2
        );
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn bounded_evidence_keeps_forward_and_reply_summary_counterexamples() {
        for reverse in [false, true] {
            let twin = rsim_topologies::fan_stages(25, 2).build().unwrap();
            let header = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
            let query = rsim_engine::Query::path(&twin, &header).with_ingress("r1", "eth0");
            let mut answer = rsim_engine::Executor::new(&twin).run(&query).unwrap();
            // The summary may depend on an unspecified field even when
            // every individual trace has a definite verdict.
            let affected = if reverse {
                let ReplyResult::Ran(reply) = &mut answer.replies[0].result else {
                    panic!("no reply")
                };
                std::sync::Arc::make_mut(reply)
            } else {
                &mut answer
            };
            affected.summary[0].summary = rsim_engine::Summary::SameKind(VerdictKind::Unknown);
            let mut rows = Vec::new();
            no_unknown(&answer, "", &mut rows);
            assert_eq!(claim::combine(&rows).0, ClaimResult::Refuted);
            assert_eq!(rows.len(), 2);
            let witness = rows
                .iter()
                .find(|r| r.result == ClaimResult::Refuted)
                .unwrap();
            assert_eq!(witness.subject.contains("reply"), reverse);
            assert!(rows.iter().any(|r| r.detail.contains("abbreviated")));
        }
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn diamond_serialization_charges_listed_steps_and_reports_omitted_paths() {
        use crate::json::{LISTED_BRANCHES, brief_json};
        use rsim_contract::args::Form;
        for stages in [5, 10, 25] {
            let twin = rsim_topologies::fan_stages(stages, 2).build().unwrap();
            let header = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
            let q = rsim_engine::Query::path(&twin, &header).with_ingress("r1", "eth0");
            let a = rsim_engine::Executor::new(&twin).run(&q).unwrap();
            let wire = brief_json(&a, Form::Summary);
            let logical = 1usize << stages;
            let listed = logical.min(LISTED_BRANCHES);
            assert_eq!(wire.branches.len(), listed);
            assert_eq!(wire.replies.len(), listed);
            assert_eq!(
                wire.branches_cut.as_ref().map(|c| c.total),
                (logical > listed).then_some(logical)
            );
            let replies = wire.replies.iter().map(|r| r.answer.as_ref().unwrap());
            assert_eq!(
                replies.clone().map(|r| r.branches.len()).sum::<usize>(),
                LISTED_BRANCHES
            );
            for reply in replies {
                if reply.branches.len() < logical {
                    assert_eq!(reply.branches_cut.as_ref().unwrap().total, logical);
                }
            }
            // Check every membership key borrows an identifier from the graph.
            let mut ids = BTreeSet::new();
            path_functions(&a, &mut ids);
            let mut sources = BTreeSet::new();
            for answer in std::iter::once(&a).chain(unique_replies(&a).map(|(_, r)| r)) {
                answer.visit_steps(|s| {
                    sources.insert(s.function.as_str().as_ptr());
                });
            }
            let copied: usize = ids
                .iter()
                .filter(|id| !sources.contains(&id.as_ptr()))
                .map(|id| id.len())
                .sum();
            assert_eq!(copied, 0);
            let retained: usize = ids.iter().map(|id| id.len()).sum();
            let expected: usize = (0..stages)
                .map(|i| format!("s{i}p{i}-0p{i}-1").len())
                .sum::<usize>()
                + format!("s{stages}").len();
            assert_eq!(retained, expected);
            let bytes = serde_json::to_vec(&wire).unwrap().len();
            eprintln!(
                "stages={stages} logical={logical} copied_identifier_bytes={copied} referenced_bytes={retained} summary_bytes={bytes}"
            );
            assert!(bytes < 8 * 1024 * 1024);
        }
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn actual_acl_alternatives_preserve_forward_and_reverse_counterexamples() {
        use rsim_core::{
            FunctionId, MatchFields, ObjectId, PortCond, RulePredicate, SourceSpan, VerdictKind::*,
        };
        use rsim_engine::{Executor, Query};
        use rsim_functions::{AclMatch, Meta, Rule, RuleAction};
        use std::sync::Arc;
        for stages in [2usize, 5, 25] {
            for reverse_only in [false, true] {
                let mut builder = rsim_topologies::fan_stages(stages, 2);
                // One choice is denied, another is unread, and the rest deliver.
                // Match the reverse port to exercise a real failed reply.
                let deny = format!("p{}-0", stages - 1);
                let unread = format!("p{}-0", stages - 2);
                builder.replace(|f| {
                    let id = f.id().as_str();
                    let (stage, rule) = if id == deny {
                        let fields = MatchFields {
                            dst_port: if reverse_only {
                                PortCond::In(vec![(40000, 40000)])
                            } else {
                                MatchFields::any().dst_port
                            },
                            ..MatchFields::any()
                        };
                        (
                            stages,
                            Rule::new("deny", RulePredicate::exact(fields), RuleAction::Deny)
                                .with_span(SourceSpan::line("filter", 12)),
                        )
                    } else if !reverse_only && id == unread {
                        (
                            stages - 1,
                            Rule::unhandled("unread", SourceSpan::line("filter", 19)),
                        )
                    } else {
                        return None;
                    };
                    Some(Arc::new(AclMatch {
                        meta: Meta::new(id, "r1", &rsim_topologies::generic_router()),
                        acl: ObjectId::new(id),
                        rules: vec![rule],
                        default: RuleAction::Permit,
                        next: FunctionId::new(format!("s{stage}").as_str()),
                        skips_local: false,
                    }))
                });
                let twin = builder.build().unwrap();
                let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
                let query = Query::path(&twin, &h).with_ingress("r1", "eth0");
                let set = Query::set(query.packets.clone()).with_ingress("r1", "eth0");
                for q in [query, set] {
                    let answer = Executor::new(&twin).run(&q).unwrap();
                    let expected = if reverse_only {
                        BTreeSet::from([Deliver])
                    } else {
                        BTreeSet::from([Deliver, Drop, Unknown])
                    };
                    assert_eq!(answer.summary.len(), 1);
                    assert_eq!(part_kinds(&answer.summary[0].summary), expected);
                    let count = if reverse_only {
                        1usize << stages
                    } else {
                        3usize << (stages - 2)
                    };
                    assert_eq!(answer.branch_count(), count);
                    if stages <= 5 {
                        let paths: Vec<_> = answer.branches().collect();
                        assert_eq!(paths.len(), count);
                        assert_eq!(
                            paths
                                .iter()
                                .map(|b| b.verdict.kind())
                                .collect::<BTreeSet<_>>(),
                            expected
                        );
                        for b in paths {
                            assert_eq!(answer.reply_for(&b).is_some(), b.verdict.kind() == Deliver);
                        }
                    }
                    let mut rows = Vec::new();
                    verdicts(&answer, true, &mut rows);
                    verdicts(&answer, false, &mut rows);
                    assert_eq!(
                        rows[0].result,
                        if reverse_only {
                            ClaimResult::Confirmed
                        } else {
                            ClaimResult::Refuted
                        }
                    );
                    assert_eq!(rows[1].result, ClaimResult::Refuted);
                    if !reverse_only {
                        assert!(rows[0].detail.contains("Denied"));
                        assert!(!rows[0].provenance.is_empty());
                    }
                    let reverse = symmetry(&answer);
                    assert_eq!(symmetry_state(&answer, &reverse), "reply fails");
                    assert_eq!(claim::combine(&reverse).0, ClaimResult::Refuted);
                    if stages == 25 {
                        assert!(reverse.iter().any(|r| r.detail.contains("abbreviated")));
                        assert!(serde_json::to_vec(&reverse).unwrap().len() < 2048);
                    }
                }
            }
        }
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn large_diamond_claims_preserve_summary_verdicts_and_bound_reply_evidence() {
        for stages in [10, 20, 25] {
            let twin = rsim_topologies::fan_stages(stages, 2).build().unwrap();
            let header = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
            let query = rsim_engine::Query::path(&twin, &header).with_ingress("r1", "eth0");
            let answer = rsim_engine::Executor::new(&twin).run(&query).unwrap();
            let mut functions = BTreeSet::new();
            path_functions(&answer, &mut functions);
            assert_eq!(functions.len(), 3 * stages + 1);
            let mut rows = Vec::new();
            verdicts(&answer, true, &mut rows);
            verdicts(&answer, false, &mut rows);
            rows.extend(symmetry(&answer));
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[0].result, ClaimResult::Confirmed);
            assert_eq!(rows[1].result, ClaimResult::Refuted);
            assert_eq!(rows[2].result, ClaimResult::Unknown);
            assert!(rows[2].detail.contains("abbreviated"));
            let bytes = serde_json::to_vec(&rows).unwrap().len();
            assert!(bytes < 2048, "{stages} stages gave {bytes} bytes");
        }
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn excessive_path_evidence_cannot_confirm_a_claim() {
        let mut a = leaf_spine_mtu(1500, 1600);
        let run = a.runs[0].clone();
        a.runs.resize(4097, run);
        let mut rows = symmetry(&a);
        no_unknown(&a, "", &mut rows);
        branch_mtus(&a, "", None, &mut rows);
        assert_eq!(rows.len(), 3);
        assert!(
            rows.iter()
                .all(|r| r.result == ClaimResult::Unknown && r.detail.contains("abbreviated"))
        );
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn a_vxlan_path_over_a_1500_byte_underlay_refutes_path_mtu() {
        let a = leaf_spine_mtu(1500, 1500);
        let mut rows = Vec::new();
        branch_mtus(&a, "", None, &mut rows);
        assert!(!rows.is_empty());
        let forward: Vec<&Evidence> = rows
            .iter()
            .filter(|r| !r.subject.starts_with("reply"))
            .collect();
        assert!(!forward.is_empty());
        for r in forward {
            assert_eq!(
                (r.result, r.reason.as_str(), r.detail.as_str()),
                (
                    ClaimResult::Refuted,
                    "tunnel_overhead",
                    "path MTU 1450 inside the tunnel is below 1500 outside it"
                ),
                "{r:?}"
            );
        }
        let mut rows = Vec::new();
        branch_mtus(&a, "", Some(1500), &mut rows);
        assert!(
            rows.iter()
                .all(|r| r.result == ClaimResult::Refuted && r.reason == "below_minimum"),
            "{rows:?}"
        );
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn a_vxlan_path_over_a_jumbo_underlay_confirms_path_mtu() {
        let a = leaf_spine_mtu(1500, 9216);
        let mut rows = Vec::new();
        branch_mtus(&a, "", None, &mut rows);
        assert!(!rows.is_empty());
        assert!(
            rows.iter().all(|r| r.result == ClaimResult::Confirmed),
            "{rows:?}"
        );
        let m = a.branches().next().unwrap().mtu.clone().unwrap();
        assert_eq!(m.all().bytes, Some(1500));
        assert_eq!(m.inside_tunnel.and_then(|i| i.bytes), Some(9166));
    }

    #[test]
    fn a_path_with_a_link_of_no_mtu_is_unknown_above_the_minimum_and_refuted_below_it() {
        let f = rsim_core::FunctionId::new("r1/out/eth0");
        let g = rsim_core::FunctionId::new("r2/out/eth0");
        let (a, b) = (
            rsim_core::MtuCondition::Link(Some(1400)),
            rsim_core::MtuCondition::Link(None),
        );
        let m = PathMtu::of([(&f, Some(&a)), (&g, Some(&b))]).unwrap();
        assert_eq!(
            branch_mtu("branch 0".into(), &m, Some(1300)).result,
            ClaimResult::Unknown
        );
        assert_eq!(
            branch_mtu("branch 0".into(), &m, Some(1500)).result,
            ClaimResult::Refuted
        );
        assert_eq!(
            branch_mtu("branch 0".into(), &m, None).result,
            ClaimResult::Unknown
        );
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn kinds(k: &[VerdictKind]) -> BTreeSet<VerdictKind> {
        k.iter().copied().collect()
    }

    #[test]
    fn a_reply_through_the_stateful_devices_of_the_request_is_symmetric() {
        use VerdictKind::{Deliver, Drop, Exit, Unknown};
        let fw = set(&["fw1"]);
        let none = set(&[]);
        let s = |forward: &BTreeSet<String>, k: &[VerdictKind], arrived: &[&BTreeSet<String>]| {
            let arrived: Vec<BTreeSet<String>> = arrived.iter().map(|d| (*d).clone()).collect();
            classify(forward, &kinds(k), &arrived)
        };
        assert_eq!(s(&fw, &[Deliver], &[&fw]), Symmetry::Symmetric);
        assert_eq!(s(&fw, &[Exit], &[&fw, &fw]), Symmetry::Symmetric);
        assert_eq!(s(&none, &[Deliver], &[&none]), Symmetry::Symmetric);
        // A path of the reply that passes another firewall, or no firewall.
        let other = set(&["fw2"]);
        assert_eq!(
            s(&fw, &[Deliver], &[&fw, &other]),
            Symmetry::Asymmetric(other.clone())
        );
        assert_eq!(
            s(&fw, &[Deliver], &[&none]),
            Symmetry::Asymmetric(none.clone())
        );
        assert_eq!(
            s(&none, &[Deliver], &[&other]),
            Symmetry::Asymmetric(other.clone())
        );
        // A path of the reply that drops refutes before each other state.
        assert_eq!(s(&fw, &[Drop], &[]), Symmetry::ReplyFails);
        assert_eq!(s(&fw, &[Deliver, Drop], &[&fw]), Symmetry::ReplyFails);
        assert_eq!(s(&fw, &[Drop, Unknown], &[&other]), Symmetry::ReplyFails);
        // An unknown path of the reply with no path through other devices.
        assert_eq!(s(&fw, &[Unknown], &[]), Symmetry::Unknown);
        assert_eq!(s(&fw, &[Deliver, Unknown], &[&fw]), Symmetry::Unknown);
        assert_eq!(
            s(&fw, &[Deliver, Unknown], &[&other]),
            Symmetry::Asymmetric(other)
        );
    }

    #[test]
    fn the_state_of_a_flow_is_the_first_of_reply_fails_asymmetric_unknown_and_symmetric() {
        let row = |result, reason: &str| Evidence {
            subject: "branch 0".into(),
            result,
            expected: None,
            observed: None,
            reason: reason.into(),
            detail: String::new(),
            provenance: Vec::new(),
        };
        let ok = row(ClaimResult::Confirmed, "match");
        let unknown = row(ClaimResult::Unknown, "unknown");
        let other = row(ClaimResult::Refuted, "asymmetric");
        let fails = row(ClaimResult::Refuted, "reply_fails");
        assert_eq!(rows_state(&[]), None);
        assert_eq!(rows_state(std::slice::from_ref(&ok)), Some("symmetric"));
        assert_eq!(rows_state(&[ok.clone(), unknown.clone()]), Some("unknown"));
        assert_eq!(
            rows_state(&[ok.clone(), unknown.clone(), other.clone()]),
            Some("asymmetric")
        );
        assert_eq!(
            rows_state(&[ok, unknown, other, fails]),
            Some("reply fails")
        );
    }

    #[test]
    fn a_session_with_a_state_from_a_layer_sets_the_row_of_bgp_peers_up() {
        let session = |peer: &str, state, cause: &str, layer| Session {
            device: "r1".into(),
            vrf: "default".into(),
            peer: peer.parse().unwrap(),
            far: None,
            state,
            cause: cause.into(),
            layer,
        };
        let control = Control {
            sessions: vec![
                session(
                    "192.0.2.1",
                    SessionState::Down,
                    "session-down bgp r1 default 192.0.2.1",
                    true,
                ),
                session(
                    "192.0.2.2",
                    SessionState::Unknown,
                    "session transport not known",
                    true,
                ),
                session(
                    "192.0.2.3",
                    SessionState::Up,
                    "session-up bgp r1 default 192.0.2.3",
                    true,
                ),
                session("192.0.2.4", SessionState::Down, "state Idle", false),
            ],
            ..Control::default()
        };
        let row = |peer: &str, result| Evidence {
            subject: neighbour_subject("r1", "default", &peer),
            result,
            expected: Some(json!("Established")),
            observed: Some(json!("collected")),
            reason: "collected".into(),
            detail: "collected".into(),
            provenance: Vec::new(),
        };
        let mut rows = vec![
            row("192.0.2.1", ClaimResult::Confirmed),
            row("192.0.2.2", ClaimResult::Confirmed),
            row("192.0.2.3", ClaimResult::Refuted),
            row("192.0.2.4", ClaimResult::Confirmed),
            row("192.0.2.5", ClaimResult::Confirmed),
        ];
        layer_sessions(&control, &mut rows);
        let got: Vec<(ClaimResult, &str, &str)> = rows
            .iter()
            .map(|e| (e.result, e.reason.as_str(), e.detail.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    ClaimResult::Refuted,
                    "scenario",
                    "session-down bgp r1 default 192.0.2.1"
                ),
                (
                    ClaimResult::Unknown,
                    "unknown",
                    "session transport not known"
                ),
                (
                    ClaimResult::Confirmed,
                    "match",
                    "session-up bgp r1 default 192.0.2.3"
                ),
                (ClaimResult::Confirmed, "collected", "collected"),
                (ClaimResult::Confirmed, "collected", "collected"),
            ]
        );
        assert_eq!(rows[0].observed, Some(json!("down")));
    }

    #[test]
    fn a_vrf_with_no_collected_route_table_makes_rib_fib_agree_unknown_with_its_reason() {
        let row = rsim_guard::Row {
            vrf: "default".into(),
            prefix: "192.0.2.0/24".parse().unwrap(),
            category: rsim_guard::Category::Match,
            protocol: "connected".into(),
            computed: None,
            collected: None,
            fields: Vec::new(),
            reason: String::new(),
            spans: Vec::new(),
        };
        let guard = BTreeMap::from([("a".to_string(), vec![row])]);
        let unguarded = BTreeMap::from([(
            "b".to_string(),
            BTreeMap::from([(
                "BLUE".to_string(),
                "vrf route table not collected".to_string(),
            )]),
        )]);
        let tables = BTreeMap::from([
            ("a".to_string(), true),
            ("b".to_string(), true),
            ("e".to_string(), true),
            ("sw".to_string(), false),
        ]);
        let got = |named: Option<&BTreeSet<&str>>| {
            let (rows, detail) = rib_fib_agree(&guard, &unguarded, &tables, named, &|_| true);
            let (result, _) = claim::combine(&rows);
            let rows: Vec<(String, ClaimResult, String, String)> = rows
                .into_iter()
                .map(|e| (e.subject, e.result, e.reason, e.detail))
                .collect();
            (result, rows, detail)
        };
        let row = |s: &str, r, why: &str, detail: &str| {
            (s.to_string(), r, why.to_string(), detail.to_string())
        };
        let a = row(
            "a default 192.0.2.0/24",
            ClaimResult::Confirmed,
            "match",
            "",
        );
        let b = row(
            "b BLUE",
            ClaimResult::Unknown,
            "not_compared",
            "vrf route table not collected",
        );
        assert_eq!(
            got(Some(&BTreeSet::from(["a", "b", "c", "e", "sw"]))),
            (
                ClaimResult::Unknown,
                vec![
                    a.clone(),
                    b.clone(),
                    row(
                        "c",
                        ClaimResult::Unknown,
                        "not_in_twin",
                        "the twin has no device of this name",
                    ),
                    row(
                        "sw",
                        ClaimResult::Unknown,
                        "not_compared",
                        "device route table not collected",
                    ),
                ],
                "match rate 100% of 1 compared routes, 0 not computed, 0 seeded, 3 not compared"
                    .to_string(),
            )
        );
        assert_eq!(
            got(None),
            (
                ClaimResult::Unknown,
                vec![a, b],
                "match rate 100% of 1 compared routes, 0 not computed, 0 seeded, 1 not compared"
                    .to_string(),
            )
        );
        assert_eq!(
            got(Some(&BTreeSet::from(["a", "e"]))).0,
            ClaimResult::Confirmed
        );
    }
}

#[cfg(test)]
mod held;
