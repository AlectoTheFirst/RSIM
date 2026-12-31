//! The answer of a path query or a set query as the views read it: the
//! paths with their hops, the replies, the parts of a set query and the
//! content of the step panel. A brief answer of the form `steps` has no
//! step kind, no alternative, no flood copy and no step packets. No drawing
//! code.

use rsim_contract::json::{
    AnswerBriefJson, AnswerJson, BranchBriefJson, BranchJson, BranchesCutJson, ForwardingGroupJson,
    HeaderJson, PacketSetJson, PartJson, StepOut, VerdictJson,
};
use rsim_contract::source::StepSourceJson;
use serde_json::Value;

use crate::view::plain;

/// One trace step of a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    pub index: usize,
    pub function: String,
    pub device: Option<String>,
    /// The outcome kind: `forward`, `deliver`, `drop`, `exit` or `unknown`.
    pub outcome: String,
    pub code: String,
    pub reason: String,
    /// The step kind, from the full form.
    pub kind: Option<String>,
    /// The index and the count of the alternatives of a forwarding choice.
    pub choice: Option<(u32, u32)>,
    /// The index and the count of the copies of a flood.
    pub copy: Option<(u32, u32)>,
    /// The current header after the step, or before it for a step with no
    /// output, from the full form.
    pub packet: Vec<(String, FieldText)>,
    /// The fields of `packet` that the step changed.
    pub rewritten: Vec<String>,
}

impl Hop {
    /// The text of the column `Kind`: the step kind of an encapsulation
    /// and of a decapsulation, the alternative of a choice and the copy of
    /// a flood.
    pub fn kind_text(&self) -> String {
        let mut out = Vec::new();
        if let Some(k) = &self.kind
            && (k == "encapsulation" || k == "decapsulation")
        {
            out.push(k.clone());
        }
        if let Some((i, n)) = self.choice {
            out.push(format!("choice {} of {n}", i + 1));
        }
        if let Some((i, n)) = self.copy {
            out.push(format!("copy {} of {n}", i + 1));
        }
        out.join(", ")
    }
}

/// One branch of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub index: usize,
    /// The verdict kind.
    pub verdict: String,
    /// The endpoint or the device of a delivery, or the exit of an `exit`.
    pub place: Option<String>,
    /// The reason of a drop or of an unknown verdict.
    pub reason: Option<String>,
    pub hops: Vec<Hop>,
}

impl Path {
    /// The devices in path order, each run of one device once.
    pub fn devices(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for d in self.hops.iter().filter_map(|h| h.device.as_ref()) {
            if out.last() != Some(d) {
                out.push(d.clone());
            }
        }
        out
    }

    /// The label of the end of a path outside its devices: the endpoint of
    /// a delivery to an endpoint, or `exit <interface>` of an exit. A
    /// delivery to a device of the path and a drop have none.
    pub fn end(&self) -> Option<String> {
        let place = self.place.as_deref()?;
        match self.verdict.as_str() {
            "deliver" if self.devices().last().map(String::as_str) != Some(place) => {
                Some(place.to_string())
            }
            "exit" => Some(format!(
                "exit {}",
                place.rsplit(' ').next().unwrap_or(place)
            )),
            _ => None,
        }
    }
}

/// The reply of a forward path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The index of the forward branch.
    pub forward: usize,
    pub ran: bool,
    pub not_run: Option<String>,
    pub paths: Vec<Path>,
}

/// One part of a set answer: the fields in which the packets of its
/// branch differ from the packets of the query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub branch: usize,
    pub fields: Vec<(String, String)>,
}

/// A summary part and its original request members, independent of path listing limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultPart {
    pub reply_of: Option<usize>,
    pub kind: String,
    pub verdict_kinds: Vec<String>,
    pub code: Option<String>,
    pub detail: String,
    pub originals: Vec<String>,
    pub listed: usize,
    pub cut: Option<BranchesCutJson>,
    pub overflow: bool,
    pub separate: bool,
}

impl ResultPart {
    pub fn direction(&self) -> String {
        match self.reply_of {
            Some(i) => format!("Reply to path {}", i + 1),
            None => "Forward".into(),
        }
    }

    pub fn label(&self) -> String {
        let kind = self.kind.replace('_', " ");
        if !self.verdict_kinds.is_empty() {
            return format!("{kind} ({})", self.verdict_kinds.join(" or "));
        }
        match &self.code {
            Some(code) => format!("{kind} {code}"),
            None => kind,
        }
    }

    pub fn listing(&self) -> String {
        if self.overflow {
            format!("{} paths listed, total unavailable", self.listed)
        } else if let Some(cut) = self.cut {
            format!("{} of {} paths listed", cut.listed, cut.total)
        } else {
            format!("{} paths", self.listed)
        }
    }
}

fn originals(packets: &PacketSetJson) -> Vec<String> {
    packets
        .members
        .iter()
        .map(|m| {
            if m.original.encap.is_empty() && m.original.inner.is_none() {
                header_fields(&m.original)
                    .iter()
                    .map(|(k, v)| format!("{} {}", field_name(k), field_text(k, v).text()))
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                serde_json::to_string(&m.original).expect("a serialized header")
            }
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardingGroup {
    pub branches: Vec<usize>,
    pub tunnels: Vec<String>,
    pub originals: Vec<String>,
}

fn forwarding_groups(
    groups: &[ForwardingGroupJson],
    indices: impl Iterator<Item = usize>,
    complete: bool,
) -> Vec<ForwardingGroup> {
    if !complete || groups.is_empty() {
        return Vec::new();
    }
    let mut listed = Vec::new();
    for g in groups {
        if g.branches.is_empty() || g.packets.members.is_empty() || !g.branches.is_sorted() {
            return Vec::new();
        }
        listed.extend_from_slice(&g.branches);
    }
    listed.sort_unstable();
    if listed.iter().copied().ne(0..listed.len()) || indices.ne(listed) {
        return Vec::new();
    }
    groups
        .iter()
        .map(|g| ForwardingGroup {
            branches: g.branches.clone(),
            tunnels: g.tunnels.clone(),
            originals: originals(&g.packets),
        })
        .collect()
}

fn results(
    summary: &[PartJson],
    branches: &[&VerdictJson],
    cut: Option<BranchesCutJson>,
    overflow: Option<bool>,
    reply_of: Option<usize>,
) -> Vec<ResultPart> {
    let overflow = overflow.unwrap_or(false);
    let same = |v: &VerdictJson, b: &VerdictJson| {
        v.kind == b.kind
            && v.reason.as_ref().map(|r| (&r.code, &r.detail))
                == b.reason.as_ref().map(|r| (&r.code, &r.detail))
            && v.destination.as_ref().map(|d| (&d.device, &d.endpoint))
                == b.destination.as_ref().map(|d| (&d.device, &d.endpoint))
    };
    let separate = overflow
        || cut.is_some()
        || summary.iter().any(|p| {
            p.result
                .verdict
                .as_ref()
                .is_none_or(|v| !branches.iter().any(|b| same(v, b)))
        })
        || branches.iter().any(|b| {
            !summary
                .iter()
                .any(|p| p.result.verdict.as_ref().is_some_and(|v| same(v, b)))
        });
    summary
        .iter()
        .map(|p| {
            let v = p.result.verdict.as_ref();
            let reason = v.and_then(|v| v.reason.as_ref());
            let kind = v
                .map(|v| &v.kind)
                .or(p.result.verdict_kind.as_ref())
                .unwrap_or(&p.result.kind);
            ResultPart {
                reply_of,
                kind: kind.clone(),
                // A complete path list already shows every outcome. A cut
                // or an unlisted outcome needs the full set in the summary.
                verdict_kinds: if cut.is_some()
                    || overflow
                    || p.result
                        .verdict_kinds
                        .iter()
                        .any(|k| !branches.iter().any(|b| b.kind == *k))
                {
                    p.result.verdict_kinds.clone()
                } else {
                    Vec::new()
                },
                code: reason.map(|r| r.code.clone()),
                detail: reason
                    .map(|r| r.detail.clone())
                    .or_else(|| v.and_then(|v| verdict_parts(v).0))
                    .unwrap_or_default(),
                originals: originals(&p.packets),
                listed: branches.len(),
                cut,
                overflow,
                separate,
            }
        })
        .collect()
}

/// An answer of a path query or a set query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub acl_warning: Option<String>,
    pub set: bool,
    /// True for an answer of the full form.
    pub full: bool,
    pub paths: Vec<Path>,
    pub replies: Vec<Reply>,
    /// The parts of a set answer of the full form, one for each branch.
    pub parts: Vec<Part>,
    pub results: Vec<ResultPart>,
    pub groups: Vec<ForwardingGroup>,
}

/// A path of the path list: a forward path, or a path of its reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathRef {
    /// The index of the forward path in `Answer::paths`.
    pub forward: usize,
    /// The index of the path in the paths of the reply.
    pub reply: Option<usize>,
}

fn verdict_parts(v: &VerdictJson) -> (Option<String>, Option<String>) {
    let detail = v.reason.as_ref().map(|r| r.detail.clone());
    match v.kind.as_str() {
        "deliver" => (
            v.destination
                .as_ref()
                .and_then(|d| d.endpoint.clone().or_else(|| d.device.clone())),
            None,
        ),
        "exit" => (detail, None),
        _ => (None, detail),
    }
}

fn brief_path(b: &BranchBriefJson) -> Path {
    let (place, reason) = verdict_parts(&b.verdict);
    Path {
        index: b.index,
        verdict: b.verdict.kind.clone(),
        place,
        reason,
        hops: b
            .steps
            .iter()
            .map(|s| Hop {
                index: s.index,
                function: s.function.clone(),
                device: s.device.clone(),
                outcome: s.outcome.clone(),
                code: s.reason.code.clone(),
                reason: s.reason.detail.clone(),
                kind: None,
                choice: None,
                copy: None,
                packet: Vec::new(),
                rewritten: Vec::new(),
            })
            .collect(),
    }
}

fn full_path(b: &BranchJson) -> Path {
    let (place, reason) = verdict_parts(&b.verdict);
    Path {
        index: b.index,
        verdict: b.verdict.kind.clone(),
        place,
        reason,
        hops: b
            .steps
            .iter()
            .map(|s| {
                let (packet, rewritten) = step_packet(&s.input, &s.output);
                Hop {
                    index: s.index,
                    function: s.function.clone(),
                    device: s.device.clone(),
                    outcome: s.outcome.kind.clone(),
                    code: s.reason.code.clone(),
                    reason: if s.wireguard_transport() {
                        format!("WireGuard UDP, {}", s.reason.detail)
                    } else {
                        s.reason.detail.clone()
                    },
                    kind: Some(s.kind.clone()),
                    choice: s
                        .alternative
                        .as_ref()
                        .filter(|a| a.count > 1)
                        .map(|a| (a.index, a.count)),
                    copy: s.flood_copy.as_ref().map(|c| (c.index, c.count)),
                    packet,
                    rewritten,
                }
            })
            .collect(),
    }
}

fn acl_warning(check: &rsim_contract::json::AclValidationJson, branch: Option<usize>) -> String {
    let leg = match (branch, check.unlisted_reply) {
        (Some(i), _) => format!("Reply of branch {i}. "),
        (_, Some(i)) => format!("Unlisted reply {i}. "),
        _ => String::new(),
    };
    format!(
        "{leg}ACL {} configured {}, observed {}",
        check.list,
        check.configured.as_deref().unwrap_or("unverified"),
        check.observed.as_deref().unwrap_or("unverified")
    )
}

impl Answer {
    /// The answer of a brief form.
    pub fn from_brief(a: &AnswerBriefJson) -> Answer {
        let parts = |a: &AnswerBriefJson, reply_of| {
            results(
                &a.summary,
                &a.branches.iter().map(|b| &b.verdict).collect::<Vec<_>>(),
                a.branches_cut,
                a.branches_overflow,
                reply_of,
            )
        };
        let mut results = parts(a, None);
        for r in &a.replies {
            if let Some(reply) = &r.answer {
                results.extend(parts(reply, Some(r.forward_branch)));
            }
        }
        Answer {
            acl_warning: a
                .acl_validation
                .first()
                .map(|c| acl_warning(c, None))
                .or_else(|| {
                    a.replies.iter().find_map(|r| {
                        Some(acl_warning(
                            r.answer.as_ref()?.acl_validation.first()?,
                            Some(r.forward_branch),
                        ))
                    })
                }),
            groups: forwarding_groups(
                &a.forwarding_groups,
                a.branches.iter().map(|b| b.index),
                a.mode == "set"
                    && a.branches_cut.is_none()
                    && !a.branches_overflow.unwrap_or(false),
            ),
            results,
            set: a.mode == "set",
            full: false,
            paths: a.branches.iter().map(brief_path).collect(),
            replies: a
                .replies
                .iter()
                .map(|r| Reply {
                    forward: r.forward_branch,
                    ran: r.ran,
                    not_run: r.not_run_reason.clone(),
                    paths: r
                        .answer
                        .as_ref()
                        .map(|x| x.branches.iter().map(brief_path).collect())
                        .unwrap_or_default(),
                })
                .collect(),
            parts: Vec::new(),
        }
    }

    /// The answer of the full form.
    pub fn from_full(a: &AnswerJson) -> Answer {
        let parts = |a: &AnswerJson, reply_of| {
            results(
                &a.summary,
                &a.branches.iter().map(|b| &b.verdict).collect::<Vec<_>>(),
                a.branches_cut,
                a.branches_overflow,
                reply_of,
            )
        };
        let mut results = parts(a, None);
        for r in &a.replies {
            if let Some(reply) = &r.answer {
                results.extend(parts(reply, Some(r.forward_branch)));
            }
        }
        let set = a.mode == "set";
        let parts = if set {
            let query = header_values(&a.input);
            a.branches
                .iter()
                .map(|b| Part {
                    branch: b.index,
                    fields: header_values(&b.packets)
                        .into_iter()
                        .filter(|(k, v)| query.iter().all(|(qk, qv)| qk != k || qv != v))
                        .collect(),
                })
                .collect()
        } else {
            Vec::new()
        };
        Answer {
            acl_warning: a
                .acl_validation
                .first()
                .map(|c| acl_warning(c, None))
                .or_else(|| {
                    a.replies.iter().find_map(|r| {
                        Some(acl_warning(
                            r.answer.as_ref()?.acl_validation.first()?,
                            Some(r.forward_branch),
                        ))
                    })
                }),
            groups: forwarding_groups(
                &a.forwarding_groups,
                a.branches.iter().map(|b| b.index),
                a.mode == "set"
                    && a.branches_cut.is_none()
                    && !a.branches_overflow.unwrap_or(false),
            ),
            results,
            set,
            full: true,
            paths: a.branches.iter().map(full_path).collect(),
            replies: a
                .replies
                .iter()
                .map(|r| Reply {
                    forward: r.forward_branch,
                    ran: r.ran,
                    not_run: r.not_run_reason.clone(),
                    paths: r
                        .answer
                        .as_ref()
                        .map(|x| x.branches.iter().map(full_path).collect())
                        .unwrap_or_default(),
                })
                .collect(),
            parts,
        }
    }

    pub fn recent_outcome(&self) -> String {
        let mut labels = Vec::new();
        for p in &self.results {
            let mut label = p.label();
            if p.reply_of.is_some() {
                if p.code.is_none() && labels.contains(&label) {
                    continue;
                }
                label = format!("reply {label}");
            }
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        labels.join(", ")
    }

    /// The reply of the forward path at `forward` in `paths`.
    pub fn reply_of(&self, forward: usize) -> Option<&Reply> {
        let b = self.paths.get(forward)?.index;
        self.replies.iter().find(|r| r.forward == b)
    }

    /// The rows of the path list: each forward path followed by the paths
    /// of its reply. A set row includes the first reply unless more paths exist.
    pub fn path_rows(&self) -> Vec<PathRef> {
        let mut out = Vec::new();
        for i in 0..self.paths.len() {
            out.push(PathRef {
                forward: i,
                reply: None,
            });
            if let Some(r) = self.reply_of(i)
                && (!self.set || r.paths.len() > 1)
            {
                out.extend((0..r.paths.len()).map(|j| PathRef {
                    forward: i,
                    reply: Some(j),
                }));
            }
        }
        out
    }

    /// The path of a row of the path list.
    pub fn path(&self, at: PathRef) -> Option<&Path> {
        match at.reply {
            None => self.paths.get(at.forward),
            Some(j) => self.reply_of(at.forward)?.paths.get(j),
        }
    }

    /// The number of a row: from 1, and `<forward>.<reply>` for a path of
    /// a reply.
    pub fn number(at: PathRef) -> String {
        match at.reply {
            None => (at.forward + 1).to_string(),
            Some(j) => format!("{}.{}", at.forward + 1, j + 1),
        }
    }
}

// The text of the header fields.

/// The field values of a header, in the order of the header.
const FIELDS: [&str; 20] = [
    "source.mac",
    "destination.mac",
    "network.vlan.id",
    "l2_priority",
    "network.vlan.tpid",
    "network.inner.vlan.id",
    "inner_l2_priority",
    "network.inner.vlan.tpid",
    "source.ip",
    "destination.ip",
    "network.iana_number",
    "dscp",
    "ecn",
    "fragment",
    "source.port",
    "destination.port",
    "tcp_flags",
    "icmp_type",
    "icmp_code",
    "mpls_tc",
];

/// The name of a protocol number.
fn transport(n: &Value) -> String {
    match n.as_u64() {
        Some(1) => "icmp".into(),
        Some(6) => "tcp".into(),
        Some(17) => "udp".into(),
        Some(58) => "icmpv6".into(),
        _ => plain(n),
    }
}

fn flag_text(mask: u8) -> String {
    if mask == 0 {
        return "No flags".into();
    }
    rsim_contract::query::TcpFlag::ALL
        .into_iter()
        .filter(|f| f.bit() & mask != 0)
        .map(|f| f.name().to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join("+")
}

fn flags_in(items: &[Value]) -> Option<String> {
    let mut masks = [false; 256];
    for item in items {
        let [lo, hi] = item.as_array()?.as_slice() else {
            return None;
        };
        let start = usize::try_from(lo.as_u64()?).ok()?;
        let end = usize::try_from(hi.as_u64()?).ok()?;
        masks.get_mut(start..=end)?.fill(true);
    }
    if masks.iter().all(|v| *v) {
        return Some("Any flags".into());
    }
    let exclude = masks.iter().filter(|v| **v).count() > 128;
    let selected = (0..=u8::MAX).filter(|m| masks[usize::from(*m)] != exclude);
    let mut optional = 0;
    for flag in rsim_contract::query::TcpFlag::ALL {
        if selected
            .clone()
            .all(|m| masks[usize::from(m ^ flag.bit())] != exclude)
        {
            optional |= flag.bit();
        }
    }
    let mut text = selected
        .filter(|m| m & optional == 0)
        .map(flag_text)
        .collect::<Vec<_>>()
        .join(" or ");
    if optional != 0 {
        text.push_str(&format!(
            " (optional {})",
            flag_text(optional).replace('+', ", ")
        ));
    }
    Some(if exclude {
        format!("All except [{text}]")
    } else {
        text
    })
}

/// The text of a field value: a known value, the ranges of a set joined by
/// `, `, `not known`, `absent` or `original`.
pub fn field_text(name: &str, v: &Value) -> FieldText {
    let one = |x: &Value| {
        if name == "tcp_flags"
            && let Some(n) = x.as_u64().and_then(|v| u8::try_from(v).ok())
        {
            flag_text(n)
        } else if name == "network.iana_number" {
            transport(x)
        } else {
            plain(x)
        }
    };
    match v {
        Value::String(s) if s == "unknown" => FieldText::NotKnown,
        Value::String(s) => FieldText::Text(s.clone()),
        Value::Object(m) => {
            if let Some(prefix) = m.get("translated").and_then(Value::as_str) {
                return FieldText::Text(format!("translated to {prefix}"));
            }
            if let Some(k) = m.get("known") {
                return FieldText::Text(one(k));
            }
            let Some(Value::Array(items)) = m.get("in") else {
                return FieldText::Text(v.to_string());
            };
            if name == "tcp_flags"
                && let Some(text) = flags_in(items)
            {
                return FieldText::Text(text);
            }
            let texts: Vec<String> = items
                .iter()
                .map(|r| match r.as_array().map(Vec::as_slice) {
                    Some([a, b]) if a == b => one(a),
                    Some([a, b]) => format!("{}-{}", one(a), one(b)),
                    _ => one(r),
                })
                .collect();
            FieldText::Text(texts.join(", "))
        }
        _ => FieldText::Text(one(v)),
    }
}

/// The text of a field: a value, or a value that is not known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldText {
    Text(String),
    NotKnown,
}

impl FieldText {
    pub fn text(&self) -> &str {
        match self {
            FieldText::Text(t) => t,
            FieldText::NotKnown => "not known",
        }
    }
}

/// The current header of a step, the output or the input of a step with no
/// output, and the fields whose value differs between the input and the
/// output.
fn step_packet(
    input: &PacketSetJson,
    output: &PacketSetJson,
) -> (Vec<(String, FieldText)>, Vec<String>) {
    let before = current_values(input);
    if output.members.is_empty() {
        return (before, Vec::new());
    }
    let after = current_values(output);
    let changed = after
        .iter()
        .filter(|(k, v)| before.iter().find(|(b, _)| b == k).map(|(_, bv)| bv) != Some(v))
        .map(|(k, _)| k.clone())
        .collect();
    (after, changed)
}

/// The field name of the views: the protocol number shows as the
/// transport.
fn field_name(k: &str) -> &str {
    if k == "network.iana_number" {
        "network.transport"
    } else {
        k
    }
}

/// The field values of a header as JSON, in the order of the header.
fn header_fields(h: &HeaderJson) -> Vec<(String, Value)> {
    let Ok(Value::Object(m)) = serde_json::to_value(h) else {
        return Vec::new();
    };
    FIELDS
        .iter()
        .filter_map(|k| m.get(*k).map(|v| (k.to_string(), v.clone())))
        .collect()
}

/// The values of the original header of the members of a set, each value
/// once, joined by ` or `, in the order of the header.
fn header_values(ps: &PacketSetJson) -> Vec<(String, String)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for m in &ps.members {
        for (k, v) in header_fields(&m.original) {
            let t = field_text(&k, &v).text().to_string();
            let name = field_name(&k).to_string();
            match out.iter_mut().find(|(n, _)| *n == name) {
                Some((_, list)) if !list.contains(&t) => list.push(t),
                Some(_) => {}
                None => out.push((name, vec![t])),
            }
        }
    }
    out.into_iter().map(|(k, v)| (k, v.join(" or "))).collect()
}

/// The values of the current header of each member of a set, with the
/// value of the original header for a field that is `original`. A field
/// that is absent in each member is left out. Each value once, joined by
/// ` or `.
fn current_values(ps: &PacketSetJson) -> Vec<(String, FieldText)> {
    let mut out: Vec<(String, Vec<FieldText>)> = Vec::new();
    for m in &ps.members {
        let original = header_fields(&m.original);
        for (k, v) in header_fields(&m.current) {
            let v = if v == Value::String("original".into()) {
                original
                    .iter()
                    .find(|(ok, _)| *ok == k)
                    .map_or(v, |(_, ov)| ov.clone())
            } else {
                v
            };
            let t = field_text(&k, &v);
            let name = field_name(&k).to_string();
            match out.iter_mut().find(|(n, _)| *n == name) {
                Some((_, list)) if !list.contains(&t) => list.push(t),
                Some(_) => {}
                None => out.push((name, vec![t])),
            }
        }
        let encap: Vec<String> = m.current.encap.iter().map(encap_text).collect();
        if !encap.is_empty() {
            let t = FieldText::Text(encap.join(", "));
            match out.iter_mut().find(|(n, _)| n == "encap") {
                Some((_, list)) if !list.contains(&t) => list.push(t),
                Some(_) => {}
                None => out.push(("encap".into(), vec![t])),
            }
        }
    }
    out.into_iter()
        .filter(|(_, v)| v.iter().any(|t| *t != FieldText::Text("absent".into())))
        .map(|(k, v)| {
            let t = if v.len() == 1 && v[0] == FieldText::NotKnown {
                FieldText::NotKnown
            } else {
                FieldText::Text(
                    v.iter()
                        .map(|t| t.text().to_string())
                        .collect::<Vec<_>>()
                        .join(" or "),
                )
            };
            (k, t)
        })
        .collect()
}

/// The text of an encapsulation header: its kind and its fields.
fn encap_text(e: &rsim_contract::json::EncapJson) -> String {
    let mut out = e.kind.clone();
    let v = serde_json::to_value(e).unwrap_or(Value::Null);
    for name in ["src", "dst", "vni", "label", "segment"] {
        if let Some(x) = v.get(name).filter(|x| !x.is_null()) {
            out.push_str(&format!(" {name} {}", field_text(name, x).text()));
        }
    }
    out
}

#[cfg(test)]
mod path_summary_tests {
    use super::*;

    #[test]
    fn path_summaries_keep_all_outcomes_after_a_cut() {
        for other in ["drop", "unknown"] {
            let part = PartJson {
                packets: PacketSetJson { members: vec![] },
                result: rsim_contract::json::SummaryResultJson {
                    kind: "depends_on_path".into(),
                    verdict: None,
                    verdict_kind: None,
                    verdict_kinds: vec!["deliver".into(), other.into()],
                },
            };
            let cut = Some(BranchesCutJson {
                listed: 0,
                total: 2,
            });
            let row = &results(&[part], &[], cut, None, Some(0))[0];
            assert_eq!(row.kind, "depends_on_path");
            let label = row.label();
            assert!(
                label.contains("deliver") && label.contains(other),
                "{label}"
            );
        }
    }
}

// The step panel.

/// One line of the step panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// The head of a section.
    Head(String),
    /// A label and its value.
    Field { label: String, value: FieldText },
    /// A source span `<file>:<first>-<last>`.
    Span(String),
    /// A source line with its number.
    Line(u32, String),
    /// The error that refuses the source lines of a span.
    Refused(String),
}

/// The entries of the step panel of a step resource: the step, the
/// rewrite, the packet set and the source lines.
pub fn step_entries(o: &StepOut) -> Vec<Entry> {
    let s = &o.trace_step;
    let text = |t: &str| FieldText::Text(t.to_string());
    let field = |label: &str, value: FieldText| Entry::Field {
        label: label.to_string(),
        value,
    };
    let mut out = vec![
        field("step", text(&s.index.to_string())),
        field(
            "device",
            s.device.as_deref().map_or(FieldText::NotKnown, text),
        ),
        field("kind", text(&s.kind)),
        field("outcome", text(&s.outcome.kind)),
    ];
    if s.wireguard_transport() {
        out.push(field("transport", text("WireGuard UDP")));
    }
    if let Some(n) = &s.outcome.next {
        out.push(field("next", text(n)));
    }
    out.push(field("reason", text(&s.reason.detail)));
    out.push(field("code", text(&s.reason.code)));
    if s.outcome.kind == "exit" {
        out.push(field("delivery", text("unverified beyond the exit")));
    }
    if let Some(a) = &s.assumption {
        out.push(field("assumption", text(a)));
    }
    let before = current_values(&s.input);
    let after = current_values(&s.output);
    let absent = FieldText::Text("absent".into());
    let value_of = |list: &[(String, FieldText)], k: &str| {
        list.iter()
            .find(|(n, _)| n == k)
            .map_or(absent.clone(), |(_, v)| v.clone())
    };
    let mut names: Vec<&str> = after.iter().map(|(k, _)| k.as_str()).collect();
    for (k, _) in &before {
        if !names.contains(&k.as_str()) {
            names.push(k);
        }
    }
    let rewrite: Vec<Entry> = if s.output.members.is_empty() {
        Vec::new()
    } else {
        names
            .into_iter()
            .filter_map(|k| {
                let (b, a) = (value_of(&before, k), value_of(&after, k));
                (b != a).then(|| field(k, text(&format!("{} to {}", b.text(), a.text()))))
            })
            .collect()
    };
    if !rewrite.is_empty() {
        out.push(Entry::Head("Rewrite".into()));
        out.extend(rewrite);
    }
    let set = if s.output.members.is_empty() {
        &before
    } else {
        &after
    };
    if !set.is_empty() {
        out.push(Entry::Head("Packet set".into()));
        out.extend(set.iter().map(|(k, v)| field(k, v.clone())));
    }
    let sources = o.source_lines.as_deref().unwrap_or_default();
    if !sources.is_empty() {
        out.push(Entry::Head("Source lines".into()));
    }
    for src in sources {
        match src {
            StepSourceJson::Lines(t) => {
                out.push(Entry::Span(format!(
                    "{}:{}-{}",
                    t.file, t.first_line, t.last_line
                )));
                out.extend(
                    t.lines
                        .iter()
                        .map(|l| Entry::Line(l.number, l.text.clone())),
                );
            }
            StepSourceJson::Refused {
                file,
                first_line,
                last_line,
                error,
            } => {
                out.push(Entry::Span(format!("{file}:{first_line}-{last_line}")));
                out.push(Entry::Refused(error.detail.clone()));
            }
        }
    }
    out
}
