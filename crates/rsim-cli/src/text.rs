//! The text output for persons. The text has no stability rule.

use std::fmt::Write;

use rsim_contract::source::StepSourceJson;

use crate::error::QueryError;
use crate::json::{
    AnswerJson, BranchJson, DelayJson, DevicesOut, FieldJson, HeaderJson, PacketSetJson,
    PathAnswerOut, PathMtuJson, QueryJson, SetAnswerOut, StepOut, SummaryResultJson, TraceStepJson,
    VerdictJson,
};

pub fn devices(d: &DevicesOut) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "topology {}", d.topology);
    for dev in &d.devices {
        let _ = writeln!(s, "device {}", dev.device);
        if let Some(collection) = &dev.collection {
            let _ = writeln!(
                s,
                "  collection {} at {}",
                collection.state, collection.manifest_time
            );
            for check in &collection.acl_validation {
                let _ = writeln!(
                    s,
                    "  {} IPv4 ACL {} on {} {}. Check {}.",
                    if check.unread {
                        "Unverified"
                    } else {
                        "Conflicting"
                    },
                    check.list,
                    check.interface.as_deref().unwrap_or("device"),
                    check.direction.as_deref().unwrap_or(""),
                    check.fields.join(", ")
                );
            }
            for section in &collection.failed_sections {
                let _ = write!(s, "  {} {}", section.section, section.state);
                if let Some(time) = &section.last_success {
                    let _ = write!(s, ", last success {time}");
                }
                s.push('\n');
            }
        }
        for f in &dev.functions {
            let _ = writeln!(s, "  {:<40} {}", f.function, f.kind);
        }
    }
    for e in &d.endpoints {
        let _ = writeln!(s, "endpoint {} {}", e.endpoint, e.addresses.join(", "));
    }
    for a in &d.attachments {
        let _ = writeln!(
            s,
            "attachment {} {} at {}/{} ({})",
            a.address, a.host, a.device, a.interface, a.kind
        );
    }
    for e in &d.edge_interfaces {
        let _ = writeln!(
            s,
            "edge interface {}/{} {}",
            e.device,
            e.interface,
            e.networks.join(", ")
        );
    }
    s
}

pub fn path(p: &PathAnswerOut) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "topology {}, source {}, destination {}",
        p.topology, p.query.source_ip, p.query.destination_ip
    );
    for n in &p.notes {
        let _ = writeln!(s, "note: {n}");
    }
    answer(&mut s, &p.answer, "");
    replies(&mut s, &p.answer);
    s
}

fn replies(s: &mut String, a: &AnswerJson) {
    for r in &a.replies {
        let _ = write!(s, "reply of branch {}:", r.forward_branch);
        match (&r.answer, &r.not_run_reason) {
            (Some(a), _) => {
                let _ = writeln!(s);
                answer(s, a, "  ");
            }
            (None, Some(why)) => {
                let _ = writeln!(s, " not run, {why}");
            }
            (None, None) => {
                let _ = writeln!(s, " not run");
            }
        }
    }
}

pub fn set(p: &SetAnswerOut) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "topology {}, set query, source {}, destination {}",
        p.topology,
        p.query.source_ip.as_deref().unwrap_or("all"),
        p.query.destination_ip.as_deref().unwrap_or("all")
    );
    for note in crate::service::answer_notes(Vec::new(), &p.answer) {
        let _ = writeln!(s, "note: {note}");
    }
    answer(&mut s, &p.answer, "");
    replies(&mut s, &p.answer);
    s
}

/// The result of the packets of a change, or `no result`.
fn result_of(r: &Option<rsim_contract::json::SummaryResultJson>) -> String {
    r.as_ref().map_or_else(|| "no result".to_string(), summary)
}

fn result_changes(s: &mut String, list: &[rsim_contract::blast::ResultChange], total: usize) {
    for c in list {
        let _ = writeln!(
            s,
            "  {}: {}, before {}",
            packets(&c.packets),
            result_of(&c.after),
            result_of(&c.before)
        );
    }
    if total > list.len() {
        let _ = writeln!(s, "  {} of {total} changes", list.len());
    }
}

pub fn impact_word(impact: rsim_contract::blast::ImpactKind) -> &'static str {
    match impact {
        rsim_contract::blast::ImpactKind::Broken => "broken",
        rsim_contract::blast::ImpactKind::Unverified => "unverified",
        rsim_contract::blast::ImpactKind::Rerouted => "rerouted",
        rsim_contract::blast::ImpactKind::Recovered => "recovered",
        rsim_contract::blast::ImpactKind::ReasonChanged => "reason changed",
        rsim_contract::blast::ImpactKind::EvidenceChanged => "evidence changed",
        rsim_contract::blast::ImpactKind::Changed => "changed",
    }
}

fn blast_causes(s: &mut String, list: &[rsim_contract::blast::BlastCause], total: usize) {
    for c in list {
        let place = match (&c.device, &c.function) {
            (Some(d), Some(f)) if f.starts_with(&format!("{d}/")) => f.clone(),
            (Some(d), Some(f)) => format!("{d} {f}"),
            (Some(d), None) => d.clone(),
            (None, Some(f)) => f.clone(),
            (None, None) => "-".to_string(),
        };
        let _ = write!(
            s,
            "  {} {} to {} at {place} ({} flows, {} entry points)",
            impact_word(c.impact),
            c.before,
            c.after,
            c.flow_count,
            c.entry_points_total
        );
        if let Some(fl) = &c.flood {
            let _ = write!(
                s,
                ", flooded across {} {}",
                fl.ports,
                if fl.ports == 1 { "port" } else { "ports" }
            );
        }
        let _ = writeln!(s);
    }
    if total > list.len() {
        let _ = writeln!(s, "  {} of {total} causes", list.len());
    }
}

fn symmetry_diff(s: &mut String, d: &rsim_contract::blast::SymmetryDiff) {
    let _ = writeln!(s, "  symmetry {}, before {}", d.after, d.before);
    for e in &d.regressions {
        let _ = writeln!(s, "  regression {} {}: {}", e.subject, e.reason, e.detail);
    }
    if d.regressions_total > d.regressions.len() {
        let _ = writeln!(
            s,
            "  {} of {} regressions",
            d.regressions.len(),
            d.regressions_total
        );
    }
}

fn scenario_view(s: &mut String, view: Option<&rsim_contract::blast::ScenarioView>) {
    if let Some(view) = view {
        let _ = write!(
            s,
            "{} {} {}, {} layers",
            view.origin.as_str(),
            view.scenario,
            view.revision,
            view.layers_total,
        );
        if !view.disabled_layers.is_empty() {
            let _ = write!(s, ", disabled {:?}", view.disabled_layers);
        }
        let _ = writeln!(s);
    }
}

pub fn blast_radius(o: &rsim_contract::blast::BlastRadiusOut) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "blast radius of {} against {}", o.twin.id, o.against.id);
    scenario_view(&mut s, o.scenario_view.as_ref());
    if let Some(other) = o.against_view.as_ref() {
        s.push_str("against ");
        scenario_view(&mut s, Some(other));
    }
    let _ = writeln!(s, "compared {}", packets(&o.compared));
    for item in &o.incomplete {
        let _ = writeln!(s, "Incomplete comparison of {item}");
    }
    if let Some(total) = o.cause_count() {
        let _ = writeln!(s, "causes {total}");
        blast_causes(&mut s, &o.causes, total);
    } else {
        let _ = writeln!(s, "Cause count unavailable");
    }
    let _ = writeln!(s, "changed results {}", o.changed_total);
    result_changes(&mut s, &o.changed, o.changed_total);
    let c = &o.paths.counts;
    let _ = writeln!(
        s,
        "paths: {} added, {} removed, {} changed",
        c.added, c.removed, c.changed
    );
    symmetry_diff(&mut s, &o.symmetry);
    s
}

pub fn sweep(o: &rsim_contract::blast::SweepOut) -> String {
    let mut s = String::new();
    if let Some(count) = o.combinations {
        let _ = writeln!(
            s,
            "{count} scenarios selected for {} (preview only, execution capacity unchecked)",
            o.twin.id
        );
        scenario_view(&mut s, o.scenario_view.as_ref());
        return s;
    }
    if o.members.first().is_some_and(|m| !m.layers.is_empty()) {
        let _ = writeln!(s, "{} scenarios for {}", o.members.len(), o.twin.id);
    } else {
        let _ = writeln!(
            s,
            "sweep of {} of {} links of {}",
            o.members.len(),
            o.links_total,
            o.twin.id
        );
    }
    scenario_view(&mut s, o.scenario_view.as_ref());
    if let Some(c) = &o.completion {
        let _ = writeln!(
            s,
            "{} of {} completed, {} incomplete including {} refused",
            c.completed, c.requested, c.incomplete, c.refused
        );
    }
    for m in &o.members {
        if m.layers.is_empty() {
            let _ = writeln!(s, "{} {} {}", m.result, m.layer, m.far.join(" "));
        } else {
            let _ = writeln!(s, "{} {}", m.result, m.layers.join(", "));
        }
        if let Some(d) = &m.detail {
            let _ = writeln!(s, "  {d}");
        }
        for item in &m.incomplete {
            let _ = writeln!(s, "  Incomplete comparison of {item}");
        }
        for &change in &m.forwarding {
            let _ = writeln!(s, "  {}", impact_word(change));
        }
        result_changes(&mut s, &m.changed, m.changed_total);
        if m.paths != Default::default() {
            let _ = writeln!(
                s,
                "  paths: {} added, {} removed, {} changed",
                m.paths.added, m.paths.removed, m.paths.changed
            );
        }
        if let Some(d) = m.symmetry.as_ref().filter(|d| d.regressions_total > 0) {
            symmetry_diff(&mut s, d);
        }
    }
    s
}

pub fn step(st: &StepOut) -> String {
    let mut s = String::new();
    let (src, dst) = match &st.query {
        QueryJson::Path(q) => (q.source_ip.clone(), q.destination_ip.clone()),
        QueryJson::Set(q) => (
            q.source_ip.clone().unwrap_or_else(|| "all".into()),
            q.destination_ip.clone().unwrap_or_else(|| "all".into()),
        ),
    };
    let _ = write!(
        s,
        "topology {}, source {src}, destination {dst}",
        st.topology
    );
    if let Some(r) = st.reply_of {
        let _ = write!(s, ", reply of branch {r}");
    }
    let _ = writeln!(s, ", branch {}, step {}", st.branch, st.step);
    let t = &st.trace_step;
    let _ = writeln!(s, "function   {} ({})", t.function, t.kind);
    let _ = writeln!(s, "device     {}", t.device.as_deref().unwrap_or("-"));
    let _ = writeln!(s, "input      {}", packets(&t.input));
    let _ = writeln!(s, "output     {}", packets(&t.output));
    let _ = writeln!(s, "outcome    {}", outcome(t));
    let _ = writeln!(s, "reason     {}: {}", t.reason.code, t.reason.detail);
    let _ = writeln!(s, "delay      {}", delay(&t.delay));
    for m in &t.delay.missing {
        let _ = writeln!(s, "no data    {} {}", m.kind, m.function);
    }
    for p in &t.provenance {
        let _ = writeln!(s, "source     {}:{}-{}", p.file, p.first_line, p.last_line);
    }
    if let Some(a) = &t.alternative {
        let word = match a.kind.as_deref() {
            Some("candidate") => "candidate",
            _ => "alternative",
        };
        let _ = writeln!(
            s,
            "choice     {} {word} {} of {} ({})",
            a.choice,
            a.index + 1,
            a.count,
            a.label
        );
    }
    if let Some(a) = &t.assumption {
        let _ = writeln!(s, "assumption {a}");
    }
    if let Some(r) = &t.rate_condition {
        let _ = writeln!(
            s,
            "rate       {} exceed {} evaluated {}",
            r.function, r.exceed_action, r.evaluated
        );
    }
    if let Some(m) = &t.mtu {
        let bytes = m
            .bytes
            .map_or("not known".to_string(), |b| format!("{b} bytes"));
        let _ = writeln!(s, "mtu        {} {bytes}", m.kind);
    }
    let _ = writeln!(s, "rib guard  {}", t.rib_guard);
    for src in st.source_lines.iter().flatten() {
        match src {
            StepSourceJson::Lines(l) => {
                let _ = writeln!(s, "lines of   {}:{}-{}", l.file, l.first_line, l.last_line);
                let width = l.lines.last().map_or(1, |x| x.number.to_string().len());
                for x in &l.lines {
                    let _ = writeln!(s, "  {:>width$}  {}", x.number, x.text);
                }
                if let Some(n) = &l.note {
                    let _ = writeln!(s, "  {n}");
                }
            }
            StepSourceJson::Refused {
                file,
                first_line,
                last_line,
                error,
            } => {
                let _ = writeln!(
                    s,
                    "lines of   {file}:{first_line}-{last_line} not given: {}",
                    error.detail
                );
            }
        }
    }
    s
}

pub fn error(e: &QueryError) -> String {
    format!("{e}\n")
}

fn answer(s: &mut String, a: &AnswerJson, ind: &str) {
    let _ = writeln!(s, "{ind}input {}", packets(&a.input));
    for i in &a.ingress {
        match (&i.device, &i.interface, &i.reason) {
            (Some(d), Some(f), _) => {
                let _ = write!(
                    s,
                    "{ind}ingress {d}/{f} by {}",
                    i.resolved_by.as_deref().unwrap_or("-")
                );
                if !i.host_confirmed {
                    let _ = write!(s, ", host not confirmed");
                }
                let _ = writeln!(s);
            }
            (_, _, Some(r)) => {
                let _ = writeln!(s, "{ind}ingress not found ({}: {})", r.code, r.detail);
            }
            _ => {}
        }
    }
    for part in &a.summary {
        if a.summary.len() == 1 {
            let _ = writeln!(s, "{ind}summary {}", summary(&part.result));
        } else {
            let _ = writeln!(
                s,
                "{ind}summary for {}: {}",
                packets(&part.packets),
                summary(&part.result)
            );
        }
    }
    for group in &a.forwarding_groups {
        let Some(first) = group.branches.first().and_then(|i| a.branches.get(*i)) else {
            continue;
        };
        let tunnels = if group.tunnels.is_empty() {
            String::new()
        } else {
            format!(" via {}", group.tunnels.join(", "))
        };
        let _ = writeln!(
            s,
            "{ind}forwarding group for {}: {}{tunnels}, branches {:?}",
            packets(&group.packets),
            verdict(&first.verdict),
            group.branches
        );
    }
    for b in &a.branches {
        branch(s, b, ind);
    }
    if let Some(c) = &a.branches_cut {
        let qualifier = if a.branches_overflow == Some(true) {
            "more than "
        } else {
            ""
        };
        let _ = writeln!(
            s,
            "{ind}branches listed {} of {qualifier}{}",
            c.listed, c.total
        );
    }
}

fn branch(s: &mut String, b: &BranchJson, ind: &str) {
    let mtu = b
        .mtu
        .as_ref()
        .map_or(String::new(), |m| format!(", MTU {}", path_mtu(m)));
    let _ = writeln!(
        s,
        "{ind}branch {}: {}, delay {}{mtu}",
        b.index,
        verdict(&b.verdict),
        delay(&b.delay)
    );
    if let Some(total) = &b.round_trip {
        let _ = writeln!(s, "{ind}  round trip {}", delay(total));
    }
    let mut transport = false;
    for t in &b.steps {
        if t.wireguard_transport() != transport {
            transport = !transport;
            let layer = if transport {
                "WireGuard UDP"
            } else {
                "Application"
            };
            let _ = writeln!(s, "{ind}  {layer}");
        }
        let _ = writeln!(
            s,
            "{ind}  {:>3} {:<14} {:<36} {:<8} {}: {}",
            t.index,
            t.device.as_deref().unwrap_or("-"),
            t.function,
            t.outcome.kind,
            t.reason.code,
            t.reason.detail
        );
    }
}

fn summary(r: &SummaryResultJson) -> String {
    let mut line = match (&r.verdict, &r.verdict_kind) {
        (Some(v), _) => format!("same on each path, {}", verdict(v)),
        (None, Some(k)) => format!("{k} on each path, with different details"),
        (None, None) if !r.verdict_kinds.is_empty() => {
            format!("depends on the path ({})", r.verdict_kinds.join(" or "))
        }
        (None, None) => "depends on the path".to_string(),
    };
    if r.verdict_kind.as_deref() == Some("exit")
        || r.verdict.as_ref().is_some_and(|v| v.kind == "exit")
        || r.verdict_kinds.iter().any(|kind| kind == "exit")
    {
        line.push_str(", delivery beyond the exit is unverified");
    }
    line
}

fn verdict(v: &VerdictJson) -> String {
    let mut s = v.kind.clone();
    if let Some(d) = &v.destination {
        if let Some(e) = &d.endpoint {
            let _ = write!(s, " to endpoint {e}");
        }
        if let Some(dev) = &d.device {
            let _ = write!(s, " to device {dev}");
        }
    }
    if let Some(r) = &v.reason {
        let _ = write!(s, " ({}: {})", r.code, r.detail);
    }
    s
}

fn outcome(t: &TraceStepJson) -> String {
    let mut s = t.outcome.kind.to_string();
    if let Some(n) = &t.outcome.next {
        let _ = write!(s, " to {n}");
    }
    if let Some(d) = &t.outcome.destination {
        if let Some(e) = &d.endpoint {
            let _ = write!(s, " to endpoint {e}");
        }
        if let Some(dev) = &d.device {
            let _ = write!(s, " to device {dev}");
        }
    }
    s
}

fn path_mtu(m: &PathMtuJson) -> String {
    match (m.bytes, m.upper_bound) {
        (Some(b), false) => format!("{b} bytes"),
        (Some(b), true) => format!("{b} bytes or less"),
        (None, _) => "not known".to_string(),
    }
}

fn delay(d: &DelayJson) -> String {
    let mut s = if d.overflow == Some(true) {
        format!("more than {} ns", d.known_ns)
    } else {
        format!("{} ns", d.known_ns)
    };
    if d.lower_bound && d.overflow != Some(true) {
        let _ = write!(s, " or more, components with no data: {}", d.missing.len());
    }
    s
}

fn packets(p: &PacketSetJson) -> String {
    let mut parts: Vec<String> = Vec::new();
    for m in &p.members {
        let h = header(&m.current, &m.original);
        if !parts.contains(&h) {
            parts.push(h);
        }
    }
    parts.join("; ")
}

fn field<T: std::fmt::Display>(f: &FieldJson<T>) -> String {
    match f {
        FieldJson::Known(v) => v.to_string(),
        FieldJson::Translated(prefix) => format!("translated to {prefix}"),
        FieldJson::In(vs) => {
            let items: Vec<String> = vs
                .iter()
                .map(|v| match v {
                    serde_json::Value::Array(a) if a.len() == 2 => {
                        let t = |x: &serde_json::Value| match x {
                            serde_json::Value::String(s) => s.clone(),
                            x => x.to_string(),
                        };
                        if a[0] == a[1] {
                            t(&a[0])
                        } else {
                            format!("{}-{}", t(&a[0]), t(&a[1]))
                        }
                    }
                    serde_json::Value::String(s) => s.clone(),
                    v => v.to_string(),
                })
                .collect();
            format!("{{{}}}", items.join(","))
        }
        FieldJson::Unknown => "?".to_string(),
        FieldJson::Absent => "-".to_string(),
        FieldJson::Original => "original".to_string(),
    }
}

/// The current header. A field with the value of the original request
/// shows the original values. An encapsulated header shows its inner
/// header after the outer header.
fn header(h: &HeaderJson, o: &HeaderJson) -> String {
    fn pick<T: std::fmt::Display>(c: &FieldJson<T>, o: &FieldJson<T>) -> String {
        match c {
            FieldJson::Original => field(o),
            FieldJson::Translated(prefix) => format!("{} mapped to {prefix}", field(o)),
            c => field(c),
        }
    }
    let mut line = format!(
        "{} {}:{} > {}:{}",
        pick(&h.iana_number, &o.iana_number),
        pick(&h.source_ip, &o.source_ip),
        pick(&h.source_port, &o.source_port),
        pick(&h.destination_ip, &o.destination_ip),
        pick(&h.destination_port, &o.destination_port)
    );
    let mut append = |name: &str, value: String| {
        if value != "-" {
            let _ = write!(line, " {name}={value}");
        }
    };
    append("tcp_flags", pick(&h.tcp_flags, &o.tcp_flags));
    append("icmp_type", pick(&h.icmp_type, &o.icmp_type));
    append("icmp_code", pick(&h.icmp_code, &o.icmp_code));
    append("fragment", pick(&h.fragment, &o.fragment));
    append("dscp", pick(&h.dscp, &o.dscp));
    append("ecn", pick(&h.ecn, &o.ecn));
    append("source.mac", pick(&h.source_mac, &o.source_mac));
    append(
        "destination.mac",
        pick(&h.destination_mac, &o.destination_mac),
    );
    append("network.vlan.id", pick(&h.vlan_id, &o.vlan_id));
    append("l2_priority", pick(&h.l2_priority, &o.l2_priority));
    append("mpls_tc", pick(&h.mpls_tc, &o.mpls_tc));
    fn tag<T: std::fmt::Display>(c: &Option<FieldJson<T>>, o: &Option<FieldJson<T>>) -> String {
        c.as_ref().map_or_else(
            || "-".into(),
            |v| pick(v, o.as_ref().unwrap_or(&FieldJson::Absent)),
        )
    }
    append("network.vlan.tpid", tag(&h.vlan_tpid, &o.vlan_tpid));
    append(
        "network.inner.vlan.id",
        tag(&h.inner_vlan_id, &o.inner_vlan_id),
    );
    append(
        "network.inner.vlan.tpid",
        tag(&h.inner_vlan_tpid, &o.inner_vlan_tpid),
    );
    append(
        "inner_l2_priority",
        tag(&h.inner_l2_priority, &o.inner_l2_priority),
    );
    if !h.encap.is_empty() {
        append("encap", rsim_contract::json::to_text(&h.encap, false));
    }
    match &h.inner {
        Some(i) => format!("{line} [inner {}]", header(i, o)),
        None => line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::FromEngine;

    #[test]
    fn packet_text_keeps_distinct_flag_values() {
        let arena = rsim_core::SetArena::standalone();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let mut packets_json = PacketSetJson::new(&rsim_core::PacketSet::single(&arena, &h));
        let m = &mut packets_json.members[0];
        m.current.tcp_flags = FieldJson::Original;
        m.original.tcp_flags = FieldJson::Known(2);
        let mut other = m.clone();
        other.original.tcp_flags = FieldJson::Known(18);
        packets_json.members.push(other);
        let text = packets(&packets_json);
        let legs: Vec<_> = text
            .split("; ")
            .map(|leg| {
                leg.split_whitespace()
                    .filter_map(|field| field.strip_prefix("tcp_flags="))
                    .collect::<Vec<_>>()
            })
            .collect();
        // The middle member is the untouched tagged range. Only the two
        // untagged copies have explicit SYN and SYN-ACK flags.
        assert_eq!(legs, [vec!["2"], vec!["{0-255}"], vec!["18"]], "{text}");
    }

    #[test]
    fn a_cut_branch_list_prints_the_listed_and_the_total_count() {
        let twin = rsim_topologies::fan_stages(12, 2).build().unwrap();
        let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
        let q = rsim_engine::Query::path(&twin, &h).with_ingress("r1", "eth0");
        let a = rsim_engine::Executor::new(&twin).run(&q).unwrap();
        let mut s = String::new();
        answer(&mut s, &AnswerJson::new(&a), "");
        assert!(
            s.ends_with("branches listed 1024 of 4096\n"),
            "{}",
            &s[s.len() - 200..]
        );
    }
}

#[cfg(test)]
mod path_summary_tests {
    use super::*;
    use crate::json::FromEngine;
    use rsim_core::VerdictKind;

    #[test]
    fn an_exit_summary_keeps_the_interface_and_marks_delivery_unverified() {
        let mut result = SummaryResultJson {
            kind: "same".into(),
            verdict: Some(VerdictJson {
                kind: "exit".into(),
                destination: None,
                reason: Some(rsim_contract::json::ReasonJson {
                    code: "exited".into(),
                    detail: "r1 eth1".into(),
                }),
            }),
            verdict_kind: Some("exit".into()),
            verdict_kinds: vec![],
        };
        assert!(summary(&result).contains("exited: r1 eth1"));
        assert!(summary(&result).contains("delivery beyond the exit is unverified"));
        result.verdict = None;
        result.verdict_kind = None;
        result.kind = "depends_on_path".into();
        result.verdict_kinds = vec!["deliver".into(), "exit".into()];
        assert!(summary(&result).contains("delivery beyond the exit is unverified"));
        result.verdict_kinds[1] = "drop".into();
        assert!(!summary(&result).contains("unverified"));
    }

    #[test]
    fn path_summaries_keep_all_outcomes_after_a_cut() {
        use rsim_core::{FunctionId, MatchFields, ObjectId, RulePredicate, SourceSpan};
        use rsim_functions::{AclMatch, Meta, Rule, RuleAction};
        use std::sync::Arc;

        // The first leg fans out into 1,024 delivering paths. The other
        // leg hits an ACL before the fan, on both request and reply.
        for (kind, word) in [
            (VerdictKind::Drop, "drop"),
            (VerdictKind::Unknown, "unknown"),
        ] {
            let mut builder = rsim_topologies::fan_stages(11, 2);
            builder.replace(|f| {
                if f.id().as_str() != "p0-1" {
                    return None;
                }
                let span = SourceSpan::line("filter", 12);
                let rule = if kind == VerdictKind::Drop {
                    Rule::new(
                        "deny",
                        RulePredicate::exact(MatchFields::any()),
                        RuleAction::Deny,
                    )
                    .with_span(span)
                } else {
                    Rule::unhandled("unread", span)
                };
                Some(Arc::new(AclMatch {
                    meta: Meta::new("p0-1", "r1", &rsim_topologies::generic_router()),
                    acl: ObjectId::new("filter"),
                    rules: vec![rule],
                    default: RuleAction::Permit,
                    next: FunctionId::new("s1"),
                    skips_local: false,
                }))
            });
            let twin = builder.build().unwrap();
            let h = rsim_topologies::tcp("192.0.2.1", 40000, "198.51.100.1", 80);
            let q = rsim_engine::Query::path(&twin, &h).with_ingress("r1", "eth0");
            let a = rsim_engine::Executor::new(&twin).run(&q).unwrap();
            assert_eq!(a.branches().nth(1024).unwrap().verdict.kind(), kind);
            let rendered = AnswerJson::new(&a);
            assert_eq!(rendered.branches_cut.unwrap().listed, 1024);
            assert_eq!(rendered.branches_cut.unwrap().total, 1025);
            assert!(
                rendered
                    .branches
                    .iter()
                    .all(|b| b.verdict.kind == "deliver")
            );
            assert_eq!(rendered.summary[0].result.verdict_kinds, ["deliver", word]);
            assert_eq!(rendered.replies.len(), 1024);
            for (n, record) in rendered.replies.iter().enumerate() {
                let reply = record.answer.as_ref().unwrap();
                assert_eq!(reply.branches.len(), if n == 0 { 1024 } else { 0 });
                assert_eq!(reply.branches_cut.unwrap().total, 1025);
                assert_eq!(reply.summary[0].result.verdict_kinds, ["deliver", word]);
            }
            let mut s = String::new();
            answer(&mut s, &rendered, "");
            let line = s.lines().find(|line| line.starts_with("summary ")).unwrap();
            assert!(line.contains("deliver") && line.contains(word), "{line}");
        }
    }
}
