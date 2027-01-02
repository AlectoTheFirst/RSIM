//! The impact report: the changes from the twin `against` to a twin, in
//! the buckets confirmed, uncertain by cause, and unchanged.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};

use rsim_contract::claim::{ClaimOut, ClaimResult, Evidence};
use rsim_contract::impact::{
    AssertionChange, ConvergenceChange, ForwardingChange, ImpactOut, ROUTE_LIMIT, ROUTE_LIMIT_MAX,
    RouteChange, RouteSide, SessionChange, SessionSide, SymmetryChange, Uncertain, UnhandledChange,
    VrfRef,
};
use rsim_contract::suite::{self, SuiteFile, SuiteResult};
use rsim_contract::table::RowChange;
use rsim_core::ReasonCode;
use rsim_functions::{Fib, NextHopGroup, RouteKind, RouteLookup};
use rsim_ingest::scenario::{
    BGP_NOT_COMPUTED, GUARD_MISMATCH, NOT_RECOMPUTED, STP_AFTER_LINK_DOWN,
    STP_AFTER_TOPOLOGY_CHANGE,
};
#[cfg(test)]
use serde_json::json;

use crate::error::{ErrorCode, QueryError};
use crate::model::Loaded;
use crate::service;

/// The start of the file of a span of a layer.
const LAYER_FILE: &str = "layer ";

/// A cause of uncertain impact with its reason text and the data that
/// resolves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cause {
    pub cause: &'static str,
    pub reason: &'static str,
    pub needs: &'static str,
}

const LINK_LOSS: Cause = Cause {
    cause: "S4",
    reason: STP_AFTER_LINK_DOWN,
    needs: "a spanning tree calculation",
};
const TOPOLOGY_CHANGE: Cause = Cause {
    reason: STP_AFTER_TOPOLOGY_CHANGE,
    ..LINK_LOSS
};

fn uncertain_port(id: &str) -> Option<(&str, &'static Cause)> {
    if let Some(port) = id.strip_suffix("/stp-link-down") {
        Some((port, &LINK_LOSS))
    } else {
        id.strip_suffix("/stp-topology-change")
            .map(|port| (port, &TOPOLOGY_CHANGE))
    }
}

/// The causes with a rule, in the order of the report.
pub const CAUSES: &[Cause] = &[
    Cause {
        cause: "U15",
        reason: GUARD_MISMATCH,
        needs: "a base whose computed route agrees with the collected route of the prefix",
    },
    Cause {
        cause: "U16",
        reason: BGP_NOT_COMPUTED,
        needs: "the BGP calculation of the route in the base",
    },
    Cause {
        cause: "U17",
        reason: "path attributes not collected",
        needs: "the BGP table of each device at the boundary of the twin",
    },
    Cause {
        cause: "W0",
        reason: NOT_RECOMPUTED,
        needs: "a route calculation of the protocol of the route",
    },
    LINK_LOSS,
    TOPOLOGY_CHANGE,
    Cause {
        cause: "unhandled-stanza",
        reason: "config stanza not handled",
        needs: "a handler of the stanza",
    },
    Cause {
        cause: "routing_budget",
        reason: "routing calculation reached a resource limit",
        needs: "a complete calculation of the affected routes within the stated limits",
    },
    Cause {
        cause: "routing_internal",
        reason: "the routing calculation found an internal inconsistency",
        needs: "a corrected routing calculation",
    },
    Cause {
        cause: "convergence",
        reason: "route calculation with no single stable state",
        needs: "a route calculation that converges to one state",
    },
    Cause {
        cause: "session",
        reason: "session state not known",
        needs: "a decided filter result and a known route to the peer",
    },
];

/// The texts of the reasons of a route calculation with no single stable
/// state.
const CONVERGENCE: &[&str] = &[
    "multiple stable outcomes",
    "no convergence",
    "convergence not determined",
];

fn cause(name: &str) -> &'static Cause {
    CAUSES
        .iter()
        .find(|c| c.cause == name)
        .expect("the cause is in the list")
}

/// The cause of the reason text of an unknown result, with the code of
/// the reason when it has one. `None` for a text with no rule.
pub fn cause_of(code: Option<ReasonCode>, text: &str) -> Option<&'static Cause> {
    if code == Some(ReasonCode::RoutingBudget) {
        Some(cause("routing_budget"))
    } else if code == Some(ReasonCode::RoutingInternal) {
        Some(cause("routing_internal"))
    } else if code == Some(ReasonCode::RoutingCycle) {
        Some(cause("convergence"))
    } else if text.contains(GUARD_MISMATCH) {
        Some(cause("U15"))
    } else if text.contains(BGP_NOT_COMPUTED) {
        Some(cause("U16"))
    } else if text.contains(cause("U17").reason) {
        Some(cause("U17"))
    } else if text.contains(NOT_RECOMPUTED) {
        Some(cause("W0"))
    } else if text.contains(STP_AFTER_LINK_DOWN) {
        Some(&LINK_LOSS)
    } else if text.contains(STP_AFTER_TOPOLOGY_CHANGE) {
        Some(&TOPOLOGY_CHANGE)
    } else if code == Some(ReasonCode::UnhandledStanza) || text.contains("UnhandledStanza") {
        Some(cause("unhandled-stanza"))
    } else if CONVERGENCE.iter().any(|c| text.contains(c)) {
        Some(cause("convergence"))
    } else {
        None
    }
}

/// The uncertain impact by cause. A text with no rule is a cause `other`
/// with the text as its reason.
#[derive(Default)]
struct Groups {
    by_cause: BTreeMap<(usize, String), Uncertain>,
}

impl Groups {
    fn of(&mut self, c: &'static Cause) -> &mut Uncertain {
        let at = CAUSES.iter().position(|x| x == c).expect("known cause");
        self.by_cause
            .entry((at, String::new()))
            .or_insert_with(|| Uncertain {
                cause: c.cause.into(),
                reason: c.reason.into(),
                needs: c.needs.into(),
                ..Uncertain::default()
            })
    }

    fn text(&mut self, code: Option<ReasonCode>, text: &str) -> &mut Uncertain {
        match cause_of(code, text) {
            Some(c) => self.of(c),
            None => self
                .by_cause
                .entry((CAUSES.len(), text.to_string()))
                .or_insert_with(|| Uncertain {
                    cause: "other".into(),
                    reason: text.to_string(),
                    ..Uncertain::default()
                }),
        }
    }
}

type Forwarding<'a> = (RouteKind, &'a NextHopGroup);

fn same_side((ka, a): Forwarding<'_>, (kb, b): Forwarding<'_>) -> bool {
    ka.name() == kb.name()
        && a.selection == b.selection
        && a.discard == b.discard
        && a.withdrawal
            .as_ref()
            .map(|w| (&w.interface, w.description()))
            == b.withdrawal
                .as_ref()
                .map(|w| (&w.interface, w.description()))
        && a.unknown == b.unknown
        && a.next_hops
            .iter()
            .map(|h| (h.gateway, &h.interface))
            .eq(b.next_hops.iter().map(|h| (h.gateway, &h.interface)))
}

fn side((kind, group): Forwarding<'_>) -> RouteSide {
    RouteSide {
        kind: kind.name().to_string(),
        next_hops: group
            .next_hops
            .iter()
            .map(|h| match h.gateway {
                Some(g) => format!("{g}@{}", h.interface),
                None => h.interface.to_string(),
            })
            .chain(group.discard.then(|| "discard".to_string()))
            .chain(group.withdrawal.as_ref().map(|w| w.description()))
            .collect(),
        selection: group.selection.clone(),
        unknown: group.unknown.as_ref().map(|(_, text)| text.clone()),
    }
}

/// Preserve function order and never pair routes from different owners.
fn lookups(t: &Loaded) -> BTreeMap<(String, String), &RouteLookup> {
    let mut out = BTreeMap::new();
    for f in t.functions() {
        let any: &dyn Any = f.as_ref();
        if let Some(rl) = any.downcast_ref::<RouteLookup>() {
            let owner = f.device().map(|d| d.to_string()).unwrap_or_default();
            out.insert((f.id().to_string(), owner), rl);
        }
    }
    out
}

fn vrf_table<'a>(lookup: &'a RouteLookup, name: &rsim_core::VrfId) -> Option<&'a Fib> {
    #[cfg(test)]
    tests::VRF_READS.set(tests::VRF_READS.get() + 1);
    lookup.tables.get(name)
}

/// The devices with a function or an attachment that only one of the 2
/// twins has.
fn changed_devices(t: &Loaded, against: &Loaded, out: &mut BTreeSet<String>) {
    let functions = |t: &Loaded| -> BTreeSet<(String, String)> {
        t.functions()
            .filter_map(|f| Some((f.device()?.to_string(), f.id().to_string())))
            .collect()
    };
    let attachments = |t: &Loaded| -> BTreeSet<(String, String)> {
        t.attachments()
            .iter()
            .map(|a| {
                (
                    a.device.to_string(),
                    format!("{} {} {}", a.interface, a.address, a.host),
                )
            })
            .collect()
    };
    for (now, was) in [
        (functions(t), functions(against)),
        (attachments(t), attachments(against)),
    ] {
        out.extend(now.symmetric_difference(&was).map(|(d, _)| d.clone()));
    }
}

/// The devices of a twin with a function that has a span of a layer.
fn layer_devices(t: &Loaded, out: &mut BTreeSet<String>, shared: bool) {
    for f in t.functions() {
        let Some(d) = f.device() else { continue };
        if out.contains(d.as_str()) {
            continue;
        }
        let any: &dyn Any = f.as_ref();
        let hit = if shared && let Some(lookup) = any.downcast_ref::<RouteLookup>() {
            lookup
                .meta
                .provenance
                .iter()
                .any(|s| s.file.starts_with(LAYER_FILE))
                || lookup
                    .tables
                    .values()
                    .any(|table| table.has_source_prefix(LAYER_FILE))
        } else {
            let mut found = false;
            f.each_span(&mut |s| found |= s.file.starts_with(LAYER_FILE));
            found
        };
        if hit {
            out.insert(d.to_string());
        }
    }
}

fn change_of<T>(before: &Option<T>, after: &Option<T>) -> RowChange {
    match (before, after) {
        (None, _) => RowChange::Added,
        (_, None) => RowChange::Removed,
        _ => RowChange::Changed,
    }
}

/// The text of the first row of `rows` with the result `result`.
fn first_detail(rows: &[Evidence], result: ClaimResult) -> String {
    rows.iter()
        .find(|e| e.result == result)
        .map(|e| e.detail.clone())
        .unwrap_or_default()
}

/// The impact report of the twin `t` against the twin `against`, with the
/// suites `suites` on both twins. A list of route changes holds `limit`
/// changes at most, and its total counts each change.
pub fn report(
    topology: &str,
    t: &Loaded,
    against: &Loaded,
    suites: &[SuiteFile],
    limit: Option<usize>,
) -> Result<ImpactOut, QueryError> {
    compare(topology, t, against, suites, limit, true)
}

fn compare(
    topology: &str,
    t: &Loaded,
    against: &Loaded,
    suites: &[SuiteFile],
    limit: Option<usize>,
    shared: bool,
) -> Result<ImpactOut, QueryError> {
    let limit = limit.unwrap_or(ROUTE_LIMIT);
    if limit > ROUTE_LIMIT_MAX {
        return Err(QueryError::new(
            ErrorCode::InvalidQuery,
            format!("limit is {limit}, and the most is {ROUTE_LIMIT_MAX}"),
        ));
    }
    let mut out = ImpactOut::new(topology, t.identity.clone(), against.identity.clone());
    out.suites = suites.iter().map(|s| s.name.clone()).collect();
    let mut groups = Groups::default();
    // Snapshot checks can change without altering a configured function.
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let checks = |t: &Loaded| {
        t.validation
            .iter()
            .filter_map(crate::model::acl_check)
            .collect::<Vec<_>>()
    };
    let (before, after) = (checks(against), checks(t));
    if !before.is_empty() || !after.is_empty() {
        touched.extend(
            t.validation
                .symmetric_difference(&against.validation)
                .filter(|v| matches!(&v.problem, rsim_ingest::estate::EvidenceProblem::Acl { .. }))
                .map(|v| v.device.clone()),
        );
        out.acl_validation = Some(rsim_contract::impact::AclComparison { before, after });
    }
    let mut vrfs: BTreeSet<VrfRef> = BTreeSet::new();
    let mut changed_vrfs: BTreeSet<VrfRef> = BTreeSet::new();

    // The forwarding tables.
    let (old, new) = (lookups(against), lookups(t));
    let ids: BTreeSet<_> = old.keys().chain(new.keys()).collect();
    for owner in ids {
        let (id, device) = owner;
        let (b, a) = (old.get(owner), new.get(owner));
        // The same immutable lookup shares both forwarding and provenance.
        // Another change can still touch its owner, so keep its VRF names.
        if shared
            && let (Some(b), Some(a)) = (b, a)
            && std::ptr::eq(*b, *a)
        {
            vrfs.extend(a.tables.keys().map(|name| VrfRef {
                device: device.clone(),
                vrf: name.to_string(),
            }));
            continue;
        }
        let names: BTreeSet<_> = [b, a]
            .into_iter()
            .flatten()
            .flat_map(|x| x.tables.keys())
            .collect();
        for key in names {
            let vrf = key.to_string();
            let mut was = b
                .and_then(|x| vrf_table(x, key))
                .into_iter()
                .flat_map(Fib::forwarding_entries)
                .peekable();
            let mut now = a
                .and_then(|x| vrf_table(x, key))
                .into_iter()
                .flat_map(Fib::forwarding_entries)
                .peekable();
            let at = VrfRef {
                device: device.clone(),
                vrf: vrf.clone(),
            };
            vrfs.insert(at.clone());
            while let Some(p) = was
                .peek()
                .into_iter()
                .chain(now.peek())
                .map(|(p, _)| *p)
                .min()
            {
                let before = was.next_if(|(k, _)| *k == p).map(|(_, r)| r);
                let after = now.next_if(|(k, _)| *k == p).map(|(_, r)| r);
                if before.zip(after).is_some_and(|(x, y)| same_side(x, y)) {
                    continue;
                }
                changed_vrfs.insert(at.clone());
                let unknown = after.and_then(|(_, g)| {
                    g.unknown
                        .as_ref()
                        .map(|(code, text)| (*code, text.as_str()))
                        .or_else(|| {
                            g.selection
                                .as_deref()
                                .map(|text| (ReasonCode::SelectionNotCollected, text))
                        })
                });
                let (list, total) = match unknown {
                    Some((code, text)) => {
                        let g = groups.text(Some(code), text);
                        (&mut g.routes, &mut g.routes_total)
                    }
                    None => (&mut out.confirmed.routes, &mut out.confirmed.routes_total),
                };
                *total += 1;
                if list.len() < limit {
                    let before = before.map(side);
                    let after = after.map(side);
                    let change = RouteChange {
                        change: change_of(&before, &after),
                        device: device.clone(),
                        vrf: vrf.clone(),
                        prefix: p.to_string(),
                        function: id.clone(),
                        before,
                        after,
                    };
                    list.push(change);
                }
            }
        }
    }
    touched.extend(changed_vrfs.iter().map(|v| v.device.clone()));

    // The BGP sessions and the OSPF adjacencies.
    let mut sessions: Vec<SessionChange> = Vec::new();
    type Key = (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<rsim_ingest::control::OspfProcess>,
    );
    let bgp = |t: &Loaded| -> BTreeMap<Key, SessionSide> {
        t.control
            .sessions
            .iter()
            .map(|s| {
                (
                    (
                        s.device.clone(),
                        s.vrf.clone(),
                        s.peer.to_string(),
                        s.far.clone(),
                        None,
                        None,
                    ),
                    SessionSide {
                        state: s.state.name().to_string(),
                        cause: s.cause.clone(),
                    },
                )
            })
            .collect()
    };
    let ospf = |t: &Loaded| -> BTreeMap<Key, SessionSide> {
        t.control
            .adjacencies
            .iter()
            .map(|a| {
                (
                    (
                        a.device.clone(),
                        a.vrf.clone(),
                        a.neighbor.clone(),
                        None,
                        Some(a.interface.clone()),
                        Some(a.process.clone()),
                    ),
                    SessionSide {
                        state: a.state.clone(),
                        cause: String::new(),
                    },
                )
            })
            .collect()
    };
    for (protocol, was, now) in [
        ("bgp", bgp(against), bgp(t)),
        ("ospf", ospf(against), ospf(t)),
    ] {
        let keys: BTreeSet<&Key> = was.keys().chain(now.keys()).collect();
        for k in keys {
            let (before, after) = (was.get(k).cloned(), now.get(k).cloned());
            if before == after {
                continue;
            }
            sessions.push(SessionChange {
                change: change_of(&before, &after),
                protocol: protocol.to_string(),
                device: k.0.clone(),
                vrf: k.1.clone(),
                peer: k.2.clone(),
                far: k.3.clone(),
                interface: k.4.clone(),
                ospf_version: k.5.as_ref().map(|p| p.version.to_string()),
                process: k.5.as_ref().map(|p| p.name.clone()),
                before,
                after,
            });
        }
    }
    for s in sessions {
        touched.insert(s.device.clone());
        if s.after.as_ref().is_some_and(|a| a.state == "unknown") {
            groups.of(cause("session")).sessions.push(s);
        } else {
            out.confirmed.sessions.push(s);
        }
    }

    // The convergence of the route calculation.
    let states = |t: &Loaded| -> BTreeMap<String, (String, String)> {
        t.control
            .convergence
            .iter()
            .map(|c| (c.scope.clone(), (c.state.clone(), c.detail.clone())))
            .collect()
    };
    let (was, now) = (states(against), states(t));
    let scopes: BTreeSet<&String> = was.keys().chain(now.keys()).collect();
    for scope in scopes {
        let (before, after) = (was.get(scope), now.get(scope));
        if before == after {
            continue;
        }
        let c = ConvergenceChange {
            change: change_of(&before, &after),
            scope: scope.clone(),
            before: before.map(|x| x.0.clone()),
            after: after.map(|x| x.0.clone()),
            detail: after.or(before).map(|x| x.1.clone()).unwrap_or_default(),
        };
        if after.is_some_and(|x| x.0 != "converged") {
            groups.of(cause("convergence")).convergence.push(c);
        } else {
            out.confirmed.convergence.push(c);
        }
    }

    // The ports with a spanning tree state that is not known.
    for f in t.functions() {
        let id = f.id().to_string();
        if let Some((port, reason)) = uncertain_port(&id)
            && against.function(f.id()).is_none()
        {
            groups.of(reason).ports.push(port.to_string());
            touched.extend(f.device().map(|d| d.to_string()));
        }
    }

    // The unhandled config lines.
    for (device, cov) in &t.coverage {
        let was = against.coverage.get(device);
        if let Some(previous) = was {
            if previous.at != cov.at {
                touched.insert(device.clone());
            }
            for (path, &(stanzas, lines)) in &previous.unhandled {
                if !cov.unhandled.contains_key(path) {
                    touched.insert(device.clone());
                    out.confirmed.resolved_unhandled.push(UnhandledChange {
                        device: device.clone(),
                        path: path.clone(),
                        stanzas: stanzas as usize,
                        lines: lines as usize,
                    });
                }
            }
        }
        for (path, n) in &cov.unhandled {
            if was.and_then(|c| c.unhandled.get(path)) == Some(n) {
                continue;
            }
            touched.insert(device.clone());
            groups
                .of(cause("unhandled-stanza"))
                .unhandled
                .push(UnhandledChange {
                    device: device.clone(),
                    path: path.clone(),
                    stanzas: n.0 as usize,
                    lines: n.1 as usize,
                });
        }
    }

    // The suites, and the stateful symmetry of each flow of their
    // assertions, once for each query.
    // Group query uses across suites. Only the small derived evidence
    // survives the last use of a pair of engine answers.
    let mut queries = BTreeMap::<String, Vec<(usize, usize)>>::new();
    let mut invalid = BTreeMap::new();
    let mut inputs = BTreeMap::new();
    for (i, suite) in suites.iter().enumerate() {
        for (j, assertion) in suite.assertions.iter().enumerate() {
            if let Some(q) = &assertion.query {
                let (key, input) = match crate::suites::query(topology, q) {
                    Ok(input) => input,
                    Err(mut error) => {
                        // Surface errors in suite order, even when an earlier
                        // assertion fails only during execution.
                        error.detail = format!(
                            "suite {}, assertion {}: {}",
                            suite.name, assertion.name, error.detail
                        );
                        invalid.insert((i, j), error);
                        continue;
                    }
                };
                if !queries.contains_key(&key) {
                    inputs.insert((i, j), (key.clone(), input));
                }
                queries.entry(key).or_default().push((i, j));
            }
        }
    }
    let mut evaluated = BTreeMap::new();
    for (i, s) in suites.iter().enumerate() {
        for (j, a) in s.assertions.iter().enumerate() {
            if let Some(error) = invalid.remove(&(i, j)) {
                return Err(error);
            }
            if let Some((key, input)) = inputs.remove(&(i, j)) {
                let run = |twin| {
                    service::run(&input, twin).map_err(|mut error| {
                        error.detail =
                            format!("suite {}, assertion {}: {}", s.name, a.name, error.detail);
                        error
                    })
                };
                let (old, new) = (run(against)?, run(t)?);
                let old_scope = crate::claims::PathScope::new(against, &old);
                let new_scope = crate::claims::PathScope::new(t, &new);
                for (si, ai) in queries.remove(&key).unwrap() {
                    let suite = &suites[si];
                    let assertion = &suite.assertions[ai];
                    let pair = evaluate_pair(
                        topology,
                        suite,
                        assertion,
                        against,
                        t,
                        Some((&old_scope, &new_scope)),
                    );
                    evaluated.insert((si, ai), pair);
                }
                let old_rows = crate::claims::symmetry(&old);
                let new_rows = crate::claims::symmetry(&new);
                let sb = crate::claims::symmetry_state(&old, &old_rows);
                let sa = crate::claims::symmetry_state(&new, &new_rows);
                let detail = crate::claims::symmetry_detail(&new, &new_rows);
                let changes = crate::blast::forwarding(&old, &new, t)?;
                if changes.as_ref().is_none_or(|kinds| !kinds.is_empty()) {
                    out.forwarding.push(ForwardingChange {
                        suite: s.name.clone(),
                        assertion: a.name.clone(),
                        changes,
                    });
                }
                if sb != sa {
                    let change = SymmetryChange {
                        suite: s.name.clone(),
                        assertion: a.name.clone(),
                        before: sb.to_string(),
                        after: sa.to_string(),
                        regression: sb == "symmetric" && matches!(sa, "reply fails" | "asymmetric"),
                        detail: detail.clone(),
                    };
                    if sa == "unknown" {
                        groups.text(None, &detail).symmetry.push(change);
                    } else {
                        out.confirmed.symmetry.push(change);
                    }
                }
            }
            let (before, after) = match evaluated.remove(&(i, j)) {
                Some(pair) => pair?,
                None => evaluate_pair(topology, s, a, against, t, None)?,
            };
            let (b, c) = (&before, &after);
            let expect = a.expected();
            let (jb, ja) = (
                crate::suites::judge(expect, b),
                crate::suites::judge(expect, c),
            );
            out.candidate = Some(suite::combine(out.candidate.into_iter().chain([ja])));
            let validation: Vec<_> = crate::suites::checks(c).cloned().collect();
            if b.result == c.result
                && ja != SuiteResult::Unknown
                && validation.is_empty()
                && crate::suites::checks(b).next().is_none()
            {
                continue;
            }
            let change = AssertionChange {
                suite: s.name.clone(),
                assertion: a.name.clone(),
                claim: a.claim.clone(),
                expect,
                claim_before: b.result,
                claim_after: c.result,
                before: jb,
                after: ja,
                rows: crate::diff::claim_rows(b, c),
                validation,
            };
            if c.result == ClaimResult::Unknown || ja == SuiteResult::Unknown {
                let detail = unknown_detail(c);
                let code = c
                    .validation
                    .iter()
                    .find_map(|row| match row.reason.as_str() {
                        "routing_budget" => Some(ReasonCode::RoutingBudget),
                        "routing_internal" => Some(ReasonCode::RoutingInternal),
                        _ => None,
                    });
                groups.text(code, &detail).assertions.push(change);
            } else {
                out.confirmed.assertions.push(change);
            }
        }
    }

    // The unchanged scope.
    layer_devices(t, &mut touched, shared);
    layer_devices(against, &mut touched, shared);
    changed_devices(t, against, &mut touched);
    let devices: BTreeSet<String> = t
        .devices()
        .into_iter()
        .chain(against.devices())
        .map(|d| d.to_string())
        .collect();
    out.unchanged.compared = [
        "forwarding tables",
        "bgp sessions",
        "ospf adjacencies",
        "unhandled config lines",
        "function identifiers",
        "layer spans of the functions",
        "attachments",
    ]
    .map(String::from)
    .to_vec();
    if out.acl_validation.is_some() {
        out.unchanged.compared.push("IPv4 ACL checks".into());
    }
    out.unchanged.devices = devices
        .into_iter()
        .filter(|d| !touched.contains(d))
        .collect();
    out.unchanged.vrfs = vrfs
        .into_iter()
        .filter(|v| touched.contains(&v.device) && !changed_vrfs.contains(v))
        .collect();
    out.uncertain = groups.by_cause.into_values().collect();
    if out.candidate.is_some() {
        out.regression = Some(gate(&out));
    }
    Ok(out)
}

/// Evaluate each assertion with its original suite and name.
fn evaluate_pair(
    topology: &str,
    suite: &SuiteFile,
    assertion: &suite::Assertion,
    before: &Loaded,
    after: &Loaded,
    answers: Option<(&crate::claims::PathScope<'_>, &crate::claims::PathScope<'_>)>,
) -> Result<(ClaimOut, ClaimOut), QueryError> {
    let args = rsim_contract::claim::ClaimArgs {
        topology: topology.to_string(),
        claim: assertion.claim.clone(),
        devices: assertion.devices.clone(),
        query: assertion.query.clone(),
        min: assertion.min,
    };
    let claim = |twin, answer: Option<&crate::claims::PathScope<'_>>| {
        crate::claims::evaluate(topology, twin, &args, answer).map_err(|mut e| {
            e.detail = format!(
                "suite {}, assertion {}: {}",
                suite.name, assertion.name, e.detail
            );
            e
        })
    };
    Ok((
        claim(before, answers.map(|a| a.0))?,
        claim(after, answers.map(|a| a.1))?,
    ))
}

fn unknown_detail(c: &ClaimOut) -> String {
    let d = if c.result == ClaimResult::Unknown {
        first_detail(&c.evidence, ClaimResult::Unknown)
    } else {
        first_detail(&c.validation, ClaimResult::Unknown)
    };
    if !d.is_empty() {
        d
    } else if !c.detail.is_empty() {
        c.detail.clone()
    } else {
        "no evidence row".to_string()
    }
}

/// A confirmed regression takes priority. A failure against an unknown
/// baseline leaves the regression undecided.
pub fn gate(o: &ImpactOut) -> SuiteResult {
    let changes = o
        .confirmed
        .assertions
        .iter()
        .chain(o.uncertain.iter().flat_map(|u| &u.assertions));
    suite::combine(changes.filter_map(|c| {
        // A baseline cannot certify a candidate with a conflicting ACL
        // or an unfinished calculation, even when both sides agree.
        let validation = suite::combine(
            c.validation
                .iter()
                .filter_map(crate::suites::validation_gate),
        );
        if validation == SuiteResult::Fail {
            Some(SuiteResult::Fail)
        } else if c.before == SuiteResult::Pass {
            Some(c.after)
        } else if validation == SuiteResult::Unknown
            || c.after == SuiteResult::Unknown
            || (c.before == SuiteResult::Unknown && c.after == SuiteResult::Fail)
        {
            Some(SuiteResult::Unknown)
        } else {
            None
        }
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rsim_contract::twin::TwinJson;
    use rsim_ingest::control::{Adjacency, Control, Convergence, Session, SessionState};

    use super::*;

    thread_local! {
        pub(super) static VRF_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn same_named_vrfs_stay_with_their_owner_and_take_one_lookup_per_side() {
        use rsim_engine::TwinBuilder;
        use rsim_topologies::{Dev, nxos};

        let build = |changed: bool| {
            let mut builder = TwinBuilder::new();
            for i in 0..64 {
                let device = Dev::new(&format!("router{i:02}"), nxos());
                let routes = [("192.0.2.0/24", RouteKind::Static, &[][..])];
                let mut lookup = device.routes("v00", &routes, 1);
                for j in 1..16 {
                    if changed && (i, j) == (31, 1) {
                        continue;
                    }
                    let name = if changed && (i, j) == (32, 1) {
                        "renamed".to_owned()
                    } else {
                        format!("v{j:02}")
                    };
                    lookup
                        .tables
                        .extend(device.routes(&name, &routes, j + 1).tables);
                }
                builder.add(device.ingress("in", "vrf", 17));
                builder.add(device.vrf(&[("in", "v00")], "route", 18));
                builder.add(lookup);
            }
            let mut model = loaded(Control::default());
            model.twin = builder.build().unwrap();
            model
        };
        let base = build(false);
        VRF_READS.set(0);
        let reference = compare("test", &base, &base, &[], None, false).unwrap();
        assert_eq!(VRF_READS.get(), 2 * 64 * 16);
        VRF_READS.set(0);
        let same = report("test", &base, &base, &[], None).unwrap();
        assert_eq!(same.confirmed.routes_total, 0);
        assert_eq!(VRF_READS.get(), 0);
        assert_eq!(json!(same), json!(reference));
        let new = build(true);
        VRF_READS.set(0);
        let out = report("test", &new, &base, &[], None).unwrap();
        assert_eq!(VRF_READS.get(), 2 * (64 * 16 + 1));
        assert_eq!(out.confirmed.routes_total, 3);
        let changes: Vec<_> = out
            .confirmed
            .routes
            .iter()
            .map(|r| (r.device.as_str(), r.vrf.as_str(), r.change))
            .collect();
        assert_eq!(
            changes,
            [
                ("router31", "v01", RowChange::Removed),
                ("router32", "renamed", RowChange::Added),
                ("router32", "v01", RowChange::Removed),
            ]
        );
        assert_eq!(out.unchanged.vrfs.len(), 30);
    }

    #[test]
    fn shared_owners_still_report_coverage_and_changed_evidence_with_complete_totals() {
        use rsim_core::{SourceSpan, VrfId};
        use rsim_engine::TwinBuilder;
        use rsim_functions::Route;
        use rsim_ingest::coverage::Coverage;
        use rsim_topologies::{Dev, nxos};

        let build = |previous: Option<&Loaded>| {
            let mut builder = previous.map_or_else(TwinBuilder::new, |t| t.held_builder());
            let mut model = loaded(Control::default());
            for name in [
                "unchanged",
                "moved",
                "resolved",
                "introduced",
                "routes",
                "evidence",
                "removed",
            ] {
                if name == "removed" && previous.is_some() {
                    continue;
                }
                let device = Dev::new(name, nxos());
                let mut lookup =
                    device.routes("blue", &[("192.0.2.0/24", RouteKind::Static, &[])], 1);
                let table = lookup.tables.get_mut(&VrfId::new("blue")).unwrap();
                if previous.is_some() && name == "routes" {
                    for i in 1..=4 {
                        let prefix = format!("192.0.2.{i}/32").parse().unwrap();
                        let route = if i < 3 {
                            Route::new(RouteKind::Null, vec![], vec![])
                        } else {
                            Route::unknown(RouteKind::Static, "missing peer", vec![])
                        };
                        table.insert(prefix, route);
                    }
                }
                if previous.is_some() && name == "evidence" {
                    table.insert(
                        "192.0.2.0/24".parse().unwrap(),
                        Route::new(
                            RouteKind::Static,
                            vec![],
                            vec![SourceSpan::line("layer edited", 2)],
                        ),
                    );
                }
                builder.add(device.ingress("in", "vrf", 10));
                builder.add(device.vrf(&[("in", "blue")], "route", 11));
                builder.add(lookup);
                let mut coverage = Coverage::default();
                if match name {
                    "moved" | "unchanged" | "removed" => true,
                    "introduced" => previous.is_some(),
                    "resolved" => previous.is_none(),
                    _ => false,
                } {
                    let line = if name == "moved" && previous.is_some() {
                        7
                    } else {
                        3
                    };
                    coverage.unhandled.insert("policy".into(), (1, 2));
                    coverage.at.push((line, line + 1, "policy".into()));
                }
                model.coverage.insert(name.into(), coverage);
            }
            model.twin = builder.build().unwrap();
            model
        };
        let base = build(None);
        let changed = build(Some(&base));
        for limit in [0, 1, 1000] {
            let reference = compare("test", &changed, &base, &[], Some(limit), false).unwrap();
            VRF_READS.set(0);
            let out = report("test", &changed, &base, &[], Some(limit)).unwrap();
            assert_eq!(json!(out), json!(reference));
            assert_eq!(VRF_READS.get(), 5);
            assert_eq!(out.confirmed.routes_total, 3);
            assert_eq!(out.confirmed.routes.len(), limit.min(3));
            assert_eq!(
                out.uncertain.iter().map(|g| g.routes_total).sum::<usize>(),
                2
            );
            assert_eq!(
                out.uncertain.iter().map(|g| g.routes.len()).sum::<usize>(),
                limit.min(2)
            );
            assert_eq!(
                out.uncertain
                    .iter()
                    .flat_map(|g| &g.unhandled)
                    .map(|h| h.device.as_str())
                    .collect::<Vec<_>>(),
                ["introduced"]
            );
            assert_eq!(out.unchanged.devices, ["unchanged"]);
            assert_eq!(
                out.unchanged
                    .vrfs
                    .iter()
                    .map(|v| v.device.as_str())
                    .collect::<Vec<_>>(),
                ["evidence", "introduced", "moved", "resolved"]
            );
            assert_eq!(
                out.confirmed.resolved_unhandled,
                [UnhandledChange {
                    device: "resolved".into(),
                    path: "policy".into(),
                    stanzas: 1,
                    lines: 2,
                }]
            );
            let mut wire = json!(out);
            wire["confirmed"]
                .as_object_mut()
                .unwrap()
                .remove("resolved_unhandled");
            let old: ImpactOut = serde_json::from_value(wire.clone()).unwrap();
            assert!(old.confirmed.resolved_unhandled.is_empty());
            assert_eq!(json!(old), wire);
        }
    }

    #[test]
    fn selection_difference() {
        let group = NextHopGroup {
            kind: RouteKind::Static,
            next_hops: vec![],
            discard: false,
            withdrawal: None,
            unknown: None,
            selection: None,
        };
        let mut changed = group.clone();
        changed.selection = Some("one path installed".into());
        let a = (group.kind, &group);
        let b = (changed.kind, &changed);
        assert!(same_side(a, a));
        assert!(!same_side(a, b));
        assert!(!same_side(b, a));
        assert_ne!(side(a), side(b));
        let mut budget = group.clone();
        budget.unknown = Some((ReasonCode::RoutingBudget, "routing rounds".into()));
        let mut cycle = group;
        cycle.unknown = Some((ReasonCode::RoutingCycle, "routing rounds".into()));
        assert!(!same_side((budget.kind, &budget), (cycle.kind, &cycle)));
    }

    fn loaded(control: Control) -> Loaded {
        Loaded {
            twin: rsim_topologies::builtin("ecmp").unwrap(),
            identity: TwinJson::builtin("ecmp").unwrap(),
            coverage: BTreeMap::new(),
            bgp: BTreeMap::new(),
            facts: BTreeMap::new(),
            seen: Vec::new(),
            fabric: BTreeMap::new(),
            mtu: BTreeMap::new(),
            guard: BTreeMap::new(),
            unguarded: BTreeMap::new(),
            validation: Default::default(),
            ospf_guard: BTreeMap::new(),
            guests: Vec::new(),
            tables: Default::default(),
            source: None,
            previews: Vec::new(),
            control,
            links: Default::default(),
            channels: Default::default(),
            member_links: Default::default(),
            scenario_base: Default::default(),
        }
    }

    #[test]
    fn impact_runs_each_query_once_per_twin_including_repeated_assertions_across_suites() {
        let mut suites = Vec::new();
        for name in ["first", "second"] {
            let mut assertions = Vec::new();
            for (id, port) in [("web", 443), ("other-web", 443), ("ssh", 22)] {
                let query = json!({"ingress":"r1/eth0","source.ip":"10.1.0.10","source.port":40000,
                    "destination.ip":"10.4.0.10","network.transport":"tcp","destination.port":port});
                assertions.push(suite::Assertion {
                    name: id.into(),
                    claim: "reachable".into(),
                    devices: None,
                    query: query.as_object().cloned(),
                    min: None,
                    expect: None,
                });
            }
            suites.push(SuiteFile {
                rsim_suite: 1,
                name: name.into(),
                assertions,
            });
        }
        let base = loaded(Control::default());
        let target = loaded(Control::default());
        let alias = suites[1].assertions[0].query.as_mut().unwrap();
        alias.remove("network.transport");
        alias.insert("network.iana_number".into(), json!(6));
        alias.insert("reply".into(), json!(true));
        let start = service::PATH_RUNS.get();
        let impact = report("ecmp", &target, &base, &suites, None).unwrap();
        assert_eq!(service::PATH_RUNS.get() - start, 4);
        assert!(impact.forwarding.is_empty());
        let alias = suites[1].assertions[0].query.as_mut().unwrap();
        alias.insert("network.transport".into(), json!("udp"));
        let invalid = report("ecmp", &target, &base, &suites, None).unwrap_err();
        assert!(
            invalid.detail.contains("suite second, assertion web")
                && invalid.detail.contains("different protocols")
        );
        suites[1].assertions[0]
            .query
            .as_mut()
            .unwrap()
            .remove("network.transport");
        suites[1].assertions[1]
            .query
            .as_mut()
            .unwrap()
            .insert("reply".into(), json!(false));
        let start = service::PATH_RUNS.get();
        report("ecmp", &target, &base, &suites, None).unwrap();
        assert_eq!(service::PATH_RUNS.get() - start, 6);
        suites[1].assertions[1]
            .query
            .as_mut()
            .unwrap()
            .insert("destination.port".into(), json!(70000));
        let failure = report("ecmp", &target, &base, &suites, None).unwrap_err();
        assert!(failure.detail.contains("suite second, assertion other-web"));
        suites[0].assertions[0]
            .query
            .as_mut()
            .unwrap()
            .insert("ingress".into(), json!("absent/eth0"));
        let first = report("ecmp", &target, &base, &suites, None).unwrap_err();
        assert!(
            first.detail.contains("suite first, assertion web"),
            "{}",
            first.detail
        );
    }

    #[test]
    fn spanning_tree_ports_and_claims_share_the_reason_for_each_change() {
        let loss = ("b/port/2/stp-link-down", STP_AFTER_LINK_DOWN);
        let addition = ("a/port/1/stp-topology-change", STP_AFTER_TOPOLOGY_CHANGE);
        let grouped = |inputs: &[(&str, &str)]| {
            let mut groups = Groups::default();
            for &(id, text) in inputs {
                let (port, cause) = uncertain_port(id).unwrap();
                groups.of(cause).ports.push(port.into());
                let detail = format!("UnhandledStanza: {text} in VLAN 10");
                let row = groups.text(Some(ReasonCode::UnhandledStanza), &detail);
                assert_eq!(row.cause, "S4");
                assert_eq!(row.reason, text);
                assert_eq!(row.ports, [port]);
            }
            groups.by_cause.into_values().collect::<Vec<_>>()
        };
        let mut expected = grouped(&[loss]);
        expected.extend(grouped(&[addition]));
        assert_eq!(grouped(&[addition, loss]), expected);
        assert_eq!(grouped(&[loss, addition]), expected);
        let json = serde_json::to_value(&expected).unwrap();
        assert_eq!(json[0]["reason"], STP_AFTER_LINK_DOWN);
        assert_eq!(json[1]["reason"], STP_AFTER_TOPOLOGY_CHANGE);
        assert_eq!(json[0]["ports"], json!(["b/port/2"]));
        assert_eq!(json[1]["ports"], json!(["a/port/1"]));
        assert!(uncertain_port("a/port/1/stp").is_none());
    }

    #[test]
    fn the_reason_of_an_unknown_result_gives_its_cause() {
        let of = |code, text: &str| cause_of(code, text).map(|c| c.cause);
        assert_eq!(of(None, "route table guard mismatch"), Some("U15"));
        assert_eq!(
            of(None, "bgp route not computed: no bgp process of the vrf"),
            Some("U16")
        );
        assert_eq!(of(None, "path attributes not collected"), Some("U17"));
        assert_eq!(of(None, "routing not recomputed"), Some("W0"));
        let limit = "convergence not determined: the search ends at the limit";
        assert_eq!(
            of(Some(ReasonCode::RoutingCycle), GUARD_MISMATCH),
            Some("convergence")
        );
        assert_eq!(
            of(Some(ReasonCode::RoutingBudget), limit),
            Some("routing_budget")
        );
        assert_eq!(
            of(Some(ReasonCode::RoutingInternal), "internal error"),
            Some("routing_internal")
        );
        assert_eq!(
            of(
                None,
                "Ethernet1/2: spanning tree state not known after link down in VLAN 10"
            ),
            Some("S4")
        );
        assert_eq!(
            of(Some(ReasonCode::UnhandledStanza), "rsim test-line 1"),
            Some("unhandled-stanza")
        );
        for text in [
            "convergence not determined: the search ends at the limit",
            "multiple stable outcomes",
            "no convergence",
        ] {
            assert_eq!(of(None, text), Some("convergence"), "{text}");
        }
        assert_eq!(
            of(Some(ReasonCode::NoLink), "no link on interface eth0"),
            None
        );
        let expected = [
            (
                "U15",
                "a base whose computed route agrees with the collected route of the prefix",
            ),
            ("U16", "the BGP calculation of the route in the base"),
            (
                "U17",
                "the BGP table of each device at the boundary of the twin",
            ),
            ("W0", "a route calculation of the protocol of the route"),
            ("S4", "a spanning tree calculation"),
            ("S4", "a spanning tree calculation"),
            ("unhandled-stanza", "a handler of the stanza"),
            (
                "routing_budget",
                "a complete calculation of the affected routes within the stated limits",
            ),
            ("routing_internal", "a corrected routing calculation"),
            (
                "convergence",
                "a route calculation that converges to one state",
            ),
            (
                "session",
                "a decided filter result and a known route to the peer",
            ),
        ];
        assert_eq!(CAUSES.len(), expected.len());
        for (c, (id, need)) in CAUSES.iter().zip(expected) {
            assert!(!c.reason.is_empty(), "{id}");
            assert_eq!((c.cause, c.needs), (id, need), "{id}");
        }
    }

    #[test]
    fn a_changed_session_and_a_changed_convergence_go_to_the_bucket_of_their_state() {
        let session = |peer: &str, state, cause: &str| Session {
            device: "r1".into(),
            vrf: "default".into(),
            peer: peer.parse().unwrap(),
            far: Some("r2".into()),
            state,
            cause: cause.into(),
            layer: state != SessionState::Up,
        };
        let adjacency = Adjacency {
            device: "r3".into(),
            vrf: "default".into(),
            process: "1".into(),
            interface: "eth0".into(),
            neighbor: "192.0.2.9".into(),
            state: "FULL".into(),
        };
        let row = |scope: &str, state: &str, detail: &str| Convergence {
            scope: scope.into(),
            state: state.into(),
            detail: detail.into(),
        };
        let against = loaded(Control {
            bgp_coverage: Default::default(),
            sessions: vec![
                session("192.0.2.1", SessionState::Up, ""),
                session("192.0.2.2", SessionState::Up, ""),
                session("192.0.2.3", SessionState::Up, ""),
            ],
            adjacencies: vec![adjacency],
            convergence: vec![
                row("bgp", "converged", ""),
                row("bgp group of 198.51.100.0/24", "converged", "converged"),
            ],
        });
        let limit = "unknown: convergence not determined: the search ends at the limit";
        let t = loaded(Control {
            bgp_coverage: Default::default(),
            sessions: vec![
                session("192.0.2.1", SessionState::Down, "interface down"),
                session(
                    "192.0.2.2",
                    SessionState::Unknown,
                    "session transport not known: no route",
                ),
                session("192.0.2.3", SessionState::Up, ""),
            ],
            adjacencies: Vec::new(),
            convergence: vec![
                row("bgp", "unknown", ""),
                row("bgp group of 198.51.100.0/24", "unknown", limit),
                row("bgp group of 203.0.113.0/24", "converged", "converged"),
            ],
        });
        let o = report("ecmp", &t, &against, &[], None).unwrap();
        assert_eq!(o.confirmed.routes_total, 0);
        let sessions: Vec<(&str, &str, RowChange, Option<&str>)> = o
            .confirmed
            .sessions
            .iter()
            .map(|s| {
                (
                    s.protocol.as_str(),
                    s.peer.as_str(),
                    s.change,
                    s.after.as_ref().map(|a| a.state.as_str()),
                )
            })
            .collect();
        assert_eq!(
            sessions,
            [
                ("bgp", "192.0.2.1", RowChange::Changed, Some("down")),
                ("ospf", "192.0.2.9", RowChange::Removed, None)
            ]
        );
        assert_eq!(
            o.confirmed.sessions[0].after.as_ref().unwrap().cause,
            "interface down"
        );
        let added: Vec<(&str, RowChange)> = o
            .confirmed
            .convergence
            .iter()
            .map(|c| (c.scope.as_str(), c.change))
            .collect();
        assert_eq!(added, [("bgp group of 203.0.113.0/24", RowChange::Added)]);

        let causes: Vec<&str> = o.uncertain.iter().map(|u| u.cause.as_str()).collect();
        assert_eq!(causes, ["convergence", "session"]);
        let c = &o.uncertain[0].convergence;
        assert_eq!(c.len(), 2);
        assert_eq!(
            (
                c[1].before.as_deref(),
                c[1].after.as_deref(),
                c[1].detail.as_str()
            ),
            (Some("converged"), Some("unknown"), limit)
        );
        let s = &o.uncertain[1].sessions;
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].peer, "192.0.2.2");
        assert_eq!(
            s[0].after.as_ref().unwrap().cause,
            "session transport not known: no route"
        );
        // The devices of the changed sessions are not in the unchanged scope.
        assert!(!o.unchanged.devices.iter().any(|d| d == "r1" || d == "r3"));
        assert!(!o.unchanged.devices.is_empty());
        // A report of a twin against itself has no change.
        let same = report("ecmp", &t, &t, &[], None).unwrap();
        assert!(same.confirmed.sessions.is_empty() && same.uncertain.is_empty());
        assert_eq!(same.unchanged.devices.len(), t.devices().len());
        // A limit above the most is refused.
        let e = report("ecmp", &t, &against, &[], Some(ROUTE_LIMIT_MAX + 1)).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidQuery);
    }

    #[test]
    fn the_impact_gate_is_unknown_for_any_assertion_that_is_unknown_on_the_scenario() {
        let change = |before: SuiteResult, after: SuiteResult| AssertionChange {
            suite: "s".into(),
            assertion: "a".into(),
            claim: "reachable".into(),
            expect: ClaimResult::Confirmed,
            claim_before: match before {
                SuiteResult::Pass => ClaimResult::Confirmed,
                SuiteResult::Fail => ClaimResult::Refuted,
                SuiteResult::Unknown => ClaimResult::Unknown,
            },
            claim_after: match after {
                SuiteResult::Pass => ClaimResult::Confirmed,
                SuiteResult::Fail => ClaimResult::Refuted,
                SuiteResult::Unknown => ClaimResult::Unknown,
            },
            before,
            after,
            validation: Vec::new(),
            rows: Vec::new(),
        };
        let empty = || {
            let t = loaded(Control::default());
            report("ecmp", &t, &t, &[], None).unwrap()
        };
        // Unknown on both base and scenario -> gate is Unknown (not Pass).
        let mut o = empty();
        o.uncertain.push(Uncertain {
            cause: "other".into(),
            reason: "gap".into(),
            assertions: vec![change(SuiteResult::Unknown, SuiteResult::Unknown)],
            ..Uncertain::default()
        });
        assert_eq!(gate(&o), SuiteResult::Unknown);

        // Fail on base, Unknown on scenario -> gate is Unknown (not Pass).
        let mut o = empty();
        o.uncertain.push(Uncertain {
            cause: "other".into(),
            reason: "gap".into(),
            assertions: vec![change(SuiteResult::Fail, SuiteResult::Unknown)],
            ..Uncertain::default()
        });
        assert_eq!(gate(&o), SuiteResult::Unknown);

        // Pass -> Fail takes precedence over any Unknown assertion.
        o.confirmed
            .assertions
            .push(change(SuiteResult::Pass, SuiteResult::Fail));
        assert_eq!(gate(&o), SuiteResult::Fail);

        // An existing failure and a recovery introduce no failure.
        let mut o = empty();
        o.confirmed.assertions.extend([
            change(SuiteResult::Fail, SuiteResult::Fail),
            change(SuiteResult::Fail, SuiteResult::Pass),
        ]);
        assert_eq!(gate(&o), SuiteResult::Pass);
        o.confirmed
            .assertions
            .push(change(SuiteResult::Unknown, SuiteResult::Fail));
        assert_eq!(gate(&o), SuiteResult::Unknown);
    }

    #[test]
    fn losing_v3_does_not_remove_the_v2_adjacency() {
        let v2 = Adjacency {
            device: "r1".into(),
            vrf: "default".into(),
            process: "CORE".into(),
            interface: "eth0".into(),
            neighbor: "192.0.2.2".into(),
            state: "FULL".into(),
        };
        let mut v3 = v2.clone();
        v3.process.version = "ospfv3";
        let both = loaded(Control {
            adjacencies: vec![v2.clone(), v3],
            ..Control::default()
        });
        let single = loaded(Control {
            adjacencies: vec![v2],
            ..Control::default()
        });
        let impact = report("ecmp", &single, &both, &[], None).unwrap();
        assert_eq!(impact.confirmed.sessions.len(), 1);
        let loss = &impact.confirmed.sessions[0];
        assert_eq!(loss.ospf_version.as_deref(), Some("ospfv3"));
        assert_eq!(loss.change, RowChange::Removed);
    }
}
