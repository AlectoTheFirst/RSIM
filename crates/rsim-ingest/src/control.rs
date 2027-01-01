//! The control-plane summary of a twin: the BGP sessions, the OSPF
//! adjacencies and the convergence of the route calculation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::bgp_build::{BgpBuild, SessionChange};
use crate::links::{BgpFar, BgpPeer, BgpPeerFact, PeerSource};

/// The state of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SessionState {
    Up,
    Down,
    Unknown,
}

impl SessionState {
    pub fn name(self) -> &'static str {
        match self {
            SessionState::Up => "up",
            SessionState::Down => "down",
            SessionState::Unknown => "unknown",
        }
    }
}

/// A configured BGP neighbour of a device with a peer address.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Session {
    pub device: String,
    pub vrf: String,
    pub peer: IpAddr,
    /// The device of the peer, `None` for a peer outside the twin.
    pub far: Option<String>,
    pub state: SessionState,
    /// The reason of a collected state other than up, or the reason of the
    /// state that a layer gives.
    pub cause: String,
    /// True if a layer of the scenario gives the state.
    pub layer: bool,
}

/// OSPF process names are local to a protocol version.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OspfProcess {
    pub version: &'static str,
    pub name: String,
}

impl From<&str> for OspfProcess {
    fn from(name: &str) -> Self {
        Self {
            version: "ospfv2",
            name: name.into(),
        }
    }
}

/// A neighbour of a computed OSPF database.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Adjacency {
    pub device: String,
    pub vrf: String,
    pub process: OspfProcess,
    pub interface: String,
    /// The router ID of the neighbour.
    pub neighbor: String,
    /// The state word, such as `FULL`.
    pub state: String,
}

/// The convergence of a part of the route calculation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Convergence {
    /// `bgp` for the worst result of the BGP calculation, or `bgp group of
    /// <prefix>` with the first prefix of a group.
    pub scope: String,
    /// `converged`, `multiple stable outcomes`, `no convergence` or
    /// `unknown`.
    pub state: String,
    pub detail: String,
}

/// The control-plane summary of a twin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Control {
    /// Observed route commands retained when an estate becomes a loaded model.
    pub bgp_coverage: BTreeMap<String, crate::bgp_routes::Coverage>,
    /// The sessions, in the order of device, VRF and peer.
    pub sessions: Vec<Session>,
    /// The adjacencies, in order.
    pub adjacencies: Vec<Adjacency>,
    pub convergence: Vec<Convergence>,
}

/// The collected state of the session of a fact, with the reason of a
/// state other than up.
fn collected(f: &BgpPeerFact) -> (SessionState, String) {
    if f.shutdown == Some(true) {
        return (SessionState::Down, "shutdown".to_string());
    }
    if f.sessions.is_empty() {
        return (
            SessionState::Unknown,
            "session state not collected".to_string(),
        );
    }
    if let Some(family) = f.missing_session_family() {
        return (
            SessionState::Unknown,
            format!("session state not collected for {family}"),
        );
    }
    if f.session_consensus().is_none() {
        let states: BTreeSet<_> = f
            .sessions
            .iter()
            .map(|r| format!("{} {}", r.family.as_deref().unwrap_or("transport"), r.state))
            .collect();
        return (
            SessionState::Unknown,
            states.into_iter().collect::<Vec<_>>().join(", "),
        );
    }
    if f.sessions.iter().all(|r| r.established) {
        return (SessionState::Up, String::new());
    }
    let words: BTreeSet<&str> = f.sessions.iter().map(|r| r.state.as_str()).collect();
    let words: Vec<&str> = words.into_iter().collect();
    (SessionState::Down, format!("state {}", words.join(", ")))
}

/// The sessions of the configured neighbours with a peer address. `changed`
/// holds the states that the layers of a scenario give, and `off` the
/// devices that a layer takes down.
pub fn sessions(
    facts: &BTreeMap<String, Vec<BgpPeerFact>>,
    changed: &[SessionChange],
    off: &BTreeSet<String>,
) -> Vec<Session> {
    let by_end: BTreeMap<(&str, &str, IpAddr), &SessionChange> = changed
        .iter()
        .map(|c| {
            (
                (c.end.device.as_str(), c.end.vrf.as_str(), c.end.neighbor),
                c,
            )
        })
        .collect();
    let mut out = Vec::new();
    for f in facts.values().flatten() {
        let (PeerSource::Configured | PeerSource::Dynamic(_), BgpPeer::Address(peer)) =
            (&f.source, &f.peer)
        else {
            continue;
        };
        let far = match &f.far {
            Some(BgpFar::Device { device, .. }) => Some(device.clone()),
            _ => None,
        };
        let (mut state, mut cause) = collected(f);
        let mut layer = false;
        let down = [Some(&f.device), far.as_ref()]
            .into_iter()
            .flatten()
            .find(|d| off.contains(*d));
        if let Some(d) = down {
            (state, cause, layer) = (SessionState::Down, format!("device-down {d}"), true);
        } else if let Some(c) = by_end.get(&(f.device.as_str(), f.vrf.as_str(), *peer)) {
            (state, cause, layer) = (c.state, c.cause.clone(), true);
        }
        out.push(Session {
            device: f.device.clone(),
            vrf: f.vrf.clone(),
            peer: *peer,
            far,
            state,
            cause,
            layer,
        });
    }
    out.sort();
    out.dedup();
    out
}

/// The neighbours of the computed OSPF databases of a device.
pub fn adjacencies(device: &str, databases: &[rsim_routing::ospf::Database]) -> Vec<Adjacency> {
    let mut out = Vec::new();
    for db in databases {
        for n in &db.neighbors {
            out.push(Adjacency {
                device: device.to_string(),
                vrf: db.vrf.clone(),
                process: OspfProcess {
                    version: db.version.name(),
                    name: db.process.clone(),
                },
                interface: n.interface.clone().unwrap_or_default(),
                neighbor: n.router_id.to_string(),
                state: n.state.clone().unwrap_or_default(),
            });
        }
    }
    out
}

/// The name of a convergence result.
pub fn kind_name(k: rsim_routing::bgp::ConvergenceKind) -> &'static str {
    use rsim_routing::bgp::ConvergenceKind as K;
    match k {
        K::Converged => "converged",
        K::MultipleStableOutcomes => "multiple stable outcomes",
        K::NoConvergence => "no convergence",
        K::Unknown => "unknown",
    }
}

/// The convergence of a BGP calculation: its worst result, then each group
/// with a result other than convergence with no note.
pub fn convergence(build: &BgpBuild) -> Vec<Convergence> {
    let r = match build.result.as_deref() {
        Some(Ok(r)) => r,
        Some(Err(e)) => {
            return vec![Convergence {
                scope: "bgp".into(),
                state: "unknown".into(),
                detail: format!("bgp calculation not run: {e}"),
            }];
        }
        None => return Vec::new(),
    };
    let mut out = vec![Convergence {
        scope: "bgp".into(),
        state: kind_name(r.worst).into(),
        detail: String::new(),
    }];
    let mut groups = Vec::new();
    for g in &r.groups {
        if matches!(
            g.convergence,
            rsim_routing::bgp::Convergence::Converged { note: None }
        ) {
            continue;
        }
        let Some(first) = g.keys.iter().map(|k| k.prefix.to_string()).min() else {
            continue;
        };
        groups.push(Convergence {
            scope: format!("bgp group of {first}"),
            state: kind_name(g.convergence.kind()).into(),
            detail: crate::bgp_build::describe(g),
        });
    }
    groups.sort();
    out.extend(groups);
    out
}
