//! The choice of the route table of each VRF of a device: the collected
//! rows of the VRF, or else the routes of the config.
//!
//! A VRF with collected rows forwards on them, and the routing lines of its
//! config are known-irrelevant. A VRF with no collected rows forwards on the
//! connected and static routes of its config. If its config has a dynamic
//! routing protocol, its routing lines are unhandled, and only its
//! connected and local routes give an answer: a learned route that is not
//! known can be more specific than a static route, so the static routes and
//! each other destination are unknown with the code `NotCollected`.

use std::collections::{BTreeMap, BTreeSet};

use std::sync::Arc;

use rsim_core::{FunctionId, NetFunction, Prefix, SourceSpan};
use rsim_functions::{Fib, Route, RouteKind, RouteProtocol};

use crate::collected::ROUTES_NOT_READ;

use crate::coverage::{Reach, State, Table};
use crate::stanza::Stanza;

/// The place of the VRF name in the levels of [`RouteTables::push_vrfs`].
pub const VRF: &str = "<vrf>";

/// The first and the last line of a stanza.
pub fn lines(s: &Stanza) -> (u32, u32) {
    (s.first_line, s.last_line)
}

/// The words of the key of a stanza.
pub fn words(s: &Stanza) -> Vec<&str> {
    s.key.split_whitespace().collect()
}

/// The reason of a route lookup in a VRF with a dynamic routing protocol
/// and no collected route rows, with the code `NotCollected`.
pub const TABLE_NOT_COLLECTED: &str = "vrf route table not collected";

/// The VRFs of one device with collected route rows, and the VRFs whose
/// config has a dynamic routing protocol.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteTables {
    /// The VRFs with at least one collected route row.
    pub rows: BTreeSet<String>,
    /// The VRFs with a dynamic routing protocol in the config, each with
    /// the first and the last line of each stanza that shows it.
    pub dynamic: BTreeMap<String, Vec<(u32, u32)>>,
    /// True if each VRF has collected rows, for the coverage of a config
    /// with no collected state.
    every: bool,
}

impl RouteTables {
    pub fn new(
        rows: impl IntoIterator<Item = String>,
        dynamic: BTreeMap<String, Vec<(u32, u32)>>,
    ) -> Self {
        RouteTables {
            rows: rows.into_iter().collect(),
            dynamic,
            every: false,
        }
    }

    /// The tables of a device with collected route rows in each VRF.
    pub fn every_vrf(dynamic: BTreeMap<String, Vec<(u32, u32)>>) -> Self {
        RouteTables {
            rows: BTreeSet::new(),
            dynamic,
            every: true,
        }
    }

    /// The tables of a device with collected route rows in each VRF if
    /// `collected` is true, and in no VRF if it is false.
    pub fn uniform(collected: bool, dynamic: BTreeMap<String, Vec<(u32, u32)>>) -> Self {
        if collected {
            RouteTables::every_vrf(dynamic)
        } else {
            RouteTables::new([], dynamic)
        }
    }

    /// True if the VRF has collected route rows.
    pub fn collected(&self, vrf: &str) -> bool {
        self.every || self.rows.contains(vrf)
    }

    /// The lines of the dynamic protocols of a VRF with no collected rows,
    /// or `None` if the VRF has rows or no dynamic protocol.
    pub fn not_collected(&self, vrf: &str) -> Option<&[(u32, u32)]> {
        if self.collected(vrf) {
            return None;
        }
        self.dynamic.get(vrf).map(Vec::as_slice)
    }

    /// The state of the routing lines of one VRF.
    pub fn routing(&self, vrf: &str) -> State {
        if self.collected(vrf) {
            State::Irrelevant
        } else {
            State::Unhandled
        }
    }

    /// Adds the entries of a routing stanza of each VRF. One segment of
    /// `levels` holds [`VRF`] in place of the VRF name: the entry with `*`
    /// there is unhandled, and the entry with the name of each VRF with
    /// collected rows is known-irrelevant.
    pub fn push_vrfs(&self, t: &mut Table, levels: &[&str]) {
        let with =
            |name: &str| -> Vec<String> { levels.iter().map(|l| l.replace(VRF, name)).collect() };
        let any = with("*");
        let state = if self.every {
            State::Irrelevant
        } else {
            State::Unhandled
        };
        t.push_levels(
            &any.iter().map(String::as_str).collect::<Vec<_>>(),
            state,
            Reach::Subtree,
        );
        for v in &self.rows {
            let named = with(v);
            t.push_levels(
                &named.iter().map(String::as_str).collect::<Vec<_>>(),
                State::Irrelevant,
                Reach::Subtree,
            );
        }
    }

    /// Adds a handled entry of the stanza alone, with `*` and with the name
    /// of each VRF with collected rows in place of [`VRF`], for a stanza
    /// that a handler reads, such as the VRF stanza of a routing process.
    /// Its children keep the state of the entries of [`Self::push_vrfs`].
    /// For the same levels, call it before [`Self::push_vrfs`]: of 2
    /// entries of the same rank, the first decides.
    pub fn push_handled_vrfs(&self, t: &mut Table, levels: &[&str]) {
        let names = std::iter::once("*").chain(self.rows.iter().map(String::as_str));
        for name in names {
            let named: Vec<String> = levels.iter().map(|l| l.replace(VRF, name)).collect();
            t.push_levels(
                &named.iter().map(String::as_str).collect::<Vec<_>>(),
                State::Handled,
                Reach::Node,
            );
        }
    }

    /// The state of the routing lines that belong to no one VRF, for
    /// example a route map, a prefix list or a routing line of an
    /// interface: known-irrelevant only if the device has collected rows
    /// and each VRF with a dynamic protocol has them.
    pub fn shared(&self) -> State {
        if self.every
            || (!self.rows.is_empty() && self.dynamic.keys().all(|v| self.rows.contains(v)))
        {
            State::Irrelevant
        } else {
            State::Unhandled
        }
    }
}

/// The FIB of a VRF with an unread route row: `0.0.0.0/0` and `::/0` are
/// unknown with the reason [`ROUTES_NOT_READ`] and the spans `spans` of the
/// unread rows.
pub fn unread_fib(spans: &[SourceSpan]) -> Fib {
    let mut t = Fib::new();
    for all in ["0.0.0.0/0", "::/0"] {
        let p: Prefix = all.parse().expect("a valid prefix");
        t.insert(
            p,
            Route::unknown(RouteKind::Static, ROUTES_NOT_READ, spans.to_vec()),
        );
    }
    t
}

/// True if a function of `functions` has a function of `ids` as a
/// successor.
pub(crate) fn has_predecessor(functions: &[Arc<dyn NetFunction>], ids: &[FunctionId]) -> bool {
    functions
        .iter()
        .any(|f| f.successors().iter().any(|s| ids.contains(s)))
}

/// The functions of `functions` that `start` reaches, with no `start`.
pub(crate) fn reached_from(
    functions: &[Arc<dyn NetFunction>],
    start: &FunctionId,
) -> BTreeSet<FunctionId> {
    let by_id: BTreeMap<&FunctionId, &Arc<dyn NetFunction>> =
        functions.iter().map(|f| (f.id(), f)).collect();
    let mut out = BTreeSet::new();
    let mut todo = vec![start.clone()];
    while let Some(id) = todo.pop() {
        for s in by_id.get(&id).map(|f| f.successors()).unwrap_or_default() {
            if s != *start && out.insert(s.clone()) {
                todo.push(s);
            }
        }
    }
    out
}

/// Removes each function of `functions` that `removable` takes and that no
/// other function has as a successor, until no such function is left.
pub(crate) fn prune_unreached(
    functions: &mut Vec<Arc<dyn NetFunction>>,
    removable: impl Fn(&FunctionId) -> bool,
) {
    loop {
        let reached: BTreeSet<FunctionId> = functions.iter().flat_map(|f| f.successors()).collect();
        let before = functions.len();
        functions.retain(|f| !removable(f.id()) || reached.contains(f.id()));
        if functions.len() == before {
            return;
        }
    }
}

/// Removes the function `start` of `functions` and each function that only
/// `start` reaches.
pub(crate) fn remove_with_successors(
    functions: &mut Vec<Arc<dyn NetFunction>>,
    start: &FunctionId,
) {
    let after = reached_from(functions, start);
    functions.retain(|f| f.id() != start);
    prune_unreached(functions, |id| after.contains(id));
}

/// The kind of a collected route that is not connected, local or a discard
/// route, from the protocol word of the vendor: a learned route for a word
/// of `learned`, a static route for a word of `statics`, and a learned
/// route of another protocol for each other word.
pub fn route_kind(word: &str, learned: &[(&str, RouteProtocol)], statics: &[&str]) -> RouteKind {
    if let Some((_, p)) = learned.iter().find(|(w, _)| *w == word) {
        return RouteKind::Learned(*p);
    }
    if statics.contains(&word) {
        return RouteKind::Static;
    }
    RouteKind::Learned(RouteProtocol::Other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_of_the_routing_lines_follows_the_rows_of_each_vrf() {
        let t = RouteTables::new(
            ["default".to_string()],
            BTreeMap::from([
                ("default".to_string(), vec![(1, 2)]),
                ("BLUE".to_string(), vec![(3, 4)]),
            ]),
        );
        assert_eq!(t.routing("default"), State::Irrelevant);
        assert_eq!(t.routing("BLUE"), State::Unhandled);
        assert_eq!(t.shared(), State::Unhandled);
        assert_eq!(t.not_collected("default"), None);
        assert_eq!(t.not_collected("BLUE"), Some(&[(3, 4)][..]));
        assert_eq!(t.not_collected("GREEN"), None);
        let all = RouteTables::new(
            ["default".to_string(), "BLUE".to_string()],
            t.dynamic.clone(),
        );
        assert_eq!(all.shared(), State::Irrelevant);
        assert_eq!(RouteTables::default().shared(), State::Unhandled);
    }

    #[test]
    fn a_word_that_is_not_listed_is_a_learned_route_of_another_protocol() {
        let learned = [("bgp", RouteProtocol::Bgp)];
        assert_eq!(
            route_kind("bgp", &learned, &["static"]),
            RouteKind::Learned(RouteProtocol::Bgp)
        );
        assert_eq!(
            route_kind("static", &learned, &["static"]),
            RouteKind::Static
        );
        assert_eq!(
            route_kind("babel", &learned, &["static"]),
            RouteKind::Learned(RouteProtocol::Other)
        );
    }
}
