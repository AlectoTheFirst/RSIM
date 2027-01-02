//! The guards of the twin. The RIB guard compares the computed route table
//! of a device and VRF with its collected route table. The OSPF database
//! guard in [`ospf`] compares the link-state database that the twin builds
//! for a router with its collected database.

pub mod ospf;

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::{Prefix, RibGuardFlag, SourceSpan};
use rsim_functions::{Fib, Route, RouteKind, RouteNextHop, fib::RouteRef};

/// The class of a collected route in the guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Class {
    Compared,
    NotComputed(String),
    /// A route that the calculation takes from the collected table.
    Seeded,
}

/// The administrative distance or the metric of the routes of one prefix
/// on one side of the guard.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Value {
    /// The side does not know the value.
    #[default]
    NotKnown,
    /// Each route of the prefix has this value.
    One(u64),
    /// The values of the routes of the prefix. The routes have more than 1
    /// value, or some routes have no value (`None`).
    Mixed(BTreeSet<Option<u64>>),
}

impl Value {
    /// The value of the routes of a prefix from the value of each route:
    /// `NotKnown` with no route or with no value on each route, `One` with
    /// 1 value on each route, else `Mixed`.
    pub fn of(values: impl IntoIterator<Item = Option<u64>>) -> Value {
        let set: BTreeSet<Option<u64>> = values.into_iter().collect();
        let mut it = set.iter();
        match (it.next(), it.next()) {
            (None, _) | (Some(None), None) => Value::NotKnown,
            (Some(Some(v)), None) => Value::One(*v),
            (Some(_), Some(_)) => Value::Mixed(set),
        }
    }

    /// True if both sides know the value and the values are not the same.
    pub fn differs(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::NotKnown, _) | (_, Value::NotKnown) => false,
            (a, b) => a != b,
        }
    }
}

/// The administrative distance and the metric of the routes of one prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attrs {
    pub distance: Value,
    pub metric: Value,
}

/// The attributes of the routes of the computed and the collected table,
/// by prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sides {
    pub computed: BTreeMap<Prefix, Attrs>,
    pub collected: BTreeMap<Prefix, Attrs>,
}

/// A collected route of one prefix with the protocol word of the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectedRoute {
    pub protocol: String,
    pub class: Class,
    /// The administrative distance of the selected rows of the prefix when
    /// each row has the same distance, else `None`.
    pub distance: Option<u8>,
}

/// The category of one route of the guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Match,
    Differ,
    OnlyComputed,
    OnlyCollected,
    NotComputed,
    Seeded,
}

impl Category {
    /// The name in the tables, for example `only_computed`.
    pub fn name(self) -> &'static str {
        match self {
            Category::Match => "match",
            Category::Differ => "differ",
            Category::OnlyComputed => "only_computed",
            Category::OnlyCollected => "only_collected",
            Category::NotComputed => "not_computed",
            Category::Seeded => "seeded",
        }
    }
}

/// One side of a route of the guard. A next hop is `gateway@interface`, or
/// `interface` with no gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub kind: String,
    pub next_hops: Vec<String>,
    pub unknown: Option<String>,
}

impl View {
    /// The view of a route. A route with no next hop that is not a local or
    /// a discard route is unknown, with its reason.
    pub fn of(r: &Route) -> View {
        let mut view = Self::from_parts(
            r.kind,
            r.next_hops(),
            r.has_discard(),
            if r.may_withdraw() {
                r.selection()
            } else {
                r.unknown_reason()
            },
        );
        if let Some(w) = r.withdrawal() {
            view.next_hops.push(w.description());
        }
        view
    }

    fn borrowed(r: RouteRef<'_>) -> View {
        let mut view = Self::from_parts(
            r.kind,
            &r.group.next_hops,
            r.group.discard,
            if r.group.withdrawal.is_some() {
                r.group.selection.as_deref()
            } else {
                r.group.unknown.as_ref().map(|(_, reason)| reason.as_str())
            },
        );
        if let Some(w) = &r.group.withdrawal {
            view.next_hops.push(w.description());
        }
        view
    }

    fn from_parts(
        kind: RouteKind,
        hops: &[RouteNextHop],
        discard: bool,
        unknown: Option<&str>,
    ) -> View {
        let unknown = unknown.or_else(|| {
            (hops.is_empty() && !matches!(kind, RouteKind::Local | RouteKind::Null))
                .then_some("a route with no next hop")
        });
        View {
            kind: kind.name().to_string(),
            next_hops: hops
                .iter()
                .map(|h| match h.gateway {
                    Some(g) => format!("{g}@{}", h.interface),
                    None => h.interface.to_string(),
                })
                .chain(discard.then(|| "discard".to_string()))
                .collect(),
            unknown: unknown.map(str::to_string),
        }
    }
}

/// One route of the guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub vrf: String,
    pub prefix: Prefix,
    pub category: Category,
    /// The protocol word of the collected route, else the kind of the
    /// computed route.
    pub protocol: String,
    pub computed: Option<View>,
    pub collected: Option<View>,
    /// The fields that differ: `kind`, `next_hops`, `distance` or `metric`.
    pub fields: Vec<&'static str>,
    pub reason: String,
    pub spans: Vec<SourceSpan>,
}

/// True for a prefix in the loopback ranges or the IPv6 link-local range,
/// and for the IPv4 link-local prefix 169.254.0.0/16 itself. Their routes
/// do not forward to another device.
fn host_scope(p: &Prefix) -> bool {
    let inside = |range: &str| {
        let r: Prefix = range.parse().expect("a valid prefix");
        p.len() >= r.len() && r.contains(p.addr())
    };
    let link_local_v4: Prefix = "169.254.0.0/16".parse().expect("a valid prefix");
    *p == link_local_v4
        || ["127.0.0.0/8", "::1/128", "fe80::/10"]
            .into_iter()
            .any(inside)
}

/// The rows of one device and VRF in prefix order. `collected` is the
/// route table of the collected rows, and `routes` holds the collected
/// route of each prefix of the rows. A prefix of `collected` that `routes`
/// does not hold, for example a local route of the config, is left out, and
/// so is a prefix of `host_scope`. If no prefix of `routes` has a
/// local route in `collected`, the computed local routes are left out. A
/// computed route with no next hop that is not a local or a discard route
/// is not computed, with its reason.
pub fn compare(
    vrf: &str,
    computed: &Fib,
    collected: &Fib,
    routes: &BTreeMap<Prefix, CollectedRoute>,
) -> Vec<Row> {
    compare_with(vrf, computed, collected, routes, &Sides::default())
}

/// The rows of [`compare`], where a compared route also differs in the
/// distance or the metric of `sides` when both sides know the value and
/// the values are not the same. A mixed value differs from 1 value.
pub fn compare_with(
    vrf: &str,
    computed: &Fib,
    collected: &Fib,
    routes: &BTreeMap<Prefix, CollectedRoute>,
    sides: &Sides,
) -> Vec<Row> {
    // A collected local route in one family says nothing about the other.
    let mut local = [false; 2];
    for p in routes.keys() {
        let listed = &mut local[usize::from(p.is_ipv4())];
        if !*listed
            && collected
                .get_ref(p)
                .is_some_and(|r| r.kind == RouteKind::Local)
        {
            *listed = true;
        }
    }
    let mut built = computed.ordered().peekable();
    let mut observed = routes.iter().peekable();
    let mut rows = Vec::new();
    loop {
        let prefix = match (built.peek(), observed.peek()) {
            (None, None) => break,
            (Some(r), None) => r.prefix,
            (None, Some((p, _))) => **p,
            (Some(r), Some((p, _))) => r.prefix.min(**p),
        };
        let mine = built.next_if(|r| r.prefix == prefix);
        let listed = observed.next_if(|(p, _)| **p == prefix);
        if host_scope(&prefix)
            || (listed.is_none()
                && !local[usize::from(prefix.is_ipv4())]
                && mine.is_some_and(|r| r.kind == RouteKind::Local))
        {
            continue;
        }
        let theirs = listed.and_then(|(_, c)| collected.get_ref(&prefix).map(|r| (c, r)));
        let protocol = match (mine, theirs) {
            (_, Some((c, _))) => c.protocol.clone(),
            (Some(m), None) => m.kind.name().to_string(),
            (None, None) => continue,
        };
        let mut row = Row {
            vrf: vrf.to_string(),
            prefix,
            category: Category::Match,
            protocol,
            computed: mine.map(View::borrowed),
            collected: theirs.map(|(_, r)| View::borrowed(r)),
            fields: Vec::new(),
            reason: String::new(),
            spans: theirs
                .iter()
                .flat_map(|(_, r)| r.spans())
                .chain(mine.iter().flat_map(RouteRef::spans))
                .collect(),
        };
        row.category = classify(&mut row, theirs.map(|(c, _)| &c.class), sides);
        rows.push(row);
    }
    rows
}

fn classify(row: &mut Row, class: Option<&Class>, sides: &Sides) -> Category {
    match class {
        Some(Class::NotComputed(why)) => {
            row.reason.clone_from(why);
            return Category::NotComputed;
        }
        Some(Class::Seeded) => return Category::Seeded,
        _ => {}
    }
    for (which, view) in [("collected", &row.collected), ("computed", &row.computed)] {
        if let Some(why) = view.as_ref().and_then(|v| v.unknown.as_ref()) {
            row.reason = format!("{which} route unknown: {why}");
            return Category::NotComputed;
        }
    }
    let Some(mine) = &row.computed else {
        return Category::OnlyCollected;
    };
    let Some(theirs) = &row.collected else {
        return Category::OnlyComputed;
    };
    if mine.kind != theirs.kind {
        row.fields.push("kind");
    }
    if mine.next_hops != theirs.next_hops {
        row.fields.push("next_hops");
    }
    let none = Attrs::default();
    let a = sides.computed.get(&row.prefix).unwrap_or(&none);
    let b = sides.collected.get(&row.prefix).unwrap_or(&none);
    if a.distance.differs(&b.distance) {
        row.fields.push("distance");
    }
    if a.metric.differs(&b.metric) {
        row.fields.push("metric");
    }
    if row.fields.is_empty() {
        Category::Match
    } else {
        Category::Differ
    }
}

/// Sets the guard result of each collected route of `rows` in the route
/// table that forwards: `MatchesCollected` for a match, and
/// `DiffersFromCollected` for a difference or a route that only the
/// collected table holds. Compare a computed-only route at lookup
/// time so siblings using the same collected default keep their flag.
pub fn mark(fib: &mut Fib, rows: &[Row]) {
    for r in rows {
        let flag = match r.category {
            Category::Match => RibGuardFlag::MatchesCollected,
            Category::Differ | Category::OnlyCollected => RibGuardFlag::DiffersFromCollected,
            _ => continue,
        };
        fib.set_guard(&r.prefix, flag);
    }
    fib.set_computed_only(
        rows.iter()
            .filter(|r| r.category == Category::OnlyComputed)
            .map(|r| r.prefix),
    );
}

/// The number of rows of each category.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub matched: usize,
    pub differ: usize,
    pub only_computed: usize,
    pub only_collected: usize,
    pub not_computed: usize,
    pub seeded: usize,
}

impl Counts {
    pub fn of<'a>(rows: impl IntoIterator<Item = &'a Row>) -> Counts {
        let mut c = Counts::default();
        for r in rows {
            match r.category {
                Category::Match => c.matched += 1,
                Category::Differ => c.differ += 1,
                Category::OnlyComputed => c.only_computed += 1,
                Category::OnlyCollected => c.only_collected += 1,
                Category::NotComputed => c.not_computed += 1,
                Category::Seeded => c.seeded += 1,
            }
        }
        c
    }

    /// The number of rows of the match rate. These are the matches, the
    /// differences and the routes of only one table. The rows that are not
    /// computed and the seeded rows are outside the rate.
    pub fn compared(&self) -> usize {
        self.matched + self.differ + self.only_computed + self.only_collected
    }

    /// The match rate in percent with 1 decimal, or `None` with no compared
    /// row.
    pub fn rate(&self) -> Option<f64> {
        let n = self.compared();
        (n > 0).then(|| (self.matched as f64 * 1000.0 / n as f64).round() / 10.0)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
