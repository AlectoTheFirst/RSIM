//! The layout of the topology view: a rank for each node from the links,
//! the ranks in rows of cards, and the place of each card in cells. The
//! layout is deterministic. No drawing code.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::view::width;

/// The height of a card in rows.
pub const CARD_H: i32 = 3;

/// The rows between 2 rows of cards.
pub const ROW_GAP: i32 = 3;

/// The columns between 2 cards of a row.
pub const CARD_GAP: i32 = 3;

/// The largest number of cards of one row. A longer rank wraps.
pub const ROW_CARDS: usize = 12;

/// The kind of a link, in the order of the drawing: a later kind is drawn
/// over an earlier one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkKind {
    /// A link of the twin.
    Plain,
    /// A link of a path of a query.
    Path,
    /// A link that is down in a link-down layer.
    Down,
}

impl LinkKind {
    /// The kind of 2 links between the same 2 nodes: `Path`, then `Down`,
    /// then `Plain`.
    fn merge(self, other: LinkKind) -> LinkKind {
        let weight = |k: LinkKind| match k {
            LinkKind::Path => 2,
            LinkKind::Down => 1,
            LinkKind::Plain => 0,
        };
        if weight(other) > weight(self) {
            other
        } else {
            self
        }
    }
}

/// A node of the topology.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIn {
    pub id: String,
    pub label: String,
    /// The device of the node.
    pub device: Option<String>,
}

/// A card of the layout, in cells from the top left corner of the layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub id: String,
    pub label: String,
    pub device: Option<String>,
    pub rank: usize,
    pub x: i32,
    pub y: i32,
    pub w: i32,
}

impl Card {
    /// The cell at the centre of the card.
    pub fn centre(&self) -> (i32, i32) {
        (self.x + self.w / 2, self.y + CARD_H / 2)
    }

    /// True if the cell `(x, y)` of the layout is on the card.
    pub fn contains(&self, x: i32, y: i32) -> bool {
        (self.x..self.x + self.w).contains(&x) && (self.y..self.y + CARD_H).contains(&y)
    }
}

/// A link between 2 cards, by their index in `Layout::cards`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub a: usize,
    pub b: usize,
    pub kind: LinkKind,
}

/// The cards in the order of the rows, each row from the left, and the
/// links between them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub cards: Vec<Card>,
    pub links: Vec<Link>,
    pub width: i32,
    pub height: i32,
}

/// The layout of the nodes and the links. The rank of a node is its
/// distance in links from the roots of its connected component: the nodes
/// of `roots` in the component, else the nodes of the component with the
/// most links. The nodes of a rank are in the order of their ids, and a
/// rank of more than `ROW_CARDS` nodes takes more rows. A node that a
/// second node has the same id as is dropped, and a link to an id with no
/// node is dropped. A node whose device is in `hosts` and that has a link
/// to a device that is not in `hosts` has the rank below the lowest such
/// device, and a component with no root that only such a node leads to is
/// below it. A row of such nodes has each node under the mean place of its
/// neighbours in the rows above.
pub fn layout(
    nodes: &[NodeIn],
    links: &[(String, String, LinkKind)],
    roots: &[String],
    hosts: &BTreeSet<String>,
) -> Layout {
    let mut by_id: BTreeMap<&str, &NodeIn> = BTreeMap::new();
    for n in nodes {
        by_id.entry(n.id.as_str()).or_insert(n);
    }
    let ids: Vec<&str> = by_id.keys().copied().collect();
    let index: BTreeMap<&str, usize> = ids.iter().enumerate().map(|(i, s)| (*s, i)).collect();
    let mut pairs: BTreeMap<(usize, usize), LinkKind> = BTreeMap::new();
    for (a, b, kind) in links {
        let (Some(&x), Some(&y)) = (index.get(a.as_str()), index.get(b.as_str())) else {
            continue;
        };
        if x == y {
            continue;
        }
        let key = (x.min(y), x.max(y));
        let k = pairs.get(&key).map_or(*kind, |old| old.merge(*kind));
        pairs.insert(key, k);
    }
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); ids.len()];
    for &(a, b) in pairs.keys() {
        adj[a].insert(b);
        adj[b].insert(a);
    }
    let is_host = |n: usize| {
        by_id[ids[n]]
            .device
            .as_ref()
            .is_some_and(|d| hosts.contains(d))
    };
    // The devices that are not hosts above each host with a link to one.
    let mut below: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (n, near) in adj.iter().enumerate() {
        if is_host(n) {
            let up: Vec<usize> = near
                .iter()
                .copied()
                .filter(|&m| by_id[ids[m]].device.is_some() && !is_host(m))
                .collect();
            if !up.is_empty() {
                below.insert(n, up);
            }
        }
    }
    let above: BTreeSet<usize> = below.values().flatten().copied().collect();
    let full = adj.clone();
    for &h in below.keys() {
        for m in std::mem::take(&mut adj[h]) {
            adj[m].remove(&h);
        }
    }
    let root_set: BTreeSet<&str> = roots.iter().map(String::as_str).collect();
    let mut rank: Vec<Option<usize>> = vec![None; ids.len()];
    // The nodes of a component that only a host leads to.
    let mut lower: BTreeSet<usize> = BTreeSet::new();
    for start in 0..ids.len() {
        if below.contains_key(&start)
            || lower.contains(&start)
            || rank.get(start).is_some_and(Option::is_some)
        {
            continue;
        }
        // The nodes of the component of `start`, in the order of their ids.
        let mut seen = BTreeSet::from([start]);
        let mut queue = VecDeque::from([start]);
        while let Some(n) = queue.pop_front() {
            for &m in &adj[n] {
                if seen.insert(m) {
                    queue.push_back(m);
                }
            }
        }
        let mut sources: Vec<usize> = seen
            .iter()
            .copied()
            .filter(|&n| root_set.contains(ids[n]))
            .collect();
        let hangs = seen
            .iter()
            .any(|&n| full[n].iter().any(|m| below.contains_key(m)));
        if sources.is_empty() && hangs && !seen.iter().any(|n| above.contains(n)) {
            lower.extend(seen);
            continue;
        }
        if sources.is_empty() {
            let most = seen.iter().map(|&n| adj[n].len()).max().unwrap_or(0);
            sources = seen
                .iter()
                .copied()
                .filter(|&n| adj[n].len() == most)
                .collect();
        }
        let mut queue: VecDeque<usize> = VecDeque::new();
        for &s in &sources {
            rank[s] = Some(0);
            queue.push_back(s);
        }
        while let Some(n) = queue.pop_front() {
            let next = rank[n].unwrap_or(0) + 1;
            for &m in &adj[n] {
                if rank[m].is_none() {
                    rank[m] = Some(next);
                    queue.push_back(m);
                }
            }
        }
    }
    let mut hosts_down: Vec<(usize, usize)> = below
        .iter()
        .map(|(&h, up)| {
            (
                up.iter().map(|&m| rank[m].unwrap_or(0)).max().unwrap_or(0) + 1,
                h,
            )
        })
        .collect();
    hosts_down.sort_unstable();
    let mut queue: VecDeque<usize> = VecDeque::new();
    for &(r, h) in &hosts_down {
        rank[h] = Some(r);
        queue.push_back(h);
    }
    // The nodes that only a host leads to, below the host.
    while let Some(n) = queue.pop_front() {
        let next = rank[n].unwrap_or(0) + 1;
        for &m in &full[n] {
            if lower.contains(&m) && rank[m].is_none() {
                rank[m] = Some(next);
                queue.push_back(m);
            }
        }
    }
    let mut ranks: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (n, r) in rank.iter().enumerate() {
        ranks.entry(r.unwrap_or(0)).or_default().push(n);
    }
    let w_of = |n: usize| width(&by_id[ids[n]].label) as i32 + 4;
    let pitch = (0..ids.len()).map(w_of).max().unwrap_or(0) + CARD_GAP;
    let rows: Vec<(usize, &[usize])> = ranks
        .iter()
        .flat_map(|(r, list)| list.chunks(ROW_CARDS).map(move |c| (*r, c)))
        .collect();
    let row_w = |n: usize| n as i32 * pitch - CARD_GAP;
    let wide = rows.iter().map(|(_, c)| row_w(c.len())).max().unwrap_or(0);
    let mut cards: Vec<Card> = Vec::with_capacity(ids.len());
    let mut place: Vec<usize> = vec![0; ids.len()];
    // The left edge of the slot of each placed node.
    let mut slot: Vec<Option<i32>> = vec![None; ids.len()];
    for (k, (r, row)) in rows.iter().enumerate() {
        let left = (wide - row_w(row.len())) / 2;
        let mut xs: Vec<i32> = (0..row.len()).map(|j| left + j as i32 * pitch).collect();
        // A row of hosts and of the nodes below them: each slot under the
        // mean slot of the placed neighbours, one pitch right of the slot
        // before it, and inside the width of the layout.
        if row
            .iter()
            .all(|n| below.contains_key(n) || lower.contains(n))
        {
            let mut want: Vec<(i32, usize)> = row
                .iter()
                .enumerate()
                .map(|(j, &n)| {
                    let up: Vec<i32> = full[n].iter().filter_map(|&m| slot[m]).collect();
                    let x = if up.is_empty() {
                        xs[j]
                    } else {
                        up.iter().sum::<i32>() / up.len() as i32
                    };
                    (x, j)
                })
                .collect();
            want.sort_unstable();
            for i in 1..want.len() {
                want[i].0 = want[i].0.max(want[i - 1].0 + pitch);
            }
            let mut max = wide - row_w(1);
            for w in want.iter_mut().rev() {
                w.0 = w.0.min(max).max(0);
                max = w.0 - pitch;
            }
            for (x, j) in want {
                xs[j] = x;
            }
        }
        for (j, &n) in row.iter().enumerate() {
            let node = by_id[ids[n]];
            let w = w_of(n);
            place[n] = cards.len();
            slot[n] = Some(xs[j]);
            cards.push(Card {
                id: node.id.clone(),
                label: node.label.clone(),
                device: node.device.clone(),
                rank: *r,
                x: xs[j] + (pitch - CARD_GAP - w) / 2,
                y: k as i32 * (CARD_H + ROW_GAP),
                w,
            });
        }
    }
    let height = (rows.len() as i32 * (CARD_H + ROW_GAP) - ROW_GAP).max(0);
    let links = pairs
        .iter()
        .map(|(&(a, b), &kind)| Link {
            a: place[a],
            b: place[b],
            kind,
        })
        .collect();
    Layout {
        cards,
        links,
        width: wide,
        height,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, device: bool) -> NodeIn {
        NodeIn {
            id: id.to_string(),
            label: id.to_string(),
            device: device.then(|| id.to_string()),
        }
    }

    fn link(a: &str, b: &str) -> (String, String, LinkKind) {
        (a.to_string(), b.to_string(), LinkKind::Plain)
    }

    fn ranks(l: &Layout) -> BTreeMap<String, usize> {
        l.cards.iter().map(|c| (c.id.clone(), c.rank)).collect()
    }

    #[test]
    fn a_host_and_its_guests_are_below_its_switch() {
        crate::cases::check!(
            a_host_and_its_guests_are_below_its_switch_case,
            a_host_as_the_root_is_below_its_switch,
        );
    }

    fn a_host_and_its_guests_are_below_its_switch_case() {
        let nodes = [
            node("core", true),
            node("acc1", true),
            node("acc2", true),
            node("hv", true),
            node("guest:g1", false),
            node("guest:g2", false),
        ];
        let links = [
            link("core", "acc1"),
            link("core", "acc2"),
            link("acc1", "hv"),
            link("hv", "guest:g1"),
            link("hv", "guest:g2"),
        ];
        let hosts = BTreeSet::from(["hv".to_string()]);
        let r = ranks(&layout(&nodes, &links, &[], &hosts));
        assert_eq!(
            [
                &r["core"],
                &r["acc1"],
                &r["acc2"],
                &r["hv"],
                &r["guest:g1"],
                &r["guest:g2"]
            ],
            [&0, &1, &1, &2, &3, &3]
        );
        let flat = ranks(&layout(&nodes, &links, &[], &BTreeSet::new()));
        assert_eq!(flat["hv"], 0);
    }

    #[test]
    fn a_host_and_its_guests_are_in_the_column_of_its_switch() {
        let nodes = [
            node("core", true),
            node("acc1", true),
            node("acc2", true),
            node("acc3", true),
            node("hv", true),
            node("guest:g1", false),
        ];
        let links = [
            link("core", "acc1"),
            link("core", "acc2"),
            link("core", "acc3"),
            link("acc1", "hv"),
            link("hv", "guest:g1"),
        ];
        let hosts = BTreeSet::from(["hv".to_string()]);
        let l = layout(&nodes, &links, &[], &hosts);
        let x = |id: &str| l.cards.iter().find(|c| c.id == id).map(Card::centre);
        let acc1 = x("acc1").expect("acc1").0;
        assert_eq!(x("hv").expect("hv").0, acc1);
        assert_eq!(x("guest:g1").expect("guest").0, acc1);
    }

    fn a_host_as_the_root_is_below_its_switch() {
        let nodes = [node("hv", true), node("sw", true), node("guest:g1", false)];
        let links = [link("sw", "hv"), link("hv", "guest:g1")];
        let hosts = BTreeSet::from(["hv".to_string()]);
        let r = ranks(&layout(&nodes, &links, &["hv".to_string()], &hosts));
        assert_eq!([&r["sw"], &r["hv"], &r["guest:g1"]], [&0, &1, &2]);
    }
}
