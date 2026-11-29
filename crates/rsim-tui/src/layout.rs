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
/// node is dropped.
pub fn layout(nodes: &[NodeIn], links: &[(String, String, LinkKind)], roots: &[String]) -> Layout {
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
    let root_set: BTreeSet<&str> = roots.iter().map(String::as_str).collect();
    let mut rank: Vec<Option<usize>> = vec![None; ids.len()];
    for start in 0..ids.len() {
        if rank.get(start).is_some_and(Option::is_some) {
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
    for (k, (r, row)) in rows.iter().enumerate() {
        let left = (wide - row_w(row.len())) / 2;
        for (j, &n) in row.iter().enumerate() {
            let node = by_id[ids[n]];
            let w = w_of(n);
            place[n] = cards.len();
            cards.push(Card {
                id: node.id.clone(),
                label: node.label.clone(),
                device: node.device.clone(),
                rank: *r,
                x: left + j as i32 * pitch + (pitch - CARD_GAP - w) / 2,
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
