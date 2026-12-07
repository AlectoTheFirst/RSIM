//! The unique table: an open-addressed table of node indices with linear
//! probing. A slot holds the index of a stored node, or 0 when it is empty.
//! Node 0 is the terminal node and is never in the table. The table holds
//! at most 1 entry for each 2 slots, so a new node takes 1 probe in the
//! common case.

use crate::dd::{FREE_LEVEL, Node};

/// The hash of a node. The slot of a node comes from the high bits.
#[inline]
pub(crate) fn node_hash(n: &Node) -> u64 {
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xff51_afd7_ed55_8ccd;
    let a = (u64::from(n.lo.raw()) | (u64::from(n.hi.raw()) << 32)) ^ K1;
    let b = u64::from(n.level).wrapping_add(K2);
    let m = u128::from(a) * u128::from(b);
    (m as u64) ^ ((m >> 64) as u64)
}

/// The result of a lookup: the index of the stored node, or the empty slot
/// where the node goes.
pub(crate) enum Probe {
    Found(u32),
    Empty(usize),
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Unique {
    slots: Vec<u32>,
    len: usize,
}

impl Unique {
    /// A table with room for `entries` entries.
    pub(crate) fn with_room(entries: usize) -> Unique {
        let mut u = Unique::default();
        if entries > 0 {
            u.slots = vec![0; slots_for(entries)];
        }
        u
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The number of slots.
    #[cfg(test)]
    pub(crate) fn slots(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    fn start(&self, h: u64) -> usize {
        ((u128::from(h) * self.slots.len() as u128) >> 64) as usize
    }

    /// Finds `n` with the hash `h`. `node` gives the node of a stored index.
    #[inline]
    pub(crate) fn probe(&self, n: &Node, h: u64, node: impl Fn(u32) -> Node) -> Probe {
        if self.slots.is_empty() {
            return Probe::Empty(0);
        }
        let mut s = self.start(h);
        loop {
            match self.slots[s] {
                0 => return Probe::Empty(s),
                i if node(i) == *n => return Probe::Found(i),
                _ => {
                    s += 1;
                    if s == self.slots.len() {
                        s = 0;
                    }
                }
            }
        }
    }

    /// The index of `n`, if the table holds it.
    pub(crate) fn get(&self, n: &Node, node: impl Fn(u32) -> Node) -> Option<u32> {
        match self.probe(n, node_hash(n), node) {
            Probe::Found(i) => Some(i),
            Probe::Empty(_) => None,
        }
    }

    /// True if the table has the slots for `entries` more entries.
    pub(crate) fn has_room(&self, entries: usize) -> bool {
        self.len.saturating_add(entries).saturating_mul(2) <= self.slots.len()
    }

    /// True if the next insert needs more slots.
    #[inline]
    pub(crate) fn full(&self) -> bool {
        (self.len + 1) * 2 > self.slots.len()
    }

    /// Puts `index` in the empty slot `slot` of a probe.
    #[inline]
    pub(crate) fn fill(&mut self, slot: usize, index: u32) {
        debug_assert_eq!(self.slots[slot], 0);
        self.slots[slot] = index;
        self.len += 1;
    }

    /// Puts `index` of the node `n` in the table. The table does not hold
    /// the node.
    pub(crate) fn insert_new(&mut self, n: &Node, index: u32) {
        let mut s = self.start(node_hash(n));
        while self.slots[s] != 0 {
            s += 1;
            if s == self.slots.len() {
                s = 0;
            }
        }
        self.fill(s, index);
    }

    /// Builds the table of `nodes`, whose first index is `first`, with room
    /// for `extra` more entries. A free slot of a sweep is not an entry.
    pub(crate) fn build(nodes: &[Node], first: u32, extra: usize) -> Unique {
        let live = nodes.iter().filter(|n| n.level != FREE_LEVEL).count();
        let mut u = Unique::with_room(live.saturating_add(extra));
        for (i, n) in nodes.iter().enumerate() {
            if n.level != FREE_LEVEL {
                u.insert_new(n, first + i as u32);
            }
        }
        u
    }
}

/// The number of slots for `entries` entries: 2 slots for each entry.
pub(crate) fn slots_for(entries: usize) -> usize {
    entries.saturating_mul(2).max(8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::Edge;
    use proptest::prelude::*;
    use std::collections::HashMap;

    fn node(level: u32, lo: u32, hi: u32) -> Node {
        Node {
            level,
            lo: Edge::new(lo, false),
            hi: Edge::new(hi, false),
        }
    }

    #[test]
    fn the_room_of_a_table_saturates() {
        let table = Unique::default();
        assert!(!table.has_room(usize::MAX));
        assert!(Unique::build(&[node(0, 0, 0)], 1, 0).has_room(1));
    }

    proptest! {
        #[test]
        fn the_table_finds_each_node_as_a_hash_map_does(
            keys in prop::collection::vec((0u32..64, 0u32..64, 0u32..64), 1..400),
            rebuild_at in 0usize..400,
        ) {
            let mut nodes: Vec<Node> = vec![node(u32::MAX, 0, 0)];
            let mut table = Unique::default();
            let mut model: HashMap<Node, u32> = HashMap::new();
            for (step, (l, a, b)) in keys.into_iter().enumerate() {
                if step == rebuild_at {
                    table = Unique::build(&nodes[1..], 1, 0);
                }
                let n = node(l, a, b);
                let h = node_hash(&n);
                if table.full() {
                    table = Unique::build(&nodes[1..], 1, nodes.len());
                }
                let found = match table.probe(&n, h, |i| nodes[i as usize]) {
                    Probe::Found(i) => Some(i),
                    Probe::Empty(s) => {
                        let i = nodes.len() as u32;
                        nodes.push(n);
                        table.fill(s, i);
                        None
                    }
                };
                prop_assert_eq!(found, model.get(&n).copied());
                model.entry(n).or_insert(nodes.len() as u32 - 1);
                prop_assert_eq!(table.len(), model.len());
                prop_assert!(table.len() * 2 <= table.slots());
            }
            for (n, i) in &model {
                prop_assert_eq!(table.get(n, |j| nodes[j as usize]), Some(*i));
            }
        }
    }
}
