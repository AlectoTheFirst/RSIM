//! A prefix table with longest-prefix match, behind a trait.

use std::net::IpAddr;

use crate::addr::Prefix;

/// A node of the read-only walk of a prefix table. The node stands for the
/// first `depth` bits of `key`; the bits after `depth` in `key` mean
/// nothing. A child has a greater depth, and the bits between the 2 depths
/// are the bits of the key of the child.
#[derive(Clone, Copy, Debug)]
pub struct WalkNode<'a, V> {
    pub depth: u8,
    pub key: IpAddr,
    /// The entry of exactly this node, with its index in the table.
    pub entry: Option<(usize, Prefix, &'a V)>,
    pub children: [Option<u32>; 2],
}

/// A table keyed by prefix with longest-prefix match.
pub trait PrefixTable<V> {
    /// Inserts a value. Returns the old value of the same prefix.
    fn insert(&mut self, prefix: Prefix, value: V) -> Option<V>;
    /// The value of exactly this prefix.
    fn get(&self, prefix: &Prefix) -> Option<&V>;
    /// The index of the entry of exactly this prefix.
    fn index_of(&self, prefix: &Prefix) -> Option<usize>;
    /// The longest prefix that contains `addr`, with its value.
    fn longest_match(&self, addr: IpAddr) -> Option<(Prefix, &V)>;
    /// The longest prefix that contains `addr`, with the index of its entry.
    fn longest_match_index(&self, addr: IpAddr) -> Option<(Prefix, usize)>;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// All entries, in prefix order.
    fn entries(&self) -> Vec<(Prefix, &V)>;
    /// The entry with an index of the walk.
    fn entry(&self, index: usize) -> (Prefix, &V);
    /// The root node of the walk of a family, if the family has an entry.
    fn walk_root(&self, ipv6: bool) -> Option<u32>;
    /// A node of the walk.
    fn walk_node(&self, node: u32) -> WalkNode<'_, V>;
}

const NONE: u32 = u32::MAX;
/// The flag of a slot of an IPv6 entry.
const V6: u32 = 1 << 31;

/// The key bits of one address family.
trait Key: Copy + Default + PartialEq + std::fmt::Debug {
    const BITS: u8;
    /// The bit `i`, from the most significant bit. `i` is below `BITS`.
    fn bit(self, i: u8) -> bool;
    /// The value as the low bits of a `u128`.
    fn wide(self) -> u128;
    fn addr(self) -> IpAddr;

    /// True if the first `len` bits of 2 keys are equal.
    fn same_bits(self, other: Self, len: u8) -> bool {
        len == 0 || (self.wide() ^ other.wide()) >> (Self::BITS - len) == 0
    }

    /// The first bit from `from` where 2 keys differ, or `to` if they are
    /// equal up to `to`.
    fn first_difference(self, other: Self, from: u8, to: u8) -> u8 {
        if from >= to {
            return to;
        }
        let xor = (self.wide() ^ other.wide()) << (128 - u32::from(Self::BITS) + u32::from(from));
        let lz = u8::try_from(xor.leading_zeros()).unwrap_or(u8::MAX);
        from.saturating_add(lz).min(to)
    }
}

impl Key for u32 {
    const BITS: u8 = 32;
    fn bit(self, i: u8) -> bool {
        (self >> (31 - i)) & 1 == 1
    }
    fn wide(self) -> u128 {
        u128::from(self)
    }
    fn addr(self) -> IpAddr {
        IpAddr::from(std::net::Ipv4Addr::from(self))
    }
}

/// An IPv6 key as 4 words, the most significant first, with the alignment
/// of a `u32`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Key6([u32; 4]);

impl Key6 {
    fn of(a: std::net::Ipv6Addr) -> Key6 {
        let x = u128::from(a);
        Key6([
            (x >> 96) as u32,
            (x >> 64) as u32,
            (x >> 32) as u32,
            x as u32,
        ])
    }
}

impl Key for Key6 {
    const BITS: u8 = 128;
    fn bit(self, i: u8) -> bool {
        (self.wide() >> (127 - i)) & 1 == 1
    }
    fn wide(self) -> u128 {
        let [a, b, c, d] = self.0.map(u128::from);
        (a << 96) | (b << 64) | (c << 32) | d
    }
    fn addr(self) -> IpAddr {
        IpAddr::from(std::net::Ipv6Addr::from(self.wide()))
    }
}

/// A node of the trie of one family. The node stands for the first `len`
/// bits of `key`. `value` is the index of the entry of exactly this node.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Node<K> {
    child: [u32; 2],
    value: u32,
    key: K,
    len: u8,
}

impl<K: Key> Node<K> {
    fn new(len: u8, value: u32, key: K) -> Self {
        Node {
            child: [NONE, NONE],
            value,
            key,
            len,
        }
    }
}

/// A path-compressed binary trie of one family. Node 0 is the root. A node
/// exists only where 2 prefixes branch or where a prefix ends, so the trie
/// has at most 2 nodes for each entry besides the root.
#[derive(Clone, Debug, PartialEq)]
struct Trie<K> {
    nodes: Vec<Node<K>>,
}

impl<K: Key> Trie<K> {
    fn new() -> Self {
        Trie {
            nodes: vec![Node::new(0, NONE, K::default())],
        }
    }

    fn has_entries(&self) -> bool {
        self.nodes[0].value != NONE || self.nodes.len() > 1
    }

    fn push(&mut self, n: Node<K>) -> u32 {
        self.nodes.push(n);
        let i = u32::try_from(self.nodes.len() - 1).expect("trie too large");
        assert!(i < V6, "trie too large");
        i
    }

    /// Adds the entry `vi` at the prefix `key`/`plen`. Gives the node of the
    /// new entry, or as the error the entry of the same prefix.
    fn insert(&mut self, key: K, plen: u8, vi: u32) -> Result<u32, u32> {
        let mut n = 0usize;
        loop {
            let len = self.nodes[n].len;
            if len == plen {
                let old = self.nodes[n].value;
                if old != NONE {
                    return Err(old);
                }
                self.nodes[n].value = vi;
                return Ok(n as u32);
            }
            let b = usize::from(key.bit(len));
            let c = self.nodes[n].child[b];
            if c == NONE {
                let leaf = self.push(Node::new(plen, vi, key));
                self.nodes[n].child[b] = leaf;
                return Ok(leaf);
            }
            let ci = c as usize;
            let (cl, ck) = (self.nodes[ci].len, self.nodes[ci].key);
            let d = key.first_difference(ck, len + 1, cl.min(plen));
            if d == cl {
                // The key of the child is a prefix of the new prefix.
                n = ci;
                continue;
            }
            if d == plen {
                // The new prefix is a prefix of the key of the child.
                let mid = self.push(Node::new(plen, vi, key));
                self.nodes[mid as usize].child[usize::from(ck.bit(plen))] = c;
                self.nodes[n].child[b] = mid;
                return Ok(mid);
            }
            // The new prefix and the key of the child branch at bit `d`.
            let leaf = self.push(Node::new(plen, vi, key));
            let fork = self.push(Node::new(d, NONE, key));
            let f = fork as usize;
            self.nodes[f].child[usize::from(ck.bit(d))] = c;
            self.nodes[f].child[usize::from(key.bit(d))] = leaf;
            self.nodes[n].child[b] = fork;
            return Ok(leaf);
        }
    }

    /// The node of exactly the prefix `key`/`plen`, if it exists.
    fn find(&self, key: K, plen: u8) -> Option<usize> {
        let mut n = 0usize;
        loop {
            let len = self.nodes[n].len;
            if len == plen {
                return Some(n);
            }
            let c = self.nodes[n].child[usize::from(key.bit(len))];
            if c == NONE {
                return None;
            }
            let c = c as usize;
            let cl = self.nodes[c].len;
            if cl > plen || !self.nodes[c].key.same_bits(key, cl) {
                return None;
            }
            n = c;
        }
    }

    /// The entry of the longest prefix that contains `key`.
    fn longest_match(&self, key: K) -> Option<u32> {
        let mut n = 0usize;
        let mut best = self.nodes[0].value;
        loop {
            let len = self.nodes[n].len;
            if len == K::BITS {
                break;
            }
            let c = self.nodes[n].child[usize::from(key.bit(len))];
            if c == NONE {
                break;
            }
            let ci = c as usize;
            if !self.nodes[ci].key.same_bits(key, self.nodes[ci].len) {
                break;
            }
            n = ci;
            if self.nodes[n].value != NONE {
                best = self.nodes[n].value;
            }
        }
        (best != NONE).then_some(best)
    }
}

/// A prefix table with a path-compressed binary trie for each family. An
/// IPv4 node holds its key as a `u32`. The entries have one index space in
/// the order of insertion over both families. The walk numbers the IPv4
/// nodes first, so a node number is valid until the next insert. The
/// structure has no hashing, so its behaviour is deterministic.
#[derive(Clone, Debug, PartialEq)]
pub struct TriePrefixTable<V> {
    v4: Trie<u32>,
    v6: Trie<Key6>,
    /// The node of each entry, with the flag [`V6`] for an IPv6 entry.
    slots: Vec<u32>,
    values: Vec<V>,
}

impl<V> Default for TriePrefixTable<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> TriePrefixTable<V> {
    pub fn new() -> Self {
        TriePrefixTable {
            v4: Trie::new(),
            v6: Trie::new(),
            slots: Vec::new(),
            values: Vec::new(),
        }
    }

    /// The number of nodes of the trie. The node numbers of the walk are
    /// below it.
    pub fn node_count(&self) -> usize {
        self.v4.nodes.len() + self.v6.nodes.len()
    }

    /// The bytes that the table holds, for the memory benchmark.
    pub fn heap_bytes(&self) -> usize {
        self.v4.nodes.capacity() * std::mem::size_of::<Node<u32>>()
            + self.v6.nodes.capacity() * std::mem::size_of::<Node<Key6>>()
            + self.slots.capacity() * std::mem::size_of::<u32>()
            + self.values.capacity() * std::mem::size_of::<V>()
    }

    /// Upper bound in bytes for a compact trie with values of type `W`,
    /// any subset of these prefixes and up to `extra` additional prefixes.
    /// Removing prefixes can only remove nodes. Each addition creates at
    /// most a fork and a leaf, both in the same address family.
    pub fn compact_index_bytes<W>(&self, extra: usize) -> usize {
        let v4 = std::mem::size_of::<Node<u32>>();
        let v6 = std::mem::size_of::<Node<Key6>>();
        let entry = std::mem::size_of::<u32>().saturating_add(std::mem::size_of::<W>());
        self.v4
            .nodes
            .len()
            .saturating_mul(v4)
            .saturating_add(self.v6.nodes.len().saturating_mul(v6))
            .saturating_add(extra.saturating_mul(2 * v4.max(v6)))
            .saturating_add(self.slots.len().saturating_add(extra).saturating_mul(entry))
    }

    /// The values, in the order of insertion.
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.values.iter_mut()
    }

    /// Frees the room of the vectors beyond their length.
    pub fn shrink_to_fit(&mut self) {
        self.v4.nodes.shrink_to_fit();
        self.v6.nodes.shrink_to_fit();
        self.slots.shrink_to_fit();
        self.values.shrink_to_fit();
    }

    /// The number of elements of room beyond the length, summed over the
    /// vectors of the table. A vector of a type with no size has none.
    pub fn spare_capacity(&self) -> usize {
        let values = if std::mem::size_of::<V>() == 0 {
            0
        } else {
            self.values.capacity() - self.values.len()
        };
        (self.v4.nodes.capacity() - self.v4.nodes.len())
            + (self.v6.nodes.capacity() - self.v6.nodes.len())
            + (self.slots.capacity() - self.slots.len())
            + values
    }

    /// The prefix of the entry `i`.
    fn prefix(&self, i: usize) -> Prefix {
        let s = self.slots[i];
        if s & V6 == 0 {
            let n = &self.v4.nodes[s as usize];
            Prefix::new(n.key.addr(), n.len)
        } else {
            let n = &self.v6.nodes[(s & !V6) as usize];
            Prefix::new(n.key.addr(), n.len)
        }
    }

    /// The walk number of the IPv6 root.
    fn v6_offset(&self) -> u32 {
        self.v4.nodes.len() as u32
    }
}

impl<V> FromIterator<(Prefix, V)> for TriePrefixTable<V> {
    fn from_iter<I: IntoIterator<Item = (Prefix, V)>>(iter: I) -> Self {
        let mut t = TriePrefixTable::new();
        for (p, v) in iter {
            t.insert(p, v);
        }
        t
    }
}

impl<V> PrefixTable<V> for TriePrefixTable<V> {
    fn insert(&mut self, prefix: Prefix, value: V) -> Option<V> {
        let vi = u32::try_from(self.values.len()).expect("trie too large");
        let placed = match prefix.addr() {
            IpAddr::V4(a) => self.v4.insert(u32::from(a), prefix.len(), vi),
            IpAddr::V6(a) => self
                .v6
                .insert(Key6::of(a), prefix.len(), vi)
                .map(|n| n | V6),
        };
        match placed {
            Ok(slot) => {
                self.slots.push(slot);
                self.values.push(value);
                None
            }
            Err(old) => Some(std::mem::replace(&mut self.values[old as usize], value)),
        }
    }

    fn get(&self, prefix: &Prefix) -> Option<&V> {
        self.index_of(prefix).map(|i| &self.values[i])
    }

    fn index_of(&self, prefix: &Prefix) -> Option<usize> {
        let v = match prefix.addr() {
            IpAddr::V4(a) => {
                let n = self.v4.find(u32::from(a), prefix.len())?;
                self.v4.nodes[n].value
            }
            IpAddr::V6(a) => {
                let n = self.v6.find(Key6::of(a), prefix.len())?;
                self.v6.nodes[n].value
            }
        };
        (v != NONE).then_some(v as usize)
    }

    fn longest_match(&self, addr: IpAddr) -> Option<(Prefix, &V)> {
        self.longest_match_index(addr)
            .map(|(p, i)| (p, &self.values[i]))
    }

    fn longest_match_index(&self, addr: IpAddr) -> Option<(Prefix, usize)> {
        let v = match addr {
            IpAddr::V4(a) => self.v4.longest_match(u32::from(a))?,
            IpAddr::V6(a) => self.v6.longest_match(Key6::of(a))?,
        } as usize;
        Some((self.prefix(v), v))
    }

    fn len(&self) -> usize {
        self.values.len()
    }

    fn entries(&self) -> Vec<(Prefix, &V)> {
        let mut e: Vec<(Prefix, &V)> = self
            .values
            .iter()
            .enumerate()
            .map(|(i, v)| (self.prefix(i), v))
            .collect();
        e.sort_by_key(|(p, _)| *p);
        e
    }

    fn entry(&self, index: usize) -> (Prefix, &V) {
        (self.prefix(index), &self.values[index])
    }

    fn walk_root(&self, ipv6: bool) -> Option<u32> {
        if ipv6 {
            self.v6.has_entries().then(|| self.v6_offset())
        } else {
            self.v4.has_entries().then_some(0)
        }
    }

    fn walk_node(&self, node: u32) -> WalkNode<'_, V> {
        let off = self.v6_offset();
        let (len, key, value, child, base) = if node < off {
            let n = &self.v4.nodes[node as usize];
            (n.len, n.key.addr(), n.value, n.child, 0)
        } else {
            let n = &self.v6.nodes[(node - off) as usize];
            (n.len, n.key.addr(), n.value, n.child, off)
        };
        let opt = |x: u32| (x != NONE).then(|| x + base);
        WalkNode {
            depth: len,
            key,
            entry: (value != NONE).then(|| {
                let v = value as usize;
                (v, self.prefix(v), &self.values[v])
            }),
            children: [opt(child[0]), opt(child[1])],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_compact_index_allows_new_branches_in_both_families() {
        let mut table = TriePrefixTable::new();
        let mut index = TriePrefixTable::new();
        for prefix in ["192.0.2.1/32", "2001:db8::1/128", "2001:db8::/32"] {
            let p = prefix.parse().unwrap();
            table.insert(p, ());
            index.insert(p, true);
        }
        index.shrink_to_fit();
        assert_eq!(table.compact_index_bytes::<bool>(0), index.heap_bytes());
        for (i, prefix) in ["2001:db8::2/128", "192.0.2.2/32", "2001:db8::1/128"]
            .into_iter()
            .enumerate()
        {
            index.insert(prefix.parse().unwrap(), false);
            index.shrink_to_fit();
            assert!(index.heap_bytes() <= table.compact_index_bytes::<bool>(i + 1));
        }
        assert_eq!(table.compact_index_bytes::<bool>(usize::MAX), usize::MAX);
    }

    #[test]
    fn longest_match_prefers_longer() {
        let mut t = TriePrefixTable::new();
        t.insert("0.0.0.0/0".parse().unwrap(), "default");
        t.insert("10.0.0.0/8".parse().unwrap(), "ten");
        t.insert("10.20.0.0/24".parse().unwrap(), "users");
        t.insert("2001:db8::/32".parse().unwrap(), "v6");
        let lm = |s: &str| t.longest_match(s.parse().unwrap()).map(|(_, v)| *v);
        assert_eq!(lm("10.20.0.53"), Some("users"));
        assert_eq!(lm("10.21.0.1"), Some("ten"));
        assert_eq!(lm("8.8.8.8"), Some("default"));
        assert_eq!(lm("2001:db8::5"), Some("v6"));
        assert_eq!(lm("2001:db9::5"), None);
        assert_eq!(t.get(&"10.0.0.0/8".parse().unwrap()), Some(&"ten"));
        assert_eq!(t.get(&"10.0.0.0/9".parse().unwrap()), None);
        assert_eq!(t.insert("10.0.0.0/8".parse().unwrap(), "ten2"), Some("ten"));
        assert_eq!(t.len(), 4);
    }

    #[test]
    fn the_entries_of_both_families_share_one_index_in_the_order_of_insertion() {
        let mut t = TriePrefixTable::new();
        let ps: Vec<Prefix> = [
            "2001:db8::/32",
            "192.0.2.0/24",
            "2001:db8:1::/48",
            "0.0.0.0/0",
            "::/0",
            "192.0.2.128/25",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        for (i, p) in ps.iter().enumerate() {
            assert_eq!(t.insert(*p, i), None);
        }
        for (i, p) in ps.iter().enumerate() {
            assert_eq!(t.index_of(p), Some(i));
            assert_eq!(t.entry(i), (*p, &i));
        }
        let lm = |s: &str| t.longest_match_index(s.parse().unwrap());
        assert_eq!(lm("192.0.2.200"), Some((ps[5], 5)));
        assert_eq!(lm("198.51.100.1"), Some((ps[3], 3)));
        assert_eq!(lm("2001:db8:1::5"), Some((ps[2], 2)));
        assert_eq!(lm("2001:db9::5"), Some((ps[4], 4)));
        let v6 = t.walk_root(true).unwrap();
        let root = t.walk_node(v6);
        assert_eq!(root.entry.map(|e| e.1), Some(ps[4]));
        assert!(root.children.iter().flatten().all(|c| *c >= v6));
        t.shrink_to_fit();
        assert_eq!(t.spare_capacity(), 0);
        assert_eq!(t.entries().len(), 6);
    }

    #[test]
    fn the_trie_has_at_most_2_nodes_for_each_entry() {
        let mut t = TriePrefixTable::new();
        for i in 0..1000u32 {
            let a = IpAddr::from(std::net::Ipv4Addr::from(i.wrapping_mul(2_654_435_761)));
            t.insert(Prefix::new(a, 24), i);
        }
        assert_eq!(t.len(), 1000);
        for i in 0..1000u32 {
            let address = IpAddr::from(std::net::Ipv4Addr::from(i.wrapping_mul(2_654_435_761)));
            let prefix = Prefix::new(address, 24);
            assert_eq!(t.get(&prefix), Some(&i));
            assert_eq!(t.longest_match(address), Some((prefix, &i)));
        }
        assert!(
            t.node_count() <= 2 * t.len() + 2,
            "{} nodes",
            t.node_count()
        );
    }
}
