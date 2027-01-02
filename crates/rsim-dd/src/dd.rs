//! The arenas, the node constructor and the operations.

use std::sync::Arc;

use crate::edge::Edge;
use crate::error::DdError;
use crate::hash::Map;
use crate::unique::{Probe, Unique, node_hash};

/// Temporary translation of non-base nodes for one pair of locked arenas.
#[derive(Default)]
pub(crate) struct Imports {
    done: Map<u32, Edge>,
    stack: Vec<u32>,
}

/// The level of the terminal node: below each variable level.
pub(crate) const TERMINAL_LEVEL: u32 = u32::MAX;
/// The level of a free slot that [`Dd::collect`] swept. No edge points to it.
pub(crate) const FREE_LEVEL: u32 = u32::MAX - 1;

const FREE: Node = Node {
    level: FREE_LEVEL,
    lo: Edge::TRUE,
    hi: Edge::TRUE,
};

/// A stored node. The 1 edge (`hi`) is never complemented, and `lo` is not
/// equal to `hi`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Node {
    pub level: u32,
    pub lo: Edge,
    pub hi: Edge,
}

const TERMINAL: Node = Node {
    level: TERMINAL_LEVEL,
    lo: Edge::TRUE,
    hi: Edge::TRUE,
};

/// A node with 2 equal edges below the terminal level, which no arena
/// stores.
const NO_NODE: Node = Node {
    level: TERMINAL_LEVEL - 1,
    lo: Edge::FALSE,
    hi: Edge::FALSE,
};

/// A read-only arena. All threads can share it. A scratch arena reads it
/// and adds its own nodes after it.
#[derive(Debug)]
pub struct Frozen {
    levels: u32,
    nodes: Vec<Node>,
    unique: Unique,
}

impl Frozen {
    /// The node at `index`, or a node that is equal to no stored node if
    /// the index is out of the arena.
    fn node_at(&self, index: u32) -> Node {
        self.nodes.get(index as usize).copied().unwrap_or(NO_NODE)
    }

    pub fn levels(&self) -> u32 {
        self.levels
    }

    /// The number of nodes, with the terminal node.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Checks the node form, the level order and the unique table. No edge
    /// may point out of the arena.
    pub fn validate(&self) -> Result<(), DdError> {
        let total = self.nodes.len() as u32;
        if self.nodes.first() != Some(&TERMINAL) {
            return Err(broken("node 0 is not the terminal node"));
        }
        let level_of = |i: u32| self.nodes[i as usize].level;
        for (i, n) in self.nodes.iter().enumerate().skip(1) {
            check_node(self.levels, i as u32, n, total, level_of)?;
            if self.unique.get(n, |j| self.node_at(j)) != Some(i as u32) {
                return Err(broken(&format!("node {i} is not in the unique table")));
            }
        }
        if self.unique.len() != self.nodes.len() - 1 {
            return Err(broken("the unique table has entries with no node"));
        }
        Ok(())
    }
}

fn broken(d: &str) -> DdError {
    DdError::InvariantBroken(d.to_string())
}

/// Checks one stored node: its level, its form, and that each child is in
/// the arena and has a higher level.
fn check_node(
    levels: u32,
    index: u32,
    n: &Node,
    total: u32,
    level_of: impl Fn(u32) -> u32,
) -> Result<(), DdError> {
    if n.level >= levels {
        return Err(broken(&format!("node {index} has level {}", n.level)));
    }
    if n.hi.is_complement() {
        return Err(broken(&format!("node {index} has a complemented 1 edge")));
    }
    if n.lo == n.hi {
        return Err(broken(&format!("node {index} has 2 equal edges")));
    }
    for c in [n.lo, n.hi] {
        if c.index() >= total {
            return Err(broken(&format!(
                "node {index} has an edge to node {}, which is not in the arena",
                c.index()
            )));
        }
        if level_of(c.index()) == FREE_LEVEL {
            return Err(broken(&format!(
                "node {index} has an edge to the free slot {}",
                c.index()
            )));
        }
        if level_of(c.index()) <= n.level {
            return Err(broken(&format!(
                "node {index} has a child that is not at a higher level"
            )));
        }
    }
    Ok(())
}

/// The operations that have a cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Op {
    And,
    Xor,
    Ite,
    Exists,
    AndExists,
    Rename,
    Insert,
}

type Key = (Op, u32, u32, u32);

/// Maximum number of slots in the direct-mapped operation cache (1,048,576 slots).
const MAX_CACHE_SLOTS: usize = 1 << 20;
const MIN_CACHE_SLOTS: usize = 1 << 8;

fn cache_slots(count: usize) -> usize {
    if count == 0 {
        return 0;
    }
    (count.min(MAX_CACHE_SLOTS / 2) * 2)
        .next_power_of_two()
        .max(MIN_CACHE_SLOTS)
}

#[derive(Clone, Copy)]
struct CacheEntry {
    op: Option<Op>,
    a: u32,
    b: u32,
    c: u32,
    val: Edge,
}

impl CacheEntry {
    const EMPTY: CacheEntry = CacheEntry {
        op: None,
        a: 0,
        b: 0,
        c: 0,
        val: Edge::FALSE,
    };

    fn matches(&self, k: &Key) -> bool {
        self.op == Some(k.0) && self.a == k.1 && self.b == k.2 && self.c == k.3
    }
}

fn cache_hash(k: &Key) -> usize {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = (k.0 as u64).wrapping_mul(K);
    h = (h.rotate_left(5) ^ u64::from(k.1)).wrapping_mul(K);
    h = (h.rotate_left(5) ^ u64::from(k.2)).wrapping_mul(K);
    h = (h.rotate_left(5) ^ u64::from(k.3)).wrapping_mul(K);
    (h ^ (h >> 32)) as usize
}

/// A deterministic bounded direct-mapped operation cache.
struct OpCache {
    entries: Vec<CacheEntry>,
    occupied: usize,
}

impl OpCache {
    fn new() -> Self {
        OpCache {
            entries: Vec::new(),
            occupied: 0,
        }
    }

    fn len(&self) -> usize {
        self.occupied
    }

    fn clear(&mut self) {
        self.entries.fill(CacheEntry::EMPTY);
        self.occupied = 0;
    }

    fn reserve(&mut self, count: usize) {
        let target = cache_slots(count);
        if target > self.entries.len() {
            self.resize(target);
        }
    }

    fn resize(&mut self, new_len: usize) {
        let old = std::mem::replace(&mut self.entries, vec![CacheEntry::EMPTY; new_len]);
        let mask = new_len - 1;
        self.occupied = 0;
        for e in old {
            if let Some(op) = e.op {
                let k = (op, e.a, e.b, e.c);
                let idx = cache_hash(&k) & mask;
                if self.entries[idx].op.is_none() {
                    self.occupied += 1;
                }
                self.entries[idx] = e;
            }
        }
    }

    fn get(&self, k: &Key) -> Option<Edge> {
        if self.entries.is_empty() {
            return None;
        }
        let idx = cache_hash(k) & (self.entries.len() - 1);
        let e = self.entries[idx];
        e.matches(k).then_some(e.val)
    }

    fn insert(&mut self, k: Key, val: Edge) {
        if self.entries.is_empty() {
            self.entries = vec![CacheEntry::EMPTY; MIN_CACHE_SLOTS];
        } else if self.occupied * 2 >= self.entries.len() && self.entries.len() < MAX_CACHE_SLOTS {
            self.resize(self.entries.len() * 2);
        }
        let idx = cache_hash(&k) & (self.entries.len() - 1);
        if self.entries[idx].op.is_none() {
            self.occupied += 1;
        }
        self.entries[idx] = CacheEntry {
            op: Some(k.0),
            a: k.1,
            b: k.2,
            c: k.3,
            val,
        };
    }
}

/// The cache key of an operation, and true if the cached result must be
/// complemented. Commutative operands are in a fixed order, and the
/// complement flags are normalised where the operation allows it.
fn key(op: Op, a: Edge, b: Edge, c: u32) -> (Key, bool) {
    match op {
        Op::And | Op::AndExists => {
            let (x, y) = if a.raw() <= b.raw() { (a, b) } else { (b, a) };
            ((op, x.raw(), y.raw(), c), false)
        }
        Op::Xor => {
            let neg = a.is_complement() ^ b.is_complement();
            let (x, y) = (a.regular(), b.regular());
            let (x, y) = if x.raw() <= y.raw() { (x, y) } else { (y, x) };
            ((op, x.raw(), y.raw(), 0), neg)
        }
        Op::Ite => ((op, a.raw(), b.raw(), c), false),
        Op::Exists => ((op, a.raw(), b.raw(), 0), false),
        Op::Rename => ((op, a.regular().raw(), c, 0), a.is_complement()),
        Op::Insert => {
            let neg = b.is_complement();
            let (lo, hi) = (a.xor_complement(neg), b.xor_complement(neg));
            ((op, lo.raw(), hi.raw(), c), neg)
        }
    }
}

/// The distance in levels up to which [`Dd::rename`] moves a level above the
/// image of a level above it without a cut.
const NEAR: u32 = 16;

fn far_above(target: u32, high: u32) -> bool {
    high.saturating_sub(target) > NEAR
}

/// The most cuts of one rename by cuts.
const MAX_CUTS: usize = 64;
/// The most leaves of the upper part of one cut.
const MAX_LEAVES: usize = 64;

/// The identifier of a level map for [`Dd::rename`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MapId(u32);

/// An arena with the operations on its functions.
///
/// A root arena holds its own nodes and can freeze into a [`Frozen`]
/// arena. A scratch arena reads a frozen arena and adds its nodes after
/// it, up to its node budget. A read-only arena reads a frozen arena and
/// creates no node.
pub struct Dd {
    levels: u32,
    base: Option<Arc<Frozen>>,
    offset: u32,
    nodes: Vec<Node>,
    /// Slot generations survive truncation, including a sweep of every node.
    generations: Vec<u32>,
    sweep_id: u32,
    /// The unique table of the local nodes.
    unique: Unique,
    /// True when [`Dd::release_tables`] freed the unique table. The next
    /// operation that reads it builds it again from `nodes`.
    unique_released: bool,
    /// The free slots of `nodes`, in descending order, so the next node
    /// takes the lowest free slot.
    free: Vec<u32>,
    /// True if a new node can take a free slot.
    reuse: bool,
    /// The free slots that new nodes took since the last check of the
    /// validator.
    reused: Vec<u32>,
    /// The number of local nodes that the arena made, with the nodes that a
    /// sweep freed.
    made: usize,
    /// The local nodes that hold a function after the last sweep.
    live_after_sweep: usize,
    /// The number of nodes that the sweeps freed.
    freed: usize,
    cache: OpCache,
    caches: bool,
    /// Edges already verified as valid cubes.
    cubes: Map<Edge, ()>,
    budget: Option<usize>,
    read_only: bool,
    shadow_on: bool,
    maps: Vec<Vec<u32>>,
    /// For each level map, true if it moves a level more than [`NEAR`]
    /// levels above the image of a level above it.
    far: Vec<bool>,
    /// The local nodes that the validator has checked.
    checked: usize,
    /// The task stack and the value stack of the evaluator, kept for reuse.
    tasks: Vec<Task>,
    vals: Vec<Edge>,
    #[cfg(feature = "dd-shadow")]
    pub(crate) shadow: crate::plain::Shadow,
}

impl Dd {
    fn with(levels: u32, base: Option<Arc<Frozen>>, budget: Option<usize>, ro: bool) -> Dd {
        let offset = base.as_ref().map_or(0, |b| b.nodes.len() as u32);
        let nodes = if base.is_some() {
            Vec::new()
        } else {
            vec![TERMINAL]
        };
        let checked = nodes.len();
        Dd {
            levels,
            base,
            offset,
            nodes,
            generations: Vec::new(),
            sweep_id: 0,
            unique: Unique::default(),
            unique_released: false,
            free: Vec::new(),
            reuse: true,
            reused: Vec::new(),
            made: 0,
            live_after_sweep: 0,
            freed: 0,
            cache: OpCache::new(),
            caches: true,
            cubes: Map::default(),
            budget,
            read_only: ro,
            shadow_on: true,
            maps: Vec::new(),
            far: Vec::new(),
            checked,
            tasks: Vec::new(),
            vals: Vec::new(),
            #[cfg(feature = "dd-shadow")]
            shadow: crate::plain::Shadow::default(),
        }
    }

    /// A root arena with `levels` variable levels. `levels` is below
    /// `FREE_LEVEL - 4`.
    pub fn new(levels: u32) -> Dd {
        assert!(
            levels < FREE_LEVEL - 4,
            "the levels of an arena are below {}",
            FREE_LEVEL - 4
        );
        Dd::with(levels, None, None, false)
    }

    /// A scratch arena on a frozen arena. With a budget, the scratch arena
    /// makes at most that number of its own nodes. A node that a sweep freed
    /// counts ([`Dd::local_nodes`]).
    pub fn scratch(frozen: Arc<Frozen>, budget: Option<usize>) -> Dd {
        Dd::with(frozen.levels, Some(frozen), budget, false)
    }

    /// A read-only arena on a frozen arena. An operation that needs a new
    /// node gives [`DdError::ArenaFrozen`].
    pub fn read_only(frozen: Arc<Frozen>) -> Dd {
        Dd::with(frozen.levels, Some(frozen), None, true)
    }

    /// Validates a root arena and makes it read-only. The edges of the root
    /// arena stay valid in the frozen arena.
    pub fn freeze(self) -> Result<Arc<Frozen>, DdError> {
        if self.base.is_some() {
            return Err(broken("only a root arena can freeze"));
        }
        let mut s = self;
        s.nodes.shrink_to_fit();
        let unique = Unique::build(&s.nodes[1..], 1, 0);
        let f = Frozen {
            levels: s.levels,
            nodes: s.nodes,
            unique,
        };
        f.validate()?;
        Ok(Arc::new(f))
    }

    /// With the feature `dd-shadow`, turns the shadow check on or off. It is
    /// on by default. Without the feature, there is no shadow check.
    pub fn set_shadow(&mut self, on: bool) {
        self.shadow_on = on;
    }

    /// Reserves room for `nodes` more nodes and their table entries.
    pub fn reserve(&mut self, nodes: usize) {
        self.reserve_tables(nodes, nodes);
    }

    /// Reserves room for `nodes` more nodes with their entries of the unique
    /// table, and for `cache` more entries of the operation caches.
    pub fn reserve_tables(&mut self, nodes: usize, cache: usize) {
        // Reservation is a hint. An impossible hint must not grow either table.
        if nodes > (Edge::MAX_INDEX + 1 - self.total()) as usize
            || self.nodes.try_reserve(nodes).is_err()
        {
            return;
        }
        if !self.unique_released && nodes > 0 && !self.unique.has_room(nodes) {
            self.unique =
                Unique::build(&self.nodes[self.first_local()..], self.first_index(), nodes);
        }
        self.cache.reserve(cache);
    }

    /// The number of slots of the local nodes, live or free. With the reuse
    /// of the swept slots, it is the most local nodes that the arena held at
    /// one time.
    pub fn node_slots(&self) -> usize {
        self.nodes.len() - self.first_local()
    }

    /// The number of nodes that the node list holds with no new allocation.
    pub fn node_capacity(&self) -> usize {
        self.nodes.capacity()
    }

    /// The number of entries of the operation caches.
    pub fn cache_entries(&self) -> usize {
        self.cache.len()
    }

    /// The number of entries of the unique table of the local nodes.
    pub fn unique_entries(&self) -> usize {
        self.unique.len()
    }

    /// Frees the operation cache, the unique table, the table of the checked
    /// cubes and the stacks of the evaluator. The nodes and each edge stay
    /// valid. The next operation that needs the unique table builds it again
    /// from the nodes, so a function keeps its canonical edge.
    pub fn release_tables(&mut self) {
        self.cache = OpCache::new();
        self.unique = Unique::default();
        self.unique_released = true;
        self.cubes = Map::default();
        self.tasks = Vec::new();
        self.vals = Vec::new();
    }

    /// Builds the unique table again after [`Dd::release_tables`].
    #[inline]
    fn restore_unique(&mut self) {
        if self.unique_released {
            self.rebuild_unique();
        }
    }

    #[cold]
    fn rebuild_unique(&mut self) {
        self.unique_released = false;
        self.unique = Unique::build(
            &self.nodes[self.first_local()..],
            self.first_index(),
            self.nodes.len().max(4),
        );
    }

    /// The position in `nodes` of the first node of the unique table: 1 in
    /// a root arena, whose node 0 is the terminal node, else 0.
    fn first_local(&self) -> usize {
        usize::from(self.base.is_none())
    }

    /// The index of the first node of the unique table.
    fn first_index(&self) -> u32 {
        self.offset + self.first_local() as u32
    }

    #[inline]
    fn check_insert(&self) -> Result<(), DdError> {
        if self.read_only {
            return Err(DdError::ArenaFrozen);
        }
        if let Some(budget) = self.budget
            && self.local_nodes() >= budget
        {
            return Err(DdError::NodeBudget { budget });
        }
        Ok(())
    }

    /// The table at its load limit still has half the slots free.
    /// Double the slots only if the probe needs an insertion.
    #[cold]
    fn probe_full(&mut self, n: &Node, h: u64) -> Result<Option<u32>, DdError> {
        if let Probe::Found(i) = self.unique.probe(n, h, |j| self.node(j)) {
            return Ok(Some(i));
        }
        self.check_insert()?;
        let extra = self.unique.len().max(4);
        self.unique = Unique::build(&self.nodes[self.first_local()..], self.first_index(), extra);
        Ok(None)
    }

    /// Turns the reuse of free slots on or off. It is on by default. With
    /// no reuse, each swept slot stays free, so an edge to a swept node
    /// gives an error in each later operation.
    pub fn set_reuse(&mut self, on: bool) {
        self.reuse = on;
    }

    /// The number of local nodes that hold a function: the local slots
    /// less the free slots.
    pub fn live_nodes(&self) -> usize {
        self.nodes.len() - usize::from(self.base.is_none()) - self.free.len()
    }

    /// True if the live local nodes are at least `threshold` and at least
    /// twice the live local nodes after the last sweep.
    pub fn sweep_due(&self, threshold: usize) -> bool {
        let live = self.live_nodes();
        live >= threshold && live >= 2 * self.live_after_sweep
    }

    /// Sweeps each local node that no root reaches, in a scratch arena. A
    /// root is an edge of a function that the caller keeps. Each edge that a
    /// root reaches keeps its value, so a kept function keeps its canonical
    /// edge. The sweep clears the operation cache and the table of the
    /// checked cubes and frees each swept slot for a later node. With the
    /// reuse on, it drops the free slots at the end of the arena, and it
    /// builds the unique table again from the kept nodes. Gives the number
    /// of swept nodes. The node budget counts each node that the arena made,
    /// so a node that a sweep freed and a later operation makes again counts
    /// twice.
    pub fn collect(&mut self, roots: &[Edge]) -> Result<usize, DdError> {
        if self.base.is_none() {
            return Err(broken("only a scratch arena can sweep"));
        }
        self.check_edges(roots)?;
        #[cfg(feature = "dd-shadow")]
        let before = self
            .shadow_on
            .then(|| crate::plain::Shadow::translate_all(self, roots));
        let local = self.nodes.len();
        let off = self.offset;
        let mut marked = vec![false; local];
        let mut stack: Vec<u32> = roots
            .iter()
            .map(|e| e.index())
            .filter(|&i| i >= off)
            .collect();
        while let Some(i) = stack.pop() {
            let k = (i - off) as usize;
            if marked[k] {
                continue;
            }
            marked[k] = true;
            let n = self.nodes[k];
            for c in [n.lo.index(), n.hi.index()] {
                if c >= off && !marked[(c - off) as usize] {
                    stack.push(c);
                }
            }
        }
        self.sweep_id = self
            .sweep_id
            .checked_add(1)
            .ok_or_else(|| broken("slot generation exhausted"))?;
        if self.generations.len() < local {
            self.generations.resize(local, 0);
        }
        let mut swept = 0;
        for (k, keep) in marked.iter().enumerate() {
            let n = self.nodes[k];
            if *keep || n.level == FREE_LEVEL {
                continue;
            }
            self.generations[k] = self.sweep_id;
            self.nodes[k] = FREE;
            swept += 1;
        }
        self.freed += swept;
        while self.reuse && self.nodes.last().is_some_and(|n| n.level == FREE_LEVEL) {
            self.nodes.pop();
        }
        self.free = (0..self.nodes.len())
            .rev()
            .filter(|&k| self.nodes[k].level == FREE_LEVEL)
            .map(|k| off + k as u32)
            .collect();
        self.reused
            .retain(|&i| ((i - off) as usize) < self.nodes.len());
        self.checked = self.checked.min(self.nodes.len());
        if !self.unique_released {
            self.unique = Unique::default();
            self.rebuild_unique();
        }
        self.cache.clear();
        self.cubes = Map::default();
        self.live_after_sweep = self.live_nodes();
        #[cfg(feature = "dd-shadow")]
        match before {
            Some(before) => crate::plain::Shadow::check_sweep(self, roots, &before)?,
            None => self.shadow.forget_translations(),
        }
        #[cfg(any(debug_assertions, feature = "dd-check"))]
        self.validate()?;
        Ok(swept)
    }

    /// Turns the operation caches on or off.
    pub fn set_caches(&mut self, on: bool) {
        self.caches = on;
        self.cache.clear();
    }

    pub fn levels(&self) -> u32 {
        self.levels
    }

    /// The number of nodes that the sweeps of this arena freed.
    pub fn freed_nodes(&self) -> usize {
        self.freed
    }

    /// The number of nodes that this arena made, without a frozen base. A
    /// node that a sweep freed counts.
    pub fn local_nodes(&self) -> usize {
        self.made + usize::from(self.base.is_none())
    }

    pub(crate) fn generation(&self, index: u32) -> u32 {
        self.generations
            .get((index - self.offset) as usize)
            .copied()
            .unwrap_or(0)
    }

    fn total(&self) -> u32 {
        self.offset + self.nodes.len() as u32
    }

    /// The node at `index`, or a node that is equal to no stored node if
    /// the index is out of the arena.
    fn node_at(&self, index: u32) -> Node {
        if index < self.total() {
            self.node(index)
        } else {
            NO_NODE
        }
    }

    pub(crate) fn node(&self, index: u32) -> Node {
        match &self.base {
            Some(b) if index < self.offset => b.nodes[index as usize],
            _ => self.nodes[(index - self.offset) as usize],
        }
    }

    /// The level of the top variable of `e`. A constant has no variable
    /// and gives `None`.
    pub fn top(&self, e: Edge) -> Result<Option<u32>, DdError> {
        self.check_edges(&[e])?;
        Ok(self.top_level(e))
    }

    pub(crate) fn top_level(&self, e: Edge) -> Option<u32> {
        let l = self.level(e);
        (l != TERMINAL_LEVEL).then_some(l)
    }

    /// The top level of `e`, its 0 child and its 1 child, with the complement
    /// flag of `e` applied to the children. A constant gives `None`.
    pub fn branch(&self, e: Edge) -> Result<Option<(u32, Edge, Edge)>, DdError> {
        self.check_edges(&[e])?;
        Ok(self.top_level(e).map(|l| {
            let (lo, hi) = self.cofactors(e, l);
            (l, lo, hi)
        }))
    }

    pub(crate) fn level(&self, e: Edge) -> u32 {
        self.node(e.index()).level
    }

    /// The 0 child and the 1 child of `e` at `level`.
    pub(crate) fn cofactors(&self, e: Edge, level: u32) -> (Edge, Edge) {
        let n = self.node(e.index());
        if n.level == level {
            let c = e.is_complement();
            (n.lo.xor_complement(c), n.hi.xor_complement(c))
        } else {
            (e, e)
        }
    }

    /// The only node constructor. It applies the canonical form and checks
    /// the level order.
    fn mk(&mut self, level: u32, lo: Edge, hi: Edge) -> Result<Edge, DdError> {
        if lo == hi {
            return Ok(lo);
        }
        let c = hi.is_complement();
        let (lo, hi) = (lo.xor_complement(c), hi.xor_complement(c));
        if self.level(lo) <= level || self.level(hi) <= level {
            return Err(broken(&format!(
                "a child of a new node at level {level} is not at a higher level"
            )));
        }
        let n = Node { level, lo, hi };
        let h = node_hash(&n);
        if let Some(b) = &self.base
            && let Probe::Found(i) = b.unique.probe(&n, h, |j| b.nodes[j as usize])
        {
            return Ok(Edge::new(i, c));
        }
        self.restore_unique();
        if self.unique.full()
            && let Some(i) = self.probe_full(&n, h)?
        {
            return Ok(Edge::new(i, c));
        }
        let slot = match self.unique.probe(&n, h, |j| self.node(j)) {
            Probe::Found(i) => return Ok(Edge::new(i, c)),
            Probe::Empty(slot) => slot,
        };
        self.check_insert()?;
        let free = if self.reuse { self.free.pop() } else { None };
        let i = match free {
            Some(i) => {
                self.nodes[(i - self.offset) as usize] = n;
                #[cfg(any(debug_assertions, feature = "dd-check"))]
                self.reused.push(i);
                i
            }
            None => {
                let i = self.total();
                if i > Edge::MAX_INDEX {
                    return Err(broken("the arena is full"));
                }
                self.nodes.push(n);
                i
            }
        };
        self.made += 1;
        self.unique.fill(slot, i);
        Ok(Edge::new(i, c))
    }

    fn cached(&self, k: &Key, neg: bool) -> Option<Edge> {
        if !self.caches {
            return None;
        }
        self.cache.get(k).map(|r| r.xor_complement(neg))
    }

    fn store(&mut self, k: Key, neg: bool, r: Edge) {
        if self.caches {
            self.cache.insert(k, r.xor_complement(neg));
        }
    }

    fn check_level(&self, level: u32) -> Result<(), DdError> {
        if level < self.levels {
            Ok(())
        } else {
            Err(DdError::LevelOutOfRange {
                level,
                levels: self.levels,
            })
        }
    }

    fn check_edges(&self, es: &[Edge]) -> Result<(), DdError> {
        let total = self.total();
        match es
            .iter()
            .find(|e| e.index() >= total || self.node(e.index()).level == FREE_LEVEL)
        {
            Some(e) => Err(broken(&format!("edge {e:?} is not in this arena"))),
            None => Ok(()),
        }
    }

    /// Validates the new nodes in debug builds and with the feature
    /// `dd-check`, and compares the result with the plain BDD with the
    /// feature `dd-shadow`.
    #[allow(unused_variables)]
    fn post(&mut self, op: ShadowOp, r: Edge) -> Result<Edge, DdError> {
        #[cfg(any(debug_assertions, feature = "dd-check"))]
        self.validate_new()?;
        #[cfg(feature = "dd-shadow")]
        if self.shadow_on {
            crate::plain::Shadow::check(self, op, r)?;
        }
        Ok(r)
    }

    /// Checks the nodes that were added since the last check.
    fn validate_new(&mut self) -> Result<(), DdError> {
        self.restore_unique();
        let total = self.total();
        let reused: Vec<usize> = std::mem::take(&mut self.reused)
            .into_iter()
            .map(|i| (i - self.offset) as usize)
            .filter(|&k| k < self.checked)
            .collect();
        for i in reused.into_iter().chain(self.checked..self.nodes.len()) {
            let index = self.offset + i as u32;
            let n = self.nodes[i];
            if n.level == FREE_LEVEL {
                continue;
            }
            check_node(self.levels, index, &n, total, |c| self.node(c).level)?;
            if self.unique.get(&n, |j| self.node_at(j)) != Some(index) {
                return Err(broken(&format!("node {index} is not in the unique table")));
            }
            if let Some(b) = &self.base
                && b.unique.get(&n, |j| b.node_at(j)).is_some()
            {
                return Err(broken(&format!(
                    "node {index} is a duplicate of a frozen node"
                )));
            }
        }
        self.checked = self.nodes.len();
        if self.unique.len() + usize::from(self.base.is_none()) + self.free.len()
            != self.nodes.len()
        {
            return Err(broken("the unique table does not agree with the arena"));
        }
        Ok(())
    }

    /// Checks all nodes of this arena: the node form, the level order, no
    /// duplicate node, the unique table, and no edge out of the arena.
    pub fn validate(&mut self) -> Result<(), DdError> {
        if self.base.is_none() && self.nodes.first() != Some(&TERMINAL) {
            return Err(broken("node 0 is not the terminal node"));
        }
        self.checked = usize::from(self.base.is_none());
        self.reused.clear();
        self.validate_new()
    }

    // ------------------------------------------------------------ variables

    /// The function that is true where the variable at `level` is 1.
    pub fn var(&mut self, level: u32) -> Result<Edge, DdError> {
        self.check_level(level)?;
        let r = self.mk(level, Edge::FALSE, Edge::TRUE)?;
        self.post(ShadowOp::Var(level), r)
    }

    /// The node of the variable at `level` with the 0 child `lo` and the 1
    /// child `hi`: the function `if x then hi else lo`. Each child is a
    /// constant or has its top level below `level`. A walk that builds a
    /// function from its leaves up makes only the nodes of the result.
    pub fn mk_node(&mut self, level: u32, lo: Edge, hi: Edge) -> Result<Edge, DdError> {
        self.check_level(level)?;
        self.check_edges(&[lo, hi])?;
        let r = self.mk(level, lo, hi)?;
        self.post(ShadowOp::Node(level, lo, hi), r)
    }

    /// The conjunction of the variables at `levels`, for [`Dd::exists`] and
    /// [`Dd::and_exists`].
    pub fn cube(&mut self, levels: &[u32]) -> Result<Edge, DdError> {
        let mut ls = levels.to_vec();
        ls.sort_unstable();
        ls.dedup();
        let mut acc = Edge::TRUE;
        for &l in ls.iter().rev() {
            self.check_level(l)?;
            acc = self.mk(l, Edge::FALSE, acc)?;
        }
        self.cubes.insert(acc, ());
        self.post(ShadowOp::Cube(ls), acc)
    }

    /// The conjunction of literals. Each pair is a level and the value of
    /// its variable. Two pairs with one level and different values give
    /// false.
    pub fn literals(&mut self, lits: &[(u32, bool)]) -> Result<Edge, DdError> {
        let mut ls = lits.to_vec();
        ls.sort_unstable();
        ls.dedup();
        for &(l, _) in &ls {
            self.check_level(l)?;
        }
        if ls.windows(2).any(|w| w[0].0 == w[1].0) {
            return self.post(ShadowOp::Literals(ls), Edge::FALSE);
        }
        let mut acc = Edge::TRUE;
        for &(l, v) in ls.iter().rev() {
            acc = if v {
                self.mk(l, Edge::FALSE, acc)?
            } else {
                self.mk(l, acc, Edge::FALSE)?
            };
        }
        self.post(ShadowOp::Literals(ls), acc)
    }

    /// The function of `e` in the arena `from`, made in this arena. The two
    /// arenas must have the same number of levels. A node of a frozen arena
    /// that both arenas read stays as it is.
    pub(crate) fn import(
        &mut self,
        from: &Dd,
        e: Edge,
        imports: &mut Imports,
    ) -> Result<Edge, DdError> {
        from.check_edges(&[e])?;
        if from.levels != self.levels {
            return Err(broken("the two arenas have different numbers of levels"));
        }
        let shared = match (&self.base, &from.base) {
            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => from.offset,
            _ => 1,
        };
        let Imports { done, stack } = imports;
        stack.clear();
        stack.push(e.index());
        while let Some(&i) = stack.last() {
            if i < shared || done.contains_key(&i) {
                stack.pop();
                continue;
            }
            let n = from.node(i);
            let depth = stack.len();
            for c in [n.lo.index(), n.hi.index()] {
                if c >= shared && !done.contains_key(&c) {
                    stack.push(c)
                }
            }
            if stack.len() != depth {
                continue;
            }
            stack.pop();
            let get = |c: Edge| -> Edge {
                let r = if c.index() < shared {
                    c.regular()
                } else {
                    done[&c.index()]
                };
                r.xor_complement(c.is_complement())
            };
            let (lo, hi) = (get(n.lo), get(n.hi));
            let r = self.mk(n.level, lo, hi)?;
            done.insert(i, r);
        }
        let r = if e.index() < shared {
            e.regular()
        } else {
            done[&e.index()]
        };
        self.post(ShadowOp::Import, r.xor_complement(e.is_complement()))
    }

    // ------------------------------------------------------------ boolean

    pub fn and(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        self.check_edges(&[a, b])?;
        let r = self.and_rec(a, b)?;
        self.post(ShadowOp::And(a, b), r)
    }

    pub fn or(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        self.check_edges(&[a, b])?;
        let r = self.or_rec(a, b)?;
        self.post(ShadowOp::Or(a, b), r)
    }

    pub fn xor(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        self.check_edges(&[a, b])?;
        let r = self.xor_rec(a, b)?;
        self.post(ShadowOp::Xor(a, b), r)
    }

    /// The set difference `a and not b`.
    pub fn diff(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        self.check_edges(&[a, b])?;
        let r = self.and_rec(a, b.not())?;
        self.post(ShadowOp::Diff(a, b), r)
    }

    /// If `f` then `g` else `h`.
    pub fn ite(&mut self, f: Edge, g: Edge, h: Edge) -> Result<Edge, DdError> {
        self.check_edges(&[f, g, h])?;
        let r = self.ite_rec(f, g, h)?;
        self.post(ShadowOp::Ite(f, g, h), r)
    }

    // ------------------------------------------------------------ quantifiers

    /// The first variable of the cube `c` at or below `level`.
    fn skip_cube(&self, mut c: Edge, level: u32) -> Edge {
        while !c.is_constant() && self.level(c) < level {
            c = self.cofactors(c, self.level(c)).1;
        }
        c
    }

    /// The existential quantification of `f` over the variables of the cube
    /// `cube`.
    pub fn exists(&mut self, f: Edge, cube: Edge) -> Result<Edge, DdError> {
        self.check_edges(&[f, cube])?;
        self.check_cube(cube)?;
        let r = self.exists_rec(f, cube)?;
        self.post(ShadowOp::Exists(f, cube), r)
    }

    /// The existential quantification of `f and g` over the variables of the
    /// cube `cube`, in one pass.
    pub fn and_exists(&mut self, f: Edge, g: Edge, cube: Edge) -> Result<Edge, DdError> {
        self.check_edges(&[f, g, cube])?;
        self.check_cube(cube)?;
        let r = self.and_exists_rec(f, g, cube)?;
        self.post(ShadowOp::AndExists(f, g, cube), r)
    }

    /// Checks that `c` is a conjunction of positive variables.
    fn check_cube(&mut self, cube: Edge) -> Result<(), DdError> {
        if cube == Edge::TRUE || self.cubes.contains_key(&cube) {
            return Ok(());
        }
        let mut c = cube;
        while !c.is_constant() {
            let n = self.node(c.index());
            if c.is_complement() || n.lo != Edge::FALSE {
                return Err(broken("the cube is not a conjunction of variables"));
            }
            c = n.hi;
        }
        if c == Edge::TRUE {
            self.cubes.insert(cube, ());
            Ok(())
        } else {
            Err(broken("the cube is false"))
        }
    }

    // ------------------------------------------------------------ rename

    /// Registers a level map. Each pair moves the variable of the first level
    /// to the second level. Levels that no pair names stay. The map must be
    /// injective.
    pub fn map(&mut self, pairs: &[(u32, u32)]) -> Result<MapId, DdError> {
        let mut m: Vec<u32> = (0..self.levels).collect();
        for &(from, to) in pairs {
            self.check_level(from)?;
            self.check_level(to)?;
            m[from as usize] = to;
        }
        let mut seen = vec![false; self.levels as usize];
        for &t in &m {
            if seen[t as usize] {
                return Err(broken("the level map is not injective"));
            }
            seen[t as usize] = true;
        }
        let mut high = 0;
        let far = m.iter().any(|&t| {
            high = high.max(t);
            far_above(t, high)
        });
        let id = u32::try_from(self.maps.len()).map_err(|_| broken("too many level maps"))?;
        self.far.push(far);
        self.maps.push(m);
        Ok(MapId(id))
    }

    #[cfg(feature = "dd-shadow")]
    pub(crate) fn map_levels(&self, map: MapId) -> &[u32] {
        &self.maps[map.0 as usize]
    }

    /// The function with each variable moved by the level map `map`.
    ///
    /// A map that moves a level far above the image of a level above it
    /// renames by cuts.
    pub fn rename(&mut self, f: Edge, map: MapId) -> Result<Edge, DdError> {
        self.check_edges(&[f])?;
        if map.0 as usize >= self.maps.len() {
            return Err(broken("the level map is not registered"));
        }
        let r = if self.far[map.0 as usize] {
            self.rename_cut(f, map)?
        } else {
            self.rename_rec(f, map)?
        };
        self.post(ShadowOp::Rename(f, map), r)
    }

    /// The rename of `f` by cuts. The cuts are the levels of the support of
    /// `f` whose image lies more than [`NEAR`] levels above the highest
    /// image of the levels above them since the last cut. With no cut, or
    /// with more than [`MAX_CUTS`] cuts, it is the rename of
    /// [`Dd::rename_rec`].
    fn rename_cut(&mut self, f: Edge, map: MapId) -> Result<Edge, DdError> {
        if f.is_constant() {
            return Ok(f);
        }
        let support = self.support(f);
        let m = &self.maps[map.0 as usize];
        let mut cuts = Vec::new();
        let mut high = None;
        for l in support {
            let t = m[l as usize];
            match high {
                Some(h) if far_above(t, h) => {
                    cuts.push(l);
                    high = Some(t);
                }
                Some(h) => high = Some(t.max(h)),
                None => high = Some(t),
            }
        }
        if cuts.is_empty() || cuts.len() > MAX_CUTS {
            return self.rename_rec(f, map);
        }
        let mut memo = Map::default();
        self.cut_rec(f, map, &cuts, &mut memo)
    }

    /// The rename of `f` with the cuts `cuts`. The part of `f` above the
    /// first cut below its top level reaches the edges at or below the cut,
    /// its leaves. `f` is the disjunction over the leaves of the indicator
    /// of the paths of the upper part to the leaf and the leaf, and the
    /// rename of `f` is the disjunction of their renames. The upper part
    /// lies between 2 cuts, so the rename of an indicator is near the
    /// order. The recursion goes one cut deeper for each leaf. With more
    /// than [`MAX_LEAVES`] leaves, it is the rename of [`Dd::rename_rec`].
    fn cut_rec(
        &mut self,
        f: Edge,
        map: MapId,
        cuts: &[u32],
        memo: &mut Map<Edge, Edge>,
    ) -> Result<Edge, DdError> {
        if f.is_constant() {
            return Ok(f);
        }
        let neg = f.is_complement();
        let f = f.regular();
        if let Some(&r) = memo.get(&f) {
            return Ok(r.xor_complement(neg));
        }
        let (key, _) = key(Op::Rename, f, Edge::TRUE, map.0);
        if let Some(r) = self.cached(&key, false) {
            memo.insert(f, r);
            return Ok(r.xor_complement(neg));
        }
        let top = self.level(f);
        let i = cuts.partition_point(|&c| c <= top);
        let r = match cuts.get(i) {
            None => self.rename_rec(f, map)?,
            Some(&cut) => {
                let leaves = self.leaves(f, cut);
                if leaves.len() > MAX_LEAVES {
                    self.rename_rec(f, map)?
                } else {
                    let inds = self.indicators(f, cut, &leaves)?;
                    let mut acc = Edge::FALSE;
                    for (g, ind) in leaves.into_iter().zip(inds) {
                        if g == Edge::FALSE || ind == Edge::FALSE {
                            continue;
                        }
                        let c = self.rename_rec(ind, map)?;
                        let g = self.cut_rec(g, map, &cuts[i + 1..], memo)?;
                        let part = self.and_rec(c, g)?;
                        acc = self.or_rec(acc, part)?;
                    }
                    acc
                }
            }
        };
        self.store(key, false, r);
        memo.insert(f, r);
        Ok(r.xor_complement(neg))
    }

    /// The levels of the support of `f`, in order.
    fn support(&self, f: Edge) -> Vec<u32> {
        let mut seen: Map<u32, ()> = Map::default();
        let mut levels = vec![false; self.levels as usize];
        let mut stack = vec![f.index()];
        while let Some(i) = stack.pop() {
            if i == 0 || seen.insert(i, ()).is_some() {
                continue;
            }
            let n = self.node(i);
            levels[n.level as usize] = true;
            stack.push(n.lo.index());
            stack.push(n.hi.index());
        }
        (0..self.levels).filter(|&l| levels[l as usize]).collect()
    }

    /// The edges at or below the level `cut` that the paths of `f` reach,
    /// with their complement flags, in the order of a walk that takes the 0
    /// child first.
    fn leaves(&self, f: Edge, cut: u32) -> Vec<Edge> {
        let mut seen: Map<Edge, ()> = Map::default();
        let mut found: Map<Edge, ()> = Map::default();
        let mut out = Vec::new();
        let mut stack = vec![f];
        while let Some(e) = stack.pop() {
            let l = self.level(e);
            if l >= cut {
                if found.insert(e, ()).is_none() {
                    out.push(e);
                }
                continue;
            }
            if seen.insert(e, ()).is_some() {
                continue;
            }
            let (lo, hi) = self.cofactors(e, l);
            stack.push(hi);
            stack.push(lo);
        }
        out
    }

    /// For each leaf of `leaves`, the function of the levels above `cut` that
    /// is true where the path of `f` reaches that leaf, computed in one pass.
    fn indicators(&mut self, f: Edge, cut: u32, leaves: &[Edge]) -> Result<Vec<Edge>, DdError> {
        let mut leaf_idx: Map<Edge, usize> = Map::default();
        for (i, &g) in leaves.iter().enumerate() {
            if g != Edge::FALSE {
                leaf_idx.insert(g, i);
            }
        }
        let mut done: Map<Edge, Vec<(usize, Edge)>> = Map::default();
        let mut stack = vec![f];
        while let Some(&e) = stack.last() {
            let l = self.level(e);
            if l >= cut {
                let entry = match leaf_idx.get(&e) {
                    Some(&idx) => vec![(idx, Edge::TRUE)],
                    None => Vec::new(),
                };
                done.insert(e, entry);
                stack.pop();
                continue;
            }
            if done.contains_key(&e) {
                stack.pop();
                continue;
            }
            let (lo, hi) = self.cofactors(e, l);
            let has_lo = done.contains_key(&lo);
            let has_hi = done.contains_key(&hi);
            if has_lo && has_hi {
                let a = done[&lo].clone();
                let b = done[&hi].clone();
                let mut merged = Vec::with_capacity(a.len().max(b.len()));
                let (mut ia, mut ib) = (0, 0);
                while ia < a.len() || ib < b.len() {
                    let (idx, le, he) = match (a.get(ia), b.get(ib)) {
                        (Some(&(ka, va)), Some(&(kb, vb))) if ka == kb => {
                            ia += 1;
                            ib += 1;
                            (ka, va, vb)
                        }
                        (Some(&(ka, va)), Some(&(kb, _))) if ka < kb => {
                            ia += 1;
                            (ka, va, Edge::FALSE)
                        }
                        (Some(&(ka, va)), None) => {
                            ia += 1;
                            (ka, va, Edge::FALSE)
                        }
                        (_, Some(&(kb, vb))) => {
                            ib += 1;
                            (kb, Edge::FALSE, vb)
                        }
                        (None, None) => break,
                    };
                    let r = self.mk(l, le, he)?;
                    if r != Edge::FALSE {
                        merged.push((idx, r));
                    }
                }
                done.insert(e, merged);
                stack.pop();
            } else {
                if !has_hi {
                    stack.push(hi);
                }
                if !has_lo {
                    stack.push(lo);
                }
            }
        }
        let mut out = vec![Edge::FALSE; leaves.len()];
        if let Some(entries) = done.get(&f) {
            for &(idx, r) in entries {
                out[idx] = r;
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------ evaluator

    fn and_rec(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        self.run(Call::And(a, b))
    }

    fn or_rec(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        Ok(self.run(Call::And(a.not(), b.not()))?.not())
    }

    fn ite_rec(&mut self, f: Edge, g: Edge, h: Edge) -> Result<Edge, DdError> {
        self.run(Call::Ite(f, g, h))
    }

    fn xor_rec(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        self.run(Call::Xor(a, b))
    }

    fn exists_rec(&mut self, f: Edge, cube: Edge) -> Result<Edge, DdError> {
        self.run(Call::Exists(f, cube))
    }

    fn and_exists_rec(&mut self, f: Edge, g: Edge, cube: Edge) -> Result<Edge, DdError> {
        self.run(Call::AndExists(f, g, cube))
    }

    fn rename_rec(&mut self, f: Edge, map: MapId) -> Result<Edge, DdError> {
        self.run(Call::Rename(f, map))
    }

    /// Runs one operation with an explicit task stack, so that the depth of
    /// a diagram does not use the thread stack.
    fn run(&mut self, call: Call) -> Result<Edge, DdError> {
        let mut tasks = std::mem::take(&mut self.tasks);
        let mut vals = std::mem::take(&mut self.vals);
        tasks.clear();
        vals.clear();
        tasks.push(Task::Call(call));
        let r = self.eval_tasks(&mut tasks, &mut vals);
        self.tasks = tasks;
        self.vals = vals;
        r
    }

    fn eval_tasks(&mut self, tasks: &mut Vec<Task>, vals: &mut Vec<Edge>) -> Result<Edge, DdError> {
        while let Some(t) = tasks.pop() {
            match t {
                Task::Call(c) => self.step(c, tasks, vals)?,
                Task::Node { level, done } => {
                    let hi = pop(vals)?;
                    let lo = pop(vals)?;
                    let r = self.mk(level, lo, hi)?;
                    vals.push(self.finish(done, r));
                }
                Task::Store(done) => {
                    let r = pop(vals)?;
                    vals.push(self.finish(done, r));
                }
                Task::Or => {
                    let y = pop(vals)?;
                    let x = pop(vals)?;
                    tasks.push(Task::Not);
                    tasks.push(Task::Call(Call::And(x.not(), y.not())));
                }
                Task::Not => {
                    let r = pop(vals)?;
                    vals.push(r.not());
                }
                Task::Quant { done, second } => {
                    let r0 = pop(vals)?;
                    if r0 == Edge::TRUE {
                        vals.push(self.finish(done, Edge::TRUE));
                    } else {
                        vals.push(r0);
                        tasks.push(Task::Store(done));
                        tasks.push(Task::Or);
                        tasks.push(Task::Call(second));
                    }
                }
                Task::Rename { level, done } => {
                    let hi = pop(vals)?;
                    let lo = pop(vals)?;
                    if self.level(lo) > level && self.level(hi) > level {
                        let r = self.mk(level, lo, hi)?;
                        vals.push(self.finish(done, r));
                    } else {
                        tasks.push(Task::Store(done));
                        tasks.push(Task::Call(Call::Insert(level, lo, hi)));
                    }
                }
            }
        }
        let r = pop(vals)?;
        if vals.is_empty() {
            Ok(r)
        } else {
            Err(broken("the evaluator ended with more than one value"))
        }
    }

    /// Stores a result in the cache and gives the value for the caller.
    fn finish(&mut self, done: Done, r: Edge) -> Edge {
        if done.regular {
            // `r` is the result for the regular operands.
            self.store(done.key, false, r);
            r.xor_complement(done.neg)
        } else {
            self.store(done.key, done.neg, r);
            r
        }
    }

    /// The first step of one call: a terminal case, a cache hit, or the
    /// tasks for its children.
    fn step(
        &mut self,
        c: Call,
        tasks: &mut Vec<Task>,
        vals: &mut Vec<Edge>,
    ) -> Result<(), DdError> {
        match c {
            Call::And(a, b) => {
                if a == Edge::FALSE || b == Edge::FALSE || a == b.not() {
                    vals.push(Edge::FALSE);
                } else if a == Edge::TRUE || a == b {
                    vals.push(b);
                } else if b == Edge::TRUE {
                    vals.push(a);
                } else {
                    let (key, neg) = key(Op::And, a, b, 0);
                    if let Some(r) = self.cached(&key, neg) {
                        vals.push(r);
                        return Ok(());
                    }
                    let top = self.level(a).min(self.level(b));
                    let (a0, a1) = self.cofactors(a, top);
                    let (b0, b1) = self.cofactors(b, top);
                    let done = Done {
                        key,
                        neg,
                        regular: false,
                    };
                    tasks.push(Task::Node { level: top, done });
                    tasks.push(Task::Call(Call::And(a1, b1)));
                    tasks.push(Task::Call(Call::And(a0, b0)));
                }
            }
            Call::Xor(a, b) => {
                if a == b {
                    vals.push(Edge::FALSE);
                } else if a == b.not() {
                    vals.push(Edge::TRUE);
                } else if a.is_constant() {
                    vals.push(b.xor_complement(a == Edge::TRUE));
                } else if b.is_constant() {
                    vals.push(a.xor_complement(b == Edge::TRUE));
                } else {
                    let (key, neg) = key(Op::Xor, a, b, 0);
                    if let Some(r) = self.cached(&key, neg) {
                        vals.push(r);
                        return Ok(());
                    }
                    let (a, b) = (a.regular(), b.regular());
                    let top = self.level(a).min(self.level(b));
                    let (a0, a1) = self.cofactors(a, top);
                    let (b0, b1) = self.cofactors(b, top);
                    let done = Done {
                        key,
                        neg,
                        regular: true,
                    };
                    tasks.push(Task::Node { level: top, done });
                    tasks.push(Task::Call(Call::Xor(a1, b1)));
                    tasks.push(Task::Call(Call::Xor(a0, b0)));
                }
            }
            Call::Ite(mut f, mut g, mut h) => {
                if f == Edge::TRUE {
                    vals.push(g);
                    return Ok(());
                }
                if f == Edge::FALSE {
                    vals.push(h);
                    return Ok(());
                }
                if f == g {
                    g = Edge::TRUE;
                } else if f == g.not() {
                    g = Edge::FALSE;
                }
                if f == h {
                    h = Edge::FALSE;
                } else if f == h.not() {
                    h = Edge::TRUE;
                }
                if g == h {
                    vals.push(g);
                    return Ok(());
                }
                if g == Edge::TRUE && h == Edge::FALSE {
                    vals.push(f);
                    return Ok(());
                }
                if g == Edge::FALSE && h == Edge::TRUE {
                    vals.push(f.not());
                    return Ok(());
                }
                if h == Edge::FALSE {
                    tasks.push(Task::Call(Call::And(f, g)));
                    return Ok(());
                }
                if g == Edge::FALSE {
                    tasks.push(Task::Call(Call::And(f.not(), h)));
                    return Ok(());
                }
                if g == Edge::TRUE {
                    tasks.push(Task::Not);
                    tasks.push(Task::Call(Call::And(f.not(), h.not())));
                    return Ok(());
                }
                if h == Edge::TRUE {
                    tasks.push(Task::Not);
                    tasks.push(Task::Call(Call::And(f, g.not())));
                    return Ok(());
                }
                if f.is_complement() {
                    f = f.regular();
                    std::mem::swap(&mut g, &mut h);
                }
                let neg = g.is_complement();
                if neg {
                    g = g.not();
                    h = h.not();
                }
                let (key, _) = key(Op::Ite, f, g, h.raw());
                if let Some(r) = self.cached(&key, neg) {
                    vals.push(r);
                    return Ok(());
                }
                let top = self.level(f).min(self.level(g)).min(self.level(h));
                let (f0, f1) = self.cofactors(f, top);
                let (g0, g1) = self.cofactors(g, top);
                let (h0, h1) = self.cofactors(h, top);
                let done = Done {
                    key,
                    neg,
                    regular: true,
                };
                tasks.push(Task::Node { level: top, done });
                tasks.push(Task::Call(Call::Ite(f1, g1, h1)));
                tasks.push(Task::Call(Call::Ite(f0, g0, h0)));
            }
            Call::Exists(f, cube) => {
                if f.is_constant() {
                    vals.push(f);
                    return Ok(());
                }
                let lf = self.level(f);
                let c = self.skip_cube(cube, lf);
                if c.is_constant() {
                    vals.push(f);
                    return Ok(());
                }
                let (key, neg) = key(Op::Exists, f, c, 0);
                if let Some(r) = self.cached(&key, neg) {
                    vals.push(r);
                    return Ok(());
                }
                let (f0, f1) = self.cofactors(f, lf);
                let done = Done {
                    key,
                    neg,
                    regular: false,
                };
                if self.level(c) == lf {
                    let rest = self.cofactors(c, lf).1;
                    tasks.push(Task::Quant {
                        done,
                        second: Call::Exists(f1, rest),
                    });
                    tasks.push(Task::Call(Call::Exists(f0, rest)));
                } else {
                    tasks.push(Task::Node { level: lf, done });
                    tasks.push(Task::Call(Call::Exists(f1, c)));
                    tasks.push(Task::Call(Call::Exists(f0, c)));
                }
            }
            Call::AndExists(f, g, cube) => {
                if f == Edge::FALSE || g == Edge::FALSE || f == g.not() {
                    vals.push(Edge::FALSE);
                    return Ok(());
                }
                if f == Edge::TRUE || f == g {
                    tasks.push(Task::Call(Call::Exists(g, cube)));
                    return Ok(());
                }
                if g == Edge::TRUE {
                    tasks.push(Task::Call(Call::Exists(f, cube)));
                    return Ok(());
                }
                let top = self.level(f).min(self.level(g));
                let c = self.skip_cube(cube, top);
                if c.is_constant() {
                    tasks.push(Task::Call(Call::And(f, g)));
                    return Ok(());
                }
                let (key, neg) = key(Op::AndExists, f, g, c.raw());
                if let Some(r) = self.cached(&key, neg) {
                    vals.push(r);
                    return Ok(());
                }
                let (f0, f1) = self.cofactors(f, top);
                let (g0, g1) = self.cofactors(g, top);
                let done = Done {
                    key,
                    neg,
                    regular: false,
                };
                if self.level(c) == top {
                    let rest = self.cofactors(c, top).1;
                    tasks.push(Task::Quant {
                        done,
                        second: Call::AndExists(f1, g1, rest),
                    });
                    tasks.push(Task::Call(Call::AndExists(f0, g0, rest)));
                } else {
                    tasks.push(Task::Node { level: top, done });
                    tasks.push(Task::Call(Call::AndExists(f1, g1, c)));
                    tasks.push(Task::Call(Call::AndExists(f0, g0, c)));
                }
            }
            Call::Insert(level, lo, hi) => {
                if lo == hi {
                    vals.push(lo);
                    return Ok(());
                }
                let (ll, lh) = (self.level(lo), self.level(hi));
                if ll > level && lh > level {
                    let r = self.mk(level, lo, hi)?;
                    vals.push(r);
                    return Ok(());
                }
                let (key, neg) = key(Op::Insert, lo, hi, level);
                if let Some(r) = self.cached(&key, neg) {
                    vals.push(r);
                    return Ok(());
                }
                let top = ll.min(lh);
                let done = Done {
                    key,
                    neg,
                    regular: false,
                };
                if top == level {
                    let lo0 = self.cofactors(lo, level).0;
                    let hi1 = self.cofactors(hi, level).1;
                    let r = self.mk(level, lo0, hi1)?;
                    vals.push(self.finish(done, r));
                    return Ok(());
                }
                let (l0, l1) = self.cofactors(lo, top);
                let (h0, h1) = self.cofactors(hi, top);
                tasks.push(Task::Node { level: top, done });
                tasks.push(Task::Call(Call::Insert(level, l1, h1)));
                tasks.push(Task::Call(Call::Insert(level, l0, h0)));
            }
            Call::Rename(f, map) => {
                if f.is_constant() {
                    vals.push(f);
                    return Ok(());
                }
                let (key, neg) = key(Op::Rename, f, Edge::TRUE, map.0);
                if let Some(r) = self.cached(&key, neg) {
                    vals.push(r);
                    return Ok(());
                }
                let n = self.node(f.index());
                let level = self.maps[map.0 as usize][n.level as usize];
                let done = Done {
                    key,
                    neg,
                    regular: true,
                };
                tasks.push(Task::Rename { level, done });
                tasks.push(Task::Call(Call::Rename(n.hi, map)));
                tasks.push(Task::Call(Call::Rename(n.lo, map)));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ queries

    /// The value of `f` for an assignment of the variables.
    pub fn eval(&self, f: Edge, assignment: impl Fn(u32) -> bool) -> Result<bool, DdError> {
        self.check_edges(&[f])?;
        let mut e = f;
        while !e.is_constant() {
            let l = self.level(e);
            let (lo, hi) = self.cofactors(e, l);
            e = if assignment(l) { hi } else { lo };
        }
        Ok(e == Edge::TRUE)
    }

    /// True if every assignment that makes `f` true also satisfies every
    /// literal in `lits`. Allocates no diagram nodes.
    pub fn all_satisfy_lits(&self, f: Edge, lits: &[(u32, bool)]) -> Result<bool, DdError> {
        self.check_edges(&[f])?;
        let mut ls = lits.to_vec();
        ls.sort_unstable();
        ls.dedup();
        for &(l, _) in &ls {
            self.check_level(l)?;
        }
        if f == Edge::FALSE {
            return Ok(true);
        }
        if ls.windows(2).any(|w| w[0].0 == w[1].0) {
            return Ok(false);
        }
        if ls.is_empty() {
            return Ok(true);
        }
        let mut seen: Map<Edge, ()> = Map::default();
        let mut branched = false;
        let mut stack: Vec<(Edge, usize)> = vec![(f, 0)];
        while let Some((e, ci)) = stack.pop() {
            if ci == ls.len() {
                continue;
            }
            if e == Edge::FALSE {
                continue;
            }
            if e == Edge::TRUE {
                return Ok(false);
            }
            let top = self.level(e);
            if top > ls[ci].0 {
                return Ok(false);
            }
            if branched && seen.insert(e, ()).is_some() {
                continue;
            }
            if top == ls[ci].0 {
                let (lo, hi) = self.cofactors(e, top);
                let (good, bad) = if ls[ci].1 { (hi, lo) } else { (lo, hi) };
                if bad != Edge::FALSE {
                    return Ok(false);
                }
                if good != Edge::FALSE {
                    stack.push((good, ci + 1));
                }
            } else {
                let (lo, hi) = self.cofactors(e, top);
                if lo != Edge::FALSE && hi != Edge::FALSE {
                    branched = true;
                }
                if hi != Edge::FALSE {
                    stack.push((hi, ci));
                }
                if lo != Edge::FALSE {
                    stack.push((lo, ci));
                }
            }
        }
        Ok(true)
    }

    /// True if at least one assignment that makes `f` true also satisfies
    /// every literal in `lits`. Allocates no diagram nodes.
    pub fn any_satisfies_lits(&self, f: Edge, lits: &[(u32, bool)]) -> Result<bool, DdError> {
        self.check_edges(&[f])?;
        let mut ls = lits.to_vec();
        ls.sort_unstable();
        ls.dedup();
        for &(l, _) in &ls {
            self.check_level(l)?;
        }
        if f == Edge::FALSE || ls.windows(2).any(|w| w[0].0 == w[1].0) {
            return Ok(false);
        }
        if ls.is_empty() {
            return Ok(true);
        }
        let mut seen: Map<Edge, ()> = Map::default();
        let mut branched = false;
        let mut stack: Vec<(Edge, usize)> = vec![(f, 0)];
        while let Some((e, mut ci)) = stack.pop() {
            if e == Edge::FALSE {
                continue;
            }
            let top = self.level(e);
            while ci < ls.len() && ls[ci].0 < top {
                ci += 1;
            }
            if ci == ls.len() || e == Edge::TRUE {
                return Ok(true);
            }
            if branched && seen.insert(e, ()).is_some() {
                continue;
            }
            if top == ls[ci].0 {
                let (lo, hi) = self.cofactors(e, top);
                let next = if ls[ci].1 { hi } else { lo };
                if next != Edge::FALSE {
                    stack.push((next, ci + 1));
                }
            } else {
                let (lo, hi) = self.cofactors(e, top);
                if lo != Edge::FALSE && hi != Edge::FALSE {
                    branched = true;
                }
                if hi != Edge::FALSE {
                    stack.push((hi, ci));
                }
                if lo != Edge::FALSE {
                    stack.push((lo, ci));
                }
            }
        }
        Ok(false)
    }

    /// The smallest level `l < self.levels` of the form `offset + k * stride`
    /// with `k >= 0` for which `f` has at least one satisfying assignment
    /// with `l = 0` and at least one with `l = 1`. Allocates no diagram
    /// nodes.
    pub fn first_split_level(
        &self,
        f: Edge,
        stride: u32,
        offset: u32,
    ) -> Result<Option<u32>, DdError> {
        self.check_edges(&[f])?;
        if f == Edge::FALSE || stride == 0 || offset >= self.levels {
            return Ok(None);
        }
        if f == Edge::TRUE {
            return Ok(Some(offset));
        }
        let n_slots = ((self.levels - offset - 1) / stride + 1) as usize;
        let mut can_zero = vec![false; n_slots];
        let mut can_one = vec![false; n_slots];
        let mut min_split = n_slots;
        let mark_skipped = |lo_lvl: u32, hi_lvl: u32, min_split: &mut usize| {
            let first_slot = if lo_lvl <= offset {
                0
            } else {
                (lo_lvl - offset).div_ceil(stride) as usize
            };
            if first_slot < *min_split {
                let first_l = offset + (first_slot as u32) * stride;
                if first_l < hi_lvl {
                    *min_split = first_slot;
                }
            }
        };
        let root_l = self.level(f);
        mark_skipped(0, root_l, &mut min_split);
        let mut seen: Map<Edge, ()> = Map::default();
        let mut stack = vec![f];
        while let Some(e) = stack.pop() {
            if e.is_constant() || seen.insert(e, ()).is_some() {
                continue;
            }
            let l = self.level(e);
            let cutoff = offset.saturating_add((min_split as u32).saturating_mul(stride));
            if l >= cutoff {
                continue;
            }
            let (lo, hi) = self.cofactors(e, l);
            if l >= offset && (l - offset).is_multiple_of(stride) {
                let slot = ((l - offset) / stride) as usize;
                if lo != Edge::FALSE {
                    can_zero[slot] = true;
                }
                if hi != Edge::FALSE {
                    can_one[slot] = true;
                }
                if can_zero[slot] && can_one[slot] {
                    min_split = min_split.min(slot);
                }
            }
            let next_cutoff = offset.saturating_add((min_split as u32).saturating_mul(stride));
            for child in [lo, hi] {
                if child == Edge::FALSE {
                    continue;
                }
                let child_l = if child.is_constant() {
                    self.levels
                } else {
                    self.level(child)
                };
                mark_skipped(l + 1, child_l, &mut min_split);
                if !child.is_constant() && child_l < next_cutoff {
                    stack.push(child);
                }
            }
        }
        Ok((min_split < n_slots).then(|| offset + (min_split as u32) * stride))
    }

    /// One assignment that makes `f` true, as the levels on one path and
    /// their values. At each node, the 0 child comes first. Levels that are
    /// not in the list can have each value. A false `f` gives `None`.
    pub fn pick_one(&self, f: Edge) -> Result<Option<Vec<(u32, bool)>>, DdError> {
        self.check_edges(&[f])?;
        if f == Edge::FALSE {
            return Ok(None);
        }
        let mut out = Vec::new();
        let mut e = f;
        while !e.is_constant() {
            let l = self.level(e);
            let (lo, hi) = self.cofactors(e, l);
            if lo != Edge::FALSE {
                out.push((l, false));
                e = lo;
            } else {
                out.push((l, true));
                e = hi;
            }
        }
        Ok(Some(out))
    }

    /// The number of assignments of all levels that make `f` true. The
    /// arena must have at most 127 levels.
    pub fn sat_count(&self, f: Edge) -> Result<u128, DdError> {
        self.check_edges(&[f])?;
        if self.levels > 127 {
            return Err(DdError::LevelOutOfRange {
                level: self.levels,
                levels: 128,
            });
        }
        let mut memo: Map<u32, u128> = Map::default();
        let c = self.count_rec(f.regular(), &mut memo);
        let l = self.level_or_end(f);
        let below = 1u128 << (self.levels - l);
        let c = if f.is_complement() { below - c } else { c };
        Ok(c << l)
    }

    fn level_or_end(&self, e: Edge) -> u32 {
        self.level(e).min(self.levels)
    }

    /// The number of assignments of the levels from the level of the
    /// regular edge `e` to the last level that make `e` true.
    fn count_rec(&self, e: Edge, memo: &mut Map<u32, u128>) -> u128 {
        if e.is_constant() {
            return 1;
        }
        if let Some(&c) = memo.get(&e.index()) {
            return c;
        }
        let n = self.node(e.index());
        let mut total = 0;
        for child in [n.lo, n.hi] {
            let cl = self.level_or_end(child);
            let below = 1u128 << (self.levels - cl);
            let c = self.count_rec(child.regular(), memo);
            let c = if child.is_complement() { below - c } else { c };
            total += c << (cl - n.level - 1);
        }
        memo.insert(e.index(), total);
        total
    }

    /// The number of distinct nodes of `f`, with the terminal node.
    pub fn size(&self, f: Edge) -> Result<usize, DdError> {
        self.check_edges(&[f])?;
        let mut seen: Map<u32, ()> = Map::default();
        let mut stack = vec![f.index()];
        while let Some(i) = stack.pop() {
            if seen.insert(i, ()).is_some() {
                continue;
            }
            if i != 0 {
                let n = self.node(i);
                stack.push(n.lo.index());
                stack.push(n.hi.index());
            }
        }
        Ok(seen.len())
    }
}

/// One operation of the evaluator.
#[derive(Clone, Copy, Debug)]
enum Call {
    And(Edge, Edge),
    Xor(Edge, Edge),
    Ite(Edge, Edge, Edge),
    Exists(Edge, Edge),
    AndExists(Edge, Edge, Edge),
    Rename(Edge, MapId),
    /// If the variable at the level then the 1 function else the 0
    /// function: `Insert(level, lo, hi)`.
    Insert(u32, Edge, Edge),
}

/// How a finished result goes into the cache and to the caller.
#[derive(Clone, Copy, Debug)]
struct Done {
    key: Key,
    neg: bool,
    /// True if the result is for the regular operands, and the caller gets
    /// it complemented by `neg`.
    regular: bool,
}

/// One task of the evaluator. The values of finished calls are on a value
/// stack.
#[derive(Clone, Copy, Debug)]
enum Task {
    Call(Call),
    /// Pops the 1 child and the 0 child and makes the node.
    Node {
        level: u32,
        done: Done,
    },
    /// Pops a result and stores it.
    Store(Done),
    /// Pops 2 values and computes their disjunction.
    Or,
    /// Pops a value and complements it.
    Not,
    /// Pops the result of the 0 child of a quantified level. If it is not
    /// true, computes `second` and the disjunction.
    Quant {
        done: Done,
        second: Call,
    },
    /// Pops the renamed 1 child and 0 child and joins them at `level`.
    Rename {
        level: u32,
        done: Done,
    },
}

fn pop(vals: &mut Vec<Edge>) -> Result<Edge, DdError> {
    vals.pop()
        .ok_or_else(|| broken("the evaluator has no value to take"))
}

/// One public operation and its operands, for the shadow check.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) enum ShadowOp {
    Var(u32),
    Node(u32, Edge, Edge),
    Cube(Vec<u32>),
    And(Edge, Edge),
    Or(Edge, Edge),
    Xor(Edge, Edge),
    Diff(Edge, Edge),
    Ite(Edge, Edge, Edge),
    Exists(Edge, Edge),
    AndExists(Edge, Edge, Edge),
    Rename(Edge, MapId),
    Literals(Vec<(u32, bool)>),
    /// A copy from another arena. The shadow check does not apply.
    Import,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_new_node_grows_the_full_unique_table() {
        for n in [128, 1024, 4096] {
            let mut dd = Dd::new(n + 1);
            dd.set_shadow(false);
            let mut vars: Vec<_> = (0..n - 1).map(|i| dd.var(i).unwrap()).collect();
            let slots = 2 * n as usize;
            assert_eq!(dd.unique.slots(), slots);
            assert!(!dd.unique.full());
            vars.push(dd.var(n - 1).unwrap());
            assert!(dd.unique.full());
            for (i, &v) in vars.iter().enumerate() {
                assert_eq!(dd.var(i as u32), Ok(v));
            }
            assert_eq!(dd.unique.slots(), slots);
            let new = dd.var(n).unwrap();
            assert_eq!(dd.unique.slots(), 2 * slots);
            assert_eq!(dd.var(n), Ok(new));
            assert_eq!(dd.unique_entries(), n as usize + 1);
            dd.validate().unwrap();
        }
    }

    #[test]
    fn a_rejected_miss_keeps_the_table_and_existing_edges() {
        let mut dd = Dd::new(6);
        let shared = dd.var(0).unwrap();
        let base = dd.freeze().unwrap();
        let mut reader = Dd::read_only(Arc::clone(&base));
        assert_eq!(reader.var(0), Ok(shared));
        assert_eq!(reader.var(1), Err(DdError::ArenaFrozen));
        assert_eq!(reader.unique.slots(), 0);
        let mut limited = Dd::scratch(base, Some(4));
        let local = limited.var(1).unwrap();
        for i in 2..5 {
            limited.var(i).unwrap();
        }
        assert!(limited.unique.full());
        assert_eq!(limited.var(5), Err(DdError::NodeBudget { budget: 4 }));
        assert_eq!(limited.var(0), Ok(shared));
        assert_eq!(limited.var(1), Ok(local));
        assert_eq!(limited.unique.slots(), 8);
        limited.validate().unwrap();
    }

    /// A frozen arena with 3 levels and the nodes `x0 and x1` and `x1`.
    fn good() -> Vec<Node> {
        vec![
            TERMINAL,
            Node {
                level: 1,
                lo: Edge::FALSE,
                hi: Edge::TRUE,
            },
            Node {
                level: 0,
                lo: Edge::FALSE,
                hi: Edge::new(1, false),
            },
        ]
    }

    fn frozen(nodes: Vec<Node>) -> Frozen {
        let unique = Unique::build(&nodes[1..], 1, 0);
        Frozen {
            levels: 3,
            nodes,
            unique,
        }
    }

    fn rejected(f: &Frozen, text: &str) {
        match f.validate() {
            Err(DdError::InvariantBroken(d)) => assert!(d.contains(text), "{d}"),
            other => panic!("the validator gave {other:?}, not a fault with {text:?}"),
        }
    }

    fn the_validator_accepts_a_good_arena() {
        assert_eq!(frozen(good()).validate(), Ok(()));
    }

    #[test]
    fn the_validator_rejects_each_fault() {
        crate::cases::check!(
            the_validator_rejects_each_fault_case,
            the_validator_accepts_a_good_arena,
        );
    }

    fn the_validator_rejects_each_fault_case() {
        let mut n = good();
        n[2].hi = n[2].hi.not();
        rejected(&frozen(n), "complemented 1 edge");

        let mut n = good();
        n[1].lo = Edge::TRUE;
        rejected(&frozen(n), "2 equal edges");

        let mut n = good();
        n[2].level = 2;
        rejected(&frozen(n), "not at a higher level");

        let mut n = good();
        n[2].hi = Edge::new(9, false);
        rejected(&frozen(n), "not in the arena");

        let mut n = good();
        n[1].level = 3;
        rejected(&frozen(n), "has level 3");

        let mut f = frozen(good());
        f.unique = Unique::build(&f.nodes[1..2], 1, 0);
        rejected(&f, "not in the unique table");

        let mut n = good();
        n.push(n[2]);
        let mut f = frozen(n);
        f.unique = Unique::build(&f.nodes[1..3], 1, 0);
        rejected(&f, "not in the unique table");

        let mut f = frozen(good());
        f.unique.insert_new(
            &Node {
                level: 2,
                lo: Edge::FALSE,
                hi: Edge::TRUE,
            },
            7,
        );
        rejected(&f, "entries with no node");

        let mut n = good();
        n[0].level = 0;
        rejected(&frozen(n), "terminal");
    }

    #[test]
    fn the_validator_rejects_a_scratch_node_that_is_in_the_frozen_arena() {
        let f = Arc::new(frozen(good()));
        let mut dd = Dd::scratch(Arc::clone(&f), None);
        dd.nodes.push(f.nodes[1]);
        dd.unique = Unique::build(&dd.nodes, 3, 0);
        match dd.validate() {
            Err(DdError::InvariantBroken(d)) => assert!(d.contains("duplicate"), "{d}"),
            other => panic!("the validator gave {other:?}"),
        }
    }

    #[test]
    #[should_panic(expected = "levels of an arena")]
    fn an_arena_with_a_level_at_the_free_level_is_refused() {
        let _ = Dd::new(u32::MAX);
    }

    #[test]
    fn the_first_split_level_with_an_offset_at_least_the_stride_starts_at_the_offset() {
        let mut dd = Dd::new(6);
        let f = dd.literals(&[(3, true)]).unwrap();
        assert_eq!(dd.first_split_level(f, 2, 3).unwrap(), Some(5));
        assert_eq!(dd.first_split_level(f, 2, 1).unwrap(), Some(1));
        let g = dd.literals(&[(0, true)]).unwrap();
        assert_eq!(dd.first_split_level(g, 2, 3).unwrap(), Some(3));
        assert_eq!(dd.first_split_level(g, 4, 5).unwrap(), Some(5));
        assert_eq!(dd.first_split_level(Edge::TRUE, 2, 4).unwrap(), Some(4));
    }
}

#[cfg(test)]
mod boundaries {
    use super::*;

    #[test]
    fn cache_sizes_are_bounded_before_rounding() {
        assert_eq!(cache_slots(0), 0);
        assert_eq!(cache_slots(257), 1024);
        assert_eq!(cache_slots(usize::MAX), MAX_CACHE_SLOTS);
    }

    #[test]
    fn rename_distance_at_large_levels() {
        let high = u32::MAX - 8;
        assert!(!far_above(high - 16, high));
        assert!(far_above(high - 17, high));
        assert!(!far_above(high, high - 1));
    }
}

#[cfg(test)]
mod import_work {
    use super::*;
    #[test]
    fn nonadjacent_complemented_roots_reuse_translated_nodes() {
        let mut source = Dd::new(128);
        let mut targets = Dd::new(128);
        let a = source
            .literals(&(8..88).map(|i| (i, true)).collect::<Vec<_>>())
            .unwrap();
        let b = source.mk_node(1, a, Edge::FALSE).unwrap();
        let mut saved = Imports::default();
        for (root, unique) in [(a, 80), (b, 81), (a.not(), 81), (b, 81)] {
            let copied = targets.import(&source, root, &mut saved).unwrap();
            for missing in [None, Some(1), Some(8), Some(87)] {
                let assignment = |level| Some(level) != missing;
                assert_eq!(
                    targets.eval(copied, assignment).unwrap(),
                    source.eval(root, assignment).unwrap()
                );
            }
            assert_eq!(saved.done.len(), unique);
            assert!(saved.stack.is_empty());
        }
    }
}
