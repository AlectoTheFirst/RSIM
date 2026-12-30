//! Public handles retain provenance. The evaluator stores only compact edges.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::{DdError, dd, edge};

/// The index, complement and generation identify a function within an arena.
/// Comparisons preserve deterministic slot order across equivalent builds.
/// Only operations in the originating arena or its frozen views accept an edge.
#[derive(Clone, Copy)]
pub struct Edge {
    raw: edge::Edge,
    generation: u32,
    owner: u64,
}

impl Edge {
    pub const TRUE: Self = Self {
        raw: edge::Edge::TRUE,
        generation: 0,
        owner: 0,
    };
    pub const FALSE: Self = Self {
        raw: edge::Edge::FALSE,
        ..Self::TRUE
    };

    #[must_use]
    #[allow(clippy::should_implement_trait)]
    pub fn not(self) -> Self {
        Self {
            raw: !self.raw,
            ..self
        }
    }

    pub fn is_constant(self) -> bool {
        self.raw.is_constant()
    }
    pub fn is_complement(self) -> bool {
        self.raw.is_complement()
    }

    #[must_use]
    pub fn regular(self) -> Self {
        Self {
            raw: self.raw.regular(),
            ..self
        }
    }

    fn key(self) -> (edge::Edge, u32) {
        (self.raw, self.generation)
    }
}

impl std::ops::Not for Edge {
    type Output = Self;
    fn not(self) -> Self {
        self.not()
    }
}

impl PartialEq for Edge {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}
impl Eq for Edge {}
impl PartialOrd for Edge {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Edge {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}
impl Hash for Edge {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}
impl fmt::Debug for Edge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.raw.fmt(f)
    }
}

/// A map registered by one arena.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MapId(dd::MapId, u64);
impl fmt::Debug for MapId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A validated arena shared by read-only and scratch views.
pub struct Frozen {
    inner: Arc<dd::Frozen>,
    owner: u64,
}

impl fmt::Debug for Frozen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl Frozen {
    pub fn levels(&self) -> u32 {
        self.inner.levels()
    }
    pub fn node_count(&self) -> usize {
        self.inner.node_count()
    }
    pub fn validate(&self) -> Result<(), DdError> {
        self.inner.validate()
    }
}

/// A decision diagram arena. Frozen nodes retain their original handles.
pub struct Dd {
    inner: dd::Dd,
    owner: u64,
    base_owner: u64,
    offset: u32,
}

impl Dd {
    fn wrap(inner: dd::Dd, base: Option<&Frozen>) -> Self {
        // This token is only used for validation. It never orders nodes or results.
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let owner = NEXT.fetch_add(1, Relaxed);
        Self {
            inner,
            owner,
            base_owner: base.map_or(0, |f| f.owner),
            offset: base.map_or(0, |f| f.node_count() as u32),
        }
    }

    fn handle(&self, raw: edge::Edge) -> Edge {
        if raw.is_constant() {
            Edge { raw, ..Edge::TRUE }
        } else if raw.index() < self.offset {
            Edge {
                raw,
                owner: self.base_owner,
                generation: 0,
            }
        } else {
            Edge {
                raw,
                owner: self.owner,
                generation: self.inner.generation(raw.index()),
            }
        }
    }

    fn operand(&self, e: Edge) -> Result<edge::Edge, DdError> {
        let expected = self.handle(e.raw);
        if e.owner != expected.owner || e.generation != expected.generation {
            return Err(DdError::InvariantBroken("foreign or expired edge".into()));
        }
        Ok(e.raw)
    }

    pub fn new(levels: u32) -> Self {
        Self::wrap(dd::Dd::new(levels), None)
    }

    pub fn freeze(self) -> Result<Arc<Frozen>, DdError> {
        Ok(Arc::new(Frozen {
            inner: self.inner.freeze()?,
            owner: self.owner,
        }))
    }

    pub fn scratch(frozen: Arc<Frozen>, budget: Option<usize>) -> Self {
        Self::wrap(
            dd::Dd::scratch(Arc::clone(&frozen.inner), budget),
            Some(&frozen),
        )
    }

    pub fn read_only(frozen: Arc<Frozen>) -> Self {
        Self::wrap(dd::Dd::read_only(Arc::clone(&frozen.inner)), Some(&frozen))
    }

    /// Keep every live scratch root. Collection invalidates omitted nodes
    /// that no retained root reaches, even if a later node reuses a slot.
    pub fn collect(&mut self, roots: &[Edge]) -> Result<usize, DdError> {
        let raw = roots
            .iter()
            .map(|&e| self.operand(e))
            .collect::<Result<Vec<_>, _>>()?;
        self.inner.collect(&raw)
    }

    /// Copy the function of a live source edge into this arena.
    pub fn import(&mut self, from: &Self, e: Edge) -> Result<Edge, DdError> {
        self.importer(from)(e)
    }

    /// Copy roots in caller order. Both arenas stay borrowed until the
    /// translation is dropped, so collection cannot invalidate a cached node.
    pub fn importer<'a>(
        &'a mut self,
        from: &'a Self,
    ) -> impl FnMut(Edge) -> Result<Edge, DdError> + 'a {
        let mut imports = dd::Imports::default();
        move |e| {
            let raw = self
                .inner
                .import(&from.inner, from.operand(e)?, &mut imports)?;
            Ok(self.handle(raw))
        }
    }

    /// Register an injective map of levels in this arena.
    pub fn map(&mut self, pairs: &[(u32, u32)]) -> Result<MapId, DdError> {
        Ok(MapId(self.inner.map(pairs)?, self.owner))
    }

    pub fn rename(&mut self, f: Edge, map: MapId) -> Result<Edge, DdError> {
        if map.1 != self.owner {
            return Err(DdError::InvariantBroken("foreign level map".into()));
        }
        let raw = self.inner.rename(self.operand(f)?, map.0)?;
        Ok(self.handle(raw))
    }

    /// The top level and its two cofactors, with the input complement applied.
    pub fn branch(&self, e: Edge) -> Result<Option<(u32, Edge, Edge)>, DdError> {
        Ok(self
            .inner
            .branch(self.operand(e)?)?
            .map(|(level, lo, hi)| (level, self.handle(lo), self.handle(hi))))
    }

    /// With the feature `dd-shadow`, turns the shadow check on or off. It is
    /// on by default. Without the feature, there is no shadow check.
    pub fn set_shadow(&mut self, on: bool) {
        self.inner.set_shadow(on)
    }

    /// Reserves room for `nodes` more nodes and their table entries.
    pub fn reserve(&mut self, nodes: usize) {
        self.inner.reserve(nodes)
    }

    /// Reserves room for `nodes` more nodes with their entries of the unique
    /// table, and for `cache` more entries of the operation caches.
    pub fn reserve_tables(&mut self, nodes: usize, cache: usize) {
        self.inner.reserve_tables(nodes, cache)
    }

    /// The number of slots of the local nodes, live or free. With the reuse
    /// of the swept slots, it is the most local nodes that the arena held at
    /// one time.
    pub fn node_slots(&self) -> usize {
        self.inner.node_slots()
    }

    /// The number of nodes that the node list holds with no new allocation.
    pub fn node_capacity(&self) -> usize {
        self.inner.node_capacity()
    }

    /// The number of entries of the operation caches.
    pub fn cache_entries(&self) -> usize {
        self.inner.cache_entries()
    }

    /// The number of entries of the unique table of the local nodes.
    pub fn unique_entries(&self) -> usize {
        self.inner.unique_entries()
    }

    /// Frees the operation cache, the unique table, the table of the checked
    /// cubes and the stacks of the evaluator. The nodes and each edge stay
    /// valid. The next operation that needs the unique table builds it again
    /// from the nodes, so a function keeps its canonical edge.
    pub fn release_tables(&mut self) {
        self.inner.release_tables()
    }

    /// Turns the reuse of free slots on or off. It is on by default. With
    /// no reuse, each swept slot stays free, so an edge to a swept node
    /// gives an error in each later operation.
    pub fn set_reuse(&mut self, on: bool) {
        self.inner.set_reuse(on)
    }

    /// The number of local nodes that hold a function: the local slots
    /// less the free slots.
    pub fn live_nodes(&self) -> usize {
        self.inner.live_nodes()
    }

    /// True if the live local nodes are at least `threshold` and at least
    /// twice the live local nodes after the last sweep.
    pub fn sweep_due(&self, threshold: usize) -> bool {
        self.inner.sweep_due(threshold)
    }

    /// Turns the operation caches on or off.
    pub fn set_caches(&mut self, on: bool) {
        self.inner.set_caches(on)
    }

    pub fn levels(&self) -> u32 {
        self.inner.levels()
    }

    /// The number of nodes that the sweeps of this arena freed.
    pub fn freed_nodes(&self) -> usize {
        self.inner.freed_nodes()
    }

    /// The number of nodes that this arena made, without a frozen base. A
    /// node that a sweep freed counts.
    pub fn local_nodes(&self) -> usize {
        self.inner.local_nodes()
    }

    /// The level of the top variable of `e`. A constant has no variable
    /// and gives `None`.
    pub fn top(&self, e: Edge) -> Result<Option<u32>, DdError> {
        self.inner.top(self.operand(e)?)
    }

    /// Checks all nodes of this arena: the node form, the level order, no
    /// duplicate node, the unique table, and no edge out of the arena.
    pub fn validate(&mut self) -> Result<(), DdError> {
        self.inner.validate()
    }

    /// The function that is true where the variable at `level` is 1.
    pub fn var(&mut self, level: u32) -> Result<Edge, DdError> {
        let raw = self.inner.var(level)?;
        Ok(self.handle(raw))
    }

    /// The node of the variable at `level` with the 0 child `lo` and the 1
    /// child `hi`: the function `if x then hi else lo`. Each child is a
    /// constant or has its top level below `level`. A walk that builds a
    /// function from its leaves up makes only the nodes of the result.
    pub fn mk_node(&mut self, level: u32, lo: Edge, hi: Edge) -> Result<Edge, DdError> {
        let raw = self
            .inner
            .mk_node(level, self.operand(lo)?, self.operand(hi)?)?;
        Ok(self.handle(raw))
    }

    /// The conjunction of the variables at `levels`, for [`Dd::exists`] and
    /// [`Dd::and_exists`].
    pub fn cube(&mut self, levels: &[u32]) -> Result<Edge, DdError> {
        let raw = self.inner.cube(levels)?;
        Ok(self.handle(raw))
    }

    /// The conjunction of literals. Each pair is a level and the value of
    /// its variable. Two pairs with one level and different values give
    /// false.
    pub fn literals(&mut self, lits: &[(u32, bool)]) -> Result<Edge, DdError> {
        let raw = self.inner.literals(lits)?;
        Ok(self.handle(raw))
    }

    pub fn and(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        let raw = self.inner.and(self.operand(a)?, self.operand(b)?)?;
        Ok(self.handle(raw))
    }

    pub fn or(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        let raw = self.inner.or(self.operand(a)?, self.operand(b)?)?;
        Ok(self.handle(raw))
    }

    pub fn xor(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        let raw = self.inner.xor(self.operand(a)?, self.operand(b)?)?;
        Ok(self.handle(raw))
    }

    /// The set difference `a and not b`.
    pub fn diff(&mut self, a: Edge, b: Edge) -> Result<Edge, DdError> {
        let raw = self.inner.diff(self.operand(a)?, self.operand(b)?)?;
        Ok(self.handle(raw))
    }

    /// If `f` then `g` else `h`.
    pub fn ite(&mut self, f: Edge, g: Edge, h: Edge) -> Result<Edge, DdError> {
        let raw = self
            .inner
            .ite(self.operand(f)?, self.operand(g)?, self.operand(h)?)?;
        Ok(self.handle(raw))
    }

    /// The existential quantification of `f` over the variables of the cube
    /// `cube`.
    pub fn exists(&mut self, f: Edge, cube: Edge) -> Result<Edge, DdError> {
        let raw = self.inner.exists(self.operand(f)?, self.operand(cube)?)?;
        Ok(self.handle(raw))
    }

    /// The existential quantification of `f and g` over the variables of the
    /// cube `cube`, in one pass.
    pub fn and_exists(&mut self, f: Edge, g: Edge, cube: Edge) -> Result<Edge, DdError> {
        let raw = self
            .inner
            .and_exists(self.operand(f)?, self.operand(g)?, self.operand(cube)?)?;
        Ok(self.handle(raw))
    }

    /// The value of `f` for an assignment of the variables.
    pub fn eval(&self, f: Edge, assignment: impl Fn(u32) -> bool) -> Result<bool, DdError> {
        self.inner.eval(self.operand(f)?, assignment)
    }

    /// True if every assignment that makes `f` true also satisfies every
    /// literal in `lits`. Allocates no diagram nodes.
    pub fn all_satisfy_lits(&self, f: Edge, lits: &[(u32, bool)]) -> Result<bool, DdError> {
        self.inner.all_satisfy_lits(self.operand(f)?, lits)
    }

    /// True if at least one assignment that makes `f` true also satisfies
    /// every literal in `lits`. Allocates no diagram nodes.
    pub fn any_satisfies_lits(&self, f: Edge, lits: &[(u32, bool)]) -> Result<bool, DdError> {
        self.inner.any_satisfies_lits(self.operand(f)?, lits)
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
        self.inner
            .first_split_level(self.operand(f)?, stride, offset)
    }

    /// One assignment that makes `f` true, as the levels on one path and
    /// their values. At each node, the 0 child comes first. Levels that are
    /// not in the list can have each value. A false `f` gives `None`.
    pub fn pick_one(&self, f: Edge) -> Result<Option<Vec<(u32, bool)>>, DdError> {
        self.inner.pick_one(self.operand(f)?)
    }

    /// The number of assignments of all levels that make `f` true. The
    /// arena must have at most 127 levels.
    pub fn sat_count(&self, f: Edge) -> Result<u128, DdError> {
        self.inner.sat_count(self.operand(f)?)
    }

    /// The number of distinct nodes of `f`, with the terminal node.
    pub fn size(&self, f: Edge) -> Result<usize, DdError> {
        self.inner.size(self.operand(f)?)
    }
}
