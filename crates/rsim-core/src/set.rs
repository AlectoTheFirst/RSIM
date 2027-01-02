//! The arenas of the packet sets: the frozen base of a twin and the scratch
//! arena of one query.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use rsim_dd::{Dd, DdError, Edge, Frozen, MapId};

use crate::addr::Prefix;
use crate::bits::{self, Bank, FieldBits, level};
use crate::describe::{DescCubes, build_desc_base};
use crate::field::FieldValue;
use crate::packet_set::{PacketSet, Uniform};
use crate::predicate::{AddrCond, FlagsCond, FragmentCond, MacCond, Match, PortCond, ValueCond};

/// The frozen base of the packet sets of one twin: the relation "original
/// request equals current header" and the compiled predicates of the twin.
#[derive(Debug)]
pub struct SetBase {
    pub(crate) frozen: Arc<Frozen>,
    /// The original request equals the current header on each bit.
    pub(crate) eq: Edge,
    /// The cube of all levels of the original bank.
    pub(crate) orig_cube: Edge,
    /// The cube of the inner levels of the header bits below the
    /// encapsulation fields.
    pub(crate) inner_cube: Edge,
    /// The cube of all current levels and inner header levels.
    pub(crate) cur_inner_cube: Edge,
    /// The current bank equals the work bank on the flow bits.
    pub(crate) eq_cw_flow: Edge,
    /// The cube of the flow bits on the current bank.
    pub(crate) cur_flow_cube: Edge,
    /// The cube of the flow bits on the current and work banks.
    pub(crate) cur_work_flow_cube: Edge,
    /// The cube of the non-flow current bits and inner header levels.
    pub(crate) non_flow_cur_inner_cube: Edge,
    /// The cube of the reply-varied bits on the original bank.
    pub(crate) orig_reply_varied_cube: Edge,
    /// Cubes and original-to-current equalities for reply-varied field groups.
    pub(crate) orig_dscp_ecn_cube: Edge,
    pub(crate) eq_dscp_ecn: Edge,
    pub(crate) orig_tcp_cube: Edge,
    pub(crate) eq_tcp: Edge,
    pub(crate) orig_icmp_cube: Edge,
    pub(crate) eq_icmp: Edge,
    /// Precomputed `Original == bank` value-bit relations for description fields,
    /// keyed by `(field.start, bank)`.
    pub(crate) eq_orig_field: BTreeMap<(u32, Bank), Edge>,
    /// Precomputed flag levels and cubes for `describe`.
    pub(crate) plain_flag_levels: Vec<u32>,
    pub(crate) encap_flag_levels: Vec<u32>,
    pub(crate) plain_flag_cube: Edge,
    pub(crate) encap_flag_cube: Edge,
    pub(crate) desc_plain: DescCubes,
    pub(crate) desc_encap: DescCubes,
    /// The compiled matches of the predicates of the twin.
    pub(crate) compiled: BTreeMap<Match, Compiled>,
}

/// The match sets of 1 [`Match`]: the definite match set and the upper
/// match bound, each when a predicate uses it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Compiled {
    pub(crate) definite: Option<Edge>,
    pub(crate) upper: Option<Edge>,
}

impl Compiled {
    fn get(&self, upper: bool) -> Option<Edge> {
        if upper { self.upper } else { self.definite }
    }

    fn set(&mut self, upper: bool, e: Edge) {
        if upper {
            self.upper = Some(e);
        } else {
            self.definite = Some(e);
        }
    }
}

/// The number of matches that a worker of [`compile_all`] compiles at
/// least.
const MATCHES_PER_WORKER: usize = 64;
/// The most workers of [`compile_all`].
const MAX_WORKERS: usize = 8;

/// The sides of each match that the predicates use: the definite side and
/// the upper side.
fn uses<'a>(
    predicates: impl IntoIterator<Item = &'a crate::predicate::RulePredicate>,
) -> BTreeMap<&'a Match, (bool, bool)> {
    let mut uses: BTreeMap<&Match, (bool, bool)> = BTreeMap::new();
    for p in predicates {
        uses.entry(p.definite()).or_default().0 = true;
        uses.entry(p.upper()).or_default().1 = true;
    }
    uses
}

/// Compiles the used sides of each match into `dd`. `workers` threads
/// compile the matches, each into its own arena, and `dd` imports the
/// results in the order of the matches. The nodes and the edges of `dd`
/// are the same for each number of workers. An error is the error of the
/// first match that fails.
fn compile_all(
    dd: &mut Dd,
    uses: &BTreeMap<&Match, (bool, bool)>,
    workers: usize,
) -> Result<BTreeMap<Match, Compiled>, DdError> {
    let jobs: Vec<(&Match, (bool, bool))> = uses.iter().map(|(m, u)| (*m, *u)).collect();
    if jobs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let size = jobs.len().div_ceil(workers.max(1));
    let parts: Vec<Result<(Dd, Vec<Compiled>), DdError>> = std::thread::scope(|s| {
        let handles: Vec<_> = jobs
            .chunks(size)
            .map(|chunk| s.spawn(move || compile_chunk(chunk)))
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(DdError::InvariantBroken("a compile worker panicked".into()))
                })
            })
            .collect()
    });
    let mut table = BTreeMap::new();
    let mut matches = jobs.iter().map(|(m, _)| *m);
    for part in parts {
        let (from, compiled) = part?;
        for c in compiled {
            let m = matches.next().expect("1 match for each result");
            let mut import = |e: Option<Edge>| e.map(|e| dd.import(&from, e)).transpose();
            let c = Compiled {
                definite: import(c.definite)?,
                upper: import(c.upper)?,
            };
            table.insert(m.clone(), c);
        }
    }
    Ok(table)
}

/// Compiles the used sides of the matches of `chunk` into a new root arena.
fn compile_chunk(chunk: &[(&Match, (bool, bool))]) -> Result<(Dd, Vec<Compiled>), DdError> {
    let mut dd = Dd::new(bits::LEVELS);
    dd.set_shadow(false);
    let mut b = Builder { dd: &mut dd };
    let mut out = Vec::with_capacity(chunk.len());
    for (m, (definite, upper)) in chunk {
        let mut c = Compiled::default();
        if *definite {
            c.definite = Some(b.compile(m, false)?);
        }
        if *upper {
            c.upper = Some(b.compile(m, true)?);
        }
        out.push(c);
    }
    Ok((dd, out))
}

/// The number of workers of [`compile_all`] for `matches` matches.
fn workers_for(matches: usize) -> usize {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    matches
        .div_ceil(MATCHES_PER_WORKER)
        .clamp(1, cores.clamp(1, MAX_WORKERS))
}

impl SetBase {
    /// Builds the base with the predicates of a twin. The validator checks
    /// the frozen arena. A predicate whose definite match set is not in its
    /// upper match bound is the fault `DdError::InvariantBroken`.
    pub fn build<'a>(
        predicates: impl IntoIterator<Item = &'a crate::predicate::RulePredicate>,
    ) -> Result<Arc<SetBase>, DdError> {
        let predicates: Vec<&crate::predicate::RulePredicate> = predicates.into_iter().collect();
        let uses = uses(predicates.iter().copied());
        let base = Self::build_with(&uses, workers_for(uses.len()))?;
        base.check_bounds(&predicates)?;
        Ok(base)
    }

    /// Checks that the definite match set of each predicate is in its upper
    /// match bound, in a scratch arena on the frozen arena.
    fn check_bounds(&self, predicates: &[&crate::predicate::RulePredicate]) -> Result<(), DdError> {
        let pairs: std::collections::BTreeSet<(&Match, &Match)> = predicates
            .iter()
            .map(|p| (p.definite(), p.upper()))
            .filter(|(d, u)| d != u)
            .collect();
        if pairs.is_empty() {
            return Ok(());
        }
        let mut dd = Dd::scratch(Arc::clone(&self.frozen), None);
        dd.set_shadow(false);
        for (d, u) in pairs {
            let missing =
                || DdError::InvariantBroken("a match of a predicate is not compiled".into());
            let de = self
                .compiled
                .get(d)
                .and_then(|c| c.definite)
                .ok_or_else(missing)?;
            let ue = self
                .compiled
                .get(u)
                .and_then(|c| c.upper)
                .ok_or_else(missing)?;
            if dd.diff(de, ue)? != Edge::FALSE {
                return Err(DdError::InvariantBroken(
                    "the definite match set of a predicate is not in its upper match bound".into(),
                ));
            }
        }
        Ok(())
    }

    /// Builds the base with the used sides of each match, compiled by
    /// `workers` threads.
    fn build_with(
        uses: &BTreeMap<&Match, (bool, bool)>,
        workers: usize,
    ) -> Result<Arc<SetBase>, DdError> {
        let mut dd = Dd::new(bits::LEVELS);
        dd.set_shadow(false);
        let mut b = Builder { dd: &mut dd };
        let eq = b.eq_banks(Bank::Original, Bank::Current, 0..bits::BITS)?;
        let orig: Vec<u32> = (0..bits::BITS).map(|x| level(x, Bank::Original)).collect();
        let orig_cube = b.dd.cube(&orig)?;
        let cur: Vec<u32> = (0..bits::BITS).map(|x| level(x, Bank::Current)).collect();
        let cur_cube = b.dd.cube(&cur)?;
        let inner: Vec<u32> = bits::header_bits().map(|x| level(x, Bank::Inner)).collect();
        let inner_cube = b.dd.cube(&inner)?;
        let cur_inner_cube = b.dd.and(cur_cube, inner_cube)?;
        let flow = bits::flow_bits();
        let mut eq_cw_flow = Edge::TRUE;
        for &x in flow.iter().rev() {
            eq_cw_flow = b.eq_bit(x, Bank::Current, Bank::Work, eq_cw_flow)?;
        }
        let cur_flow: Vec<u32> = flow.iter().map(|&x| level(x, Bank::Current)).collect();
        let cur_flow_cube = b.dd.cube(&cur_flow)?;
        let work_flow: Vec<u32> = flow.iter().map(|&x| level(x, Bank::Work)).collect();
        let work_flow_cube = b.dd.cube(&work_flow)?;
        let cur_work_flow_cube = b.dd.and(cur_flow_cube, work_flow_cube)?;
        let non_flow_cur: Vec<u32> = (0..bits::BITS)
            .filter(|x| !flow.contains(x))
            .map(|x| level(x, Bank::Current))
            .collect();
        let non_flow_cur_cube = b.dd.cube(&non_flow_cur)?;
        let non_flow_cur_inner_cube = b.dd.and(non_flow_cur_cube, inner_cube)?;
        let reply_varied = bits::reply_varied_bits();
        let orig_reply_varied: Vec<u32> = reply_varied
            .iter()
            .map(|&x| level(x, Bank::Original))
            .collect();
        let orig_reply_varied_cube = b.dd.cube(&orig_reply_varied)?;
        let mut dscp_ecn_bits: Vec<u32> = bits::DSCP
            .value_bits()
            .chain(bits::ECN.value_bits())
            .collect();
        dscp_ecn_bits.extend([bits::U_DSCP, bits::U_ECN]);
        dscp_ecn_bits.sort_unstable();
        let orig_dscp_ecn: Vec<u32> = dscp_ecn_bits
            .iter()
            .map(|&x| level(x, Bank::Original))
            .collect();
        let orig_dscp_ecn_cube = b.dd.cube(&orig_dscp_ecn)?;
        let mut eq_dscp_ecn = Edge::TRUE;
        for &x in dscp_ecn_bits.iter().rev() {
            eq_dscp_ecn = b.eq_bit(x, Bank::Original, Bank::Current, eq_dscp_ecn)?;
        }
        let tcp_bits: Vec<u32> = bits::TCP_FLAGS.value_bits().collect();
        let orig_tcp: Vec<u32> = tcp_bits.iter().map(|&x| level(x, Bank::Original)).collect();
        let orig_tcp_cube = b.dd.cube(&orig_tcp)?;
        let mut eq_tcp = Edge::TRUE;
        for &x in tcp_bits.iter().rev() {
            eq_tcp = b.eq_bit(x, Bank::Original, Bank::Current, eq_tcp)?;
        }
        let icmp_bits: Vec<u32> = bits::ICMP_TYPE
            .value_bits()
            .chain(bits::ICMP_CODE.value_bits())
            .collect();
        let orig_icmp: Vec<u32> = icmp_bits
            .iter()
            .map(|&x| level(x, Bank::Original))
            .collect();
        let orig_icmp_cube = b.dd.cube(&orig_icmp)?;
        let mut eq_icmp = Edge::TRUE;
        for &x in icmp_bits.iter().rev() {
            eq_icmp = b.eq_bit(x, Bank::Original, Bank::Current, eq_icmp)?;
        }
        let mut eq_orig_field = BTreeMap::new();
        for f in [
            bits::PROTOCOL,
            bits::DST_IP,
            bits::SRC_IP,
            bits::DST_PORT,
            bits::SRC_PORT,
            bits::TCP_FLAGS,
            bits::ICMP_TYPE,
            bits::ICMP_CODE,
            bits::DSCP,
            bits::ECN,
            bits::FRAGMENT,
            bits::VLAN,
            bits::INNER_VLAN,
            bits::L2_PRIORITY,
            bits::INNER_L2_PRIORITY,
            bits::VLAN_TPID,
            bits::INNER_VLAN_TPID,
            bits::DST_MAC,
            bits::SRC_MAC,
            bits::MPLS_TC,
            bits::ENCAP_SRC,
            bits::ENCAP_DST,
            bits::ENCAP_VNI,
            bits::ENCAP_LABEL,
        ] {
            for bank in [Bank::Current, Bank::Inner] {
                if bank == Bank::Inner && !bits::header_bits().contains(&f.start) {
                    continue;
                }
                let mut eq_f = Edge::TRUE;
                for x in f.value_bits().rev() {
                    eq_f = b.eq_bit(x, Bank::Original, bank, eq_f)?;
                }
                eq_orig_field.insert((f.start, bank), eq_f);
            }
        }
        let (
            plain_flag_levels,
            encap_flag_levels,
            plain_flag_cube,
            encap_flag_cube,
            desc_plain,
            desc_encap,
        ) = build_desc_base(b.dd)?;
        let compiled = compile_all(&mut dd, uses, workers)?;
        let frozen = dd.freeze()?;
        Ok(Arc::new(SetBase {
            frozen,
            eq,
            orig_cube,
            inner_cube,
            cur_inner_cube,
            eq_cw_flow,
            cur_flow_cube,
            cur_work_flow_cube,
            non_flow_cur_inner_cube,
            orig_reply_varied_cube,
            orig_dscp_ecn_cube,
            eq_dscp_ecn,
            orig_tcp_cube,
            eq_tcp,
            orig_icmp_cube,
            eq_icmp,
            eq_orig_field,
            plain_flag_levels,
            encap_flag_levels,
            plain_flag_cube,
            encap_flag_cube,
            desc_plain,
            desc_encap,
            compiled,
        }))
    }

    /// Validates the frozen arena.
    pub fn validate(&self) -> Result<(), DdError> {
        self.frozen.validate()
    }

    /// The number of nodes of the frozen arena.
    pub fn node_count(&self) -> usize {
        self.frozen.node_count()
    }
}

/// The level maps that the operations register once in each arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum MapKind {
    /// The current and the work levels of the flow bits swap.
    CurrentWorkFlow,
    /// The source and destination fields of both the original and current banks swap.
    ReplySwapBoth,
    /// The current and the inner levels of the header bits below the
    /// encapsulation fields swap.
    CurrentInner,
    /// The bits of the outer VLAN tag and of the inner VLAN tag of the
    /// current bank swap.
    Tags,
}

pub(crate) struct Inner {
    pub(crate) dd: Dd,
    pub(crate) fault: Option<DdError>,
    /// The matches that the arena compiled, which the base does not hold.
    pub(crate) compiled: BTreeMap<Match, Compiled>,
    maps: BTreeMap<MapKind, MapId>,
    cubes: BTreeMap<(Vec<u32>, Bank), Edge>,
    /// Results of unary operations by kind and edge.
    pub(crate) memo: BTreeMap<(u8, Edge), Edge>,
    /// The QoS field values of sets by field and edge.
    pub(crate) qos: BTreeMap<(u8, Edge), Uniform<FieldValue<u8>>>,
}

/// The arena of the packet sets of one query: a scratch arena on the base
/// of the twin, with an optional node budget. The first fault of an
/// operation is the fault of the query. After a fault, each operation gives
/// the empty set.
#[derive(Debug)]
pub struct SetArena {
    pub(crate) base: Arc<SetBase>,
    budget: Option<usize>,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("nodes", &self.dd.local_nodes())
            .field("fault", &self.fault)
            .finish()
    }
}

impl SetArena {
    /// An arena whose tables start empty and grow with the nodes that its
    /// operations make.
    pub fn new(base: &Arc<SetBase>, budget: Option<usize>) -> Arc<SetArena> {
        SetArena::with_room(base, budget, 0)
    }

    /// An arena whose tables start with room for `nodes` local nodes and
    /// `nodes` cache entries, at most the budget, and grow with the nodes
    /// that its operations make. The room changes no result.
    pub fn with_room(base: &Arc<SetBase>, budget: Option<usize>, nodes: usize) -> Arc<SetArena> {
        let mut dd = Dd::scratch(Arc::clone(&base.frozen), budget);
        dd.set_shadow(false);
        let room = nodes.min(budget.unwrap_or(usize::MAX));
        if room > 0 {
            dd.reserve(room);
        }
        Arc::new(SetArena {
            base: Arc::clone(base),
            budget,
            inner: Mutex::new(Inner {
                dd,
                fault: None,
                compiled: BTreeMap::new(),
                maps: BTreeMap::new(),
                cubes: BTreeMap::new(),
                memo: BTreeMap::new(),
                qos: BTreeMap::new(),
            }),
        })
    }

    /// An arena on a base with no predicates and with no budget, for a
    /// function that runs outside a twin.
    ///
    /// # Panics
    ///
    /// Panics if the base does not build. A base with no predicates has a
    /// fixed size, and a test of this crate builds it.
    pub fn standalone() -> Arc<SetArena> {
        let base = SetBase::build([]).expect("a base with no predicates builds");
        SetArena::new(&base, None)
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// An independent arena on the same frozen base.
    pub fn scratch(&self, budget: Option<usize>) -> Arc<Self> {
        Self::new(&self.base, budget)
    }

    /// The node budget of the arena.
    pub fn budget(&self) -> Option<usize> {
        self.budget
    }

    /// True if the arena and `base` are the same base.
    pub fn has_base(&self, base: &Arc<SetBase>) -> bool {
        Arc::ptr_eq(&self.base, base)
    }

    /// The first fault of an operation, if there is one.
    pub fn fault(&self) -> Option<DdError> {
        self.lock().fault.clone()
    }

    /// The number of nodes that this arena made, without the base. A node
    /// that a sweep freed counts.
    pub fn local_nodes(&self) -> usize {
        self.lock().dd.local_nodes()
    }

    /// The number of slots of the local nodes, live or free
    /// (`rsim_dd::Dd::node_slots`).
    pub fn node_slots(&self) -> usize {
        self.lock().dd.node_slots()
    }

    /// The number of local nodes that the arena holds with no new
    /// allocation.
    pub fn node_capacity(&self) -> usize {
        self.lock().dd.node_capacity()
    }

    /// The entries of the tables that only speed up the operations: the
    /// operation cache, the unique table and the results of the unary
    /// operations and of the QoS field reads.
    pub fn table_entries(&self) -> usize {
        let g = self.lock();
        g.dd.cache_entries() + g.dd.unique_entries() + g.memo.len() + g.qos.len()
    }

    /// The number of local nodes that hold a function. A sweep frees the
    /// others (`SetArena::sweep`).
    pub fn live_nodes(&self) -> usize {
        self.lock().dd.live_nodes()
    }

    /// The number of nodes that the sweeps of this arena freed.
    pub fn freed_nodes(&self) -> usize {
        self.lock().dd.freed_nodes()
    }

    /// Turns the reuse of the slots of swept nodes on or off
    /// (`rsim_dd::Dd::set_reuse`).
    pub fn set_slot_reuse(&self, on: bool) {
        self.lock().dd.set_reuse(on);
    }

    /// True if the arena has no fault, and its live local nodes are at least
    /// `threshold` and at least twice the live local nodes after the last
    /// sweep.
    pub fn sweep_due(&self, threshold: usize) -> bool {
        let g = self.lock();
        g.fault.is_none() && g.dd.sweep_due(threshold)
    }

    /// Sweeps each local node that no root reaches (`rsim_dd::Dd::collect`).
    /// `roots` calls its argument with each set that the caller keeps, and
    /// a set of another arena is not a root. The compiled predicates and the
    /// cubes of the arena are roots too. The sweep drops the results of the
    /// unary operations and of the QoS field reads. Each kept set keeps its
    /// edge. A fault of the sweep is the fault of the arena. Gives the
    /// number of swept nodes.
    pub fn sweep(&self, roots: impl FnOnce(&mut dyn FnMut(&PacketSet))) -> usize {
        let mut edges = Vec::new();
        roots(&mut |s: &PacketSet| {
            if std::ptr::eq(Arc::as_ptr(s.arena()), self) {
                edges.push(s.edge());
            }
        });
        let mut g = self.lock();
        if g.fault.is_some() {
            return 0;
        }
        let inner = &mut *g;
        edges.extend(
            inner
                .compiled
                .values()
                .flat_map(|c| [c.definite, c.upper])
                .flatten()
                .chain(inner.cubes.values().copied()),
        );
        inner.memo = BTreeMap::new();
        inner.qos = BTreeMap::new();
        match inner.dd.collect(&edges) {
            Ok(n) => n,
            Err(e) => {
                inner.fault = Some(e);
                0
            }
        }
    }

    /// Frees the operation cache, the unique table, the scratch stacks and
    /// the results of the unary operations and of the QoS field reads. The
    /// nodes and each set of the arena stay. A later operation builds the
    /// unique table again from the nodes, so each set keeps its canonical
    /// edge.
    pub fn release_tables(&self) {
        let mut g = self.lock();
        g.dd.release_tables();
        g.memo = BTreeMap::new();
        g.qos = BTreeMap::new();
    }

    /// Runs `f` on the arena. A fault before or in `f` gives `None`, and the
    /// first fault stays as the fault of the query.
    pub(crate) fn run<R>(&self, f: impl FnOnce(&mut Ops<'_>) -> Result<R, DdError>) -> Option<R> {
        let mut g = self.lock();
        if g.fault.is_some() {
            return None;
        }
        let inner = &mut *g;
        let mut ops = Ops {
            dd: &mut inner.dd,
            base: &self.base,
            compiled: &mut inner.compiled,
            maps: &mut inner.maps,
            cubes: &mut inner.cubes,
            memo: &mut inner.memo,
            qos: &mut inner.qos,
        };
        match f(&mut ops) {
            Ok(r) => Some(r),
            Err(e) => {
                g.fault = Some(e);
                None
            }
        }
    }

    /// Records a fault, if the arena has none.
    pub(crate) fn record(&self, e: DdError) {
        let mut g = self.lock();
        if g.fault.is_none() {
            g.fault = Some(e);
        }
    }
}

/// The operations on one locked arena.
pub(crate) struct Ops<'a> {
    pub(crate) dd: &'a mut Dd,
    pub(crate) base: &'a SetBase,
    compiled: &'a mut BTreeMap<Match, Compiled>,
    maps: &'a mut BTreeMap<MapKind, MapId>,
    cubes: &'a mut BTreeMap<(Vec<u32>, Bank), Edge>,
    pub(crate) memo: &'a mut BTreeMap<(u8, Edge), Edge>,
    pub(crate) qos: &'a mut BTreeMap<(u8, Edge), Uniform<FieldValue<u8>>>,
}

impl Ops<'_> {
    pub(crate) fn builder(&mut self) -> Builder<'_> {
        Builder { dd: self.dd }
    }

    /// The match set of a predicate on the current header: the definite
    /// match set, or the upper match bound.
    pub(crate) fn predicate(&mut self, m: &Match, upper: bool) -> Result<Edge, DdError> {
        let found = (self.base.compiled.get(m).and_then(|c| c.get(upper)))
            .or_else(|| self.compiled.get(m).and_then(|c| c.get(upper)));
        if let Some(e) = found {
            return Ok(e);
        }
        let e = Builder { dd: self.dd }.compile(m, upper)?;
        self.compiled.entry(m.clone()).or_default().set(upper, e);
        Ok(e)
    }

    pub(crate) fn map(&mut self, kind: MapKind) -> Result<MapId, DdError> {
        if let Some(&m) = self.maps.get(&kind) {
            return Ok(m);
        }
        let swap = |a: Bank, b: Bank, bits: &[u32]| -> Vec<(u32, u32)> {
            bits.iter()
                .flat_map(|&x| [(level(x, a), level(x, b)), (level(x, b), level(x, a))])
                .collect()
        };
        let flow = bits::flow_bits();
        let pairs = match kind {
            MapKind::CurrentWorkFlow => swap(Bank::Current, Bank::Work, &flow),
            MapKind::CurrentInner => {
                let header: Vec<u32> = bits::header_bits().collect();
                swap(Bank::Current, Bank::Inner, &header)
            }
            MapKind::Tags => bits::tag_bits(&bits::OUTER_TAG)
                .into_iter()
                .zip(bits::tag_bits(&bits::INNER_TAG))
                .flat_map(|(a, b)| {
                    let (a, b) = (level(a, Bank::Current), level(b, Bank::Current));
                    [(a, b), (b, a)]
                })
                .collect(),
            MapKind::ReplySwapBoth => bits::swap_pairs()
                .into_iter()
                .flat_map(|(a, b)| {
                    let (ao, bo) = (level(a, Bank::Original), level(b, Bank::Original));
                    let (ac, bc) = (level(a, Bank::Current), level(b, Bank::Current));
                    [(ao, bo), (bo, ao), (ac, bc), (bc, ac)]
                })
                .collect(),
        };
        let m = self.dd.map(&pairs)?;
        self.maps.insert(kind, m);
        Ok(m)
    }

    /// The cube of the levels of `bits` in `bank`.
    pub(crate) fn cube(&mut self, bits: &[u32], bank: Bank) -> Result<Edge, DdError> {
        let key = (bits.to_vec(), bank);
        if let Some(&e) = self.cubes.get(&key) {
            return Ok(e);
        }
        let ls: Vec<u32> = bits.iter().map(|&b| level(b, bank)).collect();
        let e = self.dd.cube(&ls)?;
        self.cubes.insert(key, e);
        Ok(e)
    }
}

/// Builds the functions of fields on one arena.
pub(crate) struct Builder<'a> {
    pub(crate) dd: &'a mut Dd,
}

impl Builder<'_> {
    pub(crate) fn var(&mut self, bit: u32, bank: Bank) -> Result<Edge, DdError> {
        self.dd.var(level(bit, bank))
    }

    /// The value bits of `f` in `bank` are `x`.
    pub(crate) fn value(&mut self, f: FieldBits, bank: Bank, x: u128) -> Result<Edge, DdError> {
        if f.width < 128 && x >> f.width != 0 {
            return Ok(Edge::FALSE);
        }
        let lits = value_lits(f, bank, x);
        self.dd.literals(&lits)
    }

    /// The bits of `bits` in `bank` are 0.
    pub(crate) fn zeros(&mut self, bits: &[u32], bank: Bank) -> Result<Edge, DdError> {
        let lits: Vec<(u32, bool)> = bits.iter().map(|&b| (level(b, bank), false)).collect();
        self.dd.literals(&lits)
    }

    /// The value bits of `f` in `bank` are in the range `lo..=hi`.
    pub(crate) fn range(
        &mut self,
        f: FieldBits,
        bank: Bank,
        lo: u128,
        hi: u128,
    ) -> Result<Edge, DdError> {
        let max = if f.width >= 128 {
            u128::MAX
        } else {
            (1u128 << f.width) - 1
        };
        let hi = hi.min(max);
        if lo > hi {
            return Ok(Edge::FALSE);
        }
        let mut le = Edge::TRUE;
        let mut ge = Edge::TRUE;
        for i in (0..f.width).rev() {
            let x = self.dd.var(level(f.bit(i), bank))?;
            let shift = f.width - 1 - i;
            le = if hi >> shift & 1 == 1 {
                self.dd.ite(x, le, Edge::TRUE)?
            } else {
                self.dd.ite(x, Edge::FALSE, le)?
            };
            ge = if lo >> shift & 1 == 1 {
                self.dd.ite(x, ge, Edge::FALSE)?
            } else {
                self.dd.ite(x, Edge::TRUE, ge)?
            };
        }
        self.dd.and(le, ge)
    }

    /// The address field `f` in `bank` is in the prefix `p`.
    pub(crate) fn prefix(&mut self, f: FieldBits, bank: Bank, p: &Prefix) -> Result<Edge, DdError> {
        let lits = prefix_lits(f, bank, p);
        self.dd.literals(&lits)
    }

    pub(crate) fn any_of(
        &mut self,
        items: impl IntoIterator<Item = Result<Edge, DdError>>,
    ) -> Result<Edge, DdError> {
        let mut acc = Edge::FALSE;
        for e in items {
            let e = e?;
            acc = self.dd.or(acc, e)?;
        }
        Ok(acc)
    }

    /// The fields of the presence bit `p` have zero bits where `p` is 0.
    pub(crate) fn absent_zero(&mut self, p: u32, bank: Bank) -> Result<Edge, DdError> {
        let bits: Vec<u32> = bits::presence_group(p)
            .iter()
            .flat_map(|f| f.all_bits())
            .filter(|b| *b != p)
            .collect();
        let z = self.zeros(&bits, bank)?;
        let pv = self.var(p, bank)?;
        self.dd.or(pv, z)
    }

    /// Bank `a` equals bank `b` on each bit of `range`.
    pub(crate) fn eq_banks(
        &mut self,
        a: Bank,
        b: Bank,
        range: std::ops::Range<u32>,
    ) -> Result<Edge, DdError> {
        let mut acc = Edge::TRUE;
        for x in range.rev() {
            acc = self.eq_bit(x, a, b, acc)?;
        }
        Ok(acc)
    }

    /// `rest` and bank `a` equals bank `b` on bit `x`. `rest` has no
    /// variable above the levels of `x`.
    pub(crate) fn eq_bit(&mut self, x: u32, a: Bank, b: Bank, rest: Edge) -> Result<Edge, DdError> {
        let va = self.var(x, a)?;
        let vb = self.var(x, b)?;
        let hi = self.dd.and(vb, rest)?;
        let lo = self.dd.and(vb.not(), rest)?;
        self.dd.ite(va, hi, lo)
    }

    /// The match set of a predicate on the current header. The definite
    /// match set does not hold a packet with an unknown value of a field
    /// that the predicate reads. The upper match bound holds it. A field
    /// of an absent header does not match.
    pub(crate) fn compile(&mut self, m: &Match, upper: bool) -> Result<Edge, DdError> {
        use bits::*;
        let bank = Bank::Current;
        let mut acc = Edge::TRUE;
        let conds: Vec<(FieldBits, Option<Edge>)> = vec![
            (SRC_IP, self.addr_cond(SRC_IP, m.src_ip())?),
            (DST_IP, self.addr_cond(DST_IP, m.dst_ip())?),
            (PROTOCOL, self.value_cond(PROTOCOL, m.protocol())?),
            (SRC_PORT, self.port_cond(SRC_PORT, m.src_port())?),
            (DST_PORT, self.port_cond(DST_PORT, m.dst_port())?),
            (DSCP, self.value_cond(DSCP, m.dscp())?),
            (ECN, self.value_cond(ECN, m.ecn())?),
            (FRAGMENT, self.fragment_cond(m.fragment())?),
            (TCP_FLAGS, self.flags_cond(m.tcp_flags())?),
            (ICMP_TYPE, self.value_cond(ICMP_TYPE, m.icmp_type())?),
            (ICMP_CODE, self.value_cond(ICMP_CODE, m.icmp_code())?),
            (SRC_MAC, self.mac_cond(SRC_MAC, m.src_mac())?),
            (DST_MAC, self.mac_cond(DST_MAC, m.dst_mac())?),
            (VLAN, self.port_cond(VLAN, m.vlan())?),
            (L2_PRIORITY, self.value_cond(L2_PRIORITY, m.l2_priority())?),
            (VLAN_TPID, self.port_cond(VLAN_TPID, m.vlan_tpid())?),
            (INNER_VLAN, self.port_cond(INNER_VLAN, m.inner_vlan())?),
            (
                INNER_L2_PRIORITY,
                self.value_cond(INNER_L2_PRIORITY, m.inner_l2_priority())?,
            ),
            (
                INNER_VLAN_TPID,
                self.port_cond(INNER_VLAN_TPID, m.inner_vlan_tpid())?,
            ),
            (MPLS_TC, self.value_cond(MPLS_TC, m.mpls_tc())?),
        ];
        for (f, c) in conds {
            let Some(c) = c else { continue };
            if c == Edge::FALSE {
                return Ok(Edge::FALSE);
            }
            let mut e = if c == Edge::TRUE {
                Edge::TRUE
            } else if f == SRC_IP || f == DST_IP {
                let u = f.unknown.expect("an address field has an unknown bit");
                let uv = self.var(u, bank)?;
                let af = self.var(AF, bank)?;
                if upper {
                    let has_v4 = self.dd.and(c, af.not())? != Edge::FALSE;
                    let has_v6 = self.dd.and(c, af)? != Edge::FALSE;
                    let allowed = match (has_v4, has_v6) {
                        (true, true) => Edge::TRUE,
                        (true, false) => af.not(),
                        (false, true) => af,
                        (false, false) => Edge::FALSE,
                    };
                    let u_part = self.dd.and(uv, allowed)?;
                    self.dd.or(u_part, c)?
                } else {
                    let full_v4 = self.dd.and(c.not(), af.not())? == Edge::FALSE;
                    let full_v6 = self.dd.and(c.not(), af)? == Edge::FALSE;
                    let full = match (full_v4, full_v6) {
                        (true, true) => Edge::TRUE,
                        (true, false) => af.not(),
                        (false, true) => af,
                        (false, false) => Edge::FALSE,
                    };
                    let known = self.dd.and(uv.not(), c)?;
                    let u_part = self.dd.and(uv, full)?;
                    self.dd.or(known, u_part)?
                }
            } else {
                match f.unknown {
                    Some(u) => {
                        let uv = self.var(u, bank)?;
                        if upper {
                            self.dd.or(uv, c)?
                        } else {
                            self.dd.and(uv.not(), c)?
                        }
                    }
                    None => c,
                }
            };
            if let Some(p) = f.presence {
                let pv = self.var(p, bank)?;
                e = self.dd.and(pv, e)?;
            }
            acc = self.dd.and(acc, e)?;
        }
        Ok(acc)
    }

    fn addr_cond(&mut self, f: FieldBits, c: &AddrCond) -> Result<Option<Edge>, DdError> {
        match c {
            AddrCond::Any => Ok(None),
            AddrCond::In(ps) => {
                let items: Vec<_> = ps
                    .iter()
                    .map(|p| self.prefix(f, Bank::Current, p))
                    .collect();
                self.any_of(items).map(Some)
            }
        }
    }

    fn value_cond(&mut self, f: FieldBits, c: &ValueCond) -> Result<Option<Edge>, DdError> {
        match c {
            ValueCond::Any => Ok(None),
            ValueCond::In(s) => {
                let items: Vec<_> = s
                    .iter()
                    .map(|v| self.value(f, Bank::Current, u128::from(*v)))
                    .collect();
                self.any_of(items).map(Some)
            }
        }
    }

    fn port_cond(&mut self, f: FieldBits, c: &PortCond) -> Result<Option<Edge>, DdError> {
        match c {
            PortCond::Any => Ok(None),
            PortCond::In(rs) => {
                let items: Vec<_> = rs
                    .iter()
                    .map(|&(lo, hi)| self.range(f, Bank::Current, u128::from(lo), u128::from(hi)))
                    .collect();
                self.any_of(items).map(Some)
            }
        }
    }

    fn flags_cond(&mut self, c: &FlagsCond) -> Result<Option<Edge>, DdError> {
        match c {
            FlagsCond::Any => Ok(None),
            FlagsCond::Bits { mask, value } => {
                if value & !mask != 0 {
                    return Ok(Some(Edge::FALSE));
                }
                let f = bits::TCP_FLAGS;
                let lits: Vec<(u32, bool)> = (0..8u32)
                    .filter(|i| mask >> i & 1 == 1)
                    .map(|i| {
                        (
                            level(f.bit(f.width - 1 - i), Bank::Current),
                            value >> i & 1 == 1,
                        )
                    })
                    .collect();
                self.dd.literals(&lits).map(Some)
            }
        }
    }

    fn fragment_cond(&mut self, c: &FragmentCond) -> Result<Option<Edge>, DdError> {
        match c {
            FragmentCond::Any => Ok(None),
            FragmentCond::In(s) => {
                let items: Vec<_> = s
                    .iter()
                    .map(|v| self.value(bits::FRAGMENT, Bank::Current, bits::fragment_code(*v)))
                    .collect();
                self.any_of(items).map(Some)
            }
        }
    }

    fn mac_cond(&mut self, f: FieldBits, c: &MacCond) -> Result<Option<Edge>, DdError> {
        match c {
            MacCond::Any => Ok(None),
            MacCond::In(s) => {
                let items: Vec<_> = s
                    .iter()
                    .map(|m| self.value(f, Bank::Current, bits::mac_bits(*m)))
                    .collect();
                self.any_of(items).map(Some)
            }
        }
    }
}

/// The literals of the value `x` of the value bits of `f` in `bank`.
pub(crate) fn value_lits(f: FieldBits, bank: Bank, x: u128) -> Vec<(u32, bool)> {
    f.value_bits()
        .enumerate()
        .map(|(i, b)| (level(b, bank), x >> (f.width - 1 - i as u32) & 1 == 1))
        .collect()
}

/// The literals of the prefix `p` of the address field `f` in `bank`, with
/// the address family. The bit `i` of a prefix of each family is the value
/// bit `i` of the field.
pub(crate) fn prefix_lits(f: FieldBits, bank: Bank, p: &Prefix) -> Vec<(u32, bool)> {
    let mut lits = vec![(level(bits::AF, bank), !p.is_ipv4())];
    for i in 0..p.len() {
        lits.push((level(f.bit(u32::from(i)), bank), p.bit(i)));
    }
    lits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::predicate::{AddrCond, MatchFields, PortCond, RulePredicate, ValueCond};

    fn predicates() -> Vec<RulePredicate> {
        let mut v = Vec::new();
        for i in 0..300u16 {
            let m: Match = MatchFields {
                protocol: ValueCond::one(6),
                dst_port: PortCond::In(vec![(i, i * 2 + 7)]),
                src_ip: AddrCond::prefixes(&[&format!("198.51.100.{}/32", i % 250)]),
                ..MatchFields::any()
            }
            .into();
            if i % 3 == 0 {
                v.push(RulePredicate::bounded(
                    m.clone().with_dscp(ValueCond::one(1)),
                    m,
                ));
            } else {
                v.push(RulePredicate::exact(m));
            }
        }
        v
    }

    #[test]
    fn each_number_of_workers_gives_the_same_base() {
        let ps = predicates();
        let uses = uses(&ps);
        let one = SetBase::build_with(&uses, 1).unwrap();
        for workers in [1, 2, 3, 8] {
            let many = SetBase::build_with(&uses, workers).unwrap();
            assert_eq!(many.frozen.node_count(), one.frozen.node_count());
            assert_eq!(many.compiled, one.compiled);
            many.validate().unwrap();
            let arena = SetArena::new(&many, None);
            for i in [3u16, 4, 126, 299] {
                for port in [i - 1, i, 2 * i + 7, 2 * i + 8] {
                    for dscp in [0, 1, 2] {
                        let h = crate::Header::request(
                            format!("198.51.100.{}", i % 250).parse().unwrap(),
                            "203.0.113.1".parse().unwrap(),
                            6,
                        )
                        .with_dst_port(port)
                        .with_dscp(dscp);
                        let one = crate::PacketSet::single(&arena, &h);
                        let parts = one.split(&ps[i as usize]);
                        let hit = (i..=2 * i + 7).contains(&port);
                        let uncertain = hit && i % 3 == 0 && dscp != 1;
                        assert_eq!(
                            parts.matched,
                            if hit && !uncertain {
                                one.clone()
                            } else {
                                one.empty()
                            }
                        );
                        assert_eq!(
                            parts.uncertain,
                            if uncertain { one.clone() } else { one.empty() }
                        );
                        assert_eq!(
                            parts.unmatched,
                            if !hit { one.clone() } else { one.empty() }
                        );
                    }
                }
            }
            assert_eq!(arena.fault(), None);
        }
    }

    #[test]
    fn equal_predicates_share_1_compiled_match() {
        let m: Match = MatchFields {
            protocol: ValueCond::one(17),
            dst_port: PortCond::one(53),
            ..MatchFields::any()
        }
        .into();
        let a = RulePredicate::exact(m.clone());
        let b = RulePredicate::exact(m.clone());
        let c = RulePredicate::bounded(m.clone(), Match::any().with_protocol(ValueCond::one(17)));
        let base = SetBase::build([&a, &b, &c]).unwrap();
        assert_eq!(base.compiled.len(), 2);
        let both = base.compiled[&m];
        assert!(both.definite.is_some() && both.upper.is_some());
        let upper_only = base.compiled[c.upper()];
        assert!(upper_only.definite.is_none() && upper_only.upper.is_some());
        let arena = SetArena::new(&base, None);
        let found = arena.run(|ops| Ok((ops.predicate(&m, false)?, ops.predicate(&m, true)?)));
        assert_eq!(found, Some((both.definite.unwrap(), both.upper.unwrap())));
        assert!(arena.lock().compiled.is_empty());
    }
}
