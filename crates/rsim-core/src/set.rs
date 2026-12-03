//! The arenas of the packet sets: the frozen base of a twin and the scratch
//! arena of one query.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use rsim_dd::{Dd, DdError, Edge, Frozen, MapId};

use crate::addr::Prefix;
use crate::bits::{self, Bank, FieldBits, level};
use crate::field::FieldValue;
use crate::packet_set::Uniform;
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
    /// The cube of all levels of the current bank.
    pub(crate) cur_cube: Edge,
    /// The cube of the inner levels of the header bits below the
    /// encapsulation fields.
    pub(crate) inner_cube: Edge,
    /// The cube of all current levels and inner header levels.
    pub(crate) cur_inner_cube: Edge,
    /// The original bank equals the current bank on the flow bits.
    pub(crate) eq_flow: Edge,
    /// The current bank equals the work bank on the flow bits.
    pub(crate) eq_cw_flow: Edge,
    /// The cube of the flow bits on the current bank.
    pub(crate) cur_flow_cube: Edge,
    /// The cube of the flow bits on the work bank.
    pub(crate) work_flow_cube: Edge,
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
    pub(crate) definite: BTreeMap<Match, Edge>,
    pub(crate) upper: BTreeMap<Match, Edge>,
    /// The largest table sizes of the run arenas on this base so far.
    room: Room,
}

/// The table room of a new arena when no run arena has given a size: nodes
/// and cache entries.
const ROOM: usize = 1 << 16;
/// The most table room that a run arena takes from the sizes of the run
/// arenas before it.
const MAX_ROOM: usize = 1 << 18;

/// The largest number of local nodes and of cache entries of a run arena.
#[derive(Debug, Default)]
struct Room {
    nodes: AtomicUsize,
    cache: AtomicUsize,
}

impl SetBase {
    /// Builds the base with the predicates of a twin. The validator checks
    /// the frozen arena.
    pub fn build<'a>(
        predicates: impl IntoIterator<Item = &'a crate::predicate::RulePredicate>,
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
        let mut eq_flow = Edge::TRUE;
        let mut eq_cw_flow = Edge::TRUE;
        for &x in flow.iter().rev() {
            eq_flow = b.eq_bit(x, Bank::Original, Bank::Current, eq_flow)?;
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
        let mut definite = BTreeMap::new();
        let mut upper = BTreeMap::new();
        for p in predicates {
            if !definite.contains_key(&p.definite) {
                let e = b.compile(&p.definite, false)?;
                definite.insert(p.definite.clone(), e);
            }
            if !upper.contains_key(&p.upper) {
                let e = b.compile(&p.upper, true)?;
                upper.insert(p.upper.clone(), e);
            }
        }
        let frozen = dd.freeze()?;
        Ok(Arc::new(SetBase {
            frozen,
            eq,
            orig_cube,
            cur_cube,
            inner_cube,
            cur_inner_cube,
            eq_flow,
            eq_cw_flow,
            cur_flow_cube,
            work_flow_cube,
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
            definite,
            upper,
            room: Room::default(),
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
    /// The original and the work levels of the flow bits swap.
    OriginalWorkFlow,
    /// The original and the current levels of the flow bits swap.
    OriginalCurrentFlow,
    /// A flow relation in the reverse direction: source and destination
    /// swap, and the two banks swap.
    ReverseFlow,
    /// The source and destination fields of the current bank swap.
    ReplySwap,
    /// The source and destination addresses and ports of the current bank swap.
    ReplySwapFlow,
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
    pub(crate) definite: BTreeMap<Match, Edge>,
    pub(crate) upper: BTreeMap<Match, Edge>,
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
    /// True for a run arena: it records its table sizes on the base when
    /// it drops.
    run: bool,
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
    /// An arena whose tables start with room for 65,536 nodes and cache
    /// entries, or for the budget if it is smaller.
    pub fn new(base: &Arc<SetBase>, budget: Option<usize>) -> Arc<SetArena> {
        SetArena::with_room(base, budget, false, ROOM, ROOM)
    }

    /// An arena for one run of a query. Its tables start with room for the
    /// largest number of nodes and of cache entries of the run arenas on
    /// the base before it, at least 65,536 and at most 262,144 each,
    /// and at most the budget. When it drops, it records its own sizes on
    /// the base. The room changes no result.
    pub fn for_run(base: &Arc<SetBase>, budget: Option<usize>) -> Arc<SetArena> {
        let room = |seen: &AtomicUsize| seen.load(Ordering::Relaxed).clamp(ROOM, MAX_ROOM);
        let (nodes, cache) = (room(&base.room.nodes), room(&base.room.cache));
        SetArena::with_room(base, budget, true, nodes, cache)
    }

    fn with_room(
        base: &Arc<SetBase>,
        budget: Option<usize>,
        run: bool,
        nodes: usize,
        cache: usize,
    ) -> Arc<SetArena> {
        let mut dd = Dd::scratch(Arc::clone(&base.frozen), budget);
        dd.set_shadow(false);
        let cap = budget.unwrap_or(usize::MAX);
        dd.reserve_tables(nodes.min(cap), cache.min(cap));
        Arc::new(SetArena {
            base: Arc::clone(base),
            budget,
            run,
            inner: Mutex::new(Inner {
                dd,
                fault: None,
                definite: BTreeMap::new(),
                upper: BTreeMap::new(),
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

    /// The number of nodes of this arena, without the base.
    pub fn local_nodes(&self) -> usize {
        self.lock().dd.local_nodes()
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
            definite: &mut inner.definite,
            upper: &mut inner.upper,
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

impl Drop for SetArena {
    fn drop(&mut self) {
        if !self.run {
            return;
        }
        let inner = self.inner.get_mut().unwrap_or_else(|e| e.into_inner());
        let room = &self.base.room;
        room.nodes
            .fetch_max(inner.dd.local_nodes(), Ordering::Relaxed);
        room.cache
            .fetch_max(inner.dd.cache_entries(), Ordering::Relaxed);
    }
}

/// The operations on one locked arena.
pub(crate) struct Ops<'a> {
    pub(crate) dd: &'a mut Dd,
    pub(crate) base: &'a SetBase,
    definite: &'a mut BTreeMap<Match, Edge>,
    upper: &'a mut BTreeMap<Match, Edge>,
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
        let found = if upper {
            self.base.upper.get(m).or_else(|| self.upper.get(m))
        } else {
            self.base.definite.get(m).or_else(|| self.definite.get(m))
        };
        if let Some(&e) = found {
            return Ok(e);
        }
        let e = Builder { dd: self.dd }.compile(m, upper)?;
        if upper {
            self.upper.insert(m.clone(), e);
        } else {
            self.definite.insert(m.clone(), e);
        }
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
            MapKind::OriginalWorkFlow => swap(Bank::Original, Bank::Work, &flow),
            MapKind::OriginalCurrentFlow => swap(Bank::Original, Bank::Current, &flow),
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
            MapKind::ReverseFlow => {
                let pairs = bits::swap_pairs();
                let sw = swapped(&pairs);
                flow.iter()
                    .flat_map(|&x| {
                        let y = sw(x);
                        [
                            (level(x, Bank::Original), level(y, Bank::Current)),
                            (level(x, Bank::Current), level(y, Bank::Original)),
                        ]
                    })
                    .collect()
            }
            MapKind::ReplySwap => bits::swap_pairs()
                .into_iter()
                .flat_map(|(a, b)| {
                    let (a, b) = (level(a, Bank::Current), level(b, Bank::Current));
                    [(a, b), (b, a)]
                })
                .collect(),
            MapKind::ReplySwapFlow => bits::swap_flow_pairs()
                .into_iter()
                .flat_map(|(a, b)| {
                    let (a, b) = (level(a, Bank::Current), level(b, Bank::Current));
                    [(a, b), (b, a)]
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

/// The function that gives the partner of a bit in a list of swap pairs.
fn swapped(pairs: &[(u32, u32)]) -> impl Fn(u32) -> u32 + '_ {
    move |x| {
        for &(a, b) in pairs {
            if x == a {
                return b;
            }
            if x == b {
                return a;
            }
        }
        x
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
            (SRC_IP, self.addr_cond(SRC_IP, &m.src_ip)?),
            (DST_IP, self.addr_cond(DST_IP, &m.dst_ip)?),
            (PROTOCOL, self.value_cond(PROTOCOL, &m.protocol)?),
            (SRC_PORT, self.port_cond(SRC_PORT, &m.src_port)?),
            (DST_PORT, self.port_cond(DST_PORT, &m.dst_port)?),
            (DSCP, self.value_cond(DSCP, &m.dscp)?),
            (ECN, self.value_cond(ECN, &m.ecn)?),
            (FRAGMENT, self.fragment_cond(&m.fragment)?),
            (TCP_FLAGS, self.flags_cond(&m.tcp_flags)?),
            (ICMP_TYPE, self.value_cond(ICMP_TYPE, &m.icmp_type)?),
            (ICMP_CODE, self.value_cond(ICMP_CODE, &m.icmp_code)?),
            (SRC_MAC, self.mac_cond(SRC_MAC, &m.src_mac)?),
            (DST_MAC, self.mac_cond(DST_MAC, &m.dst_mac)?),
            (VLAN, self.port_cond(VLAN, &m.vlan)?),
            (L2_PRIORITY, self.value_cond(L2_PRIORITY, &m.l2_priority)?),
            (VLAN_TPID, self.port_cond(VLAN_TPID, &m.vlan_tpid)?),
            (INNER_VLAN, self.port_cond(INNER_VLAN, &m.inner_vlan)?),
            (
                INNER_L2_PRIORITY,
                self.value_cond(INNER_L2_PRIORITY, &m.inner_l2_priority)?,
            ),
            (
                INNER_VLAN_TPID,
                self.port_cond(INNER_VLAN_TPID, &m.inner_vlan_tpid)?,
            ),
            (MPLS_TC, self.value_cond(MPLS_TC, &m.mpls_tc)?),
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
/// the address family.
pub(crate) fn prefix_lits(f: FieldBits, bank: Bank, p: &Prefix) -> Vec<(u32, bool)> {
    let off = if p.is_ipv4() { 96 } else { 0 };
    let mut lits = vec![(level(bits::AF, bank), !p.is_ipv4())];
    for i in 0..p.len() {
        lits.push((level(f.bit(off + u32::from(i)), bank), p.bit(i)));
    }
    lits
}
