//! The packet set.
//!
//! A packet set is a region of header space. It holds pairs of the original
//! request header and the current header. The representation is a decision
//! diagram in the arena of its query. Functions use only the operations of
//! this interface. A field with no constraint has all values.

use std::collections::BTreeMap;

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use rsim_dd::{DdError, Edge};

use crate::addr::{Mac, Prefix};
use crate::bits::{self, Bank, FieldBits, level};
use crate::field::FieldValue;
use crate::header::{Header, HeaderField, PROTO_ICMP, PROTO_ICMPV6};
use crate::predicate::RulePredicate;
use crate::prefix_table::PrefixTable;
use crate::set::{Builder, MapKind, Ops, SetArena, prefix_lits};

const MEMO_ORIGINAL: u8 = 0;
const MEMO_DSCP: u8 = 1;
const MEMO_ECN: u8 = 2;

/// One member of a packet set: the original request header and the current header.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PacketPair {
    pub original: Header,
    pub current: Header,
}

/// The result of an encapsulation: the encapsulated packets, and the packets
/// that had an encapsulation already.
#[derive(Clone, Debug)]
pub struct Encapsulated {
    pub done: PacketSet,
    pub nested: PacketSet,
}

/// The result of a decapsulation: the decapsulated packets, and the packets
/// that had no encapsulation.
#[derive(Clone, Debug)]
pub struct Decapsulated {
    pub done: PacketSet,
    pub plain: PacketSet,
}

/// One VLAN tag: the VLAN and the TPID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VlanTag {
    pub vlan: u16,
    pub tpid: u16,
}

impl VlanTag {
    /// A tag with the TPID of IEEE 802.1Q.
    pub fn dot1q(vlan: u16) -> Self {
        VlanTag {
            vlan,
            tpid: bits::TPID_8021Q,
        }
    }

    /// The tag as text: the VLAN, and the TPID when it is not `0x8100`.
    pub fn text(&self) -> String {
        if self.tpid == bits::TPID_8021Q {
            format!("VLAN {}", self.vlan)
        } else {
            format!("VLAN {} TPID {:#06x}", self.vlan, self.tpid)
        }
    }
}

/// The result of a push of a VLAN tag: the frames with the new tag, and the
/// frames that had 2 tags already.
#[derive(Clone, Debug)]
pub struct Pushed {
    pub done: PacketSet,
    pub full: PacketSet,
}

/// A set of packet pairs in the arena of one query. Two sets of one query
/// with the same members have the same edge.
///
/// The original request has no encapsulation. The inner level holds the
/// inner header of an encapsulated current header, and it is free for a
/// current header with no encapsulation.
#[derive(Clone)]
pub struct PacketSet {
    arena: Arc<SetArena>,
    edge: Edge,
}

impl PartialEq for PacketSet {
    fn eq(&self, other: &Self) -> bool {
        self.edge == other.edge && Arc::ptr_eq(&self.arena, &other.arena)
    }
}

impl Eq for PacketSet {}

impl PartialOrd for PacketSet {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The order is by edge, and then by arena. Only membership tests of the
/// executor use it. No output order depends on it.
impl Ord for PacketSet {
    fn cmp(&self, other: &Self) -> Ordering {
        self.edge.cmp(&other.edge).then_with(|| {
            (Arc::as_ptr(&self.arena) as usize).cmp(&(Arc::as_ptr(&other.arena) as usize))
        })
    }
}

impl Hash for PacketSet {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.edge.hash(state);
    }
}

impl fmt::Debug for PacketSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.witness() {
            None => write!(f, "PacketSet(empty)"),
            Some(w) => write!(f, "PacketSet({:?} {:?}, ...)", self.edge, w.current),
        }
    }
}

/// The result of a split by a predicate with match bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split {
    /// Packets in the definite match set `M-`.
    pub matched: PacketSet,
    /// Packets in `M+` and not in `M-`.
    pub uncertain: PacketSet,
    /// Packets not in `M+`.
    pub unmatched: PacketSet,
}

/// Which address field a prefix partition reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddrField {
    Src,
    Dst,
}

/// The result of a partition by a prefix table with longest-prefix match.
#[derive(Debug)]
pub struct PrefixPartition<'t, V> {
    /// For each matched prefix, in prefix order: the value and the packets.
    pub matched: Vec<(Prefix, &'t V, PacketSet)>,
    /// Packets with a known address that no prefix contains.
    pub unmatched: PacketSet,
    /// Packets where the address is unknown.
    pub uncertain: PacketSet,
}

/// The result of a partition by destination MAC address.
#[derive(Debug)]
pub struct MacPartition<'t, V> {
    /// For each matched MAC, in MAC order: the value and the packets.
    pub matched: Vec<(Mac, &'t V, PacketSet)>,
    /// Packets with a known destination MAC that is not in the table.
    pub unmatched: PacketSet,
    /// Packets where the destination MAC is unknown.
    pub uncertain: PacketSet,
}

/// The result of a partition by the group of an exact value.
#[derive(Debug)]
pub struct ValuePartition {
    /// The groups with packets, in key order.
    pub groups: Vec<ValueGroup>,
    /// Packets with a known value that the list does not hold.
    pub unmatched: PacketSet,
    /// Packets where the value is unknown.
    pub uncertain: PacketSet,
}

/// The packets of one group of a [`ValuePartition`].
#[derive(Clone, Debug)]
pub struct ValueGroup {
    pub key: u32,
    /// The indexes of the values of the group that the packets have, sorted.
    pub values: Vec<usize>,
    pub packets: PacketSet,
}

/// A rewrite of the current header. `None` leaves a field as it is.
/// A rewrite never changes the original request header.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rewrite {
    pub src_ip: Option<FieldValue<std::net::IpAddr>>,
    pub dst_ip: Option<FieldValue<std::net::IpAddr>>,
    pub src_port: Option<FieldValue<u16>>,
    pub dst_port: Option<FieldValue<u16>>,
    pub dscp: Option<FieldValue<u8>>,
    pub ecn: Option<FieldValue<u8>>,
    pub src_mac: Option<FieldValue<Mac>>,
    pub dst_mac: Option<FieldValue<Mac>>,
    pub vlan: Option<FieldValue<u16>>,
    pub l2_priority: Option<FieldValue<u8>>,
    pub inner_l2_priority: Option<FieldValue<u8>>,
    pub mpls_tc: Option<FieldValue<u8>>,
}

impl Rewrite {
    pub fn is_identity(&self) -> bool {
        *self == Rewrite::default()
    }

    /// The rewrite of one header. A rewrite does not create a header that
    /// is absent, and `FieldValue::Absent` leaves a present field unchanged.
    /// The outer tag fields change only on a header with a present outer
    /// tag.
    /// An IP rewrite whose address family differs from the header sets that
    /// field to unknown unless both IP fields are rewritten to the same family.
    pub fn apply_to(&self, h: &mut Header) {
        fn set<T: Copy>(slot: &mut FieldValue<T>, v: Option<FieldValue<T>>) {
            if let Some(v) = v
                && !matches!(v, FieldValue::Absent)
                && slot.is_present()
            {
                *slot = v;
            }
        }
        let both_ip_v6 = match (self.src_ip, self.dst_ip) {
            (Some(FieldValue::Known(a)), Some(FieldValue::Known(b)))
                if a.is_ipv6() == b.is_ipv6() =>
            {
                Some(a.is_ipv6())
            }
            _ => None,
        };
        let encap_v6 = match h.encap.first() {
            Some(
                crate::header::Encap::Gre { src, .. }
                | crate::header::Encap::Vxlan { src, .. }
                | crate::header::Encap::Wireguard { src, .. }
                | crate::header::Encap::Vcmp { src, .. },
            ) => Some(src.is_ipv6()),
            _ => None,
        };
        let h_v6 = match (h.src_ip, h.dst_ip) {
            (FieldValue::Known(a), _) | (_, FieldValue::Known(a)) => a.is_ipv6(),
            _ => encap_v6.unwrap_or(h.ipv6),
        };
        let can_flip = both_ip_v6.is_some_and(|v6| encap_v6.is_none_or(|ev6| ev6 == v6));
        h.ipv6 = both_ip_v6.filter(|_| can_flip).unwrap_or(h_v6);
        let ip_val = |v: Option<FieldValue<std::net::IpAddr>>| match (v, can_flip) {
            (Some(FieldValue::Known(a)), false) if a.is_ipv6() != h_v6 => Some(FieldValue::Unknown),
            _ => v,
        };
        let (outer_presence, inner_presence) = h.tag_presence();
        let outer_present = outer_presence == Some(true);
        let inner_absent = inner_presence == Some(false);
        set(&mut h.src_ip, ip_val(self.src_ip));
        set(&mut h.dst_ip, ip_val(self.dst_ip));
        set(&mut h.src_port, self.src_port);
        set(&mut h.dst_port, self.dst_port);
        set(
            &mut h.dscp,
            self.dscp.map(|v| bits::normalize(bits::DSCP, v)),
        );
        set(&mut h.ecn, self.ecn.map(|v| bits::normalize(bits::ECN, v)));
        set(&mut h.src_mac, self.src_mac);
        set(&mut h.dst_mac, self.dst_mac);
        if outer_present {
            set(
                &mut h.vlan,
                self.vlan.map(|v| bits::normalize(bits::VLAN, v)),
            );
            set(
                &mut h.l2_priority,
                self.l2_priority
                    .map(|v| bits::normalize(bits::L2_PRIORITY, v)),
            );
        }
        if !inner_absent {
            set(
                &mut h.inner_l2_priority,
                self.inner_l2_priority
                    .map(|v| bits::normalize(bits::INNER_L2_PRIORITY, v)),
            );
        }
        set(
            &mut h.mpls_tc,
            self.mpls_tc.map(|v| bits::normalize(bits::MPLS_TC, v)),
        );
        if let Some(crate::header::Encap::Mpls { traffic_class, .. }) = h.encap.first_mut() {
            *traffic_class = h.mpls_tc;
        }
    }

    /// The fields of the rewrite with their bits and their new values.
    fn fields(&self) -> Vec<(FieldBits, FieldValue<u128>)> {
        let ip = |v: FieldValue<std::net::IpAddr>| v.map(bits::addr_value);
        let n = |v: FieldValue<u16>| v.map(u128::from);
        let b = |v: FieldValue<u8>| v.map(u128::from);
        let m = |v: FieldValue<Mac>| v.map(bits::mac_bits);
        let mut out = Vec::new();
        let mut push = |f: FieldBits, v: Option<FieldValue<u128>>| {
            if let Some(v) = v {
                out.push((f, v));
            }
        };
        push(bits::SRC_IP, self.src_ip.map(ip));
        push(bits::DST_IP, self.dst_ip.map(ip));
        push(bits::SRC_PORT, self.src_port.map(n));
        push(bits::DST_PORT, self.dst_port.map(n));
        push(bits::DSCP, self.dscp.map(b));
        push(bits::ECN, self.ecn.map(b));
        push(bits::SRC_MAC, self.src_mac.map(m));
        push(bits::DST_MAC, self.dst_mac.map(m));
        push(bits::VLAN, self.vlan.map(n));
        push(bits::L2_PRIORITY, self.l2_priority.map(b));
        push(bits::INNER_L2_PRIORITY, self.inner_l2_priority.map(b));
        push(bits::MPLS_TC, self.mpls_tc.map(b));
        out
    }
}

/// A QoS header field over the members of a set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Uniform<T> {
    Value(T),
    /// The members of the set have different values.
    Varies,
    /// The set is empty.
    None,
}

/// The direction of a session lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionDirection {
    /// The packets of the flow that created the session.
    Forward,
    /// The packets of the reply flow.
    Reply,
}

/// The result of a session lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionSplit {
    /// The packets that match the session, translated when requested.
    pub matched: PacketSet,
    /// The packets that can match the session: an unknown port against a
    /// known port.
    pub uncertain: PacketSet,
    /// The packets whose flow has more than one binding in the session.
    /// Headers cannot decide which binding applies.
    pub ambiguous: PacketSet,
    /// The packets that do not match the session.
    pub unmatched: PacketSet,
}

/// The packets of a set by group of the entry of their longest-prefix
/// match. Each group has its key, the entries that the walk reached, the
/// trie nodes whose whole subtree went to the group, and its packets.
#[derive(Clone, Debug)]
pub struct GroupPartition<K> {
    pub groups: Vec<GroupPart<K>>,
    pub unmatched: PacketSet,
    pub uncertain: PacketSet,
}

/// The packets of one group of a [`GroupPartition`].
#[derive(Clone, Debug)]
pub struct GroupPart<K> {
    pub key: K,
    /// The indexes of the entries that the walk reached, sorted.
    pub entries: Vec<usize>,
    /// The trie nodes whose whole subtree went to the group.
    pub subtrees: Vec<u32>,
    pub packets: PacketSet,
}

impl PacketSet {
    fn with(&self, edge: Edge) -> PacketSet {
        PacketSet {
            arena: Arc::clone(&self.arena),
            edge,
        }
    }

    /// The arena of the query of this set.
    pub fn arena(&self) -> &Arc<SetArena> {
        &self.arena
    }

    /// Runs `f` on the arena of this set and the edges of `others`. Sets of
    /// another query are a fault.
    fn run<R>(
        &self,
        others: &[&PacketSet],
        f: impl FnOnce(&mut Ops<'_>) -> Result<R, DdError>,
    ) -> Option<R> {
        if others.iter().any(|o| !Arc::ptr_eq(&o.arena, &self.arena)) {
            self.arena.record(DdError::InvariantBroken(
                "an operation on packet sets of two queries".to_string(),
            ));
            return None;
        }
        self.arena.run(f)
    }

    fn op(
        &self,
        others: &[&PacketSet],
        f: impl FnOnce(&mut Ops<'_>) -> Result<Edge, DdError>,
    ) -> PacketSet {
        let e = self.run(others, f).unwrap_or(Edge::FALSE);
        self.with(e)
    }

    /// The empty set of the same query.
    pub fn empty(&self) -> PacketSet {
        self.with(Edge::FALSE)
    }

    /// The set of one request: the original request is the header itself.
    /// A field that the header does not state has all values, with the
    /// same value in the original request and the current header. The
    /// exceptions are the VLAN tags: an inner tag that the header does not
    /// state is absent, and a TPID that it does not state is `0x8100`.
    ///
    /// For an encapsulated header, the original request is the inner
    /// header, and the current header is the encapsulated header. The outer
    /// header must not have an unstated field.
    pub fn single(arena: &Arc<SetArena>, h: &Header) -> PacketSet {
        assert!(
            h.has_valid_encap(),
            "a header has an inner header exactly with one encapsulation"
        );
        if let Some(inner) = &h.inner {
            let mut outer = h.clone();
            outer.inner = None;
            return Self::single(arena, inner).encapsulate(&outer).done;
        }
        Self::single_fields(arena, h)
    }

    /// The set of one request from the fields and the encapsulation of `h`.
    /// The inner level is free. A header whose addresses have 2 address
    /// families gives the empty set.
    fn single_fields(arena: &Arc<SetArena>, h: &Header) -> PacketSet {
        if let Err(e) = bits::validate(h) {
            arena.record(e);
            return PacketSet {
                arena: Arc::clone(arena),
                edge: Edge::FALSE,
            };
        }
        let Some(enc) = bits::encode(h) else {
            return PacketSet {
                arena: Arc::clone(arena),
                edge: Edge::FALSE,
            };
        };
        let e = arena
            .run(|ops| {
                let mut b = ops.builder();
                let mut acc = Edge::TRUE;
                for x in (0..bits::BITS).rev() {
                    acc = match enc[x as usize] {
                        Some(v) => {
                            b.dd.literals(&[
                                (level(x, Bank::Original), v),
                                (level(x, Bank::Current), v),
                            ])
                            .and_then(|l| b.dd.and(l, acc))?
                        }
                        None => b.eq_bit(x, Bank::Original, Bank::Current, acc)?,
                    };
                }
                // A free presence bit: an absent header has zero bits.
                for p in [
                    bits::P_PORTS,
                    bits::P_TCP,
                    bits::P_ICMP,
                    bits::P_VLAN,
                    bits::P_MPLS,
                ] {
                    if enc[p as usize].is_none() {
                        let z = b.absent_zero(p, Bank::Current)?;
                        acc = b.dd.and(acc, z)?;
                    }
                }
                // An outer tag that the request does not state has the
                // TPID 0x8100 where it is present.
                if enc[bits::P_VLAN as usize].is_none() {
                    let p = b.var(bits::P_VLAN, Bank::Current)?;
                    let tpid =
                        b.value(bits::VLAN_TPID, Bank::Current, u128::from(bits::TPID_8021Q))?;
                    let e = b.dd.or(p.not(), tpid)?;
                    acc = b.dd.and(acc, e)?;
                }
                // Exclude the unused fragment encoding 0b11 when fragment is free.
                if enc[bits::FRAGMENT.bit(0) as usize].is_none()
                    || enc[bits::FRAGMENT.bit(1) as usize].is_none()
                {
                    let f0 = b.var(bits::FRAGMENT.bit(0), Bank::Current)?;
                    let f1 = b.var(bits::FRAGMENT.bit(1), Bank::Current)?;
                    let invalid = b.dd.and(f0, f1)?;
                    acc = b.dd.and(acc, invalid.not())?;
                }
                if h.fragment.is_unstated() || h.protocol.is_unstated() {
                    let valid = transport_shapes(&mut b, h)?;
                    acc = b.dd.and(acc, valid)?;
                }
                Ok(acc)
            })
            .unwrap_or(Edge::FALSE);
        PacketSet {
            arena: Arc::clone(arena),
            edge: e,
        }
    }

    /// The set of one pair of headers. Each header must state all fields.
    /// Each header retains its own address family. The original request
    /// has no encapsulation.
    pub fn pair(arena: &Arc<SetArena>, p: &PacketPair) -> PacketSet {
        assert!(
            p.original.encap.is_empty()
                && p.original.inner.is_none()
                && p.current.has_valid_encap(),
            "the original request has no encapsulation, and a header has an inner header exactly with one encapsulation"
        );
        if let Err(e) = bits::validate(&p.original).and_then(|_| bits::validate(&p.current)) {
            arena.record(e);
            return PacketSet {
                arena: Arc::clone(arena),
                edge: Edge::FALSE,
            };
        }
        let Some((o, c, i)) = pair_bits(p) else {
            return PacketSet {
                arena: Arc::clone(arena),
                edge: Edge::FALSE,
            };
        };
        let e = arena
            .run(|ops| {
                let mut lits = Vec::new();
                for x in 0..bits::BITS {
                    if let Some(v) = o[x as usize] {
                        lits.push((level(x, Bank::Original), v));
                    }
                    if let Some(v) = c[x as usize] {
                        lits.push((level(x, Bank::Current), v));
                    }
                    if let Some(v) = i.as_ref().and_then(|i| i[x as usize])
                        && bits::header_bits().contains(&x)
                    {
                        lits.push((level(x, Bank::Inner), v));
                    }
                }
                ops.dd.literals(&lits)
            })
            .unwrap_or(Edge::FALSE);
        PacketSet {
            arena: Arc::clone(arena),
            edge: e,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.edge == Edge::FALSE
    }

    pub fn intersect(&self, other: &PacketSet) -> PacketSet {
        self.op(&[other], |ops| ops.dd.and(self.edge, other.edge))
    }

    pub fn union(&self, other: &PacketSet) -> PacketSet {
        self.op(&[other], |ops| ops.dd.or(self.edge, other.edge))
    }

    pub fn difference(&self, other: &PacketSet) -> PacketSet {
        self.op(&[other], |ops| ops.dd.diff(self.edge, other.edge))
    }

    /// True if each member of this set is in `other`. A fault records the
    /// cause on the arena and returns false.
    pub fn is_subset(&self, other: &PacketSet) -> bool {
        self.run(&[other], |ops| ops.dd.diff(self.edge, other.edge)) == Some(Edge::FALSE)
    }

    /// True if the set holds the pair.
    pub fn contains(&self, p: &PacketPair) -> bool {
        assert!(
            p.current.has_valid_encap(),
            "a header has an inner header exactly with one encapsulation"
        );
        if !p.original.encap.is_empty()
            || p.original.inner.is_some()
            || bits::validate(&p.original).is_err()
            || bits::validate(&p.current).is_err()
        {
            return false;
        }
        let Some((o, c, i)) = pair_bits(p) else {
            return false;
        };
        let bit = |l: u32| -> bool {
            let (x, bank) = (l / 4, l % 4);
            let v = match bank {
                0 => o[x as usize],
                1 => c[x as usize],
                3 => i.as_ref().and_then(|i| i[x as usize]),
                _ => Some(false),
            };
            v == Some(true)
        };
        let edge = self.edge;
        self.arena
            .run(|ops| ops.dd.eval(edge, bit))
            .unwrap_or(false)
    }

    /// One member, if the set is not empty. The engine uses it for reports
    /// and tests. A function must not branch on it. Free bits are 0.
    pub fn witness(&self) -> Option<PacketPair> {
        let path = self.arena.run(|ops| ops.dd.pick_one(self.edge)).flatten()?;
        let mut o = vec![false; bits::BITS as usize];
        let mut c = vec![false; bits::BITS as usize];
        let mut i = vec![false; bits::BITS as usize];
        for (l, v) in path {
            match l % 4 {
                0 => o[(l / 4) as usize] = v,
                1 => c[(l / 4) as usize] = v,
                3 => i[(l / 4) as usize] = v,
                _ => {}
            }
        }
        let header = bits::header_bits();
        Some(PacketPair {
            original: bits::decode(&|b| o[b as usize]),
            current: bits::decode_with(&|b| c[b as usize], &|b| {
                header.contains(&b) && i[b as usize]
            }),
        })
    }

    /// The projection to the original request headers. Each member of the
    /// result has the original request as both headers.
    pub fn project_original(&self) -> PacketSet {
        self.op(&[], |ops| {
            if let Some(&e) = ops.memo.get(&(MEMO_ORIGINAL, self.edge)) {
                return Ok(e);
            }
            let o = ops.dd.exists(self.edge, ops.base.cur_inner_cube)?;
            let e = ops.dd.and(o, ops.base.eq)?;
            ops.memo.insert((MEMO_ORIGINAL, self.edge), e);
            Ok(e)
        })
    }

    /// The members with the current header and the inner header of a member
    /// of the set and with each original request.
    pub fn forget_original(&self) -> PacketSet {
        self.op(&[], |ops| {
            let all: Vec<u32> = (0..bits::BITS).collect();
            let cube = ops.cube(&all, Bank::Original)?;
            ops.dd.exists(self.edge, cube)
        })
    }

    /// Keeps the members whose original request is in `orig`.
    pub fn filter_original(&self, orig: &PacketSet) -> PacketSet {
        self.op(&[orig], |ops| {
            let o = ops.dd.exists(orig.edge, ops.base.cur_inner_cube)?;
            ops.dd.and(self.edge, o)
        })
    }

    /// The projection to fields of the current header. The other fields,
    /// the inner header and the original request have all values. A
    /// projection to an address keeps the address family.
    pub fn project(&self, fields: &[HeaderField]) -> PacketSet {
        self.op(&[], |ops| {
            let keep = kept_bits(fields);
            let drop: Vec<u32> = (0..bits::BITS).filter(|b| !keep.contains(b)).collect();
            let c1 = ops.cube(&drop, Bank::Current)?;
            let all: Vec<u32> = (0..bits::BITS).collect();
            let c2 = ops.cube(&all, Bank::Original)?;
            let cube = ops.dd.and(c1, c2)?;
            let cube = ops.dd.and(cube, ops.base.inner_cube)?;
            let e = ops.dd.exists(self.edge, cube)?;
            zero_dropped_padding(ops, e, fields)
        })
    }

    /// The relation of the original request to fields of the current
    /// header. The other current fields and the inner header have all
    /// values. A projection to an address keeps the address family.
    pub fn project_with_original(&self, fields: &[HeaderField]) -> PacketSet {
        self.op(&[], |ops| {
            let keep = kept_bits(fields);
            let drop: Vec<u32> = (0..bits::BITS).filter(|b| !keep.contains(b)).collect();
            let c = ops.cube(&drop, Bank::Current)?;
            let cube = ops.dd.and(c, ops.base.inner_cube)?;
            let e = ops.dd.exists(self.edge, cube)?;
            zero_dropped_padding(ops, e, fields)
        })
    }

    /// Each original request with the host bits of its pool allocations.
    /// The network bits may differ between the two sides of a NAT binding.
    pub fn project_allocations(&self, pools: &[(HeaderField, u8)]) -> PacketSet {
        let fields: Vec<_> = pools.iter().map(|&(field, _)| field).collect();
        let projected = self.project_with_original(&fields);
        if pools.iter().all(|&(_, length)| length == 0) {
            return projected;
        }
        projected.op(&[], |ops| {
            let drop: Vec<_> = pools
                .iter()
                .flat_map(|&(field, length)| {
                    bits::field_bits(field)
                        .value_bits()
                        .take(usize::from(length))
                })
                .collect();
            let network = ops.cube(&drop, Bank::Current)?;
            ops.dd.exists(projected.edge, network)
        })
    }

    /// A cut between allocations of the same original whose network bits
    /// would be lost in a prefix translation.
    pub fn allocation_network_cut(&self, field: HeaderField, length: u8) -> Option<PacketSet> {
        let edge = self.run(&[], |ops| {
            for bit in bits::field_bits(field)
                .value_bits()
                .take(usize::from(length))
            {
                let l = level(bit, Bank::Current);
                if ops.dd.all_satisfy_lits(self.edge, &[(l, false)])?
                    || ops.dd.all_satisfy_lits(self.edge, &[(l, true)])?
                {
                    continue;
                }
                let v = ops.dd.var(l)?;
                let lo = ops.dd.diff(self.edge, v)?;
                let hi = ops.dd.and(self.edge, v)?;
                let a = ops.dd.exists(lo, ops.base.cur_inner_cube)?;
                let b = ops.dd.exists(hi, ops.base.cur_inner_cube)?;
                if ops.dd.and(a, b)? != Edge::FALSE {
                    return Ok(Some(lo));
                }
            }
            Ok(None)
        })??;
        Some(self.with(edge))
    }

    /// The fields that `pred` reads and that are unknown in a part of the set.
    pub fn open_fields(&self, pred: &RulePredicate) -> Vec<HeaderField> {
        pred.reads()
            .into_iter()
            .filter(|f| {
                let Some(u) = bits::field_bits(*f).unknown else {
                    return false;
                };
                self.run(&[], |ops| {
                    let v = ops.builder().var(u, Bank::Current)?;
                    ops.dd.and(self.edge, v)
                })
                .is_some_and(|e| e != Edge::FALSE)
            })
            .collect()
    }

    /// Splits the set by a predicate on the current header. A packet of the
    /// definite match set outside the upper match bound is uncertain, and
    /// the split then records the fault `DdError::InvariantBroken` on the
    /// arena.
    pub fn split(&self, pred: &RulePredicate) -> Split {
        let r = self.run(&[], |ops| {
            let d = ops.predicate(pred.definite(), false)?;
            let u = ops.predicate(pred.upper(), true)?;
            if d == u {
                let matched = ops.dd.and(self.edge, d)?;
                let unmatched = ops.dd.diff(self.edge, d)?;
                return Ok((matched, Edge::FALSE, unmatched, false));
            }
            let inverted = ops.dd.diff(d, u)? != Edge::FALSE;
            let (d, u) = if inverted {
                (ops.dd.and(d, u)?, ops.dd.or(d, u)?)
            } else {
                (d, u)
            };
            let matched = ops.dd.and(self.edge, d)?;
            let rest = ops.dd.diff(self.edge, d)?;
            let unmatched = ops.dd.diff(rest, u)?;
            let uncertain = ops.dd.diff(rest, unmatched)?;
            Ok((matched, uncertain, unmatched, inverted))
        });
        let (m, u, n, inverted) = r.unwrap_or((Edge::FALSE, Edge::FALSE, Edge::FALSE, false));
        if inverted {
            self.arena.record(DdError::InvariantBroken(
                "the definite match set of a predicate is not in its upper match bound".to_string(),
            ));
        }
        Split {
            matched: self.with(m),
            uncertain: self.with(u),
            unmatched: self.with(n),
        }
    }

    /// Map a known multicast destination to its Ethernet address. Assign
    /// the address for replication or test the existing one for admission.
    /// Constrain the input before comparing bits so unrelated groups never
    /// need to be represented by the decision diagram.
    pub fn multicast_mac(&self, assign: bool) -> PacketSet {
        self.op(&[], |ops| {
            let cur = |b| level(b, Bank::Current);
            let mut input = self.edge;
            if assign {
                let mut fields = vec![bits::U_DST_MAC];
                fields.extend((0..48).map(|i| bits::DST_MAC.bit(i)));
                let cube = ops.cube(&fields, Bank::Current)?;
                input = ops.dd.exists(input, cube)?;
            }
            let mut result = Edge::FALSE;
            for (v6, high, width, end) in [
                (false, 0x01005e000000_u64, 23, 32),
                (true, 0x333300000000_u64, 32, 128),
            ] {
                let mut fixed = vec![
                    (cur(bits::AF), v6),
                    (cur(bits::U_DST_IP), false),
                    (cur(bits::U_DST_MAC), false),
                ];
                fixed.extend(
                    (0..48 - width)
                        .map(|i| (cur(bits::DST_MAC.bit(i)), high & (1_u64 << (47 - i)) != 0)),
                );
                let prefix = ops.dd.literals(&fixed)?;
                let mut part = ops.dd.and(input, prefix)?;
                for off in 0..width {
                    if part == Edge::FALSE {
                        break;
                    }
                    let ip = cur(bits::DST_IP.bit(end - width + off));
                    let mac = cur(bits::DST_MAC.bit(48 - width + off));
                    let both = ops.dd.literals(&[(ip, true), (mac, true)])?;
                    let neither = ops.dd.literals(&[(ip, false), (mac, false)])?;
                    let equal = ops.dd.or(both, neither)?;
                    part = ops.dd.and(part, equal)?;
                }
                result = ops.dd.or(result, part)?;
            }
            Ok(result)
        })
    }

    /// The destination MAC address if the set is non-empty and every member
    /// has the same known destination MAC in the current header.
    pub fn single_dst_mac(&self) -> Option<Mac> {
        let w = self.witness()?;
        let FieldValue::Known(mac) = w.current.dst_mac else {
            return None;
        };
        let mut lits = Vec::with_capacity(49);
        lits.push((level(bits::U_DST_MAC, Bank::Current), false));
        let raw = u64::from_be_bytes([
            0, 0, mac.0[0], mac.0[1], mac.0[2], mac.0[3], mac.0[4], mac.0[5],
        ]);
        for i in 0..48u32 {
            let bit = (raw >> (47 - i)) & 1 != 0;
            lits.push((level(bits::DST_MAC.bit(i), Bank::Current), bit));
        }
        self.run(&[], |ops| ops.dd.all_satisfy_lits(self.edge, &lits))
            .unwrap_or(false)
            .then_some(mac)
    }

    /// Splits the set by one prefix on `field` of the current header, as
    /// `partition_by_prefix` with a table of the prefix. A packet with an
    /// unknown address of the family of the prefix is matched by a prefix of
    /// length 0 and uncertain for a longer prefix. A packet with an unknown
    /// address of the other family is unmatched.
    pub fn split_prefix(&self, field: AddrField, prefix: Prefix) -> Split {
        let f = match field {
            AddrField::Src => bits::SRC_IP,
            AddrField::Dst => bits::DST_IP,
        };
        let u = f.unknown.expect("an address field has an unknown bit");
        let lits = prefix_lits(f, Bank::Current, &prefix);
        let r = self.run(&[], |ops| {
            let uv = ops.builder().var(u, Bank::Current)?;
            let af = ops.builder().var(bits::AF, Bank::Current)?;
            let family = if prefix.is_ipv4() { af.not() } else { af };
            let unknown = ops.dd.and(self.edge, uv)?;
            let same = ops.dd.and(unknown, family)?;
            let other = ops.dd.diff(unknown, family)?;
            let (in_prefix, unc) = if prefix.len() == 0 {
                (same, Edge::FALSE)
            } else {
                (Edge::FALSE, same)
            };
            let known = ops.dd.diff(self.edge, uv)?;
            if known == Edge::FALSE {
                return Ok((in_prefix, unc, other));
            }
            let cube = ops.dd.literals(&lits)?;
            let matched = ops.dd.and(known, cube)?;
            let unmatched = ops.dd.diff(known, cube)?;
            Ok((
                ops.dd.or(matched, in_prefix)?,
                unc,
                ops.dd.or(unmatched, other)?,
            ))
        });
        let (m, u_e, n) = r.unwrap_or((Edge::FALSE, Edge::FALSE, Edge::FALSE));
        Split {
            matched: self.with(m),
            uncertain: self.with(u_e),
            unmatched: self.with(n),
        }
    }

    /// The members with an unknown current address in `field`, and the other
    /// members.
    pub fn by_unknown_address(&self, field: AddrField) -> (PacketSet, PacketSet) {
        let f = match field {
            AddrField::Src => bits::SRC_IP,
            AddrField::Dst => bits::DST_IP,
        };
        self.by_unknown(f.unknown.expect("an address field has an unknown bit"))
    }

    /// The members of the address family of the current header, IPv6 if
    /// `v6`.
    fn family(&self, v6: bool) -> PacketSet {
        self.op(&[], |ops| {
            let af = ops.builder().var(bits::AF, Bank::Current)?;
            ops.dd.and(self.edge, if v6 { af } else { af.not() })
        })
    }

    /// Splits the members of the set, each with an unknown address, by the
    /// entries of `table` of their address family: the members of a family
    /// with no entry, the members of a family whose only entry has length 0
    /// with the index of that entry, and the other members.
    fn unknown_by_family<V, T>(&self, table: &T) -> (PacketSet, Vec<(usize, PacketSet)>, PacketSet)
    where
        T: PrefixTable<V> + ?Sized,
    {
        let mut none = self.empty();
        let mut only = Vec::new();
        let mut other = self.empty();
        if self.is_empty() {
            return (none, only, other);
        }
        for v6 in [false, true] {
            let members = self.family(v6);
            if members.is_empty() {
                continue;
            }
            let Some(root) = table.walk_root(v6) else {
                none = none.union(&members);
                continue;
            };
            // The root of the walk of a family has depth 0. It holds the
            // only entry of the family if it has an entry and no child.
            let node = table.walk_node(root);
            match node.entry {
                Some((i, p, _)) if p.len() == 0 && node.children.iter().all(Option::is_none) => {
                    only.push((i, members));
                }
                Some(_) | None => other = other.union(&members),
            }
        }
        (none, only, other)
    }

    /// Partition by the current unknown bit. Absent fields and known
    /// values belong to the second set, with both header banks intact.
    pub fn by_unknown_field(&self, field: HeaderField) -> (PacketSet, PacketSet) {
        match bits::field_bits(field).unknown {
            Some(bit) => self.by_unknown(bit),
            None => (self.empty(), self.clone()),
        }
    }

    /// The members with an unknown current port and the other members.
    /// Use the source port if `source` is true and the destination port otherwise.
    pub fn by_unknown_port(&self, source: bool) -> (PacketSet, PacketSet) {
        self.by_unknown(if source {
            bits::U_SRC_PORT
        } else {
            bits::U_DST_PORT
        })
    }

    /// The packets with an unknown value of the field of the unknown bit
    /// `u`, and the other packets.
    fn by_unknown(&self, u: u32) -> (PacketSet, PacketSet) {
        let split = self.run(&[], |ops| {
            let uv = ops.builder().var(u, Bank::Current)?;
            Ok((ops.dd.and(self.edge, uv)?, ops.dd.diff(self.edge, uv)?))
        });
        let (unc, known) = split.unwrap_or((Edge::FALSE, Edge::FALSE));
        (self.with(unc), self.with(known))
    }

    /// Partitions the set by destination MAC address against `table`.
    pub fn partition_by_dst_mac<'t, V>(&self, table: &'t BTreeMap<Mac, V>) -> MacPartition<'t, V> {
        let entries: Vec<(&'t Mac, &'t V)> = table.iter().collect();
        let macs: Vec<Mac> = entries.iter().map(|(m, _)| **m).collect();
        let key = |i: usize| u32::try_from(i).expect("fewer MACs than u32::MAX");
        let part = self.partition_by_dst_mac_groups(&macs, &key);
        MacPartition {
            matched: part
                .groups
                .into_iter()
                .map(|g| {
                    let (m, v) = entries[g.key as usize];
                    (*m, v, g.packets)
                })
                .collect(),
            unmatched: part.unmatched,
            uncertain: part.uncertain,
        }
    }

    /// Partitions the set by the group of its destination MAC address.
    /// `macs` is sorted with no duplicate, and `key` gives the group of the
    /// MAC of an index, below `u32::MAX`. The groups are in key order.
    pub fn partition_by_dst_mac_groups(
        &self,
        macs: &[Mac],
        key: &dyn Fn(usize) -> u32,
    ) -> ValuePartition {
        debug_assert!(macs.windows(2).all(|w| w[0] < w[1]));
        let (uncertain, known) = self.by_unknown(bits::U_DST_MAC);
        if known.is_empty() || macs.is_empty() {
            return ValuePartition {
                groups: Vec::new(),
                unmatched: known,
                uncertain,
            };
        }
        // One MAC: one lookup.
        if let Some(mac) = known.single_dst_mac() {
            return match macs.binary_search(&mac) {
                Ok(i) => ValuePartition {
                    groups: vec![ValueGroup {
                        key: key(i),
                        values: vec![i],
                        packets: known,
                    }],
                    unmatched: self.empty(),
                    uncertain,
                },
                Err(_) => ValuePartition {
                    groups: Vec::new(),
                    unmatched: known,
                    uncertain,
                },
            };
        }
        let values: Vec<u128> = macs.iter().map(|m| bits::mac_bits(*m)).collect();
        let walked = known.run(&[], |ops| {
            crate::partition::by_field(ops.dd, known.edge, bits::DST_MAC, &values, key)
        });
        known.value_partition(walked, uncertain)
    }

    /// Partitions the set by the group of the exact address of `field`.
    /// `addrs` is sorted with no duplicate, and `key` gives the group of the
    /// address of an index, below `u32::MAX`. The groups are in key order.
    pub fn partition_by_address(
        &self,
        field: AddrField,
        addrs: &[std::net::IpAddr],
        key: &dyn Fn(usize) -> u32,
    ) -> ValuePartition {
        debug_assert!(addrs.windows(2).all(|w| w[0] < w[1]));
        let f = match field {
            AddrField::Src => bits::SRC_IP,
            AddrField::Dst => bits::DST_IP,
        };
        let (uncertain, known) =
            self.by_unknown(f.unknown.expect("an address field has an unknown bit"));
        if known.is_empty() || addrs.is_empty() {
            return ValuePartition {
                groups: Vec::new(),
                unmatched: known,
                uncertain,
            };
        }
        // One address: one lookup.
        if let Some(a) = known.single_address(field) {
            return match addrs.binary_search(&a) {
                Ok(i) => ValuePartition {
                    groups: vec![ValueGroup {
                        key: key(i),
                        values: vec![i],
                        packets: known,
                    }],
                    unmatched: self.empty(),
                    uncertain,
                },
                Err(_) => ValuePartition {
                    groups: Vec::new(),
                    unmatched: known,
                    uncertain,
                },
            };
        }
        let walked = known.run(&[], |ops| {
            crate::partition::by_address(ops.dd, known.edge, f, addrs, key)
        });
        known.value_partition(walked, uncertain)
    }

    /// Partitions the VXLAN packets of the set by the group of their VNI.
    /// The set holds only VXLAN packets. `vnis` is sorted with no duplicate,
    /// and `key` gives the group of the VNI of an index, below `u32::MAX`.
    /// The groups are in key order.
    pub fn partition_by_vxlan_vni(
        &self,
        vnis: &[u32],
        key: &dyn Fn(usize) -> u32,
    ) -> ValuePartition {
        if vnis.last().is_some_and(|&v| v > bits::VNI_MAX) || !vnis.windows(2).all(|w| w[0] < w[1])
        {
            self.arena.record(DdError::InvariantBroken(
                "expected strictly increasing 24-bit VNIs".into(),
            ));
            return self.value_partition(None, self.empty());
        }
        let keys: Vec<_> = (0..vnis.len()).map(key).collect();
        if keys.contains(&crate::partition::UNMATCHED) {
            self.arena
                .record(DdError::InvariantBroken("reserved VXLAN group key".into()));
            return self.value_partition(None, self.empty());
        }
        let walked = self.run(&[], |ops| {
            if self.is_empty() || vnis.is_empty() {
                return Ok((BTreeMap::new(), self.edge));
            }
            let values: Vec<u128> = vnis.iter().map(|v| u128::from(*v)).collect();
            crate::partition::by_field(ops.dd, self.edge, bits::ENCAP_VNI, &values, &|i| keys[i])
        });
        self.value_partition(walked, self.empty())
    }

    fn value_partition(
        &self,
        walked: Option<crate::partition::ValueGroups>,
        uncertain: PacketSet,
    ) -> ValuePartition {
        let (groups, unmatched) = walked.unwrap_or((BTreeMap::new(), Edge::FALSE));
        ValuePartition {
            groups: groups
                .into_iter()
                .map(|(key, (values, e))| ValueGroup {
                    key,
                    values,
                    packets: self.with(e),
                })
                .collect(),
            unmatched: self.with(unmatched),
            uncertain,
        }
    }

    /// Partitions the set by longest-prefix match of an address field. A
    /// packet with an unknown address is unmatched if the table has no entry
    /// of its address family, in the group of the only entry of its family
    /// if that entry has length 0, and uncertain otherwise.
    pub fn partition_by_prefix<'t, V, T>(
        &self,
        field: AddrField,
        table: &'t T,
    ) -> PrefixPartition<'t, V>
    where
        T: PrefixTable<V> + ?Sized,
    {
        let part = self.partition_by_prefix_group(field, table, &|i, _| i);
        let mut matched: Vec<(Prefix, &'t V, PacketSet)> = part
            .groups
            .into_iter()
            .map(|group| {
                let (p, v) = table.entry(group.key);
                (p, v, group.packets)
            })
            .collect();
        matched.sort_by_key(|(p, _, _)| *p);
        PrefixPartition {
            matched,
            unmatched: part.unmatched,
            uncertain: part.uncertain,
        }
    }

    /// Like [`Self::partition_by_prefix`], including its treatment of unknown
    /// addresses, but materialize one packet set per key. Keep every reached
    /// entry so callers can collect evidence in prefix order.
    pub fn partition_by_prefix_group<V, T, K>(
        &self,
        field: AddrField,
        table: &T,
        key: &dyn Fn(usize, &V) -> K,
    ) -> GroupPartition<K>
    where
        T: PrefixTable<V> + ?Sized,
        K: Ord + Clone,
    {
        let mut part = self.partition_by_group(field, table, key, &|_| None);
        if part.uncertain.is_empty() {
            return part;
        }
        let (no_entry, only, uncertain) = part.uncertain.unknown_by_family::<V, T>(table);
        part.unmatched = part.unmatched.union(&no_entry);
        part.uncertain = uncertain;
        for (i, packets) in only {
            let k = key(i, table.entry(i).1);
            match part.groups.binary_search_by(|g| g.key.cmp(&k)) {
                Ok(pos) => {
                    let group = &mut part.groups[pos];
                    group.packets = group.packets.union(&packets);
                    if let Err(pos) = group.entries.binary_search(&i) {
                        group.entries.insert(pos, i);
                    }
                }
                Err(pos) => part.groups.insert(
                    pos,
                    GroupPart {
                        key: k,
                        entries: vec![i],
                        subtrees: Vec::new(),
                        packets,
                    },
                ),
            }
        }
        part
    }

    /// Partitions the set by the group of the longest-prefix match of an
    /// address field. `key` gives the group of an entry from its index and
    /// its value. `uniform` gives the group of a trie node if each entry of
    /// its subtree has that group; the walk then gives the packets of the
    /// subtree to the group without a descent, if no packet of the subtree
    /// can fall back to another group. A set with one address keeps the
    /// exact entry. The walk follows the projection of the set to the
    /// address, and the set is intersected once with the addresses of each
    /// group.
    pub fn partition_by_group<V, T, K>(
        &self,
        field: AddrField,
        table: &T,
        key: &dyn Fn(usize, &V) -> K,
        uniform: &dyn Fn(u32) -> Option<K>,
    ) -> GroupPartition<K>
    where
        T: PrefixTable<V> + ?Sized,
        K: Ord + Clone,
    {
        let f = match field {
            AddrField::Src => bits::SRC_IP,
            AddrField::Dst => bits::DST_IP,
        };
        let (uncertain, known) =
            self.by_unknown(f.unknown.expect("an address field has an unknown bit"));
        if known.is_empty() {
            return GroupPartition {
                groups: Vec::new(),
                unmatched: known,
                uncertain,
            };
        }
        // One address: one lookup in the table.
        if let Some(a) = known.single_address(field) {
            let found = table
                .longest_match_index(a)
                .map(|(_, i)| (key(i, table.entry(i).1), i));
            return match found {
                Some((k, i)) => GroupPartition {
                    groups: vec![GroupPart {
                        key: k,
                        entries: vec![i],
                        subtrees: Vec::new(),
                        packets: known,
                    }],
                    unmatched: self.empty(),
                    uncertain,
                },
                None => GroupPartition {
                    groups: Vec::new(),
                    unmatched: known,
                    uncertain,
                },
            };
        }
        let walked = known.run(&[], |ops| {
            crate::partition::by_prefix(ops.dd, known.edge, f, table, key, uniform)
        });
        let (groups, unmatched) = walked.unwrap_or((Vec::new(), Edge::FALSE));
        GroupPartition {
            groups: groups
                .into_iter()
                .map(|g| GroupPart {
                    key: g.key,
                    entries: g.entries,
                    subtrees: g.subtrees,
                    packets: self.with(g.edge),
                })
                .collect(),
            unmatched: self.with(unmatched),
            uncertain,
        }
    }

    /// True if at least one member has a known current address in `p`.
    /// Allocates no diagram nodes.
    pub fn intersects_prefix(&self, field: AddrField, p: &Prefix) -> bool {
        let f = match field {
            AddrField::Src => bits::SRC_IP,
            AddrField::Dst => bits::DST_IP,
        };
        let u = f.unknown.expect("an address field has an unknown bit");
        let mut lits = prefix_lits(f, Bank::Current, p);
        lits.push((level(u, Bank::Current), false));
        self.run(&[], |ops| ops.dd.any_satisfies_lits(self.edge, &lits))
            .unwrap_or(false)
    }

    /// True if every member has a known current address in `p`.
    /// Allocates no diagram nodes.
    pub fn within_prefix(&self, field: AddrField, p: &Prefix) -> bool {
        let f = match field {
            AddrField::Src => bits::SRC_IP,
            AddrField::Dst => bits::DST_IP,
        };
        let u = f.unknown.expect("an address field has an unknown bit");
        let mut lits = prefix_lits(f, Bank::Current, p);
        lits.push((level(u, Bank::Current), false));
        self.run(&[], |ops| ops.dd.all_satisfy_lits(self.edge, &lits))
            .unwrap_or(false)
    }

    /// The members with a known current address in `p`.
    pub fn in_prefix(&self, field: AddrField, p: &Prefix) -> PacketSet {
        let f = match field {
            AddrField::Src => bits::SRC_IP,
            AddrField::Dst => bits::DST_IP,
        };
        let u = f.unknown.expect("an address field has an unknown bit");
        let mut lits = prefix_lits(f, Bank::Current, p);
        lits.push((level(u, Bank::Current), false));
        self.op(&[], |ops| {
            let c = ops.dd.literals(&lits)?;
            ops.dd.and(self.edge, c)
        })
    }

    /// The current address of `field`, if the set is non-empty and all members
    /// agree on the same known address. Allocates no diagram nodes.
    pub fn single_address(&self, field: AddrField) -> Option<std::net::IpAddr> {
        self.common_address(field, Bank::Current)
    }

    /// The original address when all members agree on a known value.
    pub fn single_original_address(&self, field: AddrField) -> Option<std::net::IpAddr> {
        self.common_address(field, Bank::Original)
    }

    fn common_address(&self, field: AddrField, bank: Bank) -> Option<std::net::IpAddr> {
        let w = self.witness()?;
        let h = if bank == Bank::Original {
            w.original
        } else {
            w.current
        };
        let (f, addr) = match field {
            AddrField::Src => (bits::SRC_IP, h.src_ip),
            AddrField::Dst => (bits::DST_IP, h.dst_ip),
        };
        let FieldValue::Known(a) = addr else {
            return None;
        };
        let u = f.unknown.expect("an address field has an unknown bit");
        let mut lits = prefix_lits(f, bank, &Prefix::host(a));
        lits.push((level(u, bank), false));
        self.run(&[], |ops| ops.dd.all_satisfy_lits(self.edge, &lits))
            .unwrap_or(false)
            .then_some(a)
    }

    /// Sets the outer VLAN tag of the current header. `None` removes both
    /// tags: the VLAN, the layer 2 priority, the TPID and the inner tag
    /// become absent. `Some(t)` sets the VLAN and the TPID of `t` on each
    /// frame and keeps the inner tag. A frame that had no tag gets an unknown
    /// layer 2 priority. A VLAN above 4095 is unknown.
    pub fn set_vlan(&self, tag: Option<VlanTag>) -> PacketSet {
        self.op(&[], |ops| match tag {
            None => {
                if ops
                    .dd
                    .all_satisfy_lits(self.edge, &[(level(bits::P_VLAN, Bank::Current), false)])?
                {
                    return Ok(self.edge);
                }
                let mut s = self.edge;
                for f in bits::OUTER_TAG.into_iter().chain(bits::INNER_TAG) {
                    s = force_field(ops, s, f, FieldValue::Absent)?;
                }
                Ok(s)
            }
            Some(t) => {
                // The VLAN and the priority share one presence bit, so the
                // set is split by the presence before the VLAN changes.
                let p = bits::VLAN.presence.expect("the VLAN has a presence bit");
                let mut b = ops.builder();
                let pv = b.var(p, Bank::Current)?;
                let had = ops.dd.and(self.edge, pv)?;
                let none = ops.dd.diff(self.edge, pv)?;
                let vlan = u128::from(t.vlan);
                let tag = if bits::fits(bits::VLAN, vlan) {
                    FieldValue::Known(vlan)
                } else {
                    FieldValue::Unknown
                };
                let tpid = FieldValue::Known(u128::from(t.tpid));
                let had = force_field(ops, had, bits::VLAN, tag)?;
                let had = force_field(ops, had, bits::VLAN_TPID, tpid)?;
                let none = force_field(ops, none, bits::VLAN, tag)?;
                let none = force_field(ops, none, bits::L2_PRIORITY, FieldValue::Unknown)?;
                let none = force_field(ops, none, bits::VLAN_TPID, tpid)?;
                ops.dd.or(had, none)
            }
        })
    }

    /// Removes the inner VLAN tag of the current header. The outer tag
    /// stays.
    pub fn clear_inner_vlan(&self) -> PacketSet {
        self.op(&[], |ops| {
            let mut s = self.edge;
            for f in bits::INNER_TAG {
                s = force_field(ops, s, f, FieldValue::Absent)?;
            }
            Ok(s)
        })
    }

    /// Pushes a new outer VLAN tag with the VLAN `vlan`, the TPID `tpid` and
    /// an unknown layer 2 priority. The outer tag of a tagged frame becomes
    /// its inner tag. A frame that has 2 tags already is in `full`. A VLAN
    /// above 4095 is unknown.
    pub fn push_vlan(&self, vlan: u16, tpid: u16) -> Pushed {
        let r = self.run(&[], |ops| {
            let c = Bank::Current;
            let mut b = ops.builder();
            let outer = b.var(bits::P_VLAN, c)?;
            let inner = b.var(bits::P_INNER_VLAN, c)?;
            let full = ops.dd.and(self.edge, inner)?;
            let rest = ops.dd.diff(self.edge, inner)?;
            let one = ops.dd.and(rest, outer)?;
            let none = ops.dd.diff(rest, outer)?;
            // The outer tag of a frame with 1 tag moves to the inner tag.
            let inner_cube = ops.cube(&bits::tag_bits(&bits::INNER_TAG), c)?;
            let one = ops.dd.exists(one, inner_cube)?;
            let m = ops.map(MapKind::Tags)?;
            let one = ops.dd.rename(one, m)?;
            let outer_cube = ops.cube(&bits::tag_bits(&bits::OUTER_TAG), c)?;
            let none = ops.dd.exists(none, outer_cube)?;
            let moved = ops.dd.or(one, none)?;
            let vlan = u128::from(vlan);
            let known = bits::fits(bits::VLAN, vlan);
            let value = if known { vlan } else { 0 };
            let mut lits = crate::set::value_lits(bits::VLAN, c, value);
            lits.extend(crate::set::value_lits(bits::VLAN_TPID, c, u128::from(tpid)));
            lits.extend(crate::set::value_lits(bits::L2_PRIORITY, c, 0));
            lits.extend([
                (level(bits::P_VLAN, c), true),
                (level(bits::U_VLAN, c), !known),
                (level(bits::U_L2_PRIORITY, c), true),
            ]);
            let tag = ops.dd.literals(&lits)?;
            let done = ops.dd.and(moved, tag)?;
            Ok((done, full))
        });
        let (done, full) = r.unwrap_or((Edge::FALSE, Edge::FALSE));
        Pushed {
            done: self.with(done),
            full: self.with(full),
        }
    }

    /// Pops the outer VLAN tag of the current header. The inner tag of a
    /// frame with 2 tags becomes its outer tag. An untagged frame stays as
    /// it is.
    pub fn pop_vlan(&self) -> PacketSet {
        self.op(&[], |ops| {
            let c = Bank::Current;
            let inner = ops.builder().var(bits::P_INNER_VLAN, c)?;
            let two = ops.dd.and(self.edge, inner)?;
            let mut one = ops.dd.diff(self.edge, inner)?;
            for f in bits::OUTER_TAG {
                one = force_field(ops, one, f, FieldValue::Absent)?;
            }
            let outer_cube = ops.cube(&bits::tag_bits(&bits::OUTER_TAG), c)?;
            let two = ops.dd.exists(two, outer_cube)?;
            let m = ops.map(MapKind::Tags)?;
            let two = ops.dd.rename(two, m)?;
            let z = ops.builder().zeros(&bits::tag_bits(&bits::INNER_TAG), c)?;
            let two = ops.dd.and(two, z)?;
            ops.dd.or(one, two)
        })
    }

    /// Splits the set into the frames with an inner VLAN tag and the rest.
    pub fn split_inner_vlan(&self) -> (PacketSet, PacketSet) {
        let r = self.run(&[], |ops| {
            if ops.dd.all_satisfy_lits(
                self.edge,
                &[(level(bits::P_INNER_VLAN, Bank::Current), false)],
            )? {
                return Ok((Edge::FALSE, self.edge));
            }
            let pv = ops.builder().var(bits::P_INNER_VLAN, Bank::Current)?;
            Ok((ops.dd.and(self.edge, pv)?, ops.dd.diff(self.edge, pv)?))
        });
        let (inner, rest) = r.unwrap_or((Edge::FALSE, Edge::FALSE));
        (self.with(inner), self.with(rest))
    }

    /// True if each frame of the set with an inner VLAN tag has an outer
    /// tag, in the original request, the current header and the inner
    /// header. Each set operation keeps this property; the tests check it.
    pub fn has_valid_tags(&self) -> bool {
        self.run(&[], |ops| {
            let mut b = ops.builder();
            let none = b.value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_NONE)?;
            let encapsulated = b.dd.diff(self.edge, none)?;
            for (bank, s) in [
                (Bank::Original, self.edge),
                (Bank::Current, self.edge),
                (Bank::Inner, encapsulated),
            ] {
                let inner = b.var(bits::P_INNER_VLAN, bank)?;
                let outer = b.var(bits::P_VLAN, bank)?;
                let bad = b.dd.and(s, inner)?;
                let bad = b.dd.diff(bad, outer)?;
                if bad != Edge::FALSE {
                    return Ok(false);
                }
            }
            Ok(true)
        })
        .unwrap_or(false)
    }

    /// Replaces the network bits of the current address. The host bits
    /// stay paired with the original request. A different family or an
    /// unknown host part gives an unknown address.
    pub fn rewrite_prefix(&self, field: AddrField, prefix: Prefix) -> PacketSet {
        let f = match field {
            AddrField::Src => bits::SRC_IP,
            AddrField::Dst => bits::DST_IP,
        };
        let c = Bank::Current;
        self.op(&[], |ops| {
            let af = ops.builder().var(bits::AF, c)?;
            let family = if prefix.is_ipv4() { af.not() } else { af };
            let same = ops.dd.and(self.edge, family)?;
            let other = ops.dd.diff(self.edge, family)?;
            let other = rewrite_field(ops, other, f, FieldValue::Unknown)?;
            if prefix == Prefix::host(prefix.addr()) {
                let value = FieldValue::Known(bits::addr_value(prefix.addr()));
                let mapped = rewrite_field(ops, same, f, value)?;
                return ops.dd.or(mapped, other);
            }
            if prefix.len() == 0 {
                return ops.dd.or(same, other);
            }
            let u = ops
                .builder()
                .var(f.unknown.expect("an IP address has an unknown bit"), c)?;
            let unknown = ops.dd.and(same, u)?;
            let known = ops.dd.diff(same, u)?;
            let network: Vec<_> = f.value_bits().take(usize::from(prefix.len())).collect();
            let cube = ops.cube(&network, c)?;
            let host = ops.dd.exists(known, cube)?;
            let target = ops.builder().prefix(f, c, &prefix)?;
            let mapped = ops.dd.and(host, target)?;
            let kept = ops.dd.or(unknown, other)?;
            ops.dd.or(mapped, kept)
        })
    }

    /// Rewrites fields of the current header. The original request stays.
    /// A rewrite does not create a header that is absent. An IP rewrite whose
    /// address family disagrees with the packet sets that field to unknown
    /// unless both IP fields are rewritten to the same address family.
    pub fn rewrite(&self, rw: &Rewrite) -> PacketSet {
        if rw.is_identity() {
            return self.clone();
        }
        let both_ip_v6 = match (rw.src_ip, rw.dst_ip) {
            (Some(FieldValue::Known(a)), Some(FieldValue::Known(b)))
                if a.is_ipv6() == b.is_ipv6() =>
            {
                Some(a.is_ipv6())
            }
            _ => None,
        };
        let fields = rw.fields();
        self.op(&[], |ops| {
            let mut s = self.edge;
            let mut non_ip = Vec::new();
            if let Some(v6) = both_ip_v6 {
                let af = ops.dd.literals(&[(level(bits::AF, Bank::Current), v6)])?;
                let plain = {
                    let mut b = ops.builder();
                    let none = b.value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_NONE)?;
                    let mpls = b.value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_MPLS)?;
                    b.dd.or(none, mpls)?
                };
                let safe_mask = ops.dd.or(af, plain)?;
                let mut can_flip = ops.dd.and(s, safe_mask)?;
                let mut cannot_flip = ops.dd.diff(s, safe_mask)?;
                if can_flip != Edge::FALSE {
                    let af_cube = ops.cube(&[bits::AF], Bank::Current)?;
                    let e = ops.dd.exists(can_flip, af_cube)?;
                    can_flip = ops.dd.and(e, af)?;
                }
                for (f, v) in fields {
                    if f == bits::SRC_IP || f == bits::DST_IP {
                        if can_flip != Edge::FALSE {
                            can_flip = rewrite_field(ops, can_flip, f, v)?;
                        }
                        if cannot_flip != Edge::FALSE {
                            cannot_flip = rewrite_field(ops, cannot_flip, f, FieldValue::Unknown)?;
                        }
                    } else {
                        non_ip.push((f, v));
                    }
                }
                s = ops.dd.or(can_flip, cannot_flip)?;
            } else {
                non_ip = fields;
            }
            for (f, v) in non_ip {
                let ip_v6 = match (f, rw.src_ip, rw.dst_ip) {
                    (x, Some(FieldValue::Known(a)), _) if x == bits::SRC_IP => Some(a.is_ipv6()),
                    (x, _, Some(FieldValue::Known(a))) if x == bits::DST_IP => Some(a.is_ipv6()),
                    _ => None,
                };
                if let (Some(v6), None) = (ip_v6, both_ip_v6) {
                    let af = ops.dd.literals(&[(level(bits::AF, Bank::Current), v6)])?;
                    let same = ops.dd.and(s, af)?;
                    let other = ops.dd.diff(s, af)?;
                    let same = if same == Edge::FALSE {
                        Edge::FALSE
                    } else {
                        rewrite_field(ops, same, f, v)?
                    };
                    let other = if other == Edge::FALSE {
                        Edge::FALSE
                    } else {
                        rewrite_field(ops, other, f, FieldValue::Unknown)?
                    };
                    s = ops.dd.or(same, other)?;
                } else {
                    s = rewrite_field(ops, s, f, v)?;
                }
            }
            Ok(s)
        })
    }

    /// Encapsulates each packet with no encapsulation: the current header
    /// becomes the inner header, and `outer` becomes the current header.
    /// `outer` gives the outer fields and one encapsulation, has no inner
    /// header and has no unstated field. A packet that has an encapsulation
    /// already is in `nested`, because the set holds 1 level. The original
    /// request does not change.
    pub fn encapsulate(&self, outer: &Header) -> Encapsulated {
        assert!(
            outer.is_outer(),
            "an outer header has one encapsulation, no inner header and no unstated field"
        );
        let shape = Self::single_fields(&self.arena, outer);
        let plain = self.op(&[], |ops| {
            let none = ops
                .builder()
                .value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_NONE)?;
            ops.dd.and(self.edge, none)
        });
        let nested = self.difference(&plain);
        let done = plain.op(&[], |ops| {
            let e = ops.dd.exists(plain.edge, ops.base.inner_cube)?;
            let m = ops.map(MapKind::CurrentInner)?;
            let e = ops.dd.rename(e, m)?;
            let encap: Vec<u32> = (bits::ENCAP_KIND.start..bits::BITS).collect();
            let encap = ops.cube(&encap, Bank::Current)?;
            let e = ops.dd.exists(e, encap)?;
            let orig = ops.base.orig_cube;
            let o = ops.dd.exists(shape.edge, orig)?;
            ops.dd.and(e, o)
        });
        Encapsulated { done, nested }
    }

    /// True if the levels that hold no header are free: the inner level of
    /// each packet with no encapsulation, the inner level of the
    /// encapsulation fields and the work level. Each set operation keeps
    /// this property; the tests check it.
    pub fn has_free_levels(&self) -> bool {
        self.run(&[], |ops| {
            let none = ops
                .builder()
                .value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_NONE)?;
            let plain = ops.dd.and(self.edge, none)?;
            let plain_free = ops.dd.exists(plain, ops.base.inner_cube)? == plain;
            let encap: Vec<u32> = (bits::ENCAP_KIND.start..bits::BITS).collect();
            let all: Vec<u32> = (0..bits::BITS).collect();
            let inner = ops.cube(&encap, Bank::Inner)?;
            let work = ops.cube(&all, Bank::Work)?;
            let cube = ops.dd.and(inner, work)?;
            let rest_free = ops.dd.exists(self.edge, cube)? == self.edge;
            Ok(plain_free && rest_free)
        })
        .unwrap_or(false)
    }

    /// Decapsulates each encapsulated packet: the inner header becomes the
    /// current header again. A packet with no encapsulation is in `plain`.
    /// The original request does not change.
    pub fn decapsulate(&self) -> Decapsulated {
        let encapsulated = self.op(&[], |ops| {
            let none = ops
                .builder()
                .value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_NONE)?;
            ops.dd.diff(self.edge, none)
        });
        let plain = self.difference(&encapsulated);
        let done = encapsulated.op(&[], |ops| {
            let all: Vec<u32> = (0..bits::BITS).collect();
            let current = ops.cube(&all, Bank::Current)?;
            let e = ops.dd.exists(encapsulated.edge, current)?;
            let m = ops.map(MapKind::CurrentInner)?;
            let e = ops.dd.rename(e, m)?;
            let encap: Vec<u32> = (bits::ENCAP_KIND.start..bits::BITS).collect();
            let z = ops.builder().zeros(&encap, Bank::Current)?;
            ops.dd.and(e, z)
        });
        Decapsulated { done, plain }
    }

    /// Keep encapsulated packets whose inner addresses and original request
    /// occur together in the decapsulated selection.
    pub fn filter_inner_addresses(&self, selected: &PacketSet) -> PacketSet {
        let addresses = selected.project_with_original(&[HeaderField::SrcIp, HeaderField::DstIp]);
        self.op(&[&addresses], |ops| {
            let map = ops.map(MapKind::CurrentInner)?;
            let inner = ops.dd.rename(addresses.edge, map)?;
            ops.dd.and(self.edge, inner)
        })
    }

    /// The packets with a WireGuard encapsulation.
    pub fn wireguard(&self) -> PacketSet {
        self.op(&[], |ops| {
            let kind =
                ops.builder()
                    .value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_WIREGUARD)?;
            ops.dd.and(self.edge, kind)
        })
    }

    /// The packets with a VCMP encapsulation.
    pub fn vcmp(&self) -> PacketSet {
        self.op(&[], |ops| {
            let kind = ops
                .builder()
                .value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_VCMP)?;
            ops.dd.and(self.edge, kind)
        })
    }

    /// The packets with a VCMP encapsulation with the segment `segment`.
    pub fn vcmp_segment(&self, segment: u32) -> PacketSet {
        self.op(&[], |ops| {
            let mut b = ops.builder();
            let kind = b.value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_VCMP)?;
            let id = b.value(bits::ENCAP_VNI, Bank::Current, u128::from(segment))?;
            let m = ops.dd.and(kind, id)?;
            ops.dd.and(self.edge, m)
        })
    }

    /// The packets with a VXLAN encapsulation.
    pub fn vxlan(&self) -> PacketSet {
        self.op(&[], |ops| {
            let kind = ops
                .builder()
                .value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_VXLAN)?;
            ops.dd.and(self.edge, kind)
        })
    }

    /// The packets with a VXLAN encapsulation with the network identifier
    /// `vni`.
    pub fn vxlan_vni(&self, vni: u32) -> PacketSet {
        self.op(&[], |ops| {
            let mut b = ops.builder();
            let kind = b.value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_VXLAN)?;
            let id = b.value(bits::ENCAP_VNI, Bank::Current, u128::from(vni))?;
            let m = ops.dd.and(kind, id)?;
            ops.dd.and(self.edge, m)
        })
    }

    /// The reply packets of the current header, correlated to the original
    /// request. The addresses, the ports and the MAC addresses swap on both
    /// the original and the current header. An echo request gives an echo
    /// reply. SYN gives SYN and ACK. SYN and ACK give ACK. Other TCP flags
    /// and ICMP types and codes have all values. The DSCP and the ECN have
    /// all values. The original header equals the current header on DSCP, ECN,
    /// TCP flags (when present in both) and ICMP type and code (when present
    /// in both). The reply of an encapsulated packet is the reply of its outer
    /// header with no encapsulation and no MPLS traffic class.
    pub fn reply(&self) -> PacketSet {
        self.reply_packets(None, false, false)
    }

    /// Build a return trace. A reset elicits no reply. An explicit response
    /// describes a hypothetical packet from the receiving host.
    pub fn trace_reply(&self, tcp_flags: Option<u8>) -> PacketSet {
        self.reply_packets(tcp_flags, true, false)
    }

    /// Pair each original request with the responses of that request in
    /// `terminals`. Keep both headers in request direction so differences
    /// compare the same address and port fields, including across NAT.
    /// The current header holds the response flags, ICMP fields and QoS.
    pub fn reply_pairs(&self, tcp_flags: Option<u8>, terminals: &PacketSet) -> PacketSet {
        let responses = terminals.project_original().forget_original();
        let selected = responses.op(&[], |ops| {
            let swap = ops.map(MapKind::ReplySwapBoth)?;
            ops.dd.rename(responses.edge, swap)
        });
        self.project_original()
            .reply_packets(tcp_flags, true, true)
            .intersect(&selected)
    }

    fn reply_packets(&self, tcp_flags: Option<u8>, trace: bool, keep_request: bool) -> PacketSet {
        self.op(&[], |ops| {
            let mut e = self.edge;
            let none = ops
                .builder()
                .value(bits::ENCAP_KIND, Bank::Current, bits::ENCAP_NONE)?;
            let encapsulated = ops.dd.diff(e, none)?;
            if encapsulated != Edge::FALSE {
                let plain = ops.dd.and(e, none)?;
                let mut drop: Vec<u32> = (bits::ENCAP_KIND.start..bits::BITS).collect();
                drop.extend(bits::MPLS_TC.all_bits());
                let cube = ops.cube(&drop, Bank::Current)?;
                let cube = ops.dd.and(cube, ops.base.inner_cube)?;
                let outer = ops.dd.exists(encapsulated, cube)?;
                let z = ops.builder().zeros(&drop, Bank::Current)?;
                let outer = ops.dd.and(outer, z)?;
                e = ops.dd.or(plain, outer)?;
            }
            if !keep_request {
                let sw = ops.map(MapKind::ReplySwapBoth)?;
                e = ops.dd.rename(e, sw)?;
            }
            let c = Bank::Current;
            // TCP flags.
            let p_tcp = ops.builder().var(bits::P_TCP, c)?;
            let flags: Vec<u32> = bits::TCP_FLAGS.value_bits().collect();
            let flags_cube = ops.cube(&flags, c)?;
            let with_tcp = ops.dd.and(e, p_tcp)?;
            let no_tcp = ops.dd.diff(e, p_tcp)?;
            let replies = if let Some(bits) = tcp_flags {
                let value = ops.builder().value(bits::TCP_FLAGS, c, u128::from(bits))?;
                let packets = ops.dd.exists(with_tcp, flags_cube)?;
                ops.dd.and(packets, value)?
            } else {
                let syn = ops.builder().value(bits::TCP_FLAGS, c, 0x02)?;
                let syn_ack = ops.builder().value(bits::TCP_FLAGS, c, 0x12)?;
                let ack = ops.builder().value(bits::TCP_FLAGS, c, 0x10)?;
                let mut other = with_tcp;
                let mut mapped = Edge::FALSE;
                for (request, response) in [(syn, syn_ack), (syn_ack, ack)] {
                    let part = ops.dd.and(other, request)?;
                    other = ops.dd.diff(other, request)?;
                    let part = ops.dd.exists(part, flags_cube)?;
                    let part = ops.dd.and(part, response)?;
                    mapped = ops.dd.or(mapped, part)?;
                }
                if trace {
                    let field = bits::TCP_FLAGS;
                    let reset = ops.builder().var(field.bit(field.width - 1 - 2), c)?;
                    other = ops.dd.diff(other, reset)?;
                }
                let unspecified = ops.dd.exists(other, flags_cube)?;
                ops.dd.or(mapped, unspecified)?
            };
            e = ops.dd.or(replies, no_tcp)?;
            // ICMP type and code.
            let p_icmp = ops.builder().var(bits::P_ICMP, c)?;
            let icmp_bits: Vec<u32> = bits::ICMP_TYPE
                .value_bits()
                .chain(bits::ICMP_CODE.value_bits())
                .collect();
            let icmp_cube = ops.cube(&icmp_bits, c)?;
            let mut done = Edge::FALSE;
            let mut echo = Edge::FALSE;
            for (proto, request, reply) in [(PROTO_ICMP, 8u8, 0u8), (PROTO_ICMPV6, 128, 129)] {
                let mut b = ops.builder();
                let pr = b.value(bits::PROTOCOL, c, u128::from(proto))?;
                let req = b.value(bits::ICMP_TYPE, c, u128::from(request))?;
                let rep = b.value(bits::ICMP_TYPE, c, u128::from(reply))?;
                let code0 = b.value(bits::ICMP_CODE, c, 0)?;
                let cond = b.dd.and(pr, req)?;
                let af = b.var(bits::AF, c)?;
                let cond =
                    b.dd.and(cond, if proto == PROTO_ICMPV6 { af } else { af.not() })?;
                let cond = b.dd.and(cond, p_icmp)?;
                echo = b.dd.or(echo, cond)?;
                let part = b.dd.and(e, cond)?;
                let part = b.dd.exists(part, icmp_cube)?;
                let rep = b.dd.and(rep, code0)?;
                let part = b.dd.and(part, rep)?;
                done = b.dd.or(done, part)?;
            }
            let with_icmp = ops.dd.and(e, p_icmp)?;
            let other = ops.dd.diff(with_icmp, echo)?;
            let other = ops.dd.exists(other, icmp_cube)?;
            let no_icmp = ops.dd.diff(e, p_icmp)?;
            let d = ops.dd.or(done, other)?;
            e = ops.dd.or(d, no_icmp)?;
            // DSCP and ECN.
            let mut q: Vec<u32> = bits::DSCP
                .value_bits()
                .chain(bits::ECN.value_bits())
                .collect();
            q.extend([bits::U_DSCP, bits::U_ECN]);
            let qc = ops.cube(&q, c)?;
            e = ops.dd.exists(e, qc)?;
            let z = ops.builder().zeros(&[bits::U_DSCP, bits::U_ECN], c)?;
            e = ops.dd.and(e, z)?;
            if keep_request {
                return Ok(e);
            }
            // Original equals Current on reply-varied fields.
            e = ops.dd.exists(e, ops.base.orig_dscp_ecn_cube)?;
            e = ops.dd.and(e, ops.base.eq_dscp_ecn)?;
            let p_tcp_o = ops.builder().var(bits::P_TCP, Bank::Original)?;
            let both_tcp = ops.dd.and(p_tcp_o, p_tcp)?;
            let tcp_part = ops.dd.and(e, both_tcp)?;
            if tcp_part != Edge::FALSE {
                let rest_tcp = ops.dd.diff(e, both_tcp)?;
                let synced = ops.dd.exists(tcp_part, ops.base.orig_tcp_cube)?;
                let synced = ops.dd.and(synced, ops.base.eq_tcp)?;
                e = ops.dd.or(rest_tcp, synced)?;
            }
            let p_icmp_o = ops.builder().var(bits::P_ICMP, Bank::Original)?;
            let both_icmp = ops.dd.and(p_icmp_o, p_icmp)?;
            let icmp_part = ops.dd.and(e, both_icmp)?;
            if icmp_part != Edge::FALSE {
                let rest_icmp = ops.dd.diff(e, both_icmp)?;
                let synced = ops.dd.exists(icmp_part, ops.base.orig_icmp_cube)?;
                let synced = ops.dd.and(synced, ops.base.eq_icmp)?;
                e = ops.dd.or(rest_icmp, synced)?;
            }
            Ok(e)
        })
    }

    /// A QoS field of the current header, where all members agree. Allocates
    /// no diagram nodes.
    fn uniform(&self, f: FieldBits, get: fn(&Header) -> FieldValue<u8>) -> Uniform<FieldValue<u8>> {
        let Some(w) = self.witness() else {
            return Uniform::None;
        };
        let v = get(&w.current);
        let lits: Vec<(u32, bool)> = match (v, f.presence, f.unknown) {
            (FieldValue::Known(x), p, u) => {
                let mut ls = crate::set::value_lits(f, Bank::Current, u128::from(x));
                if let Some(p) = p {
                    ls.push((level(p, Bank::Current), true));
                }
                if let Some(u) = u {
                    ls.push((level(u, Bank::Current), false));
                }
                ls
            }
            (FieldValue::Unknown, p, Some(u)) => {
                let mut ls = vec![(level(u, Bank::Current), true)];
                if let Some(p) = p {
                    ls.push((level(p, Bank::Current), true));
                }
                ls
            }
            (FieldValue::Absent, Some(p), _) => vec![(level(p, Bank::Current), false)],
            _ => return Uniform::Varies,
        };
        let same = self
            .run(&[], |ops| ops.dd.all_satisfy_lits(self.edge, &lits))
            .unwrap_or(false);
        if same {
            Uniform::Value(v)
        } else {
            Uniform::Varies
        }
    }

    pub fn dscp(&self) -> Uniform<FieldValue<u8>> {
        self.uniform_memo(MEMO_DSCP, bits::DSCP, |h| h.dscp)
    }

    pub fn ecn(&self) -> Uniform<FieldValue<u8>> {
        self.uniform_memo(MEMO_ECN, bits::ECN, |h| h.ecn)
    }

    /// [`PacketSet::uniform`] with the result kept in the arena.
    fn uniform_memo(
        &self,
        kind: u8,
        f: FieldBits,
        get: fn(&Header) -> FieldValue<u8>,
    ) -> Uniform<FieldValue<u8>> {
        let key = (kind, self.edge);
        if let Some(Some(u)) = self.run(&[], |ops| Ok(ops.qos.get(&key).copied())) {
            return u;
        }
        let u = self.uniform(f, get);
        self.run(&[], |ops| {
            ops.qos.insert(key, u);
            Ok(())
        });
        u
    }

    /// Reassembles later UDP fragments for tracked datagram processing.
    /// The original fragment has no ports. Both ports of the datagram are unknown.
    pub fn reassemble_later_udp(&self) -> PacketSet {
        self.reassemble_later(crate::header::PROTO_UDP)
    }

    /// Keep the original fragment. The reassembled current header has unread
    /// ports and every possible TCP flag value until classification.
    pub fn reassemble_later_tcp(&self) -> PacketSet {
        self.reassemble_later(crate::header::PROTO_TCP)
    }

    fn reassemble_later(&self, protocol: u8) -> PacketSet {
        self.op(&[], |ops| {
            let b = &mut ops.builder();
            let transport = b.value(bits::PROTOCOL, Bank::Current, u128::from(protocol))?;
            let later = b.value(bits::FRAGMENT, Bank::Current, bits::FRAGMENT_LATER)?;
            let target = b.dd.and(transport, later)?;
            let parts = b.dd.and(self.edge, target)?;
            if parts == Edge::FALSE {
                return Ok(self.edge);
            }
            let rest = b.dd.diff(self.edge, parts)?;
            let packets = rewrite_field(
                ops,
                parts,
                bits::FRAGMENT,
                FieldValue::Known(bits::FRAGMENT_UNFRAGMENTED),
            )?;
            let packets = force_field(ops, packets, bits::SRC_PORT, FieldValue::Unknown)?;
            let packets = force_field(ops, packets, bits::DST_PORT, FieldValue::Unknown)?;
            let packets = if protocol == crate::header::PROTO_TCP {
                force_field(ops, packets, bits::TCP_FLAGS, FieldValue::Unstated)?
            } else {
                packets
            };
            ops.dd.or(rest, packets)
        })
    }

    /// Replaces the address and port of one side with the unique target
    /// flow established by the session lookup for each original request.
    pub(crate) fn session_translation(
        &self,
        flow: &PacketSet,
        dir: SessionDirection,
        side: AddrField,
        preserved: &[(HeaderField, u8)],
    ) -> PacketSet {
        self.op(&[flow], |ops| {
            let target = match dir {
                SessionDirection::Forward => flow.edge,
                SessionDirection::Reply => {
                    let swap = ops.map(MapKind::ReplySwapBoth)?;
                    ops.dd.rename(flow.edge, swap)?
                }
            };
            let (write, keep) = match side {
                AddrField::Src => (
                    [bits::SRC_IP, bits::SRC_PORT],
                    [bits::DST_IP, bits::DST_PORT],
                ),
                AddrField::Dst => (
                    [bits::DST_IP, bits::DST_PORT],
                    [bits::SRC_IP, bits::SRC_PORT],
                ),
            };
            let fields = |pair: [FieldBits; 2]| {
                pair.into_iter()
                    .flat_map(|f| f.value_bits().chain(f.unknown))
                    .collect::<Vec<_>>()
            };
            let mut replace = fields(write);
            let fixed = allocation_bits(preserved);
            replace.retain(|bit| !fixed.contains(bit));
            let drop_input = ops.cube(&replace, Bank::Current)?;
            let drop_flow = ops.cube(&fields(keep), Bank::Current)?;
            let unchanged = ops.dd.exists(self.edge, drop_input)?;
            let replacement = ops.dd.exists(target, drop_flow)?;
            ops.dd.and(unchanged, replacement)
        })
    }

    /// The correlated session binding of packets that a session lookup saw as
    /// `self` and that reach the session commit as `commit`. Returns
    /// `(entry_flow, commit_flow)`, each keyed by the original request without
    /// the reply-varied fields and holding only the current flow bits.
    pub fn session_binding(&self, commit: &PacketSet) -> (PacketSet, PacketSet) {
        let r = self.run(&[commit], |ops| {
            let commit_flow = ops
                .dd
                .exists(commit.edge, ops.base.non_flow_cur_inner_cube)?;
            let commit_flow = ops
                .dd
                .exists(commit_flow, ops.base.orig_reply_varied_cube)?;
            let commit_orig = ops.dd.exists(commit_flow, ops.base.cur_flow_cube)?;
            let entry_flow = ops.dd.exists(self.edge, ops.base.non_flow_cur_inner_cube)?;
            let entry_flow = ops.dd.exists(entry_flow, ops.base.orig_reply_varied_cube)?;
            let entry_flow = ops.dd.and(entry_flow, commit_orig)?;
            Ok((entry_flow, commit_flow))
        });
        let (e, c) = r.unwrap_or((Edge::FALSE, Edge::FALSE));
        (self.with(e), self.with(c))
    }

    /// A transport session can serve other applications on the same branch
    /// only when projecting away the request leaves a single flow tuple.
    /// The input must be a side of a binding from `session_binding`.
    pub(crate) fn unique_transport_tuple(&self) -> Option<PacketSet> {
        self.run(&[], |ops| {
            let flow = ops.dd.exists(self.edge, ops.base.orig_cube)?;
            if flow == Edge::FALSE {
                return Ok(None);
            }
            let map = ops.map(MapKind::CurrentWorkFlow)?;
            let other = ops.dd.rename(flow, map)?;
            let pairs = ops.dd.and(flow, other)?;
            let different = ops.dd.diff(pairs, ops.base.eq_cw_flow)?;
            Ok((different == Edge::FALSE).then_some(flow))
        })
        .flatten()
        .map(|edge| self.with(edge))
    }

    /// The selected address in the forward binding, keyed by the original flow.
    pub(crate) fn address_binding(
        &self,
        field: HeaderField,
        reply: bool,
        network: u8,
    ) -> PacketSet {
        self.op(&[], |ops| {
            let forward = if reply {
                let swap = ops.map(MapKind::ReplySwapBoth)?;
                ops.dd.rename(self.edge, swap)?
            } else {
                self.edge
            };
            let keep = allocation_bits(&[(field, network)]);
            let drop: Vec<u32> = (0..bits::BITS).filter(|b| !keep.contains(b)).collect();
            let cube = ops.cube(&drop, Bank::Current)?;
            let cube = ops.dd.and(cube, ops.base.inner_cube)?;
            let cube = ops.dd.and(cube, ops.base.orig_reply_varied_cube)?;
            ops.dd.exists(forward, cube)
        })
    }

    /// The request keys of a reply in the orientation of inherited sessions.
    pub(crate) fn reverse_flow_keys(&self) -> PacketSet {
        self.op(&[], |ops| {
            let keys = ops.dd.exists(self.edge, ops.base.cur_inner_cube)?;
            let keys = ops.dd.exists(keys, ops.base.orig_reply_varied_cube)?;
            let swap = ops.map(MapKind::ReplySwapBoth)?;
            ops.dd.rename(keys, swap)
        })
    }

    /// The original requests of these packets without reply-varied fields.
    pub(crate) fn flow_keys(&self) -> PacketSet {
        self.op(&[], |ops| {
            let keys = ops.dd.exists(self.edge, ops.base.cur_inner_cube)?;
            ops.dd.exists(keys, ops.base.orig_reply_varied_cube)
        })
    }

    /// The original requests, without the reply-varied fields, of the
    /// members whose current `field` is unknown. `field` is a flow field: an
    /// address or a port. The other banks of the result have all values.
    pub fn unknown_flow_key(&self, field: HeaderField) -> PacketSet {
        let Some(u) = bits::field_bits(field).unknown else {
            return self.empty();
        };
        self.op(&[], |ops| {
            let uv = ops.builder().var(u, Bank::Current)?;
            let m = ops.dd.and(self.edge, uv)?;
            let key = ops.dd.exists(m, ops.base.cur_inner_cube)?;
            ops.dd.exists(key, ops.base.orig_reply_varied_cube)
        })
    }

    /// Looks up a correlated session binding `(entry_flow, commit_flow)` for
    /// the current header, matching each packet against the binding of its own
    /// original request.
    pub fn session_lookup_binding(
        &self,
        entry_flow: &PacketSet,
        commit_flow: &PacketSet,
        dir: SessionDirection,
    ) -> SessionSplit {
        self.session_lookup_rebound(entry_flow, commit_flow, None, dir)
    }

    /// Looks up a correlated session binding as `session_lookup_binding`.
    /// `rebound` holds the original requests, without the reply-varied
    /// fields, whose unknown flow field a later translation set to a new
    /// unknown value (`FlowState::rebound`). A packet of such a request with
    /// an unknown current flow field is uncertain.
    pub fn session_lookup_rebound(
        &self,
        entry_flow: &PacketSet,
        commit_flow: &PacketSet,
        rebound: Option<&PacketSet>,
        dir: SessionDirection,
    ) -> SessionSplit {
        self.session_match(entry_flow, commit_flow, rebound, dir, true)
    }

    /// Recognises a binding. When the NAT hooks apply the translation,
    /// `translate` is false and the matched packets keep their current header.
    pub fn session_match(
        &self,
        entry_flow: &PacketSet,
        commit_flow: &PacketSet,
        rebound: Option<&PacketSet>,
        dir: SessionDirection,
        translate: bool,
    ) -> SessionSplit {
        self.session_match_on(entry_flow, commit_flow, rebound, dir, translate, &[])
    }

    /// The same pool writer on both sides makes its address part of the
    /// binding key. A second target for that key still gives ambiguity.
    pub(crate) fn session_match_on(
        &self,
        entry_flow: &PacketSet,
        commit_flow: &PacketSet,
        rebound: Option<&PacketSet>,
        dir: SessionDirection,
        translate: bool,
        preserved: &[(HeaderField, u8)],
    ) -> SessionSplit {
        let mut sets = vec![entry_flow, commit_flow];
        sets.extend(rebound);
        let r = self.run(&sets, |ops| {
            let (lookup_side, target_side) = match dir {
                SessionDirection::Forward => (entry_flow.edge, commit_flow.edge),
                SessionDirection::Reply => {
                    let m = ops.map(MapKind::ReplySwapBoth)?;
                    (
                        ops.dd.rename(commit_flow.edge, m)?,
                        ops.dd.rename(entry_flow.edge, m)?,
                    )
                }
            };
            let up = widen_unknown_flow(ops, lookup_side)?;
            let cw = ops.map(MapKind::CurrentWorkFlow)?;
            let other = ops.dd.rename(target_side, cw)?;
            let both = ops.dd.and(target_side, other)?;
            let two = ops.dd.diff(both, ops.base.eq_cw_flow)?;
            let (many, replace) = if preserved.is_empty() {
                let many = ops.dd.exists(two, ops.base.cur_work_flow_cube)?;
                (many, ops.base.cur_flow_cube)
            } else {
                let key = allocation_bits(preserved);
                let mut equal = Edge::TRUE;
                let flow = bits::flow_bits();
                for &bit in flow.iter().rev().filter(|bit| key.contains(bit)) {
                    equal = ops
                        .builder()
                        .eq_bit(bit, Bank::Current, Bank::Work, equal)?;
                }
                let distinct = ops.dd.and(two, equal)?;
                let work = ops.cube(&flow, Bank::Work)?;
                let rest: Vec<_> = flow.into_iter().filter(|bit| !key.contains(bit)).collect();
                let replace = ops.cube(&rest, Bank::Current)?;
                let drop = ops.dd.and(work, replace)?;
                (ops.dd.exists(distinct, drop)?, replace)
            };
            let in_dom = ops.dd.and(self.edge, lookup_side)?;
            let ambiguous = ops.dd.and(in_dom, many)?;
            let mut matched = ops.dd.diff(in_dom, many)?;
            let rest = ops.dd.diff(self.edge, lookup_side)?;
            let mut uncertain = ops.dd.and(rest, up)?;
            let unmatched = ops.dd.diff(rest, up)?;
            if let Some(rb) = rebound
                && matched != Edge::FALSE
            {
                let key = match dir {
                    SessionDirection::Forward => rb.edge,
                    SessionDirection::Reply => {
                        let m = ops.map(MapKind::ReplySwapBoth)?;
                        ops.dd.rename(rb.edge, m)?
                    }
                };
                let mut b = ops.builder();
                let unknown: Vec<_> = [
                    bits::U_SRC_IP,
                    bits::U_DST_IP,
                    bits::U_SRC_PORT,
                    bits::U_DST_PORT,
                ]
                .into_iter()
                .map(|u| b.var(u, Bank::Current))
                .collect();
                let unknown = b.any_of(unknown)?;
                let stale = ops.dd.and(matched, key)?;
                let stale = ops.dd.and(stale, unknown)?;
                matched = ops.dd.diff(matched, stale)?;
                uncertain = ops.dd.or(uncertain, stale)?;
            }
            if !translate {
                return Ok((matched, uncertain, ambiguous, unmatched));
            }
            let m_non_flow = ops.dd.exists(matched, replace)?;
            let image = ops.dd.and(m_non_flow, target_side)?;
            Ok((image, uncertain, ambiguous, unmatched))
        });
        let (m, u, a, n) = r.unwrap_or((Edge::FALSE, Edge::FALSE, Edge::FALSE, Edge::FALSE));
        SessionSplit {
            matched: self.with(m),
            uncertain: self.with(u),
            ambiguous: self.with(a),
            unmatched: self.with(n),
        }
    }

    /// Splits the set by the current fields `fields` of the members of
    /// `flow`, or of their replies if `reply`. A member matches if its
    /// fields are the fields of a member of `flow`, with no unknown value.
    /// A member is uncertain if it does not match and an unknown selected
    /// field of the member or of `flow` can make it match.
    pub fn split_by_flow(&self, flow: &PacketSet, fields: &[HeaderField], reply: bool) -> Split {
        let r = self.run(&[flow], |ops| {
            let keep = kept_bits(fields);
            let drop: Vec<u32> = (0..bits::BITS).filter(|b| !keep.contains(b)).collect();
            let c1 = ops.cube(&drop, Bank::Current)?;
            let all: Vec<u32> = (0..bits::BITS).collect();
            let c2 = ops.cube(&all, Bank::Original)?;
            let cube = ops.dd.and(c1, c2)?;
            let cube = ops.dd.and(cube, ops.base.inner_cube)?;
            let mut key = ops.dd.exists(flow.edge, cube)?;
            if reply {
                let m = ops.map(MapKind::ReplySwapBoth)?;
                key = ops.dd.rename(key, m)?;
            }
            let mut up = key;
            let mut matched = ops.dd.and(self.edge, key)?;
            for &field in fields {
                let f = bits::field_bits(if reply {
                    bits::reply_field(field)
                } else {
                    field
                });
                let Some(u) = f.unknown else {
                    continue;
                };
                up = widen_unknown_field(ops, up, f, u)?;
                let uv = ops.builder().var(u, Bank::Current)?;
                matched = ops.dd.diff(matched, uv)?;
            }
            let near = ops.dd.and(self.edge, up)?;
            let uncertain = ops.dd.diff(near, matched)?;
            let unmatched = ops.dd.diff(self.edge, up)?;
            let unmatched = ops.dd.diff(unmatched, matched)?;
            Ok((matched, uncertain, unmatched))
        });
        let (m, u, n) = r.unwrap_or((Edge::FALSE, Edge::FALSE, Edge::FALSE));
        Split {
            matched: self.with(m),
            uncertain: self.with(u),
            unmatched: self.with(n),
        }
    }

    /// True if a flow field of the current bank is unknown in a part of the set.
    pub fn has_unknown_flow_field(&self) -> bool {
        self.run(&[], |ops| {
            let mut b = ops.builder();
            let items: Vec<_> = [
                bits::U_SRC_IP,
                bits::U_DST_IP,
                bits::U_SRC_PORT,
                bits::U_DST_PORT,
            ]
            .into_iter()
            .map(|u| b.var(u, Bank::Current))
            .collect();
            let any = b.any_of(items)?;
            b.dd.and(self.edge, any)
        })
        .is_some_and(|e| e != Edge::FALSE)
    }

    /// The same set in another arena. The base of the other arena can be
    /// the base of another twin.
    pub fn copy_to(&self, arena: &Arc<SetArena>) -> PacketSet {
        if Arc::ptr_eq(arena, &self.arena) {
            return self.clone();
        }
        Self::with_copier(&self.arena, arena, |copy| copy(self))
    }

    /// Run one transfer without relocking or repeating translated subgraphs.
    /// The callback may only copy roots of this source. It must not perform
    /// any other arena operations while both locks are held.
    pub(crate) fn with_copier<R>(
        source: &Arc<SetArena>,
        arena: &Arc<SetArena>,
        f: impl FnOnce(&mut dyn FnMut(&PacketSet) -> PacketSet) -> R,
    ) -> R {
        debug_assert!(!Arc::ptr_eq(source, arena));
        let src_first = (Arc::as_ptr(source) as usize) < (Arc::as_ptr(arena) as usize);
        let (src, mut dst) = if src_first {
            let s = source.lock();
            let d = arena.lock();
            (s, d)
        } else {
            let d = arena.lock();
            let s = source.lock();
            (s, d)
        };
        if dst.fault.is_none() {
            dst.fault.clone_from(&src.fault);
        }
        let dst = &mut *dst;
        let mut import = dst.dd.importer(&src.dd);
        f(&mut |set| {
            debug_assert!(Arc::ptr_eq(set.arena(), source));
            let edge = if dst.fault.is_some() {
                Edge::FALSE
            } else {
                match import(set.edge) {
                    Ok(edge) => edge,
                    Err(fault) => {
                        dst.fault = Some(fault);
                        Edge::FALSE
                    }
                }
            };
            Self::from_edge(arena, edge)
        })
    }

    /// Splits the set on the first bit of the original request, in the
    /// fixed order of the bit table, for which the two parts are not empty.
    /// The 0 part comes first. A set with one original request gives `None`.
    pub fn split_on_first_bit(&self) -> Option<(PacketSet, PacketSet)> {
        let (lo, hi) = self.run(&[], |ops| {
            let Some(l) = ops.dd.first_split_level(self.edge, 4, 0)? else {
                return Ok((Edge::FALSE, Edge::FALSE));
            };
            let v = ops.dd.var(l)?;
            Ok((ops.dd.diff(self.edge, v)?, ops.dd.and(self.edge, v)?))
        })?;
        (lo != Edge::FALSE && hi != Edge::FALSE).then(|| (self.with(lo), self.with(hi)))
    }

    pub(crate) fn from_edge(arena: &Arc<SetArena>, edge: Edge) -> PacketSet {
        PacketSet {
            arena: Arc::clone(arena),
            edge,
        }
    }

    /// The edge of the set, for the description of a set.
    pub(crate) fn edge(&self) -> Edge {
        self.edge
    }
}

/// Widens a lookup-side flow set `dom` over unknown flow fields independently:
/// an unknown source IP, destination IP, source port or destination port on
/// either side can equal any value of that same field on the other side.
fn widen_unknown_flow(ops: &mut Ops<'_>, mut w: Edge) -> Result<Edge, DdError> {
    for f in [bits::SRC_IP, bits::DST_IP, bits::SRC_PORT, bits::DST_PORT] {
        let u = f.unknown.expect("a flow field has an unknown bit");
        w = widen_unknown_field(ops, w, f, u)?;
    }
    Ok(w)
}

fn widen_unknown_field(ops: &mut Ops<'_>, w: Edge, f: FieldBits, u: u32) -> Result<Edge, DdError> {
    let c = Bank::Current;
    let uv = ops.builder().var(u, c)?;
    let mut fb: Vec<u32> = f.value_bits().collect();
    fb.push(u);
    let fc = ops.cube(&fb, c)?;
    let w_unk = ops.dd.and(w, uv)?;
    let a = ops.dd.exists(w_unk, fc)?;
    let wide = ops.dd.exists(w, fc)?;
    let b = ops.dd.and(wide, uv)?;
    let ab = ops.dd.or(a, b)?;
    ops.dd.or(w, ab)
}

/// The flow bits that identify the same allocation through a prefix rewrite.
fn allocation_bits(fields: &[(HeaderField, u8)]) -> Vec<u32> {
    let mut keep = Vec::new();
    for &(field, length) in fields {
        let f = bits::field_bits(field);
        keep.extend(f.value_bits().skip(usize::from(length)));
        keep.extend(f.unknown);
    }
    if !fields.is_empty() {
        keep.push(bits::AF);
    }
    keep
}

/// The bits of the fields of a projection, with the address family for an
/// address field.
fn kept_bits(fields: &[HeaderField]) -> Vec<u32> {
    let mut keep: Vec<u32> = fields
        .iter()
        .flat_map(|f| bits::field_bits(*f).all_bits())
        .collect();
    if fields
        .iter()
        .any(|f| matches!(f, HeaderField::SrcIp | HeaderField::DstIp))
    {
        keep.push(bits::AF);
    }
    keep
}

/// The members of the projection `e` to `fields` whose IPv4 address of each
/// address field that `fields` does not hold has 0 padding bits. A
/// projection with no address field has no address family, and `e` stays.
fn zero_dropped_padding(
    ops: &mut Ops<'_>,
    e: Edge,
    fields: &[HeaderField],
) -> Result<Edge, DdError> {
    let addrs = [
        (HeaderField::SrcIp, bits::SRC_IP),
        (HeaderField::DstIp, bits::DST_IP),
    ];
    if !addrs.iter().any(|(hf, _)| fields.contains(hf)) {
        return Ok(e);
    }
    let padding: Vec<u32> = addrs
        .iter()
        .filter(|(hf, _)| !fields.contains(hf))
        .flat_map(|(_, f)| bits::v4_padding(*f))
        .collect();
    if padding.is_empty() {
        return Ok(e);
    }
    let mut b = ops.builder();
    let af = b.var(bits::AF, Bank::Current)?;
    let z = b.zeros(&padding, Bank::Current)?;
    let ok = b.dd.or(af, z)?;
    ops.dd.and(e, ok)
}

/// For an unstated protocol or fragment, restrict the free bits to
/// combinations compatible with the request's transport fields.
fn transport_shapes(b: &mut Builder<'_>, h: &Header) -> Result<Edge, DdError> {
    use crate::header::{PROTO_TCP, PROTO_UDP};
    let c = Bank::Current;
    let later = b.value(bits::FRAGMENT, c, bits::FRAGMENT_LATER)?;
    let proto = |b: &mut Builder<'_>, p| b.value(bits::PROTOCOL, c, u128::from(p));
    if h.src_port.is_present() {
        let p = proto(
            b,
            if h.tcp_flags.is_present() {
                PROTO_TCP
            } else {
                PROTO_UDP
            },
        )?;
        return b.dd.and(p, later.not());
    }
    let v4 = proto(b, PROTO_ICMP)?;
    let v6 = proto(b, PROTO_ICMPV6)?;
    let icmp = b.dd.or(v4, v6)?;
    if h.icmp_type.is_present() {
        return b.dd.and(icmp, later.not());
    }
    let tcp = proto(b, PROTO_TCP)?;
    let udp = proto(b, PROTO_UDP)?;
    let ports = b.dd.or(tcp, udp)?;
    let transport = b.dd.or(ports, icmp)?;
    b.dd.or(later, transport.not())
}

/// The bits of the original request, the current header and the inner
/// header.
type PairBits = (
    Vec<bits::BitValue>,
    Vec<bits::BitValue>,
    Option<Vec<bits::BitValue>>,
);

/// Encode the three banks independently, including their address families.
fn pair_bits(p: &PacketPair) -> Option<PairBits> {
    let inner = match p.current.inner.as_deref() {
        Some(h) => Some(bits::encode(h)?),
        None => None,
    };
    Some((bits::encode(&p.original)?, bits::encode(&p.current)?, inner))
}

/// Rewrites one field of the current header of the set `s`.
/// Sets a field of the current header on each member, with its presence:
/// present with the value, or absent.
fn force_field(
    ops: &mut Ops<'_>,
    s: Edge,
    f: FieldBits,
    v: FieldValue<u128>,
) -> Result<Edge, DdError> {
    let c = Bank::Current;
    let p = f.presence.expect("the field has a presence bit");
    let mut all: Vec<u32> = f.value_bits().collect();
    all.extend(f.unknown);
    all.push(p);
    let cube = ops.cube(&all, c)?;
    let e = ops.dd.exists(s, cube)?;
    let mut b: Builder<'_> = ops.builder();
    let pv = b.var(p, c)?;
    let enc = match v {
        FieldValue::Absent => {
            let bits: Vec<u32> = f.value_bits().collect();
            let z = b.zeros(&bits, c)?;
            let z = match f.unknown {
                Some(u) => {
                    let uv = b.var(u, c)?;
                    b.dd.and(z, uv.not())?
                }
                None => z,
            };
            b.dd.and(z, pv.not())?
        }
        FieldValue::Known(x) => {
            let val = b.value(f, c, x)?;
            let val = match f.unknown {
                Some(u) => {
                    let uv = b.var(u, c)?;
                    b.dd.and(val, uv.not())?
                }
                None => val,
            };
            b.dd.and(val, pv)?
        }
        FieldValue::Unknown => {
            let bits: Vec<u32> = f.value_bits().collect();
            let z = b.zeros(&bits, c)?;
            let u = b.var(f.unknown.expect("the field can be unknown"), c)?;
            let z = b.dd.and(z, u)?;
            b.dd.and(z, pv)?
        }
        FieldValue::Unstated => {
            let z = match f.unknown {
                Some(u) => b.var(u, c)?.not(),
                None => Edge::TRUE,
            };
            b.dd.and(z, pv)?
        }
    };
    ops.dd.and(e, enc)
}

fn rewrite_field(
    ops: &mut Ops<'_>,
    s: Edge,
    f: FieldBits,
    v: FieldValue<u128>,
) -> Result<Edge, DdError> {
    let c = Bank::Current;
    let mut b: Builder<'_> = ops.builder();
    let enc = match bits::normalize(f, v) {
        FieldValue::Known(x) => {
            let val = b.value(f, c, x)?;
            match f.unknown {
                Some(u) => {
                    let uv = b.var(u, c)?;
                    b.dd.and(val, uv.not())?
                }
                None => val,
            }
        }
        FieldValue::Unknown => match f.unknown {
            Some(u) => {
                let uv = b.var(u, c)?;
                let bits: Vec<u32> = f.value_bits().collect();
                let z = b.zeros(&bits, c)?;
                b.dd.and(uv, z)?
            }
            None => Edge::TRUE,
        },
        FieldValue::Unstated => {
            let base = match f.unknown {
                Some(u) => b.var(u, c)?.not(),
                None => Edge::TRUE,
            };
            if f == bits::SRC_IP || f == bits::DST_IP {
                let hi: Vec<u32> = bits::v4_padding(f).collect();
                let z = b.zeros(&hi, c)?;
                let af = b.var(bits::AF, c)?;
                let ip_ok = b.dd.or(af, z)?;
                b.dd.and(base, ip_ok)?
            } else {
                base
            }
        }
        FieldValue::Absent => return Ok(s),
    };
    let (present, absent) = match f.presence {
        Some(p) => {
            let pv = b.var(p, c)?;
            (b.dd.and(s, pv)?, b.dd.diff(s, pv)?)
        }
        None => (s, Edge::FALSE),
    };
    let mut fb: Vec<u32> = f.value_bits().collect();
    fb.extend(f.unknown);
    let cube = ops.cube(&fb, c)?;
    let e = ops.dd.exists(present, cube)?;
    let e = ops.dd.and(e, enc)?;
    ops.dd.or(e, absent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{Encap, PROTO_TCP};
    use crate::prefix_table::TriePrefixTable;
    use crate::set::SetBase;
    use crate::spec::SetSpec;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_return_trace_uses_the_handshake_or_the_specified_flags() {
        let a = SetArena::standalone();
        let packet = |bits| {
            PacketSet::single(
                &a,
                &Header::request(ip("192.0.2.1"), ip("192.0.2.2"), PROTO_TCP).with_tcp_flags(bits),
            )
        };
        for (request, explicit, response) in [
            (2, None, 18),
            (18, None, 16),
            (16, Some(24), 24),
            (2, Some(0), 0),
        ] {
            let actual = packet(request).trace_reply(explicit);
            let expected = Header::request(ip("192.0.2.2"), ip("192.0.2.1"), PROTO_TCP)
                .with_tcp_flags(response);
            assert_eq!(actual, PacketSet::single(&a, &expected));
            let pair = actual.witness().unwrap();
            assert_eq!(pair.current.tcp_flags, FieldValue::Known(response));
            assert_eq!(pair.original.tcp_flags, pair.current.tcp_flags);
        }
        assert!(packet(4).trace_reply(None).is_empty());
        assert!(packet(20).trace_reply(None).is_empty());
        assert_eq!(
            packet(2).union(&packet(20)).trace_reply(None),
            packet(2).trace_reply(None)
        );
    }

    #[test]
    fn a_split_with_equal_bounds_gives_the_parts_of_the_general_split() {
        use crate::predicate::{FlagsCond, Match, MatchFields, ValueCond};
        let a = SetArena::standalone();
        let all = PacketSet::from_spec(&a, &SetSpec::default());
        let preds = [
            RulePredicate::exact(Match::any()),
            RulePredicate::exact(Match::any().with_protocol(ValueCond::one(PROTO_TCP))),
            RulePredicate::exact(MatchFields {
                protocol: ValueCond::one(PROTO_TCP),
                tcp_flags: FlagsCond::Bits {
                    mask: 0x12,
                    value: 0x02,
                },
                ..MatchFields::any()
            }),
        ];
        let tcp = |flags| {
            PacketSet::single(
                &a,
                &Header::request(ip("192.0.2.1"), ip("192.0.2.2"), PROTO_TCP).with_tcp_flags(flags),
            )
        };
        let udp = PacketSet::single(&a, &Header::request(ip("192.0.2.1"), ip("192.0.2.2"), 17));
        let transport = tcp(2).union(&tcp(18));
        let finite = transport.union(&udp);
        for (pred, expected) in preds.iter().zip([finite.clone(), transport, tcp(2)]) {
            let cases = finite.split(pred);
            assert_eq!(cases.matched, expected);
            assert_eq!(cases.unmatched, finite.difference(&expected));
            assert!(cases.uncertain.is_empty());
            let split = all.split(pred);
            let general = all
                .run(&[], |ops| {
                    let d = ops.predicate(pred.definite(), false)?;
                    let u = ops.predicate(pred.upper(), true)?;
                    assert_eq!(d, u);
                    let matched = ops.dd.and(all.edge, d)?;
                    let rest = ops.dd.diff(all.edge, d)?;
                    let unmatched = ops.dd.diff(rest, u)?;
                    let uncertain = ops.dd.diff(rest, unmatched)?;
                    Ok((matched, uncertain, unmatched))
                })
                .unwrap();
            assert_eq!(
                (
                    split.matched.edge,
                    split.uncertain.edge,
                    split.unmatched.edge
                ),
                general
            );
            assert!(!split.matched.is_empty() && !split.unmatched.is_empty() || *pred == preds[0]);
        }
    }

    #[test]
    fn rewrite_apply_to_matches_packet_set_for_encap_family_and_absent_tag() {
        let mut h = Header::request(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_TCP);
        h.src_ip = FieldValue::Unknown;
        h.dst_ip = FieldValue::Unknown;
        h.encap = vec![Encap::Gre {
            src: ip("10.0.0.1"),
            dst: ip("10.0.0.2"),
        }];
        let rw = Rewrite {
            dst_ip: Some(FieldValue::Known(ip("2001:db8::1"))),
            ..Rewrite::default()
        };
        let arena = SetArena::standalone();
        let gre = PacketSet::single_fields(&arena, &h);
        assert!(!gre.is_empty());
        let before = h.clone();
        rw.apply_to(&mut h);
        assert_eq!(h.dst_ip, FieldValue::Unknown);
        assert_eq!(h, before);
        assert_eq!(gre.rewrite(&rw), gre);
        // A same-family replacement is still permitted.
        let allowed = Rewrite {
            dst_ip: Some(FieldValue::Known(ip("10.0.0.9"))),
            ..Rewrite::default()
        };
        allowed.apply_to(&mut h);
        assert_eq!(h.dst_ip, FieldValue::Known(ip("10.0.0.9")));
        let rewritten = gre.rewrite(&allowed);
        assert_eq!(
            rewritten.single_address(AddrField::Dst),
            Some(ip("10.0.0.9"))
        );
        assert_eq!(rewritten.project_original(), gre.project_original());
        assert_eq!(rewritten.witness().unwrap().current.encap, h.encap);

        let mut untagged = Header::request(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_TCP);
        untagged.vlan = FieldValue::Absent;
        untagged.l2_priority = FieldValue::Unstated;
        let rw_pri = Rewrite {
            l2_priority: Some(FieldValue::Known(5)),
            ..Rewrite::default()
        };
        let before = untagged.clone();
        let plain = PacketSet::single(&arena, &before);
        rw_pri.apply_to(&mut untagged);
        assert_eq!(untagged.l2_priority, FieldValue::Unstated);
        assert_eq!(untagged, before);
        assert!(!plain.is_empty());
        assert_eq!(plain.rewrite(&rw_pri), plain);
        assert_eq!(arena.fault(), None);
    }

    #[test]
    fn a_prefix_rewrite_keeps_each_host_paired_with_its_original_address() {
        let arena = SetArena::standalone();
        let packet = |dst| {
            PacketSet::single(
                &arena,
                &Header::request(ip("198.51.100.1"), ip(dst), PROTO_TCP),
            )
        };
        let a = packet("192.0.2.10");
        let b = packet("192.0.2.127");
        let mapped = a
            .union(&b)
            .rewrite_prefix(AddrField::Dst, "10.0.0.128/25".parse().unwrap());
        let fixed = |input: &PacketSet, addr| {
            input.rewrite(&Rewrite {
                dst_ip: Some(FieldValue::Known(ip(addr))),
                ..Rewrite::default()
            })
        };
        assert_eq!(
            mapped,
            fixed(&a, "10.0.0.138").union(&fixed(&b, "10.0.0.255"))
        );
    }

    #[test]
    fn dual_ip_family_flip_does_not_corrupt_encap_addresses() {
        let arena = SetArena::standalone();
        let mut h = Header::request(ip("2001:db8::1"), ip("2001:db8::2"), PROTO_TCP);
        h.encap = vec![Encap::Gre {
            src: ip("2001:db8::1"),
            dst: ip("2001:db8::2"),
        }];
        let ps = PacketSet::single_fields(&arena, &h);
        let rw = Rewrite {
            src_ip: Some(FieldValue::Known(ip("10.0.0.1"))),
            dst_ip: Some(FieldValue::Known(ip("10.0.0.2"))),
            ..Rewrite::default()
        };
        let out = ps.rewrite(&rw);
        let w = out.witness().unwrap().current;
        assert_eq!(
            w.encap,
            vec![Encap::Gre {
                src: ip("2001:db8::1"),
                dst: ip("2001:db8::2"),
            }]
        );
        assert_eq!(w.src_ip, FieldValue::Unknown);
        assert_eq!(w.dst_ip, FieldValue::Unknown);

        let mut h2 = h;
        rw.apply_to(&mut h2);
        assert_eq!(h2.src_ip, FieldValue::Unknown);
        assert_eq!(h2.dst_ip, FieldValue::Unknown);
    }

    #[test]
    fn copy_to_propagates_source_arena_fault() {
        let base = SetBase::build([]).unwrap();
        let src = SetArena::new(&base, Some(1));
        let dst = SetArena::new(&base, None);
        src.record(DdError::NodeBudget { budget: 1 });
        let ps = PacketSet {
            arena: Arc::clone(&src),
            edge: Edge::FALSE,
        };
        let copied = ps.copy_to(&dst);
        assert!(copied.is_empty());
        assert!(matches!(
            dst.fault(),
            Some(DdError::NodeBudget { budget: 1 })
        ));
    }

    #[test]
    fn a_session_copy_reuses_only_equal_roots_in_the_current_transfer() {
        use crate::{FlowState, HoldsSets, Session};

        let session = |set: PacketSet| Session {
            entry_flow: set.clone(),
            commit_flow: set,
            translated: false,
            vrf: None,
            ingress_interface: None,
            created_by: "commit".into(),
        };
        let single = |arena: &Arc<SetArena>, address: &str| {
            PacketSet::single(
                arena,
                &Header::request(ip(address), ip("198.51.100.1"), PROTO_TCP),
            )
        };
        for reuse in [false, true] {
            let a = SetArena::standalone();
            a.set_slot_reuse(reuse);
            let b = SetArena::standalone();
            let x = single(&a, "192.0.2.1");
            let y = single(&b, "192.0.2.2");
            let state = |x: &PacketSet, y: &PacketSet| {
                let mut flow = FlowState::new();
                for (id, root) in [
                    ("a", x.clone()),
                    ("b", y.clone()),
                    ("c", y.with(y.edge.not())),
                ] {
                    flow = flow.with_session(&id.into(), session(root)).0;
                }
                flow
            };
            let flow = state(&x, &y);
            let dst = a.scratch(None);
            let copied = flow.copy_to(&dst);
            let expected = state(&single(&dst, "192.0.2.1"), &single(&dst, "192.0.2.2"));
            assert_eq!(copied, expected);
            a.sweep(|root| flow.each_set(root));
            dst.release_tables();
            assert_eq!(flow.copy_to(&dst), expected);
            assert_eq!(dst.fault(), None);

            let denied = a.scratch(Some(0));
            flow.copy_to(&denied);
            assert_eq!(denied.fault(), Some(DdError::NodeBudget { budget: 0 }));
            assert!(a.sweep(|_| {}) > 0);
            let fresh = single(&a, "192.0.2.3");
            let next = state(&fresh, &y).copy_to(&dst);
            assert_ne!(next, expected);
            assert_eq!(
                next,
                state(&single(&dst, "192.0.2.3"), &single(&dst, "192.0.2.2"))
            );
            assert_eq!(dst.fault(), None);
            flow.copy_to(&dst);
            assert!(matches!(dst.fault(), Some(DdError::InvariantBroken(_))));
        }
    }

    #[test]
    fn partition_by_group_keeps_leaf_exact_and_omits_shadowed_supernet() {
        let arena = SetArena::standalone();
        let mut t = TriePrefixTable::new();
        t.insert("10.0.0.0/8".parse().unwrap(), 1u32);
        t.insert("10.1.0.0/16".parse().unwrap(), 1u32);
        t.insert("10.2.0.0/16".parse().unwrap(), 1u32);
        t.insert("10.128.0.0/9".parse().unwrap(), 2u32);
        let spec = SetSpec {
            dst_ip: Some(vec!["10.1.0.0/16".parse().unwrap()]),
            ..SetSpec::default()
        };
        let ps = PacketSet::from_spec(&arena, &spec);
        let uniform = |n: u32| {
            let node = t.walk_node(n);
            if node.depth >= 9 {
                if !crate::addr::addr_bit(node.key, 8) {
                    Some(1u32)
                } else {
                    Some(2u32)
                }
            } else {
                None
            }
        };
        let part = ps.partition_by_group(AddrField::Dst, &t, &|_, v| *v, &uniform);
        assert_eq!(part.groups.len(), 1);
        let g = &part.groups[0];
        assert_eq!(g.key, 1);
        assert!(g.entries.is_empty());
        assert_eq!(g.subtrees.len(), 1);
        assert_eq!(g.packets, ps);
        assert!(part.uncertain.is_empty() && part.unmatched.is_empty());

        let leaf_spec = SetSpec {
            dst_ip: Some(vec!["10.128.1.0/24".parse().unwrap()]),
            ..SetSpec::default()
        };
        let leaf_ps = PacketSet::from_spec(&arena, &leaf_spec);
        let leaf_part = leaf_ps.partition_by_group(AddrField::Dst, &t, &|_, v| *v, &uniform);
        assert_eq!(leaf_part.groups.len(), 1);
        let lg = &leaf_part.groups[0];
        assert_eq!(lg.key, 2);
        assert!(lg.subtrees.is_empty());
        assert_eq!(lg.packets, leaf_ps);
        assert!(leaf_part.uncertain.is_empty() && leaf_part.unmatched.is_empty());
        assert_eq!(arena.fault(), None);
        assert_eq!(lg.entries.len(), 1);
        assert_eq!(t.entry(lg.entries[0]).0, "10.128.0.0/9".parse().unwrap());
    }
}
