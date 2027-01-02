//! Header predicates and match bounds.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use crate::addr::{Mac, Prefix};
use crate::bits;
use crate::field::{FieldValue, Tri};
use crate::header::{Encap, Fragment, Header, HeaderField};

/// True if the prefixes of family `v6` in `ps` cover the entire address space
/// of that family.
fn covers_family(ps: &[Prefix], v6: bool) -> bool {
    let max: u128 = if v6 { u128::MAX } else { u128::from(u32::MAX) };
    let width: u32 = if v6 { 128 } else { 32 };
    let mut intervals: Vec<(u128, u128)> = ps
        .iter()
        .filter(|p| p.is_ipv4() != v6)
        .map(|p| {
            let lo = bits::ip_bits(p.addr());
            let shift = width - u32::from(p.len());
            let hi = if shift >= 128 {
                u128::MAX
            } else {
                lo | ((1u128 << shift) - 1)
            };
            (lo, hi)
        })
        .collect();
    if intervals.is_empty() {
        return false;
    }
    intervals.sort_unstable();
    if intervals[0].0 != 0 {
        return false;
    }
    let mut reach = intervals[0].1;
    for (lo, hi) in intervals.into_iter().skip(1) {
        if reach == max {
            return true;
        }
        if lo > reach.saturating_add(1) {
            return false;
        }
        reach = reach.max(hi);
    }
    reach == max
}

/// A condition on an address field.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddrCond {
    Any,
    In(Vec<Prefix>),
}

impl AddrCond {
    pub fn prefixes(ps: &[&str]) -> Self {
        AddrCond::In(
            ps.iter()
                .map(|p| p.parse().expect("valid prefix"))
                .collect(),
        )
    }

    fn eval(&self, v: FieldValue<std::net::IpAddr>, v6: Option<bool>) -> Tri {
        match self {
            AddrCond::Any => Tri::True,
            AddrCond::In(ps) => {
                if ps.is_empty() || !v.is_present() {
                    return Tri::False;
                }
                if let FieldValue::Known(ip) = v {
                    return Tri::from(ps.iter().any(|p| p.contains(ip)));
                }
                match v6 {
                    Some(is_v6) => {
                        if !ps.iter().any(|p| p.is_ipv4() != is_v6) {
                            Tri::False
                        } else if covers_family(ps, is_v6) {
                            Tri::True
                        } else {
                            Tri::Unknown
                        }
                    }
                    None => {
                        if covers_family(ps, false) && covers_family(ps, true) {
                            Tri::True
                        } else {
                            Tri::Unknown
                        }
                    }
                }
            }
        }
    }
}

/// A condition on a small integer field: a set of allowed values.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueCond {
    Any,
    In(BTreeSet<u8>),
}

impl ValueCond {
    pub fn one(v: u8) -> Self {
        ValueCond::In([v].into_iter().collect())
    }

    fn eval(&self, v: FieldValue<u8>, width: u32) -> Tri {
        match self {
            ValueCond::Any => Tri::True,
            ValueCond::In(s) => {
                if !v.is_present() {
                    return Tri::False;
                }
                let max = ((1u16 << width) - 1) as u8;
                if let FieldValue::Known(x) = v {
                    return Tri::from(x <= max && s.contains(&x));
                }
                let count = s.iter().filter(|&&x| x <= max).count();
                if count == 0 {
                    Tri::False
                } else if count == (1usize << width) {
                    Tri::True
                } else {
                    Tri::Unknown
                }
            }
        }
    }
}

/// A condition on a port field: inclusive ranges.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortCond {
    Any,
    In(Vec<(u16, u16)>),
}

impl PortCond {
    pub fn one(p: u16) -> Self {
        PortCond::In(vec![(p, p)])
    }

    fn eval(&self, v: FieldValue<u16>, width: u32) -> Tri {
        match self {
            PortCond::Any => Tri::True,
            PortCond::In(rs) => {
                if !v.is_present() {
                    return Tri::False;
                }
                let max = ((1u32 << width) - 1) as u16;
                if let FieldValue::Known(p) = v {
                    return Tri::from(p <= max && rs.iter().any(|&(lo, hi)| lo <= p && p <= hi));
                }
                let mut valid: Vec<(u16, u16)> = rs
                    .iter()
                    .filter_map(|&(lo, hi)| {
                        let hi = hi.min(max);
                        (lo <= hi).then_some((lo, hi))
                    })
                    .collect();
                if valid.is_empty() {
                    return Tri::False;
                }
                valid.sort_unstable();
                let mut reach = valid[0].1;
                if valid[0].0 == 0 {
                    for &(lo, hi) in valid.iter().skip(1) {
                        if lo > reach.saturating_add(1) {
                            break;
                        }
                        reach = reach.max(hi);
                    }
                    if reach == max {
                        return Tri::True;
                    }
                }
                Tri::Unknown
            }
        }
    }
}

/// A condition on a 16-bit range field other than a port, for example the
/// VLAN tag.
pub type RangeCond = PortCond;

/// A condition on TCP flags: the bits in `mask` must equal `value`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FlagsCond {
    Any,
    Bits { mask: u8, value: u8 },
}

impl FlagsCond {
    fn eval(&self, v: FieldValue<u8>) -> Tri {
        match self {
            FlagsCond::Any => Tri::True,
            FlagsCond::Bits { mask, value } => {
                if !v.is_present() || (value & !mask != 0) {
                    return Tri::False;
                }
                if *mask == 0 {
                    return Tri::True;
                }
                v.test(|f| f & mask == *value)
            }
        }
    }
}

/// A condition on the fragment state.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FragmentCond {
    Any,
    In(BTreeSet<Fragment>),
}

impl FragmentCond {
    fn eval(&self, v: FieldValue<Fragment>) -> Tri {
        match self {
            FragmentCond::Any => Tri::True,
            FragmentCond::In(s) => {
                if !v.is_present() || s.is_empty() {
                    return Tri::False;
                }
                if let FieldValue::Known(x) = v {
                    return Tri::from(s.contains(&x));
                }
                if s.len() == 3 {
                    Tri::True
                } else {
                    Tri::Unknown
                }
            }
        }
    }
}

/// A condition on a MAC address field.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacCond {
    Any,
    In(BTreeSet<Mac>),
}

impl MacCond {
    fn eval(&self, v: FieldValue<Mac>) -> Tri {
        match self {
            MacCond::Any => Tri::True,
            MacCond::In(s) => {
                if !v.is_present() || s.is_empty() {
                    return Tri::False;
                }
                v.test(|x| s.contains(&x))
            }
        }
    }
}

fn header_family(h: &Header) -> bool {
    match (h.src_ip, h.dst_ip, h.encap.first()) {
        (FieldValue::Known(a), _, _) | (_, FieldValue::Known(a), _) => a.is_ipv6(),
        (
            _,
            _,
            Some(
                Encap::Gre { src, .. }
                | Encap::Vxlan { src, .. }
                | Encap::Wireguard { src, .. }
                | Encap::Vcmp { src, .. },
            ),
        ) => src.is_ipv6(),
        _ => h.ipv6,
    }
}

/// The field conditions of a [`Match`] as a struct with 1 member for each
/// field. A field with `Any` is not read. It builds a [`Match`] with
/// `Match::from` or `into`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MatchFields {
    pub src_ip: AddrCond,
    pub dst_ip: AddrCond,
    pub protocol: ValueCond,
    pub src_port: PortCond,
    pub dst_port: PortCond,
    pub dscp: ValueCond,
    pub ecn: ValueCond,
    pub fragment: FragmentCond,
    pub tcp_flags: FlagsCond,
    pub icmp_type: ValueCond,
    pub icmp_code: ValueCond,
    pub src_mac: MacCond,
    pub dst_mac: MacCond,
    pub vlan: RangeCond,
    pub l2_priority: ValueCond,
    pub vlan_tpid: RangeCond,
    pub inner_vlan: RangeCond,
    pub inner_l2_priority: ValueCond,
    pub inner_vlan_tpid: RangeCond,
    pub mpls_tc: ValueCond,
}

impl Default for MatchFields {
    fn default() -> Self {
        Self::any()
    }
}

impl MatchFields {
    pub fn any() -> Self {
        MatchFields {
            src_ip: AddrCond::Any,
            dst_ip: AddrCond::Any,
            protocol: ValueCond::Any,
            src_port: PortCond::Any,
            dst_port: PortCond::Any,
            dscp: ValueCond::Any,
            ecn: ValueCond::Any,
            fragment: FragmentCond::Any,
            tcp_flags: FlagsCond::Any,
            icmp_type: ValueCond::Any,
            icmp_code: ValueCond::Any,
            src_mac: MacCond::Any,
            dst_mac: MacCond::Any,
            vlan: RangeCond::Any,
            l2_priority: ValueCond::Any,
            vlan_tpid: RangeCond::Any,
            inner_vlan: RangeCond::Any,
            inner_l2_priority: ValueCond::Any,
            inner_vlan_tpid: RangeCond::Any,
            mpls_tc: ValueCond::Any,
        }
    }
}

static ANY_ADDR: AddrCond = AddrCond::Any;
static ANY_VALUE: ValueCond = ValueCond::Any;
static ANY_PORT: PortCond = PortCond::Any;
static ANY_FRAGMENT: FragmentCond = FragmentCond::Any;
static ANY_FLAGS: FlagsCond = FlagsCond::Any;
static ANY_MAC: MacCond = MacCond::Any;

/// Defines [`Cond`], the getters and the `with_` setters of [`Match`], and
/// the conversions between [`Match`] and [`MatchFields`]. The variants of
/// `Cond` are in the order of the members of `MatchFields`.
macro_rules! match_fields {
    ($($field:ident, $with:ident, $variant:ident, $ty:ident, $any:ident;)*) => {
        /// The condition of one field that is not `Any`.
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        enum Cond {
            $($variant($ty),)*
        }

        impl Cond {
            /// The position of the field in [`MatchFields`].
            fn field(&self) -> u8 {
                #[allow(unused_assignments)]
                let mut i = 0u8;
                $(
                    if let Cond::$variant(_) = self {
                        return i;
                    }
                    i += 1;
                )*
                unreachable!()
            }
        }

        impl Match {
            $(
                pub fn $field(&self) -> &$ty {
                    for c in self.conds.iter() {
                        if let Cond::$variant(x) = c {
                            return x;
                        }
                    }
                    &$any
                }

                #[must_use]
                pub fn $with(self, c: $ty) -> Match {
                    let present = c != $ty::Any;
                    self.set(Cond::$variant(c), present)
                }
            )*

            /// The conditions as a [`MatchFields`].
            pub fn fields(&self) -> MatchFields {
                MatchFields {
                    $($field: self.$field().clone(),)*
                }
            }
        }

        impl From<MatchFields> for Match {
            fn from(f: MatchFields) -> Match {
                let mut conds = Vec::new();
                $(
                    if f.$field != $ty::Any {
                        conds.push(Cond::$variant(f.$field));
                    }
                )*
                Match {
                    conds: conds.into_boxed_slice(),
                }
            }
        }
    };
}

match_fields! {
    src_ip, with_src_ip, SrcIp, AddrCond, ANY_ADDR;
    dst_ip, with_dst_ip, DstIp, AddrCond, ANY_ADDR;
    protocol, with_protocol, Protocol, ValueCond, ANY_VALUE;
    src_port, with_src_port, SrcPort, PortCond, ANY_PORT;
    dst_port, with_dst_port, DstPort, PortCond, ANY_PORT;
    dscp, with_dscp, Dscp, ValueCond, ANY_VALUE;
    ecn, with_ecn, Ecn, ValueCond, ANY_VALUE;
    fragment, with_fragment, Fragment, FragmentCond, ANY_FRAGMENT;
    tcp_flags, with_tcp_flags, TcpFlags, FlagsCond, ANY_FLAGS;
    icmp_type, with_icmp_type, IcmpType, ValueCond, ANY_VALUE;
    icmp_code, with_icmp_code, IcmpCode, ValueCond, ANY_VALUE;
    src_mac, with_src_mac, SrcMac, MacCond, ANY_MAC;
    dst_mac, with_dst_mac, DstMac, MacCond, ANY_MAC;
    vlan, with_vlan, Vlan, PortCond, ANY_PORT;
    l2_priority, with_l2_priority, L2Priority, ValueCond, ANY_VALUE;
    vlan_tpid, with_vlan_tpid, VlanTpid, PortCond, ANY_PORT;
    inner_vlan, with_inner_vlan, InnerVlan, PortCond, ANY_PORT;
    inner_l2_priority, with_inner_l2_priority, InnerL2Priority, ValueCond, ANY_VALUE;
    inner_vlan_tpid, with_inner_vlan_tpid, InnerVlanTpid, PortCond, ANY_PORT;
    mpls_tc, with_mpls_tc, MplsTc, ValueCond, ANY_VALUE;
}

/// A conjunction of field conditions. It holds only the fields whose
/// condition is not `Any`, in the order of the members of [`MatchFields`].
/// The order of 2 matches is the order of their [`MatchFields`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Match {
    conds: Box<[Cond]>,
}

impl Default for Match {
    fn default() -> Self {
        Self::any()
    }
}

impl From<Match> for MatchFields {
    fn from(m: Match) -> MatchFields {
        m.fields()
    }
}

impl From<&MatchFields> for Match {
    fn from(f: &MatchFields) -> Match {
        Match::from(f.clone())
    }
}

impl Ord for Match {
    fn cmp(&self, other: &Self) -> Ordering {
        let (mut a, mut b) = (self.conds.iter(), other.conds.iter());
        let (mut x, mut y) = (a.next(), b.next());
        loop {
            match (x, y) {
                (None, None) => return Ordering::Equal,
                (Some(_), None) => return Ordering::Greater,
                (None, Some(_)) => return Ordering::Less,
                (Some(p), Some(q)) => match p.field().cmp(&q.field()) {
                    Ordering::Less => return Ordering::Greater,
                    Ordering::Greater => return Ordering::Less,
                    Ordering::Equal => match p.cmp(q) {
                        Ordering::Equal => {
                            x = a.next();
                            y = b.next();
                        }
                        o => return o,
                    },
                },
            }
        }
    }
}

impl PartialOrd for Match {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Match {
    pub fn any() -> Self {
        Match {
            conds: Box::new([]),
        }
    }

    /// The match with the condition `c` in place of the condition of its
    /// field, or with no condition on the field if `present` is false.
    fn set(self, c: Cond, present: bool) -> Match {
        let f = c.field();
        let mut conds = self.conds.into_vec();
        let at = conds.partition_point(|x| x.field() < f);
        let held = conds.get(at).is_some_and(|x| x.field() == f);
        match (held, present) {
            (true, true) => conds[at] = c,
            (true, false) => {
                conds.remove(at);
            }
            (false, true) => conds.insert(at, c),
            (false, false) => {}
        }
        Match {
            conds: conds.into_boxed_slice(),
        }
    }

    /// Evaluates the predicate on one header with Kleene logic.
    pub fn eval(&self, h: &Header) -> Tri {
        let v6 = Some(header_family(h));
        let (outer, _) = h.tag_presence();
        let (vlan, l2_priority, vlan_tpid, inner_vlan, inner_l2_priority, inner_vlan_tpid) =
            effective_tag_fields(h);
        let outer_tpid = eval_tpid(self.vlan_tpid(), vlan_tpid, outer);
        self.src_ip()
            .eval(h.src_ip, v6)
            .and(self.dst_ip().eval(h.dst_ip, v6))
            .and(self.protocol().eval(h.protocol, bits::PROTOCOL.width))
            .and(self.src_port().eval(h.src_port, bits::SRC_PORT.width))
            .and(self.dst_port().eval(h.dst_port, bits::DST_PORT.width))
            .and(self.dscp().eval(h.dscp, bits::DSCP.width))
            .and(self.ecn().eval(h.ecn, bits::ECN.width))
            .and(self.fragment().eval(h.fragment))
            .and(self.tcp_flags().eval(h.tcp_flags))
            .and(self.icmp_type().eval(h.icmp_type, bits::ICMP_TYPE.width))
            .and(self.icmp_code().eval(h.icmp_code, bits::ICMP_CODE.width))
            .and(self.src_mac().eval(h.src_mac))
            .and(self.dst_mac().eval(h.dst_mac))
            .and(self.vlan().eval(vlan, bits::VLAN.width))
            .and(
                self.l2_priority()
                    .eval(l2_priority, bits::L2_PRIORITY.width),
            )
            .and(outer_tpid)
            .and(self.inner_vlan().eval(inner_vlan, bits::INNER_VLAN.width))
            .and(
                self.inner_l2_priority()
                    .eval(inner_l2_priority, bits::INNER_L2_PRIORITY.width),
            )
            .and(
                self.inner_vlan_tpid()
                    .eval(inner_vlan_tpid, bits::INNER_VLAN_TPID.width),
            )
            .and(self.mpls_tc().eval(h.mpls_tc, bits::MPLS_TC.width))
    }

    /// The fields of `h` for which the predicate has no definite result,
    /// because the value is not given or not known.
    pub fn open_fields(&self, h: &Header) -> Vec<(HeaderField, OpenField)> {
        fn open<T>(t: Tri, v: FieldValue<T>) -> Option<OpenField> {
            match (t, v) {
                (Tri::Unknown, FieldValue::Unstated) => Some(OpenField::NotGiven),
                (Tri::Unknown, FieldValue::Unknown) => Some(OpenField::Unknown),
                _ => None,
            }
        }
        let v6 = Some(header_family(h));
        let (outer, _) = h.tag_presence();
        let (vlan, l2_priority, vlan_tpid, inner_vlan, inner_l2_priority, inner_vlan_tpid) =
            effective_tag_fields(h);
        let outer_tpid = eval_tpid(self.vlan_tpid(), vlan_tpid, outer);
        let checks = [
            (
                HeaderField::SrcIp,
                open(self.src_ip().eval(h.src_ip, v6), h.src_ip),
            ),
            (
                HeaderField::DstIp,
                open(self.dst_ip().eval(h.dst_ip, v6), h.dst_ip),
            ),
            (
                HeaderField::Protocol,
                open(
                    self.protocol().eval(h.protocol, bits::PROTOCOL.width),
                    h.protocol,
                ),
            ),
            (
                HeaderField::SrcPort,
                open(
                    self.src_port().eval(h.src_port, bits::SRC_PORT.width),
                    h.src_port,
                ),
            ),
            (
                HeaderField::DstPort,
                open(
                    self.dst_port().eval(h.dst_port, bits::DST_PORT.width),
                    h.dst_port,
                ),
            ),
            (
                HeaderField::Dscp,
                open(self.dscp().eval(h.dscp, bits::DSCP.width), h.dscp),
            ),
            (
                HeaderField::Ecn,
                open(self.ecn().eval(h.ecn, bits::ECN.width), h.ecn),
            ),
            (
                HeaderField::Fragment,
                open(self.fragment().eval(h.fragment), h.fragment),
            ),
            (
                HeaderField::TcpFlags,
                open(self.tcp_flags().eval(h.tcp_flags), h.tcp_flags),
            ),
            (
                HeaderField::IcmpType,
                open(
                    self.icmp_type().eval(h.icmp_type, bits::ICMP_TYPE.width),
                    h.icmp_type,
                ),
            ),
            (
                HeaderField::IcmpCode,
                open(
                    self.icmp_code().eval(h.icmp_code, bits::ICMP_CODE.width),
                    h.icmp_code,
                ),
            ),
            (
                HeaderField::SrcMac,
                open(self.src_mac().eval(h.src_mac), h.src_mac),
            ),
            (
                HeaderField::DstMac,
                open(self.dst_mac().eval(h.dst_mac), h.dst_mac),
            ),
            (
                HeaderField::Vlan,
                open(self.vlan().eval(vlan, bits::VLAN.width), vlan),
            ),
            (
                HeaderField::L2Priority,
                open(
                    self.l2_priority()
                        .eval(l2_priority, bits::L2_PRIORITY.width),
                    l2_priority,
                ),
            ),
            (HeaderField::VlanTpid, open(outer_tpid, vlan_tpid)),
            (
                HeaderField::InnerVlan,
                open(
                    self.inner_vlan().eval(inner_vlan, bits::INNER_VLAN.width),
                    inner_vlan,
                ),
            ),
            (
                HeaderField::InnerL2Priority,
                open(
                    self.inner_l2_priority()
                        .eval(inner_l2_priority, bits::INNER_L2_PRIORITY.width),
                    inner_l2_priority,
                ),
            ),
            (
                HeaderField::InnerVlanTpid,
                open(
                    self.inner_vlan_tpid()
                        .eval(inner_vlan_tpid, bits::INNER_VLAN_TPID.width),
                    inner_vlan_tpid,
                ),
            ),
            (
                HeaderField::MplsTrafficClass,
                open(
                    self.mpls_tc().eval(h.mpls_tc, bits::MPLS_TC.width),
                    h.mpls_tc,
                ),
            ),
        ];
        checks
            .into_iter()
            .filter_map(|(f, o)| o.map(|o| (f, o)))
            .collect()
    }

    /// The header fields that the predicate reads.
    pub fn reads(&self) -> Vec<HeaderField> {
        let mut r = Vec::new();
        if *self.src_ip() != AddrCond::Any {
            r.push(HeaderField::SrcIp);
        }
        if *self.dst_ip() != AddrCond::Any {
            r.push(HeaderField::DstIp);
        }
        if *self.protocol() != ValueCond::Any {
            r.push(HeaderField::Protocol);
        }
        if *self.src_port() != PortCond::Any {
            r.push(HeaderField::SrcPort);
        }
        if *self.dst_port() != PortCond::Any {
            r.push(HeaderField::DstPort);
        }
        if *self.dscp() != ValueCond::Any {
            r.push(HeaderField::Dscp);
        }
        if *self.ecn() != ValueCond::Any {
            r.push(HeaderField::Ecn);
        }
        if *self.fragment() != FragmentCond::Any {
            r.push(HeaderField::Fragment);
        }
        if *self.tcp_flags() != FlagsCond::Any {
            r.push(HeaderField::TcpFlags);
        }
        if *self.icmp_type() != ValueCond::Any {
            r.push(HeaderField::IcmpType);
        }
        if *self.icmp_code() != ValueCond::Any {
            r.push(HeaderField::IcmpCode);
        }
        if *self.src_mac() != MacCond::Any {
            r.push(HeaderField::SrcMac);
        }
        if *self.dst_mac() != MacCond::Any {
            r.push(HeaderField::DstMac);
        }
        if *self.vlan() != RangeCond::Any {
            r.push(HeaderField::Vlan);
        }
        if *self.l2_priority() != ValueCond::Any {
            r.push(HeaderField::L2Priority);
        }
        if *self.vlan_tpid() != RangeCond::Any {
            r.push(HeaderField::VlanTpid);
        }
        if *self.inner_vlan() != RangeCond::Any {
            r.push(HeaderField::InnerVlan);
        }
        if *self.inner_l2_priority() != ValueCond::Any {
            r.push(HeaderField::InnerL2Priority);
        }
        if *self.inner_vlan_tpid() != RangeCond::Any {
            r.push(HeaderField::InnerVlanTpid);
        }
        if *self.mpls_tc() != ValueCond::Any {
            r.push(HeaderField::MplsTrafficClass);
        }
        r
    }
}

/// An unsupported match operation and unread members are distinct facts.
/// A single rule can depend on both.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MatchGaps {
    option: Option<Box<str>>,
    members: Option<Box<str>>,
}

/// A predicate with match bounds: the definite match set `M-` and the upper
/// match bound `M+`. For a fully known predicate the two are equal and
/// the predicate is `Exact`. A bounded predicate may also have an unsupported
/// match option. It affects the reported reason when the bounds matter.
#[derive(Clone, Debug)]
pub enum RulePredicate {
    Exact(Match),
    /// The definite match and the upper match, which differ.
    Bounded(Box<(Match, Match, MatchGaps)>),
}

impl PartialEq for RulePredicate {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for RulePredicate {}

impl Ord for RulePredicate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for RulePredicate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::hash::Hash for RulePredicate {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

impl RulePredicate {
    fn key(&self) -> (&Match, &Match, Option<&MatchGaps>) {
        let gaps = match self {
            Self::Bounded(bounds) => Some(&bounds.2),
            Self::Exact(_) => None,
        };
        (self.definite(), self.upper(), gaps)
    }

    /// The option responsible for the gap between the bounds, if any.
    pub fn unsupported_option(&self) -> Option<&str> {
        match self {
            Self::Bounded(bounds) => bounds.2.option.as_deref(),
            Self::Exact(_) => None,
        }
    }

    pub fn with_unsupported_option(mut self, option: String) -> Self {
        if let Self::Bounded(bounds) = &mut self {
            bounds.2.option = Some(option.into_boxed_str());
        }
        self
    }

    /// The group or field whose members could not be established.
    pub fn unknown_members(&self) -> Option<&str> {
        match self {
            Self::Bounded(bounds) => bounds.2.members.as_deref(),
            Self::Exact(_) => None,
        }
    }

    pub fn with_unknown_members(mut self, members: String) -> Self {
        if let Self::Bounded(bounds) = &mut self {
            bounds.2.members = Some(members.into_boxed_str());
        }
        self
    }

    pub fn exact(m: impl Into<Match>) -> Self {
        RulePredicate::Exact(m.into())
    }

    /// A predicate whose match set is only known between two bounds, for
    /// example an address group with members that are not known. Equal
    /// bounds give an `Exact` predicate.
    pub fn bounded(definite: impl Into<Match>, upper: impl Into<Match>) -> Self {
        let (definite, upper) = (definite.into(), upper.into());
        if definite == upper {
            RulePredicate::Exact(definite)
        } else {
            RulePredicate::Bounded(Box::new((definite, upper, MatchGaps::default())))
        }
    }

    /// The definite match set `M-`.
    pub fn definite(&self) -> &Match {
        match self {
            RulePredicate::Exact(m) => m,
            RulePredicate::Bounded(b) => &b.0,
        }
    }

    /// The upper match bound `M+`.
    pub fn upper(&self) -> &Match {
        match self {
            RulePredicate::Exact(m) => m,
            RulePredicate::Bounded(b) => &b.1,
        }
    }

    /// Classifies one header: definite match (in `M-` and in `M+`),
    /// definite no match (not in `M-` and not in `M+`), or uncertain. A
    /// header in only 1 of `M-` and `M+` is uncertain.
    pub fn classify(&self, h: &Header) -> MatchClass {
        let definite = self.definite().eval(h);
        let upper = self.upper().eval(h);
        if definite == Tri::True && upper == Tri::True {
            MatchClass::Match
        } else if definite == Tri::True {
            MatchClass::Uncertain
        } else if upper == Tri::False {
            MatchClass::NoMatch
        } else {
            MatchClass::Uncertain
        }
    }

    pub fn reads(&self) -> Vec<HeaderField> {
        let mut r = self.definite().reads();
        r.extend(self.upper().reads());
        r.sort();
        r.dedup();
        r
    }
}

/// Why a field gives no definite match result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpenField {
    /// The query does not give the field.
    NotGiven,
    /// A function made the field unknown.
    Unknown,
}

impl OpenField {
    pub fn text(&self) -> &'static str {
        match self {
            OpenField::NotGiven => "not given",
            OpenField::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MatchClass {
    Match,
    Uncertain,
    NoMatch,
}

#[allow(clippy::type_complexity)]
fn effective_tag_fields(
    h: &Header,
) -> (
    FieldValue<u16>,
    FieldValue<u8>,
    FieldValue<u16>,
    FieldValue<u16>,
    FieldValue<u8>,
    FieldValue<u16>,
) {
    let (outer, inner) = h.tag_presence();
    let tag_val = |v: FieldValue<u16>, present: Option<bool>| {
        if present == Some(false) {
            FieldValue::Absent
        } else {
            v
        }
    };
    let tag_pri = |v: FieldValue<u8>, present: Option<bool>| {
        if present == Some(false) {
            FieldValue::Absent
        } else {
            v
        }
    };
    let tag_tpid = |v: FieldValue<u16>, present: Option<bool>| match (v, present) {
        (_, Some(false)) => FieldValue::Absent,
        (FieldValue::Unstated, Some(true)) => FieldValue::Known(bits::TPID_8021Q),
        _ => v,
    };
    (
        tag_val(h.vlan, outer),
        tag_pri(h.l2_priority, outer),
        tag_tpid(h.vlan_tpid, outer),
        tag_val(h.inner_vlan, inner),
        tag_pri(h.inner_l2_priority, inner),
        tag_tpid(h.inner_vlan_tpid, inner),
    )
}

fn eval_tpid(cond: &PortCond, tpid: FieldValue<u16>, outer: Option<bool>) -> Tri {
    if outer.is_none() && matches!(tpid, FieldValue::Unstated) {
        match cond.eval(FieldValue::Known(bits::TPID_8021Q), bits::VLAN_TPID.width) {
            Tri::False => Tri::False,
            Tri::True if matches!(cond, PortCond::Any) => Tri::True,
            _ => Tri::Unknown,
        }
    } else {
        cond.eval(tpid, bits::VLAN_TPID.width)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::PROTO_UDP;
    use proptest::prelude::*;

    fn h() -> Header {
        Header::request(
            "172.31.10.20".parse().unwrap(),
            "10.20.0.53".parse().unwrap(),
            PROTO_UDP,
        )
        .with_dst_port(53)
    }

    #[test]
    fn unstated_field_is_uncertain_not_all_values() {
        let p = RulePredicate::exact(MatchFields {
            src_port: PortCond::In(vec![(1024, 65535)]),
            ..MatchFields::any()
        });
        assert_eq!(p.classify(&h()), MatchClass::Uncertain);
        assert_eq!(p.classify(&h().with_src_port(5000)), MatchClass::Match);
        assert_eq!(p.classify(&h().with_src_port(53)), MatchClass::NoMatch);
    }

    #[test]
    fn absent_field_does_not_match() {
        let p = RulePredicate::exact(MatchFields {
            dst_port: PortCond::one(53),
            ..MatchFields::any()
        });
        assert_eq!(p.classify(&h().as_later_fragment()), MatchClass::NoMatch);
    }

    #[test]
    fn bounds_give_uncertain_between() {
        let p = RulePredicate::bounded(
            MatchFields {
                src_ip: AddrCond::prefixes(&["172.31.11.0/24"]),
                ..MatchFields::any()
            },
            MatchFields {
                src_ip: AddrCond::prefixes(&["172.31.10.0/23"]),
                ..MatchFields::any()
            },
        );
        assert_eq!(p.classify(&h()), MatchClass::Uncertain);
        let mut probe = h();
        probe.src_ip = FieldValue::Known("172.31.11.255".parse().unwrap());
        assert_eq!(p.classify(&probe), MatchClass::Match);
        probe.src_ip = FieldValue::Known("172.31.12.0".parse().unwrap());
        assert_eq!(p.classify(&probe), MatchClass::NoMatch);
    }

    #[test]
    fn eval_and_open_fields_follow_tag_presence_and_default_tpid() {
        let base = h();
        let inner_m: Match = MatchFields {
            inner_vlan: PortCond::one(100),
            ..MatchFields::any()
        }
        .into();
        assert_eq!(inner_m.eval(&base), Tri::False);
        assert!(inner_m.open_fields(&base).is_empty());

        let mut tagged = h();
        tagged.vlan = FieldValue::Known(100);
        let tpid_q: Match = MatchFields {
            vlan_tpid: PortCond::one(bits::TPID_8021Q),
            ..MatchFields::any()
        }
        .into();
        assert_eq!(tpid_q.eval(&tagged), Tri::True);
        assert!(tpid_q.open_fields(&tagged).is_empty());

        let tpid_ad: Match = MatchFields {
            vlan_tpid: PortCond::one(bits::TPID_8021AD),
            ..MatchFields::any()
        }
        .into();
        assert_eq!(tpid_ad.eval(&base), Tri::False);
        assert!(tpid_ad.open_fields(&base).is_empty());
        assert_eq!(tpid_q.eval(&base), Tri::Unknown);
    }

    /// A random condition of each kind, `Any` for about half of the cases.
    fn fields() -> impl Strategy<Value = MatchFields> {
        let addr = prop_oneof![
            Just(AddrCond::Any),
            prop::collection::vec((any::<u32>(), 0u8..=32), 0..3).prop_map(|v| AddrCond::In(
                v.into_iter()
                    .map(|(a, l)| Prefix::new(std::net::Ipv4Addr::from(a).into(), l))
                    .collect()
            )),
        ];
        let value = prop_oneof![
            Just(ValueCond::Any),
            prop::collection::btree_set(any::<u8>(), 0..3).prop_map(ValueCond::In),
        ];
        let port = prop_oneof![
            Just(PortCond::Any),
            prop::collection::vec((any::<u16>(), any::<u16>()), 0..3).prop_map(PortCond::In),
        ];
        let flags = prop_oneof![
            Just(FlagsCond::Any),
            (any::<u8>(), any::<u8>()).prop_map(|(mask, value)| FlagsCond::Bits { mask, value }),
        ];
        let fragment = prop_oneof![
            Just(FragmentCond::Any),
            Just(FragmentCond::In([Fragment::Later].into_iter().collect())),
        ];
        let mac = prop_oneof![
            Just(MacCond::Any),
            prop::collection::btree_set(any::<[u8; 6]>().prop_map(Mac), 0..2).prop_map(MacCond::In),
        ];
        (
            (
                addr.clone(),
                addr,
                value.clone(),
                port.clone(),
                port.clone(),
            ),
            (value.clone(), value.clone(), fragment, flags, value.clone()),
            (value.clone(), mac.clone(), mac, port.clone(), value.clone()),
            (port.clone(), port.clone(), value.clone(), port, value),
        )
            .prop_map(|(a, b, c, d)| MatchFields {
                src_ip: a.0,
                dst_ip: a.1,
                protocol: a.2,
                src_port: a.3,
                dst_port: a.4,
                dscp: b.0,
                ecn: b.1,
                fragment: b.2,
                tcp_flags: b.3,
                icmp_type: b.4,
                icmp_code: c.0,
                src_mac: c.1,
                dst_mac: c.2,
                vlan: c.3,
                l2_priority: c.4,
                vlan_tpid: d.0,
                inner_vlan: d.1,
                inner_l2_priority: d.2,
                inner_vlan_tpid: d.3,
                mpls_tc: d.4,
            })
    }

    #[test]
    fn a_match_and_a_predicate_are_small() {
        use std::mem::{size_of, size_of_val};
        assert!(size_of::<Match>() <= 16);
        assert!(size_of::<RulePredicate>() <= 24);
        let wildcard = Match::any();
        let dns = Match::any()
            .with_protocol(ValueCond::one(17))
            .with_dst_port(PortCond::one(53));
        assert_eq!(size_of_val(&*wildcard.conds), 0);
        assert_eq!(size_of_val(&*dns.conds), 2 * size_of::<Cond>());
        assert!(size_of_val(&*dns.conds) < size_of::<MatchFields>());
        let RulePredicate::Bounded(bounds) = RulePredicate::bounded(dns, wildcard) else {
            panic!("missing bounds")
        };
        assert_eq!(
            size_of_val(&*bounds),
            2 * size_of::<Match>() + size_of::<MatchGaps>()
        );
    }

    proptest! {
        #[test]
        fn a_sparse_match_equals_its_fields(f in fields(), g in fields()) {
            let (m, n) = (Match::from(f.clone()), Match::from(g.clone()));
            prop_assert_eq!(&m.fields(), &f);
            prop_assert_eq!(m == n, f == g);
            prop_assert_eq!(m.cmp(&n), f.cmp(&g));
            let mut built = Match::any();
            built = built
                .with_mpls_tc(f.mpls_tc.clone())
                .with_src_ip(f.src_ip.clone())
                .with_vlan(f.vlan.clone())
                .with_dst_ip(f.dst_ip.clone())
                .with_protocol(f.protocol.clone())
                .with_src_port(f.src_port.clone())
                .with_dst_port(f.dst_port.clone())
                .with_dscp(f.dscp.clone())
                .with_ecn(f.ecn.clone())
                .with_fragment(f.fragment.clone())
                .with_tcp_flags(f.tcp_flags.clone())
                .with_icmp_type(f.icmp_type.clone())
                .with_icmp_code(f.icmp_code.clone())
                .with_src_mac(f.src_mac.clone())
                .with_dst_mac(f.dst_mac.clone())
                .with_l2_priority(f.l2_priority.clone())
                .with_vlan_tpid(f.vlan_tpid.clone())
                .with_inner_vlan(f.inner_vlan.clone())
                .with_inner_l2_priority(f.inner_l2_priority.clone())
                .with_inner_vlan_tpid(f.inner_vlan_tpid.clone());
            prop_assert_eq!(&built, &m);
            prop_assert_eq!(&built.clone().with_src_ip(AddrCond::Any), &Match::from(MatchFields {
                src_ip: AddrCond::Any,
                ..f.clone()
            }));
            let p = RulePredicate::bounded(f.clone(), g.clone());
            prop_assert_eq!(matches!(p, RulePredicate::Exact(_)), f == g);
            prop_assert_eq!(p.definite(), &m);
            prop_assert_eq!(p.upper(), &n);
            prop_assert_eq!(m.reads().len(), m.conds.len());
            let any = MatchFields::any();
            let expected: Vec<_> = [
                (f.src_ip != any.src_ip, HeaderField::SrcIp),
                (f.dst_ip != any.dst_ip, HeaderField::DstIp),
                (f.protocol != any.protocol, HeaderField::Protocol),
                (f.src_port != any.src_port, HeaderField::SrcPort),
                (f.dst_port != any.dst_port, HeaderField::DstPort),
                (f.dscp != any.dscp, HeaderField::Dscp),
                (f.ecn != any.ecn, HeaderField::Ecn),
                (f.fragment != any.fragment, HeaderField::Fragment),
                (f.tcp_flags != any.tcp_flags, HeaderField::TcpFlags),
                (f.icmp_type != any.icmp_type, HeaderField::IcmpType),
                (f.icmp_code != any.icmp_code, HeaderField::IcmpCode),
                (f.src_mac != any.src_mac, HeaderField::SrcMac),
                (f.dst_mac != any.dst_mac, HeaderField::DstMac),
                (f.vlan != any.vlan, HeaderField::Vlan),
                (f.l2_priority != any.l2_priority, HeaderField::L2Priority),
                (f.vlan_tpid != any.vlan_tpid, HeaderField::VlanTpid),
                (f.inner_vlan != any.inner_vlan, HeaderField::InnerVlan),
                (f.inner_l2_priority != any.inner_l2_priority, HeaderField::InnerL2Priority),
                (f.inner_vlan_tpid != any.inner_vlan_tpid, HeaderField::InnerVlanTpid),
                (f.mpls_tc != any.mpls_tc, HeaderField::MplsTrafficClass),
            ].into_iter().filter_map(|(read, field)| read.then_some(field)).collect();
            prop_assert_eq!(m.reads(), expected);
        }
    }
}
