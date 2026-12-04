//! Header predicates and match bounds.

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

fn header_family(h: &Header) -> Option<bool> {
    match (h.src_ip, h.dst_ip, h.encap.first()) {
        (FieldValue::Known(a), _, _) | (_, FieldValue::Known(a), _) => Some(a.is_ipv6()),
        (
            _,
            _,
            Some(
                Encap::Gre { src, .. }
                | Encap::Vxlan { src, .. }
                | Encap::Wireguard { src, .. }
                | Encap::Vcmp { src, .. },
            ),
        ) => Some(src.is_ipv6()),
        _ => None,
    }
}

/// A conjunction of field conditions. A field with `Any` is not read.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Match {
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

impl Default for Match {
    fn default() -> Self {
        Self::any()
    }
}

impl Match {
    pub fn any() -> Self {
        Match {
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

    /// Evaluates the predicate on one header with Kleene logic.
    pub fn eval(&self, h: &Header) -> Tri {
        let v6 = header_family(h);
        let (outer, _) = h.tag_presence();
        let (vlan, l2_priority, vlan_tpid, inner_vlan, inner_l2_priority, inner_vlan_tpid) =
            effective_tag_fields(h);
        let outer_tpid = eval_tpid(&self.vlan_tpid, vlan_tpid, outer);
        self.src_ip
            .eval(h.src_ip, v6)
            .and(self.dst_ip.eval(h.dst_ip, v6))
            .and(self.protocol.eval(h.protocol, bits::PROTOCOL.width))
            .and(self.src_port.eval(h.src_port, bits::SRC_PORT.width))
            .and(self.dst_port.eval(h.dst_port, bits::DST_PORT.width))
            .and(self.dscp.eval(h.dscp, bits::DSCP.width))
            .and(self.ecn.eval(h.ecn, bits::ECN.width))
            .and(self.fragment.eval(h.fragment))
            .and(self.tcp_flags.eval(h.tcp_flags))
            .and(self.icmp_type.eval(h.icmp_type, bits::ICMP_TYPE.width))
            .and(self.icmp_code.eval(h.icmp_code, bits::ICMP_CODE.width))
            .and(self.src_mac.eval(h.src_mac))
            .and(self.dst_mac.eval(h.dst_mac))
            .and(self.vlan.eval(vlan, bits::VLAN.width))
            .and(self.l2_priority.eval(l2_priority, bits::L2_PRIORITY.width))
            .and(outer_tpid)
            .and(self.inner_vlan.eval(inner_vlan, bits::INNER_VLAN.width))
            .and(
                self.inner_l2_priority
                    .eval(inner_l2_priority, bits::INNER_L2_PRIORITY.width),
            )
            .and(
                self.inner_vlan_tpid
                    .eval(inner_vlan_tpid, bits::INNER_VLAN_TPID.width),
            )
            .and(self.mpls_tc.eval(h.mpls_tc, bits::MPLS_TC.width))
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
        let v6 = header_family(h);
        let (outer, _) = h.tag_presence();
        let (vlan, l2_priority, vlan_tpid, inner_vlan, inner_l2_priority, inner_vlan_tpid) =
            effective_tag_fields(h);
        let outer_tpid = eval_tpid(&self.vlan_tpid, vlan_tpid, outer);
        let checks = [
            (
                HeaderField::SrcIp,
                open(self.src_ip.eval(h.src_ip, v6), h.src_ip),
            ),
            (
                HeaderField::DstIp,
                open(self.dst_ip.eval(h.dst_ip, v6), h.dst_ip),
            ),
            (
                HeaderField::Protocol,
                open(
                    self.protocol.eval(h.protocol, bits::PROTOCOL.width),
                    h.protocol,
                ),
            ),
            (
                HeaderField::SrcPort,
                open(
                    self.src_port.eval(h.src_port, bits::SRC_PORT.width),
                    h.src_port,
                ),
            ),
            (
                HeaderField::DstPort,
                open(
                    self.dst_port.eval(h.dst_port, bits::DST_PORT.width),
                    h.dst_port,
                ),
            ),
            (
                HeaderField::Dscp,
                open(self.dscp.eval(h.dscp, bits::DSCP.width), h.dscp),
            ),
            (
                HeaderField::Ecn,
                open(self.ecn.eval(h.ecn, bits::ECN.width), h.ecn),
            ),
            (
                HeaderField::Fragment,
                open(self.fragment.eval(h.fragment), h.fragment),
            ),
            (
                HeaderField::TcpFlags,
                open(self.tcp_flags.eval(h.tcp_flags), h.tcp_flags),
            ),
            (
                HeaderField::IcmpType,
                open(
                    self.icmp_type.eval(h.icmp_type, bits::ICMP_TYPE.width),
                    h.icmp_type,
                ),
            ),
            (
                HeaderField::IcmpCode,
                open(
                    self.icmp_code.eval(h.icmp_code, bits::ICMP_CODE.width),
                    h.icmp_code,
                ),
            ),
            (
                HeaderField::SrcMac,
                open(self.src_mac.eval(h.src_mac), h.src_mac),
            ),
            (
                HeaderField::DstMac,
                open(self.dst_mac.eval(h.dst_mac), h.dst_mac),
            ),
            (
                HeaderField::Vlan,
                open(self.vlan.eval(vlan, bits::VLAN.width), vlan),
            ),
            (
                HeaderField::L2Priority,
                open(
                    self.l2_priority.eval(l2_priority, bits::L2_PRIORITY.width),
                    l2_priority,
                ),
            ),
            (HeaderField::VlanTpid, open(outer_tpid, vlan_tpid)),
            (
                HeaderField::InnerVlan,
                open(
                    self.inner_vlan.eval(inner_vlan, bits::INNER_VLAN.width),
                    inner_vlan,
                ),
            ),
            (
                HeaderField::InnerL2Priority,
                open(
                    self.inner_l2_priority
                        .eval(inner_l2_priority, bits::INNER_L2_PRIORITY.width),
                    inner_l2_priority,
                ),
            ),
            (
                HeaderField::InnerVlanTpid,
                open(
                    self.inner_vlan_tpid
                        .eval(inner_vlan_tpid, bits::INNER_VLAN_TPID.width),
                    inner_vlan_tpid,
                ),
            ),
            (
                HeaderField::MplsTrafficClass,
                open(self.mpls_tc.eval(h.mpls_tc, bits::MPLS_TC.width), h.mpls_tc),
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
        if self.src_ip != AddrCond::Any {
            r.push(HeaderField::SrcIp);
        }
        if self.dst_ip != AddrCond::Any {
            r.push(HeaderField::DstIp);
        }
        if self.protocol != ValueCond::Any {
            r.push(HeaderField::Protocol);
        }
        if self.src_port != PortCond::Any {
            r.push(HeaderField::SrcPort);
        }
        if self.dst_port != PortCond::Any {
            r.push(HeaderField::DstPort);
        }
        if self.dscp != ValueCond::Any {
            r.push(HeaderField::Dscp);
        }
        if self.ecn != ValueCond::Any {
            r.push(HeaderField::Ecn);
        }
        if self.fragment != FragmentCond::Any {
            r.push(HeaderField::Fragment);
        }
        if self.tcp_flags != FlagsCond::Any {
            r.push(HeaderField::TcpFlags);
        }
        if self.icmp_type != ValueCond::Any {
            r.push(HeaderField::IcmpType);
        }
        if self.icmp_code != ValueCond::Any {
            r.push(HeaderField::IcmpCode);
        }
        if self.src_mac != MacCond::Any {
            r.push(HeaderField::SrcMac);
        }
        if self.dst_mac != MacCond::Any {
            r.push(HeaderField::DstMac);
        }
        if self.vlan != RangeCond::Any {
            r.push(HeaderField::Vlan);
        }
        if self.l2_priority != ValueCond::Any {
            r.push(HeaderField::L2Priority);
        }
        if self.vlan_tpid != RangeCond::Any {
            r.push(HeaderField::VlanTpid);
        }
        if self.inner_vlan != RangeCond::Any {
            r.push(HeaderField::InnerVlan);
        }
        if self.inner_l2_priority != ValueCond::Any {
            r.push(HeaderField::InnerL2Priority);
        }
        if self.inner_vlan_tpid != RangeCond::Any {
            r.push(HeaderField::InnerVlanTpid);
        }
        if self.mpls_tc != ValueCond::Any {
            r.push(HeaderField::MplsTrafficClass);
        }
        r
    }
}

/// A predicate with match bounds: the definite match set `M-` and the upper
/// match bound `M+`. For a fully known predicate the two are equal.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RulePredicate {
    pub definite: Match,
    pub upper: Match,
}

impl RulePredicate {
    pub fn exact(m: Match) -> Self {
        RulePredicate {
            definite: m.clone(),
            upper: m,
        }
    }

    /// A predicate whose match set is only known between two bounds, for
    /// example an address group with members that are not known.
    pub fn bounded(definite: Match, upper: Match) -> Self {
        RulePredicate { definite, upper }
    }

    /// Classifies one header: definite match (in `M-`), definite no match
    /// (not in `M+`), or uncertain.
    pub fn classify(&self, h: &Header) -> MatchClass {
        if self.definite.eval(h) == Tri::True {
            MatchClass::Match
        } else if self.upper.eval(h) == Tri::False {
            MatchClass::NoMatch
        } else {
            MatchClass::Uncertain
        }
    }

    pub fn reads(&self) -> Vec<HeaderField> {
        let mut r = self.definite.reads();
        r.extend(self.upper.reads());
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
        let p = RulePredicate::exact(Match {
            src_port: PortCond::In(vec![(1024, 65535)]),
            ..Match::any()
        });
        assert_eq!(p.classify(&h()), MatchClass::Uncertain);
        assert_eq!(p.classify(&h().with_src_port(5000)), MatchClass::Match);
        assert_eq!(p.classify(&h().with_src_port(53)), MatchClass::NoMatch);
    }

    #[test]
    fn absent_field_does_not_match() {
        let p = RulePredicate::exact(Match {
            dst_port: PortCond::one(53),
            ..Match::any()
        });
        assert_eq!(p.classify(&h().as_later_fragment()), MatchClass::NoMatch);
    }

    #[test]
    fn bounds_give_uncertain_between() {
        let p = RulePredicate::bounded(
            Match {
                src_ip: AddrCond::prefixes(&["172.31.11.0/24"]),
                ..Match::any()
            },
            Match::any(),
        );
        assert_eq!(p.classify(&h()), MatchClass::Uncertain);
    }

    #[test]
    fn eval_and_open_fields_follow_tag_presence_and_default_tpid() {
        let base = h();
        let inner_m = Match {
            inner_vlan: PortCond::one(100),
            ..Match::any()
        };
        assert_eq!(inner_m.eval(&base), Tri::False);
        assert!(inner_m.open_fields(&base).is_empty());

        let mut tagged = h();
        tagged.vlan = FieldValue::Known(100);
        let tpid_q = Match {
            vlan_tpid: PortCond::one(bits::TPID_8021Q),
            ..Match::any()
        };
        assert_eq!(tpid_q.eval(&tagged), Tri::True);
        assert!(tpid_q.open_fields(&tagged).is_empty());

        let tpid_ad = Match {
            vlan_tpid: PortCond::one(bits::TPID_8021AD),
            ..Match::any()
        };
        assert_eq!(tpid_ad.eval(&base), Tri::False);
        assert!(tpid_ad.open_fields(&base).is_empty());
        assert_eq!(tpid_q.eval(&base), Tri::Unknown);
    }
}
