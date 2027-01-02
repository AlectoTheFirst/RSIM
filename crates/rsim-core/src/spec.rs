//! The input of a set query: a constraint for each field. A field with no
//! constraint has all values. A constraint on a field holds only packets
//! where the header of the field is present.

use std::sync::Arc;

use rsim_dd::{DdError, Edge};

use crate::addr::{Mac, Prefix};
use crate::bits::{self, Bank, FieldBits};
use crate::header::{
    DefaultValue, Fragment, HeaderField, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP,
    UNSTATED_DEFAULTS, Unstated,
};
use crate::packet_set::PacketSet;
use crate::set::{Builder, Ops, SetArena};

/// The constraints of a set query. `None` is a field with no constraint.
/// The ranges are inclusive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetSpec {
    pub src_ip: Option<Vec<Prefix>>,
    pub dst_ip: Option<Vec<Prefix>>,
    pub protocol: Option<Vec<(u8, u8)>>,
    pub src_port: Option<Vec<(u16, u16)>>,
    pub dst_port: Option<Vec<(u16, u16)>>,
    pub src_mac: Option<Vec<Mac>>,
    pub dst_mac: Option<Vec<Mac>>,
    pub vlan: Option<Vec<(u16, u16)>>,
    pub l2_priority: Option<Vec<(u8, u8)>>,
    /// The TPID of the outer tag. Not given, it is `0x8100`.
    pub vlan_tpid: Option<Vec<(u16, u16)>>,
    /// The fields of the inner tag. With none of them given, the frames
    /// have no inner tag. Not given, the inner TPID is `0x8100`.
    pub inner_vlan: Option<Vec<(u16, u16)>>,
    pub inner_l2_priority: Option<Vec<(u8, u8)>>,
    pub inner_vlan_tpid: Option<Vec<(u16, u16)>>,
    pub tcp_flags: Option<Vec<(u8, u8)>>,
    pub icmp_type: Option<Vec<(u8, u8)>>,
    pub icmp_code: Option<Vec<(u8, u8)>>,
    pub dscp: Option<Vec<(u8, u8)>>,
    pub ecn: Option<Vec<(u8, u8)>>,
    pub fragment: Option<Vec<Fragment>>,
}

/// One class of protocols with the same transport headers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
    Other,
}

impl Class {
    /// The protocol values of the class, as ranges.
    fn ranges(self) -> Vec<(u8, u8)> {
        match self {
            Class::Tcp => vec![(PROTO_TCP, PROTO_TCP)],
            Class::Udp => vec![(PROTO_UDP, PROTO_UDP)],
            Class::Icmp => vec![(PROTO_ICMP, PROTO_ICMP)],
            Class::IcmpV6 => vec![(PROTO_ICMPV6, PROTO_ICMPV6)],
            Class::Other => {
                let mut v = Vec::new();
                let mut lo = 0u16;
                for p in [PROTO_ICMP, PROTO_TCP, PROTO_UDP, PROTO_ICMPV6] {
                    if u16::from(p) > lo {
                        v.push((lo as u8, p - 1));
                    }
                    lo = u16::from(p) + 1;
                }
                v.push((lo as u8, 255));
                v
            }
        }
    }
}

fn intersect(a: &[(u8, u8)], b: &[(u8, u8)]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    for &(x0, x1) in a {
        for &(y0, y1) in b {
            let (lo, hi) = (x0.max(y0), x1.min(y1));
            if lo <= hi {
                out.push((lo, hi));
            }
        }
    }
    out
}

impl PacketSet {
    /// The set of a set query: each original request equals its current
    /// header. The set is a union of products with fixed presence bits:
    /// one for each address family, class of protocol, fragment state and
    /// VLAN presence that the constraints allow. No field is unknown and no
    /// packet has an encapsulation.
    pub fn from_spec(arena: &Arc<SetArena>, spec: &SetSpec) -> PacketSet {
        Self::from_query_spec(arena, spec, Unstated::All)
    }

    /// Apply connection defaults separately to each protocol and fragment.
    pub fn from_query_spec(arena: &Arc<SetArena>, spec: &SetSpec, unstated: Unstated) -> PacketSet {
        let e = arena
            .run(|ops| spec_edge(ops, spec, unstated == Unstated::Defaults))
            .unwrap_or(Edge::FALSE);
        PacketSet::from_edge(arena, e)
    }
}

fn spec_edge(ops: &mut Ops<'_>, spec: &SetSpec, defaults: bool) -> Result<Edge, DdError> {
    let families: Vec<bool> = {
        let fam = |ps: &Option<Vec<Prefix>>| -> Option<Vec<bool>> {
            ps.as_ref().map(|ps| {
                let mut v: Vec<bool> = ps.iter().map(|p| !p.is_ipv4()).collect();
                v.sort_unstable();
                v.dedup();
                v
            })
        };
        let mut all = vec![false, true];
        for f in [fam(&spec.src_ip), fam(&spec.dst_ip)].into_iter().flatten() {
            all.retain(|v6| f.contains(v6));
        }
        all
    };
    let protocols = spec.protocol.clone().unwrap_or_else(|| vec![(0, 255)]);
    let fragments = spec.fragment.clone().unwrap_or_else(|| {
        if defaults {
            vec![Fragment::Unfragmented]
        } else {
            vec![Fragment::Unfragmented, Fragment::First, Fragment::Later]
        }
    });
    let inner = spec.inner_vlan.is_some()
        || spec.inner_l2_priority.is_some()
        || spec.inner_vlan_tpid.is_some();
    let vlans: Vec<bool> =
        if inner || spec.vlan.is_some() || spec.l2_priority.is_some() || spec.vlan_tpid.is_some() {
            vec![true]
        } else if defaults {
            vec![false]
        } else {
            vec![false, true]
        };
    let mut acc = Edge::FALSE;
    for &v6 in &families {
        for class in [
            Class::Tcp,
            Class::Udp,
            Class::Icmp,
            Class::IcmpV6,
            Class::Other,
        ] {
            let protos = intersect(&protocols, &class.ranges());
            if protos.is_empty() {
                continue;
            }
            for &frag in &fragments {
                for &tagged in &vlans {
                    let transport = frag != Fragment::Later;
                    let ports = transport && matches!(class, Class::Tcp | Class::Udp);
                    let tcp = transport && class == Class::Tcp;
                    let icmp = transport && matches!(class, Class::Icmp | Class::IcmpV6);
                    // A constraint on a field holds only packets with the field.
                    let needs = |given: bool, present: bool| !given || present;
                    if !(needs(spec.src_port.is_some() || spec.dst_port.is_some(), ports)
                        && needs(spec.tcp_flags.is_some(), tcp)
                        && needs(spec.icmp_type.is_some() || spec.icmp_code.is_some(), icmp))
                    {
                        continue;
                    }
                    let present = Present {
                        defaults,
                        ports,
                        tcp,
                        icmp,
                        tagged,
                        inner,
                    };
                    let p = product(ops, spec, v6, &protos, frag, present)?;
                    acc = ops.dd.or(acc, p)?;
                }
            }
        }
    }
    ops.dd.and(acc, ops.base.eq)
}

/// The headers that the packets of one product have.
#[derive(Clone, Copy)]
struct Present {
    defaults: bool,
    ports: bool,
    tcp: bool,
    icmp: bool,
    tagged: bool,
    inner: bool,
}

/// One product on the current bank.
fn product(
    ops: &mut Ops<'_>,
    spec: &SetSpec,
    v6: bool,
    protos: &[(u8, u8)],
    frag: Fragment,
    present: Present,
) -> Result<Edge, DdError> {
    let Present {
        defaults,
        ports,
        tcp,
        icmp,
        tagged,
        inner,
    } = present;
    let c = Bank::Current;
    let mut b: Builder<'_> = ops.builder();
    let mut lits: Vec<(u32, bool)> = Vec::new();
    for (p, v) in [
        (bits::P_PORTS, ports),
        (bits::P_TCP, tcp),
        (bits::P_ICMP, icmp),
        (bits::P_VLAN, tagged),
        (bits::P_MPLS, false),
    ] {
        lits.push((bits::level(p, c), v));
    }
    for u in bits::U_SRC_IP..=bits::U_VLAN {
        lits.push((bits::level(u, c), false));
    }
    lits.push((bits::level(bits::AF, c), v6));
    // The fields of absent headers, the high bits of IPv4 addresses and the
    // encapsulation are 0.
    let mut zero: Vec<u32> = Vec::new();
    let absent = |f: FieldBits, present: bool, zero: &mut Vec<u32>| {
        if !present {
            zero.extend(f.value_bits());
        }
    };
    absent(bits::SRC_PORT, ports, &mut zero);
    absent(bits::DST_PORT, ports, &mut zero);
    absent(bits::TCP_FLAGS, tcp, &mut zero);
    absent(bits::ICMP_TYPE, icmp, &mut zero);
    absent(bits::ICMP_CODE, icmp, &mut zero);
    absent(bits::VLAN, tagged, &mut zero);
    absent(bits::L2_PRIORITY, tagged, &mut zero);
    // A double tag uses the service TPID on the outer tag with defaults.
    let tpid = |lits: &mut Vec<(u32, bool)>,
                zero: &mut Vec<u32>,
                f: FieldBits,
                rs: &Option<Vec<(u16, u16)>>,
                there: bool| {
        if !there {
            zero.extend(f.value_bits());
        } else if rs.is_none() {
            let value = if defaults && inner && f == bits::VLAN_TPID {
                bits::TPID_8021AD
            } else {
                bits::TPID_8021Q
            };
            lits.extend(crate::set::value_lits(f, c, u128::from(value)));
        }
    };
    tpid(
        &mut lits,
        &mut zero,
        bits::VLAN_TPID,
        &spec.vlan_tpid,
        tagged,
    );
    tpid(
        &mut lits,
        &mut zero,
        bits::INNER_VLAN_TPID,
        &spec.inner_vlan_tpid,
        inner,
    );
    lits.push((bits::level(bits::P_INNER_VLAN, c), inner));
    for x in [bits::U_INNER_VLAN, bits::U_INNER_L2_PRIORITY] {
        lits.push((bits::level(x, c), false));
    }
    absent(bits::INNER_VLAN, inner, &mut zero);
    absent(bits::INNER_L2_PRIORITY, inner, &mut zero);
    zero.extend(bits::MPLS_TC.value_bits());
    for f in [
        bits::ENCAP_KIND,
        bits::ENCAP_SRC,
        bits::ENCAP_DST,
        bits::ENCAP_VNI,
        bits::ENCAP_LABEL,
    ] {
        zero.extend(f.value_bits());
    }
    if !v6 {
        for f in [bits::SRC_IP, bits::DST_IP] {
            zero.extend(bits::v4_padding(f));
        }
    }
    for x in zero {
        lits.push((bits::level(x, c), false));
    }
    let mut acc = b.dd.literals(&lits)?;
    let mut and = |b: &mut Builder<'_>, e: Edge| -> Result<(), DdError> {
        acc = b.dd.and(acc, e)?;
        Ok(())
    };
    let ranges8 = |b: &mut Builder<'_>, f: FieldBits, rs: &[(u8, u8)]| {
        let items: Vec<_> = rs
            .iter()
            .map(|&(lo, hi)| b.range(f, c, u128::from(lo), u128::from(hi)))
            .collect();
        b.any_of(items)
    };
    let ranges16 = |b: &mut Builder<'_>, f: FieldBits, rs: &[(u16, u16)]| {
        let items: Vec<_> = rs
            .iter()
            .map(|&(lo, hi)| b.range(f, c, u128::from(lo), u128::from(hi)))
            .collect();
        b.any_of(items)
    };
    let e = ranges8(&mut b, bits::PROTOCOL, protos)?;
    and(&mut b, e)?;
    let e = b.value(bits::FRAGMENT, c, bits::fragment_code(frag))?;
    and(&mut b, e)?;
    for (f, ps) in [(bits::SRC_IP, &spec.src_ip), (bits::DST_IP, &spec.dst_ip)] {
        if let Some(ps) = ps {
            let items: Vec<_> = ps
                .iter()
                .filter(|p| p.is_ipv4() != v6)
                .map(|p| b.prefix(f, c, p))
                .collect();
            let e = b.any_of(items)?;
            and(&mut b, e)?;
        }
    }
    for (f, macs) in [
        (bits::SRC_MAC, &spec.src_mac),
        (bits::DST_MAC, &spec.dst_mac),
    ] {
        if let Some(ms) = macs {
            let items: Vec<_> = ms
                .iter()
                .map(|m| b.value(f, c, bits::mac_bits(*m)))
                .collect();
            let e = b.any_of(items)?;
            and(&mut b, e)?;
        }
    }
    if defaults {
        for d in UNSTATED_DEFAULTS {
            if d.protocol.is_some_and(|p| p != protos[0].0) {
                continue;
            }
            let field = match d.field {
                HeaderField::SrcPort if ports && spec.src_port.is_none() => bits::SRC_PORT,
                HeaderField::TcpFlags if tcp && spec.tcp_flags.is_none() => bits::TCP_FLAGS,
                HeaderField::IcmpType if icmp && spec.icmp_type.is_none() => bits::ICMP_TYPE,
                HeaderField::IcmpCode if icmp && spec.icmp_code.is_none() => bits::ICMP_CODE,
                HeaderField::Dscp if spec.dscp.is_none() => bits::DSCP,
                HeaderField::Ecn if spec.ecn.is_none() => bits::ECN,
                _ => continue,
            };
            let e = match d.value {
                DefaultValue::Number(n) => b.value(field, c, u128::from(n))?,
                DefaultValue::PortRange(lo, hi) => {
                    b.range(field, c, u128::from(lo), u128::from(hi))?
                }
                _ => continue,
            };
            and(&mut b, e)?;
        }
    }
    let p16 = [
        (bits::SRC_PORT, &spec.src_port, ports),
        (bits::DST_PORT, &spec.dst_port, ports),
        (bits::VLAN, &spec.vlan, tagged),
        (bits::VLAN_TPID, &spec.vlan_tpid, tagged),
        (bits::INNER_VLAN, &spec.inner_vlan, inner),
        (bits::INNER_VLAN_TPID, &spec.inner_vlan_tpid, inner),
    ];
    for (f, rs, present) in p16 {
        if let (Some(rs), true) = (rs, present) {
            let e = ranges16(&mut b, f, rs)?;
            and(&mut b, e)?;
        }
    }
    let p8 = [
        (bits::L2_PRIORITY, &spec.l2_priority, tagged),
        (bits::INNER_L2_PRIORITY, &spec.inner_l2_priority, inner),
        (bits::TCP_FLAGS, &spec.tcp_flags, tcp),
        (bits::ICMP_TYPE, &spec.icmp_type, icmp),
        (bits::ICMP_CODE, &spec.icmp_code, icmp),
        (bits::DSCP, &spec.dscp, true),
        (bits::ECN, &spec.ecn, true),
    ];
    for (f, rs, present) in p8 {
        if let (Some(rs), true) = (rs, present) {
            let e = ranges8(&mut b, f, rs)?;
            and(&mut b, e)?;
        }
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::PROTO_TCP;
    use crate::{PacketPair, Values};

    fn pfx(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn connection_defaults_apply_only_to_present_headers() {
        let arena = SetArena::standalone();
        let protocols = [PROTO_TCP, PROTO_UDP, PROTO_ICMP, PROTO_ICMPV6, 47];
        for source in ["192.0.2.0/24", "2001:db8::/64"] {
            let query = SetSpec {
                src_ip: Some(vec![pfx(source)]),
                protocol: Some(protocols.map(|p| (p, p)).to_vec()),
                ..SetSpec::default()
            };
            let packets = PacketSet::from_query_spec(&arena, &query, Unstated::default());
            let all = PacketSet::from_spec(&arena, &query);
            assert!(packets.is_subset(&all));
            assert_ne!(packets, all);
            let mut covered = packets.empty();
            for p in protocols {
                let one = SetSpec {
                    protocol: Some(vec![(p, p)]),
                    ..query.clone()
                };
                let subset = PacketSet::from_query_spec(&arena, &one, Unstated::default());
                assert!(!subset.is_empty());
                assert!(subset.is_subset(&packets));
                assert!(covered.intersect(&subset).is_empty());
                covered = covered.union(&subset);
                for m in subset.describe() {
                    let field = |key| m.original.get(key);
                    assert_eq!(field(HeaderField::Vlan), &Values::Absent);
                    assert_eq!(field(HeaderField::Dscp).single(), Some(0));
                    assert_eq!(field(HeaderField::Ecn).single(), Some(0));
                    if p == PROTO_TCP {
                        assert_eq!(field(HeaderField::TcpFlags).single(), Some(2));
                    }
                    if matches!(p, PROTO_TCP | PROTO_UDP) {
                        assert_eq!(
                            field(HeaderField::SrcPort),
                            &Values::Ranges(vec![(49152, 65535)])
                        );
                    }
                    if !matches!(p, PROTO_TCP | PROTO_UDP) {
                        assert_eq!(field(HeaderField::SrcPort), &Values::Absent);
                        assert_eq!(field(HeaderField::DstPort), &Values::Absent);
                    }
                    if matches!(p, PROTO_ICMP | PROTO_ICMPV6) {
                        assert_eq!(
                            field(HeaderField::IcmpType).single(),
                            Some(if p == PROTO_ICMP { 8 } else { 128 })
                        );
                        assert_eq!(field(HeaderField::IcmpCode).single(), Some(0));
                    }
                }
            }
            assert_eq!(covered, packets);
        }
    }

    #[test]
    fn explicit_ranges_tags_and_later_fragments_survive_connection_defaults() {
        let arena = SetArena::standalone();
        let spec = SetSpec {
            protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
            vlan: Some(vec![(3, 3)]),
            inner_vlan: Some(vec![(9, 9)]),
            src_port: Some(vec![(0, 1023)]),
            tcp_flags: Some(vec![(16, 18)]),
            dscp: Some(vec![(46, 46)]),
            ..SetSpec::default()
        };
        let expected = SetSpec {
            fragment: Some(vec![Fragment::Unfragmented]),
            ecn: Some(vec![(0, 0)]),
            vlan_tpid: Some(vec![(0x88a8, 0x88a8)]),
            ..spec.clone()
        };
        let packets = PacketSet::from_query_spec(&arena, &spec, Unstated::default());
        assert!(!packets.is_empty());
        assert_eq!(packets, PacketSet::from_spec(&arena, &expected));
        let later = SetSpec {
            fragment: Some(vec![Fragment::Later]),
            src_port: None,
            tcp_flags: None,
            ..expected
        };
        let packets = PacketSet::from_query_spec(&arena, &later, Unstated::default());
        assert!(!packets.is_empty());
        assert_eq!(packets, PacketSet::from_spec(&arena, &later));
    }

    #[test]
    fn a_constraint_on_ports_holds_only_packets_with_ports() {
        let a = SetArena::standalone();
        let s = PacketSet::from_spec(
            &a,
            &SetSpec {
                src_ip: Some(vec![pfx("10.0.0.0/24")]),
                dst_ip: Some(vec![pfx("192.0.2.1/32")]),
                dst_port: Some(vec![(53, 53)]),
                ..SetSpec::default()
            },
        );
        for m in s.describe() {
            let p = m.original.get(HeaderField::Protocol);
            assert!(
                matches!(p, Values::Ranges(r) if r.iter().all(|&(lo, hi)| (lo == 6 && hi == 6) || (lo == 17 && hi == 17))),
                "{p:?}"
            );
            assert_eq!(m.original.get(HeaderField::DstPort).single(), Some(53));
            assert_eq!(m.current.get(HeaderField::DstPort).single(), Some(53));
        }
        let h = crate::header::Header::request(
            "10.0.0.9".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            PROTO_TCP,
        )
        .with_src_port(1)
        .with_dst_port(53)
        .with_tcp_flags(0x02)
        .with_dscp(0)
        .with_ecn(0);
        let mut h = h;
        h.src_mac = crate::field::FieldValue::Known(Mac([0; 6]));
        h.dst_mac = crate::field::FieldValue::Known(Mac([0; 6]));
        h.vlan = crate::field::FieldValue::Absent;
        h.l2_priority = crate::field::FieldValue::Absent;
        assert!(s.contains(&PacketPair {
            original: h.clone(),
            current: h.clone()
        }));
        for protocol in [PROTO_TCP, PROTO_UDP, PROTO_ICMP, 47] {
            let frame = crate::Header::request(
                "10.0.0.9".parse().unwrap(),
                "192.0.2.1".parse().unwrap(),
                protocol,
            );
            if matches!(protocol, PROTO_TCP | PROTO_UDP) {
                let dns = PacketSet::single(&a, &frame.clone().with_dst_port(53));
                assert!(!dns.is_empty() && dns.is_subset(&s));
                assert!(
                    PacketSet::single(&a, &frame.with_dst_port(54))
                        .intersect(&s)
                        .is_empty()
                );
            } else {
                assert!(PacketSet::single(&a, &frame).intersect(&s).is_empty());
            }
        }
        assert_eq!(a.fault(), None);
    }

    #[test]
    fn no_constraint_holds_both_families_and_each_protocol() {
        let a = SetArena::standalone();
        let all = PacketSet::from_spec(&a, &SetSpec::default());
        let v4 = PacketSet::from_spec(
            &a,
            &SetSpec {
                src_ip: Some(vec![pfx("0.0.0.0/0")]),
                ..SetSpec::default()
            },
        );
        let v6 = PacketSet::from_spec(
            &a,
            &SetSpec {
                dst_ip: Some(vec![pfx("::/0")]),
                ..SetSpec::default()
            },
        );
        for (src, dst, set) in [
            ("192.0.2.1", "192.0.2.2", &v4),
            ("2001:db8::1", "2001:db8::2", &v6),
        ] {
            for protocol in [PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, 47] {
                let probe = PacketSet::single(
                    &a,
                    &crate::Header::request(src.parse().unwrap(), dst.parse().unwrap(), protocol),
                );
                assert!(!probe.is_empty() && probe.is_subset(set));
            }
        }
        assert_eq!(v4.union(&v6), all);
        assert!(v4.intersect(&v6).is_empty());
        // Mixed families of source and destination give no packet.
        let mixed = PacketSet::from_spec(
            &a,
            &SetSpec {
                src_ip: Some(vec![pfx("0.0.0.0/0")]),
                dst_ip: Some(vec![pfx("::/0")]),
                ..SetSpec::default()
            },
        );
        assert!(mixed.is_empty());
    }
}
