//! The bit table: the order of the header fields in the decision diagram and
//! the bit width of each field.
//!
//! Each bit has 4 adjacent levels: the original request, the current header,
//! the work level and the inner level. Only a relation operation uses the
//! work level. The inner level holds the inner header of an encapsulated
//! packet; for a packet with no encapsulation it is free.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::addr::Mac;
use crate::field::FieldValue;
use crate::header::{
    Encap, Fragment, Header, HeaderField, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP,
};

/// The number of bits of one header.
pub const BITS: u32 = 814;
/// The number of levels: 4 for each bit.
pub const LEVELS: u32 = 4 * BITS;

/// One of the 4 levels of a bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bank {
    Original = 0,
    Current = 1,
    Work = 2,
    Inner = 3,
}

/// The level of `bit` in `bank`.
pub const fn level(bit: u32, bank: Bank) -> u32 {
    4 * bit + bank as u32
}

// The presence bits.
pub const P_PORTS: u32 = 0;
pub const P_TCP: u32 = 1;
pub const P_ICMP: u32 = 2;
pub const P_VLAN: u32 = 3;
pub const P_MPLS: u32 = 4;

// The unknown bits.
pub const U_SRC_IP: u32 = 5;
pub const U_DST_IP: u32 = 6;
pub const U_SRC_PORT: u32 = 7;
pub const U_DST_PORT: u32 = 8;
pub const U_DSCP: u32 = 9;
pub const U_ECN: u32 = 10;
pub const U_L2_PRIORITY: u32 = 11;
pub const U_MPLS_TC: u32 = 12;
pub const U_SRC_MAC: u32 = 13;
pub const U_DST_MAC: u32 = 14;
pub const U_VLAN: u32 = 15;

/// The address family: 0 for IPv4, 1 for IPv6.
pub const AF: u32 = 16;

/// The presence bit of the inner VLAN tag. An inner tag needs an outer tag.
pub const P_INNER_VLAN: u32 = 17;
pub const U_INNER_VLAN: u32 = 18;
pub const U_INNER_L2_PRIORITY: u32 = 19;
/// The last presence bit or unknown bit: the bits from 0 to it are flags.
pub const LAST_FLAG: u32 = U_INNER_L2_PRIORITY;

/// The bits of one field: its value bits, most significant bit first, its
/// presence bit and its unknown bit. The value bits are `stride` bits apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldBits {
    pub start: u32,
    pub width: u32,
    pub stride: u32,
    pub presence: Option<u32>,
    pub unknown: Option<u32>,
}

impl FieldBits {
    const fn new(start: u32, width: u32, presence: Option<u32>, unknown: Option<u32>) -> Self {
        FieldBits {
            start,
            width,
            stride: 1,
            presence,
            unknown,
        }
    }

    /// A field whose value bits alternate with the value bits of a paired
    /// field (source/destination or outer/inner VLAN tag).
    const fn interleaved(
        start: u32,
        width: u32,
        presence: Option<u32>,
        unknown: Option<u32>,
    ) -> Self {
        FieldBits {
            start,
            width,
            stride: 2,
            presence,
            unknown,
        }
    }

    /// A field whose value bits alternate with the value bits of the same
    /// field of the other VLAN tag.
    const fn tag(start: u32, width: u32, presence: u32, unknown: Option<u32>) -> Self {
        Self::interleaved(start, width, Some(presence), unknown)
    }

    /// The value bit `i`, from the most significant bit.
    pub fn bit(&self, i: u32) -> u32 {
        self.start + i * self.stride
    }

    /// The value bits.
    pub fn value_bits(&self) -> std::iter::StepBy<std::ops::Range<u32>> {
        (self.start..self.start + self.width * self.stride).step_by(self.stride as usize)
    }

    /// The value bits, the presence bit and the unknown bit.
    pub fn all_bits(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.value_bits().collect();
        v.extend(self.presence);
        v.extend(self.unknown);
        v
    }
}

pub const PROTOCOL: FieldBits = FieldBits::new(20, 8, None, None);
pub const DST_IP: FieldBits = FieldBits::interleaved(28, 128, None, Some(U_DST_IP));
pub const SRC_IP: FieldBits = FieldBits::interleaved(29, 128, None, Some(U_SRC_IP));
pub const DST_PORT: FieldBits = FieldBits::interleaved(284, 16, Some(P_PORTS), Some(U_DST_PORT));
pub const SRC_PORT: FieldBits = FieldBits::interleaved(285, 16, Some(P_PORTS), Some(U_SRC_PORT));
pub const TCP_FLAGS: FieldBits = FieldBits::new(316, 8, Some(P_TCP), None);
pub const ICMP_TYPE: FieldBits = FieldBits::new(324, 8, Some(P_ICMP), None);
pub const ICMP_CODE: FieldBits = FieldBits::new(332, 8, Some(P_ICMP), None);
pub const DSCP: FieldBits = FieldBits::new(340, 6, None, Some(U_DSCP));
pub const ECN: FieldBits = FieldBits::new(346, 2, None, Some(U_ECN));
pub const FRAGMENT: FieldBits = FieldBits::new(348, 2, None, None);
// The fields of the outer tag and of the inner tag alternate bit by bit, so
// a move of a tag to the other tag renames each bit to its neighbour.
pub const VLAN: FieldBits = FieldBits::tag(350, 12, P_VLAN, Some(U_VLAN));
pub const INNER_VLAN: FieldBits = FieldBits::tag(351, 12, P_INNER_VLAN, Some(U_INNER_VLAN));
pub const L2_PRIORITY: FieldBits = FieldBits::tag(374, 3, P_VLAN, Some(U_L2_PRIORITY));
pub const INNER_L2_PRIORITY: FieldBits =
    FieldBits::tag(375, 3, P_INNER_VLAN, Some(U_INNER_L2_PRIORITY));
/// The TPID of the outer tag. It shares the presence bit of the outer tag.
pub const VLAN_TPID: FieldBits = FieldBits::tag(380, 16, P_VLAN, None);
pub const INNER_VLAN_TPID: FieldBits = FieldBits::tag(381, 16, P_INNER_VLAN, None);
pub const DST_MAC: FieldBits = FieldBits::interleaved(412, 48, None, Some(U_DST_MAC));
pub const SRC_MAC: FieldBits = FieldBits::interleaved(413, 48, None, Some(U_SRC_MAC));
pub const MPLS_TC: FieldBits = FieldBits::new(508, 3, Some(P_MPLS), Some(U_MPLS_TC));
pub const ENCAP_KIND: FieldBits = FieldBits::new(511, 3, None, None);
pub const ENCAP_SRC: FieldBits = FieldBits::new(514, 128, None, None);
pub const ENCAP_DST: FieldBits = FieldBits::new(642, 128, None, None);
pub const ENCAP_VNI: FieldBits = FieldBits::new(770, 24, None, None);
/// The largest VXLAN VNI or VCMP segment that [`ENCAP_VNI`] holds.
pub const VNI_MAX: u32 = 0xFF_FFFF;
pub const ENCAP_LABEL: FieldBits = FieldBits::new(794, 20, None, None);

/// The TPID of an 802.1Q tag.
pub const TPID_8021Q: u16 = 0x8100;
/// The TPID of an 802.1ad service tag.
pub const TPID_8021AD: u16 = 0x88a8;

/// The fields of the outer tag and of the inner tag, in the same order: the
/// VLAN, the priority and the TPID.
pub const OUTER_TAG: [FieldBits; 3] = [VLAN, L2_PRIORITY, VLAN_TPID];
pub const INNER_TAG: [FieldBits; 3] = [INNER_VLAN, INNER_L2_PRIORITY, INNER_VLAN_TPID];

/// The bits of a tag: its value bits, its presence bit and its unknown
/// bits. The bits of the outer tag and of the inner tag are in the same
/// order, so the 2 lists pair the bits of the 2 tags.
pub fn tag_bits(tag: &[FieldBits; 3]) -> Vec<u32> {
    let mut v: Vec<u32> = tag.iter().flat_map(|f| f.value_bits()).collect();
    v.extend(tag[0].presence);
    v.extend(tag.iter().filter_map(|f| f.unknown));
    v
}

/// The encapsulation kinds in [`ENCAP_KIND`].
pub const ENCAP_NONE: u128 = 0;
pub const ENCAP_GRE: u128 = 1;
pub const ENCAP_VXLAN: u128 = 2;
pub const ENCAP_MPLS: u128 = 3;
pub const ENCAP_WIREGUARD: u128 = 4;
pub const ENCAP_VCMP: u128 = 5;

/// The fragment states in [`FRAGMENT`].
pub const FRAGMENT_UNFRAGMENTED: u128 = 0;
pub const FRAGMENT_FIRST: u128 = 1;
pub const FRAGMENT_LATER: u128 = 2;

/// The fields of a presence bit.
pub fn presence_group(p: u32) -> Vec<FieldBits> {
    match p {
        P_PORTS => vec![SRC_PORT, DST_PORT],
        P_TCP => vec![TCP_FLAGS],
        P_ICMP => vec![ICMP_TYPE, ICMP_CODE],
        P_VLAN => vec![VLAN, L2_PRIORITY, VLAN_TPID],
        P_MPLS => vec![MPLS_TC],
        P_INNER_VLAN => vec![INNER_VLAN, INNER_L2_PRIORITY, INNER_VLAN_TPID],
        _ => Vec::new(),
    }
}

/// The bits of a header field.
pub fn field_bits(f: HeaderField) -> FieldBits {
    match f {
        HeaderField::SrcMac => SRC_MAC,
        HeaderField::DstMac => DST_MAC,
        HeaderField::Vlan => VLAN,
        HeaderField::L2Priority => L2_PRIORITY,
        HeaderField::VlanTpid => VLAN_TPID,
        HeaderField::InnerVlan => INNER_VLAN,
        HeaderField::InnerL2Priority => INNER_L2_PRIORITY,
        HeaderField::InnerVlanTpid => INNER_VLAN_TPID,
        HeaderField::SrcIp => SRC_IP,
        HeaderField::DstIp => DST_IP,
        HeaderField::Protocol => PROTOCOL,
        HeaderField::Dscp => DSCP,
        HeaderField::Ecn => ECN,
        HeaderField::Fragment => FRAGMENT,
        HeaderField::SrcPort => SRC_PORT,
        HeaderField::DstPort => DST_PORT,
        HeaderField::TcpFlags => TCP_FLAGS,
        HeaderField::IcmpType => ICMP_TYPE,
        HeaderField::IcmpCode => ICMP_CODE,
        HeaderField::MplsTrafficClass => MPLS_TC,
    }
}

/// The bits of the flow identity: the address family, the protocol, the
/// addresses and the ports, with their presence bit and unknown bits.
pub fn flow_bits() -> Vec<u32> {
    let mut v = vec![AF];
    for f in [PROTOCOL, SRC_IP, DST_IP, SRC_PORT, DST_PORT] {
        v.extend(f.all_bits());
    }
    v.sort_unstable();
    v.dedup();
    v
}

const REPLY_FIELDS: [(HeaderField, HeaderField); 3] = [
    (HeaderField::SrcIp, HeaderField::DstIp),
    (HeaderField::SrcPort, HeaderField::DstPort),
    (HeaderField::SrcMac, HeaderField::DstMac),
];

pub(crate) fn reply_field(field: HeaderField) -> HeaderField {
    for (a, b) in REPLY_FIELDS {
        if field == a {
            return b;
        }
        if field == b {
            return a;
        }
    }
    field
}

/// The pairs of bits that a reply swaps: the source and destination
/// addresses, ports and MAC addresses, with their unknown bits.
pub fn swap_pairs() -> Vec<(u32, u32)> {
    let mut v = Vec::new();
    for (left, right) in REPLY_FIELDS {
        let (a, b) = (field_bits(left), field_bits(right));
        v.extend(a.value_bits().zip(b.value_bits()));
        if let (Some(x), Some(y)) = (a.unknown, b.unknown) {
            v.push((x, y));
        }
    }
    v
}

/// The bits that a reply can leave unconstrained per forward request: TCP
/// flags, ICMP type and code, DSCP and ECN (with their unknown bits).
pub fn reply_varied_bits() -> Vec<u32> {
    let mut v = Vec::new();
    for f in [TCP_FLAGS, ICMP_TYPE, ICMP_CODE, DSCP, ECN] {
        v.extend(f.value_bits());
        v.extend(f.unknown);
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// The value of a bit in a header: fixed, or free with the same value in
/// the original request and the current header.
pub(crate) type BitValue = Option<bool>;

/// The address families of the known addresses of a header and of the
/// addresses of its GRE, VXLAN, WireGuard or VCMP encapsulation, each
/// `true` for IPv6.
fn families(h: &Header) -> Vec<bool> {
    let mut v: Vec<bool> = [h.src_ip, h.dst_ip]
        .into_iter()
        .filter_map(FieldValue::known)
        .map(|a| a.is_ipv6())
        .collect();
    if let Some(
        Encap::Gre { src, dst }
        | Encap::Vxlan { src, dst, .. }
        | Encap::Wireguard { src, dst }
        | Encap::Vcmp { src, dst, .. },
    ) = h.encap.first()
    {
        v.push(src.is_ipv6());
        v.push(dst.is_ipv6());
    }
    v
}

/// Reject states that have no distinct bit representation. In particular
/// both ports share one presence bit, as do the ICMP type and code.
pub(crate) fn validate(h: &Header) -> Result<(), rsim_dd::DdError> {
    use FieldValue::{Absent, Known, Unknown};
    let invalid = |why: &str| rsim_dd::DdError::InvariantBroken(why.into());
    if matches!(h.protocol, Unknown | Absent)
        || matches!(h.fragment, Unknown | Absent)
        || matches!(h.tcp_flags, Unknown)
        || matches!(h.icmp_type, Unknown)
        || matches!(h.icmp_code, Unknown)
        || matches!(h.vlan_tpid, Unknown)
        || matches!(h.inner_vlan_tpid, Unknown)
    {
        return Err(invalid(
            "header field has no encoding for this knowledge state",
        ));
    }
    let ports = h.src_port.is_present();
    let tcp = h.tcp_flags.is_present();
    let icmp = h.icmp_type.is_present();
    if ports != h.dst_port.is_present()
        || icmp != h.icmp_code.is_present()
        || (tcp && !ports)
        || (ports && icmp)
    {
        return Err(invalid("inconsistent transport header presence"));
    }
    let later = h.fragment == Known(Fragment::Later);
    if later && (ports || icmp) {
        return Err(invalid("later fragment has transport fields"));
    }
    if let Known(proto) = h.protocol
        && !later
        && (!h.fragment.is_unstated() || ports || icmp)
        && (ports != matches!(proto, PROTO_TCP | PROTO_UDP)
            || tcp != (proto == PROTO_TCP)
            || icmp != matches!(proto, PROTO_ICMP | PROTO_ICMPV6))
    {
        return Err(invalid("transport fields disagree with IP protocol"));
    }
    match h.encap.first() {
        Some(Encap::Vxlan { vni, .. } | Encap::Vcmp { segment: vni, .. }) if *vni > VNI_MAX => {
            return Err(invalid("tunnel identifier exceeds 24 bits"));
        }
        Some(Encap::Mpls {
            label,
            traffic_class,
        }) if !fits(ENCAP_LABEL, u128::from(*label)) || *traffic_class != h.mpls_tc => {
            return Err(invalid("invalid MPLS label or inconsistent traffic class"));
        }
        _ => {}
    }
    if let Some(inner) = &h.inner {
        validate(inner)?;
    }
    Ok(())
}

/// The bits of one header as a set with one request. A field that the
/// header does not state has free value bits. A known value that does not
/// fit the bits of its field is unknown. A header whose addresses have 2
/// address families has no bits.
pub(crate) fn encode(h: &Header) -> Option<Vec<BitValue>> {
    let mut bits: Vec<BitValue> = vec![Some(false); BITS as usize];
    // With no known address, the addresses of a GRE, VXLAN, WireGuard or
    // VCMP encapsulation give the address family.
    let fams = families(h);
    if fams.iter().any(|&f| f != fams[0]) {
        return None;
    }
    let v6 = fams.first().copied().unwrap_or(h.ipv6);
    bits[AF as usize] = Some(v6);
    put(&mut bits, PROTOCOL, h.protocol.map(u128::from));
    put(&mut bits, DST_IP, h.dst_ip.map(addr_value));
    put(&mut bits, SRC_IP, h.src_ip.map(addr_value));
    if !v6 {
        for f in [DST_IP, SRC_IP] {
            for b in v4_padding(f) {
                bits[b as usize] = Some(false);
            }
        }
    }
    bits[P_PORTS as usize] = Some(h.src_port.is_present());
    bits[P_ICMP as usize] = Some(h.icmp_type.is_present());
    bits[P_TCP as usize] = Some(h.tcp_flags.is_present());
    bits[P_MPLS as usize] = Some(h.mpls_tc.is_present());
    put(&mut bits, DST_PORT, h.dst_port.map(u128::from));
    put(&mut bits, SRC_PORT, h.src_port.map(u128::from));
    put(&mut bits, TCP_FLAGS, h.tcp_flags.map(u128::from));
    put(&mut bits, ICMP_TYPE, h.icmp_type.map(u128::from));
    put(&mut bits, ICMP_CODE, h.icmp_code.map(u128::from));
    put(&mut bits, DSCP, h.dscp.map(u128::from));
    put(&mut bits, ECN, h.ecn.map(u128::from));
    put(&mut bits, FRAGMENT, h.fragment.map(fragment_code));
    let (outer, inner) = h.tag_presence();
    // A TPID that the header does not state is 0x8100. With an outer tag
    // that the header does not state, the set gives the TPID of a present
    // tag.
    let tpid = |v: FieldValue<u16>, present: Option<bool>| match (v, present) {
        (FieldValue::Unstated, Some(true)) => FieldValue::Known(u128::from(TPID_8021Q)),
        _ => v.map(u128::from),
    };
    let outer_values = [
        h.vlan.map(u128::from),
        h.l2_priority.map(u128::from),
        tpid(h.vlan_tpid, outer),
    ];
    let inner_values = [
        h.inner_vlan.map(u128::from),
        h.inner_l2_priority.map(u128::from),
        tpid(h.inner_vlan_tpid, inner),
    ];
    for (tag, values, present) in [
        (OUTER_TAG, outer_values, outer),
        (INNER_TAG, inner_values, inner),
    ] {
        for (f, v) in tag.into_iter().zip(values) {
            put(
                &mut bits,
                f,
                if present == Some(false) {
                    FieldValue::Absent
                } else {
                    v
                },
            );
        }
        if let Some(p) = tag[0].presence {
            bits[p as usize] = present;
        }
    }
    put(&mut bits, DST_MAC, h.dst_mac.map(mac_bits));
    put(&mut bits, SRC_MAC, h.src_mac.map(mac_bits));
    put(&mut bits, MPLS_TC, h.mpls_tc.map(u128::from));
    if let Some(e) = h.encap.first() {
        let (kind, src, dst, vni, label) = match e {
            Encap::Gre { src, dst } => (ENCAP_GRE, ip_bits(*src), ip_bits(*dst), 0, 0),
            Encap::Vxlan { src, dst, vni } => (
                ENCAP_VXLAN,
                ip_bits(*src),
                ip_bits(*dst),
                u128::from(*vni),
                0,
            ),
            Encap::Mpls { label, .. } => (ENCAP_MPLS, 0, 0, 0, u128::from(*label)),
            Encap::Wireguard { src, dst } => (ENCAP_WIREGUARD, ip_bits(*src), ip_bits(*dst), 0, 0),
            Encap::Vcmp { src, dst, segment } => (
                ENCAP_VCMP,
                ip_bits(*src),
                ip_bits(*dst),
                u128::from(*segment),
                0,
            ),
        };
        for (f, v) in [
            (ENCAP_KIND, kind),
            (ENCAP_SRC, src),
            (ENCAP_DST, dst),
            (ENCAP_VNI, vni),
            (ENCAP_LABEL, label),
        ] {
            put(&mut bits, f, FieldValue::Known(v));
        }
    }
    Some(bits)
}

/// True if `x` fits the value bits of `f`.
pub(crate) fn fits(f: FieldBits, x: u128) -> bool {
    f.width >= 128 || x >> f.width == 0
}

pub(crate) fn normalize<T: Copy + Into<u128>>(f: FieldBits, v: FieldValue<T>) -> FieldValue<T> {
    match v {
        FieldValue::Known(x) if !fits(f, x.into()) => FieldValue::Unknown,
        other => other,
    }
}

fn put(bits: &mut [BitValue], f: FieldBits, v: FieldValue<u128>) {
    let set_value = |bits: &mut [BitValue], x: Option<u128>| {
        for (i, b) in f.value_bits().enumerate() {
            let shift = f.width - 1 - i as u32;
            bits[b as usize] = x.map(|x| x >> shift & 1 == 1);
        }
    };
    let (unknown, value) = match normalize(f, v) {
        FieldValue::Known(x) => (false, Some(x)),
        FieldValue::Unstated => (false, None),
        FieldValue::Unknown => (true, Some(0)),
        FieldValue::Absent => (false, Some(0)),
    };
    set_value(bits, value);
    if let Some(u) = f.unknown {
        bits[u as usize] = Some(unknown);
    }
}

/// The number of value bits of an IPv4 address in [`SRC_IP`] and
/// [`DST_IP`].
pub const V4_BITS: u32 = 32;

/// The value bits of an address field below the 32 bits of an IPv4
/// address. They are 0 for an IPv4 address.
pub fn v4_padding(f: FieldBits) -> impl Iterator<Item = u32> {
    (V4_BITS..f.width).map(move |i| f.bit(i))
}

/// The value of an address in the value bits of [`SRC_IP`] and [`DST_IP`]:
/// an IPv4 address uses the high 32 bits, and the low 96 bits are 0.
pub fn addr_value(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => u128::from(u32::from(a)) << 96,
        IpAddr::V6(a) => u128::from(a),
    }
}

/// The address of a value of the value bits of [`SRC_IP`] and [`DST_IP`].
pub fn value_addr(v6: bool, x: u128) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(x))
    } else {
        IpAddr::V4(Ipv4Addr::from((x >> 96) as u32))
    }
}

/// The 128 bits of an address as a number. An IPv4 address uses the low 32
/// bits. The encapsulation addresses [`ENCAP_SRC`] and [`ENCAP_DST`] hold
/// this form.
pub fn ip_bits(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
    }
}

/// The address of 128 value bits.
pub fn bits_ip(v6: bool, x: u128) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(x))
    } else {
        IpAddr::V4(Ipv4Addr::from(x as u32))
    }
}

pub fn mac_bits(m: Mac) -> u128 {
    m.0.iter().fold(0u128, |acc, b| acc << 8 | u128::from(*b))
}

pub fn bits_mac(x: u128) -> Mac {
    let mut b = [0u8; 6];
    for (i, v) in b.iter_mut().enumerate() {
        *v = (x >> (8 * (5 - i)) & 0xff) as u8;
    }
    Mac(b)
}

pub fn fragment_code(f: Fragment) -> u128 {
    match f {
        Fragment::Unfragmented => FRAGMENT_UNFRAGMENTED,
        Fragment::First => FRAGMENT_FIRST,
        Fragment::Later => FRAGMENT_LATER,
    }
}

pub fn code_fragment(x: u128) -> Option<Fragment> {
    match x {
        FRAGMENT_UNFRAGMENTED => Some(Fragment::Unfragmented),
        FRAGMENT_FIRST => Some(Fragment::First),
        FRAGMENT_LATER => Some(Fragment::Later),
        _ => None,
    }
}

/// The value of the value bits of `f`, from a function that gives each bit.
pub fn value_of(f: FieldBits, bit: &dyn Fn(u32) -> bool) -> u128 {
    f.value_bits()
        .fold(0u128, |acc, b| acc << 1 | u128::from(bit(b)))
}

/// The state of a field from its presence bit, its unknown bit and its
/// value bits.
fn state(f: FieldBits, bit: &dyn Fn(u32) -> bool) -> FieldValue<u128> {
    if let Some(p) = f.presence
        && !bit(p)
    {
        return FieldValue::Absent;
    }
    if let Some(u) = f.unknown
        && bit(u)
    {
        return FieldValue::Unknown;
    }
    FieldValue::Known(value_of(f, bit))
}

/// The bits of the header below the encapsulation fields. They move to the
/// inner level when a packet is encapsulated.
pub fn header_bits() -> std::ops::Range<u32> {
    0..ENCAP_KIND.start
}

/// The header of one assignment of the bits. `inner` gives the bits of the
/// inner level, which hold the inner header of an encapsulated packet.
pub(crate) fn decode_with(bit: &dyn Fn(u32) -> bool, inner: &dyn Fn(u32) -> bool) -> Header {
    let mut h = decode(bit);
    if !h.encap.is_empty() {
        h.inner = Some(Box::new(decode(inner)));
    }
    h
}

/// The header of one assignment of the bits.
pub(crate) fn decode(bit: &dyn Fn(u32) -> bool) -> Header {
    let v6 = bit(AF);
    let n8 = |f| state(f, bit).map(|x| x as u8);
    let n16 = |f| state(f, bit).map(|x| x as u16);
    let kind = value_of(ENCAP_KIND, bit);
    let encap = match kind {
        ENCAP_GRE => vec![Encap::Gre {
            src: bits_ip(v6, value_of(ENCAP_SRC, bit)),
            dst: bits_ip(v6, value_of(ENCAP_DST, bit)),
        }],
        ENCAP_VXLAN => vec![Encap::Vxlan {
            src: bits_ip(v6, value_of(ENCAP_SRC, bit)),
            dst: bits_ip(v6, value_of(ENCAP_DST, bit)),
            vni: value_of(ENCAP_VNI, bit) as u32,
        }],
        ENCAP_WIREGUARD => vec![Encap::Wireguard {
            src: bits_ip(v6, value_of(ENCAP_SRC, bit)),
            dst: bits_ip(v6, value_of(ENCAP_DST, bit)),
        }],
        ENCAP_VCMP => vec![Encap::Vcmp {
            src: bits_ip(v6, value_of(ENCAP_SRC, bit)),
            dst: bits_ip(v6, value_of(ENCAP_DST, bit)),
            segment: value_of(ENCAP_VNI, bit) as u32,
        }],
        ENCAP_MPLS => vec![Encap::Mpls {
            label: value_of(ENCAP_LABEL, bit) as u32,
            traffic_class: n8(MPLS_TC),
        }],
        _ => Vec::new(),
    };
    Header {
        ipv6: v6,
        src_mac: state(SRC_MAC, bit).map(bits_mac),
        dst_mac: state(DST_MAC, bit).map(bits_mac),
        vlan: n16(VLAN),
        l2_priority: n8(L2_PRIORITY),
        vlan_tpid: n16(VLAN_TPID),
        inner_vlan: n16(INNER_VLAN),
        inner_l2_priority: n8(INNER_L2_PRIORITY),
        inner_vlan_tpid: n16(INNER_VLAN_TPID),
        src_ip: state(SRC_IP, bit).map(|x| value_addr(v6, x)),
        dst_ip: state(DST_IP, bit).map(|x| value_addr(v6, x)),
        protocol: n8(PROTOCOL),
        dscp: n8(DSCP),
        ecn: n8(ECN),
        fragment: match state(FRAGMENT, bit) {
            FieldValue::Known(x) => match code_fragment(x) {
                Some(f) => FieldValue::Known(f),
                None => FieldValue::Unknown,
            },
            _ => FieldValue::Unknown,
        },
        src_port: n16(SRC_PORT),
        dst_port: n16(DST_PORT),
        tcp_flags: n8(TCP_FLAGS),
        icmp_type: n8(ICMP_TYPE),
        icmp_code: n8(ICMP_CODE),
        mpls_tc: n8(MPLS_TC),
        encap,
        inner: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_has_814_bits_each_used_once() {
        let fields = [
            PROTOCOL,
            DST_IP,
            SRC_IP,
            DST_PORT,
            SRC_PORT,
            TCP_FLAGS,
            ICMP_TYPE,
            ICMP_CODE,
            DSCP,
            ECN,
            FRAGMENT,
            VLAN,
            INNER_VLAN,
            L2_PRIORITY,
            INNER_L2_PRIORITY,
            VLAN_TPID,
            INNER_VLAN_TPID,
            DST_MAC,
            SRC_MAC,
            MPLS_TC,
            ENCAP_KIND,
            ENCAP_SRC,
            ENCAP_DST,
            ENCAP_VNI,
            ENCAP_LABEL,
        ];
        let mut used: Vec<u32> = (0..=U_INNER_L2_PRIORITY).collect();
        for f in fields {
            used.extend(f.value_bits());
        }
        used.sort_unstable();
        assert_eq!(used, (0..BITS).collect::<Vec<_>>());
        // Paired fields alternate bit by bit.
        for (f, g) in OUTER_TAG.iter().copied().zip(INNER_TAG).chain([
            (DST_IP, SRC_IP),
            (DST_PORT, SRC_PORT),
            (DST_MAC, SRC_MAC),
        ]) {
            for (a, b) in f.value_bits().zip(g.value_bits()) {
                assert_eq!(a + 1, b);
            }
        }
        let flow = flow_bits();
        assert!(reply_varied_bits().iter().all(|b| !flow.contains(b)));
    }

    #[test]
    fn an_ipv4_address_takes_the_first_32_value_bits_and_0_padding_below() {
        let h = Header::request(
            "192.0.2.1".parse().unwrap(),
            "198.51.100.7".parse().unwrap(),
            crate::header::PROTO_TCP,
        );
        let bits = encode(&h).expect("1 address family");
        for (f, a) in [(SRC_IP, 0xc000_0201u32), (DST_IP, 0xc633_6407u32)] {
            for i in 0..V4_BITS {
                assert_eq!(bits[f.bit(i) as usize], Some(a >> (31 - i) & 1 == 1));
            }
            assert!(v4_padding(f).all(|b| bits[b as usize] == Some(false)));
            assert_eq!(v4_padding(f).count(), 96);
            assert!(v4_padding(f).all(|b| b > f.bit(V4_BITS - 1)));
        }
        assert_eq!(
            value_addr(false, addr_value("198.51.100.7".parse().unwrap())),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn a_known_header_decodes_to_itself() {
        let h = Header::request(
            "10.0.0.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            crate::header::PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(22)
        .with_tcp_flags(0x02)
        .with_dscp(46)
        .with_ecn(1);
        let mut h = h.untagged();
        h.src_mac = FieldValue::Known(Mac([1, 2, 3, 4, 5, 6]));
        h.dst_mac = FieldValue::Known(Mac([0xa, 0xb, 0xc, 0xd, 0xe, 0xf]));
        let bits = encode(&h).expect("1 address family");
        assert!(bits.iter().all(Option::is_some));
        let read = |start: usize, stride: usize, width: usize| {
            (0..width).fold(0u64, |acc, i| {
                (acc << 1) | u64::from(bits[start + i * stride].unwrap())
            })
        };
        assert_eq!(read(0, 1, 5), 0b11000);
        assert_eq!(read(16, 1, 1), 0);
        assert_eq!(read(20, 1, 8), 6);
        assert_eq!(read(28, 2, 32), 0x02020202);
        assert_eq!(read(29, 2, 32), 0x0a000001);
        assert_eq!(read(284, 2, 16), 22);
        assert_eq!(read(285, 2, 16), 40000);
        assert_eq!(read(316, 1, 8), 2);
        assert_eq!(read(412, 2, 48), 0x0a0b0c0d0e0f);
        assert_eq!(read(413, 2, 48), 0x010203040506);
        let back = decode(&|b| bits[b as usize] == Some(true));
        assert_eq!(back, h);
    }
}
