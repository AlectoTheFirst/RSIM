//! The MTU condition of a step and the MTU of a path.

use std::collections::BTreeSet;

use crate::id::FunctionId;

/// The bytes of one VLAN tag: the TPID of 2 bytes and the TCI of 2 bytes
/// of the tag format of IEEE 802.1Q.
pub const VLAN_TAG_BYTES: u64 = 4;

/// The MTU effect of one step on the packets of its branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MtuCondition {
    /// The packets leave on a link of an interface with this layer 3 MTU
    /// in bytes. `None` if the MTU of the interface is not collected.
    Link(Option<u64>),
    /// An encapsulation adds these bytes to each packet until the
    /// decapsulation. `None` if the vendor profile has no value.
    Encapsulation(Option<u64>),
    /// A decapsulation removes the bytes of the encapsulation.
    Decapsulation,
    /// A push of one VLAN tag adds [`VLAN_TAG_BYTES`].
    TagPush,
    /// A pop of one VLAN tag removes [`VLAN_TAG_BYTES`].
    TagPop,
    /// A pop of one VLAN tag, then a link of an interface with this layer 3
    /// MTU in bytes. `None` if the MTU of the interface is not collected.
    TagPopLink(Option<u64>),
}

/// A value of a path that has no data.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MtuGap {
    /// The MTU of the interface of a link step is not collected.
    Link(FunctionId),
    /// The bytes of an encapsulation are not known.
    Overhead(FunctionId),
}

/// The smallest MTU of a set of links. With a gap in the set, `bytes` is
/// an upper bound.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MtuBound {
    /// `None` if no link of the set has a value.
    pub bytes: Option<u64>,
    pub upper_bound: bool,
}

impl MtuBound {
    /// Whether a packet of this many bytes fits without fragmentation.
    /// A known upper bound can rule a packet out but cannot prove it fits.
    pub fn fits(&self, bytes: u64) -> Option<bool> {
        match self.bytes {
            Some(limit) if bytes > limit => Some(false),
            Some(_) if !self.upper_bound => Some(true),
            _ => None,
        }
    }

    fn take(&mut self, bytes: Option<u64>, exact: bool) {
        if let Some(b) = bytes {
            self.bytes = Some(self.bytes.map_or(b, |m| m.min(b)));
        }
        self.upper_bound |= !exact || bytes.is_none();
    }

    fn join(a: Option<&MtuBound>, b: Option<&MtuBound>) -> Option<MtuBound> {
        match (a, b) {
            (Some(x), Some(y)) => {
                let mut m = x.clone();
                m.take(y.bytes, !y.upper_bound);
                Some(m)
            }
            (Some(x), None) | (None, Some(x)) => Some(x.clone()),
            (None, None) => None,
        }
    }
}

/// The MTU of one path for the original packets: at each link, the MTU of
/// the interface less the bytes of the encapsulation and of the pushed VLAN
/// tags around the packet at that link.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathMtu {
    /// The links where the packet has no encapsulation and no pushed tag.
    /// `None` if the path has no such link.
    pub outside_tunnel: Option<MtuBound>,
    /// The links where the packet has an encapsulation or a pushed tag.
    /// `None` if the path has no such link.
    pub inside_tunnel: Option<MtuBound>,
    pub missing: BTreeSet<MtuGap>,
}

impl PathMtu {
    /// The MTU of the steps of a path, in path order. `None` if no step is
    /// a link and no step has a gap.
    pub fn of<'a>(
        steps: impl IntoIterator<Item = (&'a FunctionId, Option<&'a MtuCondition>)>,
    ) -> Option<PathMtu> {
        let mut out = PathMtu::default();
        // The encapsulation around the packet: its function and its bytes.
        let mut tunnel: Option<(&FunctionId, Option<u64>)> = None;
        let mut tags: u64 = 0;
        let mut links = false;
        for (f, c) in steps {
            if let Some(MtuCondition::TagPopLink(_)) = c {
                tags = tags.saturating_sub(1);
            }
            match c {
                None => {}
                Some(MtuCondition::Link(mtu) | MtuCondition::TagPopLink(mtu)) => {
                    links = true;
                    let tag_bytes = tags.saturating_mul(VLAN_TAG_BYTES);
                    let (overhead, known) = match tunnel {
                        None => (tag_bytes, true),
                        Some((_, Some(b))) => (b.saturating_add(tag_bytes), true),
                        Some((_, None)) => (tag_bytes, false),
                    };
                    if mtu.is_none() {
                        out.missing.insert(MtuGap::Link(f.clone()));
                    }
                    let set = if tunnel.is_some() || tags > 0 {
                        out.inside_tunnel.get_or_insert_with(MtuBound::default)
                    } else {
                        out.outside_tunnel.get_or_insert_with(MtuBound::default)
                    };
                    set.take(mtu.map(|m| m.saturating_sub(overhead)), known);
                }
                Some(MtuCondition::Encapsulation(bytes)) => {
                    if bytes.is_none() {
                        out.missing.insert(MtuGap::Overhead(f.clone()));
                    }
                    tunnel = Some((f, *bytes));
                }
                Some(MtuCondition::Decapsulation) => tunnel = None,
                Some(MtuCondition::TagPush) => tags = tags.saturating_add(1),
                Some(MtuCondition::TagPop) => tags = tags.saturating_sub(1),
            }
        }
        (links || !out.missing.is_empty()).then_some(out)
    }

    /// The smallest MTU over all links of the path. With a gap, it is an
    /// upper bound.
    pub fn all(&self) -> MtuBound {
        let mut m = MtuBound::join(self.outside_tunnel.as_ref(), self.inside_tunnel.as_ref())
            .unwrap_or_default();
        m.upper_bound |= !self.missing.is_empty();
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str) -> FunctionId {
        FunctionId::new(s)
    }

    fn path(steps: &[(&str, MtuCondition)]) -> Option<PathMtu> {
        let ids: Vec<(FunctionId, MtuCondition)> = steps.iter().map(|(f, c)| (id(f), *c)).collect();
        PathMtu::of(ids.iter().map(|(f, c)| (f, Some(c))))
    }

    fn exact(bytes: u64) -> Option<MtuBound> {
        Some(MtuBound {
            bytes: Some(bytes),
            upper_bound: false,
        })
    }

    #[test]
    fn a_tag_and_the_largest_tunnel_overhead_leave_no_room() {
        let mtu = path(&[
            ("push", MtuCondition::TagPush),
            ("encap", MtuCondition::Encapsulation(Some(u64::MAX))),
            ("link", MtuCondition::Link(Some(u64::MAX))),
        ])
        .unwrap();
        assert_eq!(mtu.inside_tunnel, exact(0));
    }

    #[test]
    fn a_path_with_no_link_has_no_mtu() {
        assert_eq!(
            path(&[("a/encap", MtuCondition::Encapsulation(Some(50)))]),
            None
        );
    }

    #[test]
    fn the_overhead_of_an_encapsulation_applies_until_the_decapsulation() {
        crate::cases::check!(
            the_overhead_of_an_encapsulation_applies_until_the_decapsulation_case,
            a_vxlan_tunnel_over_a_1500_byte_underlay_is_the_smallest_link,
        );
    }

    fn the_overhead_of_an_encapsulation_applies_until_the_decapsulation_case() {
        let p = path(&[
            ("a/egress-access", MtuCondition::Link(Some(1500))),
            ("a/encap", MtuCondition::Encapsulation(Some(50))),
            ("a/egress-underlay", MtuCondition::Link(Some(9216))),
            ("b/decap", MtuCondition::Decapsulation),
            ("b/egress-access", MtuCondition::Link(Some(1500))),
        ])
        .unwrap();
        assert_eq!(p.outside_tunnel, exact(1500));
        assert_eq!(p.inside_tunnel, exact(9166));
        assert_eq!(p.all(), exact(1500).unwrap());
        assert!(p.missing.is_empty());
    }

    fn a_vxlan_tunnel_over_a_1500_byte_underlay_is_the_smallest_link() {
        let p = path(&[
            ("a/encap", MtuCondition::Encapsulation(Some(50))),
            ("a/egress-underlay", MtuCondition::Link(Some(1500))),
            ("b/decap", MtuCondition::Decapsulation),
            ("b/egress-access", MtuCondition::Link(Some(1500))),
        ])
        .unwrap();
        assert_eq!(p.all(), exact(1450).unwrap());
    }

    #[test]
    fn a_link_with_no_mtu_makes_the_value_an_upper_bound() {
        let p = path(&[
            ("a/egress", MtuCondition::Link(Some(1500))),
            ("b/egress", MtuCondition::Link(None)),
        ])
        .unwrap();
        assert_eq!(
            p.all(),
            MtuBound {
                bytes: Some(1500),
                upper_bound: true
            }
        );
        assert_eq!(p.all().fits(1500), None);
        assert_eq!(p.all().fits(1501), Some(false));
        assert_eq!(MtuBound::default().fits(1), None);
        assert_eq!(
            p.missing,
            [MtuGap::Link(id("b/egress"))].into_iter().collect()
        );
    }

    #[test]
    fn an_encapsulation_with_no_overhead_makes_the_value_an_upper_bound() {
        crate::cases::check!(
            an_encapsulation_with_no_overhead_makes_the_value_an_upper_bound_case,
            an_encapsulation_with_no_overhead_and_no_link_inside_is_a_gap,
        );
    }

    fn an_encapsulation_with_no_overhead_makes_the_value_an_upper_bound_case() {
        let p = path(&[
            ("a/encap", MtuCondition::Encapsulation(None)),
            ("a/egress", MtuCondition::Link(Some(1500))),
        ])
        .unwrap();
        assert_eq!(
            p.inside_tunnel,
            Some(MtuBound {
                bytes: Some(1500),
                upper_bound: true
            })
        );
        assert_eq!(
            p.missing,
            [MtuGap::Overhead(id("a/encap"))].into_iter().collect()
        );
    }

    fn an_encapsulation_with_no_overhead_and_no_link_inside_is_a_gap() {
        let p = path(&[
            ("a/egress", MtuCondition::Link(Some(1500))),
            ("a/encap", MtuCondition::Encapsulation(None)),
        ])
        .unwrap();
        assert_eq!(p.outside_tunnel, exact(1500));
        assert_eq!(
            p.all(),
            MtuBound {
                bytes: Some(1500),
                upper_bound: true
            }
        );
        assert_eq!(
            p.missing,
            [MtuGap::Overhead(id("a/encap"))].into_iter().collect()
        );
    }

    #[test]
    fn each_pushed_tag_takes_4_bytes_until_its_pop() {
        crate::cases::check!(
            each_pushed_tag_takes_4_bytes_until_its_pop_case,
            a_link_after_the_pop_of_a_tag_has_no_bytes_of_that_tag,
        );
    }

    fn each_pushed_tag_takes_4_bytes_until_its_pop_case() {
        let p = path(&[
            ("a/push", MtuCondition::TagPush),
            ("a/egress", MtuCondition::Link(Some(1500))),
            ("b/pop", MtuCondition::TagPop),
            ("b/egress", MtuCondition::Link(Some(1500))),
        ])
        .unwrap();
        assert_eq!(p.inside_tunnel, exact(1496));
        assert_eq!(p.outside_tunnel, exact(1500));
    }

    fn a_link_after_the_pop_of_a_tag_has_no_bytes_of_that_tag() {
        let p = path(&[
            ("a/push", MtuCondition::TagPush),
            ("a/egress", MtuCondition::Link(Some(1500))),
            ("b/egress", MtuCondition::TagPopLink(Some(1500))),
        ])
        .unwrap();
        assert_eq!(p.inside_tunnel, exact(1496));
        assert_eq!(p.outside_tunnel, exact(1500));
    }
}
