//! Inputs of the final lowering after topology joins and protocol calculation.
use super::*;
use crate::{bgp_build::VrfBgp, links::External, ospf::DeviceOspf};

/// Inputs external to the device's parsed config, observed routes and
/// joins. The retained route and egress functions own the source spans.
#[derive(PartialEq, Eq)]
pub(super) enum GatewayInput {
    Unused,
    /// The complete set of reads could not be established.
    Routed,
    Tracked(Box<GatewayReads>),
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct GatewayReads {
    addresses: BTreeMap<IpAddr, Address>,
    ports: BTreeMap<String, Port>,
}

#[derive(PartialEq, Eq)]
pub(super) struct Address {
    pub member: bool,
    pub cause: Option<rsim_functions::GatewayGap>,
}

#[derive(PartialEq, Eq)]
struct Port {
    internal: Option<&'static str>,
    has_peer: bool,
    bridged: bool,
}

impl Port {
    fn read(
        name: &str,
        internal: Option<&BTreeMap<String, &'static str>>,
        ext: Option<&External>,
    ) -> Self {
        Self {
            internal: internal.and_then(|m| m.get(name)).copied(),
            has_peer: ext.is_some_and(|e| e.peers.get(name).is_some_and(|v| !v.is_empty())),
            bridged: ext.is_some_and(|e| e.bridge_links.contains(name)),
        }
    }

    fn cause(&self) -> Option<&'static str> {
        self.internal.or_else(|| {
            (self.has_peer || self.bridged)
                .then_some("internal neighbour observed, link unresolved")
        })
    }
}

impl GatewayReads {
    pub(super) fn address(
        &mut self,
        ip: IpAddr,
        addresses: &BTreeSet<IpAddr>,
        causes: &BTreeMap<IpAddr, rsim_functions::GatewayGap>,
    ) -> &Address {
        self.addresses.entry(ip).or_insert_with(|| Address {
            member: addresses.contains(&ip),
            cause: causes.get(&ip).cloned(),
        })
    }

    pub(super) fn internal(
        &mut self,
        interface: &str,
        peers: Option<&BTreeMap<String, &'static str>>,
        ext: Option<&External>,
    ) -> Option<&'static str> {
        let mut read = |name: &str| {
            self.ports
                .entry(name.to_string())
                .or_insert_with(|| Port::read(name, peers, ext))
                .cause()
        };
        let direct = read(interface);
        let parent = interface.split_once('.').and_then(|(name, _)| read(name));
        direct.or(parent)
    }

    fn matches(
        &self,
        addresses: &BTreeSet<IpAddr>,
        causes: &BTreeMap<IpAddr, rsim_functions::GatewayGap>,
        peers: Option<&BTreeMap<String, &'static str>>,
        ext: Option<&External>,
    ) -> bool {
        self.addresses.iter().all(|(ip, old)| {
            old.member == addresses.contains(ip) && old.cause.as_ref() == causes.get(ip)
        }) && self
            .ports
            .iter()
            .all(|(p, old)| old == &Port::read(p, peers, ext))
    }

    pub(super) fn finish(self, routed: bool, complete: bool) -> GatewayInput {
        #[cfg(feature = "routing-metrics")]
        crate::routing_metrics::record(|work| {
            work.gateway_checks += 1;
            work.gateway_addresses += self.addresses.len();
            work.gateway_ports += self.ports.len();
            if !self.addresses.is_empty() || !self.ports.is_empty() {
                work.gateway_record_bytes += size_of::<Self>()
                    + self.addresses.len() * size_of::<(IpAddr, Address)>()
                    + self.ports.len() * size_of::<(String, Port)>()
                    + self.ports.keys().map(String::capacity).sum::<usize>()
                    + self
                        .addresses
                        .values()
                        .filter_map(|a| a.cause.as_ref())
                        .map(|gap| {
                            gap.detail.capacity() + gap.spans.capacity() * size_of::<SourceSpan>()
                        })
                        .sum::<usize>();
            }
        });
        if routed && !complete {
            GatewayInput::Routed
        } else if self.addresses.is_empty() && self.ports.is_empty() {
            GatewayInput::Unused
        } else {
            GatewayInput::Tracked(Box::new(self))
        }
    }
}

/// Only NX-OS and IOS XE read spanning tree changes here. NX-OS and
/// VyOS receive OSPF through the collected state, IOS through the join.
pub(super) enum Inputs<'a> {
    Vyos {
        cfg: &'a vyos::Config,
        col: &'a Collected,
        pass: &'a Pass,
        bgp: &'a BTreeMap<String, VrfBgp>,
        links: &'a vyos::Layer2Links,
        added: &'a [crate::links::AddedNeighbour],
    },
    Nxos(&'a External, Option<&'a DeviceOspf>),
    Iosxr(&'a External),
    Iosxe(&'a External),
}

pub(super) fn tunnels(cfg: &vyos::Config) -> impl Iterator<Item = &vyos::config::Interface> {
    cfg.interfaces
        .iter()
        .filter(|i| i.kind == vyos::config::Kind::Wireguard)
}

impl Inputs<'_> {
    fn matches(self, held: &Lowering) -> bool {
        let stp = matches!(self, Self::Nxos(..) | Self::Iosxe(_));
        let (pass, bgp, ospf) = match self {
            Self::Vyos { pass, bgp, col, .. } => (pass, bgp, col.ospf.as_ref()),
            Self::Nxos(ext, ospf) => (&ext.pass, &ext.bgp, ospf),
            Self::Iosxr(ext) | Self::Iosxe(ext) => (&ext.pass, &ext.bgp, ext.ospf.as_ref()),
        };
        if !held.steady_in(pass, stp) || held.bgp != *bgp || !same_ospf(ospf, held.ospf.as_ref()) {
            return false;
        }
        match self {
            Self::Vyos {
                cfg,
                col,
                links,
                added,
                ..
            } => {
                matches!(&held.joins, Joins::Vyos(v) if v.wireguard.iter().eq(tunnels(cfg))
                    && v.links == *links && v.neighbours == col.neighbours && v.added == added)
            }
            Self::Nxos(ext, _) | Self::Iosxr(ext) | Self::Iosxe(ext) => held.joins.same_joins(ext),
        }
    }
}

type InternalPeers = BTreeMap<String, BTreeMap<String, &'static str>>;

pub(super) struct Stage<'a> {
    pub held: Option<&'a HeldLowerings>,
    pub off: &'a BTreeSet<String>,
    /// Both address ownership and the causes of missing observations must agree.
    pub same_addresses: bool,
    pub previous: Option<&'a InternalPeers>,
    pub peers: &'a InternalPeers,
}

impl Stage<'_> {
    fn same_gateway_evidence(&self, device: &str, required: GatewayInput) -> bool {
        required == GatewayInput::Unused
            || self.same_addresses
                && self
                    .previous
                    .is_some_and(|p| p.get(device) == self.peers.get(device))
    }

    pub(super) fn reuse(
        &self,
        e: &mut Estate,
        device: &str,
        inputs: Inputs<'_>,
        addresses: &BTreeSet<IpAddr>,
        causes: &BTreeMap<IpAddr, rsim_functions::GatewayGap>,
    ) -> bool {
        let Some(held) = self.held.and_then(|m| m.get(device)) else {
            return false;
        };
        if !e.reused.parsed.contains(device) || self.off.contains(device) {
            return false;
        }
        let same = match &held.gateway {
            GatewayInput::Unused => true,
            GatewayInput::Routed => self.same_gateway_evidence(device, GatewayInput::Routed),
            GatewayInput::Tracked(reads) => {
                let ext = match &inputs {
                    Inputs::Vyos { .. } => None,
                    Inputs::Nxos(ext, _) | Inputs::Iosxr(ext) | Inputs::Iosxe(ext) => Some(*ext),
                };
                reads.matches(addresses, causes, self.peers.get(device), ext)
            }
        };
        if !same || !inputs.matches(held) {
            return false;
        }
        #[cfg(feature = "routing-metrics")]
        crate::routing_metrics::record(|work| work.gateway_reused += 1);
        e.reused.lowered.insert(device.to_string());
        held.added.clone().put(e, device);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held() -> Lowering {
        Lowering {
            joins: Joins::External(Box::default()),
            gateway: GatewayInput::Routed,
            bgp: BTreeMap::new(),
            ospf: None,
            steady: Default::default(),
            added: Added::default(),
        }
    }

    #[test]
    fn only_a_routed_handoff_depends_on_addresses_and_the_local_internal_peer() {
        let previous = InternalPeers::default();
        for (same_addresses, device, same) in [
            (true, "far", true),
            (false, "far", false),
            (true, "local", false),
        ] {
            let peers = InternalPeers::from([(
                device.into(),
                BTreeMap::from([("eth0".into(), "unresolved")]),
            )]);
            let stage = Stage {
                held: None,
                off: &BTreeSet::new(),
                previous: Some(&previous),
                same_addresses,
                peers: &peers,
            };
            assert_eq!(
                stage.same_gateway_evidence("local", GatewayInput::Routed),
                same
            );
            assert!(stage.same_gateway_evidence("local", GatewayInput::Unused));
        }
    }

    #[test]
    fn vendor_dependencies_distinguish_ospf_from_joins_and_spanning_tree() {
        let mut held = held();
        let mut ext = External {
            pass: Pass::Scenario(DeviceScenario::default()),
            ..Default::default()
        };
        let mut col = Collected::default();
        let vyos = |c: &Collected, ext: &External, h: &Lowering| {
            Inputs::Vyos {
                cfg: &vyos::Config::default(),
                col: c,
                pass: &ext.pass,
                bgp: &ext.bgp,
                links: &Default::default(),
                added: &ext.added_neighbours,
            }
            .matches(h)
        };
        let mut router = self::held();
        router.joins = Joins::Vyos(Box::new(VyosInputs {
            wireguard: vec![],
            links: Default::default(),
            neighbours: vec![],
            added: vec![],
        }));
        assert!(vyos(&col, &ext, &router));
        assert!(Inputs::Nxos(&ext, None).matches(&held));
        assert!(Inputs::Iosxr(&ext).matches(&held));
        assert!(Inputs::Iosxe(&ext).matches(&held));

        let ospf = DeviceOspf::built(vec![]);
        ext.ospf = Some(ospf.clone());
        assert!(!Inputs::Iosxr(&ext).matches(&held));
        assert!(!Inputs::Iosxe(&ext).matches(&held));
        assert!(Inputs::Nxos(&ext, None).matches(&held));
        assert!(!Inputs::Nxos(&ext, Some(&ospf)).matches(&held));
        col.ospf = Some(ospf.clone());
        assert!(!vyos(&col, &ext, &router));
        held.ospf = Some(ospf.clone());
        router.ospf = Some(ospf.clone());
        assert!(Inputs::Iosxr(&ext).matches(&held));
        assert!(Inputs::Iosxe(&ext).matches(&held));
        assert!(Inputs::Nxos(&ext, Some(&ospf)).matches(&held));
        assert!(vyos(&col, &ext, &router));

        ext.added_ports.insert("p1".into());
        assert!(!Inputs::Iosxr(&ext).matches(&held));
        ext.added_ports.clear();
        ext.bgp.insert("blue".into(), VrfBgp::default());
        assert!(!Inputs::Nxos(&ext, Some(&ospf)).matches(&held));
        assert!(!vyos(&col, &ext, &router));
        ext.bgp.clear();
        let mut scope = StpScope::default();
        scope.change("sw", &Some(BTreeSet::from([30])), true, 1);
        let mut scenarios = BTreeMap::from([("sw".into(), DeviceScenario::default())]);
        scope.resolve(&mut scenarios);
        ext.pass = Pass::Scenario(scenarios.remove("sw").unwrap());
        assert!(vyos(&col, &ext, &router));
        assert!(Inputs::Iosxr(&ext).matches(&held));
        assert!(!Inputs::Iosxe(&ext).matches(&held));
        assert!(!Inputs::Nxos(&ext, Some(&ospf)).matches(&held));
    }
}

#[cfg(test)]
mod gateway_tests {
    use super::*;

    #[test]
    fn address_and_interface_lookups_include_absence_and_parent_ports() {
        let ip = "192.0.2.1".parse().unwrap();
        let other = "203.0.113.1".parse().unwrap();
        let mut addresses = BTreeSet::new();
        let mut causes = BTreeMap::new();
        let mut ext = External::default();
        let mut reads = GatewayReads::default();
        assert!(!reads.address(ip, &addresses, &causes).member);
        assert!(reads.internal("eth0.10", None, Some(&ext)).is_none());
        addresses.insert(other);
        causes.insert(other, "unrelated".to_owned().into());
        ext.bridge_links.insert("eth1".to_owned());
        assert!(reads.matches(&addresses, &causes, None, Some(&ext)));
        addresses.insert(ip);
        assert!(!reads.matches(&addresses, &causes, None, Some(&ext)));
        addresses.remove(&ip);
        causes.insert(ip, "address was not read".to_string().into());
        assert!(!reads.matches(&addresses, &causes, None, Some(&ext)));
        causes.remove(&ip);
        for name in ["eth0", "eth0.10"] {
            let peers = BTreeMap::from([(name.to_owned(), "unresolved")]);
            assert!(!reads.matches(&addresses, &causes, Some(&peers), Some(&ext)));
            ext.bridge_links.insert(name.into());
            assert!(!reads.matches(&addresses, &causes, None, Some(&ext)));
            ext.bridge_links.remove(name);
            assert!(reads.matches(&addresses, &causes, None, Some(&ext)));
        }
        assert!(matches!(reads.finish(true, false), GatewayInput::Routed));
    }
}
