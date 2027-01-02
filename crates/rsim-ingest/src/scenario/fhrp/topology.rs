//! Broadcast domains reached from configured gateway interfaces.

use super::ConfigGroup;
use crate::links::{Joined, Placement, Summary};
use crate::scenario::{DeviceScenario, is_down};
use rsim_core::SourceSpan;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Node {
    Bridge(String, u16),
    Stacked(String, u16, u16),
    Routed(String, String, Option<u16>),
    RoutedStacked(String, String, u16, u16),
}

fn ports(s: &Summary) -> &BTreeMap<String, Option<crate::links::PortVlans>> {
    s.controller.as_ref().map_or(&s.ports, |c| &c.ports)
}

impl Node {
    fn bridge(&self) -> Option<u16> {
        match self {
            Self::Bridge(_, v) | Self::Stacked(_, v, _) => Some(*v),
            _ => None,
        }
    }

    fn receive(
        s: &Summary,
        d: &str,
        p: &str,
        wire: Option<u16>,
        inner: Option<u16>,
    ) -> Result<Option<Self>, String> {
        let Some(membership) = ports(s).get(p) else {
            if !s.routed.contains(p) && !s.l3.contains_key(p) {
                return Err(format!("{d} {p} has no bridge or routed port facts"));
            }
            return Ok(Some(match (wire, inner) {
                (Some(v), Some(c)) => Self::RoutedStacked(d.into(), p.into(), v, c),
                _ => Self::Routed(d.into(), p.into(), wire),
            }));
        };
        let translated = s.translated_ports.get(p);
        let Some(port) = membership.as_ref().or_else(|| translated.map(|t| &t.local)) else {
            return Err(format!("VLAN membership of {d} {p} is not known"));
        };
        if let Some(untagged) = s.tunnel_ports.get(p) {
            return match (port.native, wire, inner) {
                (Some(v), Some(c), None) => Ok(Some(Self::Stacked(d.into(), v, c))),
                (Some(v), None, None) if *untagged => Ok(Some(Self::Bridge(d.into(), v))),
                _ => Err(format!("{d} {p} cannot establish the tunnel tag stack")),
            };
        }
        let selective = s.selective_ports.get(p);
        if let Some(c) = wire
            && let Some(v) = selective.and_then(|m| m.get(&c))
        {
            return if inner.is_none() {
                Ok(Some(Self::Stacked(d.into(), *v, c)))
            } else {
                Err(format!("{d} {p} needs more than two VLAN tags"))
            };
        }
        let vlan = match wire {
            None => port.native,
            Some(tag) => {
                if translated.is_some_and(|t| t.wire.contains_key(&tag)) {
                    return Err(format!(
                        "{d} {p} received translated VLAN {tag} on the wire"
                    ));
                }
                let local = translated
                    .and_then(|t| t.ingress.get(&tag))
                    .copied()
                    .unwrap_or(tag);
                port.tagged.contains(&local).then_some(local)
            }
        };
        let Some(v) = vlan else { return Ok(None) };
        if selective.is_some_and(|m| m.values().any(|&s| s == v)) {
            return Err(format!("{d} {p} has no customer tag for service VLAN {v}"));
        }
        match inner {
            Some(_) if s.unstacked.contains(&v) => Err(format!(
                "{d} VLAN {v} maps to a VNI and cannot carry a second tag"
            )),
            Some(c) => Ok(Some(Self::Stacked(d.into(), v, c))),
            None => Ok(Some(Self::Bridge(d.into(), v))),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Location {
    pub known: Node,
    pub possible: Node,
    pub gap: Option<String>,
    pub uncertain_path: Option<String>,
    pub links: Arc<[SourceSpan]>,
}

type Observed<'a> = dyn Fn(&str, &str, u16, bool) -> Option<bool> + 'a;

pub(crate) struct Network<'a> {
    pub observed: &'a Observed<'a>,
    pub summaries: &'a BTreeMap<String, Summary>,
    pub joined: &'a Joined,
    pub placement: &'a Placement,
    pub changes: &'a BTreeMap<String, DeviceScenario>,
}

/// Only reciprocal broadcast delivery establishes a shared election.
/// A unicast MAC learned over an NVE link is insufficient.
fn tunnel_path(s: &Summary, v: u16, t: &Summary, w: u16) -> Result<bool, String> {
    use crate::links::{Flood, TunnelSummary};
    let (Some(a), Some(b)) = (&s.tunnel, &t.tunnel) else {
        return Ok(false);
    };
    let from = |a: &TunnelSummary, v: u16, b: &TunnelSummary, w: u16| -> Result<bool, String> {
        let Some((flood, _)) = a.flood.get(&v) else {
            return Ok(b.address.is_some_and(|p| a.peers.contains(&p)));
        };
        match flood {
            Flood::Down => Ok(false),
            Flood::Peers(ps) => Ok(b.address.is_some_and(|p| ps.contains(&p))),
            Flood::PartialPeers {
                up,
                unresolved,
                missing,
            } => {
                let Some(peer) = b.address else {
                    return Ok(false);
                };
                if up.contains(&peer) {
                    return Ok(true);
                }
                if let Some(why) = unresolved.get(&peer) {
                    return Err(why.clone());
                }
                if let Some((down, why)) = missing
                    && !down.contains(&peer)
                {
                    return Err(why.clone());
                }
                Ok(false)
            }
            Flood::Multicast(g) => {
                Ok(matches!(b.flood.get(&w),Some((Flood::Multicast(h),_)) if h==g))
            }
            Flood::Unknown(why) => Err(why.clone()),
        }
    };
    for (end, vlan) in [(a, v), (b, w)] {
        if matches!(end.flood.get(&vlan), Some((Flood::Down, _))) {
            return Ok(false);
        }
    }
    if s.tunnel_changed || t.tunnel_changed {
        return Err("VXLAN replication state changed".into());
    }
    match (from(a, v, b, w)?, from(b, w, a, v)?) {
        (true, true) => Ok(true),
        (false, false) => Ok(false),
        _ => Err(format!(
            "VXLAN replication for VLANs {v} and {w} is only confirmed in one direction"
        )),
    }
}

impl Network<'_> {
    fn attachment(&self, d: &str, g: &ConfigGroup) -> Node {
        if let Some(v) = crate::nxos::layer2::svi_vlan(&g.interface) {
            return Node::Bridge(d.into(), v);
        }
        let name = &g.interface;
        if let Some((p, v, c)) = self
            .summaries
            .get(d)
            .and_then(|s| s.stacked_gateways.get(name))
        {
            return Node::RoutedStacked(d.into(), p.clone(), *v, *c);
        }
        let (p, tag) = self
            .summaries
            .get(d)
            .and_then(|s| s.gateway_ports.get(name))
            .cloned()
            .unwrap_or_else(|| (name.clone(), None));
        Node::Routed(d.into(), p, tag)
    }

    pub(super) fn down(&self, d: &str, p: &str) -> bool {
        self.changes.get(d).is_some_and(|c| is_down(&c.down, p))
            || self
                .summaries
                .get(d)
                .is_some_and(|s| is_down(&s.down_ports, p))
    }

    pub(super) fn forwarding(
        &self,
        d: &str,
        p: &str,
        node: &Node,
        bridge_link: bool,
    ) -> Option<bool> {
        if self.down(d, p) {
            return Some(false);
        }
        let change = self.changes.get(d);
        if change.is_some_and(|c| c.uncertain.contains(p)) {
            return None;
        }
        let Some(ref v) = node.bridge() else {
            return Some(true);
        };
        if let Some(controller) = self.summaries.get(d)?.controller.as_ref() {
            if change.is_some_and(|c| c.stp.has(*v) || (*v == 0 && !c.stp.is_empty())) {
                return None;
            }
            return controller.forwarding.get(p).copied();
        }
        if let Some(sc) = change.filter(|c| c.stp.has(*v)) {
            return sc
                .stp
                .tree(*v)?
                .as_ref()
                .ok()?
                .decision(d, p, *v)?
                .forwarding;
        }
        (self.observed)(d, p, *v, bridge_link)
    }

    // Only the VLANs reached from a gateway need a traversal. A routed
    // interface terminates a wire tag and never joins other router ports.
    fn neighbours(
        &self,
        node: &Node,
        possible: bool,
        gap: &mut Option<String>,
        links: &mut BTreeSet<SourceSpan>,
    ) -> Vec<Node> {
        let mut next = Vec::new();
        let d = match node {
            Node::Bridge(d, _)
            | Node::Routed(d, _, _)
            | Node::Stacked(d, ..)
            | Node::RoutedStacked(d, ..) => d,
        };
        let Some(s) = self.summaries.get(d) else {
            *gap = Some(format!("{d} has no link summary"));
            return next;
        };
        let mut visit = |p: &String, tag: Option<u16>, inner: Option<u16>| {
            if self.down(d, p) {
                return;
            }
            let peers = self.joined.devices.get(d).and_then(|e| e.peers.get(p));
            let transit = &self.placement.transit;
            let circuit = transit
                .get(&(d.clone(), p.clone(), tag))
                .or_else(|| transit.get(&(d.clone(), p.clone(), None)));
            let mut cross =
                |far: &String, q: &String, wire: Option<u16>, evidence: &[SourceSpan]| {
                    let Some(t) = self.summaries.get(far) else {
                        gap.get_or_insert_with(|| format!("{far} {q} has no port summary"));
                        return;
                    };
                    if self.down(far, q) {
                        return;
                    }
                    if possible {
                        links.extend(evidence.iter().cloned());
                        for (device, port) in [(s, p), (t, q)] {
                            if let Some(rows) = device
                                .controller
                                .as_ref()
                                .and_then(|c| c.evidence.get(port))
                            {
                                links.extend(rows.iter().cloned());
                            }
                        }
                    }
                    let other = match Node::receive(t, far, q, wire, inner) {
                        Ok(Some(other)) => other,
                        Ok(None) => return,
                        Err(why) => {
                            gap.get_or_insert(why);
                            return;
                        }
                    };
                    let bridge = node.bridge().is_some() && other.bridge().is_some();
                    let a = self.forwarding(d, p, node, bridge);
                    let b = self.forwarding(far, q, &other, bridge);
                    if a == Some(false) || b == Some(false) {
                        return;
                    }
                    if !possible && (a.is_none() || b.is_none()) {
                        return;
                    }
                    next.push(other);
                };
            if let Some(circuit) = circuit {
                if let Some((far, q, far_tag)) = circuit {
                    let back = transit.get(&(far.clone(), q.clone(), *far_tag));
                    if back == Some(&Some((d.clone(), p.clone(), far_tag.and(tag)))) {
                        cross(far, q, far_tag.or(tag), &[]);
                        return;
                    }
                }
                gap.get_or_insert_with(|| format!("{d} {p} has conflicting circuit bindings"));
            } else if let Some(controller) = s.controller.as_ref().and_then(|c| c.internal.get(p)) {
                if let Some((far, q)) = controller
                    && peers.is_none()
                    && self
                        .summaries
                        .get(far)
                        .and_then(|t| t.controller.as_ref())
                        .and_then(|c| c.internal.get(q))
                        .and_then(Option::as_ref)
                        == Some(&(d.clone(), p.clone()))
                    && self
                        .joined
                        .devices
                        .get(far)
                        .and_then(|e| e.peers.get(q))
                        .is_none()
                {
                    cross(far, q, tag, &[]);
                } else {
                    gap.get_or_insert_with(|| format!("{d} {p} has conflicting controller links"));
                }
            } else if let Some(peers) = peers {
                for peer in peers {
                    cross(&peer.far.0, &peer.far.1, tag, &peer.provenance);
                }
            } else if !ports(s)
                .get(p)
                .is_some_and(|v| v.as_ref().is_some_and(|x| x.edge))
            {
                gap.get_or_insert_with(|| format!("{d} {p} has no observed peer"));
            }
        };
        match node {
            Node::Routed(_, p, tag) => visit(p, *tag, None),
            Node::RoutedStacked(_, p, v, c) => visit(p, Some(*v), Some(*c)),
            Node::Bridge(_, v) | Node::Stacked(_, v, _) => {
                let customer = if let Node::Stacked(_, _, c) = node {
                    Some(*c)
                } else {
                    None
                };
                for (p, pv) in ports(s) {
                    let translated = s.translated_ports.get(p);
                    if let Some(pv) = pv.as_ref().or_else(|| translated.map(|t| &t.local)) {
                        if let Some(untagged) = s.tunnel_ports.get(p) {
                            if pv.native == Some(*v) && (customer.is_some() || *untagged) {
                                visit(p, customer, None);
                            }
                            continue;
                        }
                        if let Some(m) = s.selective_ports.get(p)
                            && m.values().any(|outer| outer == v)
                        {
                            if let Some(c) = customer
                                && m.get(&c) == Some(v)
                            {
                                visit(p, Some(c), None);
                            }
                            continue;
                        }
                        if pv.native == Some(*v) && customer.is_none() {
                            visit(p, None, None)
                        }
                        if pv.tagged.contains(v) && (customer.is_none() || !s.unstacked.contains(v))
                        {
                            let tag = translated.and_then(|t| t.wire.get(v)).unwrap_or(v);
                            visit(p, Some(*tag), customer)
                        }
                    }
                }
                if let Some((p, _)) = ports(s).iter().find(|(p, pv)| {
                    pv.is_none() && !s.translated_ports.contains_key(*p) && !self.down(d, p)
                }) {
                    gap.get_or_insert_with(|| format!("VLAN membership of {d} {p} is not known"));
                }
                if next.is_empty()
                    && !s.neighbour_section
                    && !self.changes.get(d).is_some_and(|sc| sc.stp.has(*v))
                    && self
                        .joined
                        .devices
                        .get(d)
                        .is_none_or(|e| e.peers.is_empty())
                    && !self.placement.tunnelled.contains_key(&(d.clone(), *v))
                    && !self.placement.replicated.contains_key(&(d.clone(), *v))
                {
                    gap.get_or_insert_with(|| format!("{d} VLAN {v} has no observed peer"));
                }
                if customer.is_some() {
                    return next;
                }
                if possible && let Some((_, spans)) = s.tunnel.as_ref().and_then(|t| t.flood.get(v))
                {
                    links.extend(spans.iter().cloned());
                }
                let key = (d.clone(), *v);
                let destinations = self
                    .placement
                    .tunnelled
                    .get(&key)
                    .into_iter()
                    .chain(self.placement.replicated.get(&key))
                    .flatten();
                for (far, v2) in destinations {
                    match tunnel_path(s, *v, &self.summaries[far], *v2) {
                        Ok(false) => continue,
                        Err(_) if !possible => continue,
                        Err(why) => {
                            *gap = Some(why);
                        }
                        Ok(true) => {}
                    }
                    next.push(Node::Bridge(far.clone(), *v2));
                }
            }
        }
        next
    }
}

#[derive(Clone)]
struct Component {
    label: Node,
    gap: Option<String>,
    links: Arc<[SourceSpan]>,
}

#[derive(Default)]
pub(super) struct Components {
    known: BTreeMap<Node, Component>,
    possible: BTreeMap<Node, Component>,
}

impl Components {
    pub fn locate(&mut self, net: &Network<'_>, d: &str, g: &ConfigGroup) -> Location {
        let start = net.attachment(d, g);
        let mut component = |possible: bool| {
            let cache = if possible {
                &mut self.possible
            } else {
                &mut self.known
            };
            if let Some(id) = cache.get(&start) {
                return id.clone();
            }
            let mut todo = vec![start.clone()];
            let mut seen = BTreeSet::new();
            let mut gap = None;
            let mut links = BTreeSet::new();
            while let Some(n) = todo.pop() {
                if seen.insert(n.clone()) && (n == start || n.bridge().is_some()) {
                    todo.extend(net.neighbours(&n, possible, &mut gap, &mut links));
                }
            }
            let id = Component {
                label: seen.first().unwrap().clone(),
                gap,
                links: links.into_iter().collect(),
            };
            if start.bridge().is_some() {
                for n in seen {
                    if n.bridge().is_some() {
                        cache.insert(n, id.clone());
                    }
                }
            } else {
                cache.insert(start.clone(), id.clone());
            }
            id
        };
        let known = component(false);
        let possible = component(true);
        Location {
            known: known.label,
            possible: possible.label,
            gap: known.gap,
            uncertain_path: possible.gap,
            links: possible.links,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::links::{self, Election, FhrpState, PortVlans, TunnelSummary};
    use crate::scenario::fhrp::{View, device_groups};
    use crate::stanza::read_indented;
    use rsim_core::{FunctionId, SourceSpan};

    type Switches = BTreeMap<String, Summary>;

    fn link(s: &mut Switches, a: &str, b: &str, native: Option<u16>, tagged: &[u16]) {
        for (d, p) in [(a, b), (b, a)] {
            let sum = s.entry(d.into()).or_default();
            sum.entries
                .insert(p.into(), FunctionId::new(format!("{d}/{p}")));
            sum.ports.insert(
                p.into(),
                Some(PortVlans {
                    native,
                    tagged: tagged.iter().copied().collect(),
                    edge: false,
                }),
            );
        }
        s.get_mut(a).unwrap().bindings.push(links::Binding {
            port: b.into(),
            device: b.into(),
            far_port: a.into(),
            span: SourceSpan::line("links", 1),
        });
    }

    fn view(s: &Switches, devices: &[(&str, &str)]) -> View {
        view_with(s, devices, &|_, _, _, _| Some(true))
    }

    fn view_with(s: &Switches, devices: &[(&str, &str)], observed: &Observed<'_>) -> View {
        let groups = devices
            .iter()
            .map(|(d, i)| {
                let text =
                    format!("interface {i}\n vrf forwarding {d}\n standby 10 ip 192.0.2.1\n");
                (d.to_string(), device_groups(&read_indented(&text).root))
            })
            .collect();
        let (joined, placement) = links::join_ports(s);
        let net = Network {
            observed,
            summaries: s,
            joined: &joined,
            placement: &placement,
            changes: &BTreeMap::new(),
        };
        View::read(&groups, &net, &BTreeSet::new(), &BTreeSet::new())
    }

    fn roles(s: &mut Switches, d: &str, i: &str, state: FhrpState) {
        s.entry(d.into())
            .or_default()
            .fhrp_states
            .insert((i.into(), "HSRP".into(), 10), state);
    }

    #[test]
    fn pruning_blocking_and_access_classification_change_membership() {
        let mut s = Switches::new();
        link(&mut s, "ber", "sw", Some(10), &[]);
        link(&mut s, "sw", "muc", None, &[10, 20]);
        roles(&mut s, "ber", "Vlan10", FhrpState::Active);
        roles(&mut s, "muc", "Vlan10", FhrpState::Active);
        let devices = [("ber", "Vlan10"), ("muc", "Vlan10")];
        let base = view(&s, &devices);
        let edit = BTreeSet::from([(
            "ber".into(),
            ("Vlan10".into(), true, 10, "192.0.2.1".parse().unwrap()),
        )]);
        let result = base.elections(&base, &edit);
        assert_eq!(result.len(), 2);
        assert!(result["ber"].values().all(
            |e| matches!(&e.election,Election::Unknown(why) if why.contains("2 active routers"))
        ));
        let check = |apart: View| {
            let split = base.elections(&apart, &BTreeSet::new());
            assert_eq!(split.len(), 2);
            for (d, r) in split {
                assert!(
                    matches!(r.values().next().map(|d|&d.election),Some(Election::Active{device,..}) if device==&d)
                );
            }
            let merged = apart.elections(&base, &BTreeSet::new());
            assert_eq!(merged.len(), 2);
            assert!(
                merged
                    .values()
                    .flatten()
                    .all(|(_, e)| matches!(e.election, Election::Unknown(_)))
            );
            assert!(base.elections(&base, &BTreeSet::new()).is_empty());
        };
        let mut pruned = s.clone();
        pruned
            .get_mut("sw")
            .unwrap()
            .ports
            .get_mut("muc")
            .unwrap()
            .as_mut()
            .unwrap()
            .tagged
            .remove(&10);
        check(view(&pruned, &devices));
        check(view_with(&s, &devices, &|d, p, v, _| {
            Some((d, p, v) != ("muc", "sw", 10))
        }));
        let unknown = view_with(&s, &devices, &|d, _, _, _| (d != "sw").then_some(true));
        let uncertain = base.elections(&unknown, &BTreeSet::new());
        assert_eq!(uncertain.len(), 2);
        assert!(
            uncertain
                .values()
                .flatten()
                .all(|(_, e)| matches!(e.election, Election::Unknown(_)))
        );
        let mut native = s.clone();
        native
            .get_mut("sw")
            .unwrap()
            .ports
            .get_mut("muc")
            .unwrap()
            .as_mut()
            .unwrap()
            .tagged
            .clear();
        native
            .get_mut("sw")
            .unwrap()
            .ports
            .get_mut("muc")
            .unwrap()
            .as_mut()
            .unwrap()
            .native = Some(10);
        check(view(&native, &devices));
    }

    #[test]
    fn an_unhandled_edit_alone_does_not_elect_a_new_gateway() {
        let mut s = Switches::new();
        link(&mut s, "core1", "core2", None, &[10]);
        roles(&mut s, "core1", "Vlan10", FhrpState::Active);
        roles(&mut s, "core2", "Vlan10", FhrpState::Standby);
        let devices = [("core1", "Vlan10"), ("core2", "Vlan10")];
        let base = view(&s, &devices);
        let mut unknown = view_with(&s, &devices, &|_, _, _, _| None);
        for p in unknown.0.values_mut().flat_map(|peers| peers.values_mut()) {
            p.opaque_stp = true;
        }
        assert!(base.elections(&unknown, &BTreeSet::new()).is_empty());
        let priority = BTreeSet::from([(
            "core2".into(),
            ("Vlan10".into(), true, 10, "192.0.2.1".parse().unwrap()),
        )]);
        let result = base.elections(&unknown, &priority);
        assert_eq!(result.len(), 2);
        let group = &priority.first().unwrap().1;
        for device in ["core1", "core2"] {
            assert_eq!(result[device].len(), 1);
            let d = &result[device][group];
            assert!(
                matches!(&d.election, Election::Unknown(why) if why.contains("path")),
                "{device}: {:?}",
                d.election
            );
        }
        let together = base.elections(&base, &priority);
        for device in ["core1", "core2"] {
            assert!(
                matches!(&together[device][group].election, Election::Active{device,..} if device=="core1")
            );
        }
        let cut = view_with(&s, &devices, &|_, _, _, _| Some(false));
        let split = base.elections(&cut, &priority);
        for router in ["core1", "core2"] {
            assert!(
                matches!(&split[router][group].election, Election::Active{device,..} if device==router)
            );
        }
    }

    #[test]
    fn customer_tags_cross_only_their_own_service() {
        use crate::{iosxe, route_tables::RouteTables};
        for mode in [
            "switchport access vlan 200\n switchport mode dot1q-tunnel",
            "switchport trunk allowed vlan 200\n switchport mode trunk\n switchport vlan mapping 10,20 dot1q-tunnel 200",
        ] {
            let mut s = Switches::new();
            for (site, edge, other) in [("west", "pe1", "pe2"), ("east", "pe2", "pe1")] {
                let text = format!(
                    "hostname {edge}\nvtp mode transparent\nvlan 200\ninterface GigabitEthernet1/0/1\n {mode}\ninterface GigabitEthernet1/0/2\n switchport trunk allowed vlan 200\n switchport mode trunk\nend\n"
                );
                let doc = iosxe::read_text(text.as_bytes());
                let cfg = iosxe::read(
                    &doc,
                    &iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc))),
                );
                let (_, mut sum) = iosxe::lower(
                    edge,
                    "config".into(),
                    &iosxe::profile(),
                    &cfg,
                    &Default::default(),
                    &Default::default(),
                );
                let port = "GigabitEthernet1/0/1";
                let transit = "GigabitEthernet1/0/2";
                assert!(sum.ports.contains_key(port), "{mode} {:?}", sum.ports);
                assert!(
                    sum.translated_ports.contains_key(port),
                    "{mode} {:?}",
                    sum.ports
                );
                assert!(matches!(sum.ports.get(transit),Some(Some(p)) if p.tagged.contains(&200)));
                if edge == "pe1" {
                    sum.bindings.push(links::Binding {
                        port: transit.into(),
                        device: other.into(),
                        far_port: transit.into(),
                        span: SourceSpan::line("links", 1),
                    });
                }
                s.insert(edge.into(), sum);
                let c = s.entry(site.into()).or_default();
                c.entries
                    .insert("uplink".into(), FunctionId::new(format!("{site}/uplink")));
                c.ports.insert(
                    "uplink".into(),
                    Some(PortVlans {
                        tagged: BTreeSet::from([10, 20]),
                        ..Default::default()
                    }),
                );
                c.bindings.push(links::Binding {
                    port: "uplink".into(),
                    device: edge.into(),
                    far_port: port.into(),
                    span: SourceSpan::line("links", 2),
                });
            }
            let peers = view(&s, &[("west", "Vlan10"), ("east", "Vlan10")]);
            let lan = peers.0.values().next().unwrap();
            assert_eq!(
                lan.values().next().unwrap().location.known,
                lan.values().last().unwrap().location.known,
                "{mode}"
            );
            let other = view(&s, &[("west", "Vlan10"), ("east", "Vlan20")]);
            let lan = other.0.values().next().unwrap();
            assert_ne!(
                lan.values().next().unwrap().location.known,
                lan.values().last().unwrap().location.known,
                "{mode}"
            );
        }
    }

    #[test]
    fn translation_uses_wire_tags_and_local_spanning_trees() {
        let mut s = Switches::new();
        link(&mut s, "ber", "muc", None, &[10]);
        let muc = s.get_mut("muc").unwrap();
        muc.ports.insert("ber".into(), None);
        muc.translated_ports.insert(
            "ber".into(),
            links::TranslatedPort {
                local: PortVlans {
                    native: None,
                    tagged: BTreeSet::from([20]),
                    edge: false,
                },
                wire: BTreeMap::from([(20, 10)]),
                ingress: BTreeMap::from([(10, 20)]),
            },
        );
        roles(&mut s, "ber", "Vlan10", FhrpState::Active);
        roles(&mut s, "muc", "Vlan20", FhrpState::Standby);
        let devices = [("ber", "Vlan10"), ("muc", "Vlan20")];
        let joined = view(&s, &devices);
        let blocked = view_with(&s, &devices, &|d, _, v, _| Some((d, v) != ("muc", 20)));
        let split = joined.elections(&blocked, &BTreeSet::new());
        assert_eq!(split.len(), 2);
        for (d, r) in split {
            assert!(
                matches!(&r.values().next().unwrap().election, Election::Active { device, .. } if *device == d)
            );
        }
    }

    #[test]
    fn a_tunnel_extends_the_lan_to_a_routed_subinterface() {
        let mut s = Switches::new();
        link(&mut s, "leaf", "edge", None, &[20]);
        let router = s.get_mut("edge").unwrap();
        router.ports.clear();
        router.routed.insert("leaf".into());
        router
            .gateway_ports
            .insert("leaf.7".into(), ("leaf".into(), Some(20)));
        for (d, ip, peer, v) in [
            ("leaf", "192.0.2.3", "192.0.2.4", 20),
            ("remote", "192.0.2.4", "192.0.2.3", 10),
        ] {
            s.entry(d.into()).or_default().tunnel = Some(TunnelSummary {
                address: Some(ip.parse().unwrap()),
                peers: BTreeSet::from([peer.parse().unwrap()]),
                segments: BTreeMap::from([(v, 5000)]),
                ..Default::default()
            });
        }
        roles(&mut s, "edge", "leaf.7", FhrpState::Active);
        roles(&mut s, "remote", "Vlan10", FhrpState::Standby);
        let devices = [("edge", "leaf.7"), ("remote", "Vlan10")];
        let base = view(&s, &devices);
        let group = ("Vlan10".to_owned(), true, 10, "192.0.2.1".parse().unwrap());
        let priority = BTreeSet::from([("remote".to_string(), group.clone())]);
        let observed = base.elections(&base, &priority);
        assert!(
            matches!(&observed["remote"][&group].election, Election::Active{device,..} if device=="edge")
        );
        let mut sibling = s.clone();
        let router = sibling.get_mut("edge").unwrap();
        router
            .gateway_ports
            .insert("leaf.8".into(), ("leaf".into(), Some(30)));
        router.down_ports.insert("leaf.8".into());
        let preserved = base.elections(&view(&sibling, &devices), &priority);
        assert!(
            matches!(&preserved["remote"][&group].election, Election::Active{device,..} if device=="edge")
        );
        let mut down = s.clone();
        down.get_mut("edge")
            .unwrap()
            .down_ports
            .insert("leaf.7".into());
        let result = base.elections(&view(&down, &devices), &BTreeSet::new());
        assert!(
            matches!(result["remote"].values().next().map(|d|&d.election),Some(Election::Active{device,..}) if device=="remote")
        );
    }

    #[test]
    fn overlapping_peer_reports_need_reciprocal_mac_evidence() {
        use rsim_core::{Mac, Prefix, PrefixTable};
        use rsim_functions::HostMac;
        use std::net::Ipv4Addr;
        let mut s = Switches::new();
        let mut groups = BTreeMap::new();
        for n in 0..4u8 {
            let d = format!("r{n}");
            let addr = |n: u8| Ipv4Addr::new(192, 0, 2, 2 + n % 2);
            let mac = |n: u8| Mac([2, 0, 0, 0, 0, n]);
            let ip = addr(n);
            let other = n ^ 1;
            let remote = addr(other);
            let config = format!(
                "interface Vlan10\n ip address {ip} 255.255.255.0\n standby 10 ip 192.0.2.1\n"
            );
            groups.insert(d.clone(), device_groups(&read_indented(&config).root));
            roles(
                &mut s,
                &d,
                "Vlan10",
                if n % 2 == 0 {
                    FhrpState::Active
                } else {
                    FhrpState::Standby
                },
            );
            let sum = s.get_mut(&d).unwrap();
            sum.fhrp_peers
                .insert(("Vlan10".into(), "HSRP".into(), 10), remote);
            sum.ports.insert(
                "uplink".into(),
                Some(PortVlans {
                    native: Some(10),
                    ..Default::default()
                }),
            );
            sum.vlans.entry(10).or_default().hosts.insert(
                Prefix::host(ip.into()),
                HostMac {
                    mac: mac(n),
                    spans: vec![SourceSpan::line("svi", 1)],
                },
            );
            sum.macs.insert(
                (10, mac(other)),
                ("uplink".into(), SourceSpan::line("mac", 1)),
            );
            sum.arp.push((
                Some(10),
                remote.into(),
                mac(other),
                SourceSpan::line("arp", 1),
            ));
        }
        let read = |s: &Switches, blocked: bool| {
            let (joined, placement) = links::join_ports(s);
            let net = Network {
                summaries: s,
                joined: &joined,
                placement: &placement,
                changes: &BTreeMap::new(),
                observed: &|d, _, _, _| Some(!blocked || d != "r0"),
            };
            View::read(&groups, &net, &BTreeSet::new(), &BTreeSet::new())
        };
        let edit = BTreeSet::from([(
            "r1".into(),
            ("Vlan10".into(), true, 10, "192.0.2.1".parse().unwrap()),
        )]);
        let base = read(&s, false);
        let result = base.elections(&base, &edit);
        assert_eq!(result.len(), 2);
        let decision = result["r1"].values().next().unwrap();
        assert!(matches!(&decision.election,Election::Active{device,..} if device=="r0"));
        for f in ["arp", "mac", "svi"] {
            assert!(decision.sources.contains(&SourceSpan::line(f, 1)));
        }
        let uncertain = |v: &View| {
            let results = v.elections(v, &edit);
            assert_eq!(results.len(), 2);
            assert!(
                results
                    .values()
                    .flatten()
                    .all(|(_, d)| matches!(d.election, Election::Unknown(_)))
            );
        };
        let mut physical = s.clone();
        for sum in physical.values_mut() {
            sum.fhrp_peers.clear();
        }
        let learned = read(&physical, false);
        assert_eq!(learned.elections(&learned, &edit), result);
        let blocked = read(&s, true);
        uncertain(&blocked);
        let lost = base.elections(&blocked, &BTreeSet::new());
        assert_eq!(lost.len(), 2);
        assert!(
            lost.values()
                .flatten()
                .all(|(_, d)| matches!(d.election, Election::Unknown(_)))
        );
        s.get_mut("r0").unwrap().macs.clear();
        uncertain(&read(&s, false));
    }

    #[test]
    #[ignore = "slow-e2e"]
    fn repeated_gateway_domains_at_estate_scale() {
        use rsim_core::Mac;
        use std::net::Ipv4Addr;
        let mut s = Switches::new();
        let mut groups = BTreeMap::new();
        let config =
            device_groups(&read_indented("interface Vlan10\n standby 10 ip 192.0.2.1\n").root);
        for n in 0..10000u16 {
            let d = format!("r{n}");
            if n % 2 == 0 {
                link(&mut s, &d, &format!("r{}", n + 1), None, &[10]);
            }
            groups.insert(d.clone(), config.clone());
            roles(
                &mut s,
                &d,
                "Vlan10",
                if n % 2 == 0 {
                    FhrpState::Active
                } else {
                    FhrpState::Standby
                },
            );
            let sum = s.get_mut(&d).unwrap();
            sum.vlans.entry(10).or_default();
            let [a, b] = n.to_be_bytes();
            for host in 1..=5 {
                let port = format!("edge{host}");
                let mac = Mac([2, 0, 0, a, b, host]);
                sum.ports.insert(
                    port.clone(),
                    Some(PortVlans {
                        native: Some(10),
                        edge: true,
                        ..Default::default()
                    }),
                );
                sum.macs
                    .insert((10, mac), (port, SourceSpan::line("mac", 1)));
                sum.arp.push((
                    Some(10),
                    Ipv4Addr::new(10, a, b, host).into(),
                    mac,
                    SourceSpan::line("arp", 1),
                ));
            }
        }
        let (mut joined, placement) = links::join_ports(&s);
        let net = Network {
            summaries: &s,
            joined: &joined,
            placement: &placement,
            changes: &BTreeMap::new(),
            observed: &|_, _, _, _| Some(true),
        };
        let base = View::read(&groups, &net, &BTreeSet::new(), &BTreeSet::new());
        let target = &mut groups.get_mut("r1").unwrap()[0].0;
        target.priority = Some(200);
        target.preempt = Some(true);
        let after = View::read(&groups, &net, &BTreeSet::new(), &BTreeSet::new());
        let changes = base.elections(&after, &BTreeSet::new());
        assert_eq!(changes.values().map(|m| m.len()).sum::<usize>(), 2);
        assert_eq!(changes.len(), 2);
        for r in ["r0", "r1"] {
            assert!(
                matches!(&changes[r].values().next().unwrap().election,Election::Active{device,..} if device=="r1")
            );
        }
        placement.finish(&s, &mut joined, &BTreeSet::new(), &BTreeSet::new(), &[]);
        assert_eq!(
            joined
                .devices
                .values()
                .map(|d| d.endpoints.len())
                .sum::<usize>(),
            50000
        );
        let mut addresses = BTreeSet::new();
        for n in 0..10000u16 {
            let router = format!("r{n}");
            let [a, b] = n.to_be_bytes();
            let hosts = &joined.devices[&router].endpoints;
            assert_eq!(hosts.len(), 5);
            for host in 1..=5 {
                let endpoint = hosts
                    .iter()
                    .find(|e| e.port == format!("edge{host}"))
                    .unwrap();
                assert_eq!(endpoint.mac, Mac([2, 0, 0, a, b, host]));
                let addr = std::net::IpAddr::from(Ipv4Addr::new(10, a, b, host));
                assert_eq!(endpoint.addrs, [(addr, SourceSpan::line("arp", 1))]);
                assert!(addresses.insert(addr));
            }
        }
    }

    #[test]
    fn controller_uplinks_follow_the_collected_bridge_ports() {
        use crate::unifi;
        use serde_json::json;
        let networks = json!([{"_id":"base"},{"_id":"service","vlan_enabled":true,"vlan":10}]);
        let files = unifi::Files {
            devices: "devices".into(),
            port_profiles: "ports".into(),
            clients: "clients".into(),
            networks: "networks".into(),
            wlans: "wlans".into(),
        };
        let port =
            |i: u32, state: &str| json!({"port_idx":i,"up":true,"forward":"all","stp_state":state});
        for state in ["forwarding", "blocking", "unread"] {
            let devices = json!([
              {"name":"sw1","mac":"02:00:00:00:00:01","type":"usw","port_table":[port(1,"forwarding"),port(2,state)]},
              {"name":"sw2","mac":"02:00:00:00:00:02","type":"usw","port_table":[port(1,"forwarding"),port(2,"forwarding")],"uplink":{"port_idx":2,"uplink_mac":"02:00:00:00:00:01","uplink_remote_port":2}}
            ]);
            let empty = json!([]);
            let site = unifi::read(&networks, &empty, &devices, &empty, &empty);
            let mut s = unifi::link_summary(&site, &files);
            unifi::lower::gateway_bridges(&site, &files, &mut s);
            for (router, switch) in [("west", "sw1"), ("east", "sw2")] {
                let c = s.entry(router.into()).or_default();
                c.entries
                    .insert("uplink".into(), FunctionId::new(format!("{router}/uplink")));
                c.ports.insert(
                    "uplink".into(),
                    Some(PortVlans {
                        tagged: BTreeSet::from([10]),
                        ..Default::default()
                    }),
                );
                c.bindings.push(links::Binding {
                    port: "uplink".into(),
                    device: switch.into(),
                    far_port: "port/1".into(),
                    span: SourceSpan::line("links", 1),
                });
            }
            let peers = view(&s, &[("west", "Vlan10"), ("east", "Vlan10")]);
            let lan = peers.0.values().next().unwrap();
            let a = &lan.values().next().unwrap().location;
            let b = &lan.values().last().unwrap().location;
            assert_eq!(
                a.known == b.known,
                state == "forwarding",
                "{state} {a:?} {b:?}"
            );
            assert_eq!(a.possible == b.possible, state != "blocking", "{state}");
        }
    }

    #[test]
    fn reports_resolve_an_unread_path_but_cannot_reopen_a_blocked_link() {
        let mut s = Switches::new();
        link(&mut s, "sw1", "sw2", None, &[10]);
        let mut groups = BTreeMap::new();
        for (d, ip, other, role) in [
            ("sw1", 2, 3, FhrpState::Active),
            ("sw2", 3, 2, FhrpState::Standby),
        ] {
            let config = format!(
                "interface Vlan10\n ip address 192.0.2.{ip} 255.255.255.0\n standby 10 ip 192.0.2.1\n"
            );
            groups.insert(d.into(), device_groups(&read_indented(&config).root));
            roles(&mut s, d, "Vlan10", role);
            s.get_mut(d).unwrap().fhrp_peers.insert(
                ("Vlan10".into(), "HSRP".into(), 10),
                format!("192.0.2.{other}").parse().unwrap(),
            );
        }
        let (joined, placement) = links::join_ports(&s);
        let read = |state: Option<bool>| {
            let net = Network {
                summaries: &s,
                joined: &joined,
                placement: &placement,
                changes: &BTreeMap::new(),
                observed: &|_, _, _, _| state,
            };
            View::read(&groups, &net, &BTreeSet::new(), &BTreeSet::new())
        };
        let edit = BTreeSet::from([(
            "sw2".into(),
            ("Vlan10".into(), true, 10, "192.0.2.1".parse().unwrap()),
        )]);
        let unseen = read(None);
        let decision = unseen.elections(&unseen, &edit);
        assert!(
            matches!(&decision["sw2"].values().next().unwrap().election, Election::Active{device,..} if device=="sw1")
        );
        let cut = read(Some(false));
        let peers = cut.0.values().next().unwrap();
        assert_eq!(peers.len(), 2);
        let mut owners = peers.values();
        assert_ne!(
            owners.next().unwrap().location.known,
            owners.next().unwrap().location.known
        );
        let decision = cut.elections(&cut, &edit);
        assert_eq!(decision.len(), 1);
        assert_eq!(decision["sw2"].len(), 1);
        let group = &edit.first().unwrap().1;
        let election = &decision["sw2"][group].election;
        assert!(
            matches!(election,Election::Unknown(why) if why.ends_with("no router of the twin is active in the collected state")),
            "{election:?}"
        );
        let restored = read(Some(true));
        let again = restored.elections(&restored, &edit);
        assert!(
            matches!(&again["sw2"][group].election, Election::Active{device,..} if device=="sw1")
        );
    }
}
