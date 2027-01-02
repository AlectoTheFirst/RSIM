//! Stable spanning trees for the connected instances affected by a scenario.

mod cisco;
mod mst;
pub use mst::Mst;
mod solver;
mod vpc;
pub(crate) use vpc::refresh_members;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_core::SourceSpan;

use crate::estate::Input;
use crate::links::{CableStatus, Joined, Summary};
use crate::scenario::{DeviceScenario, SwitchPort};
use crate::source::{LineMap, SourceFile};
use cisco::{Evidence, Issue, Kind, Mode, Observation};
use solver::{Endpoint, Failure, Role, Tree};

/// Configuration shared by the Cisco text adapters.
pub(crate) fn push_entries(table: &mut crate::coverage::Table) {
    use crate::coverage::{Reach::Node, State::Handled};
    for path in [
        "spanning-tree mode stp",
        "spanning-tree mode rstp",
        "spanning-tree mode pvst",
        "spanning-tree mode rapid-pvst",
        "spanning-tree mode mst",
        "spanning-tree mst configuration",
        "spanning-tree mst configuration/name *",
        "spanning-tree mst configuration/revision *",
        "spanning-tree mst configuration/instance * vlan ..",
        "spanning-tree mst * priority *",
        "spanning-tree extend system-id",
        "no spanning-tree vlan *",
        "spanning-tree logging",
        "spanning-tree pathcost method long",
        "spanning-tree pathcost method short",
        "spanning-tree portfast bpduguard default",
        "spanning-tree loopguard default",
        "spanning-tree priority *",
        "spanning-tree vlan * priority *",
        "interface */spanning-tree cost *",
        "interface */spanning-tree vlan * cost *",
        "interface */spanning-tree mst * cost *",
        "interface */spanning-tree port-priority *",
        "interface */spanning-tree vlan * port-priority *",
        "interface */spanning-tree mst * port-priority *",
        "interface */spanning-tree bpduguard enable",
        "interface */spanning-tree portfast",
        "interface */spanning-tree portfast edge",
        "interface */spanning-tree port type edge",
        "interface */spanning-tree port type network",
        "interface */spanning-tree link-type point-to-point",
    ] {
        table.push(path, Handled, Node);
    }
}

pub(crate) type ResultTree = Result<Arc<Tree>, Arc<Issue>>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub validated: usize,
    pub calculated: usize,
    pub unresolved: usize,
    pub ports: usize,
    pub reused_observations: usize,
}

type Key = (u16, String);

fn bridge_vectors(obs: &Observation) -> impl Iterator<Item = (&str, u16, u32, Role, bool)> {
    obs.ports
        .iter()
        .filter(|(_, row)| !row.edge)
        .map(|(name, row)| (name.as_str(), row.id, row.cost, row.role, row.forwarding))
}

#[derive(Default)]
struct Node {
    proxies: BTreeMap<String, vpc::Proxy>,
    links: BTreeMap<String, (SwitchPort, Vec<SourceSpan>)>,
    routed: BTreeMap<String, Vec<SourceSpan>>,
    gap: Option<Issue>,
}

#[derive(Default)]
pub(crate) struct Network {
    pub(crate) reduced_rates: BTreeMap<SwitchPort, crate::bundles::ChannelChange>,
    observations: BTreeMap<String, Arc<Evidence>>,
    nodes: BTreeMap<Key, Node>,
    islands: BTreeMap<Key, String>,
}

fn gap(kind: Kind, detail: &'static str, spans: &[SourceSpan]) -> Issue {
    Issue {
        kind,
        detail,
        spans: spans.to_vec(),
    }
}

impl Network {
    pub(crate) fn read<'a>(
        inputs: impl IntoIterator<Item = &'a Input>,
        patches: &BTreeMap<String, LineMap>,
        base: Option<&Self>,
        counts: &mut Counts,
    ) -> Self {
        let mut network = Self::default();
        for input in inputs {
            let (vendor, device, config, file, sections) = match input {
                Input::Iosxe {
                    name,
                    config,
                    file,
                    sections,
                    ..
                } => ("iosxe", name, config, file, sections),
                Input::Nxos {
                    name,
                    config,
                    file,
                    sections,
                    ..
                } => ("nxos", name, config, file, sections),
                _ => continue,
            };
            let Some(section) = sections.get("spanning_tree") else {
                continue;
            };
            let patch = patches.get(device);
            let evidence = if let Some(old) = base.and_then(|b| b.observations.get(device))
                && patch.is_none()
            {
                counts.reused_observations += 1;
                old.clone()
            } else {
                let mut data = cisco::read(vendor, config, file, Some(section), base.is_some());
                data.read_members(vendor, sections);
                if let Some(map) = patch {
                    let source = SourceFile::patched(file, Some(map));
                    let remap = |span: &mut SourceSpan| {
                        if span.file.as_ref() == file {
                            *span = source.span(span.first_line, span.last_line);
                        }
                    };
                    if let Some(source) = &mut data.cost_source {
                        remap(source);
                    }
                    for value in data.vlans.values_mut() {
                        match value {
                            Ok(observation) => {
                                observation.spans.iter_mut().for_each(remap);
                                for row in observation.ports.values_mut() {
                                    row.spans.iter_mut().for_each(remap);
                                }
                            }
                            Err(issue) => issue.spans.iter_mut().for_each(remap),
                        }
                    }
                }
                if let Some(old) = base.and_then(|b| b.observations.get(device)) {
                    data.check_removals(old);
                }
                Arc::new(data)
            };
            network.observations.insert(device.clone(), evidence);
        }
        network
    }

    /// Build edges from active logical ports only. A peer known to exclude
    /// the VLAN removes the segment. An unknown peer cannot establish a cut.
    pub(crate) fn connect(&mut self, summaries: &BTreeMap<String, Summary>, joined: &Joined) {
        let conflicts: BTreeMap<_, _> = joined
            .cable_guard
            .iter()
            .filter(|r| r.status == CableStatus::Differ)
            .map(|r| ((&r.device, &r.port), r))
            .collect();
        for (device, evidence) in &self.observations {
            let Some(summary) = summaries.get(device) else {
                continue;
            };
            let ext = joined.devices.get(device);
            let common = evidence
                .vlans
                .values()
                .any(|o| o.as_ref().is_ok_and(|o| o.mode.common()));
            let unmapped = common
                && summary.ports.iter().any(|(port, membership)| {
                    membership.as_ref().is_some_and(|p| {
                        (!p.edge || ext.is_some_and(|e| e.peers.contains_key(port)))
                            && p.native
                                .iter()
                                .chain(&p.tagged)
                                .any(|v| !evidence.vlans.contains_key(v))
                    })
                });
            for &vlan in evidence.vlans.keys() {
                let node = self.nodes.entry((vlan, device.clone())).or_default();
                if unmapped {
                    node.gap = Some(gap(Kind::Missing, "incomplete common tree mapping", &[]));
                    continue;
                }
                if summary.ports.len() > 4095 {
                    node.gap = Some(gap(Kind::Limit, "bridge port limit reached", &[]));
                    continue;
                }
                for (port, membership) in &summary.ports {
                    let peers = ext
                        .and_then(|e| e.peers.get(port))
                        .map_or(&[][..], Vec::as_slice);
                    let Some(local) = membership else {
                        node.gap = Some(gap(Kind::Missing, "unknown switch port membership", &[]));
                        break;
                    };
                    if local.native != Some(vlan) && !local.tagged.contains(&vlan) {
                        continue;
                    }
                    if let Some(row) = conflicts.get(&(device, port)) {
                        let mut problem = gap(
                            Kind::Contradiction,
                            "cable and observed peers disagree",
                            &row.cable_spans,
                        );
                        problem.spans.extend_from_slice(&row.observed_spans);
                        node.gap = Some(problem);
                        break;
                    }
                    if local.edge && peers.is_empty() {
                        continue;
                    }
                    // Both physical reports belong to one logical
                    // downstream port. Preserve the secondary observation
                    // to check and apply the primary's decision there too.
                    let primary = |peers, receiving| {
                        vpc::primary(peers, summaries, &self.observations, vlan, receiving)
                    };
                    let peer = match peers {
                        [one] => one,
                        [] => {
                            node.gap = Some(gap(Kind::Missing, "bridge peer not established", &[]));
                            break;
                        }
                        many => match primary(many, (device.as_str(), port.as_str())) {
                            Ok(p) => p,
                            Err(issue) => {
                                node.gap = Some(issue);
                                break;
                            }
                        },
                    };
                    let mut proxy = None;
                    if summary
                        .vpc
                        .as_ref()
                        .is_some_and(|v| v.ok && v.members.contains_key(port))
                        && let Some(back) = joined
                            .devices
                            .get(&peer.far.0)
                            .and_then(|e| e.peers.get(&peer.far.1))
                        && back.len() > 1
                    {
                        match primary(back, (peer.far.0.as_str(), peer.far.1.as_str())) {
                            Ok(p) if p.far.0 != *device || p.far.1 != *port => {
                                proxy = Some(p.far.clone())
                            }
                            Ok(_) => {}
                            Err(issue) => {
                                node.gap = Some(issue);
                                break;
                            }
                        }
                    }
                    let (far, remote) = &peer.far;
                    if local.native == Some(vlan)
                        && let Some(Some(right)) =
                            summaries.get(far).and_then(|s| s.ports.get(remote))
                        && right.native.is_some_and(|v| v != vlan)
                    {
                        node.gap = Some(gap(
                            Kind::Unsupported,
                            "different native VLAN mappings",
                            &peer.provenance,
                        ));
                        break;
                    }
                    if summary
                        .facts
                        .get(port)
                        .is_some_and(|p| p.full_duplex == Some(false))
                    {
                        node.gap = Some(gap(
                            Kind::Unsupported,
                            "half-duplex bridge port",
                            &summary.facts[port].spans,
                        ));
                        break;
                    }
                    let other = summaries.get(far);
                    let Some(Some(right)) = other.and_then(|s| s.ports.get(remote)) else {
                        if other.is_some_and(|s| {
                            !s.ports.contains_key(remote)
                                && (s.routed.contains(remote)
                                    || s.l3.get(remote).is_some_and(|v| !v.is_empty()))
                        }) {
                            // A routed peer terminates this VLAN. Its switch port
                            // cannot advertise a competing root path.
                            if let Some(Ok(obs)) = evidence.vlans.get(&vlan)
                                && let Some(row) = obs.ports.get(port)
                                && row.observed
                                && row.forwarding
                                && row.role == Role::Designated
                            {
                                let mut spans = row.spans.clone();
                                spans.extend_from_slice(&peer.provenance);
                                node.routed.insert(port.clone(), spans);
                            }
                            continue;
                        }
                        node.gap = Some(gap(
                            Kind::Missing,
                            "peer membership not established",
                            &peer.provenance,
                        ));
                        break;
                    };
                    if right.native != Some(vlan) && !right.tagged.contains(&vlan) {
                        continue;
                    }
                    if (local.native == Some(vlan)) != (right.native == Some(vlan)) {
                        node.gap = Some(gap(
                            Kind::Unsupported,
                            "different native VLAN mappings",
                            &peer.provenance,
                        ));
                        break;
                    }
                    let mut spans = peer.provenance.clone();
                    match evidence.channel(port, &summary.channel) {
                        Ok(member) => spans.extend(member.cloned()),
                        Err(issue) => {
                            node.gap = Some(issue);
                            break;
                        }
                    }
                    if let Some((_, span)) = &evidence.vpc_role {
                        spans.push(span.clone());
                    }
                    if let Some(primary) = proxy {
                        let Some(peer_link) =
                            summary.vpc.as_ref().and_then(|v| v.peer_link.clone())
                        else {
                            node.gap =
                                Some(gap(Kind::Missing, "vPC peer link not established", &spans));
                            break;
                        };
                        node.proxies.insert(
                            port.clone(),
                            vpc::Proxy {
                                primary,
                                peer_link,
                                spans,
                                redirected: false,
                            },
                        );
                    } else {
                        node.links.insert(port.clone(), (peer.far.clone(), spans));
                    }
                }
            }
        }
        // All VLANs of a common tree depend on the same observations,
        // including a contradictory row on a different member VLAN.
        for (device, evidence) in &self.observations {
            let Some((&vlan, Ok(obs))) = evidence
                .vlans
                .iter()
                .find(|(_, o)| o.as_ref().is_ok_and(|o| o.mode.common()))
            else {
                continue;
            };
            let key = (vlan, device.clone());
            let Some(node) = self.nodes.get(&key) else {
                continue;
            };
            let issue = node
                .gap
                .clone()
                .or_else(|| self.check_common(&key, obs, node).err());
            if let Some(issue) = issue {
                for &v in evidence.vlans.keys() {
                    if let Some(n) = self.nodes.get_mut(&(v, device.clone())) {
                        n.gap = Some(issue.clone());
                    }
                }
            }
        }
    }

    fn component(&self, seed: Key, seen: &mut BTreeSet<Key>) -> Vec<Key> {
        let mut pending = vec![seed];
        let mut keys = Vec::new();
        while let Some(key) = pending.pop() {
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(node) = self.nodes.get(&key) {
                for ((far, _), _) in node.links.values() {
                    pending.push((key.0, far.clone()));
                }
            }
            keys.push(key);
        }
        keys
    }

    pub(crate) fn configured_cost(&self, (device, port): &SwitchPort, vlan: u16) -> bool {
        self.observations
            .get(device)
            .and_then(|e| e.vlans.get(&vlan))
            .and_then(|row| row.as_ref().ok())
            .and_then(|obs| obs.ports.get(port))
            .is_some_and(|p| p.configured_cost)
    }

    /// Keep a collected role when every feasible surviving count gives
    /// the observed cost. A missing rate cannot prove this equality.
    pub(crate) fn preserves_cost(&self, end: &SwitchPort, vlan: u16) -> bool {
        let Some(evidence) = self.observations.get(&end.0) else {
            return false;
        };
        let Ok(port) = evidence.port(vlan, &end.1) else {
            return false;
        };
        port.observed
            && self.reduced_rates.get(end).is_some_and(|rate| {
                rate.cost.resolve(evidence.long_cost, port.cost) == Some(port.cost)
            })
    }

    fn observation(&self, key: &Key) -> Result<&Observation, Issue> {
        self.observations
            .get(&key.1)
            .and_then(|e| e.vlans.get(&key.0))
            .ok_or_else(|| gap(Kind::Missing, "no observation for the bridge instance", &[]))?
            .as_ref()
            .map_err(Clone::clone)
    }

    fn check_common(&self, key: &Key, obs: &Observation, node: &Node) -> Result<(), Issue> {
        let device = &key.1;
        for &vlan in self.observations[device].vlans.keys() {
            if vlan == key.0 {
                continue;
            }
            let other = (vlan, device.clone());
            let o = self.observation(&other)?;
            if let Some(issue) = self.nodes.get(&other).and_then(|n| n.gap.as_ref()) {
                return Err(issue.clone());
            }
            let same_links = self.nodes.get(&other).is_some_and(|n| {
                n.gap.is_none()
                    && n.links
                        .iter()
                        .map(|(p, (far, _))| (p, far))
                        .eq(node.links.iter().map(|(p, (far, _))| (p, far)))
            });
            if !same_links || o.mode != obs.mode {
                return Err(gap(
                    Kind::Unsupported,
                    "common tree membership differs between VLANs",
                    &o.spans,
                ));
            }
            if o.bridge != obs.bridge
                || o.root != obs.root
                || o.root_port != obs.root_port
                || o.root_cost != obs.root_cost
                || !bridge_vectors(o).eq(bridge_vectors(obs))
            {
                let mut problem = gap(
                    Kind::Contradiction,
                    "common tree observations disagree",
                    &o.spans,
                );
                problem.spans.extend_from_slice(&obs.spans);
                return Err(problem);
            }
        }
        Ok(())
    }

    fn calculate(
        &self,
        keys: &[Key],
        scenario: Option<&BTreeMap<String, DeviceScenario>>,
    ) -> Result<Tree, Issue> {
        let mut bridges = BTreeMap::new();
        let mut ends = BTreeMap::new();
        let mut unknown_costs = BTreeSet::new();
        let mut unobserved = BTreeMap::new();
        let mut mode = None;
        for key @ (vlan, device) in keys {
            let obs = self.observation(key)?;
            if obs.mode == Mode::Mst {
                return Err(gap(
                    Kind::UnsupportedMst,
                    "MST instance calculation",
                    &obs.spans,
                ));
            }
            let node = self
                .nodes
                .get(key)
                .ok_or_else(|| gap(Kind::Missing, "no bridge membership", &obs.spans))?;
            if let Some(issue) = &node.gap {
                return Err(issue.clone());
            }
            if mode.replace(obs.mode).is_some_and(|m| m != obs.mode) {
                return Err(gap(
                    Kind::Unsupported,
                    "mixed spanning tree modes",
                    &obs.spans,
                ));
            }
            if scenario.is_none()
                && let Some(row) = obs.ports.iter().find_map(|(name, row)| {
                    (!row.edge
                        && !node.links.contains_key(name)
                        && !node.routed.contains_key(name)
                        && !node.proxies.contains_key(name))
                    .then_some(row)
                })
            {
                return Err(gap(
                    Kind::Missing,
                    "observed bridge port without a matching link",
                    &row.spans,
                ));
            }
            bridges.insert(device.clone(), obs.bridge);
            for (name, (far, link)) in &node.links {
                let mut row = match self.observations[device].port(*vlan, name) {
                    Err(issue)
                        if scenario.is_some()
                            && !obs.mode.common()
                            && issue.kind == Kind::Missing
                            && issue.detail == cisco::MISSING_PORT =>
                    {
                        let mut spans = obs.spans.clone();
                        spans.extend_from_slice(link);
                        if let Some(change) = scenario.and_then(|d| d.get(device)) {
                            spans.extend(change.stp.causes(*vlan).map(|i| change.spans[i].clone()));
                        }
                        unobserved.insert((device.clone(), name.clone()), (far, spans));
                        continue;
                    }
                    row => row?,
                };
                if row.edge || (!row.observed && scenario.is_none()) {
                    return Err(gap(
                        Kind::Missing,
                        "no point-to-point port observation",
                        &row.spans,
                    ));
                }
                if let Some(change) = scenario.and_then(|d| d.get(device))
                    && change.stp.reduced(name)
                    && !row.configured_cost
                {
                    let key = (device.clone(), name.clone());
                    let Some(rate) = self.reduced_rates.get(&key) else {
                        return Err(gap(
                            Kind::Missing,
                            "port channel eligibility or cost is unknown",
                            &row.spans,
                        ));
                    };
                    row.spans.extend_from_slice(&rate.spans);
                    row.spans
                        .extend(self.observations[device].cost_source.iter().cloned());
                    if let Some(cost) = rate
                        .cost
                        .resolve(self.observations[device].long_cost, row.cost)
                    {
                        row.cost = cost;
                    } else {
                        // Only the receiving cost is missing. Eligibility
                        // has already been established independently.
                        unknown_costs.insert(key);
                    }
                }
                let mut spans = obs.spans.clone();
                spans.extend(row.spans);
                spans.extend_from_slice(link);
                if let Some(change) = scenario.and_then(|d| d.get(device)) {
                    spans.extend(change.stp.causes(*vlan).map(|i| change.spans[i].clone()));
                }
                let endpoint = Endpoint {
                    device: device.clone(),
                    port: name.clone(),
                    id: row.id,
                    cost: row.cost,
                    spans,
                };
                ends.insert((device.clone(), name.clone()), (far, endpoint));
            }
        }
        let mut links = Vec::new();
        for (port, (far, local)) in &ends {
            let Some((back, remote)) = ends.get(*far) else {
                return Err(gap(
                    Kind::Missing,
                    "missing reverse bridge link",
                    &local.spans,
                ));
            };
            if *back != port {
                return Err(gap(
                    Kind::Contradiction,
                    "bridge peers disagree",
                    &local.spans,
                ));
            }
            if port < *far {
                links.push((local.clone(), remote.clone()));
            }
        }
        let solved = if unobserved.is_empty() {
            solver::solve(&bridges, &links)
        } else {
            let mut missing = unobserved.iter();
            let (port, (other, spans)) = missing.next().unwrap();
            let Some((far, (back, remote))) = missing.next() else {
                return Err(gap(Kind::Missing, cisco::MISSING_PORT, spans));
            };
            if !unknown_costs.is_empty()
                || missing.next().is_some()
                || *other != far
                || *back != port
                || keys.iter().any(|key| !self.nodes[key].proxies.is_empty())
            {
                return Err(gap(Kind::Missing, cisco::MISSING_PORT, spans));
            }
            solver::with_unobserved_link(
                &bridges,
                &links,
                &[port.clone(), far.clone()],
                [spans.as_slice(), remote.as_slice()].concat(),
            )
        };
        let mut tree = solved.map_err(|why| match why {
            Failure::Missing => gap(Kind::Missing, "incomplete spanning tree instance", &[]),
            Failure::Contradiction => gap(
                Kind::Contradiction,
                "invalid or duplicate election identifier",
                &[],
            ),
            Failure::Limit => gap(Kind::Limit, "spanning tree work limit reached", &[]),
        })?;
        // A decision on a downstream port reports the cost to the root.
        // Its own link evidence alone cannot explain a changed uplink cost.
        if !self.reduced_rates.is_empty() {
            for key in ends.keys() {
                if let Some(rate) = self.reduced_rates.get(key) {
                    tree.channel_spans.extend_from_slice(&rate.spans);
                    if let Some(evidence) = self.observations.get(&key.0)
                        && let Some(source) = &evidence.cost_source
                    {
                        tree.channel_spans.push(source.clone());
                    }
                }
            }
            tree.channel_spans.sort();
            tree.channel_spans.dedup();
        }
        if !unknown_costs.is_empty() && !tree.retain_independent_costs(&links, &unknown_costs) {
            let spans = unknown_costs
                .iter()
                .flat_map(|key| tree.ports[key].spans.iter().cloned())
                .collect::<Vec<_>>();
            return Err(gap(
                Kind::Missing,
                "a competing spanning tree path depends on an unmeasured channel cost",
                &spans,
            ));
        }
        for key @ (vlan, device) in keys {
            for (port, proxy) in &self.nodes[key].proxies {
                let mut shared = if proxy.redirected {
                    tree.ports.remove(&proxy.primary)
                } else {
                    tree.ports.get(&proxy.primary).cloned()
                }
                .ok_or_else(|| {
                    gap(
                        Kind::Missing,
                        "vPC primary has no decision for this VLAN",
                        &proxy.spans,
                    )
                })?;
                shared.spans.extend_from_slice(&proxy.spans);
                if let Some(row) = self.observation(key)?.ports.get(port) {
                    shared.spans.extend_from_slice(&row.spans);
                }
                tree.ports.insert((device.clone(), port.clone()), shared);
            }
            for (name, evidence) in &self.nodes[key].routed {
                let mut spans = evidence.clone();
                if let Some(change) = scenario.and_then(|d| d.get(device)) {
                    spans.extend(change.stp.causes(*vlan).map(|i| change.spans[i].clone()));
                }
                tree.routed.insert((device.clone(), name.clone()), spans);
            }
        }
        if scenario.is_none() {
            for key @ (_, device) in keys {
                let obs = self.observation(key)?;
                if obs.root != tree.root
                    || obs.root_cost.is_some_and(|cost| tree.costs[device] != cost)
                    || obs.root_port.as_ref().is_some_and(|p| {
                        !tree
                            .ports
                            .get(&(device.clone(), p.clone()))
                            .is_some_and(|r| r.role == Role::Root)
                    })
                {
                    return Err(gap(
                        Kind::Contradiction,
                        "observed root or path disagrees with election",
                        &obs.spans,
                    ));
                }
                for (port, row) in &obs.ports {
                    if row.edge || self.nodes[key].routed.contains_key(port) {
                        continue;
                    }
                    let Some(result) = tree.ports.get(&(device.clone(), port.clone())) else {
                        return Err(gap(Kind::Missing, "missing port decision", &row.spans));
                    };
                    if result.forwarding != row.forwarding
                        || !self.nodes[key].proxies.contains_key(port) && result.role != row.role
                    {
                        return Err(gap(
                            Kind::Contradiction,
                            "observed port role disagrees with election",
                            &result.spans,
                        ));
                    }
                }
            }
        }
        Ok(tree)
    }

    /// Validate only components that can carry routed adjacencies. Retain
    /// the first bridge name as their identity across unchanged layers.
    pub(crate) fn validate_islands(&mut self, svis: &BTreeSet<Key>) {
        let mut seen = BTreeSet::new();
        for (seed, node) in &self.nodes {
            if seen.contains(seed) || (node.routed.is_empty() && !svis.contains(seed)) {
                continue;
            }
            let keys = self.component(seed.clone(), &mut seen);
            if let Ok(tree) = self.calculate(&keys, None)
                && let Some(first) = tree.costs.keys().next()
            {
                for key in keys {
                    self.islands.insert(key, first.clone());
                }
            }
        }
    }

    pub(crate) fn observed(&self, device: &str) -> bool {
        self.observations.contains_key(device)
    }

    pub(crate) fn island(&self, device: &str, vlan: u16, port: Option<&str>) -> Option<Key> {
        let key = (vlan, device.to_owned());
        if let Some(port) = port
            && !self.nodes.get(&key)?.routed.contains_key(port)
        {
            return None;
        }
        Some((vlan, self.islands.get(&key)?.clone()))
    }

    /// Validate each old component once. A split inherits its parent's
    /// validation. A join requires successful validation on both sides.
    pub(crate) fn resolve(
        &mut self,
        base: &Self,
        devices: &mut BTreeMap<String, DeviceScenario>,
        opaque: &BTreeSet<usize>,
        counts: &mut Counts,
    ) {
        self.proxy_survivors(base, devices);
        let affected = |(v, d): &Key| devices.get(d).is_some_and(|s| s.stp.has(*v));
        let mut old = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for seed in base.nodes.keys().filter(|k| affected(k)) {
            if seen.contains(seed) {
                continue;
            }
            let keys = base.component(seed.clone(), &mut seen);
            let validated = base.calculate(&keys, None).map(Arc::new).map_err(Arc::new);
            counts.validated += 1;
            for k in keys {
                old.insert(k, validated.clone());
            }
        }
        seen.clear();
        let mut resolved = Vec::new();
        for seed in self.nodes.keys().filter(|k| affected(k)) {
            if seen.contains(seed) {
                continue;
            }
            let keys = self.component(seed.clone(), &mut seen);
            let result = keys
                .iter()
                .try_for_each(|key @ (v, d)| {
                    let Some(change) = devices.get(d) else {
                        return Err(Arc::new(gap(
                            Kind::Missing,
                            "unknown bridge participant",
                            &[],
                        )));
                    };
                    if !change.stp.has(*v) {
                        return Err(Arc::new(gap(Kind::Missing, "incomplete change scope", &[])));
                    }
                    if let Some(i) = change.stp.causes(*v).find(|i| opaque.contains(i)) {
                        return Err(Arc::new(gap(
                            Kind::Unsupported,
                            "unhandled topology edit",
                            std::slice::from_ref(&change.spans[i]),
                        )));
                    }
                    old.get(key).cloned().unwrap_or_else(|| {
                        Err(Arc::new(gap(
                            Kind::Missing,
                            "no validated base instance",
                            &[],
                        )))
                    })?;
                    if let (Ok(before), Ok(after)) = (base.observation(key), self.observation(key))
                        && before.mode != after.mode
                    {
                        return Err(Arc::new(gap(
                            Kind::Unsupported,
                            "protocol transition",
                            &after.spans,
                        )));
                    }
                    Ok(())
                })
                .and_then(|()| {
                    self.calculate(&keys, Some(devices))
                        .map(Arc::new)
                        .map_err(Arc::new)
                });
            match &result {
                Ok(t) => {
                    counts.calculated += 1;
                    counts.ports += t.ports.len() + t.fixed.len();
                }
                Err(_) => counts.unresolved += 1,
            }
            // A cost change is not a transition into forwarding. Compare
            // the entire validated component, including blocked ports and
            // both ends of each segment, before retaining learned MACs.
            let retained = result.as_ref().is_ok_and(|after| {
                keys.iter().all(|key @ (v, d)| {
                    let before = &base.nodes[key];
                    let current = &self.nodes[key];
                    devices[d].stp.cost_only(*v)
                        && before
                            .links
                            .iter()
                            .map(|(p, (far, _))| (p, far))
                            .eq(current.links.iter().map(|(p, (far, _))| (p, far)))
                        && before.routed.keys().eq(current.routed.keys())
                        && before
                            .proxies
                            .iter()
                            .map(|(p, proxy)| (p, &proxy.primary))
                            .eq(current.proxies.iter().map(|(p, proxy)| (p, &proxy.primary)))
                }) && old[seed]
                    .as_ref()
                    .is_ok_and(|before| before.same_roles(after))
            });
            resolved.push((keys, result, retained));
        }
        for (keys, result, retained) in resolved {
            for (v, d) in keys {
                if let Some(change) = devices.get_mut(&d) {
                    let ports = change.stp.ports_mut();
                    if retained {
                        ports.retained.insert(v);
                    }
                    // A validated cut invalidates transit rows even on the
                    // failed port. Never infer this for a missing host port.
                    if result.is_ok()
                        && let Some(before) = base.nodes.get(&(v, d.clone()))
                    {
                        let after = &self.nodes[&(v, d.clone())];
                        ports.removed.extend(
                            before
                                .links
                                .keys()
                                .filter(|p| !after.links.contains_key(*p))
                                .map(|p| (v, p.clone())),
                        );
                    }
                    ports.trees.insert(v, result.clone());
                }
            }
        }
    }
}

impl Issue {
    pub(crate) fn is_mst_instance(&self) -> bool {
        self.kind == Kind::UnsupportedMst
    }

    pub(crate) fn description(&self) -> String {
        let kind = match self.kind {
            Kind::Missing => "missing evidence",
            Kind::Contradiction => "conflicting evidence",
            Kind::Unsupported | Kind::UnsupportedMst => "unsupported",
            Kind::Limit => "resource limit",
        };
        format!("{kind}: {}", self.detail)
    }
}

impl Tree {
    pub(crate) fn decision(
        &self,
        device: &str,
        port: &str,
        vlan: u16,
    ) -> Option<rsim_functions::layer2::BridgePortDecision> {
        use solver::Field;
        let key = (device.to_owned(), port.to_owned());
        if let Some(spans) = self.routed.get(&key) {
            return Some(rsim_functions::layer2::BridgePortDecision {
                forwarding: Some(true),
                reason: format!("designated port {port} forwards to a routed peer in VLAN {vlan}"),
                spans: spans.clone(),
            });
        }
        if let Some((role, spans)) = self.fixed.get(&key) {
            let role = if *role == Role::Root {
                "only root"
            } else {
                "designated root bridge"
            };
            return Some(rsim_functions::layer2::BridgePortDecision {
                forwarding: Some(true),
                reason: format!(
                    "{role} port {port} forwards in VLAN {vlan} independently of the unobserved port vector"
                ),
                spans: spans.clone(),
            });
        }
        if let Some(spans) = self.uncertain.get(&key) {
            return Some(rsim_functions::layer2::BridgePortDecision {
                forwarding: None,
                reason: format!(
                    "spanning tree on {port} in VLAN {vlan} depends on the missing path cost and sender port ID of the new link"
                ),
                spans: spans.clone(),
            });
        }
        let result = self.ports.get(&key)?;
        let role = match result.role {
            Role::Root => "root",
            Role::Designated => "designated",
            Role::Alternate => "alternate",
        };
        let field = |f| match f {
            Field::Cost => "path cost",
            Field::Sender => "sender bridge ID",
            Field::SenderPort => "sender port ID",
            Field::ReceiverPort => "receiver port ID",
        };
        let action = if result.forwarding {
            "forwards"
        } else {
            "blocks"
        };
        let mut reason = format!(
            "spanning tree {action} on {port} in VLAN {vlan} ({role} port, root {}.{:012x}, cost {}, designated by {})",
            self.root.priority,
            self.root.mac,
            self.costs
                .get(device)
                .map_or_else(|| "undetermined".into(), u32::to_string),
            field(result.designated_by)
        );
        if let Some(lost) = result.lost_by {
            reason.push_str(&format!(", lost root port election on {}", field(lost)));
        }
        let mut spans = result.spans.clone();
        if !self.channel_spans.is_empty() {
            spans.extend_from_slice(&self.channel_spans);
            spans.sort();
            spans.dedup();
        }
        Some(rsim_functions::layer2::BridgePortDecision {
            forwarding: Some(result.forwarding),
            reason,
            spans,
        })
    }
}
