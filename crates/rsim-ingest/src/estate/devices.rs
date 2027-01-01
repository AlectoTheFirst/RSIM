//! Project decoded devices into vendor configurations and protocol inputs.
//! The parsed records retain their file and VRF. Configuration edits and
//! observed link status are applied to private copies before topology joins.

use super::*;
use std::borrow::Cow;
use std::sync::Arc;

type Switch = (nxos::Config, Collected, String);

impl ParsedConfig {
    /// Apply the named physical losses to the same observation and LACP
    /// thresholds as the forwarding pass, before it edits the port config.
    pub(super) fn svi_channels(&self, down: &BTreeSet<String>) -> crate::bundles::Selection {
        match self {
            Self::Nxos(cfg, st) => {
                nxos::layer2::channels(cfg, st.bundles.as_ref(), &st.bundle_coverage, |name| {
                    let mut port = crate::bundles::Port::switch(st.interfaces.get(name));
                    port.shut |= is_down(down, name);
                    port
                })
            }
            Self::Iosxe(cfg, st) => {
                let states = st.l3.interfaces.as_ref().and_then(|r| r.as_ref().ok());
                nxos::layer2::channels(
                    &iosxe::lower::shared_config(cfg, st),
                    st.l3.bundles.as_ref(),
                    &st.l3.bundle_coverage,
                    |name| {
                        let mut port =
                            crate::bundles::Port::router(states.and_then(|m| m.get(name)));
                        port.shut |= is_down(down, name);
                        port
                    },
                )
            }
            _ => unreachable!("only NX-OS and IOS-XE use SVI autostate"),
        }
    }

    /// An up line can be blocked. Keep its evidence separate from the
    /// forwarding role, including rows that disagree on that role.
    pub(super) fn svi_observation(&self, port: &str, vlan: u16) -> SviObservation {
        let key = (port.to_owned(), vlan);
        let mut obs = SviObservation::default();
        match self {
            Self::Nxos(_, st) => {
                if let Some(row) = st.interfaces.get(port) {
                    obs.oper = row.oper_up;
                    obs.spans.extend(row.span.clone());
                }
                if let Some(conflict) = st.stp_conflicts.get(&key) {
                    obs.spans.extend_from_slice(conflict);
                } else if let Some((state, span)) = st.stp.as_ref().and_then(|m| m.get(&key)) {
                    obs.forwarding = *state;
                    obs.spans.push(span.clone());
                } else {
                    obs.missing = st.stp_unread.is_none();
                }
            }
            Self::Iosxe(_, st) => {
                use iosxe::state::StpState;
                if let Some(row) = st
                    .l3
                    .interfaces
                    .as_ref()
                    .and_then(|r| r.as_ref().ok())
                    .and_then(|m| m.get(port))
                {
                    obs.oper = row.oper_up;
                    obs.spans.push(row.span.clone());
                }
                if let Some((state, span)) = st
                    .stp
                    .as_ref()
                    .and_then(|r| r.as_ref().ok())
                    .and_then(|m| m.get(&key))
                {
                    obs.spans.push(span.clone());
                    match state {
                        StpState::Forwarding => obs.forwarding = Some(true),
                        StpState::NotForwarding => obs.forwarding = Some(false),
                        StpState::Conflict(other) => obs.spans.push(other.clone()),
                        StpState::Unknown(_) => {}
                    }
                } else {
                    obs.missing = !matches!(st.stp, Some(Err(_)));
                }
            }
            _ => unreachable!("only NX-OS and IOS-XE use SVI autostate"),
        }
        obs
    }
}

/// All lowerings within a pass share these state records. The collected
/// OSPF database stays separate from the computed database of the pass.
#[derive(Default)]
pub(super) struct Local {
    pub routers: BTreeMap<String, Router>,
    pub switches: BTreeMap<String, Switch>,
    pub xr: BTreeMap<String, (iosxr::Config, String, Sections)>,
    pub xe: BTreeMap<String, (iosxe::Config, String)>,
    pub ios_ospf: BTreeMap<String, crate::ospf::DeviceOspf>,
    pub vendor_states: States,
    /// The first lowering depends only on the parsed input for these
    /// devices. A source change, interface outage or added port invalidates it.
    pub pristine: BTreeSet<String>,
}

impl Local {
    /// Preserve the observed automatic cost when a cable loss leaves
    /// exactly the same active bandwidth. A one-ended cut with no local
    /// member identity cannot justify that inference.
    pub(super) fn channel_rate(
        &self,
        device: &str,
        channel: &str,
        bandwidths: &BTreeMap<String, Option<u64>>,
        down: &BTreeSet<String>,
    ) -> Option<nxos::state::ChannelRate> {
        if let Some((cfg, ..)) = self.switches.get(device) {
            return nxos::state::surviving_rate(
                cfg,
                &self.vendor_states.nxos[device],
                bandwidths,
                channel,
                down,
            );
        }
        let kbps = bandwidths.get(channel).copied().flatten()?;
        let (state, ports, xe): (_, BTreeSet<_>, _) = if let Some((cfg, _)) = self.xe.get(device) {
            let number = channel
                .to_ascii_lowercase()
                .strip_prefix("port-channel")?
                .parse::<u32>()
                .ok()?;
            let ports = cfg
                .interfaces
                .iter()
                .filter(|i| i.channel_group.is_some_and(|(n, _)| n == number))
                .map(|i| &i.name)
                .collect();
            (&self.vendor_states.iosxe[device].l3, ports, true)
        } else {
            let (cfg, ..) = self.xr.get(device)?;
            let number = channel.strip_prefix("Bundle-Ether")?.parse::<u32>().ok()?;
            let ports = cfg
                .interfaces
                .iter()
                .filter(|i| i.bundle.is_some_and(|(n, _)| n == number))
                .map(|i| &i.name)
                .collect();
            (&self.vendor_states.iosxr[device], ports, false)
        };
        let group = state.bundle_coverage.groups.get(channel)?;
        let rows = state.bundles.as_ref()?.as_ref().ok()?;
        if group.conflict
            || group.up == Some(false)
            || rows
                .iter()
                .any(|(name, m)| m.aggregate == channel && !ports.contains(name))
        {
            return None;
        }
        let observations = state.interfaces.as_ref()?.as_ref().ok()?;
        let mut spans = group.spans.clone();
        let mut measured = crate::bundles::Rates::default();
        for port in ports {
            let member = rows.get(port).filter(|m| m.aggregate == channel)?;
            if member.bundled == Some(false) && !member.standby() {
                continue;
            }
            let status = observations.get(port)?;
            if status.admin_down || status.oper_up != Some(true) {
                return None;
            }
            spans.push(status.span.clone());
            let (priority, rate) = group.rates.get(port).copied().unwrap_or_default();
            if member.standby() {
                measured.standby.insert(port.clone(), (priority, rate));
            } else if member.bundled == Some(true) {
                measured.active.insert(port.clone(), rate);
            } else {
                return None;
            }
        }
        if xe {
            // NCS 520 IOS XE 17, EtherChannel Guidelines. Every LAN
            // port in a channel runs at the same speed. Compare occupied
            // slots without treating configured bandwidth as wire speed.
            let lost = measured.active.keys().filter(|p| down.contains(*p)).count();
            let ready = measured
                .standby
                .keys()
                .filter(|p| !down.contains(*p))
                .count();
            if measured.active.is_empty()
                || lost > ready
                || (lost == 0 && ready == measured.standby.len())
            {
                return None;
            }
        } else {
            let before = measured
                .active
                .values()
                .try_fold(0_u64, |sum, rate| sum.checked_add((*rate)?))?;
            let (lower, upper) = measured.remaining(down)?;
            if before == 0 || lower != before || upper != Some(before) {
                return None;
            }
        }
        Some(nxos::state::ChannelRate {
            kbps,
            unchanged: true,
            spans,
        })
    }
}

impl ScenarioPlan {
    /// Compare the final edit with the original input, before applying
    /// either endpoint's shutdown state or any cost layer.
    fn ospf_exits(&mut self, parsed: &BTreeMap<String, Arc<Parsed>>) {
        use crate::scenario::{ExitEvidence, OspfExits};
        if !self.ospf.is_empty() || !self.ospf_gaps.is_empty() {
            return;
        }
        if let Some([a, b]) = self.only_cables.first() {
            if let (Some(left), Some(right)) = (parsed.get(&a.0), parsed.get(&b.0))
                && let Some(changes) = OspfExits::cables(&left.ospf, &right.ospf, &self.only_cables)
            {
                for (end, change) in [a, b].into_iter().zip(changes) {
                    if let Some(local) = self.devices.get_mut(&end.0) {
                        local.exits = Some(ExitEvidence::ospf(change));
                    }
                }
            }
        } else if self.only_costs
            && let Some(first) = self.costs.first()
            && self.costs.iter().all(|edit| edit.end.0 == first.end.0)
            && let Some(local) = self.devices.get_mut(&first.end.0)
            && let Some(input) = parsed.get(&first.end.0)
        {
            // A later layer replaces the earlier cost on the same interface.
            let costs = self
                .costs
                .iter()
                .map(|edit| (edit.end.1.as_str(), edit.cost))
                .collect();
            local.exits = OspfExits::of(&input.ospf, costs).map(ExitEvidence::ospf);
        }
    }
}

/// Controller sections are consumed by the first lowering, before the
/// topology join. They are never retained in a local device's parse cache.
#[derive(Default)]
pub(super) struct Managed {
    pub sites: Vec<(String, Sections)>,
    pub enterprises: Vec<(String, Sections)>,
    pub accounts: Vec<(String, Sections)>,
    pub clusters: Vec<(String, Sections)>,
}

/// Link and gateway evidence independent of the protocol solver.
#[derive(Default)]
pub(super) struct Evidence {
    pub branches: Vec<(String, Sections, BTreeMap<String, DeviceFacts>)>,
    pub inventory_sites: BTreeMap<String, String>,
    pub other_names: BTreeMap<String, Vec<String>>,
    pub ha_settings: BTreeMap<String, HaSetting>,
    pub link_mtu: BTreeMap<(String, String), u64>,
    pub gateway_groups: BTreeMap<String, crate::scenario::fhrp::DeviceGroups>,
    pub unavailable_gateways: BTreeSet<String>,
    pub skipped_addresses: BTreeSet<IpAddr>,
    pub gateway_causes: BTreeMap<IpAddr, String>,
    pub unavailable: BTreeMap<String, Unavailable>,
    pub down_ports: BTreeMap<String, BTreeSet<String>>,
}

/// Layer targets must account for both physical devices and the devices
/// discovered inside each controller. OSPF keeps the prior passive state.
#[derive(Default)]
pub(super) struct Targets {
    pub off: BTreeSet<String>,
    pub found: BTreeSet<(String, String)>,
    pub ospf_seen: BTreeMap<(String, String), bool>,
    pub cost_seen: BTreeSet<(String, String)>,
}

#[derive(Default)]
pub(super) struct Prepared {
    pub local: Local,
    pub managed: Managed,
    pub evidence: Evidence,
    pub targets: Targets,
    pub listeners: BTreeMap<String, Arc<Parsed>>,
    pub bgp_hidden: BTreeMap<String, bool>,
    pub ospf_in: BTreeMap<String, rsim_routing::ospf::build::RouterInput>,
    pub bgp_in: stages::BgpSources,
}

pub(super) struct DevicePass<'a> {
    pub plan: &'a mut Plan,
    pub patches: &'a Patches,
    pub sessions: &'a BTreeMap<String, SessionSections>,
    pub parser: stages::Parser<'a>,
    pub covered: CoverageReuse,
}

// The vendor parser has consumed the configuration and the original RIB
// sections. A pass still mutates the OSPF databases. VyOS and NX-OS also
// need the rest of their collected rows. Only the IOS-XR base summary
// reads a raw section again, to compute bundle capacity.
enum Projection {
    Vyos(String, String, Collected),
    Nxos(String, Collected),
    Ios(String, String, Option<crate::ospf::DeviceOspf>, Sections),
    Other(Input),
}

impl Projection {
    fn from_input(input: Cow<'_, Input>) -> Self {
        match input {
            Cow::Owned(Input::Vyos {
                name,
                file,
                collected,
                ..
            }) => Self::Vyos(name, file, collected),
            Cow::Borrowed(Input::Vyos {
                name,
                file,
                collected,
                ..
            }) => Self::Vyos(name.clone(), file.clone(), collected.clone()),
            Cow::Owned(Input::Nxos {
                file, collected, ..
            }) => Self::Nxos(file, collected),
            Cow::Borrowed(Input::Nxos {
                file, collected, ..
            }) => Self::Nxos(file.clone(), collected.clone()),
            Cow::Owned(Input::Iosxe {
                name,
                file,
                collected,
                ..
            }) => Self::Ios(name, file, collected.ospf, Sections::new()),
            Cow::Owned(Input::Iosxr {
                name,
                file,
                collected,
                mut sections,
                ..
            }) => {
                sections.retain(|name, _| name == "bundle_members");
                Self::Ios(name, file, collected.ospf, sections)
            }
            Cow::Borrowed(Input::Iosxe {
                name,
                file,
                collected,
                ..
            }) => Self::Ios(
                name.clone(),
                file.clone(),
                collected.ospf.clone(),
                Sections::new(),
            ),
            Cow::Borrowed(Input::Iosxr {
                name,
                file,
                collected,
                sections,
                ..
            }) => {
                let members = sections
                    .get_key_value("bundle_members")
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .into_iter()
                    .collect();
                Self::Ios(name.clone(), file.clone(), collected.ospf.clone(), members)
            }
            other => Self::Other(other.into_owned()),
        }
    }
}

impl DevicePass<'_> {
    pub(super) fn prepare<'a>(
        mut self,
        inputs: impl Iterator<Item = Cow<'a, Input>>,
        e: &mut Estate,
    ) -> Prepared {
        let mut out = Prepared::default();
        if let Plan::Scenario(sc) = &*self.plan {
            out.targets.off.clone_from(&sc.off);
        }
        let mut parsed_of = BTreeMap::new();
        for (index, input) in inputs.enumerate() {
            if let Input::Vyos {
                name, collected, ..
            }
            | Input::Nxos {
                name, collected, ..
            }
            | Input::Iosxr {
                name, collected, ..
            }
            | Input::Iosxe {
                name, collected, ..
            } = input.as_ref()
            {
                for (interface, m) in &collected.link_mtu {
                    out.evidence
                        .link_mtu
                        .insert((name.clone(), interface.clone()), *m);
                }
                if matches!(collected.lldp, Some(Err(_))) {
                    e.unread_sections
                        .entry(name.clone())
                        .or_default()
                        .insert("lldp".into());
                }
            }

            let own = input
                .device()
                .filter(|d| !self.patches.contains_key(*d) && !self.plan.is_added_device(d));
            // A completed membership is specific to this scenario pass.
            // It must never enter a held parser or reuse a base lowering.
            let assigned = match (&*self.plan, input.device()) {
                (Plan::Scenario(sc), Some(d)) => sc.members.get(d).cloned(),
                _ => None,
            };
            let parsed = self.parser.parse(index, &input, self.patches, own);
            let own = own.filter(|_| assigned.is_none());
            let parsed = assigned.map(Ok).or(parsed);
            if let Some(Ok(p)) = &parsed {
                parsed_of.insert(p.name.clone(), p.clone());
            }
            let original = own.is_some();
            #[cfg(feature = "routing-metrics")]
            if let Cow::Borrowed(source) = &input {
                super::pass_inputs::record_borrowed(source);
            }
            match Projection::from_input(input) {
                Projection::Vyos(name, file, collected) => {
                    self.vyos(&mut out, e, name, file, collected, parsed);
                }
                Projection::Nxos(file, collected) => {
                    if let Some(Ok(p)) = parsed {
                        self.nxos(&mut out, e, &p, file, collected, original);
                    }
                }
                Projection::Ios(name, file, ospf, sections) => {
                    if let Some(o) = ospf {
                        out.local.ios_ospf.insert(name, o);
                    }
                    if let Some(Ok(p)) = parsed {
                        match &p.config {
                            ParsedConfig::Iosxr(..) => {
                                self.iosxr(&mut out, e, &p, file, sections, original)
                            }
                            ParsedConfig::Iosxe(..) => self.iosxe(&mut out, e, &p, file, original),
                            _ => unreachable!("IOS input has a matching vendor parser"),
                        }
                    }
                }
                Projection::Other(input) => match input {
                    Input::Vyos { .. }
                    | Input::Nxos { .. }
                    | Input::Iosxr { .. }
                    | Input::Iosxe { .. } => unreachable!("router inputs have a vendor projection"),
                    Input::Unifi { name, sections } => {
                        e.vendors.insert(name.clone(), "unifi".into());
                        out.managed.sites.push((name, sections))
                    }
                    Input::Velocloud { name, sections } => {
                        e.vendors.insert(name.clone(), "velocloud".into());
                        out.managed.enterprises.push((name, sections))
                    }
                    Input::Equinix { name, sections } => {
                        e.vendors.insert(name.clone(), "equinix".into());
                        out.managed.accounts.push((name, sections))
                    }
                    Input::Pve { name, sections } => {
                        e.vendors.insert(name.clone(), "pve".into());
                        out.managed.clusters.push((name, sections))
                    }
                    Input::Infrahub {
                        name,
                        sections,
                        facts,
                    } => out.evidence.branches.push((name, sections, facts)),
                    Input::Site { name, site } => {
                        out.evidence.inventory_sites.insert(name, site);
                    }
                    Input::Names {
                        name,
                        other_names: names,
                    } => {
                        out.evidence.other_names.insert(name, names);
                    }
                    Input::Ha { name, ha } => {
                        out.evidence.ha_settings.insert(name, ha);
                    }
                    Input::Unavailable(mut device) => {
                        let name = device.name.clone();
                        if !device.groups.is_empty() && !matches!(self.plan, Plan::Snapshot) {
                            out.evidence.unavailable_gateways.insert(name.clone());
                            out.evidence
                                .gateway_groups
                                .insert(name.clone(), std::mem::take(&mut device.groups));
                        }
                        out.evidence
                            .skipped_addresses
                            .extend(device.addresses.iter().copied());
                        e.notes
                            .entry(name.clone())
                            .or_default()
                            .push(device.detail.clone());
                        e.vendors.insert(name.clone(), device.vendor.clone());
                        for &ip in &device.addresses {
                            out.evidence
                                .gateway_causes
                                .insert(ip, device.detail.clone());
                        }
                        out.evidence.unavailable.insert(name, device);
                    }
                    Input::Skipped { name, addresses } => {
                        for ip in addresses {
                            out.evidence.skipped_addresses.insert(ip);
                            out.evidence
                                .gateway_causes
                                .insert(ip, format!("{name}: configuration unavailable"));
                        }
                    }
                },
            }
        }
        if let Plan::Scenario(sc) = self.plan {
            sc.ospf_exits(&parsed_of);
        }
        (e.parsed, e.reused.parsed) = self.parser.finish();
        e.covered = self.covered.kept.unwrap_or_default();

        // The parsed sections of each NX-OS, IOS-XR and IOS-XE device, for each
        // of its lowerings in the pass.
        let vendor_states = &mut out.local.vendor_states;

        for (d, p) in parsed_of {
            if p.peer_config().has_listeners() && !self.plan.off(&d) {
                out.listeners.insert(d.clone(), p.clone());
            }
            match &p.config {
                ParsedConfig::Vyos(_) => {}
                ParsedConfig::Nxos(_, st) => _ = vendor_states.nxos.insert(d, st.clone()),
                ParsedConfig::Iosxr(_, st) => _ = vendor_states.iosxr.insert(d, st.clone()),
                ParsedConfig::Iosxe(_, st) => _ = vendor_states.iosxe.insert(d, st.clone()),
            }
        }
        vendor_states.unread_sections(&mut e.unread_sections);

        out
    }

    /// Apply the interface state used by every Cisco summary and the
    /// corresponding gateway election. The profile supplies SVI defaults
    /// before this step. Only unmodified devices can reuse summaries.
    fn cisco_links<'a>(
        &mut self,
        out: &mut Prepared,
        p: &Parsed,
        names: impl Iterator<Item = &'a String>,
        original: bool,
    ) -> Option<BTreeSet<String>> {
        self.plan.all_down(&p.name, names);
        let down = self.plan.down(&p.name);
        self.plan.gateway_groups(
            &mut out.evidence.gateway_groups,
            &p.name,
            &p.doc.root,
            down.is_some(),
        );
        if original && down.is_none() && self.plan.added_ports(&p.name).is_empty() {
            out.local.pristine.insert(p.name.clone());
        }
        down
    }

    fn ospf(
        &self,
        targets: &mut Targets,
        name: &str,
        cfg: &mut rsim_routing::ospf::config::RouterConfig,
        down: Option<&BTreeSet<String>>,
    ) {
        if let Some(down) = down {
            crate::scenario::down_ospf(cfg, down);
        }
        self.plan.passive(name, cfg, &mut targets.ospf_seen);
        self.plan.costs(name, cfg, &mut targets.cost_seen);
    }

    /// The classification and the unread stanzas use the parse that
    /// supplied the routing input, including its set of observed VRFs.
    fn report<'a>(
        &mut self,
        e: &'a mut Estate,
        p: &Parsed,
        vendor: &str,
        hidden: bool,
        read: &BTreeSet<u32>,
        unread: Unread,
    ) -> &'a Coverage {
        let (coverage, unread) =
            self.covered
                .of(p, self.parser.reused(&p.name), hidden, read, unread);
        e.unread.insert(p.name.clone(), unread);
        e.vendors.insert(p.name.clone(), vendor.into());
        e.coverage.insert(p.name.clone(), coverage);
        &e.coverage[&p.name]
    }

    fn vyos(
        &mut self,
        out: &mut Prepared,
        e: &mut Estate,
        name: String,
        file: String,
        mut col: Collected,
        parsed: Option<Result<Arc<Parsed>, String>>,
    ) {
        // A fresh kernel address can be a DHCP lease absent from
        // the config. Even a port without enough state to forward
        // still identifies an internal next hop.
        out.evidence.skipped_addresses.extend(
            col.addresses
                .iter()
                .filter_map(|row| address_of(&row.prefix)),
        );
        for &ip in &col.retained_addresses {
            out.evidence.skipped_addresses.insert(ip);
            out.evidence
                .gateway_causes
                .insert(ip, format!("{name}: address observation is stale"));
        }
        let p = match parsed {
            Some(Ok(p)) => p,
            Some(Err(_)) => {
                let failed = Unavailable::malformed(&name, &col);
                for &ip in &failed.addresses {
                    out.evidence.skipped_addresses.insert(ip);
                    out.evidence
                        .gateway_causes
                        .insert(ip, failed.detail.clone());
                }
                e.notes
                    .entry(name.clone())
                    .or_default()
                    .push(failed.detail.clone());
                e.vendors.insert(name.clone(), failed.vendor.clone());
                out.evidence.unavailable.insert(name, failed);
                return;
            }
            None => return,
        };
        let p = p.as_ref();
        let doc = &p.doc;
        out.evidence
            .skipped_addresses
            .extend(unavailable::vrrp_addresses(&doc.root));
        let hidden = match self.covered.held(&name, self.parser.reused(&name)) {
            Some(c) => c.hidden,
            None => {
                let vrfs = RouteTables::uniform(false, vyos::dynamic_vrfs(doc));
                peers_hidden(doc, &self.parser.rules.get(CoverageProfile::Vyos, vrfs))
            }
        };
        out.bgp_hidden.insert(name.clone(), hidden);
        let ParsedConfig::Vyos(cfg) = &p.config else {
            return;
        };
        let mut cfg = cfg.clone();
        if !self.patches.contains_key(&name)
            && let Some(observed) = self
                .sessions
                .get(&name)
                .and_then(|s| s.get(rsim_store::transport::WIREGUARD))
        {
            let notes = vyos::wireguard::apply(&mut cfg, observed.answer());
            e.notes.entry(name.clone()).or_default().extend(notes);
        }
        e.notes
            .entry(name.clone())
            .or_default()
            .extend(col.unread_notes());
        if self.plan.is_added_device(&name) && col.links.is_empty() {
            let src = source(self.patches, &name, &file);
            for i in &cfg.interfaces {
                if i.disabled || i.kind != vyos::config::Kind::Ethernet || i.name.contains('.') {
                    continue;
                }
                col.links.push(collected::LinkRow {
                    interface: i.name.as_str().into(),
                    mac: Some(Typed::new(&format!(
                        "{:?}",
                        crate::scenario::synthetic_mac(&name, &i.name)
                    ))),
                    admin_up: None,
                    oper_state: None,
                    parent: None,
                    vlan: None,
                    span: src.span(i.lines.first.max(1), i.lines.last.max(i.lines.first).max(1)),
                });
            }
        }
        for i in vyos::lower::disable_down_links(&mut cfg, &col.links) {
            e.notes.entry(name.clone()).or_default().push(format!(
                "{i}: the link is not up, interface lowered as disabled"
            ));
        }
        self.plan
            .all_down(&name, cfg.interfaces.iter().map(|i| &i.name));
        let down = self.plan.down(&name);
        if let Some(down) = &down {
            // A PPPoE interface goes down with its underlay.
            let mut gone = BTreeSet::new();
            for i in &mut cfg.interfaces {
                let under = i
                    .source_interface
                    .as_deref()
                    .is_some_and(|s| is_down(down, s));
                if is_down(down, &i.name) || under {
                    i.disabled = true;
                    out.targets.found.insert((name.clone(), i.name.clone()));
                    gone.insert(i.name.clone());
                }
            }
            self.plan.add_down(&name, gone);
        }
        let down = self.plan.down(&name);
        let mut ospf_cfg = p.ospf.clone();
        self.ospf(&mut out.targets, &name, &mut ospf_cfg, down.as_ref());
        let ifaces: Vec<ospf_inputs::Iface> = cfg
            .interfaces
            .iter()
            .map(|i| ospf_inputs::Iface {
                name: i.name.clone(),
                vrf: i.vrf.clone().unwrap_or_else(|| "default".into()),
                up: !i.disabled,
                loopback: matches!(
                    i.kind,
                    vyos::config::Kind::Loopback | vyos::config::Kind::Dummy
                ),
                addresses: i
                    .addresses
                    .iter()
                    .filter_map(|a| ospf_inputs::address(a))
                    .collect(),
            })
            .collect();
        let statics = vyos_statics(&cfg.static_routes);
        let mut input = ospf_inputs::router_input(
            ospf_cfg,
            rsim_routing::Platform::FrrTraditional,
            &ifaces,
            &statics,
            p.default_seeds(self.plan),
            p.bandwidths.clone(),
        );
        vyos::ospf_config::apply_timers(doc, &mut input);
        input
            .default_route_unknown
            .extend(p.defaults_unknown.iter().cloned());
        out.ospf_in.insert(name.clone(), input);
        let coverage = self.report(e, p, "vyos", hidden, &cfg.read, vyos::unread);
        vyos::config::set_unhandled(&mut cfg, &coverage.at);
        let bgp = self.plan.bgp(&name, p.bgp.clone());
        // Every VyOS VRF uses the same system profile. Both FRR
        // profiles use the same distance for an unresolved route.
        let platform = bgp
            .processes
            .first()
            .and_then(|p| p.platform)
            .unwrap_or(rsim_routing::Platform::FrrTraditional);
        out.bgp_in
            .insert(name.clone(), (platform, bgp, p.collected_bgp.clone()));
        let not_up = cfg.interfaces.iter().filter(|i| i.disabled);
        out.evidence
            .down_ports
            .insert(name.clone(), not_up.map(|i| i.name.clone()).collect());
        out.local.routers.insert(name, Router { cfg, col, file });
    }

    fn nxos(
        &mut self,
        out: &mut Prepared,
        e: &mut Estate,
        p: &Parsed,
        file: String,
        col: Collected,
        original: bool,
    ) {
        let name = p.name.clone();
        let doc = &p.doc;
        let hidden = match self.covered.held(&name, self.parser.reused(&name)) {
            Some(c) => c.hidden,
            None => {
                // Without collected rows, every named VRF and every
                // shared routing line has the same unhandled state.
                peers_hidden(
                    doc,
                    &self
                        .parser
                        .rules
                        .get(CoverageProfile::Nxos, RouteTables::default()),
                )
            }
        };
        out.bgp_hidden.insert(name.clone(), hidden);
        let ParsedConfig::Nxos(cfg, st) = &p.config else {
            return;
        };
        let mut cfg = cfg.clone();
        if matches!(&*self.plan, Plan::Scenario(sc) if !sc.added.is_empty()) {
            for i in &cfg.interfaces {
                self.plan.added_switch_port(
                    &name,
                    &i.name,
                    i.mode,
                    i.access_vlan,
                    i.allowed.as_deref(),
                );
            }
        }
        e.notes
            .entry(name.clone())
            .or_default()
            .extend(col.unread_notes());
        self.plan.svi_down(
            p,
            cfg.interfaces.iter().map(|i| &i.name),
            cfg.default_autostate.unwrap_or(true),
            |v| cfg.segments.contains_key(&v),
        );
        let down = self.cisco_links(out, p, cfg.interfaces.iter().map(|i| &i.name), original);
        if let Some(down) = &down {
            for i in &mut cfg.interfaces {
                if down.contains(&i.name) {
                    out.targets.found.insert((name.clone(), i.name.clone()));
                }
                if is_down(down, &i.name) {
                    i.admin_up = Some(false);
                }
            }
        }
        let not_up = cfg.interfaces.iter().filter(|i| {
            let s = st.interfaces.get(&i.name);
            i.admin_up.or(s.and_then(|s| s.admin_up)) == Some(false)
                || s.and_then(|s| s.oper_up) == Some(false)
        });
        out.evidence
            .down_ports
            .insert(name.clone(), not_up.map(|i| i.name.clone()).collect());
        let mut ospf_cfg = match &down {
            Some(_) => nxos::ospf_config::read(doc, &cfg, source(self.patches, &name, &file)),
            None => p.ospf.clone(),
        };
        self.ospf(&mut out.targets, &name, &mut ospf_cfg, down.as_ref());
        let mut input = ospf_inputs::router_input(
            ospf_cfg,
            rsim_routing::Platform::Nxos,
            &cisco_ifaces(cfg.interfaces.iter().map(|i| {
                (
                    i.name.as_str(),
                    i.vrf.clone(),
                    !out.evidence.down_ports[&name].contains(&i.name),
                    i.addresses.iter().map(|a| a.prefix.as_str()).collect(),
                    i.ipv6.iter().map(|(a, _)| a.as_str()).collect(),
                )
            })),
            &cisco_statics(&cfg.static_routes),
            p.default_seeds(self.plan),
            p.bandwidths.clone(),
        );
        nxos::ospf_config::default_maps(doc, source(self.patches, &name, &file), &mut input);
        input
            .default_route_unknown
            .extend(p.defaults_unknown.iter().cloned());
        out.ospf_in.insert(name.clone(), input);
        out.bgp_in.insert(
            name.clone(),
            (
                rsim_routing::Platform::Nxos,
                self.plan.bgp(&name, p.bgp.clone()),
                p.collected_bgp.clone(),
            ),
        );
        self.report(e, p, "nxos", hidden, &cfg.read, nxos::unread);
        out.local.switches.insert(name, (cfg, col, file));
    }

    fn iosxr(
        &mut self,
        out: &mut Prepared,
        e: &mut Estate,
        p: &Parsed,
        file: String,
        sections: Sections,
        original: bool,
    ) {
        let name = p.name.clone();
        let doc = &p.doc;
        let hidden = match self.covered.held(&name, self.parser.reused(&name)) {
            Some(c) => c.hidden,
            None => {
                let vrfs = RouteTables::uniform(false, iosxr::dynamic_vrfs(doc));
                peers_hidden(doc, &self.parser.rules.get(CoverageProfile::Iosxr, vrfs))
            }
        };
        out.bgp_hidden.insert(name.clone(), hidden);
        let ParsedConfig::Iosxr(cfg, st) = &p.config else {
            return;
        };
        let mut cfg = cfg.clone();
        let down = self.cisco_links(out, p, cfg.interfaces.iter().map(|i| &i.name), original);
        if let Some(down) = &down {
            for i in &mut cfg.interfaces {
                if down.contains(&i.name) {
                    out.targets.found.insert((name.clone(), i.name.clone()));
                }
                if is_down(down, &i.name) {
                    i.shutdown = true;
                }
            }
        }
        let mut ospf_cfg = match &down {
            Some(_) => iosxr::ospf_router_config(&cfg, source(self.patches, &name, &file)),
            None => p.ospf.clone(),
        };
        self.ospf(&mut out.targets, &name, &mut ospf_cfg, down.as_ref());
        let states = st.interfaces.as_ref().and_then(|rows| rows.as_ref().ok());
        let up = |interface: &str| {
            states
                .and_then(|rows| rows.get(interface))
                .is_none_or(|row| row.oper_up != Some(false) && !row.admin_down)
        };
        out.ospf_in.insert(
            name.clone(),
            ospf_inputs::router_input(
                ospf_cfg,
                rsim_routing::Platform::Iosxr,
                &cisco_ifaces(cfg.interfaces.iter().map(|i| {
                    (
                        i.name.as_str(),
                        i.vrf.as_ref().map(|v| v.0.clone()),
                        !i.shutdown && up(&i.name),
                        i.addresses.iter().map(|a| a.prefix.as_str()).collect(),
                        i.ipv6.iter().map(|(a, _)| a.as_str()).collect(),
                    )
                })),
                &cisco_statics(&cfg.static_routes),
                p.default_seeds(self.plan),
                p.bandwidths.clone(),
            ),
        );
        out.bgp_in.insert(
            name.clone(),
            (
                rsim_routing::Platform::Iosxr,
                self.plan.bgp(&name, p.bgp.clone()),
                p.collected_bgp.clone(),
            ),
        );
        self.report(e, p, "iosxr", hidden, &cfg.read, iosxr::unread);
        let not_up = cfg.interfaces.iter().filter(|i| i.shutdown);
        out.evidence
            .down_ports
            .insert(name.clone(), not_up.map(|i| i.name.clone()).collect());
        out.local.xr.insert(name, (cfg, file, sections));
    }

    fn iosxe(
        &mut self,
        out: &mut Prepared,
        e: &mut Estate,
        p: &Parsed,
        file: String,
        original: bool,
    ) {
        let name = p.name.clone();
        let (doc, table) = (&p.doc, &p.table);
        let hidden = match self.covered.held(&name, self.parser.reused(&name)) {
            Some(c) => c.hidden,
            None => {
                let vrfs = RouteTables::uniform(false, iosxe::dynamic_vrfs(doc));
                peers_hidden(doc, &self.parser.rules.get(CoverageProfile::Iosxe, vrfs))
            }
        };
        out.bgp_hidden.insert(name.clone(), hidden);
        let ParsedConfig::Iosxe(cfg, st) = &p.config else {
            return;
        };
        let mut cfg = cfg.clone();
        if matches!(&*self.plan, Plan::Scenario(sc) if !sc.added.is_empty()) {
            for i in &cfg.interfaces {
                self.plan.added_switch_port(
                    &name,
                    &i.name,
                    i.mode,
                    i.access_vlan,
                    i.allowed.as_deref(),
                );
            }
        }
        self.plan
            .svi_down(p, cfg.interfaces.iter().map(|i| &i.name), true, |_| false);
        let down = self.cisco_links(out, p, cfg.interfaces.iter().map(|i| &i.name), original);
        if let Some(down) = &down {
            for i in &mut cfg.interfaces {
                if down.contains(&i.name) {
                    out.targets.found.insert((name.clone(), i.name.clone()));
                }
                if is_down(down, &i.name) {
                    i.admin_up = Some(false);
                }
            }
        }
        let src = source(self.patches, &name, &file);
        let assigned = iosxe::lower::apply_assignments(&mut cfg, st, src);
        let mut ospf_cfg = if assigned || down.is_some() {
            iosxe::router_config(src, doc, &cfg, table)
        } else {
            p.ospf.clone()
        };
        self.ospf(&mut out.targets, &name, &mut ospf_cfg, down.as_ref());
        let states = st
            .l3
            .interfaces
            .as_ref()
            .and_then(|rows| rows.as_ref().ok());
        let up = |interface: &str| {
            states
                .and_then(|rows| rows.get(interface))
                .is_none_or(|row| row.oper_up != Some(false) && !row.admin_down)
        };
        out.ospf_in.insert(
            name.clone(),
            ospf_inputs::router_input(
                ospf_cfg,
                rsim_routing::Platform::Iosxe,
                &cisco_ifaces(cfg.interfaces.iter().map(|i| {
                    (
                        i.name.as_str(),
                        i.vrf.as_ref().map(|v| v.0.clone()),
                        i.admin_up != Some(false) && up(&i.name),
                        i.addresses.iter().map(|a| a.prefix.as_str()).collect(),
                        i.ipv6.iter().map(|(a, _)| a.as_str()).collect(),
                    )
                })),
                &cisco_statics(&cfg.static_routes),
                p.default_seeds(self.plan),
                p.bandwidths.clone(),
            ),
        );
        self.report(e, p, "iosxe", hidden, &cfg.read, iosxe::unread);
        out.bgp_in.insert(
            name.clone(),
            (
                rsim_routing::Platform::Iosxe,
                self.plan.bgp(&name, p.bgp.clone()),
                p.collected_bgp.clone(),
            ),
        );
        let not_up = cfg.interfaces.iter().filter(|i| i.admin_up == Some(false));
        out.evidence
            .down_ports
            .insert(name.clone(), not_up.map(|i| i.name.clone()).collect());
        out.local.xe.insert(name, (cfg, file));
    }
}

#[cfg(test)]
mod tests;
