//! Initial lowering produces the local ports and identities used for
//! topology. A gateway election or link join belongs to the next stage.
//! Controller records are consumed once and contribute no retained cache.

use super::*;
use devices::{Evidence, Local, Managed, Targets};
use rsim_functions::VendorProfile;

pub(super) struct Profiles {
    pub nx_profile: VendorProfile,
    pub xr_profile: VendorProfile,
    pub xe_profile: VendorProfile,
    pub pve_profile: VendorProfile,
}

impl Profiles {
    pub(super) fn new() -> Self {
        Self {
            nx_profile: nxos::profile(),
            xr_profile: iosxr::profile(),
            xe_profile: iosxe::profile(),
            pve_profile: pve::profile(),
        }
    }
}

#[derive(Default)]
pub(super) struct Initial {
    pub summaries: BTreeMap<String, Summary>,
    pub next_hops: BTreeSet<IpAddr>,
    pub device_macs: BTreeSet<rsim_core::Mac>,
    pub macs_unknown: Vec<crate::links::UnknownMac>,
    pub ents: Vec<velocloud::Enterprise>,
    pub fabric_accounts: Vec<(String, equinix::Account)>,
    pub fabric_macs: Vec<(String, Vec<equinix::MacBinding>)>,
    pub parsed: Vec<(String, unifi::Site, unifi::Files)>,
    pub pve_clusters: Vec<pve::Cluster>,
    pub guest_links: pve::lower::GuestLinks,
}

pub(super) struct FirstPass<'a> {
    pub plan: &'a mut Plan,
    pub patches: &'a Patches,
    pub profiles: &'a Profiles,
    pub held: Option<&'a HeldSummaries>,
    pub keep: bool,
    pub bgp_devices: &'a mut BTreeMap<String, crate::bgp_build::DeviceInput>,
}

impl FirstPass<'_> {
    pub(super) fn lower(
        mut self,
        e: &mut Estate,
        local: &Local,
        managed: Managed,
        evidence: &mut Evidence,
        targets: &mut Targets,
    ) -> Initial {
        let mut out = Initial::default();
        self.local_summaries(e, local, &mut out);
        let mut controllers = Controllers {
            plan: self.plan,
            e,
            targets,
            out: &mut out,
        };
        controllers.enterprises(managed.enterprises);
        controllers.accounts(managed.accounts);
        controllers
            .out
            .finish_local(local, self.patches, controllers.e);
        controllers.sites(managed.sites, !evidence.gateway_groups.is_empty());
        controllers.clusters(managed.clusters, &self.profiles.pve_profile);
        controllers.unavailable(std::mem::take(&mut evidence.unavailable));
        out
    }

    fn local_summaries(&mut self, e: &mut Estate, local: &Local, out: &mut Initial) {
        let Local {
            switches,
            xr,
            xe,
            pristine,
            ios_ospf,
            vendor_states,
            ..
        } = local;
        let Profiles {
            nx_profile,
            xr_profile,
            xe_profile,
            ..
        } = self.profiles;
        let plan = &*self.plan;
        let patches = self.patches;
        let summaries = &mut out.summaries;
        // The first lowering of each NX-OS, IOS-XR and IOS-XE device runs on the
        // collected OSPF databases and gives its summary. The next hops of an
        // NX-OS switch join the set, and the summaries give the links and the
        // places of the endpoints.
        let held_summaries = self.held;
        // The summary of the base for a device whose parsed input is the input
        // of the base. Gateway ownership is applied after the port join.
        let mut held_summary = |d: &String| {
            let held = held_summaries?.get(d)?;
            (pristine.contains(d) && e.reused.parsed.contains(d)).then(|| {
                e.reused.summaries.insert(d.clone());
                held.clone()
            })
        };
        let mut kept_summaries: HeldSummaries = BTreeMap::new();
        let mut keep_summary = |d: &String, sum: &Summary, hop: Option<IpAddr>| {
            if self.keep && pristine.contains(d) {
                kept_summaries.insert(d.clone(), (sum.clone(), hop));
            }
        };
        for (d, (cfg, col, file)) in switches {
            if let Some((sum, hop)) = held_summary(d) {
                if let Some(x) = self.bgp_devices.get_mut(d) {
                    x.evpn_next_hop = hop;
                }
                summaries.insert(d.clone(), sum);
                continue;
            }
            let ext = crate::links::External {
                pass: plan.summary_pass(d),
                added_ports: plan.added_ports(d),
                ..Default::default()
            };
            let (low, sum) = nxos::lower::lower_state(
                d,
                source(patches, d, file),
                nx_profile,
                cfg,
                col,
                vendor_states.nxos[d].clone(),
                &ext,
            );
            if let Some(x) = self.bgp_devices.get_mut(d) {
                x.evpn_next_hop = low.evpn_next_hop;
            }
            keep_summary(d, &sum, low.evpn_next_hop);
            summaries.insert(d.clone(), sum);
        }
        // The first lowering of each IOS-XR router gives its summary.
        for (d, (cfg, file, sections)) in xr {
            if matches!(plan, Plan::Base(_)) {
                for (name, cap) in
                    iosxr::state::bundle_capacities(cfg, &vendor_states.iosxr[d], sections)
                {
                    e.capacities.insert((d.clone(), name), cap);
                }
            }
            if let Some((sum, _)) = held_summary(d) {
                summaries.insert(d.clone(), sum);
                continue;
            }
            let ext = crate::links::External {
                ospf: ios_ospf.get(d).cloned(),
                pass: plan.summary_pass(d),
                ..Default::default()
            };
            let (_, sum) = iosxr::lower::lower_state(
                d,
                source(patches, d, file),
                xr_profile,
                cfg,
                vendor_states.iosxr[d].clone(),
                &ext,
            );
            keep_summary(d, &sum, None);
            summaries.insert(d.clone(), sum);
        }
        // The first lowering of each IOS-XE device gives its summary.
        for (d, (cfg, file)) in xe {
            if let Some((sum, _)) = held_summary(d) {
                summaries.insert(d.clone(), sum);
                continue;
            }
            let ext = crate::links::External {
                ospf: ios_ospf.get(d).cloned(),
                pass: plan.summary_pass(d),
                ..Default::default()
            };
            let (_, sum) = iosxe::lower::lower_state(
                d,
                source(patches, d, file),
                xe_profile,
                cfg,
                vendor_states.iosxe[d].clone(),
                &ext,
            );
            keep_summary(d, &sum, None);
            summaries.insert(d.clone(), sum);
        }
        e.summaries = kept_summaries;
    }
}

impl Initial {
    /// Capture controller and local next hops before adding the VyOS link
    /// summaries. A neighbour gated by an unread route remains a next hop.
    fn finish_local(&mut self, local: &Local, patches: &Patches, e: &mut Estate) {
        let Local {
            routers,
            switches,
            vendor_states,
            ..
        } = local;
        let Initial {
            next_hops,
            summaries,
            device_macs,
            macs_unknown,
            ..
        } = self;
        // The next hops of the routes of the routers: the collected route table
        // and the static routes.
        for r in routers.values() {
            next_hops.extend(
                r.col
                    .routes
                    .iter()
                    .filter_map(|x| x.next_hop.as_ref()?.value()),
            );
            next_hops.extend(
                r.cfg
                    .static_routes
                    .iter()
                    .flat_map(|x| x.gateways.iter())
                    .filter_map(|g| g.parse::<IpAddr>().ok()),
            );
            // A neighbour address in a VRF with an unread route row is a next
            // hop.
            next_hops.extend(r.col.gated_neighbours(|name| {
                r.cfg.interfaces.iter().find(|i| i.name == name).map(|i| {
                    i.vrf
                        .clone()
                        .unwrap_or_else(|| vyos::lower::VRF.to_string())
                })
            }));
        }

        for s in summaries.values() {
            next_hops.extend(s.next_hops.iter().copied());
        }
        // The VyOS routers give their summaries too: the ports that can end a
        // link.
        for (d, r) in routers {
            summaries.insert(
                d.clone(),
                vyos::link_summary(d, source(patches, d, &r.file), &r.cfg, &r.col),
            );
        }
        // The MACs of the collected devices: the interfaces of the routers and
        // of the switches, and the UniFi devices. None of them is an endpoint.
        for (d, r) in routers {
            let ethernet: BTreeSet<&str> = r
                .cfg
                .interfaces
                .iter()
                .filter(|i| i.kind == vyos::config::Kind::Ethernet)
                .map(|i| i.name.as_str())
                .collect();
            macs_unknown.extend(unknown_device_macs(d, &r.col, &ethernet, |i| {
                let (p, t) = vyos::lower::physical(i);
                (p.to_string(), t)
            }));
        }
        for (d, (cfg, col, _)) in switches {
            let names = nxos::names::new(cfg.interfaces.iter().map(|i| i.name.as_str()));
            macs_unknown.extend(
                unknown_device_macs(d, col, &BTreeSet::new(), |i| (names.resolve(i), None))
                    .into_iter()
                    .map(|u| crate::links::UnknownMac {
                        svi: u.port.as_deref().and_then(nxos::layer2::svi_vlan),
                        ..u
                    }),
            );
        }
        for r in routers.values() {
            device_macs.extend(
                r.col
                    .links
                    .iter()
                    .filter_map(|l| nxos::state::mac(&l.mac.as_ref()?.text())),
            );
        }
        // MAC and MTU facts consume the interface rows already used by the
        // OSPF inputs. A failed parse contributes no inferred interface facts.
        let ios = vendor_states
            .iosxr
            .iter()
            .chain(vendor_states.iosxe.iter().map(|(d, s)| (d, &s.l3)));
        for (device, state) in ios {
            let Some(Ok(rows)) = &state.interfaces else {
                continue;
            };
            for (name, s) in rows {
                device_macs.extend(s.mac);
                if let Some(bytes) = s.mtu {
                    e.mtu.insert(
                        (device.clone(), name.clone()),
                        crate::mtu::InterfaceMtu {
                            bytes,
                            span: s.span.clone(),
                            layer: false,
                        },
                    );
                }
            }
        }
        for (_, col, _) in switches.values() {
            device_macs.extend(
                col.links
                    .iter()
                    .filter_map(|l| nxos::state::mac(&l.mac.as_ref()?.text())),
            );
        }
    }
}

/// Resolve a controller outage before individual port outages. This order
/// also applies to the UniFi devices named during duplicate-label handling.
struct Controllers<'a> {
    plan: &'a mut Plan,
    e: &'a mut Estate,
    targets: &'a mut Targets,
    out: &'a mut Initial,
}

impl Controllers<'_> {
    fn ports<'a>(
        &mut self,
        device: &str,
        names: impl IntoIterator<Item = &'a String>,
        parent_off: bool,
    ) {
        let names = names.into_iter().collect::<Vec<_>>();
        if parent_off {
            self.targets.off.insert(device.to_string());
            self.plan
                .add_down(device, names.iter().copied().cloned().collect());
        } else {
            self.plan.all_down(device, names.iter().copied());
        }
        if let Some(down) = self.plan.down(device) {
            for name in names {
                if down.contains(name) {
                    self.targets
                        .found
                        .insert((device.to_string(), name.clone()));
                }
            }
        }
    }

    fn enterprises(
        &mut self,
        enterprises: Vec<(String, Sections, velocloud::reader::ModuleSource)>,
    ) {
        // The VeloCloud enterprises: the coverage of the shared stanzas and of
        // each edge, and the summary of each edge, whose ports the join links by
        // address.
        for (device, sections, source) in &enterprises {
            let p = velocloud::Parsed::new(sections);
            let ent = velocloud::reader::read_from(
                device,
                &velocloud::enterprise_of(device, &p),
                &p,
                &[],
                *source,
            );
            self.e.coverage.insert(
                device.clone(),
                velocloud::coverage::classify_part(&p, velocloud::coverage::Part::Shared),
            );
            let ent_off = self.plan.off(device);
            for edge in &ent.edges {
                self.e
                    .vendors
                    .insert(edge.device.clone(), "velocloud".into());
                self.e.coverage.insert(
                    edge.device.clone(),
                    velocloud::coverage::classify_part(
                        &p,
                        velocloud::coverage::Part::Edge(&edge.logical_id),
                    ),
                );
                let names = velocloud::port_names(edge);
                self.ports(&edge.device, &names, ent_off);
            }
            self.out.summaries.extend(velocloud::summaries(&ent));
            self.e.mtu.extend(velocloud::mtus(&ent));
            self.out.ents.push(ent);
        }
    }
    fn accounts(&mut self, accounts: Vec<(String, Sections)>) {
        // The Equinix accounts: the coverage, the summary of the gates and the
        // bindings of the Fabric ports and the Network Edge interfaces, and the
        // summary of each Network Edge device that no binding names.
        for (device, sections) in &accounts {
            let p = velocloud::Parsed::new(sections);
            let account = equinix::read(device, &p);
            self.e
                .coverage
                .insert(device.clone(), equinix::coverage::classify(&p));
            let sums = equinix::summary(&account);
            let n = self.e.notes.entry(device.clone()).or_default();
            n.extend(p.notes);
            n.extend(sums.notes);
            let acct_off = self.plan.off(device);
            self.ports(device, sums.account.entries.keys(), false);
            self.out.summaries.insert(device.clone(), sums.account);
            for (d, sum) in &sums.devices {
                self.e.vendors.insert(d.clone(), "equinix".into());
                self.ports(d, sum.entries.keys(), acct_off);
            }
            self.out.summaries.extend(sums.devices);
            self.out.fabric_macs.push((device.clone(), sums.macs));
            self.out.fabric_accounts.push((device.clone(), account));
        }
    }
    fn sites(&mut self, sites: Vec<(String, Sections)>, gateways: bool) {
        // The UniFi sites: their coverage, and the summaries of their devices
        // for the join.
        let mut parsed = Vec::with_capacity(sites.len());
        for (device, sections) in &sites {
            let mut cov = Coverage::default();
            let mut docs: BTreeMap<&str, (Value, String)> = BTreeMap::new();
            for (name, (bytes, file)) in sections {
                let v: Value =
                    match serde_json::from_slice(bytes) {
                        Ok(v) => {
                            if !unifi::site::has_items(&v) {
                                self.e.notes.entry(device.clone()).or_default().push(format!(
                            "{file}: invalid UniFi response (expected a successful list)"
                        ));
                            }
                            v
                        }
                        Err(err) => {
                            self.e
                                .notes
                                .entry(device.clone())
                                .or_default()
                                .push(format!("{file}: invalid JSON: {err}"));
                            Value::Null
                        }
                    };
                if let Ok(doc) = read_json(bytes) {
                    let rules = match name.as_str() {
                        "networks" => Some(&unifi::coverage::NETWORKS),
                        "wlans" => Some(&unifi::coverage::WLANS),
                        "port_profiles" => Some(&unifi::coverage::PORT_PROFILES),
                        _ => None,
                    };
                    if let Some(r) = rules {
                        unifi::coverage::classify(&doc, name, r, &mut cov);
                    }
                }
                docs.insert(name.as_str(), (v, file.clone()));
            }
            for name in ["networks", "wlans", "devices", "clients", "port_profiles"] {
                if !docs.contains_key(name) {
                    self.e
                        .notes
                        .entry(device.clone())
                        .or_default()
                        .push(format!("{device}/{name}: section not collected"));
                }
            }
            self.e.coverage.insert(device.clone(), cov);
            let get = |n: &str| docs.get(n).map_or(&Value::Null, |x| &x.0);
            let file = |n: &str| {
                docs.get(n)
                    .map_or_else(|| format!("{device}/{n}"), |x| x.1.clone())
            };
            let site = unifi::read(
                get("networks"),
                get("wlans"),
                get("devices"),
                get("clients"),
                get("port_profiles"),
            );
            let files = unifi::Files {
                port_profiles: file("port_profiles"),
                devices: file("devices"),
                clients: file("clients"),
                networks: file("networks"),
                wlans: file("wlans"),
            };
            self.out
                .device_macs
                .extend(site.devices.iter().filter_map(|d| nxos::state::mac(&d.mac)));
            parsed.push((device.clone(), site, files));
        }
        let mut labels = BTreeMap::<String, usize>::new();
        for (_, site, _) in &parsed {
            for d in &site.devices {
                *labels.entry(d.name.clone()).or_default() += 1;
            }
        }
        for (site_device, site, _) in &mut parsed {
            for d in &mut site.devices {
                if labels[&d.name] > 1
                    || self.e.vendors.contains_key(&d.name)
                    || self.out.summaries.contains_key(&d.name)
                {
                    let name = unifi::site::scoped_name(site_device, &d.mac);
                    self.e
                        .notes
                        .entry(site_device.clone())
                        .or_default()
                        .push(format!("duplicate device label {}, using {name}", d.name));
                    d.name = name;
                }
            }
        }
        for (site_device, site, files) in &parsed {
            let site_off = self.plan.off(site_device);
            for d in &site.devices {
                self.e.vendors.insert(d.name.clone(), "unifi".into());
                if d.kind == unifi::site::DeviceKind::Other {
                    continue;
                }
                let names = unifi::port_names(site, d);
                self.ports(&d.name, &names, site_off);
            }
            self.out.summaries.extend(unifi::link_summary(site, files));
            if gateways {
                unifi::lower::gateway_bridges(site, files, &mut self.out.summaries);
            }
            self.e.mtu.extend(unifi::mtus(site, files));
        }

        self.out.parsed = parsed;
    }
    fn clusters(&mut self, clusters: Vec<(String, Sections)>, pve_profile: &VendorProfile) {
        // The Proxmox VE clusters: their coverage, and the summaries of their
        // nodes for the join.
        for (device, sections) in &clusters {
            let p = velocloud::Parsed::new(sections);
            self.e
                .coverage
                .insert(device.clone(), pve::coverage::classify(&p));
            let cluster = pve::read(device, &p);
            let cluster_off = self.plan.off(&cluster.device);
            for node in &cluster.nodes {
                let dev = pve::device_name(&cluster.device, &node.name);
                self.e.vendors.insert(dev.clone(), "pve".into());
                let names = pve::port_names(&cluster, node, pve_profile);
                self.ports(&dev, &names, cluster_off);
            }
            self.out.summaries.extend(pve::lower::guest_links(
                &cluster,
                pve_profile,
                &mut self.out.guest_links,
            ));
            self.out.pve_clusters.push(cluster);
        }
    }
    fn unavailable(&mut self, mut unavailable: BTreeMap<String, Unavailable>) {
        // A current discovery row can supply the far port even at cold start.
        // These are terminal ingresses only. Normal join ambiguity checks apply.
        if !unavailable.is_empty() {
            for row in self.out.summaries.values().flat_map(|s| &s.neighbours) {
                if let (Some(name), Some(port)) = (&row.name, &row.remote_port)
                    && let Some(device) = unavailable.get_mut(name)
                    && !port.is_empty()
                {
                    device.port(port, row.span.clone());
                }
            }
            for (name, device) in unavailable {
                let summary = device.lower(&mut self.e.builder);
                self.targets.found.extend(
                    summary
                        .entries
                        .keys()
                        .map(|port| (name.clone(), port.clone())),
                );
                self.out.summaries.insert(name, summary);
            }
        }
    }
}
