//! Identity and possible ingress points after an unsuccessful configuration read.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::estate::SnapshotReader;
use rsim_core::{FunctionId, InterfaceId, SourceSpan};
use rsim_engine::TwinBuilder;
use rsim_functions::{Meta, forwarding::UnavailableIngress};
use rsim_store::{DeviceManifest, SectionStatus, StoreError};

use crate::{equinix, pve, unifi, velocloud};

use super::{CONFIG, RouteTables, Summary, iosxe, iosxr, nxos, read_json, short, vyos};

/// A failed read retains the device and its known interface names. Historical
/// addresses can disqualify an external gateway. They confer no ownership.
#[derive(Clone)]
pub struct Unavailable {
    pub(super) name: String,
    pub(super) vendor: String,
    pub(super) detail: String,
    pub(super) addresses: BTreeSet<IpAddr>,
    pub(super) groups: crate::scenario::fhrp::DeviceGroups,
    host_name: Option<String>,
    ports: BTreeMap<String, SourceSpan>,
}

/// A VyOS virtual address identifies a potential internal gateway even
/// when no VRRP election state was collected.
pub(super) fn vrrp_addresses(root: &crate::Stanza) -> BTreeSet<IpAddr> {
    let mut result = BTreeSet::new();
    if let Some(groups) = root.at(&["high-availability", "vrrp", "group"]) {
        for group in groups.children() {
            if let Some(addresses) = group.get("address") {
                for entry in addresses.children() {
                    let prefix = entry.text().unwrap_or(&entry.key);
                    if let Some(ip) = prefix
                        .split('/')
                        .next()
                        .and_then(|s| s.parse::<IpAddr>().ok())
                    {
                        result.insert(ip);
                    }
                }
            }
        }
    }
    result
}

impl Unavailable {
    pub(crate) fn address(&mut self, prefix: &str) {
        if let Some(ip) = prefix
            .split('/')
            .next()
            .and_then(|a| a.parse::<IpAddr>().ok())
        {
            self.addresses.insert(ip);
        }
    }

    pub(crate) fn port(&mut self, name: &str, span: SourceSpan) {
        self.ports.entry(name.to_string()).or_insert(span);
    }

    pub(super) fn malformed(name: &str, col: &crate::collected::Collected) -> Self {
        let mut device = Self {
            name: name.into(),
            vendor: "vyos".into(),
            detail: format!("{name}: configuration is not valid JSON"),
            addresses: col.retained_addresses.clone(),
            groups: Vec::new(),
            host_name: None,
            ports: BTreeMap::new(),
        };
        for row in &col.addresses {
            device.port(&row.interface, row.span.clone());
            device.address(&row.prefix);
        }
        for row in &col.links {
            device.port(&row.interface, row.span.clone());
        }
        device
    }

    pub(super) fn read(
        store: &dyn SnapshotReader,
        manifest: &DeviceManifest,
    ) -> Result<Option<Self>, StoreError> {
        if !crate::scenario::VENDORS.contains(&manifest.vendor.as_str()) {
            return Ok(None);
        }
        let Some(section) = manifest.section(CONFIG) else {
            return Ok(None);
        };
        let reason = match &section.status {
            SectionStatus::Old { .. } => "configuration is stale",
            SectionStatus::Missing { .. } => "configuration was not collected",
            _ => return Ok(None),
        };
        let mut device = Self {
            name: manifest.device.clone(),
            vendor: manifest.vendor.clone(),
            detail: format!("{}: {reason}", manifest.device),
            addresses: BTreeSet::new(),
            groups: Vec::new(),
            host_name: None,
            ports: BTreeMap::new(),
        };
        if let Some(address) = &manifest.management_address {
            device.address(address);
        }
        if matches!(section.status, SectionStatus::Old { .. })
            && let Some(blob) = section.blob
        {
            let file = format!("{}/config@{}", manifest.device, short(&blob));
            device.identify(&store.read_blob(&blob)?, &file);
        }
        Ok(Some(device))
    }

    /// Reconstruct only terminal identities when the source has no current
    /// inventory. A fresh empty inventory removes the children.
    pub(super) fn children(
        store: &dyn SnapshotReader,
        manifest: &DeviceManifest,
    ) -> Result<Vec<Self>, StoreError> {
        let vendor = manifest.vendor.as_str();
        let inventory: &[&str] = match vendor {
            "velocloud" => &["edges", "edges_v2"],
            "unifi" => &["devices"],
            "pve" => &["cluster_status", "network"],
            "equinix" => &["edge_devices"],
            _ => return Ok(Vec::new()),
        };
        let current = inventory.iter().filter_map(|s| manifest.section(s));
        if current
            .clone()
            .any(|e| matches!(e.status, SectionStatus::Fresh))
            || !current
                .clone()
                .any(|e| matches!(e.status, SectionStatus::Old { .. }))
        {
            return Ok(Vec::new());
        }
        let source = &manifest.device;
        let mut sections = BTreeMap::new();
        for entry in &manifest.sections {
            if !matches!(
                entry.status,
                SectionStatus::Old { .. } | SectionStatus::Fresh
            ) {
                continue;
            }
            let relevant = match vendor {
                "velocloud" => matches!(
                    entry.name.as_str(),
                    "edges" | "edges_v2" | "edge_modules" | "profiles" | "aggregates"
                ),
                "equinix" => matches!(entry.name.as_str(), "edge_devices" | "bindings"),
                _ => inventory.contains(&entry.name.as_str()),
            };
            if relevant && let Some(blob) = entry.blob {
                let file = format!("{source}/{}@{}", entry.name, short(&blob));
                sections.insert(entry.name.clone(), (store.read_blob(&blob)?, file));
            }
        }
        let child = |name: String| Self {
            detail: format!("{name}: inventory of {source} is stale"),
            name,
            vendor: vendor.to_string(),
            addresses: BTreeSet::new(),
            groups: Vec::new(),
            host_name: None,
            ports: BTreeMap::new(),
        };
        let parsed = velocloud::Parsed::new(&sections);
        let mut out = Vec::new();
        match vendor {
            "velocloud" => {
                let enterprise = velocloud::read(
                    source,
                    &velocloud::enterprise_of(source, &parsed),
                    &parsed,
                    &[],
                );
                for edge in enterprise.edges {
                    let mut device = child(edge.device.clone());
                    for name in velocloud::port_names(&edge) {
                        device.port(&name, edge.span.clone());
                    }
                    device.addresses.extend(
                        edge.interfaces
                            .iter()
                            .filter_map(|i| i.address.map(|(a, _)| a)),
                    );
                    device.addresses.extend(
                        edge.links
                            .iter()
                            .flat_map(|l| [l.local, l.address])
                            .flatten(),
                    );
                    out.push(device);
                }
            }
            "unifi" => {
                let Some(rows) = parsed.root("devices") else {
                    return Ok(out);
                };
                let empty = serde_json::Value::Null;
                let site = unifi::read(&empty, &empty, rows.v, &empty, &empty);
                let records = rows.get("data").unwrap_or(rows).elems();
                for d in &site.devices {
                    let mut device = child(d.name.clone());
                    let row = records.get(d.index).copied().unwrap_or(rows);
                    for name in unifi::port_names(&site, d) {
                        device.port(&name, row.span());
                    }
                    if let Some(ip) = row.str("ip") {
                        device.address(ip);
                    }
                    out.push(device);
                }
            }
            "pve" => {
                for node in pve::read(source, &parsed).nodes {
                    let mut device = child(pve::device_name(source, &node.name));
                    if let Ok(interfaces) = node.interfaces {
                        for i in interfaces {
                            device.port(&i.name, i.span);
                            device
                                .addresses
                                .extend(i.addresses.into_iter().map(|(a, _)| a));
                        }
                    }
                    out.push(device);
                }
            }
            "equinix" => {
                let account = equinix::read(source, &parsed);
                let (bound, _) = equinix::edge::bound(&account);
                for edge in &account.edge_devices {
                    if bound.contains_key(&edge.uuid) {
                        continue;
                    }
                    let mut device = child(equinix::edge::twin_device(source, edge));
                    for iface in &edge.interfaces {
                        device.port(&iface.name, edge.span.clone());
                    }
                    out.push(device);
                }
            }
            _ => unreachable!(),
        }
        Ok(out)
    }

    fn identify(&mut self, bytes: &[u8], file: &str) {
        // Each Cisco reader has its own interface type.
        macro_rules! cisco {
            ($vendor:ident) => {{
                let doc = $vendor::read_text(bytes);
                let cfg = $vendor::read(&doc, &$vendor::table(&RouteTables::default()));
                self.host_name = cfg.hostname;
                self.groups = crate::scenario::fhrp::device_groups(&doc.root);
                for (group, _) in &self.groups {
                    self.addresses.extend(group.vips.iter().copied());
                }
                for port in cfg.interfaces {
                    self.port(
                        &port.name,
                        SourceSpan::new(file, port.lines.first, port.lines.last),
                    );
                    for ip in port.addresses {
                        self.address(&ip.prefix);
                    }
                    for (ip, _) in port.ipv6 {
                        self.address(&ip);
                    }
                }
            }};
        }
        match self.vendor.as_str() {
            "vyos" => {
                if let Ok(doc) = read_json(bytes) {
                    self.addresses.extend(vrrp_addresses(&doc.root));
                    let cfg = vyos::read(&doc);
                    self.host_name = cfg.host_name;
                    for port in cfg.interfaces {
                        self.port(
                            &port.name,
                            SourceSpan::new(file, port.lines.first, port.lines.last),
                        );
                        for ip in port.addresses {
                            self.address(&ip);
                        }
                    }
                }
            }
            "nxos" => cisco!(nxos),
            "iosxe" => cisco!(iosxe),
            "iosxr" => cisco!(iosxr),
            _ => unreachable!(),
        }
    }

    /// The peer can supply fresh neighbour evidence. The unavailable device
    /// contributes no links, learned MACs, routes or adjacencies to the join.
    pub(super) fn lower(self, builder: &mut TwinBuilder) -> Summary {
        let profile = match self.vendor.as_str() {
            "velocloud" => velocloud::profile(),
            "unifi" => super::unifi_profile(),
            "pve" => pve::profile(),
            "equinix" => equinix::profile(),
            "vyos" => vyos::profile(),
            "nxos" => nxos::profile(),
            "iosxe" => iosxe::profile(),
            "iosxr" => iosxr::profile(),
            _ => unreachable!(),
        };
        let mut summary = Summary {
            host_name: self.host_name.or_else(|| Some(self.name.clone())),
            names: crate::names::Names::with_types(
                nxos::names::vendor_types(&self.vendor).unwrap_or_default(),
                self.ports.keys().map(String::as_str),
            ),
            ..Default::default()
        };
        if self.ports.is_empty() {
            builder.add(UnavailableIngress {
                meta: Meta::new(
                    format!("{}/unavailable", self.name),
                    self.name.as_str(),
                    &profile,
                )
                .with_span(SourceSpan::line(format!("{}/manifest", self.name), 1)),
                interface: None,
                detail: self.detail,
            });
        } else {
            for (name, span) in self.ports {
                let id = FunctionId::new(format!("{}/unavailable/{name}", self.name));
                builder.add(UnavailableIngress {
                    meta: Meta::new(id.clone(), self.name.as_str(), &profile).with_span(span),
                    interface: Some(InterfaceId::new(&name)),
                    detail: self.detail.clone(),
                });
                summary.entries.insert(name, id);
            }
        }
        summary
    }
}
