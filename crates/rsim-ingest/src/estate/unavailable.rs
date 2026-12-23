//! Identity and possible ingress points after an unsuccessful configuration read.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{FunctionId, InterfaceId, SourceSpan};
use rsim_engine::TwinBuilder;
use rsim_functions::{Meta, forwarding::UnavailableIngress};
use rsim_store::{DeviceManifest, SectionStatus, Store, StoreError};

use super::{CONFIG, RouteTables, Summary, iosxe, iosxr, nxos, read_json, short, vyos};

/// A failed read retains the device and its known interface names. Historical
/// addresses can disqualify an external gateway. They confer no ownership.
#[derive(Clone)]
pub struct Unavailable {
    pub(super) name: String,
    pub(super) vendor: String,
    pub(super) detail: String,
    pub(super) addresses: BTreeSet<IpAddr>,
    host_name: Option<String>,
    ports: BTreeMap<String, SourceSpan>,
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

    pub(super) fn read(
        store: &Store,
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

    fn identify(&mut self, bytes: &[u8], file: &str) {
        // Each Cisco reader has its own interface type.
        macro_rules! cisco {
            ($vendor:ident) => {{
                let doc = $vendor::read_text(bytes);
                let cfg = $vendor::read(&doc, &$vendor::table(&RouteTables::default()));
                self.host_name = cfg.hostname;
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
