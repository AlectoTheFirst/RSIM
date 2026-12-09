//! The match of each device of a branch to a device of the twin, by 4 rules
//! in order: the serial, the management address, the site with the host
//! name, and the host name.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::read::{Branch, Device};
use crate::facts::{DeviceFacts, placeholder_serial};
use crate::links::Summary;
use crate::velocloud::json::address;

/// The facts of a device of the twin for the match.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TwinDevice {
    pub device: String,
    /// The host name in lower case, with its domain.
    pub host_name: Option<String>,
    pub serial: Option<String>,
    /// The management address and the local addresses.
    pub addresses: BTreeSet<IpAddr>,
    /// The site of the device in the inventory.
    pub site: Option<String>,
}

impl TwinDevice {
    /// The facts of the device `device` from its summary and its device
    /// facts, with the site of its inventory record.
    pub fn of(
        device: &str,
        summary: &Summary,
        facts: Option<&DeviceFacts>,
        site: Option<&str>,
    ) -> TwinDevice {
        let mut addresses: BTreeSet<IpAddr> = summary
            .local_addresses
            .values()
            .flatten()
            .copied()
            .collect();
        addresses.extend(
            facts
                .and_then(|f| f.management_address.value())
                .and_then(address),
        );
        TwinDevice {
            device: device.to_string(),
            host_name: summary.host_name.clone(),
            serial: facts.and_then(|f| f.serial.value()).map(str::to_string),
            addresses,
            site: site.map(str::to_string),
        }
    }
}

/// The rule of a match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Serial,
    Address,
    SiteName,
    Name,
}

impl Rule {
    /// The rules in the order of the match.
    pub const ALL: [Rule; 4] = [Rule::Serial, Rule::Address, Rule::SiteName, Rule::Name];

    pub fn name(self) -> &'static str {
        match self {
            Rule::Serial => "serial",
            Rule::Address => "management address",
            Rule::SiteName => "site and host name",
            Rule::Name => "host name",
        }
    }
}

/// The device of the twin of a device of the branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    pub device: String,
    pub rule: Rule,
}

/// The matches of a branch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Matched {
    /// The match of each matched device, by the `id` of the device in the
    /// branch.
    pub devices: BTreeMap<String, Match>,
    pub notes: Vec<String>,
}

/// The name before the first dot.
fn short(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

/// The devices of the twin by their names: the host name and the name of
/// the device, in lower case.
#[derive(Default)]
struct Names<'a> {
    full: BTreeMap<String, BTreeSet<&'a str>>,
    /// The devices of each short name, each with true for a name with a
    /// domain.
    short: BTreeMap<String, BTreeSet<(&'a str, bool)>>,
}

impl<'a> Names<'a> {
    fn add(&mut self, t: &'a TwinDevice) {
        let device = t.device.to_ascii_lowercase();
        for name in t
            .host_name
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .chain([device])
        {
            // An address has no short name.
            if name.parse::<IpAddr>().is_err() {
                self.short
                    .entry(short(&name).to_string())
                    .or_default()
                    .insert((t.device.as_str(), name.contains('.')));
            }
            self.full.entry(name).or_default().insert(t.device.as_str());
        }
    }

    /// The devices with the name `name`, else the devices with its short
    /// name when `name` or the name of the device has no domain.
    fn find(&self, name: &str) -> BTreeSet<&'a str> {
        if let Some(found) = self.full.get(name) {
            return found.clone();
        }
        self.short
            .get(short(name))
            .into_iter()
            .flatten()
            .filter(|(_, domain)| !domain || !name.contains('.'))
            .map(|(d, _)| *d)
            .collect()
    }
}

/// The devices of the twin by the key of each rule.
#[derive(Default)]
struct Index<'a> {
    serials: BTreeMap<String, BTreeSet<&'a str>>,
    addresses: BTreeMap<IpAddr, BTreeSet<&'a str>>,
    site_names: BTreeMap<&'a str, Names<'a>>,
    names: Names<'a>,
    sites: BTreeMap<&'a str, &'a str>,
}

/// A serial in upper case, or `None` for a placeholder.
fn serial(text: &str) -> Option<String> {
    let t = text.trim();
    (!t.is_empty() && !placeholder_serial(t)).then(|| t.to_ascii_uppercase())
}

impl<'a> Index<'a> {
    fn new(twins: &'a [TwinDevice]) -> Index<'a> {
        let mut x = Index::default();
        for t in twins {
            let device = t.device.as_str();
            if let Some(s) = t.serial.as_deref().and_then(serial) {
                x.serials.entry(s).or_default().insert(device);
            }
            for a in &t.addresses {
                x.addresses.entry(*a).or_default().insert(device);
            }
            if let Some(site) = t.site.as_deref() {
                x.site_names.entry(site).or_default().add(t);
                x.sites.insert(device, site);
            }
            x.names.add(t);
        }
        x
    }

    /// The devices of the twin that a rule gives for a device of the
    /// branch with the site `site`.
    fn find(&self, rule: Rule, d: &Device, site: Option<&str>) -> BTreeSet<&'a str> {
        let name = d.name.as_deref().map(str::to_ascii_lowercase);
        let found = match rule {
            Rule::Serial => d
                .serial
                .as_deref()
                .and_then(serial)
                .and_then(|s| self.serials.get(&s)),
            Rule::Address => d
                .primary_address
                .as_deref()
                .and_then(address)
                .and_then(|a| self.addresses.get(&a)),
            Rule::SiteName => {
                return match (site.and_then(|s| self.site_names.get(s)), name) {
                    (Some(names), Some(n)) => names.find(&n),
                    _ => BTreeSet::new(),
                };
            }
            Rule::Name => {
                let Some(n) = name else {
                    return BTreeSet::new();
                };
                // A device of the twin at another site is no match.
                return self
                    .names
                    .find(&n)
                    .into_iter()
                    .filter(|t| match (site, self.sites.get(t)) {
                        (Some(a), Some(b)) => a == *b,
                        _ => true,
                    })
                    .collect();
            }
        };
        found.cloned().unwrap_or_default()
    }
}

/// Matches each device of the branch to a device of the twin. A provider
/// port and a device with the status `decommissioned` have no match.
///
/// The rules run in the order of [`Rule::ALL`], each on the devices of the
/// branch and of the twin that no rule before it matched or refused:
///
/// 1. The serial is the serial of the device of the twin, with case
///    ignored. A placeholder serial is no serial.
/// 2. The `primary_address` is the management address or a local address
///    of the device of the twin.
/// 3. The `shortname` of the site of the device is the site of the device
///    of the twin, and the name is its host name or its device name.
/// 4. The name is the host name or the device name of a device of the twin
///    whose site, when both sites are known, is the site of the device.
///
/// A name is compared in lower case. It gives the devices with the same
/// name, else the devices with the same name before the first dot when one
/// of the 2 names has no domain.
///
/// A device of the branch that a rule gives 2 or more devices of the twin,
/// and 2 or more devices of the branch that a rule gives the same device of
/// the twin, have no match and give a note. No later rule matches them.
pub fn match_devices(branch: &Branch, twins: &[TwinDevice]) -> Matched {
    let index = Index::new(twins);
    let sites = branch.sites();
    let mut out = Matched::default();
    let mut left: Vec<&Device> = branch
        .devices
        .iter()
        .filter(|d| !d.provider_port && !d.retired())
        .collect();
    let mut taken: BTreeSet<&str> = BTreeSet::new();
    for rule in Rule::ALL {
        let mut claims: BTreeMap<&str, Vec<&Device>> = BTreeMap::new();
        let mut next: Vec<&Device> = Vec::new();
        for d in left {
            let site = sites
                .get(d.id.as_str())
                .and_then(|l| l.shortname.as_deref());
            let found: Vec<&str> = index
                .find(rule, d, site)
                .into_iter()
                .filter(|t| !taken.contains(t))
                .collect();
            match found.as_slice() {
                [] => next.push(d),
                [one] => claims.entry(*one).or_default().push(d),
                many => out.notes.push(format!(
                    "infrahub device {}: the {} gives {} devices of the twin ({}), no match",
                    d.label(),
                    rule.name(),
                    many.len(),
                    many.join(", ")
                )),
            }
        }
        for (twin, list) in claims {
            taken.insert(twin);
            match list.as_slice() {
                [d] => {
                    out.devices.insert(
                        d.id.clone(),
                        Match {
                            device: twin.to_string(),
                            rule,
                        },
                    );
                }
                many => {
                    let labels: Vec<&str> = many.iter().map(|d| d.label()).collect();
                    out.notes.push(format!(
                        "infrahub devices {}: the {} of each gives {twin}, no match",
                        labels.join(", "),
                        rule.name()
                    ));
                }
            }
        }
        left = next;
    }
    out
}
