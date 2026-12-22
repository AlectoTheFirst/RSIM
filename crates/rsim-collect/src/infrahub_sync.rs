//! The site import of an Infrahub device. It reads the sections `locations`
//! and `devices` of the device and writes to the inventory, as the actor
//! `infrahub:<device>`, each site with its region, its country and its
//! metro, and the site and the location of each inventory device that one
//! Infrahub device matches.
//!
//! An Infrahub device matches an inventory device by the first of 3 rules
//! that finds one: the host address of `primary_address` is the address of
//! the inventory device, its name is the name of the inventory device in
//! lower case, or the 2 names have the same first label. A rule that finds
//! 2 inventory devices, and 2 Infrahub devices that find one inventory
//! device by the same rule, place no device.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_inventory::{
    Change, Db, Device as InventoryDevice, ImportSites, Inventory, Site, infrahub_site_source,
    valid_device_name,
};
use rsim_store::{SectionStatus, Store};
use serde_json::Value;

use crate::Vendor;

/// The sections that the import reads.
pub const SECTIONS: [&str; 2] = ["locations", "devices"];

/// The status of an Infrahub device that the import leaves out.
const DECOMMISSIONED: &str = "decommissioned";

/// The result of one plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// The sites of the plan.
    pub sites: usize,
    /// The inventory devices that get a new site or a new location, in name
    /// order.
    pub placed: Vec<String>,
    /// The matched inventory devices whose site or location has another
    /// source, in name order.
    pub kept: Vec<String>,
    /// The number of Infrahub devices that match no inventory device.
    pub unmatched: usize,
    /// A line for each site and each match that the plan leaves out.
    pub notes: Vec<String>,
}

/// The changes of one import and their summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub changes: Vec<Change>,
    pub summary: Summary,
}

/// The result of one import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The inventory version after the import.
    pub version: u64,
    pub summary: Summary,
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

struct Location<'a> {
    role: &'a str,
    name: Option<&'a str>,
    shortname: Option<&'a str>,
    parent: Option<&'a str>,
    timezone: Option<&'a str>,
}

/// The locations by `id`.
struct Tree<'a>(BTreeMap<&'a str, Location<'a>>);

impl<'a> Tree<'a> {
    fn new(locations: &'a Value) -> Tree<'a> {
        Tree(
            items(locations)
                .filter_map(|l| {
                    Some((
                        text(l, "id")?,
                        Location {
                            role: text(l, "role").unwrap_or("other"),
                            name: text(l, "name"),
                            shortname: text(l, "shortname"),
                            parent: text(l, "parent_id"),
                            timezone: text(l, "timezone"),
                        },
                    ))
                })
                .collect(),
        )
    }

    /// The location `id` and its ancestors, the nearest first. The walk
    /// ends at a location that it saw before.
    fn chain(&self, id: &'a str) -> Vec<(&'a str, &Location<'a>)> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cur = Some(id);
        while let Some(c) = cur {
            if !seen.insert(c) {
                break;
            }
            let Some(l) = self.0.get(c) else {
                break;
            };
            out.push((c, l));
            cur = l.parent;
        }
        out
    }

    /// The `id` of the site of a location: the nearest of the location and
    /// its ancestors with the role `site`.
    fn site_of(&self, id: &'a str) -> Option<&'a str> {
        self.chain(id)
            .into_iter()
            .find(|(_, l)| l.role == "site")
            .map(|(id, _)| id)
    }

    /// The site record of the location `id`, with the nearest ancestor of
    /// each of the roles `metro`, `country` and `region`. `None` for a site
    /// with no `shortname`.
    fn site(&self, id: &'a str, source: &str) -> Option<Site> {
        let chain = self.chain(id);
        let (_, site) = chain.first()?;
        let up = |role: &str| chain[1..].iter().find(|(_, l)| l.role == role).map(|x| x.1);
        let (metro, country, region) = (up("metro"), up("country"), up("region"));
        let own = |v: Option<&str>| v.map(str::to_string);
        Some(Site {
            name: site.shortname?.to_string(),
            display_name: own(site.name),
            region: own(region.and_then(|l| l.name)),
            region_code: own(region.and_then(|l| l.shortname)),
            country: own(country.and_then(|l| l.name)),
            country_code: own(country.and_then(|l| l.shortname)),
            timezone: own(country.and_then(|l| l.timezone)),
            metro: own(metro.and_then(|l| l.name)),
            metro_code: own(metro.and_then(|l| l.shortname)),
            source: source.to_string(),
        })
    }
}

/// The location text of the devices of a site: `<metro>, <country code>
/// (<country>)`, with only the parts that the site has.
pub fn location_text(site: &Site) -> Option<String> {
    let country = match (&site.country_code, &site.country) {
        (Some(code), Some(name)) => Some(format!("{code} ({name})")),
        (Some(one), None) | (None, Some(one)) => Some(one.clone()),
        (None, None) => None,
    };
    match (&site.metro, country) {
        (Some(metro), Some(country)) => Some(format!("{metro}, {country}")),
        (Some(metro), None) => Some(metro.clone()),
        (None, country) => country,
    }
}

/// A device of the section `devices`.
struct Node<'a> {
    id: &'a str,
    name: Option<&'a str>,
    address: Option<IpAddr>,
    rack: Option<&'a str>,
    host: Option<&'a str>,
    deployment: Option<&'a str>,
    /// False for a decommissioned device and for a provider port.
    placed: bool,
}

/// The devices by `id`, with the locations.
struct Nodes<'a> {
    tree: Tree<'a>,
    by_id: BTreeMap<&'a str, Node<'a>>,
}

impl<'a> Nodes<'a> {
    fn new(locations: &'a Value, devices: &'a Value) -> Nodes<'a> {
        let by_id = items(devices)
            .filter_map(|d| {
                let id = text(d, "id")?;
                Some((
                    id,
                    Node {
                        id,
                        name: text(d, "name"),
                        address: text(d, "primary_address").and_then(host_ip),
                        rack: text(d, "rack_id"),
                        host: text(d, "hosting_device_id"),
                        deployment: text(d, "deployment_location_id"),
                        placed: text(d, "status") != Some(DECOMMISSIONED)
                            && d.get("is_provider_port") != Some(&Value::Bool(true)),
                    },
                ))
            })
            .collect();
        Nodes {
            tree: Tree::new(locations),
            by_id,
        }
    }

    /// The `id` of the site of a device: the site of its rack, else the
    /// site of the device that hosts it, else the site of the location of
    /// its deployment.
    fn site_of(&self, id: &'a str, seen: &mut BTreeSet<&'a str>) -> Option<&'a str> {
        if !seen.insert(id) {
            return None;
        }
        let n = self.by_id.get(id)?;
        n.rack
            .and_then(|r| self.tree.site_of(r))
            .or_else(|| n.host.and_then(|h| self.site_of(h, seen)))
            .or_else(|| n.deployment.and_then(|l| self.tree.site_of(l)))
    }
}

/// The IP address of the host of an inventory address or of an Infrahub
/// `primary_address`: the text with no URL scheme, no prefix length, no
/// path, no brackets and no port. `None` for a host name.
pub fn host_ip(address: &str) -> Option<IpAddr> {
    let rest = address.split_once("://").map_or(address, |(_, r)| r);
    let rest = rest.split('/').next().unwrap_or(rest);
    if let Ok(ip) = rest.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(inner) = rest.strip_prefix('[') {
        return inner.split(']').next()?.parse().ok();
    }
    rest.rsplit_once(':')?.0.parse().ok()
}

/// The first label of a name in lower case. A name that is an IP address
/// has no first label.
fn short(name: &str) -> Option<String> {
    if name.parse::<IpAddr>().is_ok() {
        return None;
    }
    let label = name.split('.').next().unwrap_or(name);
    (!label.is_empty()).then(|| label.to_lowercase())
}

/// The rule of a match, the strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    Address,
    Name,
    ShortName,
}

impl Rule {
    fn word(self) -> &'static str {
        match self {
            Rule::Address => "address",
            Rule::Name => "name",
            Rule::ShortName => "short name",
        }
    }
}

/// The inventory devices by each key of a match.
struct Index<'a> {
    address: BTreeMap<IpAddr, Vec<&'a str>>,
    name: BTreeMap<String, Vec<&'a str>>,
    short: BTreeMap<String, Vec<&'a str>>,
}

impl<'a> Index<'a> {
    fn new(inventory: &'a [InventoryDevice]) -> Index<'a> {
        let mut x = Index {
            address: BTreeMap::new(),
            name: BTreeMap::new(),
            short: BTreeMap::new(),
        };
        for d in inventory {
            let name = d.name.as_str();
            if let Some(ip) = host_ip(&d.address) {
                x.address.entry(ip).or_default().push(name);
            }
            x.name.entry(name.to_lowercase()).or_default().push(name);
            if let Some(s) = short(name) {
                x.short.entry(s).or_default().push(name);
            }
        }
        x
    }

    /// The inventory devices of the first rule that finds one, with the
    /// rule.
    fn find(&self, n: &Node) -> Option<(Rule, &[&'a str])> {
        let name = n.name.map(str::to_lowercase);
        [
            (Rule::Address, n.address.and_then(|a| self.address.get(&a))),
            (Rule::Name, name.as_ref().and_then(|s| self.name.get(s))),
            (
                Rule::ShortName,
                n.name.and_then(short).and_then(|s| self.short.get(&s)),
            ),
        ]
        .into_iter()
        .find_map(|(rule, found)| Some((rule, found?.as_slice())))
    }
}

/// The changes of the import of the Infrahub device `device`, from its
/// sections `locations` and `devices`, for the devices of the inventory.
/// `site_sources` holds the source of the site of each inventory device
/// that has one.
pub fn plan(
    device: &str,
    locations: &Value,
    devices: &Value,
    inventory: &[InventoryDevice],
    site_sources: &BTreeMap<String, String>,
) -> Plan {
    let source = infrahub_site_source(device);
    let mut nodes = Nodes::new(locations, devices);
    let mut summary = Summary::default();
    let mut seen = BTreeSet::new();
    for id in items(devices).filter_map(|d| text(d, "id")) {
        if !seen.insert(id) && nodes.by_id.remove(id).is_some() {
            summary
                .notes
                .push(format!("duplicate Infrahub device ID {id}"));
        }
    }
    let mut changes = Vec::new();

    let mut named: BTreeMap<String, Vec<(&str, Site)>> = BTreeMap::new();
    for (&id, l) in &nodes.tree.0 {
        if l.role != "site" {
            continue;
        }
        match nodes.tree.site(id, &source) {
            Some(s) if valid_device_name(&s.name) => {
                named.entry(s.name.clone()).or_default().push((id, s));
            }
            Some(s) => summary.notes.push(format!(
                "the site {id} has the shortname {:?}, which has a '/' or a space",
                s.name
            )),
            None => summary
                .notes
                .push(format!("the site {id} has no shortname")),
        }
    }
    let mut sites: BTreeMap<&str, Site> = BTreeMap::new();
    for (name, mut same) in named {
        if same.len() > 1 {
            let ids: Vec<&str> = same.iter().map(|(id, _)| *id).collect();
            summary.notes.push(format!(
                "the sites {} have the shortname {name}",
                ids.join(" and ")
            ));
            continue;
        }
        let (id, site) = same.remove(0);
        changes.push(Change::PutSite(site.clone()));
        sites.insert(id, site);
    }
    summary.sites = sites.len();

    let index = Index::new(inventory);
    let mut claims: BTreeMap<&str, Vec<(Rule, &Node)>> = BTreeMap::new();
    for n in nodes.by_id.values().filter(|n| n.placed) {
        match index.find(n) {
            None => summary.unmatched += 1,
            Some((rule, [one])) => claims.entry(*one).or_default().push((rule, n)),
            Some((rule, many)) => summary.notes.push(format!(
                "the Infrahub device {} matches the inventory devices {} by its {}",
                n.name.unwrap_or(n.id),
                many.join(" and "),
                rule.word()
            )),
        }
    }
    let by_name: BTreeMap<&str, &InventoryDevice> =
        inventory.iter().map(|d| (d.name.as_str(), d)).collect();
    for (name, mut found) in claims {
        found.sort_by_key(|(rule, n)| (*rule, n.id));
        let best = found[0].0;
        let same: Vec<&Node> = found
            .iter()
            .filter(|(rule, _)| *rule == best)
            .map(|(_, n)| *n)
            .collect();
        summary.unmatched += found.len() - same.len();
        let [n] = same.as_slice() else {
            let ids: Vec<&str> = same.iter().map(|n| n.id).collect();
            summary.notes.push(format!(
                "the Infrahub devices {} match the inventory device {name} by their {}",
                ids.join(" and "),
                best.word()
            ));
            continue;
        };
        let Some(site) = nodes
            .site_of(n.id, &mut BTreeSet::new())
            .and_then(|id| sites.get(id))
        else {
            continue;
        };
        let old = by_name[name];
        let free = old.site.is_none() && old.location.is_none();
        match site_sources.get(name) {
            Some(s) if *s != source => summary.kept.push(name.to_string()),
            None if !free => summary.kept.push(name.to_string()),
            _ => {
                let location = location_text(site);
                if old.site.as_deref() != Some(site.name.as_str()) || old.location != location {
                    summary.placed.push(name.to_string());
                    changes.push(Change::PlaceDevice {
                        device: name.to_string(),
                        site: site.name.clone(),
                        location,
                        source: source.clone(),
                    });
                }
            }
        }
    }
    Plan { changes, summary }
}

/// Plans the import of the Infrahub device `device` on the inventory of
/// the database and writes the changes in one transaction as the actor
/// `infrahub:<device>`.
pub async fn apply(
    db: &Db,
    device: &str,
    locations: &Value,
    devices: &Value,
) -> Result<Report, rsim_inventory::Error> {
    let inventory = db.load().await?;
    let site_sources = db.site_sources().await?;
    let Plan { changes, summary } = plan(
        device,
        locations,
        devices,
        &inventory.devices,
        &site_sources,
    );
    let version = db.apply(&infrahub_site_source(device), &changes).await?;
    Ok(Report { version, summary })
}

/// The stored sections of [`SECTIONS`] of the Infrahub device `device` in
/// the newest snapshot.
fn stored(store: &Store, device: &str) -> Result<[Value; 2], String> {
    let snapshot = store
        .latest()
        .map_err(|e| e.to_string())?
        .ok_or("the store has no snapshot")?;
    let manifest = snapshot
        .devices
        .get(device)
        .ok_or_else(|| format!("no device {device} in the snapshot"))?;
    if manifest.vendor != Vendor::Infrahub.name() {
        return Err(format!(
            "the device {device} of the vendor {} has no site import",
            manifest.vendor
        ));
    }
    let read = |name: &str| -> Result<Value, String> {
        let entry = manifest
            .section(name)
            .ok_or_else(|| format!("the section {name} of {device} is missing"))?;
        match &entry.status {
            SectionStatus::Fresh => {}
            SectionStatus::Old { error } => {
                return Err(format!("the section {name} of {device} is stale: {error}"));
            }
            SectionStatus::Missing { error } => {
                return Err(format!(
                    "the section {name} of {device} was not collected: {error}"
                ));
            }
            SectionStatus::Absent { reason } => {
                return Err(format!(
                    "the section {name} of {device} is absent: {reason}"
                ));
            }
        }
        let blob = entry
            .blob
            .as_ref()
            .ok_or_else(|| format!("the section {name} of {device} has no blob"))?;
        let bytes = store.read_blob(blob).map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("the section {name} of {device} is not JSON: {e}"))
    };
    Ok([read(SECTIONS[0])?, read(SECTIONS[1])?])
}

/// Imports the sites of the Infrahub device `device` from its sections in
/// the newest snapshot of the store.
pub async fn import(db: &Db, store: &Store, device: &str) -> Result<Report, String> {
    let [locations, devices] = stored(store, device)?;
    apply(db, device, &locations, &devices)
        .await
        .map_err(|e| e.to_string())
}

/// The devices of the vendor `infrahub` whose setting `import_sites` is
/// on.
pub fn importers(inventory: &Inventory) -> BTreeSet<String> {
    inventory
        .resolve()
        .unwrap_or_default()
        .into_iter()
        .filter(|d| {
            d.vendor == Vendor::Infrahub.name() && d.settings.import_sites.value == ImportSites::On
        })
        .map(|d| d.name)
        .collect()
}

/// Imports the sites of each device of `collected` that is one of the
/// [`importers`] of the inventory. Gives the result of each import, in the
/// order of `collected`.
pub async fn import_collected(
    db: &Db,
    store: &Store,
    inventory: &Inventory,
    collected: &[String],
) -> Vec<(String, Result<Report, String>)> {
    let on = importers(inventory);
    let mut out = Vec::new();
    for device in collected.iter().filter(|d| on.contains(*d)) {
        out.push((device.clone(), import(db, store, device).await));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_address_has_no_scheme_no_port_and_no_prefix_length() {
        let ip = |s: &str| host_ip(s).map(|a| a.to_string());
        for text in [
            "192.0.2.11",
            "192.0.2.11/32",
            "192.0.2.11:22",
            "ssh://192.0.2.11:22",
            "https://192.0.2.11/",
        ] {
            assert_eq!(ip(text).as_deref(), Some("192.0.2.11"), "{text}");
        }
        for text in [
            "2001:db8::1",
            "2001:db8::1/128",
            "https://[2001:db8::1]:443",
        ] {
            assert_eq!(ip(text).as_deref(), Some("2001:db8::1"), "{text}");
        }
        for text in [
            "leaf-01",
            "leaf-01.example.net:22",
            "https://infrahub.example",
        ] {
            assert_eq!(ip(text), None, "{text}");
        }
    }

    #[test]
    fn the_short_name_is_the_first_label_and_an_address_has_none() {
        assert_eq!(short("Leaf-01.example.net").as_deref(), Some("leaf-01"));
        assert_eq!(short("leaf-01").as_deref(), Some("leaf-01"));
        assert_eq!(short("192.0.2.1"), None);
    }

    #[test]
    fn the_location_text_has_only_the_parts_of_the_site() {
        let mut s = Site::manual("ktw-1");
        assert_eq!(location_text(&s), None);
        s.country = Some("Poland".into());
        assert_eq!(location_text(&s).as_deref(), Some("Poland"));
        s.country_code = Some("pl".into());
        assert_eq!(location_text(&s).as_deref(), Some("pl (Poland)"));
        s.metro = Some("Katowice".into());
        assert_eq!(location_text(&s).as_deref(), Some("Katowice, pl (Poland)"));
        s.country = None;
        s.country_code = None;
        assert_eq!(location_text(&s).as_deref(), Some("Katowice"));
    }
}
