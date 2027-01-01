//! Match the age-sensitive pairs of external observations in one cycle.
//! This is an invalidation index, not a way to import a route. Ingestion
//! verifies the reciprocal interface addresses, area policy and bodies
//! before it may use a complete neighbour's report.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rsim_store::{Format, Hash, SectionEntry, SectionStatus, Snapshot, Store, StoreError};
use serde_json::Value;

use super::{Ages, identifier};

pub(crate) fn external(name: &str) -> bool {
    matches!(
        name,
        "ospf_lsdb_external"
            | "ospf_lsdb_nssa_external"
            | "ospfv3_lsdb_external"
            | "ospfv3_lsdb_nssa"
    )
}

fn number(s: &str, hex: bool) -> Option<u32> {
    let v = s.split_whitespace().next()?.trim_end_matches(',');
    if let Some(h) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else if hex || v.bytes().any(|c| c.is_ascii_alphabetic()) {
        u32::from_str_radix(v, 16).ok()
    } else {
        v.parse().ok()
    }
}

fn address(value: &str) -> Option<IpAddr> {
    let first = value.split_whitespace().next()?.trim_end_matches(',');
    first.split('/').next()?.parse().ok()
}

fn length(value: &str) -> Option<u8> {
    let word = value
        .split_whitespace()
        .next()?
        .trim_start_matches('/')
        .trim_end_matches(',');
    word.parse().ok().or_else(|| {
        let mask = u32::from(word.parse::<Ipv4Addr>().ok()?);
        (mask.leading_ones() + mask.trailing_zeros() == 32).then_some(mask.leading_ones() as u8)
    })
}

#[derive(Default, PartialEq, Eq, PartialOrd, Ord)]
struct Shape {
    network: Option<Ipv6Addr>,
    length: Option<u8>,
    forwarding: Option<IpAddr>,
    propagate: bool,
}

impl Shape {
    fn prefix(&mut self, value: &str) {
        let (ip, len) = value.split_once('/').unwrap_or((value, ""));
        self.network = ip.trim().parse().ok();
        self.length = length(len).or(self.length);
    }

    fn finish(mut self, nssa: bool) -> Self {
        self.propagate &= nssa;
        if let (Some(ip), Some(bits @ 0..=128)) = (self.network, self.length) {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            self.network = Some((u128::from(ip) & mask).into());
        }
        self
    }
}

#[derive(Default)]
pub(super) struct Instance {
    reporter: Option<u32>,
    seq: Option<u32>,
    checksum: Option<u32>,
    metric: Option<u32>,
    types: u8,
    tag: Option<u32>,
    conflicting_tag: bool,
    shape: Shape,
}

impl Instance {
    pub(super) fn json(first: &impl Fn(&[&str]) -> Option<String>) -> Self {
        let frr_v2 = first(&["lsaSeqNumber", "sequenceNumber"]).is_some();
        let mut row = Self {
            seq: first(&[
                "seqno",
                "seq",
                "seq_no",
                "seqnum",
                "lsaSeqNumber",
                "sequenceNumber",
                "lsSequenceNumber",
            ])
            .and_then(|v| number(&v, frr_v2)),
            checksum: first(&[
                "checksum",
                "cksum",
                "lsa_checksum",
                "lsa_cksum",
                "chksum",
                "lsaChecksum",
                "lsChecksum",
            ])
            .and_then(|v| number(&v, frr_v2)),
            metric: first(&["metric", "cost", "tos0_metric", "tos0Metric"])
                .and_then(|v| number(&v, false)),
            ..Self::default()
        };
        for name in [
            "metricType",
            "externalMetricType",
            "metrictype",
            "metric_type",
            "ext_type",
        ] {
            if let Some(value) = first(&[name]) {
                row.metric_type(&value);
            }
        }
        row.shape.length = first(&[
            "networkMask",
            "netmask",
            "mask",
            "masklen",
            "prefixlen",
            "prefix_len",
            "plen",
        ])
        .as_deref()
        .and_then(length);
        if let Some(prefix) = first(&["prefix", "ipv6_prefix", "addr"]) {
            row.shape.prefix(&prefix);
        }
        row.shape.forwarding = first(&[
            "forwardAddress",
            "forwardingAddress",
            "nssaForwardAddress",
            "fwdaddr",
            "fwd_addr",
            "forwarding_address",
        ])
        .as_deref()
        .and_then(address);
        for field in [
            "externalRouteTag",
            "routeTag",
            "tag",
            "route_tag",
            "ext_tag",
            "external_tag",
        ] {
            if let Some(value) = first(&[field]) {
                row.observe_tag(&value);
            }
        }
        row.shape.propagate = first(&["propagate", "p_bit", "pBit"]).is_some_and(|v| {
            matches!(
                v.to_ascii_lowercase().as_str(),
                "true" | "yes" | "enabled" | "1"
            )
        }) || first(&["options", "lsaOptions", "lsa_options"])
            .is_some_and(|v| v.contains("NP") || v.contains("N/P"))
            || first(&["prefixOptions"]).is_some_and(|v| v.contains('P'));
        if let Some(bits) = first(&["bits"]) {
            row.types |= match bits.as_bytes() {
                [b'E', b'F' | b'-', b'T' | b'-'] => 2,
                [b'-', b'F' | b'-', b'T' | b'-'] => 1,
                _ => 0,
            };
        }
        row
    }

    pub(super) fn text(reporter: Option<u32>) -> Self {
        Self {
            reporter,
            ..Self::default()
        }
    }

    pub(super) fn field(&mut self, line: &str) {
        if let Some(v) = line.strip_prefix("LS Seq Number:") {
            self.seq = number(v, true);
        } else if let Some(v) = line
            .strip_prefix("Checksum:")
            .or_else(|| line.strip_prefix("LS Checksum:"))
        {
            self.checksum = number(v, true);
        } else if let Some(v) = line.strip_prefix("Network Mask:") {
            self.shape.length = length(v);
        } else if let Some(v) = line.strip_prefix("Prefix Address:") {
            self.shape.prefix(v);
        } else if let Some(v) = line.strip_prefix("Prefix Length:") {
            self.shape.length = length(v);
            self.shape.propagate |= v
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == "P");
        } else if let Some(v) = line.strip_prefix("Prefix Options:") {
            self.shape.propagate |= v
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == "P");
        } else if let Some(v) = line.strip_prefix("Options:") {
            self.shape.propagate |= v.contains("NP")
                || v.contains("N/P")
                || (v.contains("Type 7/5 translation") && !v.contains("No Type 7/5 translation"));
        } else if let Some(v) = line
            .strip_prefix("Forwarding Address:")
            .or_else(|| line.strip_prefix("Forward Address:"))
        {
            self.shape.forwarding = address(v);
        } else if let Some(v) = line
            .strip_prefix("External Route Tag:")
            .or_else(|| line.strip_prefix("Route Tag:"))
        {
            self.observe_tag(v.split_whitespace().next().unwrap_or_default());
        } else if let Some(v) = line.strip_prefix("Metric Type:") {
            self.metric_type(v);
        } else if let Some((_, v)) = line.split_once("Metric:") {
            self.metric = number(v, false);
        }
    }

    fn observe_tag(&mut self, value: &str) {
        let word = value.trim().trim_end_matches(',');
        let tag = match word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => word.parse().ok(),
        };
        if let Some(tag) = tag {
            self.conflicting_tag |= *self.tag.get_or_insert(tag) != tag;
        }
    }

    fn metric_type(&mut self, value: &str) {
        let text = value.trim().to_ascii_lowercase();
        let word = text
            .strip_prefix("type ")
            .unwrap_or(&text)
            .split_whitespace()
            .next()
            .unwrap_or_default();
        self.types |= match word.trim_end_matches(',') {
            "1" | "e1" | "type-1" => 1,
            "2" | "e2" | "type-2" => 2,
            _ => 0,
        };
    }
}

fn read(format: Format, bytes: &[u8]) -> Result<Ages, StoreError> {
    let mut ages = Ages {
        copies: Some(Vec::new()),
        ..Ages::default()
    };
    match format {
        Format::Json => ages.json(&serde_json::from_slice(bytes)?, &Default::default(), false),
        Format::Text => ages.text(bytes),
    }
    Ok(ages)
}

#[derive(Clone, Copy)]
enum Evidence {
    Process,
    Interfaces,
    Peers,
}

#[derive(Default)]
struct Neighbours {
    routers: BTreeSet<u32>,
    addresses: BTreeSet<(String, IpAddr)>,
    full: Vec<(u32, String, IpAddr)>,
}

fn full(state: &str) -> bool {
    state
        .split('/')
        .next()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("FULL"))
}

impl Neighbours {
    fn json(&mut self, value: &Value, parent: &str, section: Evidence) {
        match value {
            Value::Object(map) => {
                let first = |keys: &[&str]| {
                    keys.iter()
                        .find_map(|k| map.get(*k).and_then(Value::as_str))
                };
                match section {
                    Evidence::Process => {
                        if let Some(id) = first(&["routerId", "rid", "router_id", "routerid"])
                            .and_then(identifier)
                        {
                            self.routers.insert(id);
                        }
                    }
                    Evidence::Interfaces => {
                        let name = first(&["ifname", "if_name", "intf_name"]).unwrap_or(parent);
                        if let Some(ip) = first(&[
                            "addr",
                            "ip_addr",
                            "ipaddr",
                            "ipv6_addr",
                            "linklocal",
                            "ipAddress",
                        ])
                        .and_then(address)
                        {
                            self.addresses.insert((name.to_owned(), ip));
                        }
                        if let Some(list) = map.get("internetAddress").and_then(Value::as_array) {
                            for ip in list
                                .iter()
                                .filter_map(|row| row.get("address")?.as_str().and_then(address))
                            {
                                self.addresses.insert((name.to_owned(), ip));
                            }
                        }
                    }
                    Evidence::Peers => {
                        if first(&["state", "nbrstate", "nbr_state", "nbrState"]).is_some_and(full)
                            && let Some(id) = first(&["neighborId", "rid", "nbr_rid", "router_id"])
                                .and_then(identifier)
                                .or_else(|| identifier(parent))
                            && let Some(peer) =
                                first(&["address", "addr", "ipaddr", "nbr_addr"]).and_then(address)
                            && let Some(port) = first(&["ifaceName", "interfaceName"])
                                .and_then(|i| i.split(':').next())
                                .or_else(|| first(&["intf", "ifname", "if_name"]))
                        {
                            self.full.push((id, port.trim().to_owned(), peer));
                        }
                    }
                }
                for (key, child) in map {
                    self.json(child, key, section);
                }
            }
            Value::Array(values) => {
                for child in values {
                    self.json(child, parent, section);
                }
            }
            _ => {}
        }
    }

    fn add(&mut self, format: Format, bytes: &[u8], section: Evidence) -> Result<(), StoreError> {
        if format == Format::Json {
            self.json(&serde_json::from_slice(bytes)?, "", section);
            return Ok(());
        }
        let text = String::from_utf8_lossy(bytes);
        let mut port = "";
        for line in text.lines() {
            match section {
                Evidence::Process => {
                    if let Some((_, suffix)) = line.split_once("with ID ")
                        && let Some(id) = identifier(suffix)
                    {
                        self.routers.insert(id);
                    }
                }
                Evidence::Interfaces => {
                    if !line.starts_with(' ')
                        && let Some((name, _)) = line.split_once(" is ")
                    {
                        port = name;
                    } else {
                        let lower = line.to_ascii_lowercase();
                        if let Some((_, tail)) = lower
                            .split_once("internet address ")
                            .or_else(|| lower.split_once("link local address "))
                            && let Some(ip) = address(tail)
                        {
                            self.addresses.insert((port.to_owned(), ip));
                        }
                    }
                }
                Evidence::Peers => {
                    let mut words = line.split_whitespace();
                    if let Some(id) = words.next().and_then(identifier)
                        && words.nth(1).is_some_and(full)
                        && let Some(port) = words.next_back()
                        && let Some(peer) = words.find_map(address)
                    {
                        self.full.push((id, port.to_owned(), peer));
                    }
                }
            }
        }
        Ok(())
    }

    fn connected(&self, local: Option<u32>, other: &Self, remote: Option<u32>) -> bool {
        let matches = |id, actual: Option<u32>, evidence: &Self| {
            actual.map_or_else(|| evidence.routers.contains(&id), |value| value == id)
        };
        self.full.iter().any(|(id, port, peer)| {
            matches(*id, remote, other)
                && other.full.iter().any(|(rid, far, here)| {
                    matches(*rid, local, self)
                        && here != peer
                        && !here.is_unspecified()
                        && !peer.is_unspecified()
                        && self.addresses.contains(&(port.clone(), *here))
                        && other.addresses.contains(&(far.clone(), *peer))
                })
        })
    }
}

type Source = (String, String);

#[derive(Default)]
pub(crate) struct Observations {
    fresh: BTreeMap<Source, (Format, Hash)>,
    clocks: BTreeMap<Source, Vec<Option<u32>>>,
    incomplete: BTreeSet<String>,
}

#[derive(PartialOrd, Ord, PartialEq, Eq)]
struct Key {
    section: String,
    vrf: String,
    area: Option<u32>,
    router: u32,
    id: u32,
    seq: u32,
    checksum: u32,
    metric: u32,
    shape: Shape,
}

struct CopyAge<'a> {
    source: &'a Source,
    reporter: Option<u32>,
    held: u32,
    observed: u32,
    types: u8,
    tag: Option<u32>,
    conflicting_tag: bool,
}

impl CopyAge<'_> {
    fn supplies(&self, receiver: &Self) -> bool {
        // A disagreement within one row can fill a hole on the other
        // side only when every reading agrees with the known fields.
        let mt_ok = receiver.types == 0
            || self.types == 0
            || (self.types != 3 && self.types == receiver.types);
        let tag_ok = receiver.tag.is_none()
            || self.tag.is_none()
            || (!self.conflicting_tag && !receiver.conflicting_tag && self.tag == receiver.tag);
        if !mt_ok || !tag_ok {
            return false;
        }
        (receiver.types == 0 && self.types != 0) || (receiver.tag.is_none() && self.tag.is_some())
    }
}

#[derive(Default)]
struct Copies<'a> {
    rows: Vec<CopyAge<'a>>,
}

/// A report has to tie the receiver and survive comparison with the
/// youngest eligible copy. Two neighbours can both tie the receiver
/// without tying each other (RFC 2328 section 13.1).
struct Comparison<'a> {
    local: &'a CopyAge<'a>,
    peers: Vec<&'a CopyAge<'a>>,
}

impl Comparison<'_> {
    fn promote(&self, changed: &BTreeSet<Source>) -> BTreeSet<Source> {
        let held = |row: &CopyAge<'_>| {
            if changed.contains(row.source) {
                row.observed
            } else {
                row.held
            }
        };
        let local = self.local;
        let previous = self
            .peers
            .iter()
            .copied()
            .filter(|p| held(p).abs_diff(held(local)) <= 900)
            .min_by_key(|p| held(p))
            .unwrap_or(local);
        let current = self
            .peers
            .iter()
            .copied()
            .filter(|p| p.observed.abs_diff(local.observed) <= 900)
            .min_by_key(|p| p.observed)
            .unwrap_or(local);
        let mut updates = BTreeSet::new();
        let mut promote = |row: &CopyAge<'_>| {
            if held(row) != row.observed {
                updates.insert(row.source.clone());
            }
        };
        for &peer in &self.peers {
            let before = held(peer).abs_diff(held(local)) <= 900;
            let after = peer.observed.abs_diff(local.observed) <= 900;
            let used = before && held(peer) <= held(previous) + 900;
            let needed = after && peer.observed <= current.observed + 900;
            if used != needed {
                promote(peer);
                if before != after {
                    promote(local);
                } else {
                    promote(previous);
                    promote(current);
                    // A change in the receiver clock may change which
                    // peer establishes the minimum.
                    if previous.observed.abs_diff(local.observed) > 900
                        || held(current).abs_diff(held(local)) > 900
                    {
                        promote(local);
                    }
                }
            }
        }
        updates
    }
}

impl Observations {
    pub(crate) fn new(
        base: Option<&Snapshot>,
        inventory: &BTreeSet<String>,
        due: &BTreeMap<String, bool>,
    ) -> Self {
        let mut view = Self::default();
        if !due.is_empty()
            && let Some(base) = base
        {
            for (id, device) in &base.devices {
                if inventory.contains(id) && !due.contains_key(id) {
                    view.observe(id, &device.sections);
                }
            }
        }
        view
    }

    pub(crate) fn observe(&mut self, device: &str, sections: &[SectionEntry]) {
        if !sections
            .iter()
            .any(|s| external(&s.name) && s.status == SectionStatus::Fresh)
        {
            return;
        }
        for s in sections {
            if (external(&s.name)
                || matches!(
                    s.name.as_str(),
                    "config"
                        | "ospf"
                        | "ospfv3"
                        | "ospf_neighbors"
                        | "ospfv3_neighbors"
                        | "ospf_interfaces"
                        | "ospfv3_interfaces"
                ))
                && s.status == SectionStatus::Fresh
                && let Some(blob) = s.blob
            {
                self.fresh
                    .insert((device.to_owned(), s.name.clone()), (s.format, blob));
            }
        }
    }

    pub(crate) fn defer(
        &mut self,
        device: &str,
        section: &SectionEntry,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        let ages = read(section.format, bytes)?;
        if ages
            .copies
            .iter()
            .flatten()
            .any(|instance| instance.types == 0 || instance.tag.is_none())
        {
            self.incomplete.insert(section.name.clone());
        }
        let clocks = ages.rows.into_iter().map(|(_, age)| age).collect();
        self.clocks
            .insert((device.to_owned(), section.name.clone()), clocks);
        Ok(())
    }

    // IOS XE can supply the VRF solely in the process configuration
    // or the process read, without a VRF in the database header.
    fn process_scopes(
        &self,
        store: &Store,
        id: &str,
    ) -> Result<BTreeMap<String, String>, StoreError> {
        let mut scopes = BTreeMap::new();
        if let Some((Format::Text, hash)) = self.fresh.get(&(id.to_owned(), "config".into())) {
            for line in String::from_utf8_lossy(&store.read_blob(hash)?).lines() {
                if let Some(rest) = line.trim_start().strip_prefix("router ospf ") {
                    let mut words = rest.split_whitespace();
                    if let (Some(process), Some("vrf"), Some(vrf)) =
                        (words.next(), words.next(), words.next())
                    {
                        scopes.insert(process.to_owned(), vrf.to_owned());
                    }
                }
            }
        }
        if let Some((Format::Text, hash)) = self.fresh.get(&(id.to_owned(), "ospf".into())) {
            let bytes = store.read_blob(hash)?;
            let text = String::from_utf8_lossy(&bytes);
            let mut process = None;
            for line in text.lines() {
                if let Some(rest) = line.trim_start().strip_prefix("Routing Process \"") {
                    process = rest
                        .split('"')
                        .next()
                        .and_then(|s| s.split_whitespace().nth(1));
                } else if let Some(name) = process
                    && let Some((_, rest)) =
                        line.split_once("Connected to MPLS VPN Superbackbone, VRF ")
                    && let Some(vrf) = rest.split_whitespace().next()
                {
                    scopes.insert(name.to_owned(), vrf.trim_end_matches(',').to_owned());
                }
            }
        }
        Ok(scopes)
    }

    fn neighbours(&self, store: &Store, source: &Source) -> Result<Neighbours, StoreError> {
        let mut evidence = Neighbours::default();
        let version = if source.1.starts_with("ospfv3") {
            "ospfv3"
        } else {
            "ospf"
        };
        for (name, section) in [
            (version.to_owned(), Evidence::Process),
            (format!("{version}_interfaces"), Evidence::Interfaces),
            (format!("{version}_neighbors"), Evidence::Peers),
        ] {
            if let Some((format, blob)) = self.fresh.get(&(source.0.clone(), name)) {
                evidence.add(*format, &store.read_blob(blob)?, section)?;
            }
        }
        Ok(evidence)
    }

    // Compare the normally retained bytes with the actual responses
    // of this cycle, including freshly changed and non-due devices.
    pub(crate) fn changed(&self, store: &Store) -> Result<BTreeSet<Source>, StoreError> {
        let mut groups = BTreeMap::<Key, Copies<'_>>::new();
        // An all-complete cohort needs no held reads or pair index.
        // Unchanged and non-due devices still need checking for gaps.
        let mut active = self.incomplete.clone();
        let candidates: BTreeSet<_> = self.clocks.keys().map(|k| &k.1).collect();
        for source in self.fresh.keys() {
            if candidates.contains(&source.1) && !self.clocks.contains_key(source) {
                active.insert(source.1.clone());
            }
        }
        let mut scopes = BTreeMap::new();
        for (source, (format, hash)) in &self.fresh {
            if !active.contains(&source.1) {
                continue;
            }
            let ages = read(*format, &store.read_blob(hash)?)?;
            let current = self.clocks.get(source);
            let instances = ages.copies.expect("external instance fields");
            for (i, ((key, age), instance)) in ages.rows.into_iter().zip(instances).enumerate() {
                let (
                    Some(router),
                    Some(id),
                    Some(seq),
                    Some(checksum),
                    Some(metric),
                    Some(held @ 0..3600),
                ) = (
                    key.router,
                    key.id,
                    instance.seq,
                    instance.checksum,
                    instance.metric,
                    age,
                )
                else {
                    continue;
                };
                let observed = current
                    .and_then(|rows| rows.get(i))
                    .copied()
                    .flatten()
                    .unwrap_or(held);
                let vrf = key
                    .process
                    .split_once(", VRF ")
                    .map(|(_, vrf)| vrf.trim())
                    .unwrap_or(&key.vrf);
                let vrf =
                    if vrf.is_empty() && *format == Format::Text && source.1.starts_with("ospf_") {
                        if let std::collections::btree_map::Entry::Vacant(slot) =
                            scopes.entry(&source.0)
                        {
                            slot.insert(self.process_scopes(store, &source.0)?);
                        }
                        scopes[&source.0]
                            .get(&key.process)
                            .map_or("default", String::as_str)
                    } else if vrf.is_empty() {
                        "default"
                    } else {
                        vrf
                    };
                let group = groups
                    .entry(Key {
                        section: source.1.clone(),
                        shape: instance.shape.finish(source.1.contains("nssa")),
                        vrf: vrf.to_owned(),
                        area: if source.1.contains("nssa") {
                            key.area
                        } else {
                            None
                        },
                        router,
                        id,
                        seq,
                        checksum,
                        metric,
                    })
                    .or_default();
                let row = CopyAge {
                    source,
                    reporter: instance.reporter,
                    held,
                    observed,
                    types: instance.types,
                    tag: instance.tag,
                    conflicting_tag: instance.conflicting_tag,
                };
                group.rows.push(row);
            }
        }
        let mut adjacency = BTreeMap::new();
        let mut connected = BTreeMap::new();
        let mut comparisons = Vec::new();
        let mut reads = BTreeMap::new();
        for group in groups.values() {
            let rows = &group.rows;
            if rows.len() < 2 || rows.iter().all(|r| r.observed == r.held) {
                continue;
            }
            let youngest = rows.iter().map(|r| r.held.min(r.observed)).min().unwrap();
            if rows
                .iter()
                .all(|r| r.held.max(r.observed) <= youngest + 900)
            {
                continue;
            }
            let any_type = rows.iter().any(|r| r.types != 0);
            let any_tag = rows.iter().any(|r| r.tag.is_some());
            for a in rows
                .iter()
                .filter(|r| (r.types == 0 && any_type) || (r.tag.is_none() && any_tag))
            {
                let mut peers = Vec::new();
                for b in rows {
                    if a.source.0 == b.source.0 || !b.supplies(a) {
                        continue;
                    }
                    let pair = ((a.source, a.reporter), (b.source, b.reporter));
                    if let std::collections::btree_map::Entry::Vacant(slot) = connected.entry(pair)
                    {
                        for key in [a.source, b.source] {
                            if let std::collections::btree_map::Entry::Vacant(entry) =
                                adjacency.entry(key)
                            {
                                entry.insert(self.neighbours(store, key)?);
                            }
                        }
                        slot.insert(adjacency[a.source].connected(
                            a.reporter,
                            &adjacency[b.source],
                            b.reporter,
                        ));
                    }
                    if connected[&pair] {
                        peers.push(b);
                    }
                }
                if !peers.is_empty() {
                    for row in std::iter::once(a).chain(peers.iter().copied()) {
                        reads
                            .entry(row.source)
                            .or_insert_with(Vec::new)
                            .push(comparisons.len());
                    }
                    comparisons.push(Comparison { local: a, peers });
                }
            }
        }
        // Moving one section can move several clocks. Recheck only
        // comparisons that read a newly promoted section.
        let mut pending = (0..comparisons.len()).collect::<BTreeSet<_>>();
        let mut changed = BTreeSet::new();
        while let Some(index) = pending.pop_first() {
            for source in comparisons[index].promote(&changed) {
                pending.extend(reads[&source].iter().copied());
                changed.insert(source);
            }
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_store::{Class, Keys};
    use serde_json::json;

    #[test]
    fn only_a_matching_frr_external_can_change_the_ios_comparison() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Keys::new([1; 32], [2; 32])).unwrap();
        let mut view = Observations::default();
        let mut text = |name: &str, body: &str| {
            view.fresh.insert(
                ("ios".into(), name.into()),
                (Format::Text, store.put_blob(body.as_bytes()).unwrap()),
            );
        };
        text("config", "router ospf 10 vrf RED\n");
        text(
            "ospf_interfaces",
            "GigabitEthernet1 is up, line protocol is up\n  Internet Address 192.0.2.1/30, Area 0\n",
        );
        text(
            "ospf_neighbors",
            "198.51.100.2 0 FULL/- 00:00:30 192.0.2.2 GigabitEthernet1\n",
        );
        text(
            "ospf_lsdb_external",
            "OSPF Router with ID (198.51.100.1) (Process ID 10)
Type-5 AS External Link States
LS age: 100
Link State ID: 203.0.113.64
Advertising Router: 198.51.100.2
LS Seq Number: 80000001
Checksum: 0x1A2B
Network Mask: /26
Metric Type: unread
Metric: 20
",
        );
        let answer = |vrf: &str, body: Value| json!({ (vrf): { "answer": body } }).to_string();
        let key = |name: &str| ("frr".to_owned(), name.to_owned());
        let blob = |text: String| store.put_blob(text.as_bytes()).unwrap();
        for (vrf, sum, metric, age, state, far, mask, expected) in [
            ("RED", "1a2b", 20, 1000, "Full", "192.0.2.2", 26, false),
            ("RED", "1a2b", 20, 1001, "Full", "192.0.2.2", 26, true),
            ("RED", "1a2b", 20, 1001, "Init", "192.0.2.2", 26, false),
            ("BLUE", "1a2b", 20, 1001, "Full", "192.0.2.2", 26, false),
            ("RED", "1a2c", 20, 1001, "Full", "192.0.2.2", 26, false),
            ("RED", "1a2b", 21, 1001, "Full", "192.0.2.2", 26, false),
            ("RED", "1a2b", 20, 1001, "Full", "192.0.2.6", 26, false),
            ("RED", "1a2b", 20, 1001, "Full", "192.0.2.2", 27, false),
            ("RED", "1a2b", 20, 1001, "Full", "192.0.2.2", 26, true),
        ] {
            let router = "198.51.100.2";
            let external = |age| {
                answer(
                    vrf,
                    json!({"asExternalLinkStates": [{
                        "advertisedRouter":router, "lsId":"203.0.113.64", "networkMask":mask, "metric":metric,
                        "metricType":"E1", "lsaAge":age, "lsaSeqNumber":"80000001", "checksum":sum
                    }]}),
                )
            };
            let name = "ospf_lsdb_external";
            let previous = blob(external(100));
            let process = answer(vrf, json!({"routerId":router}));
            let neighbors = answer(
                vrf,
                json!({"neighbors":{"198.51.100.1":[{
                    "nbrState":state, "address":"192.0.2.1", "ifaceName":"eth0"
                }]}}),
            );
            let interfaces = answer(
                vrf,
                json!({"interfaces": {"eth0":{"area":"0.0.0.0", "ipAddress":far}}}),
            );
            view.fresh
                .insert(key("ospf_interfaces"), (Format::Json, blob(interfaces)));
            view.fresh
                .insert(key("ospf"), (Format::Json, blob(process)));
            view.fresh
                .insert(key("ospf_neighbors"), (Format::Json, blob(neighbors)));
            view.fresh.insert(key(name), (Format::Json, previous));
            let section = SectionEntry {
                name: name.into(),
                command: super::super::frr_v2_command(name, vrf).unwrap(),
                format: Format::Json,
                class: Class::Observation,
                status: SectionStatus::Fresh,
                change_hash: None,
                blob: Some(previous),
                collected_at: Some(1),
            };
            view.defer("frr", &section, external(age).as_bytes())
                .unwrap();
            let changed = view.changed(&store).unwrap();
            assert_eq!(
                changed,
                expected
                    .then(|| key(name))
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
                "{vrf} {sum} {age} {state} {far} /{mask}"
            );
        }
    }

    #[test]
    fn missing_external_tag_promotes_only_across_the_max_age_diff_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Keys::new([3; 32], [4; 32])).unwrap();
        let answer = |body: Value| json!({ "default": { "answer": body } }).to_string();
        let blob = |text: String| store.put_blob(text.as_bytes()).unwrap();
        let key = |dev: &str, name: &str| (dev.to_owned(), name.to_owned());
        let name = "ospf_lsdb_external";

        let ios_body = |mt: &str, tag_line: &str, age: u32| {
            format!(
                "OSPF Router with ID (198.51.100.1) (Process ID 10)
Type-5 AS External Link States
LS age: {age}
Link State ID: 203.0.113.64
Advertising Router: 198.51.100.2
LS Seq Number: 80000001
Checksum: 0x1A2B
Network Mask: /26
Metric Type: {mt}
Metric: 20
{tag_line}"
            )
        };
        let frr_body = |mt: &str, tag: Option<u32>, age: u32| {
            let mut row = json!({
                "advertisedRouter": "198.51.100.2",
                "lsId": "203.0.113.64",
                "networkMask": 26,
                "metric": 20,
                "metricType": mt,
                "lsaAge": age,
                "lsaSeqNumber": "80000001",
                "checksum": "1a2b",
            });
            if let Some(t) = tag {
                row["externalRouteTag"] = json!(t);
            }
            answer(json!({"asExternalLinkStates": [row]}))
        };

        for (ios_mt, ios_tag, ios_held, ios_obs, frr_mt, frr_tag, frr_held, frr_obs, expected) in [
            // Known E2 + missing tag on IOS, E2 + tag 42 on FRR:
            // 899 and 900 stay suppressed; 901 promotes FRR; restoring 1001->1000 promotes FRR.
            ("2", "", 100, 100, "E2", Some(42), 100, 999, vec![]),
            ("2", "", 100, 100, "E2", Some(42), 100, 1000, vec![]),
            ("2", "", 100, 100, "E2", Some(42), 100, 1001, vec!["frr"]),
            ("2", "", 100, 100, "E2", Some(42), 1001, 1000, vec!["frr"]),
            // A malformed tag leaves the E bit in force. Only an
            // unsigned decimal or explicitly hexadecimal tag is usable.
            (
                "2",
                "External Route Tag: dead\n",
                100,
                100,
                "E2",
                Some(42),
                100,
                1001,
                vec!["frr"],
            ),
            (
                "2",
                "External Route Tag: 42\nRoute Tag: unread\n",
                100,
                100,
                "E2",
                Some(42),
                100,
                1001,
                vec![],
            ),
            (
                "2",
                "External Route Tag: 7\nRoute Tag: 42\n",
                100,
                100,
                "E2",
                Some(42),
                100,
                1001,
                vec![],
            ),
            // Both aliases give the E bit and neither receiver value
            // contradicts the tags. Losing this copy changes the evidence.
            (
                "2",
                "External Route Tag: 7\nRoute Tag: 42\n",
                100,
                1001,
                "unread",
                None,
                100,
                100,
                vec!["ios"],
            ),
            // A tag dispute does not bar an independently known E bit.
            (
                "unread",
                "External Route Tag: 7\nRoute Tag: 42\n",
                100,
                100,
                "E2",
                None,
                100,
                1001,
                vec!["frr"],
            ),
            // Reverse direction: IOS ages from 100 to 1001 while FRR stays at 100.
            ("2", "", 100, 1001, "E2", Some(42), 100, 100, vec!["ios"]),
            // Missing both E-bit and tag on IOS, complete on FRR.
            (
                "unread",
                "",
                100,
                100,
                "E1",
                Some(42),
                100,
                1001,
                vec!["frr"],
            ),
            // Conflicting metric type (E1 vs E2) never couples.
            ("1", "", 100, 100, "E2", Some(42), 100, 1001, vec![]),
            // Conflicting tags (7 vs 42) never couple.
            (
                "2",
                "External Route Tag: 7\n",
                100,
                100,
                "E2",
                Some(42),
                100,
                1001,
                vec![],
            ),
            // Both complete with matching E2 and tag 42: age-only churn stays suppressed.
            (
                "2",
                "External Route Tag: 42\n",
                100,
                100,
                "E2",
                Some(42),
                100,
                1001,
                vec![],
            ),
        ] {
            let mut view = Observations::default();
            view.fresh.insert(
                key("ios", "ospf_interfaces"),
                (
                    Format::Text,
                    blob("GigabitEthernet1 is up, line protocol is up\n  Internet Address 192.0.2.1/30, Area 0\n".into()),
                ),
            );
            view.fresh.insert(
                key("ios", "ospf_neighbors"),
                (
                    Format::Text,
                    blob("198.51.100.2 0 FULL/- 00:00:30 192.0.2.2 GigabitEthernet1\n".into()),
                ),
            );
            let ios_prev = blob(ios_body(ios_mt, ios_tag, ios_held));
            view.fresh
                .insert(key("ios", name), (Format::Text, ios_prev));
            let frr_prev = blob(frr_body(frr_mt, frr_tag, frr_held));
            view.fresh
                .insert(key("frr", name), (Format::Json, frr_prev));
            view.fresh.insert(
                key("frr", "ospf"),
                (
                    Format::Json,
                    blob(answer(json!({"routerId": "198.51.100.2"}))),
                ),
            );
            view.fresh.insert(
                key("frr", "ospf_neighbors"),
                (
                    Format::Json,
                    blob(answer(json!({"neighbors":{"198.51.100.1":[{
                        "nbrState":"Full", "address":"192.0.2.1", "ifaceName":"eth0"
                    }]}}))),
                ),
            );
            view.fresh.insert(
                key("frr", "ospf_interfaces"),
                (
                    Format::Json,
                    blob(answer(
                        json!({"interfaces": {"eth0":{"area":"0.0.0.0", "ipAddress":"192.0.2.2"}}}),
                    )),
                ),
            );
            if ios_held != ios_obs {
                let sec = SectionEntry {
                    name: name.into(),
                    command: "show ip ospf database external".into(),
                    format: Format::Text,
                    class: Class::Observation,
                    status: SectionStatus::Fresh,
                    change_hash: None,
                    blob: Some(ios_prev),
                    collected_at: Some(1),
                };
                view.defer("ios", &sec, ios_body(ios_mt, ios_tag, ios_obs).as_bytes())
                    .unwrap();
            }
            if frr_held != frr_obs {
                let sec = SectionEntry {
                    name: name.into(),
                    command: super::super::frr_v2_command(name, "default").unwrap(),
                    format: Format::Json,
                    class: Class::Observation,
                    status: SectionStatus::Fresh,
                    change_hash: None,
                    blob: Some(frr_prev),
                    collected_at: Some(1),
                };
                view.defer("frr", &sec, frr_body(frr_mt, frr_tag, frr_obs).as_bytes())
                    .unwrap();
            }
            let actual = view.changed(&store).unwrap();
            let want: BTreeSet<_> = expected.into_iter().map(|d| key(d, name)).collect();
            assert_eq!(
                actual, want,
                "ios={ios_mt}/{ios_tag:?}({ios_held}->{ios_obs}) frr={frr_mt}/{frr_tag:?}({frr_held}->{frr_obs})"
            );
        }
    }
}
