//! The lowering of each node of a cluster into layer 2 functions, with the
//! guest NICs as endpoints on their guest ports.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{
    BridgeDomainId, EndpointId, FunctionId, InterfaceId, Mac, NetFunction, PortId, Prefix,
    PrefixTable, SourceSpan, TriePrefixTable,
};
use rsim_engine::{AttachmentKind, AttachmentRecord, Endpoint};
use rsim_functions::{
    Flood, HostMac, HostPort, HostResolution, MacEntry, MacLookup, Meta, PortEgress, PortIngress,
    PortState, Unplaced, VendorProfile,
};

use crate::mtu::{InterfaceMtu, Mtus};
use crate::pve::coverage::port_reason;
use crate::pve::device_name;
use crate::pve::profile;
use crate::pve::read::{Cluster, Guest, Iface, Nic, Node};

/// The functions, endpoints, attachment records, MTUs and notes of a
/// cluster.
#[derive(Default)]
pub struct Lowered {
    pub functions: Vec<Arc<dyn NetFunction>>,
    pub endpoints: Vec<Endpoint>,
    pub attachments: Vec<AttachmentRecord>,
    /// The MTU of each guest port and of each node interface with `mtu`.
    pub mtu: Mtus,
    /// The twin device of each node.
    pub devices: Vec<String>,
    /// The notes of each twin device.
    pub notes: BTreeMap<String, Vec<String>>,
}

/// The bridge domains of a port: the domain of an untagged frame and the
/// domain of each tag.
#[derive(Clone, Debug, Default)]
struct Membership {
    native: Option<BridgeDomainId>,
    tagged: BTreeMap<u16, BridgeDomainId>,
}

impl Membership {
    fn domains(&self) -> impl Iterator<Item = &BridgeDomainId> {
        self.native.iter().chain(self.tagged.values())
    }
}

/// A guest NIC on its port.
struct GuestPort<'a> {
    guest: &'a Guest,
    nic: &'a Nic,
    port: String,
    endpoint: String,
    /// The bridge domains, when the bridge is a Linux bridge of the node.
    membership: Option<Membership>,
    state: PortState,
    addresses: Vec<(IpAddr, u8)>,
}

/// The endpoint name of a guest NIC: `<guest name>-<vmid>-net<N>`.
pub fn endpoint_id(g: &Guest, nic: &Nic) -> String {
    format!("{}-{}-net{}", g.name.replace(' ', "_"), g.vmid, nic.index)
}

/// The port of a guest NIC: `tap<vmid>i<N>` or `veth<vmid>i<N>`.
pub fn port_name(g: &Guest, nic: &Nic) -> String {
    format!("{}{}i{}", g.kind.port_prefix(), g.vmid, nic.index)
}

struct L<'a> {
    cluster: &'a Cluster,
    node: &'a Node,
    dev: String,
    profile: &'a VendorProfile,
    out: &'a mut Lowered,
}

impl L<'_> {
    fn id(&self, f: &str) -> FunctionId {
        FunctionId::new(format!("{}/{f}", self.dev))
    }
    fn meta(&self, f: &str, spans: Vec<SourceSpan>) -> Meta {
        let mut m = Meta::new(self.id(f), self.dev.as_str(), self.profile);
        m.provenance = spans;
        m
    }
    fn note(&mut self, text: String) {
        self.out
            .notes
            .entry(self.dev.clone())
            .or_default()
            .push(text);
    }
    fn push(&mut self, f: impl NetFunction + 'static) {
        self.out.functions.push(Arc::new(f));
    }

    /// The bridge domain of a bridge and a VLAN. A bridge that is not
    /// VLAN-aware has `<bridge>` for its untagged frames and `<bridge>v<tag>`
    /// for each tag of a guest NIC. A VLAN-aware bridge has `<bridge>/<vid>`.
    fn bd(&self, b: &Iface, vlan: Option<u16>) -> BridgeDomainId {
        let base = format!("{}/{}/{}", self.cluster.device, self.node.name, b.name);
        BridgeDomainId::new(match (b.vlan_aware, vlan) {
            (false, None) => base,
            (false, Some(t)) => format!("{base}v{t}"),
            (true, v) => format!("{base}/{}", v.unwrap_or(profile::VLAN_AWARE_PVID)),
        })
    }

    /// The VLANs of a VLAN-aware bridge other than its PVID.
    fn vids(b: &Iface) -> Vec<u16> {
        let ranges = if b.vids.is_empty() {
            vec![profile::VLAN_AWARE_VIDS]
        } else {
            b.vids.clone()
        };
        let set: BTreeSet<u16> = ranges.iter().flat_map(|(a, z)| *a..=*z).collect();
        set.into_iter()
            .filter(|v| *v != profile::VLAN_AWARE_PVID)
            .collect()
    }
}

/// Lowers each node of a cluster.
pub fn lower(c: &Cluster, profile: &VendorProfile) -> Lowered {
    let mut out = Lowered::default();
    out.notes
        .entry(c.device.clone())
        .or_default()
        .extend(c.notes.iter().cloned());
    for node in &c.nodes {
        let dev = device_name(&c.device, &node.name);
        out.devices.push(dev.clone());
        let mut l = L {
            cluster: c,
            node,
            dev,
            profile,
            out: &mut out,
        };
        lower_node(&mut l);
    }
    for g in c.guests.iter().filter(|g| c.node(&g.node).is_none()) {
        out.notes
            .entry(c.device.clone())
            .or_default()
            .push(format!("guest {}: node {} not known", g.vmid, g.node));
    }
    out
}

/// The addresses of a guest NIC: the addresses of the guest interface with
/// the MAC of the NIC, else the LXC `ip` of the config. A config address
/// that the guest does not report gives a note.
fn addresses(g: &Guest, nic: &Nic, notes: &mut Vec<String>) -> Vec<(IpAddr, u8)> {
    let observed: Vec<(IpAddr, u8)> = match (&g.interfaces, nic.mac) {
        (Some(Ok(list)), Some(m)) => list
            .iter()
            .filter(|i| i.mac == Some(m))
            .flat_map(|i| i.addresses.iter().copied())
            .collect(),
        _ => Vec::new(),
    };
    if observed.is_empty() {
        return nic.ip.clone();
    }
    for (a, len) in &nic.ip {
        if !observed.iter().any(|(o, _)| o == a) {
            notes.push(format!(
                "guest {} net{}: config address {a}/{len} not reported by the guest",
                g.vmid, nic.index
            ));
        }
    }
    observed
}

fn host_len(a: IpAddr) -> u8 {
    if a.is_ipv4() { 32 } else { 128 }
}

fn lower_node(l: &mut L<'_>) {
    let node = l.node;
    let c = l.cluster;
    let empty = Vec::new();
    let ifaces: &Vec<Iface> = node.interfaces.as_ref().unwrap_or(&empty);
    if let Err(e) = &node.interfaces {
        l.note(format!("network not collected: {e}"));
    }
    for i in ifaces {
        if let Some(bytes) = i.mtu {
            l.out.mtu.insert(
                (l.dev.clone(), i.name.clone()),
                InterfaceMtu {
                    bytes,
                    span: i.span.clone(),
                },
            );
        }
        if !crate::pve::coverage::HANDLED_TYPES.contains(&i.kind.as_str()) {
            l.note(format!(
                "interface {} of type {} not lowered",
                i.name, i.kind
            ));
        }
    }
    let bridges: Vec<&Iface> = ifaces.iter().filter(|i| i.kind == "bridge").collect();

    // The guest ports of the node.
    let mut gnotes = Vec::new();
    let mut ports: Vec<GuestPort> = Vec::new();
    for g in c.guests.iter().filter(|g| g.node == node.name) {
        if g.template {
            continue;
        }
        let nics = match &g.nics {
            Ok(n) => n,
            Err(e) => {
                gnotes.push(format!("guest {}: config not read: {e}", g.vmid));
                continue;
            }
        };
        if let Some(Err(e)) = &g.interfaces {
            gnotes.push(format!("guest {}: interfaces not read: {e}", g.vmid));
        }
        for nic in nics {
            if nic.mac.is_none() {
                gnotes.push(format!("guest {} net{}: no MAC", g.vmid, nic.index));
                continue;
            }
            let bridge = nic
                .bridge
                .as_deref()
                .and_then(|b| node.iface(b))
                .filter(|b| b.kind == "bridge");
            let reason = port_reason(c, node, g, nic);
            let membership = bridge.map(|b| {
                let mut m = Membership::default();
                if b.vlan_aware {
                    m.native = Some(l.bd(b, Some(nic.tag.unwrap_or(profile::VLAN_AWARE_PVID))));
                    if nic.tag.is_none() {
                        for (a, z) in &nic.trunks {
                            for v in *a..=*z {
                                if v != profile::VLAN_AWARE_PVID {
                                    m.tagged.insert(v, l.bd(b, Some(v)));
                                }
                            }
                        }
                    }
                } else {
                    m.native = Some(l.bd(b, nic.tag));
                }
                m
            });
            let state = match reason {
                Some(r) => PortState::NotLowered(r),
                None if !g.running => PortState::Down(format!("guest {} stopped", g.vmid)),
                None if nic.link_down => {
                    PortState::Down(format!("link_down=1 on net{}", nic.index))
                }
                None => PortState::Up,
            };
            let addresses = addresses(g, nic, &mut gnotes);
            ports.push(GuestPort {
                guest: g,
                nic,
                port: port_name(g, nic),
                endpoint: endpoint_id(g, nic),
                membership,
                state,
                addresses,
            });
        }
    }
    for n in gnotes {
        l.note(n);
    }

    // The uplink ports of each bridge.
    let mut uplinks: BTreeMap<String, (Membership, SourceSpan)> = BTreeMap::new();
    for b in &bridges {
        let guest_tags: BTreeSet<u16> = ports
            .iter()
            .filter(|p| p.nic.bridge.as_deref() == Some(b.name.as_str()))
            .filter_map(|p| p.nic.tag)
            .collect();
        for p in &b.ports {
            let (phys, m) = match node.iface(p).and_then(|i| i.vlan.clone()) {
                Some((vid, raw)) => {
                    let mut m = Membership::default();
                    m.tagged.insert(vid, l.bd(b, None));
                    (raw, m)
                }
                None => {
                    let mut m = Membership::default();
                    if b.vlan_aware {
                        m.native = Some(l.bd(b, None));
                        for v in L::vids(b) {
                            m.tagged.insert(v, l.bd(b, Some(v)));
                        }
                    } else {
                        m.native = Some(l.bd(b, None));
                        for t in &guest_tags {
                            m.tagged.insert(*t, l.bd(b, Some(*t)));
                        }
                    }
                    (p.clone(), m)
                }
            };
            if node
                .iface(&phys)
                .is_some_and(|i| !crate::pve::coverage::HANDLED_TYPES.contains(&i.kind.as_str()))
            {
                continue;
            }
            let span = node
                .iface(&phys)
                .map_or_else(|| b.span.clone(), |i| i.span.clone());
            let e = uplinks
                .entry(phys.clone())
                .or_insert_with(|| (Membership::default(), span));
            if let Some(n) = m.native {
                if e.0.native.is_some() {
                    l.out
                        .notes
                        .entry(l.dev.clone())
                        .or_default()
                        .push(format!("port {phys}: untagged in 2 bridges"));
                } else {
                    e.0.native = Some(n);
                }
            }
            for (v, d) in m.tagged {
                e.0.tagged.entry(v).or_insert(d);
            }
        }
    }

    let mut egress: BTreeMap<PortId, FunctionId> = BTreeMap::new();
    let mut flood: BTreeMap<BridgeDomainId, Vec<(PortId, FunctionId)>> = BTreeMap::new();
    let mut tables: BTreeMap<BridgeDomainId, BTreeMap<Mac, MacEntry>> = BTreeMap::new();

    for (name, (m, span)) in &uplinks {
        let pid = PortId::new(name);
        let meta = l.meta(&format!("{name}/in"), vec![span.clone()]);
        l.push(PortIngress {
            meta,
            port: pid.clone(),
            native: m.native.clone(),
            tagged: m.tagged.clone(),
            next: l.id("mac"),
        });
        let out_id = l.id(&format!("{name}/out"));
        let meta = l.meta(&format!("{name}/out"), vec![span.clone()]);
        l.push(PortEgress {
            meta,
            port: pid.clone(),
            native: m.native.clone(),
            tagged: m.tagged.iter().map(|(v, d)| (d.clone(), *v)).collect(),
            peers: Vec::new(),
            hosts: BTreeMap::new(),
        });
        egress.insert(pid.clone(), out_id.clone());
        for d in m.domains() {
            flood
                .entry(d.clone())
                .or_default()
                .push((pid.clone(), out_id.clone()));
        }
    }

    // The node addresses of each bridge.
    let layer3 = format!("layer 3 of node {} not lowered", node.name);
    for b in bridges.iter().filter(|b| !b.addresses.is_empty()) {
        let meta = l.meta(&format!("host/{}", b.name), vec![b.span.clone()]);
        l.push(Unplaced {
            meta,
            interface: InterfaceId::new(&b.name),
            detail: layer3.clone(),
        });
        for (a, _) in &b.addresses {
            l.out.attachments.push(AttachmentRecord {
                address: *a,
                device: l.dev.as_str().into(),
                interface: InterfaceId::new(&b.name),
                kind: AttachmentKind::Client,
                host: node.name.clone(),
                provenance: vec![b.span.clone()],
            });
        }
        let check = l.id(&format!("{}/check", b.name));
        let meta = l.meta(&format!("{}/check", b.name), vec![b.span.clone()]);
        l.push(HostPort {
            meta,
            port: PortId::new(&b.name),
            state: PortState::NotLowered(layer3.clone()),
            addresses: b.addresses.iter().map(|(a, _)| Prefix::host(*a)).collect(),
            next: None,
        });
        egress.insert(PortId::new(&b.name), check);
    }

    // The MAC rows, the endpoints and the functions of the guest ports.
    for p in &ports {
        let mac = p.nic.mac.expect("a guest port has a MAC");
        let pid = PortId::new(&p.port);
        let check = l.id(&format!("{}/check", p.port));
        egress.insert(pid.clone(), check.clone());
        if let Some(m) = &p.membership {
            for d in m.domains() {
                let row = tables.entry(d.clone()).or_default();
                if row.contains_key(&mac) {
                    l.out
                        .notes
                        .entry(l.dev.clone())
                        .or_default()
                        .push(format!("MAC {mac:?} on 2 guest ports in {d}"));
                    continue;
                }
                row.insert(
                    mac,
                    MacEntry {
                        port: pid.clone(),
                        spans: vec![p.nic.span.clone()],
                    },
                );
                if !matches!(p.state, PortState::Down(_)) {
                    flood
                        .entry(d.clone())
                        .or_default()
                        .push((pid.clone(), check.clone()));
                }
            }
        }
        let up = p.state == PortState::Up;
        let host_addresses: Vec<Prefix> =
            p.addresses.iter().map(|(a, _)| Prefix::host(*a)).collect();
        let meta = l.meta(&format!("{}/check", p.port), vec![p.nic.span.clone()]);
        l.push(HostPort {
            meta,
            port: pid.clone(),
            state: p.state.clone(),
            addresses: host_addresses,
            next: up.then(|| l.id(&format!("{}/out", p.port))),
        });
        if up && let Some(m) = &p.membership {
            let meta = l.meta(&format!("{}/in", p.port), vec![p.nic.span.clone()]);
            l.push(PortIngress {
                meta,
                port: pid.clone(),
                native: m.native.clone(),
                tagged: m.tagged.clone(),
                next: l.id("mac"),
            });
            let meta = l.meta(&format!("{}/out", p.port), vec![p.nic.span.clone()]);
            l.push(PortEgress {
                meta,
                port: pid.clone(),
                native: m.native.clone(),
                tagged: m.tagged.iter().map(|(v, d)| (d.clone(), *v)).collect(),
                peers: Vec::new(),
                hosts: BTreeMap::from([(mac, EndpointId::new(&p.endpoint))]),
            });
        }
        if let Some(mtu) = p.nic.mtu {
            let bytes = if mtu == 1 {
                p.nic
                    .bridge
                    .as_deref()
                    .and_then(|b| node.iface(b))
                    .and_then(|b| b.mtu)
            } else {
                Some(mtu)
            };
            if let Some(bytes) = bytes {
                l.out.mtu.insert(
                    (l.dev.clone(), p.port.clone()),
                    InterfaceMtu {
                        bytes,
                        span: p.nic.span.clone(),
                    },
                );
            }
        }
        if p.nic.rate.is_some() {
            l.note(format!("{}: rate not lowered", p.port));
        }

        // The endpoint, its attachment records and its host resolution.
        l.out.endpoints.push(Endpoint {
            id: EndpointId::new(&p.endpoint),
            addresses: p.addresses.iter().map(|(a, _)| *a).collect(),
        });
        if p.addresses.is_empty() {
            continue;
        }
        let mut spans = vec![p.nic.span.clone()];
        if let Some(Ok(list)) = &p.guest.interfaces {
            spans.extend(
                list.iter()
                    .filter(|i| i.mac == Some(mac))
                    .map(|i| i.span.clone()),
            );
        }
        for (a, _) in &p.addresses {
            l.out.attachments.push(AttachmentRecord {
                address: *a,
                device: l.dev.as_str().into(),
                interface: InterfaceId::new(&p.port),
                kind: AttachmentKind::Client,
                host: p.endpoint.clone(),
                provenance: spans.clone(),
            });
        }
        let mut hosts: TriePrefixTable<HostMac> = TriePrefixTable::new();
        let native = p.membership.as_ref().and_then(|m| m.native.clone());
        for o in ports.iter().filter(|o| o.port != p.port) {
            let same =
                native.is_some() && o.membership.as_ref().and_then(|m| m.native.clone()) == native;
            if !same {
                continue;
            }
            for (a, _) in &o.addresses {
                hosts.insert(
                    Prefix::host(*a),
                    HostMac {
                        mac: o.nic.mac.expect("a guest port has a MAC"),
                        spans: vec![o.nic.span.clone()],
                    },
                );
            }
        }
        for (a, _) in &p.addresses {
            hosts.insert(
                Prefix::host(*a),
                HostMac {
                    mac,
                    spans: spans.clone(),
                },
            );
        }
        let local: Vec<Prefix> = p
            .addresses
            .iter()
            .filter(|(a, len)| *len < host_len(*a))
            .map(|(a, len)| Prefix::new(*a, *len))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let gateway = p.nic.gw.iter().find_map(|g| {
            let (pfx, h) = hosts.longest_match(*g)?;
            (pfx.len() == host_len(*g)).then(|| h.clone())
        });
        let next = if up && p.membership.is_some() {
            l.id(&format!("{}/in", p.port))
        } else {
            check.clone()
        };
        let meta = l.meta(&format!("host/{}", p.port), spans.clone());
        l.push(HostResolution {
            meta,
            interface: InterfaceId::new(&p.port),
            hosts,
            local,
            gateway,
            next,
        });
    }

    if !bridges.is_empty() {
        let meta = l.meta("mac", vec![]);
        l.push(MacLookup {
            meta,
            tables,
            egress,
            flood: l.id("flood"),
            hairpin: BTreeSet::new(),
            blocked: BTreeMap::new(),
        });
        let meta = l.meta("flood", vec![]);
        l.push(Flood { meta, ports: flood });
    }
}
