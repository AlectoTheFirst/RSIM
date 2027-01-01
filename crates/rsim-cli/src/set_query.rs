//! An explicit ingress limits an omitted source to its hosts or edge networks.

use rsim_core::{DeviceId, Fragment, InterfaceId, Mac, PacketSet, Prefix, SetSpec};
use rsim_engine::{Query, Twin};

pub use rsim_contract::query::SetEcho;

use crate::error::{ErrorCode, QueryError};
use crate::query::{FragmentName, IngressRef, Protocol, TcpFlag, Unstated, parse_mac};

/// A list of inclusive ranges of a number field: `n`, `a-b` or a comma list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ranges(pub Vec<(u32, u32)>);

impl Ranges {
    /// Parses the list and checks each value against `max`.
    pub fn parse(s: &str, name: &str, max: u32) -> Result<Ranges, String> {
        let mut v = Vec::new();
        for item in s.split(',').map(str::trim) {
            let err = || format!("{name} {item:?} is not a number 0 to {max} or a range a-b");
            let (lo, hi) = match item.split_once('-') {
                Some((a, b)) => (
                    a.parse::<u32>().map_err(|_| err())?,
                    b.parse::<u32>().map_err(|_| err())?,
                ),
                None => {
                    let n = item.parse::<u32>().map_err(|_| err())?;
                    (n, n)
                }
            };
            if lo > hi || hi > max {
                return Err(err());
            }
            v.push((lo, hi));
        }
        v.sort_unstable();
        v.dedup();
        Ok(Ranges(v))
    }

    fn u8s(&self) -> Vec<(u8, u8)> {
        self.0.iter().map(|&(a, b)| (a as u8, b as u8)).collect()
    }

    fn u16s(&self) -> Vec<(u16, u16)> {
        self.0.iter().map(|&(a, b)| (a as u16, b as u16)).collect()
    }

    fn text(&self) -> String {
        self.0
            .iter()
            .map(|&(a, b)| {
                if a == b {
                    a.to_string()
                } else {
                    format!("{a}-{b}")
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// A comma list of addresses and prefixes.
pub fn parse_prefixes(s: &str, name: &str) -> Result<Vec<Prefix>, String> {
    let mut v = Vec::new();
    for item in s.split(',').map(str::trim) {
        let p = item
            .parse::<Prefix>()
            .map_err(|_| format!("{name} {item:?} is not an address or a prefix"))?;
        v.push(p);
    }
    v.sort();
    v.dedup();
    Ok(v)
}

/// A comma list of protocol names.
pub fn parse_transports(s: &str) -> Result<Vec<Protocol>, String> {
    let mut v = Vec::new();
    for item in s.split(',').map(str::trim) {
        match item.parse::<Protocol>() {
            Ok(p) if p.name().is_some() => v.push(p),
            _ => {
                return Err(format!(
                    "network.transport {item:?} is not tcp, udp, icmp or icmpv6"
                ));
            }
        }
    }
    v.sort_by_key(|p| p.0);
    v.dedup();
    Ok(v)
}

/// A comma list of MAC addresses.
pub fn parse_macs(s: &str) -> Result<Vec<Mac>, String> {
    let mut v = Vec::new();
    for item in s.split(',').map(str::trim) {
        v.push(parse_mac(item)?);
    }
    v.sort();
    v.dedup();
    Ok(v)
}

/// A comma list of TCP flag values: a number, a range, or flag names joined
/// with `+`, for example `syn+ack`.
pub fn parse_tcp_flags(s: &str) -> Result<Ranges, String> {
    let mut items = Vec::new();
    for item in s.split(',').map(str::trim) {
        if item.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
            let mut bits = 0u32;
            for name in item.split('+') {
                bits |= u32::from(name.parse::<TcpFlag>()?.bit());
            }
            items.push(bits.to_string());
        } else {
            items.push(item.to_string());
        }
    }
    Ranges::parse(&items.join(","), "tcp_flags", 255)
}

/// A comma list of fragment states.
pub fn parse_fragments(s: &str) -> Result<Vec<FragmentName>, String> {
    let mut v = Vec::new();
    for item in s.split(',').map(str::trim) {
        v.push(item.parse::<FragmentName>()?);
    }
    v.sort_by_key(|f| *f as u8);
    v.dedup();
    Ok(v)
}

/// The fields of a set query. `None` is a field that is not given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetInput {
    pub topology: String,
    pub ingress: Option<IngressRef>,
    pub source_ip: Option<Vec<Prefix>>,
    pub destination_ip: Option<Vec<Prefix>>,
    pub iana_number: Option<Ranges>,
    pub transport: Option<Vec<Protocol>>,
    pub source_port: Option<Ranges>,
    pub destination_port: Option<Ranges>,
    pub source_mac: Option<Vec<Mac>>,
    pub destination_mac: Option<Vec<Mac>>,
    pub vlan_id: Option<Ranges>,
    pub l2_priority: Option<Ranges>,
    pub vlan_tpid: Option<Ranges>,
    pub inner_vlan_id: Option<Ranges>,
    pub inner_l2_priority: Option<Ranges>,
    pub inner_vlan_tpid: Option<Ranges>,
    pub tcp_flags: Option<Ranges>,
    pub icmp_type: Option<Ranges>,
    pub icmp_code: Option<Ranges>,
    pub dscp: Option<Ranges>,
    pub ecn: Option<Ranges>,
    pub fragment: Option<Vec<FragmentName>>,
    pub reply: Option<bool>,
    pub reply_tcp_flags: Option<Vec<TcpFlag>>,
    pub unstated: Option<Unstated>,
}

fn join<T>(v: &Option<Vec<T>>, f: impl Fn(&T) -> String) -> Option<String> {
    v.as_ref()
        .map(|v| v.iter().map(f).collect::<Vec<_>>().join(","))
}

impl SetInput {
    pub(crate) fn reply_mask(&self) -> Option<u8> {
        self.reply_tcp_flags
            .as_ref()
            .map(|flags| flags.iter().fold(0, |mask, f| mask | f.bit()))
    }

    pub fn echo(&self) -> SetEcho {
        SetEcho {
            topology: self.topology.clone(),
            ingress: self.ingress.clone(),
            source_ip: join(&self.source_ip, |p| p.to_string()),
            destination_ip: join(&self.destination_ip, |p| p.to_string()),
            iana_number: self.iana_number.as_ref().map(Ranges::text),
            transport: join(&self.transport, |p| p.name().unwrap_or("").to_string()),
            source_port: self.source_port.as_ref().map(Ranges::text),
            destination_port: self.destination_port.as_ref().map(Ranges::text),
            source_mac: join(&self.source_mac, |m| format!("{m:?}")),
            destination_mac: join(&self.destination_mac, |m| format!("{m:?}")),
            vlan_id: self.vlan_id.as_ref().map(Ranges::text),
            l2_priority: self.l2_priority.as_ref().map(Ranges::text),
            vlan_tpid: self.vlan_tpid.as_ref().map(Ranges::text),
            inner_vlan_id: self.inner_vlan_id.as_ref().map(Ranges::text),
            inner_l2_priority: self.inner_l2_priority.as_ref().map(Ranges::text),
            inner_vlan_tpid: self.inner_vlan_tpid.as_ref().map(Ranges::text),
            tcp_flags: self.tcp_flags.as_ref().map(Ranges::text),
            icmp_type: self.icmp_type.as_ref().map(Ranges::text),
            icmp_code: self.icmp_code.as_ref().map(Ranges::text),
            dscp: self.dscp.as_ref().map(Ranges::text),
            ecn: self.ecn.as_ref().map(Ranges::text),
            fragment: join(&self.fragment, |f| {
                serde_json::to_value(f)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default()
            }),
            reply: self.reply,
            reply_tcp_flags: self.reply_tcp_flags.as_ref().map(|flags| {
                let mut flags = flags.clone();
                flags.sort();
                flags.dedup();
                flags
            }),
            unstated: self.unstated,
        }
    }

    /// The constraints of the query. Without `source.ip`, an ingress gives
    /// its attached addresses: the addresses of its attachment records, or
    /// the networks of its edge interface.
    pub fn spec(&self, twin: &Twin) -> SetSpec {
        let ingress = self
            .ingress
            .as_ref()
            .and_then(|i| crate::query::resolve_ingress(twin, i).ok());
        self.spec_at(twin, ingress.as_ref())
    }

    fn spec_at(&self, twin: &Twin, ingress: Option<&(DeviceId, InterfaceId)>) -> SetSpec {
        let protocol = match (&self.iana_number, &self.transport) {
            (None, None) => None,
            (Some(r), None) => Some(r.u8s()),
            (None, Some(t)) => Some(t.iter().map(|p| (p.0, p.0)).collect()),
            (Some(r), Some(t)) => Some(
                t.iter()
                    .filter(|p| {
                        r.0.iter()
                            .any(|&(lo, hi)| lo <= u32::from(p.0) && u32::from(p.0) <= hi)
                    })
                    .map(|p| (p.0, p.0))
                    .collect(),
            ),
        };
        let source = self.source_ip.clone().or_else(|| {
            self.ingress.as_ref()?;
            let at = |d: &DeviceId, f: &InterfaceId| {
                ingress.is_some_and(|(dev, iface)| d == dev && f == iface)
            };
            let hosts: Vec<Prefix> = twin
                .attachments()
                .iter()
                .filter(|a| at(&a.device, &a.interface))
                .map(|a| Prefix::host(a.address))
                .collect();
            let nets: Vec<Prefix> = twin
                .edge_interfaces()
                .iter()
                .filter(|e| at(&e.device, &e.interface))
                .flat_map(|e| e.networks.iter().copied())
                .collect();
            let mut v = if hosts.is_empty() { nets } else { hosts };
            v.sort();
            v.dedup();
            Some(v)
        });
        SetSpec {
            src_ip: source,
            dst_ip: self.destination_ip.clone(),
            protocol,
            src_port: self.source_port.as_ref().map(Ranges::u16s),
            dst_port: self.destination_port.as_ref().map(Ranges::u16s),
            src_mac: self.source_mac.clone(),
            dst_mac: self.destination_mac.clone(),
            vlan: self.vlan_id.as_ref().map(Ranges::u16s),
            l2_priority: self.l2_priority.as_ref().map(Ranges::u8s),
            vlan_tpid: self.vlan_tpid.as_ref().map(Ranges::u16s),
            inner_vlan: self.inner_vlan_id.as_ref().map(Ranges::u16s),
            inner_l2_priority: self.inner_l2_priority.as_ref().map(Ranges::u8s),
            inner_vlan_tpid: self.inner_vlan_tpid.as_ref().map(Ranges::u16s),
            tcp_flags: self.tcp_flags.as_ref().map(Ranges::u8s),
            icmp_type: self.icmp_type.as_ref().map(Ranges::u8s),
            icmp_code: self.icmp_code.as_ref().map(Ranges::u8s),
            dscp: self.dscp.as_ref().map(Ranges::u8s),
            ecn: self.ecn.as_ref().map(Ranges::u8s),
            fragment: self.fragment.as_ref().map(|v| {
                v.iter()
                    .map(|f| match f {
                        FragmentName::Unfragmented => Fragment::Unfragmented,
                        FragmentName::First => Fragment::First,
                        FragmentName::Later => Fragment::Later,
                    })
                    .collect()
            }),
        }
    }

    /// Makes the engine query. A set with no packet is not valid, and a
    /// field of the inner tag needs `network.vlan.id`.
    pub fn to_query(&self, twin: &Twin) -> Result<Query, QueryError> {
        let inner = [
            ("network.inner.vlan.id", self.inner_vlan_id.is_some()),
            ("inner_l2_priority", self.inner_l2_priority.is_some()),
            ("network.inner.vlan.tpid", self.inner_vlan_tpid.is_some()),
        ];
        if let (Some((name, _)), None) = (inner.iter().find(|(_, g)| *g), &self.vlan_id) {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                format!("{name} is given and network.vlan.id is not"),
            ));
        }
        let ingress = self
            .ingress
            .as_ref()
            .map(|i| crate::query::resolve_ingress(twin, i))
            .transpose()?;
        let spec = self.spec_at(twin, ingress.as_ref());
        if self.reply_tcp_flags.is_some()
            && (self.reply == Some(false)
                || spec.protocol.as_ref().is_none_or(|ranges| {
                    ranges.is_empty()
                        || ranges
                            .iter()
                            .any(|&range| range != (rsim_core::PROTO_TCP, rsim_core::PROTO_TCP))
                })
                || self
                    .fragment
                    .as_ref()
                    .is_some_and(|fs| fs.contains(&FragmentName::Later)))
        {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                "reply_tcp_flags requires a TCP query with a reply and a TCP header",
            ));
        }
        if let Some((d, f)) = &ingress
            && self.source_ip.is_none()
            && spec.src_ip.as_ref().is_some_and(Vec::is_empty)
        {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                format!(
                    "source.ip is required at {d}/{f} because the ingress has no attached hosts or edge networks"
                ),
            ));
        }
        let arena = twin.arena(None);
        let packets = PacketSet::from_query_spec(
            &arena,
            &spec,
            match self.unstated.unwrap_or_default() {
                Unstated::All => rsim_core::Unstated::All,
                Unstated::Defaults => rsim_core::Unstated::Defaults,
            },
        );
        if let Some(e) = arena.fault() {
            return Err(QueryError::new(ErrorCode::Internal, e.to_string()));
        }
        if packets.is_empty() {
            return Err(QueryError::new(
                ErrorCode::InvalidQuery,
                "the set of the query has no packet",
            ));
        }
        let mut q = Query::set(packets);
        q.ingress = ingress;
        q.reply = self.reply.unwrap_or(true);
        q.reply_tcp_flags = self.reply_mask();
        Ok(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::AddrField;
    use rsim_engine::{AttachmentKind, AttachmentRecord, EdgeInterface};

    #[test]
    fn unstated_all_leaves_a_path_unfragmented_and_a_set_open_to_each_fragment() {
        let twin = rsim_topologies::leaf_spine().build().unwrap();
        let input = serde_json::json!({
            "topology":"leaf-spine", "source.ip":"10.1.0.10",
            "destination.ip":"10.2.0.10", "network.transport":"tcp", "unstated":"all"
        });
        let path = crate::args::query(input.as_object().unwrap(), &[]).unwrap();
        let set = crate::args::set_query(input.as_object().unwrap(), &[]).unwrap();
        let allows = |q: &Query, fragment| {
            let spec = SetSpec {
                fragment: Some(vec![fragment]),
                ..SetSpec::default()
            };
            let packets = PacketSet::from_spec(q.packets.arena(), &spec);
            !q.packets.intersect(&packets).is_empty()
        };
        let all = set.to_query(&twin).unwrap();
        let one = path.to_query(&twin).unwrap();
        for fragment in [Fragment::Unfragmented, Fragment::First, Fragment::Later] {
            assert!(allows(&all, fragment));
            assert_eq!(allows(&one, fragment), fragment == Fragment::Unfragmented);
        }
    }

    #[test]
    fn ingress_sources_prefer_hosts_then_networks_and_require_a_transit_source() {
        let input = SetInput {
            ingress: Some("r1/eth0".parse().unwrap()),
            ..Default::default()
        };
        for hosts in [false, true] {
            for nets in [false, true] {
                let mut b = rsim_topologies::fan_stages(1, 2);
                if hosts {
                    b.attachment(AttachmentRecord {
                        device: "r1".into(),
                        interface: "eth0".into(),
                        kind: AttachmentKind::Client,
                        host: "client".into(),
                        address: "192.0.2.1".parse().unwrap(),
                        provenance: Vec::new(),
                    });
                }
                if nets {
                    b.edge_interface(EdgeInterface {
                        device: "r1".into(),
                        interface: "eth0".into(),
                        networks: vec!["198.51.100.0/24".parse().unwrap()],
                        provenance: Vec::new(),
                    });
                }
                let twin = b.build().unwrap();
                let select = |q: &Query, p: &str| {
                    q.packets
                        .intersects_prefix(AddrField::Src, &p.parse().unwrap())
                };
                if !hosts && !nets {
                    let e = input.to_query(&twin).unwrap_err();
                    assert_eq!(e.code, ErrorCode::InvalidQuery);
                    assert!(e.detail.contains("source.ip"));
                } else {
                    let q = input.to_query(&twin).unwrap();
                    assert_eq!(select(&q, "192.0.2.1/32"), hosts);
                    assert_eq!(select(&q, "198.51.100.22/32"), !hosts);
                    assert!(!select(&q, "203.0.113.1/32"));
                }
                for src in ["0.0.0.0/0", "::/0", "203.0.113.1/32"] {
                    let q = SetInput {
                        source_ip: Some(vec![src.parse().unwrap()]),
                        ..input.clone()
                    }
                    .to_query(&twin)
                    .unwrap();
                    assert!(select(&q, src));
                    assert_eq!(select(&q, "::/0"), src == "::/0");
                    assert_eq!(select(&q, "192.0.2.1/32"), src == "0.0.0.0/0");
                }
                let q = SetInput::default().to_query(&twin).unwrap();
                assert!(select(&q, "::/0") && select(&q, "0.0.0.0/0"));
            }
        }
    }
}

#[cfg(test)]
mod ingress_names {
    use super::*;
    use rsim_engine::{EdgeInterface, TwinBuilder};
    use rsim_topologies::{Dev, generic_router};

    #[test]
    fn long_ingress_names_only_consider_existing_device_and_interface_pairs() {
        let mut builder = TwinBuilder::new();
        for (device, interface) in [
            ("Core/SW1/rack", "Ethernet1/3/4"),
            ("site/node/host", "tap/0"),
            ("site/edge/router", "GE/2"),
            ("Core", "Ethernet1/1"),
        ] {
            let d = Dev::new(device, generic_router());
            builder.add(d.ingress(interface, "vrf", 1));
            builder.add(d.vrf(&[], "route", 2));
            builder.add(d.routes("default", &[], 3));
        }
        let twin = builder.build().unwrap();
        let resolve = |text: &str| crate::query::resolve_ingress(&twin, &text.parse().unwrap());
        for (name, device, interface) in [
            (
                "Core/SW1/rack/Ethernet1/3/4",
                "Core/SW1/rack",
                "Ethernet1/3/4",
            ),
            (
                "Core%2FSW1%2Frack/Ethernet1/3/4",
                "Core/SW1/rack",
                "Ethernet1/3/4",
            ),
            ("site/node/host/tap/0", "site/node/host", "tap/0"),
            ("site/edge/router/GE/2", "site/edge/router", "GE/2"),
            ("Core/Ethernet1/1", "Core", "Ethernet1/1"),
        ] {
            assert_eq!(resolve(name).unwrap(), (device.into(), interface.into()));
        }
        let unknown = format!("Core/SW1/{}Ethernet1/3", "rack/".repeat(16_384));
        assert_eq!(
            resolve(&unknown).unwrap_err().code,
            ErrorCode::UnknownIngress
        );
    }

    #[test]
    fn path_and_set_queries_require_one_matching_ingress_split() {
        for ambiguous in [false, true] {
            let mut builder = TwinBuilder::new();
            for (device, interface) in [("Core/SW1", "port/4"), ("Core", "SW1/port/4")] {
                if device == "Core" && !ambiguous {
                    continue;
                }
                let d = Dev::new(device, generic_router());
                builder.add(d.ingress(interface, "vrf", 1));
                builder.add(d.vrf(&[], "route", 2));
                builder.add(d.routes("default", &[], 3));
                builder.edge_interface(EdgeInterface {
                    device: device.into(),
                    interface: interface.into(),
                    networks: vec!["192.0.2.0/24".parse().unwrap()],
                    provenance: vec![],
                });
            }
            let twin = builder.build().unwrap();
            let raw = "Core/SW1/port/4";
            let explicit = IngressRef {
                device: "Core/SW1".into(),
                interface: "port/4".into(),
            };
            for ingress in [serde_json::json!(raw), serde_json::json!(explicit)] {
                let body = serde_json::json!({"topology":"lab", "ingress":ingress,
                    "source.ip":"192.0.2.1", "destination.ip":"198.51.100.1",
                    "network.transport":"tcp", "destination.port":443});
                let path = crate::args::query(body.as_object().unwrap(), &[]).unwrap();
                let mut set = crate::args::set_query(body.as_object().unwrap(), &[]).unwrap();
                set.source_ip = None;
                for result in [path.to_query(&twin), set.to_query(&twin)] {
                    if ambiguous && ingress == raw {
                        let e = result.unwrap_err();
                        assert_eq!(e.code, ErrorCode::InvalidQuery);
                        assert!(e.detail.contains("ambiguous"));
                    } else {
                        let q = result.unwrap();
                        assert_eq!(q.ingress, Some(("Core/SW1".into(), "port/4".into())));
                        assert!(q.packets.within_prefix(
                            rsim_core::AddrField::Src,
                            &"192.0.2.0/24".parse().unwrap()
                        ));
                    }
                }
            }
        }
    }
}
