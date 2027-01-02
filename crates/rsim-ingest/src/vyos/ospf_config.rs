//! The OSPF config of a VyOS router: `protocols ospf` and `protocols
//! ospfv3` of the main VRF and of each `vrf name <name>`, in the form of
//! `rsim_routing::ospf::config`.
//!
//! The schema of each version classifies the lines of a process. A line
//! with no entry in the schema goes into `Process::unhandled`. A handled
//! line is read unless the reader puts it into `Process::unhandled`.
//! `log-adjacency-changes` and retransmit timers do not affect a settled topology.

use crate::source::SourceFile;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::ospf::config::{
    Area, DefaultOriginate, NetworkType, OspfInterface, Process, Redistribute, RouterConfig, Source,
};
use rsim_routing::ospf::{AreaId, AreaType, Version};

use crate::bgp_peers::DEFAULT_VRF;
use crate::coverage::{Reach, State, Table};
use crate::stanza::{Body, Document, Stanza};
use Reach::{Node, Subtree};
use State::{Handled, Irrelevant};

/// The process name of each VyOS process. FRR on VyOS has one unnamed
/// process for each VRF and version.
const PROCESS: &str = "";

/// The key of each version below `protocols`.
const VERSIONS: [(&str, Version); 2] = [("ospf", Version::V2), ("ospfv3", Version::V3)];

/// The redistribute sources of OSPFv2.
const SOURCES_V2: &[&str] = &[
    "babel",
    "bgp",
    "connected",
    "isis",
    "kernel",
    "nhrp",
    "rip",
    "static",
];

/// The redistribute sources of OSPFv3.
const SOURCES_V3: &[&str] = &[
    "babel",
    "bgp",
    "connected",
    "isis",
    "kernel",
    "ripng",
    "static",
];

/// The options of a redistribute source and of `default-information
/// originate`.
const ROUTE_OPTIONS: &[&str] = &["metric", "metric-type", "route-map"];

/// The lines of an OSPFv2 process, relative to the process.
const SCHEMA_V2: &[(&str, State, Reach)] = &[
    ("parameters", Handled, Node),
    ("parameters/router-id", Handled, Subtree),
    ("auto-cost", Handled, Node),
    ("auto-cost/reference-bandwidth", Handled, Subtree),
    ("maximum-paths", Handled, Subtree),
    ("area", Handled, Node),
    ("area/*", Handled, Node),
    ("area/*/network", Handled, Subtree),
    ("area/*/area-type", Handled, Node),
    ("area/*/area-type/normal", Handled, Subtree),
    ("area/*/area-type/stub", Handled, Node),
    ("area/*/area-type/stub/no-summary", Handled, Subtree),
    ("area/*/area-type/stub/default-cost", Handled, Subtree),
    ("area/*/area-type/nssa", Handled, Node),
    ("area/*/area-type/nssa/no-summary", Handled, Subtree),
    ("area/*/area-type/nssa/default-cost", Handled, Subtree),
    ("interface", Handled, Node),
    ("interface/*", Handled, Node),
    ("interface/*/area", Handled, Subtree),
    ("interface/*/cost", Handled, Subtree),
    ("interface/*/bandwidth", Handled, Subtree),
    ("interface/*/network", Handled, Subtree),
    ("interface/*/priority", Handled, Subtree),
    ("interface/*/passive", Handled, Node),
    ("interface/*/passive/disable", Handled, Subtree),
    ("interface/*/mtu-ignore", Handled, Subtree),
    ("interface/*/retransmit-interval", Irrelevant, Subtree),
    ("interface/*/hello-interval", Handled, Subtree),
    ("interface/*/dead-interval", Handled, Subtree),
    ("passive-interface", Handled, Subtree),
    ("redistribute", Handled, Node),
    ("default-information", Handled, Node),
    ("default-information/originate", Handled, Node),
    ("default-information/originate/always", Handled, Subtree),
    ("log-adjacency-changes", Irrelevant, Subtree),
];

/// The lines of an OSPFv3 process, relative to the process.
const SCHEMA_V3: &[(&str, State, Reach)] = &[
    ("parameters", Handled, Node),
    ("parameters/router-id", Handled, Subtree),
    ("auto-cost", Handled, Node),
    ("auto-cost/reference-bandwidth", Handled, Subtree),
    ("maximum-paths", Handled, Subtree),
    ("area", Handled, Node),
    ("area/*", Handled, Node),
    ("area/*/interface", Handled, Subtree),
    ("area/*/area-type", Handled, Node),
    ("area/*/area-type/stub", Handled, Node),
    ("area/*/area-type/stub/no-summary", Handled, Subtree),
    ("area/*/area-type/nssa", Handled, Node),
    ("area/*/area-type/nssa/no-summary", Handled, Subtree),
    ("interface", Handled, Node),
    ("interface/*", Handled, Node),
    ("interface/*/area", Handled, Subtree),
    ("interface/*/cost", Handled, Subtree),
    ("interface/*/network", Handled, Subtree),
    ("interface/*/priority", Handled, Subtree),
    ("interface/*/passive", Handled, Subtree),
    ("interface/*/mtu-ignore", Handled, Subtree),
    ("interface/*/retransmit-interval", Irrelevant, Subtree),
    ("interface/*/hello-interval", Handled, Subtree),
    ("interface/*/dead-interval", Handled, Subtree),
    ("redistribute", Handled, Node),
    ("default-information", Handled, Node),
    ("default-information/originate", Handled, Node),
    ("default-information/originate/always", Handled, Subtree),
    ("log-adjacency-changes", Irrelevant, Subtree),
];

fn sources(version: Version) -> &'static [&'static str] {
    match version {
        Version::V2 => SOURCES_V2,
        Version::V3 => SOURCES_V3,
    }
}

/// The entries of a process of one version, relative to the process.
fn schema(version: Version) -> Vec<(String, State, Reach)> {
    let fixed = match version {
        Version::V2 => SCHEMA_V2,
        Version::V3 => SCHEMA_V3,
    };
    let mut out: Vec<(String, State, Reach)> = fixed
        .iter()
        .map(|(p, s, r)| ((*p).to_string(), *s, *r))
        .collect();
    for opt in ROUTE_OPTIONS {
        out.push((
            format!("default-information/originate/{opt}"),
            Handled,
            Subtree,
        ));
    }
    for src in sources(version) {
        out.push((format!("redistribute/{src}"), Handled, Node));
        for opt in ROUTE_OPTIONS {
            out.push((format!("redistribute/{src}/{opt}"), Handled, Subtree));
        }
    }
    out
}

/// The classification table of a process of one version, relative to the
/// process.
fn process_table(version: Version) -> Table {
    let mut t = Table::new(&[]);
    for (p, s, r) in schema(version) {
        t.push(&p, s, r);
    }
    t
}

/// Adds the entries of the OSPF processes of the main VRF and of each VRF
/// to the classification table of the vendor.
pub(crate) fn push_entries(t: &mut Table) {
    for (key, version) in VERSIONS {
        for base in ["protocols", "vrf/name/*/protocols"] {
            t.push(&format!("{base}/{key}"), Handled, Node);
            for (p, s, r) in schema(version) {
                t.push(&format!("{base}/{key}/{p}"), s, r);
            }
        }
    }
}

/// The OSPF processes of a config: the version, the VRF and the stanza.
fn processes(root: &Stanza) -> Vec<(Version, String, &Stanza)> {
    let mut out = Vec::new();
    for (key, version) in VERSIONS {
        if let Some(s) = root.at(&["protocols", key]) {
            out.push((version, DEFAULT_VRF.to_string(), s));
        }
    }
    if let Some(names) = root.at(&["vrf", "name"]) {
        for v in names.children() {
            for (key, version) in VERSIONS {
                if let Some(s) = v.at(&["protocols", key]) {
                    out.push((version, v.key.clone(), s));
                }
            }
        }
    }
    out
}

/// The words of a line: the keys of the path and the values of a leaf.
fn words(path: &[&str], s: &Stanza) -> String {
    let mut w = path.join(" ");
    for t in s.texts() {
        w.push(' ');
        w.push_str(t);
    }
    w
}

fn mark_all(s: &Stanza, read: &mut BTreeSet<u32>) {
    read.insert(s.first_line);
    for c in s.children() {
        mark_all(c, read);
    }
}

/// Marks the handled and the known-irrelevant lines below `s`, and adds
/// each line with no entry to `out` with its words and its first and last
/// line. The lines below an unhandled line are not visited.
fn walk<'s>(
    t: &Table,
    s: &'s Stanza,
    path: &mut Vec<&'s str>,
    read: &mut BTreeSet<u32>,
    out: &mut Vec<(String, u32, u32)>,
) {
    for c in s.children() {
        path.push(&c.key);
        match t.state(path) {
            State::Handled => {
                read.insert(c.first_line);
                walk(t, c, path, read, out);
            }
            State::Irrelevant => mark_all(c, read),
            State::Unhandled => out.push((words(path, c), c.first_line, c.last_line)),
        }
        path.pop();
    }
}

/// Marks the read lines of each OSPF process in `read`. A read line is a
/// handled line with no line of an entry of `Process::unhandled`.
pub(crate) fn mark(root: &Stanza, read: &mut BTreeSet<u32>) {
    build(root, "".into(), read);
}

/// An address source of an interface whose address the config does not
/// hold, with the version that it affects, the words, and the first and the
/// last line.
#[derive(Clone, Debug)]
struct Unheld {
    version: Version,
    words: String,
    first_line: u32,
    last_line: u32,
}

impl Unheld {
    fn new(version: Version, words: String, s: &Stanza) -> Self {
        Self {
            version,
            words,
            first_line: s.first_line,
            last_line: s.last_line,
        }
    }
}

/// An interface of the config with the facts that OSPF reads.
#[derive(Clone, Debug)]
struct Link {
    name: String,
    /// The static addresses with their prefix length.
    addresses: Vec<(IpAddr, u8)>,
    /// The address sources whose address the config does not hold.
    unheld: Vec<Unheld>,
    disabled: bool,
    vrf: String,
    /// The network type that FRR takes for the interface kind.
    network: NetworkType,
    /// The value of the `mtu` leaf: the MTU of the Linux interface, which is
    /// the IP MTU. vyos-1x, `interface-definitions/include/interface/
    /// mtu-68-16000.xml.i` in `interfaces_ethernet.xml.in` and `vif.xml.i`,
    /// and `python/vyos/ifconfig/interface.py`, which sets it with
    /// `ip link set dev {ifname} mtu {value}`.
    mtu: Option<u32>,
}

/// The network type of an interface with no `network` line: loopback for a
/// loopback, point-to-point for an interface that the kernel marks
/// point-to-point, and broadcast for each other interface. A tunnel is
/// point-to-point if it has a remote address and is not a layer 2 GRE
/// tunnel. An OpenVPN interface is point-to-point unless its device type
/// is `tap`. A `vti` interface is an xfrm interface with only the flag
/// `IFF_NOARP`, so FRR takes broadcast. The network type of a `vti`
/// interface is not confirmed on a device.
fn default_network(kind: &str, s: &Stanza) -> NetworkType {
    match kind {
        "loopback" => NetworkType::Loopback,
        "pppoe" | "sstpc" | "wireguard" => NetworkType::PointToPoint,
        "openvpn" => {
            if s.get("device-type").and_then(Stanza::text) == Some("tap") {
                NetworkType::Broadcast
            } else {
                NetworkType::PointToPoint
            }
        }
        "tunnel" => {
            let layer2 = s
                .get("encapsulation")
                .and_then(Stanza::text)
                .is_some_and(|e| e.ends_with("gretap"));
            if layer2 || s.get("remote").is_none() {
                NetworkType::Broadcast
            } else {
                NetworkType::PointToPoint
            }
        }
        _ => NetworkType::Broadcast,
    }
}

/// An address with its prefix length, for example `192.0.2.1/24`.
fn address(t: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = t.split_once('/')?;
    Some((a.parse().ok()?, l.parse().ok()?))
}

/// The address sources of the interface stanza `s` of the kind `kind`
/// whose address the peer or the server sets: the `source-interface` line
/// of a PPPoE interface, an SSTP client, and the `mode client` line of an
/// OpenVPN interface.
fn peer_set(kind: &str, s: &Stanza, path: &str) -> Vec<Unheld> {
    match kind {
        "pppoe" => {
            let (w, line) = match s.get("source-interface") {
                Some(x) => (words(&[path, "source-interface"], x), x),
                None => (path.to_string(), s),
            };
            vec![Unheld::new(Version::V2, w, line)]
        }
        "sstpc" => vec![Unheld::new(Version::V2, path.to_string(), s)],
        "openvpn" => match s.get("mode") {
            Some(x) if x.text() == Some("client") => [Version::V2, Version::V3]
                .into_iter()
                .map(|v| Unheld::new(v, format!("{path} mode client"), x))
                .collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// The link of the interface stanza `s`. `path` is the words of the
/// stanza. Adds the interfaces of the `dhcpv6-options pd <n> interface
/// <name>` lines of an interface that is not disabled to `delegated`, with
/// the name and the line.
fn link(
    s: &Stanza,
    name: String,
    path: &str,
    network: NetworkType,
    parent_disabled: bool,
    delegated: &mut Vec<(String, Unheld)>,
) -> Link {
    let values = s.get("address").map(values).unwrap_or_default();
    let mut unheld: Vec<Unheld> = values
        .iter()
        .filter_map(|(t, x)| {
            let version = match *t {
                "dhcp" => Version::V2,
                "dhcpv6" => Version::V3,
                _ => return None,
            };
            Some(Unheld::new(version, format!("{path} address {t}"), x))
        })
        .collect();
    if let Some(x) = s.at(&["ipv6", "address", "autoconf"]) {
        unheld.push(Unheld::new(
            Version::V3,
            format!("{path} ipv6 address autoconf"),
            x,
        ));
    }
    let disabled = parent_disabled || s.get("disable").is_some();
    if !disabled {
        for pd in s
            .at(&["dhcpv6-options", "pd"])
            .map(Stanza::children)
            .unwrap_or_default()
        {
            for i in pd
                .get("interface")
                .map(Stanza::children)
                .unwrap_or_default()
            {
                let words = format!("{path} dhcpv6-options pd {} interface {}", pd.key, i.key);
                delegated.push((i.key.clone(), Unheld::new(Version::V3, words, i)));
            }
        }
    }
    Link {
        name,
        addresses: values.iter().filter_map(|(t, _)| address(t)).collect(),
        unheld,
        disabled,
        vrf: s
            .get("vrf")
            .and_then(Stanza::text)
            .unwrap_or(DEFAULT_VRF)
            .to_string(),
        network,
        mtu: s
            .get("mtu")
            .and_then(Stanza::text)
            .and_then(|t| t.parse().ok()),
    }
}

/// The interfaces of each kind below `interfaces`, with their VLAN
/// subinterfaces (`vif`) and their 802.1ad subinterfaces (`vif-s` and
/// `vif-c`).
fn links(root: &Stanza) -> Vec<Link> {
    let mut out = Vec::new();
    let Some(ifs) = root.get("interfaces") else {
        return out;
    };
    let mut delegated: Vec<(String, Unheld)> = Vec::new();
    for kind in ifs.children() {
        for i in kind.children() {
            let network = default_network(&kind.key, i);
            let path = format!("interfaces {} {}", kind.key, i.key);
            let mut parent = link(i, i.key.clone(), &path, network, false, &mut delegated);
            parent.unheld.extend(peer_set(&kind.key, i, &path));
            let disabled = parent.disabled;
            out.push(parent);
            for v in i.get("vif").map(Stanza::children).unwrap_or_default() {
                let name = format!("{}.{}", i.key, v.key);
                let words = format!("{path} vif {}", v.key);
                out.push(link(v, name, &words, network, disabled, &mut delegated));
            }
            for s in i.get("vif-s").map(Stanza::children).unwrap_or_default() {
                let name = format!("{}.{}", i.key, s.key);
                let words = format!("{path} vif-s {}", s.key);
                let outer = link(s, name.clone(), &words, network, disabled, &mut delegated);
                let outer_disabled = outer.disabled;
                out.push(outer);
                for c in s.get("vif-c").map(Stanza::children).unwrap_or_default() {
                    out.push(link(
                        c,
                        format!("{name}.{}", c.key),
                        &format!("{words} vif-c {}", c.key),
                        network,
                        outer_disabled,
                        &mut delegated,
                    ));
                }
            }
        }
    }
    for (name, u) in delegated {
        for l in out.iter_mut().filter(|l| l.name == name) {
            l.unheld.push(u.clone());
        }
    }
    out
}

/// An area ID in its decimal or its dotted form.
fn area_id(t: &str) -> Option<AreaId> {
    t.parse::<u32>()
        .map(Ipv4Addr::from)
        .ok()
        .or_else(|| t.parse().ok())
}

/// The values of a leaf with each value stanza: the leaf for a single
/// value, each element for a multi-value leaf.
fn values(s: &Stanza) -> Vec<(&str, &Stanza)> {
    match &s.body {
        Body::Scalar(t) => vec![(t.as_str(), s)],
        Body::Array(c) => c.iter().filter_map(|x| Some((x.text()?, x))).collect(),
        Body::Object(_) => Vec::new(),
    }
}

/// The settings of one `interface <name>` stanza of a process.
struct Settings {
    /// The area with the words and the span of the `area` line.
    area: Option<(AreaId, String, SourceSpan)>,
    cost: Option<u32>,
    bandwidth_kbps: Option<u64>,
    network: Option<NetworkType>,
    /// `Some(false)` for `passive disable`.
    passive: Option<bool>,
    priority: Option<u8>,
    mtu_ignore: bool,
    span: SourceSpan,
}

/// A `network` line of an area.
struct Network {
    prefix: Prefix,
    area: AreaId,
    words: String,
    span: SourceSpan,
}

/// The reader of one process.
struct Reader<'a> {
    file: SourceFile<'a>,
    version: Version,
    unhandled: Vec<(String, SourceSpan)>,
}

impl Reader<'_> {
    fn span(&self, s: &Stanza) -> SourceSpan {
        self.file.span(s.first_line, s.last_line)
    }

    fn bad(&mut self, words: String, s: &Stanza) {
        let span = self.span(s);
        self.unhandled.push((words, span));
    }

    /// The value of the leaf `key` of `s`. A value that does not parse goes
    /// into the unhandled lines.
    fn value<T: FromStr>(&mut self, s: &Stanza, key: &str, path: &str) -> Option<T> {
        let x = s.get(key)?;
        let t = x.text().unwrap_or_default();
        match t.parse() {
            Ok(v) => Some(v),
            Err(_) => {
                self.bad(format!("{path} {key} {t}"), x);
                None
            }
        }
    }

    /// The `cost` of an interface: 1 to 65535, the 16-bit metric of a router
    /// LSA (RFC 2328 A.4.2) and of an OSPFv3 router LSA (RFC 5340 A.4.3).
    /// A cost outside that range is an unhandled line.
    fn cost(&mut self, i: &Stanza, path: &str) -> Option<u32> {
        let v: u32 = self.value(i, "cost", path)?;
        if (1..=65_535).contains(&v) {
            Some(v)
        } else {
            self.bad(format!("{path} cost {v}"), i.get("cost").unwrap_or(i));
            None
        }
    }

    fn metric_type(&mut self, s: &Stanza, path: &str) -> Option<u8> {
        let v: u8 = self.value(s, "metric-type", path)?;
        if v == 1 || v == 2 {
            Some(v)
        } else {
            self.bad(
                format!("{path} metric-type {v}"),
                s.get("metric-type").unwrap_or(s),
            );
            None
        }
    }

    fn network_type(&mut self, i: &Stanza, path: &str) -> Option<NetworkType> {
        let x = i.get("network")?;
        match x.text().unwrap_or_default() {
            "broadcast" => Some(NetworkType::Broadcast),
            "point-to-point" => Some(NetworkType::PointToPoint),
            other => {
                self.bad(format!("{path} network {other}"), x);
                None
            }
        }
    }

    /// The area of the stanza `a`, with the `area-type` stanza if it sets
    /// the type. An `area-type` stanza with 2 or more types is unhandled.
    fn area<'s>(&mut self, a: &'s Stanza) -> (Area, Option<&'s Stanza>) {
        let mut area = Area {
            kind: AreaType::Normal,
            no_summary: false,
            default_cost: None,
            span: self.span(a),
        };
        let Some(at) = a.get("area-type") else {
            return (area, None);
        };
        let path = format!("area {} area-type", a.key);
        let types: Vec<(AreaType, &Stanza)> = at
            .children()
            .iter()
            .filter_map(|t| match (t.key.as_str(), self.version) {
                ("normal", Version::V2) => Some((AreaType::Normal, t)),
                ("stub", _) => Some((AreaType::Stub, t)),
                ("nssa", _) => Some((AreaType::Nssa, t)),
                _ => None,
            })
            .collect();
        let &[(kind, t)] = &types[..] else {
            if types.len() > 1 {
                self.bad(path, at);
            }
            return (area, None);
        };
        area.kind = kind;
        area.no_summary = t.get("no-summary").is_some();
        if self.version == Version::V2 {
            area.default_cost = self.value(t, "default-cost", &format!("{path} {}", t.key));
        }
        (area, Some(at))
    }

    fn settings(&mut self, i: &Stanza) -> Settings {
        let path = format!("interface {}", i.key);
        for name in ["hello-interval", "dead-interval"] {
            if let Some(line) = i.get(name)
                && line
                    .text()
                    .and_then(|s| s.parse::<u16>().ok())
                    .is_none_or(|v| v == 0)
            {
                self.bad(format!("{path} {name}"), line);
            }
        }
        let area = i.get("area").and_then(|x| {
            let t = x.text().unwrap_or_default();
            let words = format!("{path} area {t}");
            match area_id(t) {
                Some(id) => Some((id, words, self.span(x))),
                None => {
                    self.bad(words, x);
                    None
                }
            }
        });
        let passive = match self.version {
            Version::V2 => i.get("passive").map(|p| p.get("disable").is_none()),
            Version::V3 => i.get("passive").map(|_| true),
        };
        let bandwidth_kbps = match self.version {
            Version::V2 => self
                .value::<u64>(i, "bandwidth", &path)
                .map(|mbps| mbps * 1000),
            Version::V3 => None,
        };
        Settings {
            area,
            cost: self.cost(i, &path),
            bandwidth_kbps,
            network: self.network_type(i, &path),
            passive,
            priority: self.value(i, "priority", &path),
            mtu_ignore: i.get("mtu-ignore").is_some(),
            span: self.span(i),
        }
    }

    fn redistribute(&mut self, s: &Stanza) -> Vec<Redistribute> {
        let mut out = Vec::new();
        for src in sources(self.version) {
            let Some(r) = s.at(&["redistribute", src]) else {
                continue;
            };
            let path = format!("redistribute {src}");
            let source = match *src {
                "connected" => Source::Connected,
                "static" => Source::Static,
                "bgp" => Source::Bgp,
                other => Source::Other(other.to_string()),
            };
            out.push(Redistribute {
                tag: None,
                source,
                metric: self.value(r, "metric", &path),
                metric_type: self.metric_type(r, &path),
                route_map: r
                    .get("route-map")
                    .and_then(Stanza::text)
                    .map(str::to_string),
                span: self.span(r),
            });
        }
        out
    }

    fn default_originate(&mut self, s: &Stanza) -> Option<DefaultOriginate> {
        let o = s.at(&["default-information", "originate"])?;
        let path = "default-information originate";
        Some(DefaultOriginate {
            always: o.get("always").is_some(),
            metric: self.value(o, "metric", path),
            metric_type: self.metric_type(o, path),
            route_map: o
                .get("route-map")
                .and_then(Stanza::text)
                .map(str::to_string),
            span: self.span(o),
        })
    }
}

/// The IPv6 addresses of an interface that are not link-local.
fn global_ipv6s(link: &Link) -> impl Iterator<Item = (IpAddr, u8)> + '_ {
    link.addresses
        .iter()
        .copied()
        .filter(|(a, _)| matches!(a, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 != 0xfe80))
}

/// The first IPv6 address of an interface that is not link-local.
fn global_ipv6(link: &Link) -> Option<(IpAddr, u8)> {
    global_ipv6s(link).next()
}

/// The unhandled entries of the address sources of a link whose address
/// the config does not hold, for a process of `version`. A disabled link
/// has no entries.
fn unheld(link: &Link, version: Version, file: SourceFile<'_>) -> Vec<(String, SourceSpan)> {
    if link.disabled {
        return Vec::new();
    }
    link.unheld
        .iter()
        .filter(|u| u.version == version)
        .map(|u| (u.words.clone(), file.span(u.first_line, u.last_line)))
        .collect()
}

/// One OSPF interface.
fn interface(
    link: &Link,
    area: AreaId,
    address: Option<(IpAddr, u8)>,
    set: Option<&Settings>,
    passive_default: bool,
    span: SourceSpan,
) -> OspfInterface {
    OspfInterface {
        name: link.name.clone(),
        loopback: link.network == NetworkType::Loopback,
        area,
        address,
        unnumbered: false,
        secondaries: Vec::new(),
        cost: set.and_then(|s| s.cost),
        bandwidth_kbps: set.and_then(|s| s.bandwidth_kbps),
        network: set.and_then(|s| s.network).unwrap_or(link.network),
        passive: set.and_then(|s| s.passive).unwrap_or(passive_default),
        priority: set.and_then(|s| s.priority).unwrap_or(1),
        mtu: link.mtu,
        mtu_ignore: set.is_some_and(|s| s.mtu_ignore),
        mtu_cap: None,
        up: !link.disabled,
        span,
    }
}

fn process(
    version: Version,
    vrf: &str,
    s: &Stanza,
    links: &[Link],
    file: SourceFile<'_>,
    walked: Vec<(String, u32, u32)>,
) -> Process {
    let mut r = Reader {
        file,
        version,
        unhandled: walked
            .into_iter()
            .map(|(w, f, l)| (w, file.span(f, l)))
            .collect(),
    };
    let router_id = s
        .get("parameters")
        .and_then(|p| r.value::<Ipv4Addr>(p, "router-id", "parameters"));
    let reference_bandwidth_mbps = s
        .get("auto-cost")
        .and_then(|a| r.value::<u32>(a, "reference-bandwidth", "auto-cost"))
        .or(Some(super::profile::OSPF_REFERENCE_BANDWIDTH_MBPS));
    let max_paths = match s.get("maximum-paths") {
        Some(x) => match x.text().and_then(|t| t.parse::<u32>().ok()) {
            Some(n) if n > 0 => Some(n),
            _ => {
                r.bad(format!("maximum-paths {}", x.text().unwrap_or_default()), x);
                None
            }
        },
        None => Some(super::profile::OSPF_MAXIMUM_PATHS),
    };
    let passive_default = match (version, s.get("passive-interface")) {
        (Version::V2, Some(p)) => match p.text() {
            Some("default") => true,
            _ => {
                r.bad(words(&["passive-interface"], p), p);
                false
            }
        },
        _ => false,
    };

    let mut areas: BTreeMap<AreaId, Area> = BTreeMap::new();
    let mut networks: Vec<Network> = Vec::new();
    // The interfaces of `area <a> interface <name>`, with the area, the
    // words of the line and the span of the value.
    let mut listed: BTreeMap<String, (AreaId, String, SourceSpan)> = BTreeMap::new();
    // The `area-type` stanza that set the type of each area, with the key
    // of its area.
    let mut typed: BTreeMap<AreaId, (&str, &Stanza)> = BTreeMap::new();
    for a in s.get("area").map(Stanza::children).unwrap_or_default() {
        let Some(id) = area_id(&a.key) else {
            r.bad(format!("area {}", a.key), a);
            continue;
        };
        let (area, at) = r.area(a);
        if let Some(old) = areas.get_mut(&id) {
            if let Some(at) = at {
                match typed.get(&id) {
                    None => {
                        old.kind = area.kind;
                        old.no_summary = area.no_summary;
                        old.default_cost = area.default_cost;
                    }
                    Some(&(key, prev)) => {
                        let differ = (old.kind, old.no_summary, old.default_cost)
                            != (area.kind, area.no_summary, area.default_cost);
                        if differ {
                            // Conflicting aliases leave this process unhandled.
                            // Neither declaration can supply an effective type.
                            old.kind = AreaType::Normal;
                            old.no_summary = false;
                            old.default_cost = None;
                            r.bad(format!("area {key} area-type"), prev);
                            r.bad(format!("area {} area-type", a.key), at);
                        }
                    }
                }
            }
        } else {
            areas.insert(id, area);
        }
        if let Some(at) = at {
            typed.entry(id).or_insert((a.key.as_str(), at));
        }
        match version {
            Version::V2 => {
                for (t, x) in a.get("network").map(values).unwrap_or_default() {
                    let words = format!("area {} network {t}", a.key);
                    match Prefix::from_str(t) {
                        Ok(prefix) if prefix.is_ipv4() => networks.push(Network {
                            prefix,
                            area: id,
                            words,
                            span: r.span(x),
                        }),
                        _ => r.bad(words, x),
                    }
                }
            }
            Version::V3 => {
                for (t, x) in a.get("interface").map(values).unwrap_or_default() {
                    let words = format!("area {} interface {t}", a.key);
                    let span = r.span(x);
                    match listed.get(t).map(|l| l.0) {
                        Some(other) if other != id => r.unhandled.push((words, span)),
                        Some(_) => {}
                        None => {
                            listed.insert(t.to_string(), (id, words, span));
                        }
                    }
                }
            }
        }
    }

    let mut settings: BTreeMap<String, Settings> = BTreeMap::new();
    for i in s.get("interface").map(Stanza::children).unwrap_or_default() {
        let set = r.settings(i);
        settings.insert(i.key.clone(), set);
    }

    let mut interfaces: Vec<OspfInterface> = Vec::new();
    // The interfaces with an area of their own line: `interface <name>
    // area <a>`, else `area <a> interface <name>` of OSPFv3. Each has the
    // area, the span of the interface, and the words and the span of the
    // line.
    let mut own: BTreeMap<String, (AreaId, SourceSpan, String, SourceSpan)> = BTreeMap::new();
    for (name, set) in &settings {
        if let Some((area, words, line)) = &set.area {
            own.insert(
                name.clone(),
                (*area, set.span.clone(), words.clone(), line.clone()),
            );
        }
    }
    for (name, (area, words, span)) in &listed {
        match own.get(name).map(|o| o.0) {
            Some(other) if other != *area => r.unhandled.push((words.clone(), span.clone())),
            Some(_) => {}
            None => {
                own.insert(
                    name.clone(),
                    (*area, span.clone(), words.clone(), span.clone()),
                );
            }
        }
    }
    for (name, (area, span, words, line)) in &own {
        let Some(link) = links.iter().find(|l| l.name == *name && l.vrf == vrf) else {
            r.unhandled.push((words.clone(), line.clone()));
            continue;
        };
        r.unhandled.extend(unheld(link, version, file));
        let set = settings.get(name);
        let addresses: Vec<Option<(IpAddr, u8)>> = match version {
            Version::V2 => {
                let v4: Vec<Option<(IpAddr, u8)>> = link
                    .addresses
                    .iter()
                    .filter(|(a, _)| a.is_ipv4())
                    .map(|x| Some(*x))
                    .collect();
                if v4.is_empty() { vec![None] } else { v4 }
            }
            Version::V3 => {
                if !link.disabled {
                    for (a, l) in global_ipv6s(link).skip(1) {
                        r.unhandled
                            .push((format!("interfaces {name} address {a}/{l}"), line.clone()));
                    }
                }
                vec![global_ipv6(link)]
            }
        };
        for address in addresses {
            let mut iface = interface(link, *area, address, set, passive_default, span.clone());
            // Keep the configured network type and settings, even if
            // this interface cannot yet run IPv4 OSPF. A dynamic source
            // still carries its own missing-address evidence.
            if version == Version::V2
                && address.is_none()
                && !link.unheld.iter().any(|u| u.version == Version::V2)
            {
                iface.up = false;
            }
            interfaces.push(iface);
        }
    }
    if version == Version::V2 {
        let mut conflicts: BTreeSet<usize> = BTreeSet::new();
        for l in links.iter().filter(|l| l.vrf == vrf) {
            if own.contains_key(&l.name) {
                continue;
            }
            if !networks.is_empty() {
                r.unhandled.extend(unheld(l, version, file));
            }
            for &(ip, len) in &l.addresses {
                let covering: Vec<usize> = networks
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| n.prefix.len() <= len && n.prefix.contains(ip))
                    .map(|(k, _)| k)
                    .collect();
                let Some(&first) = covering.first() else {
                    continue;
                };
                let area = networks[first].area;
                if covering.iter().any(|k| networks[*k].area != area) {
                    conflicts.extend(covering);
                    continue;
                }
                let set = settings.get(&l.name);
                let span = set.map_or_else(|| networks[first].span.clone(), |x| x.span.clone());
                interfaces.push(interface(
                    l,
                    area,
                    Some((ip, len)),
                    set,
                    passive_default,
                    span,
                ));
            }
        }
        for k in conflicts {
            let n = &networks[k];
            r.unhandled.push((n.words.clone(), n.span.clone()));
        }
    }
    interfaces.sort_by(|a, b| (&a.name, a.address).cmp(&(&b.name, b.address)));
    for i in &interfaces {
        areas.entry(i.area).or_insert_with(|| Area {
            kind: AreaType::Normal,
            no_summary: false,
            default_cost: None,
            span: i.span.clone(),
        });
    }

    let redistribute = r.redistribute(s);
    let default_originate = r.default_originate(s);
    let mut unhandled = r.unhandled;
    unhandled.sort_by(|a, b| (a.1.first_line, &a.0).cmp(&(b.1.first_line, &b.0)));
    unhandled.dedup();
    Process {
        version,
        vrf: vrf.to_string(),
        process: PROCESS.to_string(),
        router_id,
        reference_bandwidth_mbps,
        max_paths,
        areas,
        interfaces,
        redistribute,
        default_originate,
        passive_default,
        unhandled,
        span: file.span(s.first_line, s.last_line),
    }
}

/// The OSPF config of a VyOS router. `file` is the file of the config for
/// the source spans. The address, the VRF, the admin state and the default
/// network type of each interface come from `interfaces`. The bandwidth of
/// an interface is the `bandwidth` line of the process, else `None`.
pub fn read(doc: &Document, file: SourceFile<'_>) -> RouterConfig {
    build(&doc.root, file, &mut BTreeSet::new())
}

/// OSPF HelloInterval and RouterDeadInterval are adjacency parameters.
/// The supported point-to-point and broadcast defaults are 10 and 40.
pub(crate) fn apply_timers(doc: &Document, input: &mut rsim_routing::ospf::build::RouterInput) {
    for (version, _, process) in processes(&doc.root) {
        let Some(interfaces) = process.get("interface") else {
            continue;
        };
        for iface in interfaces.children() {
            let value = |key| iface.get(key).and_then(Stanza::text)?.parse::<u16>().ok();
            let hello = value("hello-interval");
            let dead = value("dead-interval");
            if hello.is_some() || dead.is_some() {
                input.timers.insert(
                    (version, iface.key.clone()),
                    (hello.unwrap_or(10), dead.unwrap_or(40)),
                );
            }
        }
    }
}

/// The OSPF config of `root`. Adds the read lines of each process to
/// `read`.
fn build(root: &Stanza, file: SourceFile<'_>, read: &mut BTreeSet<u32>) -> RouterConfig {
    let links = links(root);
    let tables = [process_table(Version::V2), process_table(Version::V3)];
    let mut processes_out = Vec::new();
    for (version, vrf, s) in processes(root) {
        let t = &tables[usize::from(version == Version::V3)];
        let mut walked = Vec::new();
        let mut lines = BTreeSet::from([s.first_line]);
        walk(t, s, &mut Vec::new(), &mut lines, &mut walked);
        let p = process(version, &vrf, s, &links, file, walked);
        for (_, span) in &p.unhandled {
            if s.first_line <= span.first_line && span.last_line <= s.last_line {
                lines.retain(|l| !(span.first_line..=span.last_line).contains(l));
            }
        }
        read.extend(lines);
        processes_out.push(p);
    }
    RouterConfig {
        processes: processes_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coverage::classify;
    use crate::route_tables::RouteTables;
    use crate::stanza::read_json;

    const FILE: &str = "config.json";

    fn doc(json: &str) -> Document {
        read_json(json.as_bytes()).unwrap()
    }

    fn ip(t: &str) -> Option<(IpAddr, u8)> {
        address(t)
    }

    fn area(t: &str) -> AreaId {
        area_id(t).unwrap()
    }

    fn one(json: &str) -> Process {
        let mut cfg = read(&doc(json), FILE.into());
        assert_eq!(cfg.processes.len(), 1);
        cfg.processes.remove(0)
    }

    fn iface<'p>(p: &'p Process, name: &str) -> &'p OspfInterface {
        p.interfaces.iter().find(|i| i.name == name).unwrap()
    }

    fn unhandled(p: &Process) -> Vec<&str> {
        p.unhandled.iter().map(|(w, _)| w.as_str()).collect()
    }

    /// The first line of each stanza below `s` that has no entry in `t`
    /// or is not in `read`, with no line below such a stanza.
    fn unread_tops<'s>(
        t: &Table,
        s: &'s Stanza,
        path: &mut Vec<&'s str>,
        read: &BTreeSet<u32>,
        out: &mut BTreeSet<u32>,
    ) {
        for c in s.children() {
            path.push(&c.key);
            let state = t.state(path);
            if state == State::Unhandled || !read.contains(&c.first_line) {
                out.insert(c.first_line);
            } else if state == State::Handled {
                unread_tops(t, c, path, read, out);
            }
            path.pop();
        }
    }

    /// Checks that the lines of each process that are unhandled or not
    /// read are the first lines of the entries of `Process::unhandled` in
    /// the process, and that the unread lines of the vendor are OSPF lines.
    fn check_coverage(json: &str) {
        let d = doc(json);
        let mut read_lines = BTreeSet::new();
        mark(&d.root, &mut read_lines);
        let cfg = super::super::read(&d);
        assert!(read_lines.is_subset(&cfg.read));
        let procs = read(&d, FILE.into()).processes;
        let tables = [process_table(Version::V2), process_table(Version::V3)];
        let declared = processes(&d.root);
        assert_eq!(declared.len(), procs.len());
        for ((version, vrf, s), p) in declared.into_iter().zip(&procs) {
            assert_eq!((version, vrf.as_str()), (p.version, p.vrf.as_str()));
            let t = &tables[usize::from(version == Version::V3)];
            let mut tops = BTreeSet::new();
            unread_tops(t, s, &mut Vec::new(), &cfg.read, &mut tops);
            let lines: BTreeSet<u32> = p
                .unhandled
                .iter()
                .filter(|(_, x)| s.first_line <= x.first_line && x.last_line <= s.last_line)
                .map(|(_, x)| x.first_line)
                .collect();
            assert_eq!(tops, lines, "{:?}", p.unhandled);
        }
        for rows in [true, false] {
            let table =
                super::super::table(&RouteTables::uniform(rows, super::super::dynamic_vrfs(&d)));
            let unread = super::super::unread(&d, &table, &cfg.read);
            assert!(unread.iter().all(|p| p.contains("/ospf")), "{unread:?}");
            if procs.iter().all(|p| p.unhandled.is_empty()) {
                assert_eq!(unread, Vec::<String>::new());
            }
        }
    }

    const V2: &str = r#"{
      "interfaces": {
        "ethernet": {
          "eth0": {"address": ["192.0.2.1/24", "2001:db8::1/64"]},
          "eth1": {"address": "198.51.100.1/30", "vif": {"10": {"address": "203.0.113.1/28"}}},
          "eth2": {"address": "203.0.113.129/25", "disable": {}}
        },
        "loopback": {"lo": {"address": "198.51.100.255/32"}},
        "wireguard": {"wg0": {"address": "198.51.100.9/31", "port": "51820"}}
      },
      "protocols": {
        "ospf": {
          "parameters": {"router-id": "198.51.100.255"},
          "auto-cost": {"reference-bandwidth": "10000"},
          "area": {
            "0": {"network": ["192.0.2.0/24", "198.51.100.255/32", "198.51.100.8/31"]},
            "0.0.0.1": {"area-type": {"stub": {"no-summary": {}, "default-cost": "20"}}},
            "2": {"area-type": {"nssa": {}}, "network": "203.0.113.0/24"}
          },
          "interface": {
            "eth0": {"passive": {"disable": {}}, "priority": "10", "bandwidth": "1000"},
            "eth1": {"area": "1", "cost": "30", "network": "point-to-point"}
          },
          "passive-interface": "default",
          "log-adjacency-changes": {"detail": {}},
          "redistribute": {
            "connected": {"metric": "20", "metric-type": "1", "route-map": "RM-CONN"},
            "static": {},
            "kernel": {}
          },
          "default-information": {
            "originate": {"always": {}, "metric": "5", "metric-type": "2", "route-map": "RM-DEF"}
          }
        }
      }
    }"#;

    #[test]
    fn a_process_with_no_maximum_paths_has_the_vyos_default_and_the_reference_bandwidth_100() {
        let p = one(r#"{"protocols": {"ospf": {"parameters": {"router-id": "192.0.2.1"}}}}"#);
        assert_eq!(p.max_paths, Some(64));
        assert_eq!(p.reference_bandwidth_mbps, Some(100));
        let p = one(r#"{"protocols": {"ospf": {"maximum-paths": "4"}}}"#);
        assert_eq!(p.max_paths, Some(4));
        assert_eq!(unhandled(&p), Vec::<&str>::new());
    }

    #[test]
    fn the_process_settings_come_from_the_config() {
        crate::cases::check!(
            the_process_settings_come_from_the_config_case,
            the_area_type_comes_from_the_area_lines,
            the_interface_lines_set_the_interface,
            the_redistribute_and_default_lines_are_read,
            a_network_line_puts_each_covered_interface_in_its_area,
        );
    }

    fn the_process_settings_come_from_the_config_case() {
        let p = one(V2);
        assert_eq!(p.version, Version::V2);
        assert_eq!(p.vrf, "default");
        assert_eq!(p.process, "");
        assert_eq!(p.router_id, Some(Ipv4Addr::new(198, 51, 100, 255)));
        assert_eq!(p.reference_bandwidth_mbps, Some(10_000));
        assert!(p.passive_default);
        assert_eq!(unhandled(&p), Vec::<&str>::new());
        assert_eq!((p.span.first_line, p.span.last_line), (36, 101));
        let d = doc(V2);
        let s = d.root.at(&["protocols", "ospf"]).unwrap();
        assert_eq!(
            (p.span.first_line, p.span.last_line),
            (s.first_line, s.last_line)
        );
        assert_eq!(&*p.span.file, FILE);
    }

    fn the_area_type_comes_from_the_area_lines() {
        let p = one(V2);
        let a0 = &p.areas[&area("0")];
        assert_eq!(
            (a0.kind, a0.no_summary, a0.default_cost),
            (AreaType::Normal, false, None)
        );
        let a1 = &p.areas[&area("0.0.0.1")];
        assert_eq!(
            (a1.kind, a1.no_summary, a1.default_cost),
            (AreaType::Stub, true, Some(20))
        );
        let a2 = &p.areas[&area("0.0.0.2")];
        assert_eq!(
            (a2.kind, a2.no_summary, a2.default_cost),
            (AreaType::Nssa, false, None)
        );
    }

    fn a_network_line_puts_each_covered_interface_in_its_area() {
        let p = one(V2);
        let eth0 = iface(&p, "eth0");
        assert_eq!(eth0.area, std::net::Ipv4Addr::UNSPECIFIED);
        assert_eq!(eth0.address, Some((IpAddr::from([192, 0, 2, 1]), 24)));
        let lo = iface(&p, "lo");
        assert_eq!(lo.area, area("0"));
        assert_eq!(lo.network, NetworkType::Loopback);
        let wg = iface(&p, "wg0");
        assert_eq!(wg.network, NetworkType::PointToPoint);
        let eth2 = iface(&p, "eth2");
        assert_eq!(eth2.area, std::net::Ipv4Addr::new(0, 0, 0, 2));
        assert!(!eth2.up);
        assert_eq!(iface(&p, "eth1.10").area, area("2"));
        assert_eq!(p.interfaces.iter().filter(|i| i.name == "eth1").count(), 1);
    }

    fn the_interface_lines_set_the_interface() {
        let p = one(V2);
        let eth0 = iface(&p, "eth0");
        assert!(!eth0.passive);
        assert_eq!(eth0.priority, 10);
        assert_eq!(eth0.bandwidth_kbps, Some(1_000_000));
        assert_eq!(eth0.cost, None);
        assert_eq!(eth0.network, NetworkType::Broadcast);
        let eth1 = iface(&p, "eth1");
        assert_eq!(eth1.area, area("1"));
        assert_eq!(eth1.address, ip("198.51.100.1/30"));
        assert_eq!(eth1.cost, Some(30));
        assert_eq!(eth1.bandwidth_kbps, None);
        assert_eq!(eth1.network, NetworkType::PointToPoint);
        assert!(eth1.passive);
        assert_eq!(eth1.priority, 1);
        assert!(eth1.up);
        let d = doc(V2);
        let s = d
            .root
            .at(&["protocols", "ospf", "interface", "eth1"])
            .unwrap();
        assert_eq!(eth1.span.first_line, s.first_line);
    }

    fn the_redistribute_and_default_lines_are_read() {
        let p = one(V2);
        let r: Vec<_> = p
            .redistribute
            .iter()
            .map(|r| {
                (
                    r.source.clone(),
                    r.metric,
                    r.metric_type,
                    r.route_map.clone(),
                )
            })
            .collect();
        assert_eq!(
            r,
            [
                (
                    Source::Connected,
                    Some(20),
                    Some(1),
                    Some("RM-CONN".to_string())
                ),
                (Source::Other("kernel".to_string()), None, None, None),
                (Source::Static, None, None, None),
            ]
        );
        let d = p.default_originate.unwrap();
        assert!(d.always);
        assert_eq!(
            (d.metric, d.metric_type, d.route_map),
            (Some(5), Some(2), Some("RM-DEF".to_string()))
        );
    }

    #[test]
    fn the_mtu_of_an_interface_and_of_a_vif_is_the_mtu_of_its_ospf_interface() {
        let p = one(r#"{
              "interfaces": {"ethernet": {
                "eth0": {"address": "192.0.2.1/30", "mtu": "9000",
                         "vif": {"100": {"address": "198.51.100.1/30", "mtu": "1400"},
                                 "200": {"address": "198.51.100.5/30"}}},
                "eth1": {"address": "192.0.2.5/30"}
              }},
              "protocols": {"ospf": {
                "parameters": {"router-id": "192.0.2.1"},
                "interface": {"eth0": {"area": "0", "mtu-ignore": {}},
                              "eth0.100": {"area": "0"},
                              "eth0.200": {"area": "0"},
                              "eth1": {"area": "0"}}
              }}
            }"#);
        let mtu = |name: &str| (iface(&p, name).mtu, iface(&p, name).mtu_ignore);
        assert_eq!(mtu("eth0"), (Some(9000), true));
        assert_eq!(mtu("eth0.100"), (Some(1400), false));
        assert_eq!(mtu("eth0.200"), (None, false));
        assert_eq!(mtu("eth1"), (None, false));
        assert_eq!(unhandled(&p), Vec::<&str>::new());
    }

    #[test]
    fn each_read_line_is_handled() {
        for (json, version, handled, rejected) in [
            (V2, Version::V2, Some(89), None),
            (V3, Version::V3, Some(48), None),
            (UNREAD, Version::V2, Some(13), Some(14)),
            (REJECTED, Version::V2, None, Some(37)),
        ] {
            check_coverage(json);
            let p = one(json);
            assert_eq!(
                (p.version, p.vrf.as_str(), p.process.as_str()),
                (version, "default", "")
            );
            if let Some(line) = handled {
                assert!(
                    super::super::read(&doc(json)).read.contains(&line),
                    "{line}"
                );
            }
            if let Some(line) = rejected {
                assert!(
                    p.unhandled.iter().any(|(_, span)| span.first_line == line),
                    "{line}"
                );
            }
        }
    }

    const REJECTED: &str = r#"{
      "interfaces": {"ethernet": {"eth0": {"address": "192.0.2.1/24"}}},
      "protocols": {
        "ospf": {
          "parameters": {"router-id": "192.0.2.300"},
          "area": {
            "0": {"network": ["192.0.2.0/24", "2001:db8::/32", "192.0.2.0/33"]},
            "1": {"network": "192.0.0.0/16", "area-type": {"stub": {"default-cost": "x"}}}
          },
          "interface": {
            "eth0": {"network": "point-to-multipoint"},
            "bond0": {"area": "0"}
          },
          "passive-interface": "eth0",
          "redistribute": {"connected": {"metric-type": "3"}}
        }
      }
    }"#;

    #[test]
    fn a_line_that_the_reader_rejects_is_not_read() {
        let p = one(REJECTED);
        assert_eq!(
            unhandled(&p),
            [
                "area 0 network 192.0.2.0/24",
                "area 0 network 2001:db8::/32",
                "area 0 network 192.0.2.0/33",
                "area 1 area-type stub default-cost x",
                "area 1 network 192.0.0.0/16",
                "interface bond0 area 0",
                "interface eth0 network point-to-multipoint",
                "parameters router-id 192.0.2.300",
                "passive-interface eth0",
                "redistribute connected metric-type 3",
            ]
        );
        let d = doc(REJECTED);
        let cfg = super::super::read(&d);
        let table =
            super::super::table(&RouteTables::uniform(true, super::super::dynamic_vrfs(&d)));
        assert_eq!(
            super::super::unread(&d, &table, &cfg.read),
            [
                "protocols/ospf/area/0/network/0",
                "protocols/ospf/area/0/network/1",
                "protocols/ospf/area/0/network/2",
                "protocols/ospf/area/1/area-type/stub/default-cost",
                "protocols/ospf/area/1/network",
                "protocols/ospf/interface/bond0/area",
                "protocols/ospf/interface/eth0/network",
                "protocols/ospf/parameters/router-id",
                "protocols/ospf/passive-interface",
                "protocols/ospf/redistribute/connected/metric-type",
            ]
        );
    }

    #[test]
    fn a_passive_interface_line_with_2_values_is_not_read() {
        let json = r#"{
              "interfaces": {"ethernet": {"eth0": {"address": "192.0.2.1/24"}}},
              "protocols": {"ospf": {
                "area": {"0": {"network": "192.0.2.0/24"}},
                "passive-interface": ["eth0", "eth1"]
              }}
            }"#;
        let p = one(json);
        assert_eq!(unhandled(&p), ["passive-interface eth0 eth1"]);
        assert!(!p.passive_default);
        check_coverage(json);
    }

    const UNREAD: &str = r#"{
      "interfaces": {"ethernet": {"eth0": {"address": "192.0.2.1/24"}}},
      "protocols": {
        "ospf": {
          "area": {"0": {"network": "192.0.2.0/24", "range": {"192.0.2.0/23": {}}}},
          "interface": {"eth0": {"hello-interval": "5", "network": "non-broadcast"}},
          "redistribute": {"table": {"100": {}}},
          "parameters": {"rfc1583-compatibility": {}},
          "log-adjacency-changes": {}
        }
      }
    }"#;

    #[test]
    fn a_line_that_is_not_read_is_unhandled() {
        let p = one(UNREAD);
        assert_eq!(
            unhandled(&p),
            [
                "area 0 range",
                "interface eth0 network non-broadcast",
                "parameters rfc1583-compatibility",
                "redistribute table",
            ]
        );
        let d = doc(UNREAD);
        let range = d
            .root
            .at(&["protocols", "ospf", "area", "0", "range"])
            .unwrap();
        assert_eq!(
            (p.unhandled[0].1.first_line, p.unhandled[0].1.last_line),
            (range.first_line, range.last_line)
        );
        let eth0 = iface(&p, "eth0");
        assert_eq!(eth0.network, NetworkType::Broadcast);
        let table =
            super::super::table(&RouteTables::uniform(true, super::super::dynamic_vrfs(&d)));
        let cov = classify(&d, &table);
        let paths: Vec<&str> = cov.unhandled.keys().map(String::as_str).collect();
        assert_eq!(
            paths,
            [
                "protocols/ospf/area/*/range",
                "protocols/ospf/parameters/rfc1583-compatibility",
                "protocols/ospf/redistribute/table",
            ]
        );
    }

    #[test]
    fn network_lines_of_2_areas_that_cover_one_address_are_unhandled() {
        crate::cases::check!(
            network_lines_of_2_areas_that_cover_one_address_are_unhandled_case,
            a_network_line_longer_than_the_address_prefix_does_not_cover_it,
        );
    }

    fn network_lines_of_2_areas_that_cover_one_address_are_unhandled_case() {
        let p = one(r#"{
              "interfaces": {"ethernet": {"eth0": {"address": "192.0.2.1/24"}}},
              "protocols": {"ospf": {"area": {
                "0": {"network": "192.0.2.0/24"},
                "1": {"network": "192.0.0.0/16"}
              }}}
            }"#);
        assert!(p.interfaces.is_empty());
        assert_eq!(
            unhandled(&p),
            ["area 0 network 192.0.2.0/24", "area 1 network 192.0.0.0/16"]
        );
    }

    fn a_network_line_longer_than_the_address_prefix_does_not_cover_it() {
        let p = one(r#"{
              "interfaces": {"ethernet": {"eth0": {"address": "192.0.2.1/24"}}},
              "protocols": {"ospf": {"area": {"0": {"network": "192.0.2.0/25"}}}}
            }"#);
        assert!(p.interfaces.is_empty());
        for prefix in ["192.0.2.0/24", "192.0.2.0/23"] {
            let config = serde_json::json!({"interfaces":{"ethernet":{"eth0":{"address":"192.0.2.1/24"}}},"protocols":{"ospf":{"area":{"0":{"network":prefix}}}}});
            let p = one(&config.to_string());
            assert_eq!(p.interfaces.len(), 1);
            assert_eq!(iface(&p, "eth0").area, std::net::Ipv4Addr::UNSPECIFIED);
        }
    }

    #[test]
    fn an_interface_area_line_of_an_interface_that_is_not_in_the_config_is_unhandled() {
        let p = one(r#"{
              "protocols": {"ospf": {"interface": {"bond0": {"area": "0"}}}}
            }"#);
        assert!(p.interfaces.is_empty());
        assert_eq!(unhandled(&p), ["interface bond0 area 0"]);
    }

    #[test]
    fn the_network_type_of_an_interface_kind_is_the_default() {
        crate::cases::check!(
            the_network_type_of_an_interface_kind_is_the_default_case,
            a_vti_interface_is_broadcast,
        );
    }

    fn the_network_type_of_an_interface_kind_is_the_default_case() {
        let p = one(r#"{
              "interfaces": {
                "dummy": {"dum0": {"address": "192.0.2.1/32"}},
                "tunnel": {
                  "tun0": {"address": "192.0.2.5/30", "encapsulation": "gre", "remote": "203.0.113.9"},
                  "tun1": {"address": "192.0.2.9/30", "encapsulation": "gretap", "remote": "203.0.113.9"}
                },
                "bonding": {"bond0": {"vif": {"20": {"address": "192.0.2.17/29"}}}}
              },
              "protocols": {"ospf": {"area": {"0": {"network": "192.0.2.0/24"}}}}
            }"#);
        assert_eq!(iface(&p, "dum0").network, NetworkType::Broadcast);
        assert_eq!(iface(&p, "tun0").network, NetworkType::PointToPoint);
        assert_eq!(iface(&p, "tun1").network, NetworkType::Broadcast);
        assert_eq!(iface(&p, "bond0.20").network, NetworkType::Broadcast);
        assert!(iface(&p, "bond0.20").up);
    }

    #[test]
    fn a_vrf_process_takes_only_the_interfaces_of_its_vrf() {
        let cfg = read(
            &doc(r#"{
                  "interfaces": {"ethernet": {
                    "eth0": {"address": "192.0.2.1/24"},
                    "eth1": {"address": "192.0.2.65/26", "vrf": "BLUE"}
                  }},
                  "protocols": {"ospf": {"area": {"0": {"network": "192.0.2.0/24"}}}},
                  "vrf": {"name": {"BLUE": {"table": "100", "protocols": {"ospf": {
                    "parameters": {"router-id": "192.0.2.65"},
                    "area": {"0": {"network": "192.0.2.0/24"}}
                  }}}}}
                }"#),
            FILE.into(),
        );
        let names: Vec<(&str, Vec<&str>)> = cfg
            .processes
            .iter()
            .map(|p| {
                (
                    p.vrf.as_str(),
                    p.interfaces.iter().map(|i| i.name.as_str()).collect(),
                )
            })
            .collect();
        assert_eq!(names, [("default", vec!["eth0"]), ("BLUE", vec!["eth1"])]);
        assert_eq!(
            cfg.processes[1].router_id,
            Some(Ipv4Addr::new(192, 0, 2, 65))
        );
    }

    #[test]
    fn a_dhcp_address_that_a_network_line_can_cover_is_unhandled() {
        crate::cases::check!(
            a_dhcp_address_that_a_network_line_can_cover_is_unhandled_case,
            a_dhcp_address_with_no_network_line_is_not_unhandled,
        );
    }

    fn a_dhcp_address_that_a_network_line_can_cover_is_unhandled_case() {
        let p = one(r#"{
              "interfaces": {"ethernet": {
                "eth0": {"address": "192.0.2.1/24"},
                "eth1": {"address": ["dhcp", "dhcpv6"]},
                "eth2": {"vif": {"10": {"address": "dhcp"}}},
                "eth3": {"address": "dhcp", "disable": {}}
              }},
              "protocols": {"ospf": {"area": {"0": {"network": "192.0.2.0/24"}}}}
            }"#);
        let names: Vec<&str> = p.interfaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["eth0"]);
        assert_eq!(
            unhandled(&p),
            [
                "interfaces ethernet eth1 address dhcp",
                "interfaces ethernet eth2 vif 10 address dhcp",
            ]
        );
    }

    fn a_dhcp_address_with_no_network_line_is_not_unhandled() {
        let p = one(r#"{
              "interfaces": {"ethernet": {"eth1": {"address": "dhcp"}}},
              "protocols": {"ospf": {"parameters": {"router-id": "192.0.2.1"}}}
            }"#);
        assert_eq!(unhandled(&p), Vec::<&str>::new());
        assert!(p.interfaces.is_empty());
        let with_network = one(
            r#"{"interfaces":{"ethernet":{"eth1":{"address":"dhcp"}}},"protocols":{"ospf":{"parameters":{"router-id":"192.0.2.1"},"area":{"0":{"network":"192.0.2.0/24"}}}}}"#,
        );
        assert_eq!(
            unhandled(&with_network),
            ["interfaces ethernet eth1 address dhcp"]
        );
        assert!(with_network.interfaces.is_empty());
    }

    #[test]
    fn a_named_interface_with_a_dhcp_address_has_no_address_and_is_unhandled() {
        crate::cases::check!(
            a_named_interface_with_a_dhcp_address_has_no_address_and_is_unhandled_case,
            a_disabled_named_interface_with_a_dhcp_address_is_not_unhandled,
        );
    }

    fn a_named_interface_with_a_dhcp_address_has_no_address_and_is_unhandled_case() {
        let json = r#"{
              "interfaces": {"ethernet": {"eth1": {"address": ["dhcp", "dhcpv6"]}}},
              "protocols": {
                "ospf": {"interface": {"eth1": {"area": "0"}}},
                "ospfv3": {"interface": {"eth1": {"area": "0"}}}
              }
            }"#;
        let cfg = read(&doc(json), FILE.into());
        assert_eq!(
            cfg.processes.iter().map(|p| p.version).collect::<Vec<_>>(),
            [Version::V2, Version::V3]
        );
        for (p, words) in cfg.processes.iter().zip([
            "interfaces ethernet eth1 address dhcp",
            "interfaces ethernet eth1 address dhcpv6",
        ]) {
            let eth1 = iface(p, "eth1");
            assert_eq!(eth1.area, area("0"));
            assert_eq!(eth1.address, None);
            assert_eq!(unhandled(p), [words]);
        }
        check_coverage(json);
    }

    #[test]
    fn an_openvpn_tun_and_a_ppp_interface_are_point_to_point() {
        let p = one(r#"{
              "interfaces": {
                "openvpn": {
                  "vtun0": {"mode": "site-to-site"},
                  "vtun1": {"device-type": "tun"},
                  "vtun2": {"device-type": "tap"}
                },
                "sstpc": {"sstpc0": {"server": "vpn.example.com"}}
              },
              "protocols": {"ospf": {"interface": {
                "vtun0": {"area": "0"},
                "vtun1": {"area": "0"},
                "vtun2": {"area": "0"},
                "sstpc0": {"area": "0"}
              }}}
            }"#);
        assert_eq!(iface(&p, "vtun0").network, NetworkType::PointToPoint);
        assert_eq!(iface(&p, "vtun1").network, NetworkType::PointToPoint);
        assert_eq!(iface(&p, "vtun2").network, NetworkType::Broadcast);
        assert_eq!(iface(&p, "sstpc0").network, NetworkType::PointToPoint);
    }

    const V3: &str = r#"{
      "interfaces": {"ethernet": {
        "eth0": {"address": ["fe80::1/64", "2001:db8:0:1::1/64", "192.0.2.1/24"]},
        "eth1": {"address": "2001:db8:0:2::1/64"},
        "eth2": {"address": "2001:db8:0:3::1/64"}
      }},
      "protocols": {"ospfv3": {
        "parameters": {"router-id": "192.0.2.1"},
        "area": {
          "0": {},
          "0.0.0.1": {"area-type": {"stub": {"no-summary": {}}}, "interface": "eth2"}
        },
        "interface": {
          "eth0": {"area": "0", "cost": "15", "passive": {}},
          "eth1": {"area": "0.0.0.1", "network": "point-to-point", "priority": "0"}
        },
        "redistribute": {"connected": {"route-map": "RM6"}},
        "default-information": {"originate": {}}
      }}
    }"#;

    #[test]
    fn a_second_global_ipv6_address_of_an_ospfv3_interface_is_unhandled() {
        let p = one(r#"{
          "interfaces": {"ethernet": {
            "eth0": {"address": ["fe80::1/64", "2001:db8:0:1::1/64", "2001:db8:0:9::1/64"]}
          }},
          "protocols": {"ospfv3": {
            "parameters": {"router-id": "192.0.2.1"},
            "interface": {"eth0": {"area": "0"}}
          }}
        }"#);
        assert_eq!(iface(&p, "eth0").address, ip("2001:db8:0:1::1/64"));
        assert_eq!(
            unhandled(&p),
            ["interfaces eth0 address 2001:db8:0:9::1/64"]
        );
    }

    #[test]
    fn an_ospfv3_process_is_read() {
        crate::cases::check!(
            an_ospfv3_process_is_read_case,
            an_ospfv3_area_has_no_default_cost_line,
        );
    }

    fn an_ospfv3_process_is_read_case() {
        let p = one(V3);
        assert_eq!(p.version, Version::V3);
        assert_eq!(p.router_id, Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(unhandled(&p), Vec::<&str>::new());
        let eth0 = iface(&p, "eth0");
        assert_eq!(eth0.area, area("0"));
        assert_eq!(eth0.address, ip("2001:db8:0:1::1/64"));
        assert_eq!(eth0.cost, Some(15));
        assert!(eth0.passive);
        let eth1 = iface(&p, "eth1");
        assert_eq!(eth1.network, NetworkType::PointToPoint);
        assert_eq!(eth1.priority, 0);
        assert!(!eth1.passive);
        let eth2 = iface(&p, "eth2");
        assert_eq!(eth2.area, area("1"));
        assert_eq!(eth2.address, ip("2001:db8:0:3::1/64"));
        let a1 = &p.areas[&area("1")];
        assert_eq!((a1.kind, a1.no_summary), (AreaType::Stub, true));
        assert_eq!(p.redistribute[0].route_map.as_deref(), Some("RM6"));
        assert!(p.default_originate.is_some());
    }

    #[test]
    fn an_interface_cost_outside_1_to_65535_is_unhandled() {
        for (proto, [eth0, eth1, eth2]) in [
            (
                "ospf",
                ["192.0.2.1/24", "198.51.100.1/24", "203.0.113.1/24"],
            ),
            (
                "ospfv3",
                [
                    "2001:db8:0:1::1/64",
                    "2001:db8:0:2::1/64",
                    "2001:db8:0:3::1/64",
                ],
            ),
        ] {
            let json = format!(
                r#"{{
                  "interfaces": {{"ethernet": {{
                    "eth0": {{"address": "{eth0}"}},
                    "eth1": {{"address": "{eth1}"}},
                    "eth2": {{"address": "{eth2}"}}
                  }}}},
                  "protocols": {{"{proto}": {{
                    "parameters": {{"router-id": "192.0.2.1"}},
                    "interface": {{
                      "eth0": {{"area": "0", "cost": "65536"}},
                      "eth1": {{"area": "0", "cost": "0"}},
                      "eth2": {{"area": "0", "cost": "65535"}}
                    }}
                  }}}}
                }}"#
            );
            let p = one(&json);
            assert_eq!(
                unhandled(&p),
                ["interface eth0 cost 65536", "interface eth1 cost 0"],
                "{proto}"
            );
            assert_eq!(iface(&p, "eth0").cost, None, "{proto}");
            assert_eq!(iface(&p, "eth1").cost, None, "{proto}");
            assert_eq!(iface(&p, "eth2").cost, Some(65_535), "{proto}");
            let valid = one(&json
                .replace("\"65536\"", "\"1\"")
                .replace("\"cost\": \"0\"", "\"cost\": \"1\""));
            assert!(unhandled(&valid).is_empty());
            for name in ["eth0", "eth1"] {
                assert_eq!(iface(&valid, name).cost, Some(1));
            }
        }
    }

    fn an_ospfv3_area_has_no_default_cost_line() {
        let p = one(
            r#"{"protocols": {"ospfv3": {"area": {"0": {"area-type": {"stub": {"default-cost": "5"}}}}}}}"#,
        );
        assert_eq!(p.areas[&area("0")].default_cost, None);
        assert_eq!(unhandled(&p), ["area 0 area-type stub default-cost 5"]);
    }

    #[test]
    fn an_ospfv3_line_that_puts_an_interface_in_a_second_area_is_unhandled() {
        let json = r#"{
              "interfaces": {"ethernet": {
                "eth1": {"address": "2001:db8:0:1::1/64"},
                "eth2": {"address": "2001:db8:0:2::1/64"},
                "eth3": {"address": "2001:db8:0:3::1/64"}
              }},
              "protocols": {"ospfv3": {
                "area": {
                  "0": {
                    "interface": "eth1"
                  },
                  "0.0.0.0": {
                    "interface": "eth3"
                  },
                  "1": {
                    "interface": "eth1"
                  },
                  "2": {
                    "interface": "eth2"
                  }
                },
                "interface": {
                  "eth2": {
                    "area": "0"
                  },
                  "eth3": {
                    "area": "0"
                  }
                }
              }}
            }"#;
        let p = one(json);
        assert_eq!(
            unhandled(&p),
            ["area 1 interface eth1", "area 2 interface eth2"]
        );
        for name in ["eth1", "eth2", "eth3"] {
            assert_eq!(iface(&p, name).area, area("0"));
        }
        assert_eq!(p.interfaces.len(), 3);
        check_coverage(json);
    }

    #[test]
    fn an_address_that_the_peer_sets_is_unhandled_where_a_network_line_can_cover_it() {
        let p = one(r#"{
              "interfaces": {
                "ethernet": {"eth0": {"address": "192.0.2.1/24"}},
                "openvpn": {
                  "vtun0": {"mode": "client"},
                  "vtun1": {"mode": "site-to-site"}
                },
                "pppoe": {
                  "pppoe0": {"source-interface": "eth0"},
                  "pppoe1": {"source-interface": "eth0", "disable": {}}
                },
                "sstpc": {"sstpc0": {"server": "vpn.example.com"}}
              },
              "protocols": {"ospf": {"area": {"0": {"network": "192.0.2.0/24"}}}}
            }"#);
        let names: Vec<&str> = p.interfaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["eth0"]);
        assert_eq!(
            unhandled(&p),
            [
                "interfaces openvpn vtun0 mode client",
                "interfaces pppoe pppoe0 source-interface eth0",
                "interfaces sstpc sstpc0",
            ]
        );
    }

    #[test]
    fn a_named_interface_with_an_address_that_the_config_does_not_hold_is_unhandled() {
        let cfg = read(
            &doc(r#"{
              "interfaces": {
                "ethernet": {
                  "eth0": {
                    "address": "192.0.2.1/24",
                    "dhcpv6-options": {"pd": {"0": {
                      "interface": {"eth1": {"address": "1"}}
                    }}}
                  },
                  "eth1": {"address": "192.0.2.65/26"},
                  "eth2": {
                    "address": "192.0.2.129/26",
                    "ipv6": {"address": {"autoconf": {}}}
                  },
                  "eth3": {"vif": {"10": {
                    "dhcpv6-options": {"pd": {"0": {
                      "interface": {"eth4.20": {}}
                    }}}
                  }}},
                  "eth4": {"vif": {"20": {"address": "192.0.2.193/27"}}},
                  "eth5": {
                    "disable": {},
                    "dhcpv6-options": {"pd": {"0": {
                      "interface": {"eth6": {}}
                    }}}
                  },
                  "eth6": {"address": "192.0.2.225/28"}
                },
                "openvpn": {"vtun0": {"mode": "client"}},
                "pppoe": {"pppoe0": {"source-interface": "eth0"}},
                "sstpc": {"sstpc0": {"server": "vpn.example.com"}}
              },
              "protocols": {
                "ospf": {"interface": {
                  "eth1": {"area": "0"},
                  "eth2": {"area": "0"},
                  "vtun0": {"area": "0"},
                  "pppoe0": {"area": "0"},
                  "sstpc0": {"area": "0"}
                }},
                "ospfv3": {"interface": {
                  "eth1": {"area": "0"},
                  "eth2": {"area": "0"},
                  "eth4.20": {"area": "0"},
                  "eth6": {"area": "0"},
                  "vtun0": {"area": "0"},
                  "pppoe0": {"area": "0"}
                }}
              }
            }"#),
            FILE.into(),
        );
        assert_eq!(
            unhandled(&cfg.processes[0]),
            [
                "interfaces openvpn vtun0 mode client",
                "interfaces pppoe pppoe0 source-interface eth0",
                "interfaces sstpc sstpc0",
            ]
        );
        assert_eq!(
            unhandled(&cfg.processes[1]),
            [
                "interfaces ethernet eth0 dhcpv6-options pd 0 interface eth1",
                "interfaces ethernet eth2 ipv6 address autoconf",
                "interfaces ethernet eth3 vif 10 dhcpv6-options pd 0 interface eth4.20",
                "interfaces openvpn vtun0 mode client",
            ]
        );
    }

    fn a_disabled_named_interface_with_a_dhcp_address_is_not_unhandled() {
        let p = one(r#"{
              "interfaces": {"ethernet": {"eth1": {"address": "dhcp", "disable": {}}}},
              "protocols": {"ospf": {"interface": {"eth1": {"area": "0"}}}}
            }"#);
        assert_eq!(unhandled(&p), Vec::<&str>::new());
        assert!(!iface(&p, "eth1").up);
    }

    #[test]
    fn area_0_and_area_0_0_0_0_are_one_area() {
        crate::cases::check!(
            area_0_and_area_0_0_0_0_are_one_area_case,
            the_area_types_of_2_stanzas_of_one_area_that_differ_are_unhandled,
        );
    }

    fn area_0_and_area_0_0_0_0_are_one_area_case() {
        let json = r#"{
              "interfaces": {"ethernet": {"eth0": {"address": "192.0.2.1/24"}}},
              "protocols": {"ospf": {"area": {
                "0": {
                  "network": "192.0.2.0/24"
                },
                "0.0.0.0": {
                  "area-type": {"stub": {"no-summary": {}}}
                },
                "00": {
                  "area-type": {"stub": {"no-summary": {}}}
                }
              }}}
            }"#;
        let p = one(json);
        assert_eq!(unhandled(&p), Vec::<&str>::new());
        assert_eq!(p.areas.len(), 1);
        let a0 = &p.areas[&area("0")];
        assert_eq!((a0.kind, a0.no_summary), (AreaType::Stub, true));
        assert_eq!(iface(&p, "eth0").area, area("0"));
        check_coverage(json);
    }

    fn the_area_types_of_2_stanzas_of_one_area_that_differ_are_unhandled() {
        let json = r#"{
              "interfaces": {"ethernet": {"eth0": {"address": "192.0.2.1/24"}}},
              "protocols": {"ospf": {"area": {
                "0": {
                  "network": "192.0.2.0/24",
                  "area-type": {"stub": {}}
                },
                "0.0.0.0": {
                  "area-type": {"nssa": {}}
                }
              }}}
            }"#;
        let p = one(json);
        assert_eq!(
            unhandled(&p),
            ["area 0 area-type", "area 0.0.0.0 area-type"]
        );
        assert_eq!(p.areas.len(), 1);
        check_coverage(json);
        let disputed = &p.areas[&std::net::Ipv4Addr::UNSPECIFIED];
        assert_eq!(
            (disputed.kind, disputed.no_summary, disputed.default_cost),
            (AreaType::Normal, false, None)
        );
    }

    #[test]
    fn an_area_with_2_area_types_is_unhandled() {
        let json = r#"{
              "protocols": {"ospf": {"area": {
                "1": {
                  "area-type": {
                    "stub": {"default-cost": "10"},
                    "nssa": {}
                  }
                }
              }}}
            }"#;
        let p = one(json);
        assert_eq!(unhandled(&p), ["area 1 area-type"]);
        let a1 = &p.areas[&area("1")];
        assert_eq!((a1.kind, a1.default_cost), (AreaType::Normal, None));
        check_coverage(json);
    }

    fn a_vti_interface_is_broadcast() {
        let p = one(r#"{
              "interfaces": {"vti": {"vti0": {"address": "192.0.2.1/30"}}},
              "protocols": {"ospf": {"area": {"0": {"network": "192.0.2.0/24"}}}}
            }"#);
        assert_eq!(iface(&p, "vti0").network, NetworkType::Broadcast);
    }
}
