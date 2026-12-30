//! The what-if layers. A layer is one edit in one of 3 planes, or a macro.
//! The planes are the source text of a device, the operational and external
//! state of the twin, and the routing inputs.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::bgp::{BgpOrigin, Community};

use super::patch::{StanzaOp, Step};

/// A what-if layer.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    Source(SourcePatch),
    State(StateOp),
    Semantic(SemanticPatch),
    Macro(Macro),
}

/// An edit of the source text of a device.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourcePatch {
    /// The text `text` in place of the section `section` of `device`.
    ReplaceSection {
        device: String,
        section: String,
        /// The hash of the blob of the section in the base, in hex.
        base_blob_hash: String,
        text: String,
    },
    /// The lines or the JSON object `text` merged into the section
    /// `section` of `device`, by [`super::patch::merge_text`] or
    /// [`super::patch::merge_json`].
    MergeSnippet {
        device: String,
        section: String,
        text: String,
    },
    /// The edit `op` on the stanza at `path` of the section `section` of
    /// `device`.
    PatchStanza {
        device: String,
        section: String,
        path: Vec<Step>,
        op: StanzaOp,
    },
    /// The device `device` of the vendor `vendor` with the config `text`.
    /// The snapshot has no device of that name. The device has no
    /// collected state.
    AddDevice {
        device: String,
        vendor: String,
        text: String,
    },
}

/// The section of the config of a device.
pub const CONFIG: &str = "config";

impl SourcePatch {
    /// The device and the section of the patch.
    pub fn target(&self) -> (&str, &str) {
        match self {
            SourcePatch::ReplaceSection {
                device, section, ..
            }
            | SourcePatch::MergeSnippet {
                device, section, ..
            }
            | SourcePatch::PatchStanza {
                device, section, ..
            } => (device, section),
            SourcePatch::AddDevice { device, .. } => (device, CONFIG),
        }
    }

    /// The word of the patch in the text of its layer.
    fn word(&self) -> &'static str {
        match self {
            SourcePatch::ReplaceSection { .. } => "replace-section",
            SourcePatch::MergeSnippet { .. } => "merge-snippet",
            SourcePatch::PatchStanza { .. } => "patch-stanza",
            SourcePatch::AddDevice { .. } => "add-device",
        }
    }

    /// The BLAKE3 hash of the content of the patch, in hex.
    fn hash(&self) -> String {
        let mut h = blake3::Hasher::new();
        let mut put = |bytes: &[u8]| {
            h.update(&(bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        };
        match self {
            SourcePatch::ReplaceSection { text, .. } | SourcePatch::MergeSnippet { text, .. } => {
                return blake3::hash(text.as_bytes()).to_hex().to_string();
            }
            SourcePatch::PatchStanza { path, op, .. } => {
                for step in path {
                    put(step.key.as_bytes());
                    put(&(step.index as u64).to_le_bytes());
                }
                put(op.word().as_bytes());
                put(op.text().as_bytes());
            }
            SourcePatch::AddDevice { vendor, text, .. } => {
                put(vendor.as_bytes());
                put(text.as_bytes());
            }
        }
        h.finalize().to_hex().to_string()
    }
}

/// An edit of the operational or external state.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StateOp {
    /// Both ends of the link of the interface are administratively down. An
    /// interface with no link goes down alone. A far port with 2 or more
    /// peers stays up.
    LinkDown {
        device: String,
        interface: String,
    },
    /// A link joins the interface `interface` of `device` and the interface
    /// `far_interface` of `far_device`. No end has a link in the base.
    LinkAdd {
        device: String,
        interface: String,
        far_device: String,
        far_interface: String,
    },
    /// Each interface of the device is down as with [`StateOp::LinkDown`],
    /// and the device runs no routing process.
    DeviceDown {
        device: String,
    },
    /// The adjacency is administratively down.
    SessionDown(Adjacency),
    /// The adjacency is administratively up.
    SessionUp(Adjacency),
    ExternalRoute(ExternalRoute),
    /// The interface and the far end of its link have the attribute.
    LinkOverride {
        device: String,
        interface: String,
        attribute: LinkAttribute,
    },
    /// The device is the active node of its HA pair.
    HaActive {
        device: String,
    },
}

/// An attribute of a link that a [`StateOp::LinkOverride`] sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinkAttribute {
    /// The layer 3 MTU in bytes.
    Mtu(u32),
}

/// A routing adjacency of a device.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Adjacency {
    /// The BGP session of the process of `vrf` with the neighbour.
    Bgp {
        device: String,
        vrf: String,
        neighbor: IpAddr,
    },
    /// The OSPF adjacency on the interface, which has one link with one far
    /// end.
    Ospf { device: String, interface: String },
}

/// A change of a route that the neighbour `neighbor`, a peer outside the
/// twin, sends to the process of `vrf` of `device`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalRoute {
    pub device: String,
    pub vrf: String,
    pub neighbor: IpAddr,
    pub prefix: Prefix,
    pub change: RouteChange,
}

/// The change of an [`ExternalRoute`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteChange {
    /// The neighbour sends a route that it does not send in the base. An
    /// attribute that is not stated has the value of a route that the
    /// neighbour originates: the address of the neighbour as the next hop,
    /// the AS of an eBGP neighbour as the AS path, the origin IGP, no MED,
    /// no local preference and no community.
    Inject(RouteAttributes),
    /// The route of the base gets the stated attributes.
    Modify(RouteAttributes),
    /// The neighbour does not send the route.
    Withdraw,
}

/// The attributes of a route that an [`ExternalRoute`] states.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteAttributes {
    pub next_hop: Option<IpAddr>,
    /// The AS numbers of one AS_SEQUENCE.
    pub as_path: Option<Vec<u32>>,
    pub origin: Option<BgpOrigin>,
    pub med: Option<u32>,
    pub local_pref: Option<u32>,
    pub communities: Option<BTreeSet<Community>>,
}

/// An edit of an input of the routing calculation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SemanticPatch {
    /// The cost of each OSPF interface `interface` of a device, from 1 to
    /// [`OSPF_COST_MAX`].
    OspfCost {
        device: String,
        interface: String,
        cost: u32,
    },
    /// RFC 8326 graceful shutdown on a BGP neighbour while keeping the
    /// session up, by the rules of the BGP profile of the device.
    BgpGracefulShutdown {
        device: String,
        vrf: String,
        neighbor: IpAddr,
    },
}

/// The largest cost of an OSPF interface.
pub const OSPF_COST_MAX: u32 = 65535;

/// A layer that the build of a scenario expands, on the base of the
/// scenario, into state layers and semantic layers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Macro {
    /// The cost [`OSPF_COST_MAX`] on each OSPF interface of a device that
    /// is up and not passive, and RFC 8326 graceful shutdown on each active
    /// BGP neighbour of the device. The links and sessions stay up.
    DrainDevice { device: String },
    /// Each device of the set down.
    FailDevices { devices: BTreeSet<String> },
    /// Each link between 2 devices down. `a` is before `b` in the order of
    /// the names.
    FailLinks { a: String, b: String },
}

/// The words of the first position of a layer text.
const WORDS: &str = "link-down, link-add, device-down, session-down, session-up, external-route, link-override, ha-active, ospf-cost, bgp-graceful-shutdown, drain-device or fail-selector";

/// Split outside JSON strings, keeping quotes until all delimiters have
/// been processed. A colon in a quoted device name belongs to the name.
fn fields(text: &str, sep: char) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted && c == sep {
            parts.push(&text[start..i]);
            start = i + c.len_utf8();
        }
    }
    parts.push(&text[start..]);
    if quoted || parts.iter().any(|s| s.is_empty()) || text.contains(char::is_control) {
        return Err(format!("invalid layer field in {text:?}"));
    }
    Ok(parts)
}

fn name(field: &str) -> Result<String, String> {
    let value = if field.starts_with('"') {
        serde_json::from_str::<String>(field).map_err(|_| format!("invalid name {field:?}"))?
    } else if field.contains('"') || field.contains(char::is_whitespace) {
        return Err(format!("invalid name {field:?}"));
    } else {
        field.to_string()
    };
    if value.trim().is_empty() || value.contains(char::is_control) {
        return Err(format!("invalid name {field:?}"));
    }
    Ok(value)
}

fn quoted(value: &str) -> String {
    if value.contains([':', ',', '"']) || value.contains(char::is_whitespace) {
        serde_json::to_string(value).expect("a name is a string")
    } else {
        value.to_string()
    }
}

fn pair(target: &str, sep: char, form: &str) -> Result<(String, String), String> {
    let parts = fields(target, sep)?;
    match parts.as_slice() {
        [a, b] => Ok((name(a)?, name(b)?)),
        [a, _, ..] if sep == ':' => Ok((name(a)?, name(&target[a.len() + 1..])?)),
        _ => Err(format!("{target:?} is not {form}")),
    }
}

fn origin_word(o: BgpOrigin) -> &'static str {
    match o {
        BgpOrigin::Igp => "igp",
        BgpOrigin::Egp => "egp",
        BgpOrigin::Incomplete => "incomplete",
    }
}

/// The items of a list with commas, or `-` for an empty list.
fn list<T: fmt::Display>(items: impl Iterator<Item = T>) -> String {
    let words: Vec<String> = items.map(|x| x.to_string()).collect();
    if words.is_empty() {
        "-".to_string()
    } else {
        words.join(",")
    }
}

/// Reads a list of [`list`].
fn read_list<T: std::str::FromStr>(word: &str, what: &str) -> Result<Vec<T>, String> {
    if word == "-" {
        return Ok(Vec::new());
    }
    word.split(',')
        .map(|x| x.parse().map_err(|_| format!("{x:?} is not {what}")))
        .collect()
}

impl RouteAttributes {
    /// The stated attributes as words, each with a space before it.
    fn text(&self) -> String {
        let mut out = String::new();
        if let Some(h) = self.next_hop {
            out.push_str(&format!(" next-hop {h}"));
        }
        if let Some(p) = &self.as_path {
            out.push_str(&format!(" as-path {}", list(p.iter())));
        }
        if let Some(o) = self.origin {
            out.push_str(&format!(" origin {}", origin_word(o)));
        }
        if let Some(m) = self.med {
            out.push_str(&format!(" med {m}"));
        }
        if let Some(l) = self.local_pref {
            out.push_str(&format!(" local-pref {l}"));
        }
        if let Some(c) = &self.communities {
            out.push_str(&format!(" communities {}", list(c.iter())));
        }
        out
    }

    /// Reads the words of [`RouteAttributes::text`], in its order.
    fn parse(words: &[&str]) -> Result<RouteAttributes, String> {
        const NAMES: [&str; 6] = [
            "next-hop",
            "as-path",
            "origin",
            "med",
            "local-pref",
            "communities",
        ];
        let mut out = RouteAttributes::default();
        let mut next = 0;
        for w in words.chunks(2) {
            let [name, value] = w else {
                return Err(format!("the attribute {} has no value", w[0]));
            };
            let at = NAMES
                .iter()
                .position(|n| n == name)
                .filter(|i| *i >= next)
                .ok_or_else(|| format!("{name:?} is not an attribute in the order {NAMES:?}"))?;
            next = at + 1;
            let number = |what: &str| {
                value
                    .parse::<u32>()
                    .map_err(|_| format!("{value:?} is not {what}"))
            };
            match *name {
                "next-hop" => {
                    out.next_hop = Some(
                        value
                            .parse()
                            .map_err(|_| format!("{value:?} is not an address"))?,
                    )
                }
                "as-path" => out.as_path = Some(read_list(value, "an AS number")?),
                "origin" => {
                    out.origin = Some(match *value {
                        "igp" => BgpOrigin::Igp,
                        "egp" => BgpOrigin::Egp,
                        "incomplete" => BgpOrigin::Incomplete,
                        _ => return Err(format!("{value:?} is not an origin")),
                    })
                }
                "med" => out.med = Some(number("a MED")?),
                "local-pref" => out.local_pref = Some(number("a local preference")?),
                _ => {
                    out.communities = Some(
                        read_list::<Community>(value, "a community")?
                            .into_iter()
                            .collect(),
                    )
                }
            }
        }
        Ok(out)
    }
}

impl Adjacency {
    fn text(&self) -> String {
        match self {
            Adjacency::Bgp {
                device,
                vrf,
                neighbor,
            } => format!(
                "bgp {device} {vrf} {neighbor}",
                device = quoted(device),
                vrf = quoted(vrf)
            ),
            Adjacency::Ospf { device, interface } => format!(
                "ospf {device}:{interface}",
                device = quoted(device),
                interface = quoted(interface)
            ),
        }
    }

    fn parse(words: &[&str]) -> Result<Adjacency, String> {
        match words {
            ["bgp", device, vrf, neighbor] => Ok(Adjacency::Bgp {
                device: name(device)?,
                vrf: name(vrf)?,
                neighbor: neighbor
                    .parse()
                    .map_err(|_| format!("{neighbor:?} is not an address"))?,
            }),
            ["ospf", target] => {
                let (device, interface) = pair(target, ':', "<device>:<interface>")?;
                Ok(Adjacency::Ospf { device, interface })
            }
            _ => Err(format!(
                "{:?} is not bgp <device> <vrf> <neighbor> or ospf <device>:<interface>",
                words.join(" ")
            )),
        }
    }

    /// The device of the adjacency.
    pub fn device(&self) -> &str {
        match self {
            Adjacency::Bgp { device, .. } | Adjacency::Ospf { device, .. } => device,
        }
    }
}

impl ExternalRoute {
    fn text(&self) -> String {
        let at = format!(
            "{} {} {} {}",
            quoted(&self.device),
            quoted(&self.vrf),
            self.neighbor,
            self.prefix
        );
        match &self.change {
            RouteChange::Inject(a) => format!("inject {at}{}", a.text()),
            RouteChange::Modify(a) => format!("modify {at}{}", a.text()),
            RouteChange::Withdraw => format!("withdraw {at}"),
        }
    }

    fn parse(words: &[&str]) -> Result<ExternalRoute, String> {
        let [verb, device, vrf, neighbor, prefix, rest @ ..] = words else {
            return Err(format!(
                "{:?} is not inject, modify or withdraw with <device> <vrf> <neighbor> <prefix>",
                words.join(" ")
            ));
        };
        let change = match *verb {
            "inject" => RouteChange::Inject(RouteAttributes::parse(rest)?),
            "modify" => RouteChange::Modify(RouteAttributes::parse(rest)?),
            "withdraw" if rest.is_empty() => RouteChange::Withdraw,
            _ => return Err(format!("{verb:?} is not inject, modify or withdraw")),
        };
        Ok(ExternalRoute {
            device: name(device)?,
            vrf: name(vrf)?,
            neighbor: neighbor
                .parse()
                .map_err(|_| format!("{neighbor:?} is not an address"))?,
            prefix: prefix
                .parse()
                .map_err(|_| format!("{prefix:?} is not a prefix"))?,
            change,
        })
    }
}

impl Layer {
    /// The link-down layer of `<device>:<interface>`.
    pub fn link_down(target: &str) -> Result<Layer, String> {
        let (device, interface) = pair(target, ':', "<device>:<interface>")?;
        Ok(Self::link_down_on(device, interface))
    }

    /// Build a failure from the selected endpoints without reparsing their names.
    pub fn link_down_on(device: String, interface: String) -> Layer {
        Layer::State(StateOp::LinkDown { device, interface })
    }

    /// The layer of a text of [`Layer::text`], for example
    /// `link-down r1:eth1`. The text of a source patch does not hold the
    /// text of the patch, so it gives no layer.
    pub fn parse(text: &str) -> Result<Layer, String> {
        let words = fields(text, ' ')?;
        let op = match words.as_slice() {
            ["link-down", target] => return Layer::link_down(target),
            ["ospf-cost", target, cost] => {
                let (device, interface) = pair(target, ':', "<device>:<interface>")?;
                let cost = cost
                    .parse::<u32>()
                    .ok()
                    .filter(|c| (1..=OSPF_COST_MAX).contains(c))
                    .ok_or_else(|| format!("{cost:?} is not a cost from 1 to {OSPF_COST_MAX}"))?;
                return Ok(Layer::Semantic(SemanticPatch::OspfCost {
                    device,
                    interface,
                    cost,
                }));
            }
            ["bgp-graceful-shutdown", device, vrf, neighbor] => {
                let neighbor = neighbor
                    .parse::<IpAddr>()
                    .map_err(|_| format!("{neighbor:?} is not an IP address"))?;
                return Ok(Layer::Semantic(SemanticPatch::BgpGracefulShutdown {
                    device: name(device)?,
                    vrf: name(vrf)?,
                    neighbor,
                }));
            }
            ["drain-device", device] => {
                return Ok(Layer::Macro(Macro::DrainDevice {
                    device: name(device)?,
                }));
            }
            ["fail-selector", "devices", names] => {
                let devices = fields(names, ',')?
                    .into_iter()
                    .map(name)
                    .collect::<Result<BTreeSet<_>, _>>()?;
                return Ok(Layer::Macro(Macro::FailDevices { devices }));
            }
            ["fail-selector", "links", names] => {
                let (a, b) = pair(names, ',', "<device>,<device>")?;
                if a == b {
                    return Err(format!("{names:?} is not <device>,<device>"));
                }
                let (a, b) = if a < b { (a, b) } else { (b, a) };
                return Ok(Layer::Macro(Macro::FailLinks { a, b }));
            }
            ["fail-selector", ..] => {
                return Err(format!(
                    "{text:?} is not a layer: fail-selector devices <device>[,<device>]... or fail-selector links <device>,<device>"
                ));
            }
            ["fail-site", ..] => {
                return Err(format!("{text:?} is not a layer: the twin has no sites"));
            }
            ["link-add", near, far] => {
                let (device, interface) = pair(near, ':', "<device>:<interface>")?;
                let (far_device, far_interface) = pair(far, ':', "<device>:<interface>")?;
                StateOp::LinkAdd {
                    device,
                    interface,
                    far_device,
                    far_interface,
                }
            }
            ["device-down", device] => StateOp::DeviceDown {
                device: name(device)?,
            },
            ["session-down", rest @ ..] => StateOp::SessionDown(Adjacency::parse(rest)?),
            ["session-up", rest @ ..] => StateOp::SessionUp(Adjacency::parse(rest)?),
            ["external-route", rest @ ..] => StateOp::ExternalRoute(ExternalRoute::parse(rest)?),
            ["link-override", target, "mtu", mtu] => {
                let (device, interface) = pair(target, ':', "<device>:<interface>")?;
                let mtu = mtu
                    .parse::<u32>()
                    .ok()
                    .filter(|m| (68..=65535).contains(m))
                    .ok_or_else(|| format!("{mtu:?} is not an MTU from 68 to 65535"))?;
                StateOp::LinkOverride {
                    device,
                    interface,
                    attribute: LinkAttribute::Mtu(mtu),
                }
            }
            ["ha-active", device] => StateOp::HaActive {
                device: name(device)?,
            },
            _ => {
                return Err(format!("{text:?} is not a layer: {WORDS}"));
            }
        };
        Ok(Layer::State(op))
    }

    /// The text of the layer in the identity of a twin, for example
    /// `link-down r1:eth1`. 2 layers with the same text are the same layer:
    /// the text of a source patch holds the BLAKE3 hash of the content of
    /// the patch, and for a replace-section layer the hash of the base
    /// before it.
    pub fn text(&self) -> String {
        match self {
            Layer::Source(p @ SourcePatch::ReplaceSection { base_blob_hash, .. }) => {
                format!("{} {base_blob_hash} {}", self.summary(), p.hash())
            }
            Layer::Source(p) => format!("{} {}", self.summary(), p.hash()),
            _ => self.summary(),
        }
    }

    /// The text of the layer in a span: [`Layer::text`] with no hash.
    pub fn summary(&self) -> String {
        match self {
            Layer::Source(p) => {
                let (device, section) = p.target();
                // Only source patches use a slash between names.
                let component = |value: &str| {
                    if value.contains('/') {
                        serde_json::to_string(value).expect("a name is a string")
                    } else {
                        quoted(value)
                    }
                };
                format!(
                    "{} {device}/{section}",
                    p.word(),
                    device = component(device),
                    section = component(section)
                )
            }
            Layer::State(StateOp::LinkDown { device, interface }) => {
                format!(
                    "link-down {device}:{interface}",
                    device = quoted(device),
                    interface = quoted(interface)
                )
            }
            Layer::State(StateOp::LinkAdd {
                device,
                interface,
                far_device,
                far_interface,
            }) => format!(
                "link-add {device}:{interface} {far_device}:{far_interface}",
                device = quoted(device),
                interface = quoted(interface),
                far_device = quoted(far_device),
                far_interface = quoted(far_interface)
            ),
            Layer::State(StateOp::LinkOverride {
                device,
                interface,
                attribute: LinkAttribute::Mtu(mtu),
            }) => format!(
                "link-override {device}:{interface} mtu {mtu}",
                device = quoted(device),
                interface = quoted(interface)
            ),
            Layer::State(StateOp::HaActive { device }) => {
                format!("ha-active {device}", device = quoted(device))
            }
            Layer::State(StateOp::DeviceDown { device }) => {
                format!("device-down {device}", device = quoted(device))
            }
            Layer::State(StateOp::SessionDown(a)) => format!("session-down {}", a.text()),
            Layer::State(StateOp::SessionUp(a)) => format!("session-up {}", a.text()),
            Layer::State(StateOp::ExternalRoute(r)) => format!("external-route {}", r.text()),
            Layer::Semantic(SemanticPatch::OspfCost {
                device,
                interface,
                cost,
            }) => format!(
                "ospf-cost {device}:{interface} {cost}",
                device = quoted(device),
                interface = quoted(interface)
            ),
            Layer::Semantic(SemanticPatch::BgpGracefulShutdown {
                device,
                vrf,
                neighbor,
            }) => format!(
                "bgp-graceful-shutdown {device} {vrf} {neighbor}",
                device = quoted(device),
                vrf = quoted(vrf)
            ),
            Layer::Macro(Macro::DrainDevice { device }) => {
                format!("drain-device {device}", device = quoted(device))
            }
            Layer::Macro(Macro::FailDevices { devices }) => {
                let names: Vec<_> = devices.iter().map(|d| quoted(d)).collect();
                format!("fail-selector devices {}", names.join(","))
            }
            Layer::Macro(Macro::FailLinks { a, b }) => {
                format!("fail-selector links {a},{b}", a = quoted(a), b = quoted(b))
            }
        }
    }

    /// The plane of the layer: `source`, `state`, `semantic` or `macro`.
    pub fn plane(&self) -> &'static str {
        match self {
            Layer::Source(_) => "source",
            Layer::State(_) => "state",
            Layer::Semantic(_) => "semantic",
            Layer::Macro(_) => "macro",
        }
    }

    /// The names of the layer that are words of its text.
    fn names(&self) -> Vec<&str> {
        match self {
            Layer::Source(SourcePatch::ReplaceSection {
                device,
                section,
                base_blob_hash,
                ..
            }) => vec![device, section, base_blob_hash],
            Layer::Source(SourcePatch::AddDevice { device, vendor, .. }) => vec![device, vendor],
            Layer::Source(p) => {
                let (device, section) = p.target();
                vec![device, section]
            }
            Layer::State(StateOp::LinkAdd {
                device,
                interface,
                far_device,
                far_interface,
            }) => vec![device, interface, far_device, far_interface],
            Layer::State(
                StateOp::LinkDown { device, interface }
                | StateOp::LinkOverride {
                    device, interface, ..
                },
            ) => vec![device, interface],
            Layer::State(StateOp::DeviceDown { device } | StateOp::HaActive { device }) => {
                vec![device]
            }
            Layer::State(StateOp::SessionDown(a) | StateOp::SessionUp(a)) => match a {
                Adjacency::Bgp { device, vrf, .. } => vec![device, vrf],
                Adjacency::Ospf { device, interface } => vec![device, interface],
            },
            Layer::State(StateOp::ExternalRoute(r)) => vec![&r.device, &r.vrf],
            Layer::Semantic(SemanticPatch::OspfCost {
                device, interface, ..
            }) => vec![device, interface],
            Layer::Semantic(SemanticPatch::BgpGracefulShutdown { device, vrf, .. }) => {
                vec![device, vrf]
            }
            Layer::Macro(Macro::DrainDevice { device }) => vec![device],
            Layer::Macro(Macro::FailDevices { devices }) => {
                devices.iter().map(String::as_str).collect()
            }
            Layer::Macro(Macro::FailLinks { a, b }) => vec![a, b],
        }
    }

    /// Display names can be quoted. Vendor identifiers and base hashes
    /// are tokens, never names, and cannot contain whitespace.
    pub fn check(&self) -> Result<(), String> {
        let token = match self {
            Layer::Source(SourcePatch::AddDevice { vendor, .. }) => Some(vendor),
            Layer::Source(SourcePatch::ReplaceSection { base_blob_hash, .. }) => {
                Some(base_blob_hash)
            }
            _ => None,
        };
        if token.is_some_and(|t| t.contains(char::is_whitespace)) {
            return Err(format!(
                "{}: whitespace in the vendor or base hash",
                self.summary()
            ));
        }
        match self
            .names()
            .into_iter()
            .find(|n| n.trim().is_empty() || n.contains(char::is_control))
        {
            Some(n) => Err(format!(
                "{}: the name {n:?} is empty or has a control character",
                self.summary()
            )),
            None => Ok(()),
        }
    }

    /// The file of the spans of the layer with the label `n`, which is its
    /// position in the scenario from 1 or a label of the caller:
    /// `layer <n>: <summary>`.
    pub fn file(&self, n: impl fmt::Display) -> String {
        format!("layer {n}: {}", self.summary())
    }

    /// The span of the layer with the label `n`: the line 1 of
    /// [`Layer::file`].
    pub fn span(&self, n: impl fmt::Display) -> SourceSpan {
        SourceSpan::line(self.file(n), 1)
    }
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}
