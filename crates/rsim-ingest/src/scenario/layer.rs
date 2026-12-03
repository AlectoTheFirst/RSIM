//! The what-if layers. A layer is one edit in one of 3 planes: the source
//! text of a device, the operational and external state of the twin, and
//! the functions and routing inputs.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::bgp::{BgpOrigin, Community};

/// A what-if layer.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    Source(SourcePatch),
    State(StateOp),
    Semantic(SemanticPatch),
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

/// An edit of a function or of a routing input. It has no variant.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SemanticPatch {}

/// True if `s` cannot be a word of a layer text.
fn bad(s: &str) -> bool {
    s.is_empty() || s.contains(char::is_whitespace)
}

/// The 2 parts of `<a><sep><b>`.
fn pair(target: &str, sep: char, form: &str) -> Result<(String, String), String> {
    match target.split_once(sep) {
        Some((a, b)) if !bad(a) && !bad(b) => Ok((a.to_string(), b.to_string())),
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
            } => format!("bgp {device} {vrf} {neighbor}"),
            Adjacency::Ospf { device, interface } => format!("ospf {device}:{interface}"),
        }
    }

    fn parse(words: &[&str]) -> Result<Adjacency, String> {
        match words {
            ["bgp", device, vrf, neighbor] => Ok(Adjacency::Bgp {
                device: (*device).to_string(),
                vrf: (*vrf).to_string(),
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
            self.device, self.vrf, self.neighbor, self.prefix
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
            device: (*device).to_string(),
            vrf: (*vrf).to_string(),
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
        Ok(Layer::State(StateOp::LinkDown { device, interface }))
    }

    /// The layer of a text of [`Layer::text`], for example
    /// `link-down r1:eth1`. The text of a source patch does not hold the
    /// text of the patch, so it gives no layer.
    pub fn parse(text: &str) -> Result<Layer, String> {
        let words: Vec<&str> = text.split(' ').collect();
        if words.iter().any(|w| bad(w)) {
            return Err(format!("{text:?} is not a layer"));
        }
        let op = match words.as_slice() {
            ["link-down", target] => return Layer::link_down(target),
            ["device-down", device] => StateOp::DeviceDown {
                device: (*device).to_string(),
            },
            ["session-down", rest @ ..] => StateOp::SessionDown(Adjacency::parse(rest)?),
            ["session-up", rest @ ..] => StateOp::SessionUp(Adjacency::parse(rest)?),
            ["external-route", rest @ ..] => StateOp::ExternalRoute(ExternalRoute::parse(rest)?),
            _ => {
                return Err(format!(
                    "{text:?} is not a layer: link-down, device-down, session-down, session-up or external-route"
                ));
            }
        };
        Ok(Layer::State(op))
    }

    /// The text of the layer in the identity of a twin, for example
    /// `link-down r1:eth1`. 2 layers with the same text are the same layer:
    /// the text of a source patch holds the hash of the base and the BLAKE3
    /// hash of the text of the patch.
    pub fn text(&self) -> String {
        match self {
            Layer::Source(SourcePatch::ReplaceSection {
                base_blob_hash,
                text,
                ..
            }) => format!(
                "{} {base_blob_hash} {}",
                self.summary(),
                blake3::hash(text.as_bytes()).to_hex()
            ),
            _ => self.summary(),
        }
    }

    /// The text of the layer in a span: [`Layer::text`] with no hash.
    pub fn summary(&self) -> String {
        match self {
            Layer::Source(SourcePatch::ReplaceSection {
                device, section, ..
            }) => format!("replace-section {device}/{section}"),
            Layer::State(StateOp::LinkDown { device, interface }) => {
                format!("link-down {device}:{interface}")
            }
            Layer::State(StateOp::DeviceDown { device }) => format!("device-down {device}"),
            Layer::State(StateOp::SessionDown(a)) => format!("session-down {}", a.text()),
            Layer::State(StateOp::SessionUp(a)) => format!("session-up {}", a.text()),
            Layer::State(StateOp::ExternalRoute(r)) => format!("external-route {}", r.text()),
            Layer::Semantic(p) => match *p {},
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
            Layer::State(StateOp::LinkDown { device, interface }) => vec![device, interface],
            Layer::State(StateOp::DeviceDown { device }) => vec![device],
            Layer::State(StateOp::SessionDown(a) | StateOp::SessionUp(a)) => match a {
                Adjacency::Bgp { device, vrf, .. } => vec![device, vrf],
                Adjacency::Ospf { device, interface } => vec![device, interface],
            },
            Layer::State(StateOp::ExternalRoute(r)) => vec![&r.device, &r.vrf],
            Layer::Semantic(p) => match *p {},
        }
    }

    /// Refuses a layer with a name that is empty or has white space.
    pub fn check(&self) -> Result<(), String> {
        match self.names().into_iter().find(|n| bad(n)) {
            Some(n) => Err(format!(
                "{}: the name {n:?} is empty or has white space",
                self.summary()
            )),
            None => Ok(()),
        }
    }

    /// The file of the spans of the layer at the position `n` of the
    /// scenario, from 1: `layer <n>: <summary>`.
    pub fn file(&self, n: usize) -> String {
        format!("layer {n}: {}", self.summary())
    }

    /// The span of the layer at the position `n` of the scenario, from 1:
    /// the line 1 of [`Layer::file`].
    pub fn span(&self, n: usize) -> SourceSpan {
        SourceSpan::line(self.file(n), 1)
    }
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}
