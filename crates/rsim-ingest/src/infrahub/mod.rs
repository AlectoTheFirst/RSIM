//! Infrahub: one store device for each branch of an Infrahub instance. A
//! branch gives no device of the twin. Its cables give the far port of the
//! ports of the devices of the twin.

pub mod mask;
pub mod match_device;
pub mod read;
pub mod trace;

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::SourceSpan;

pub use mask::MASK;
pub use match_device::{Match, Matched, Rule, TwinDevice, match_devices};
pub use read::{Branch, Cable, Device, Endpoint, Location, Panel, Port, Role, read};
pub use trace::{MAX_HOPS, Traced, TracedCable, trace};

use crate::links::Summary;

/// The sections of a branch device.
pub const SECTIONS: &[&str] = &["meta", "locations", "devices", "patch_panels", "cables"];

/// A device of the twin and one of its ports.
pub type TwinPort = (String, String);

/// A link between ports of the twin from the cables of a branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CableLink {
    pub a: TwinPort,
    /// The far port, or the 2 member port channels of 1 vPC on 2 switches.
    pub b: Vec<TwinPort>,
    /// The paths of the link: 1 path between 2 ports, or the path of each
    /// member port of a port channel.
    pub cables: Vec<TracedCable>,
    /// The span of each cable of each path, then the span of each operator
    /// binding of a Fabric port of the link.
    pub spans: Vec<SourceSpan>,
}

/// The links of the paths of a branch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Folded {
    /// The links, in the order of their ports.
    pub links: Vec<CableLink>,
    /// The paths with an end on a device with no device of the twin.
    pub outside: Vec<TracedCable>,
    pub notes: Vec<String>,
}

/// The Fabric port of each provider port of the branch, by the `id` of the
/// provider port, and the notes.
///
/// The `external_id` of a provider port names the Fabric port of
/// `Summary::fabric_ports` whose port ends with it after the last `/`, with
/// case ignored, else the Fabric port with that name. A provider port with
/// no `external_id`, an `external_id` of no Fabric port or of 2 or more
/// Fabric ports, and 2 or more provider ports of one Fabric port give a
/// note and no Fabric port. A provider port with the status
/// `decommissioned` is left out.
pub fn provider_ports(
    branch: &Branch,
    summaries: &BTreeMap<String, Summary>,
) -> (BTreeMap<String, TwinPort>, Vec<String>) {
    let mut by_uuid: BTreeMap<String, Vec<TwinPort>> = BTreeMap::new();
    let mut by_name: BTreeMap<&str, Vec<TwinPort>> = BTreeMap::new();
    for (device, s) in summaries {
        for f in &s.fabric_ports {
            let port = (device.clone(), f.port.clone());
            let uuid = f.port.rsplit('/').next().unwrap_or(&f.port);
            by_uuid
                .entry(uuid.to_ascii_lowercase())
                .or_default()
                .push(port.clone());
            by_name.entry(f.name.as_str()).or_default().push(port);
        }
    }
    let mut notes = Vec::new();
    let mut claims: BTreeMap<&TwinPort, Vec<&Device>> = BTreeMap::new();
    for d in &branch.devices {
        if !d.provider_port || d.retired() {
            continue;
        }
        let Some(x) = d
            .external_id
            .as_deref()
            .map(str::trim)
            .filter(|x| !x.is_empty())
        else {
            notes.push(format!(
                "provider port {}: no external_id, no Fabric port",
                d.label()
            ));
            continue;
        };
        let found = by_uuid
            .get(&x.to_ascii_lowercase())
            .or_else(|| by_name.get(x))
            .map(Vec::as_slice)
            .unwrap_or_default();
        match found {
            [one] => claims.entry(one).or_default().push(d),
            [] => notes.push(format!(
                "provider port {}: the external_id {x} names no Fabric port of the twin",
                d.label()
            )),
            many => notes.push(format!(
                "provider port {}: the external_id {x} names {} Fabric ports of the twin, no Fabric port",
                d.label(),
                many.len()
            )),
        }
    }
    let mut out = BTreeMap::new();
    for (port, list) in claims {
        match list.as_slice() {
            [d] => {
                out.insert(d.id.clone(), port.clone());
            }
            many => {
                let labels: Vec<&str> = many.iter().map(|d| d.label()).collect();
                notes.push(format!(
                    "provider ports {}: the external_id of each names {} {}, no Fabric port",
                    labels.join(", "),
                    port.0,
                    port.1
                ));
            }
        }
    }
    (out, notes)
}

/// The port of the twin of an end of a path, with true for a port channel
/// of a member port.
fn resolve(
    end: &trace::End,
    matched: &Matched,
    providers: &BTreeMap<String, TwinPort>,
    summaries: &BTreeMap<String, Summary>,
) -> Option<(TwinPort, bool)> {
    if let Some(p) = providers.get(&end.device) {
        return Some((p.clone(), false));
    }
    let device = &matched.devices.get(&end.device)?.device;
    let Some(s) = summaries.get(device) else {
        return Some(((device.clone(), end.interface.clone()), false));
    };
    let name = s.names.resolve(&end.interface);
    Some(match s.channel.get(&name) {
        Some(channel) => ((device.clone(), channel.clone()), true),
        None => ((device.clone(), name), false),
    })
}

/// The 2 ports in their order.
fn ordered(a: &TwinPort, b: &TwinPort) -> (TwinPort, TwinPort) {
    if a <= b {
        (a.clone(), b.clone())
    } else {
        (b.clone(), a.clone())
    }
}

/// True for the member port channels of 1 vPC of 1 lowered domain on 2
/// switches.
fn vpc_pair(summaries: &BTreeMap<String, Summary>, x: &TwinPort, y: &TwinPort) -> bool {
    let id = |p: &TwinPort| {
        let v = summaries.get(&p.0)?.vpc.as_ref().filter(|v| v.ok)?;
        Some((v.domain, *v.members.get(&p.1)?))
    };
    x.0 != y.0 && id(x).is_some() && id(x) == id(y)
}

fn text(p: &TwinPort) -> String {
    format!("{} {}", p.0, p.1)
}

/// Folds the paths of a branch into links between ports of the twin.
///
/// An end of a path on a provider port of `providers` is its Fabric port.
/// Each other end is the port of the matched device of the twin with the
/// name of `Names::resolve`, or the port channel of that port in
/// `Summary::channel`. A path with an end on a device with no match goes to
/// [`Folded::outside`]. A path with both ends on 1 device gives a note and
/// no link.
///
/// The paths between 2 ports give 1 link: 1 path between 2 ports that are
/// no port channels, or the paths of the member ports of 2 port channels.
/// The paths from the member ports of 1 port channel to the 2 member port
/// channels of 1 vPC give 1 link with 2 far ports. A port channel whose
/// paths end at another set of ports, and a port that is no port channel
/// with 2 or more paths, give a note and no link.
///
/// An operator binding of a Fabric port of a link that names the far port
/// of the link adds its span to the link. A binding that names another
/// port gives a note, and the link is left out.
pub fn fold(
    traced: Vec<TracedCable>,
    matched: &Matched,
    providers: &BTreeMap<String, TwinPort>,
    summaries: &BTreeMap<String, Summary>,
) -> Folded {
    let mut out = Folded::default();
    let mut bundled: BTreeSet<TwinPort> = BTreeSet::new();
    let mut far: BTreeMap<TwinPort, BTreeSet<TwinPort>> = BTreeMap::new();
    let mut paths: BTreeMap<(TwinPort, TwinPort), Vec<TracedCable>> = BTreeMap::new();
    for t in traced {
        let ends = (
            resolve(&t.a, matched, providers, summaries),
            resolve(&t.b, matched, providers, summaries),
        );
        let (Some((a, a_member)), Some((b, b_member))) = ends else {
            out.outside.push(t);
            continue;
        };
        if a.0 == b.0 {
            out.notes.push(format!(
                "cable {}: both ends are on the device {}, no link",
                t.cables.join(", "),
                a.0
            ));
            continue;
        }
        if a_member {
            bundled.insert(a.clone());
        }
        if b_member {
            bundled.insert(b.clone());
        }
        far.entry(a.clone()).or_default().insert(b.clone());
        far.entry(b.clone()).or_default().insert(a.clone());
        paths.entry(ordered(&a, &b)).or_default().push(t);
    }

    let fabric: BTreeSet<&TwinPort> = providers.values().collect();
    // A provider object is one virtual Fabric port, potentially backed by
    // multiple physical cross-connects. Only a single matching customer
    // bundle can consume those cables.
    let fabric_bundle = |port: &TwinPort| {
        fabric.contains(port)
            && summaries
                .get(&port.0)
                .is_some_and(|s| !s.unbundled_fabric.contains(&port.1))
    };
    let mut done: BTreeSet<&TwinPort> = BTreeSet::new();
    for start in far.keys() {
        if done.contains(start) {
            continue;
        }
        // The ports that the paths join with `start`.
        let mut ports: BTreeSet<&TwinPort> = BTreeSet::new();
        let mut queue = vec![start];
        while let Some(p) = queue.pop() {
            if ports.insert(p) {
                queue.extend(&far[p]);
            }
        }
        done.extend(&ports);

        let mut refused: Vec<String> = Vec::new();
        for p in &ports {
            let fars: Vec<&TwinPort> = far[*p].iter().collect();
            if bundled.contains(*p) {
                let ok = match fars.as_slice() {
                    [one] => bundled.contains(*one) || fabric_bundle(one),
                    [x, y] => {
                        bundled.contains(*x) && bundled.contains(*y) && vpc_pair(summaries, x, y)
                    }
                    _ => false,
                };
                if !ok {
                    let list: Vec<String> = fars.iter().map(|q| text(q)).collect();
                    refused.push(format!(
                        "{}: miswired port channel, the cables of its member ports end at {}, no link",
                        text(p),
                        list.join(", ")
                    ));
                }
                continue;
            }
            let count: usize = fars
                .iter()
                .map(|q| paths.get(&ordered(p, q)).map_or(0, Vec::len))
                .sum();
            if count > 1
                && !(fabric_bundle(p) && matches!(fars.as_slice(), [one] if bundled.contains(*one)))
            {
                refused.push(format!(
                    "{}: {count} cables end at the port, no link",
                    text(p)
                ));
            }
        }
        // The near port and the far ports of the link.
        let list: Vec<&TwinPort> = ports.iter().copied().collect();
        let hubs: Vec<&TwinPort> = list
            .iter()
            .copied()
            .filter(|p| far[*p].len() == 2)
            .collect();
        let link: Option<(TwinPort, Vec<TwinPort>)> = match (list.as_slice(), hubs.as_slice()) {
            _ if !refused.is_empty() => None,
            ([x, y], _) => Some(((*x).clone(), vec![(*y).clone()])),
            ([_, _, _], [hub]) => Some(((*hub).clone(), far[*hub].iter().cloned().collect())),
            _ => {
                refused.push(format!(
                    "{}: the cables join {} ports, no link",
                    list.iter().map(|p| text(p)).collect::<Vec<_>>().join(", "),
                    list.len()
                ));
                None
            }
        };
        let mut cables: Vec<TracedCable> = Vec::new();
        for p in &ports {
            for q in &far[*p] {
                cables.extend(paths.remove(&ordered(p, q)).unwrap_or_default());
            }
        }
        out.notes.append(&mut refused);
        let Some((a, b)) = link else {
            continue;
        };
        let mut spans: Vec<SourceSpan> = cables
            .iter()
            .flat_map(|t| t.spans.iter().cloned())
            .collect();
        let mut bound = true;
        if let [other] = b.as_slice() {
            for (near, far_port) in [(&a, other), (other, &a)] {
                if !fabric.contains(near) {
                    continue;
                }
                let bindings = summaries
                    .get(&near.0)
                    .map(|s| s.bindings.as_slice())
                    .unwrap_or_default();
                for binding in bindings.iter().filter(|x| x.port == near.1) {
                    let port = summaries
                        .get(&binding.device)
                        .map_or_else(|| binding.far_port.clone(), |s| s.port(&binding.far_port));
                    if binding.device == far_port.0 && port == far_port.1 {
                        spans.push(binding.span.clone());
                    } else {
                        bound = false;
                        out.notes.push(format!(
                            "{}: the operator binding names {} {} and the cables name {}, no link of the cables",
                            text(near),
                            binding.device,
                            binding.far_port,
                            text(far_port)
                        ));
                    }
                }
            }
        }
        if bound {
            out.links.push(CableLink {
                a,
                b,
                cables,
                spans,
            });
        }
    }
    out.links
        .sort_by(|x, y| x.a.cmp(&y.a).then_with(|| x.b.cmp(&y.b)));
    out
}

/// The links of a branch between the ports of the twin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cables {
    pub links: Vec<CableLink>,
    /// The paths with an end on a device with no device of the twin.
    pub outside: Vec<TracedCable>,
    /// The match of each matched device, by the `id` of the device in the
    /// branch.
    pub devices: BTreeMap<String, Match>,
    /// The notes of the reader, the trace, the match and the fold.
    pub notes: Vec<String>,
}

/// The links of a branch: the paths of [`trace`], with the devices of
/// [`match_devices`] and the Fabric ports of [`provider_ports`], folded by
/// [`fold`].
pub fn cables(
    branch: &Branch,
    twins: &[TwinDevice],
    summaries: &BTreeMap<String, Summary>,
) -> Cables {
    let traced = trace(branch);
    let matched = match_devices(branch, twins);
    let (providers, provider_notes) = provider_ports(branch, summaries);
    let folded = fold(traced.cables, &matched, &providers, summaries);
    let mut notes = branch.notes.clone();
    notes.extend(traced.notes);
    notes.extend(matched.notes);
    notes.extend(provider_notes);
    notes.extend(folded.notes);
    Cables {
        links: folded.links,
        outside: folded.outside,
        devices: matched.devices,
        notes,
    }
}
