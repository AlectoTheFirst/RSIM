//! A sweep borrows a single store base and its runtime evidence. Only the
//! enabled, ordered prefix and its exact labels can supply source images.
use super::*;
use std::borrow::Cow;
use std::cell::{Cell, OnceCell};
use std::sync::Arc;

/// Builds the link failures of one sweep on the same immutable prefix.
/// Each call still validates all layers and evaluates interacting faults.
pub struct ScenarioSweep<'a> {
    base: &'a Base,
    twin: &'a Twin,
    store: &'a Store,
    snapshot: &'a Snapshot,
    prefix: &'a [Layer],
    labels: Option<&'a [String]>,
    cache: Cache,
}

impl<'a> ScenarioSweep<'a> {
    pub fn new(
        base: &'a Base,
        twin: &'a Twin,
        store: &'a Store,
        snapshot: &'a Snapshot,
        prefix: &'a [Layer],
        labels: Option<&'a [String]>,
    ) -> Self {
        Self {
            base,
            twin,
            store,
            snapshot,
            prefix,
            labels,
            cache: Cache::default(),
        }
    }

    /// Number of members that restored an already prepared set of source edits.
    /// The first preparation and builds that bypass the cache do not count.
    pub fn source_reuses(&self) -> usize {
        self.cache.source_reuses.get()
    }

    /// The full layer list also determines the member's identity and
    /// attribution. A different prefix takes the ordinary build path.
    pub fn build(
        &self,
        layers: &[Layer],
        labels: Option<&[String]>,
    ) -> Result<Estate, ScenarioError> {
        let eligible = self.base.read.is_some()
            && self.prefix.iter().any(|l| matches!(l, Layer::Source(_)))
            && layers.strip_prefix(self.prefix).is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix
                        .iter()
                        .all(|l| matches!(l, Layer::State(StateOp::LinkDown { .. })))
            })
            && match (self.labels, labels) {
                (Some(prefix), Some(labels)) => {
                    prefix.len() == self.prefix.len() && labels.starts_with(prefix)
                }
                (None, None) => true,
                _ => false,
            };
        build_on(
            self.base,
            self.twin,
            self.store,
            self.snapshot,
            layers,
            labels,
            eligible.then_some(&self.cache),
        )
    }
}

/// One cache per sweep. The source-only build for bundle changes and the
/// filter checks run independently of the failed ports of each member.
#[derive(Default)]
pub(super) struct Cache {
    source: OnceCell<Result<Saved, Refused>>,
    source_reuses: Cell<usize>,
    pub edited: OnceCell<(Arc<BaseParts>, TwinBuilder)>,
    pub checks: OnceCell<Checks>,
}

/// Session checks precede any state layers. Retain their edits and causes,
/// never a member's subsequent adjacency or port changes.
#[derive(Clone, Default)]
pub(super) struct Checks {
    pub filters: Vec<crate::session_check::FilterCheck>,
    pub cleared: Vec<rsim_routing::bgp::Session>,
    pub checked: Option<(SourceSpan, Vec<crate::session_check::OspfPort>)>,
    pub ospf: Vec<OspfEdit>,
    pub ospf_gaps: Vec<OspfGap>,
    pub notes: Vec<(String, String)>,
}

/// The snapshot inputs stay on the base. Keep only the edited bytes,
/// added devices and vendor parses of those source images.
struct Saved {
    state: Sources,
    edits: BTreeMap<String, (Vec<u8>, String)>,
    added: Vec<Input>,
}

pub(super) type Candidates = BTreeMap<usize, Arc<Parsed>>;

#[derive(Clone)]
pub(super) struct Sources {
    pub topo: Topology,
    pub patches: Arc<Patches>,
    pub stacks: Arc<BTreeMap<String, Stack>>,
    pub previews: BTreeMap<usize, Preview>,
    pub filters: BTreeMap<String, Changed>,
    pub positions: Arc<BTreeMap<String, Vec<usize>>>,
    pub routing_sources: BTreeSet<String>,
    pub tunnel_changed: BTreeSet<String>,
    pub fhrp_changed: BTreeSet<(String, crate::links::GatewayKey)>,
    pub stp: StpScope,
    pub opaque_topology: BTreeSet<usize>,
    pub bundles_changed: bool,
    pub added_devices: BTreeSet<String>,
    pub parsed: Option<Arc<Candidates>>,
}

impl Saved {
    fn new(mut state: Sources, inputs: &mut [Cow<'_, Input>], original: usize) -> Self {
        let mut edits = BTreeMap::new();
        let mut parsed = Candidates::new();
        let mut tables = CoverageTables::default();
        for device in state.patches.keys() {
            for &index in &state.positions[device] {
                if index < original
                    && !edits.contains_key(device)
                    && let Some((bytes, file)) = config_of(inputs[index].to_mut(), device)
                {
                    edits.insert(device.clone(), (bytes.clone(), file.clone()));
                }
                // Aliases can have distinct collected rows even when the
                // same patch writes their canonical configuration.
                if let Some(Ok(p)) = Parsed::of(&inputs[index], &state.patches, &mut tables) {
                    parsed.insert(index, Arc::new(p));
                }
            }
        }
        state.parsed = Some(Arc::new(parsed));
        Self {
            state,
            edits,
            added: inputs[original..]
                .iter()
                .map(|i| i.as_ref().clone())
                .collect(),
        }
    }

    fn restore(&self, inputs: &mut Vec<Cow<'_, Input>>) {
        for (device, (bytes, file)) in &self.edits {
            for &index in &self.state.positions[device] {
                if let Some((config, name)) = config_of(inputs[index].to_mut(), device) {
                    config.clone_from(bytes);
                    name.clone_from(file);
                }
            }
        }
        inputs.extend(self.added.iter().cloned().map(Cow::Owned));
    }
}

pub(super) fn sources(
    inputs: &mut Vec<Cow<'_, Input>>,
    base: &BaseParts,
    hashes: &SectionHashes,
    layers: &[Layer],
    labels: &[String],
    at: &Cell<Option<usize>>,
    cache: Option<&Cache>,
) -> Result<Sources, String> {
    let Some(cache) = cache else {
        return prepare(inputs, base, hashes, layers, labels, at);
    };
    let ready = cache.source.get().is_some();
    let saved = cache
        .source
        .get_or_init(|| {
            let original = inputs.len();
            prepare(inputs, base, hashes, layers, labels, at)
                .map(|s| Saved::new(s, inputs, original))
                .map_err(|text| Refused {
                    layer: at.get(),
                    text,
                })
        })
        .as_ref()
        .map_err(|error| {
            at.set(error.layer);
            error.text.clone()
        })?;
    if ready {
        saved.restore(inputs);
        cache
            .source_reuses
            .set(cache.source_reuses.get().saturating_add(1));
    }
    at.set(None);
    Ok(saved.state.clone())
}

fn prepare(
    inputs: &mut Vec<Cow<'_, Input>>,
    base: &BaseParts,
    hashes: &SectionHashes,
    layers: &[Layer],
    labels: &[String],
    at: &Cell<Option<usize>>,
) -> Result<Sources, String> {
    let mut topo = Topology {
        vendors: base.vendors.clone(),
        links: base.links.clone(),
    };
    for (near, far) in &base.member_links {
        topo.links.insert(near.clone(), vec![far.clone()]);
    }
    let mut patches = Patches::new();
    let mut stacks: BTreeMap<String, Stack> = BTreeMap::new();
    let mut previews: BTreeMap<usize, Preview> = BTreeMap::new();
    // The devices with a layer that changes a filter.
    let mut filters: BTreeMap<String, Changed> = BTreeMap::new();
    let mut routing_sources = BTreeSet::new();
    let mut tunnel_changed: BTreeSet<String> = BTreeSet::new();
    let mut fhrp_changed = BTreeSet::new();
    let mut stp = StpScope::default();
    let mut opaque_topology = BTreeSet::new();
    // Each source lookup and final replacement uses the same input
    // positions. Preserve first-reader and all-writers semantics for aliases.
    let mut positions: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    if layers.iter().any(|l| matches!(l, Layer::Source(_))) {
        for (index, input) in inputs.iter().enumerate() {
            if let Some(device) = input.device() {
                positions.entry(device.to_owned()).or_default().push(index);
            }
        }
    }
    let mut added_devices: BTreeSet<String> = BTreeSet::new();
    for (n, l) in layers.iter().enumerate() {
        at.set(Some(n));
        let Layer::Source(patch) = l else {
            continue;
        };
        let (device, section) = patch.target();
        if let SourcePatch::AddDevice { vendor, .. } = patch {
            if topo.vendors.contains_key(device) {
                return Err(format!("{l}: the twin has a device {device}"));
            }
            let input = new_input(device, vendor, l.file(&labels[n])).ok_or_else(|| {
                format!("{l}: the vendor {vendor} is not vyos, nxos, iosxr or iosxe")
            })?;
            positions
                .entry(device.to_owned())
                .or_default()
                .push(inputs.len());
            inputs.push(Cow::Owned(input));
            topo.vendors.insert(device.to_string(), vendor.clone());
            added_devices.insert(device.to_string());
        }
        device_exists(&topo, l, device)?;
        if section != CONFIG {
            return Err(format!(
                "{l}: a source layer changes only the section {CONFIG}"
            ));
        }
        let stack = match stacks.get_mut(device) {
            Some(s) => s,
            None => {
                let s = positions
                    .get(device)
                    .and_then(|v| v.first())
                    .and_then(|i| Stack::of(&inputs[*i], device))
                    .ok_or_else(|| format!("{l}: no config of {device}"))?;
                stacks.entry(device.to_string()).or_insert(s)
            }
        };
        let now = &stack.current;
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let candidate = match patch {
            SourcePatch::ReplaceSection {
                base_blob_hash,
                text,
                ..
            } => {
                match hashes.get(&(device.to_string(), section.to_string())) {
                    Some(h) if h == base_blob_hash => {}
                    Some(_) => {
                        return Err(format!(
                            "{l}: the base hash of the layer is not the hash of the section"
                        ));
                    }
                    None => return Err(format!("{l}: no hash of the section")),
                }
                if stack.replaced {
                    return Err(format!("{l}: 2 layers replace the section"));
                }
                if !stack.layers.is_empty() {
                    return Err(format!(
                        "{l}: a source layer of {device} is before the layer"
                    ));
                }
                stack.replaced = true;
                text.as_bytes().to_vec()
            }
            SourcePatch::AddDevice { text, .. } => text.as_bytes().to_vec(),
            SourcePatch::MergeSnippet { text: snippet, .. } => match stack.rules {
                Some((read, rules)) => {
                    patch::merge_text(&text(now), snippet, read, rules).map(String::into_bytes)
                }
                None => patch::merge_json(now, snippet),
            }
            .map_err(|e| format!("{l}: {e}"))?,
            SourcePatch::PatchStanza { path, op, .. } => match stack.rules {
                Some((read, rules)) => {
                    patch::patch_text(&text(now), path, op, read, rules).map(String::into_bytes)
                }
                None => patch::patch_json(now, path, op),
            }
            .map_err(|e| format!("{l}: {e}"))?,
        };
        let candidate =
            rsim_store::canonical(stack.format, &candidate).map_err(|e| format!("{l}: {e}"))?;
        if matches!(
            patch,
            SourcePatch::ReplaceSection { .. } | SourcePatch::AddDevice { .. }
        ) && let Some((read, rules)) = stack.rules
        {
            rules
                .check_order(&read(now), &read(&candidate))
                .map_err(|e| format!("{l}: {e}"))?;
        }
        let parsed = stack.read(&candidate).map_err(|e| format!("{l}: {e}"))?;
        stack.documents.push(Ok(parsed));
        stack.current = candidate;
        stack.layers.push((n, l.file(&labels[n])));
    }
    at.set(None);
    let mut bundles_changed = false;
    for (device, stack) in &stacks {
        let roots: Vec<&Stanza> = stack
            .documents
            .iter()
            .map(|doc| doc.as_ref().map(|doc| &doc.root))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("the config of {device}: {e}"))?;
        let files: Vec<String> = stack.layers.iter().map(|(_, f)| f.clone()).collect();
        let last = files.last().expect("a stack has a layer").clone();
        let final_root = roots[roots.len() - 1];
        let effective = preview::diff(roots[0], final_root);
        // A state layer acts on the final source image. Compare the endpoints
        // of the stack so an edit followed by its inverse does no extra work.
        bundles_changed |= effective.leaves.iter().any(|path| {
            path.iter().any(|line| {
                matches!(
                    line.split_whitespace().next(),
                    Some("channel-group" | "bundle" | "lacp" | "port-channel")
                )
            })
        });
        let affects_routes = added_devices.contains(device)
            || effective.leaves.iter().any(|path| {
                let domains = preview::domains(stack.impact, path);
                domains
                    .iter()
                    .any(|d| !matches!(d, ImpactDomain::ForwardingOnly | ImpactDomain::Filter))
                    && !preview::independent_acl(roots[0], final_root, path)
            });
        if affects_routes {
            routing_sources.insert(device.clone());
        }
        let filter_edit = effective
            .leaves
            .iter()
            .any(|path| preview::domains(stack.impact, path).contains(&ImpactDomain::Filter));
        if let Some(tunnel) = stack.tunnel
            && effective
                .leaves
                .iter()
                .any(|p| tunnel(roots[0], final_root, p))
        {
            tunnel_changed.insert(device.clone());
        }
        for (i, (n, _)) in stack.layers.iter().enumerate() {
            let d = preview::diff(roots[i], roots[i + 1]);
            let masked = |paths: &[Vec<String>]| -> Vec<Vec<String>> {
                paths.iter().map(|p| stack.mask.path(p)).collect()
            };
            let domains: BTreeSet<ImpactDomain> = d
                .leaves
                .iter()
                .flat_map(|p| preview::domains(stack.impact, p))
                .collect();
            // The fallback invalidates caches in every domain. It provides
            // no evidence that a bridge port, cost or VLAN actually changed.
            // Keep unknown descendants of a topology stanza conservative.
            if affects_routes && domains.contains(&ImpactDomain::L2Topology) {
                for path in &d.leaves {
                    let topology = |path: &[String]| {
                        let d = preview::domains(stack.impact, path);
                        d.len() != ImpactDomain::ALL.len() && d.contains(&ImpactDomain::L2Topology)
                    };
                    // Creating an administratively disabled VyOS interface
                    // cannot change the active bridge graph.
                    if let [interfaces, ethernet, name, ..] = path.as_slice()
                        && interfaces == "interfaces"
                        && ethernet == "ethernet"
                        && roots[i].at(&["interfaces", "ethernet", name]).is_none()
                        && roots[i + 1]
                            .at(&["interfaces", "ethernet", name, "disable"])
                            .is_some()
                    {
                        continue;
                    }
                    if topology(path) {
                        stp.source(device, *n);
                    } else if preview::domains(stack.impact, path).len() == ImpactDomain::ALL.len()
                        && (1..path.len()).any(|end| topology(&path[..end]))
                    {
                        stp.source(device, *n);
                        opaque_topology.insert(*n);
                    }
                }
            }
            if stack.rules.is_some() {
                for p in &d.leaves {
                    fhrp_changed.extend(
                        crate::scenario::fhrp::changed_keys(roots[i], roots[i + 1], p)
                            .into_iter()
                            .map(|k| (device.clone(), k)),
                    );
                }
            }
            if filter_edit && domains.contains(&ImpactDomain::Filter) {
                let has =
                    |paths: &[&str], root: &Stanza| paths.iter().any(|p| preview::has(root, p));
                let rules = stack.filters;
                let own = d
                    .leaves
                    .iter()
                    .any(|leaf| rules.own_packets.iter().any(|p| preview::under(p, leaf)))
                    && (rules.own_packets_with.is_empty()
                        || has(rules.own_packets_with, roots[i])
                        || has(rules.own_packets_with, roots[i + 1]));
                let c = filters.entry(device.clone()).or_default();
                c.spans.push(layers[*n].span(&labels[*n]));
                c.own |= own;
            }
            previews.insert(
                *n,
                Preview {
                    layer: n + 1,
                    device: device.clone(),
                    stanzas_added: masked(&d.added),
                    stanzas_modified: masked(&d.modified),
                    stanzas_removed: masked(&d.removed),
                    unhandled_lines: Vec::new(),
                    impact_domains: domains,
                },
            );
        }
        if effective == preview::Diff::default() && !added_devices.contains(device) {
            // Keep each preview but restore snapshot spans and observations.
            tunnel_changed.remove(device);
            fhrp_changed.retain(|(d, _)| d != device);
            continue;
        }
        patches.insert(
            device.clone(),
            crate::source::stacked_map(&stack.file, files, &roots),
        );
        for &index in &positions[device] {
            if let Some((config, file)) = config_of(inputs[index].to_mut(), device) {
                config.clone_from(&stack.current);
                *file = last.clone();
            }
        }
    }
    if filters.is_empty() {
        // Session checks are the last consumers of parsed source images.
        stacks.clear();
    }
    Ok(Sources {
        topo,
        patches: Arc::new(patches),
        stacks: Arc::new(stacks),
        previews,
        filters,
        positions: Arc::new(positions),
        routing_sources,
        tunnel_changed,
        fhrp_changed,
        stp,
        opaque_topology,
        bundles_changed,
        added_devices,
        parsed: None,
    })
}
