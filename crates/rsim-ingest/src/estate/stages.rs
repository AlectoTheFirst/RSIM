//! Snapshot, vendor, topology, protocol and lowering boundaries of one
//! assembly. Each retained output names the evidence used to validate it.
use super::*;

/// The inputs of the devices of a snapshot, the notes of the skipped
/// devices and the BGP session sections of each device.
pub(super) struct Read {
    pub(super) inputs: Vec<Input>,
    pub(super) skipped: Vec<String>,
    pub(super) sessions: BTreeMap<String, SessionSections>,
}

pub(super) fn read(
    store: &Store,
    snap: &Snapshot,
) -> Result<(Read, BTreeMap<String, DeviceFacts>), StoreError> {
    #[cfg(feature = "routing-metrics")]
    let _ingest = crate::routing_metrics::phase("snapshot_read");
    let facts = facts::of_snapshot(store, snap)?;
    let (mut inputs, skipped) = inputs_with_facts(store, snap, &facts)?;
    let mut ospf = crate::ospf::of_snapshot(store, snap)?;
    for i in &mut inputs {
        rsim_core::work::tick();
        match i {
            Input::Vyos {
                name, collected, ..
            }
            | Input::Nxos {
                name, collected, ..
            }
            | Input::Iosxr {
                name, collected, ..
            }
            | Input::Iosxe {
                name, collected, ..
            } => collected.ospf = ospf.remove(name.as_str()),
            _ => {}
        }
    }
    let sessions = session_inputs(store, snap)?;
    Ok((
        Read {
            inputs,
            skipped,
            sessions,
        },
        facts,
    ))
}

/// Parse only unchanged device sections against retained vendor results.
/// The key includes the section payloads, scope and collected observations.
/// A sweep can supply parsed edits at their pinned input positions.
/// A candidate parse never authorises reuse of snapshot lowerings.
pub(super) struct Parser<'a> {
    keep: bool,
    held: Option<&'a HeldParsed>,
    candidates: Option<&'a sweep::Candidates>,
    pub(super) rules: CoverageTables,
    retained: HeldParsed,
    reused: BTreeSet<String>,
}

impl<'a> Parser<'a> {
    pub(super) fn new(
        keep: bool,
        held: Option<&'a HeldParsed>,
        candidates: Option<&'a sweep::Candidates>,
    ) -> Self {
        Self {
            keep,
            held,
            candidates,
            rules: Default::default(),
            retained: Default::default(),
            reused: Default::default(),
        }
    }

    pub(super) fn parse(
        &mut self,
        index: usize,
        input: &Input,
        patches: &Patches,
        own: Option<&str>,
    ) -> Option<Result<std::sync::Arc<Parsed>, String>> {
        if own.is_none()
            && let Some(p) = self.candidates.and_then(|m| m.get(&index))
        {
            return Some(Ok(p.clone()));
        }
        let keep = self.keep;
        let held_inputs = self.held;
        let rules = &mut self.rules;
        let retained = &mut self.retained;
        let reused = &mut self.reused;
        let key = own
            .as_ref()
            .filter(|_| keep || held_inputs.is_some())
            .map(|_| input_key(input));
        let held = match (held_inputs, own, key) {
            (Some(h), Some(d), Some(k)) => h.get(d).filter(|(at, _)| *at == k),
            _ => None,
        };
        let parsed = match held {
            Some((_, p)) => {
                reused.extend(own.map(str::to_string));
                Some(Ok(p.clone()))
            }
            None => Parsed::of(input, patches, rules).map(|r| r.map(std::sync::Arc::new)),
        };
        if let (true, Some(d), Some(k), Some(Ok(p))) = (keep, own, key, &parsed) {
            retained.insert(d.to_string(), (k, p.clone()));
        }

        parsed
    }
    pub(super) fn reused(&self, name: &str) -> bool {
        self.reused.contains(name)
    }

    pub(super) fn finish(self) -> (HeldParsed, BTreeSet<String>) {
        (self.retained, self.reused)
    }
}

pub(super) type BgpSources = BTreeMap<
    String,
    (
        rsim_routing::Platform,
        crate::bgp_config::DeviceBgp,
        Vec<crate::bgp_build::CollectedBgp>,
    ),
>;
type BgpDevices = BTreeMap<String, crate::bgp_build::DeviceInput>;

/// Capture coverage and router IDs from the very same section as the
/// routes. Empty, stale and absent session evidence remain distinct.
pub(super) fn protocol_inputs(
    bgp_in: BgpSources,
    sessions: &BTreeMap<String, SessionSections>,
    vendors: &BTreeMap<String, String>,
) -> (BgpDevices, BTreeMap<String, crate::bgp_routes::Coverage>) {
    let mut observations = BTreeMap::new();
    let mut bgp_devices: BTreeMap<String, crate::bgp_build::DeviceInput> = BTreeMap::new();
    for (device, (platform, bgp, collected)) in bgp_in {
        rsim_core::work::tick();
        let vendor = vendors.get(&device).map_or("", String::as_str);
        let none = SessionSections::new();
        let device_sections = sessions.get(&device).unwrap_or(&none);
        let answer = device_sections
            .get(crate::bgp_routes::ROUTES)
            .map_or(bgp::Answer::NotCollected, bgp::Collected::answer);
        let tables = crate::bgp_routes::read(vendor, answer);
        let coverage = crate::bgp_routes::Coverage::new(device_sections, &tables);
        let observation = crate::bgp_build::ObservationTime {
            snapshot: coverage.cycle,
            collected_at: coverage.collected_at,
        };
        observations.insert(device.clone(), coverage);
        let router_ids = crate::bgp_neighbors::router_ids(vendor, device_sections);
        bgp_devices.insert(
            device,
            crate::bgp_build::DeviceInput {
                platform,
                bgp,
                igp: BTreeMap::new(),
                collected,
                evpn_next_hop: None,
                evpn_hosts: Vec::new(),
                tables,
                observation,
                router_ids,
            },
        );
    }

    (bgp_devices, observations)
}

pub(super) struct Topology<'a> {
    pub summaries: &'a BTreeMap<String, Summary>,
    pub next_hops: &'a BTreeSet<IpAddr>,
    pub device_macs: &'a BTreeSet<rsim_core::Mac>,
    pub macs_unknown: &'a [crate::links::UnknownMac],
}

impl Topology<'_> {
    /// A reused join already contains endpoint placement. Eligibility also
    /// depends on gateway election, checked by the caller before reuse.
    pub(super) fn resolve(
        self,
        held: Option<&HeldJoin>,
    ) -> (crate::links::Joined, Option<crate::links::Placement>) {
        if let Some(h) = held.filter(|h| {
            &h.next_hops == self.next_hops
                && &h.device_macs == self.device_macs
                && h.macs_unknown == self.macs_unknown
                && &h.summaries == self.summaries
        }) {
            return (h.result.clone(), None);
        }
        let (joined, placement) = crate::links::join_ports(self.summaries);
        (joined, Some(placement))
    }
}

/// All mutable routing state moves into the solver. After convergence the
/// guards and lowerings see the databases of the final transition together.
pub(super) struct ProtocolState {
    pub routers: BTreeMap<String, Router>,
    pub switches: BTreeMap<String, (nxos::Config, Collected, String)>,
    pub ios_ospf: BTreeMap<String, crate::ospf::DeviceOspf>,
    pub ospf_in: BTreeMap<String, rsim_routing::ospf::build::RouterInput>,
    pub ospf_notes: Vec<(String, rsim_routing::ospf::Note)>,
}

pub(super) struct RoundInputs<'a> {
    pub peers: &'a BTreeMap<String, Vec<BgpPeerFact>>,
    pub bgp_vrfs: &'a BTreeMap<String, BTreeSet<String>>,
    pub ios_names: &'a [(String, rsim_routing::Platform)],
    pub xr: &'a BTreeMap<String, (iosxr::Config, String, Sections)>,
    pub xe: &'a BTreeMap<String, (iosxe::Config, String)>,
    pub vendor_states: &'a States,
    pub patches: &'a Patches,
    pub plan: &'a Plan,
}

pub(super) struct Converged {
    pub state: ProtocolState,
    pub bgp_build: Option<crate::bgp_build::BgpBuild>,
    pub round_note: Option<String>,
}

impl ProtocolState {
    pub(super) fn converge(
        self,
        calls: &mut BgpCalls<'_>,
        ospf_calls: &mut OspfCalls,
        mut bgp_devices: BgpDevices,
        inputs: RoundInputs<'_>,
    ) -> Converged {
        let ProtocolState {
            mut routers,
            mut switches,
            mut ios_ospf,
            mut ospf_in,
            mut ospf_notes,
        } = self;
        let RoundInputs {
            peers,
            bgp_vrfs,
            ios_names,
            xr,
            xe,
            vendor_states,
            patches,
            plan,
        } = inputs;
        let mut round_note = None;
        let mut resolving = crate::bgp_build::Rounds::new();
        let mut first = match calls.calculate(&bgp_devices, peers, &resolving, None) {
            std::ops::ControlFlow::Continue(full) => full,
            std::ops::ControlFlow::Break(next) => {
                resolving = next;
                calls.build(&bgp_devices, peers, &resolving, None)
            }
        };
        // The first round with an unknown route or unresolved session runs
        // again with the routes of the calculation before that resolve a next
        // hop, until these routes do not change.
        for _ in calls.call..crate::bgp_build::FIRST_ROUND_CALCULATIONS {
            let next = crate::bgp_build::resolving(&first.installed);
            let unresolved_sessions = first
                .changed
                .iter()
                .any(|c| c.state == crate::control::SessionState::Unknown);
            if next == resolving
                || (!unresolved_sessions && first.installed.values().all(|i| i.unknown.is_empty()))
            {
                break;
            }
            drop(first);
            first = calls.build(&bgp_devices, peers, &next, None);
            resolving = next;
        }
        let mut bgp_build = Some(first);
        // The rounds of the routing calculation: OSPF with the BGP routes that
        // the round before installs, the IGP views of the devices with BGP, and
        // BGP over them, until a round installs the BGP routes of the round
        // before. A cycle marks the oscillating prefixes and their dependents
        // unknown. A stop at the round limit marks each prefix of each routing
        // component with a changed prefix unknown.
        if let Some(first) = bgp_build.take() {
            let mut last = first;
            let start = RoutingRound::take(&mut last);
            let mut changed: BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>> =
                BTreeMap::new();
            let mut earlier_imports = ImportHistory::default();
            let rounds = rsim_routing::rounds::run_recorded(start, |round| {
                let state = &round.installed;
                let mut ospf_changed = false;
                for (d, input) in ospf_in.iter_mut() {
                    rsim_core::work::tick();
                    let bgp = bgp_routes(state, d, bgp_vrfs.get(d), round.imports.get(d));
                    if input.bgp != bgp {
                        input.bgp = bgp;
                        ospf_changed = true;
                    }
                }
                // Only BGP redistribution changes between these calls. The
                // previous placement, contradictions and notes are still live.
                if ospf_changed {
                    ospf_notes = ospf_calls
                        .run(
                            &ospf_in,
                            &mut routers,
                            &mut switches,
                            &mut ios_ospf,
                            ios_names,
                        )
                        .0;
                } else {
                    ospf_calls.repeat();
                }
                bgp_igp(
                    &mut bgp_devices,
                    &routers,
                    &switches,
                    xr,
                    xe,
                    vendor_states,
                    &ios_ospf,
                    &ospf_in,
                    patches,
                    plan,
                );
                last = calls.build(&bgp_devices, peers, state, Some(&last));
                let next = RoutingRound::take(&mut last);
                add_changed(&mut changed, state, &next.installed);
                earlier_imports.record(round, &next);
                next
            });
            let note = match rounds {
                rsim_routing::rounds::Rounds::Converged { rounds, state } => {
                    last.installed = state.installed;
                    format!("routing rounds: {} rounds", rounds + 1)
                }
                rsim_routing::rounds::Rounds::Cycle { first, states } => {
                    let why = format!(
                        "routing rounds: a cycle of {} rounds from round {}",
                        states.len(),
                        first + 1
                    );
                    let installed: Vec<_> = states.iter().map(|s| &s.installed).collect();
                    let oscillating = oscillating_prefixes(&installed);
                    let settled = settled_with_unknown(installed[0], &oscillating);
                    let imports = combined_imports(states.iter().map(|state| &state.imports));
                    for (d, input) in ospf_in.iter_mut() {
                        rsim_core::work::tick();
                        input.bgp = bgp_routes(&settled, d, bgp_vrfs.get(d), imports.get(d));
                    }
                    ospf_notes = ospf_calls
                        .run(
                            &ospf_in,
                            &mut routers,
                            &mut switches,
                            &mut ios_ospf,
                            ios_names,
                        )
                        .0;
                    bgp_igp(
                        &mut bgp_devices,
                        &routers,
                        &switches,
                        xr,
                        xe,
                        vendor_states,
                        &ios_ospf,
                        &ospf_in,
                        patches,
                        plan,
                    );
                    last = calls.build(&bgp_devices, peers, &settled, None);
                    retain_imports(&mut last, imports);
                    mark_oscillating(
                        &mut last,
                        &bgp_devices,
                        peers,
                        &ospf_in,
                        &oscillating,
                        &why,
                        rsim_routing::bgp::ConvergenceKind::NoConvergence,
                    );
                    why
                }
                rsim_routing::rounds::Rounds::NotSettled {
                    rounds,
                    last: last_state,
                    prev,
                } => {
                    let why = format!("routing rounds: did not settle in {rounds} rounds");
                    add_changed(&mut changed, &prev.installed, &last_state.installed);
                    let mut adj = bgp_adjacency(&bgp_devices, peers);
                    connect_igp(&mut adj, &bgp_devices, &ospf_in);
                    let oscillating = unsettled_components(
                        &changed,
                        &[&prev.installed, &last_state.installed],
                        &adj,
                    );
                    let settled = settled_with_unknown(&prev.installed, &oscillating);
                    let imports = earlier_imports.at_limit(&last_state);
                    for (d, input) in ospf_in.iter_mut() {
                        rsim_core::work::tick();
                        input.bgp = bgp_routes(&settled, d, bgp_vrfs.get(d), imports.get(d));
                    }
                    ospf_notes = ospf_calls
                        .run(
                            &ospf_in,
                            &mut routers,
                            &mut switches,
                            &mut ios_ospf,
                            ios_names,
                        )
                        .0;
                    bgp_igp(
                        &mut bgp_devices,
                        &routers,
                        &switches,
                        xr,
                        xe,
                        vendor_states,
                        &ios_ospf,
                        &ospf_in,
                        patches,
                        plan,
                    );
                    last = calls.build(&bgp_devices, peers, &settled, None);
                    retain_imports(&mut last, imports);
                    mark_oscillating(
                        &mut last,
                        &bgp_devices,
                        peers,
                        &ospf_in,
                        &oscillating,
                        &why,
                        rsim_routing::bgp::ConvergenceKind::Unknown,
                    );
                    why
                }
            };
            round_note = Some(note);
            last.reads = std::mem::take(&mut calls.reads);
            bgp_build = Some(last);
        }

        Converged {
            state: ProtocolState {
                routers,
                switches,
                ios_ospf,
                ospf_in,
                ospf_notes,
            },
            bgp_build,
            round_note,
        }
    }
}

/// Lower external networks using the selected links, layer state and HA
/// profiles of this pass. No output is shared across snapshot identities.
pub(super) struct ExternalNetworks<'a> {
    pub fabric_accounts: &'a [(String, equinix::Account)],
    pub ents: &'a mut [velocloud::Enterprise],
    pub ha_settings: &'a BTreeMap<String, HaSetting>,
    pub scenario_down: &'a BTreeMap<String, BTreeSet<String>>,
    pub off: &'a BTreeSet<String>,
    pub twin_addresses: &'a BTreeSet<IpAddr>,
}

impl ExternalNetworks<'_> {
    pub(super) fn lower(self, e: &mut Estate, joined: &mut crate::links::Joined, plan: &Plan) {
        let Self {
            fabric_accounts,
            ents,
            ha_settings,
            scenario_down,
            off,
            twin_addresses,
        } = self;
        // The Equinix accounts: the gate and the circuits of each Fabric port,
        // with the peer of each bound Fabric port.
        let eq_profile = equinix::profile();
        for (device, account) in fabric_accounts {
            rsim_core::work::tick();
            let ext = joined.devices.remove(device).unwrap_or_default();
            let peers: BTreeMap<String, rsim_core::FunctionId> = ext
                .peers
                .iter()
                .filter_map(|(port, list)| Some((port.clone(), list.first()?.target.clone())))
                .collect();
            let low = equinix::lower_with(
                account,
                &eq_profile,
                &peers,
                match plan {
                    Plan::Scenario(sc) => Some(equinix::Scenario {
                        down: scenario_down,
                        off,
                        spans: &sc.spans,
                    }),
                    _ => None,
                },
            );
            e.fabric.insert(device.clone(), low.circuits);
            e.notes.entry(device.clone()).or_default().extend(low.notes);
            for f in low.functions {
                e.builder.add_arc(plan.function(f));
            }
        }

        // The VeloCloud edges, with their links, and the transport networks.
        let vc_profile = velocloud::profile();
        for ent in ents {
            rsim_core::work::tick();
            for edge in &ent.edges {
                rsim_core::work::tick();
                if !edge.arp.damaged.is_empty() {
                    e.validation.insert(Validation {
                        device: edge.device.clone(),
                        section: "edge_arp",
                        object: edge.logical_id.clone(),
                        problem: EvidenceProblem::Unavailable,
                        spans: edge.arp.damaged.clone(),
                    });
                }
                let problem = match edge.modules {
                    velocloud::reader::Modules::Read { stale: false } => continue,
                    velocloud::reader::Modules::Read { stale: true } => EvidenceProblem::Stale,
                    _ => EvidenceProblem::Unavailable,
                };
                e.validation.insert(Validation {
                    device: edge.device.clone(),
                    section: "edge_modules",
                    object: edge.logical_id.clone(),
                    problem,
                    spans: edge.module_span.iter().cloned().collect(),
                });
            }
            if let Plan::Scenario(sc) = plan {
                velocloud::apply_down(ent, scenario_down, off, &sc.spans);
            }
            let low = velocloud::lower(
                ent,
                &vc_profile,
                ha_settings
                    .get(&ent.store_device)
                    .copied()
                    .unwrap_or_default()
                    .into(),
                &joined.devices,
                twin_addresses,
                true,
            );
            for (d, notes) in low.notes {
                e.notes.entry(d).or_default().extend(notes);
            }
            e.unguarded.extend(low.unguarded);
            for f in low.functions {
                e.builder.add_arc(f);
            }
            for x in low.endpoints {
                e.builder.endpoint(x);
            }
            for a in low.attachments {
                e.builder.attachment(a);
            }
            for x in low.edges {
                e.builder.edge_interface(x);
            }
        }
    }
}
