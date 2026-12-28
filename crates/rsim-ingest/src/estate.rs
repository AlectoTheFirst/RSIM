//! The twin of a snapshot: the VyOS, IOS-XR and IOS-XE routers, the UniFi
//! sites, the NX-OS switches and the IOS-XE switches, with the links between
//! them, and the VeloCloud edges with their transport networks.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{Prefix, PrefixTable, SourceSpan, share_span_files};
use rsim_engine::{Functions, Twin, TwinBuilder};
use rsim_store::{Format, HaSetting, Hash, SectionStatus, Snapshot, Store, StoreError};
use serde_json::Value;

use crate::bgp::{self, SessionSections};
use crate::bgp_peers::{BgpConfig, InterfaceAddresses, address_of};
use crate::collected::{self, Collected, Typed};
use crate::coverage::{Coverage, Table, classify};
use crate::facts::{self, DeviceFacts};
use crate::links::{BgpPeerFact, PortAddress, Summary};
use crate::ospf::inputs as ospf_inputs;
use crate::route_tables::RouteTables;
use crate::scenario::patch;
use crate::scenario::preview::{self, ImpactDomain, ImpactTable, Preview, UnhandledLine};
use crate::scenario::{
    Adjacency, BaseVrf, DeviceScenario, Layer, LinkAttribute, Macro, Membership, OSPF_COST_MAX,
    Pass, SemanticPatch, SourcePatch, StateOp, StpScope, SwitchPort, is_down,
};
use crate::session_check::{Changed, FilterRules};
use crate::source::SourceFile;
use crate::stanza::{Document, Stanza, read_json};
use crate::{equinix, iosxe, iosxr, nxos, pve, unifi, velocloud, vyos};

/// The addresses observed for declared MACs in the base pass, by twin device.
type SeenAddresses = BTreeMap<String, pve::lower::NodeSeen>;

/// The twin builder of a snapshot, with the coverage, the unread handled
/// stanzas, the lowering notes, the BGP peers and the facts of each device.
pub struct Estate {
    pub builder: TwinBuilder,
    pub coverage: BTreeMap<String, Coverage>,
    pub unread: BTreeMap<String, Vec<String>>,
    /// Collected sections the parser could read only partly or not at all.
    /// Only known section names, never a collector or parser message.
    pub unread_sections: BTreeMap<String, BTreeSet<String>>,
    pub notes: BTreeMap<String, Vec<String>>,
    /// The BGP peer facts of each device with a BGP neighbour, a listen
    /// range or an observed peer.
    pub bgp: BTreeMap<String, Vec<BgpPeerFact>>,
    /// The peer table commands and their section provenance by device,
    /// including empty tables, failed commands and stale sections.
    pub bgp_coverage: BTreeMap<String, crate::bgp_routes::Coverage>,
    /// The facts of each device of the snapshot, by twin device; empty for
    /// a twin of inputs with no snapshot.
    pub facts: BTreeMap<String, DeviceFacts>,
    /// The LLDP and CDP records that name a neighbour with no device in the
    /// twin.
    pub seen: Vec<crate::links::SeenNeighbour>,
    /// The rows of the cable guard of the link join.
    pub cable_guard: Vec<crate::links::CableGuardRow>,
    /// The circuits of each Equinix account, lowered or not.
    pub fabric: BTreeMap<String, Vec<equinix::CircuitRow>>,
    /// One row for each NIC of each guest of each Proxmox VE cluster.
    pub guests: Vec<pve::lower::GuestRow>,
    /// The MTU of the interfaces of the IOS-XR, IOS-XE, UniFi and VeloCloud
    /// devices, and of the 2 ends of each link with a link-override layer.
    pub mtu: crate::mtu::Mtus,
    /// The RIB guard rows of each device with collected route rows, by
    /// twin device.
    pub guard: BTreeMap<String, Vec<rsim_guard::Row>>,
    /// The reason of each VRF of a route lookup whose table the RIB guard
    /// does not compare, by twin device and VRF.
    pub unguarded: BTreeMap<String, BTreeMap<String, String>>,
    /// The OSPF database guard rows of each device with a built and a
    /// collected database, by twin device.
    pub ospf_guard: BTreeMap<String, Vec<rsim_guard::ospf::LsaRow>>,
    /// The far ends of each port with a link, by device and port.
    pub links: BTreeMap<(String, String), Vec<(String, String)>>,
    /// The OSPFv2 interfaces that are up and not passive.
    pub ospf_ports: Vec<crate::session_check::OspfPort>,
    /// The OSPF interfaces of each version that are up and not passive, by
    /// device and interface.
    pub ospf_active: BTreeSet<(String, String)>,
    /// The OSPF processes that the check of the collected neighbours leaves
    /// out, by device, VRF, version and process.
    pub ospf_contradicted: BTreeSet<rsim_routing::ospf::build::ProcessKey>,
    /// The VLANs of each switch port that is not an edge port, by device and
    /// port. `None` for a port whose VLANs are not known.
    pub bridge_ports: BTreeMap<SwitchPort, Membership>,
    access_ports: BTreeMap<SwitchPort, Membership>,
    /// The port channel of each member port, by device and port.
    pub channels: BTreeMap<(String, String), String>,
    /// Confirmed physical member cables in both directions.
    pub member_links: BTreeMap<SwitchPort, SwitchPort>,
    capacities: BTreeMap<SwitchPort, iosxr::state::BundleCapacity>,
    /// Configured `min-links` threshold of each port channel, by device and
    /// channel name (default 1 when absent).
    pub channel_min_links: BTreeMap<(String, String), u32>,
    /// The placed host endpoints of each switch in the base pass.
    pub(crate) endpoints: BTreeMap<String, Vec<crate::links::Placed>>,
    /// The router facts of each UniFi site in the base pass.
    pub(crate) unifi_routers: BTreeMap<String, unifi::RouterFacts>,
    /// The clients and ports behind another device of each UniFi site in the
    /// base pass.
    pub(crate) unifi_behind: BTreeMap<String, unifi::BehindFacts>,
    /// The segment facts of each bridge domain of each Proxmox VE node in the
    /// base pass.
    pub(crate) pve_segments: BTreeMap<(String, rsim_core::BridgeDomainId), crate::links::VlanInfo>,
    /// The addresses observed for declared MACs in the base pass, by device.
    pub(crate) pve_seen: SeenAddresses,
    /// The vendor of each device of the twin.
    pub vendors: BTreeMap<String, String>,
    /// The preview of each source layer of a scenario, in the order of the
    /// layers.
    pub previews: Vec<Preview>,
    /// Devices whose final source tree differs from the snapshot after
    /// applying all source layers, including devices added by a layer.
    pub source_changes: BTreeSet<String>,
    /// The tables of each VRF with a guard of each device, in the base of a
    /// scenario; empty for a snapshot twin.
    pub base: BTreeMap<String, std::sync::Arc<BTreeMap<String, BaseVrf>>>,
    /// The coverage results of each config, in a pass that keeps them.
    pub(crate) covered: BTreeMap<String, Covered>,
    /// The parsed input of each VyOS, NX-OS, IOS-XR and IOS-XE device with
    /// no candidate config, in a pass that keeps them.
    pub(crate) parsed: HeldParsed,
    /// The summaries of the first lowerings, in a pass that keeps them.
    pub(crate) summaries: HeldSummaries,
    join: Option<std::sync::Arc<HeldJoin>>,
    /// The final lowerings with their inputs, in a pass that keeps them.
    pub(crate) lowerings: HeldLowerings,
    ospf_differs: OspfDifferences,
    /// The OSPF builds of the pass in order, in a pass that keeps them.
    pub(crate) ospf_builds: Vec<Option<OspfBuild>>,
    /// The devices whose parsed input, first lowering or final lowering the
    /// pass takes from a held base, and the count of its OSPF builds that
    /// take the result of the base.
    pub reused: Reused,
    /// Work on the active spanning tree instances of this scenario.
    pub spanning_tree: crate::stp::Counts,
    tree_base: std::sync::Arc<crate::stp::Network>,
    gateways: std::sync::Arc<crate::scenario::fhrp::View>,
    /// The BGP calculation of the VyOS routers, the NX-OS switches and the
    /// IOS-XR and IOS-XE devices with its input and the convergence result
    /// of each prefix group. `None` for a twin with no such device.
    pub bgp_routing: Option<crate::bgp_build::BgpBuild>,
    /// The BGP sessions, the OSPF adjacencies and the convergence of the
    /// route calculation.
    pub control: crate::control::Control,
}

/// An error of the build of a scenario: the store cannot be read, or a
/// layer is refused.
#[derive(Debug)]
pub enum ScenarioError {
    Store(StoreError),
    Layer(Refused),
}

impl std::fmt::Display for ScenarioError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScenarioError::Store(e) => write!(f, "{e}"),
            ScenarioError::Layer(e) => f.write_str(&e.text),
        }
    }
}

/// A scenario that does not build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The position from 0 of the layer that is refused. `None` for an
    /// error of no one layer.
    pub layer: Option<usize>,
    pub text: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl From<StoreError> for ScenarioError {
    fn from(e: StoreError) -> Self {
        ScenarioError::Store(e)
    }
}

/// The pass of an estate. `Base` holds the devices of the add-device
/// layers of the twin with the source layers.
enum Plan {
    Snapshot,
    Base(BTreeSet<String>),
    Scenario(Box<ScenarioPlan>),
}

/// The BGP calculations of a pass, in order.
struct BgpCalls<'a> {
    paths: crate::bgp_build::TransportPaths<'a>,
    budget: rsim_routing::bgp::RoundBudget,
    scenario: Option<crate::bgp_build::Scenario<'a>>,
    /// True if the pass keeps what each calculation reads.
    keep: bool,
    /// True if the pass also keeps the collected selection and the result
    /// of each calculation.
    results: bool,
    reads: Vec<crate::bgp_build::Read>,
    /// The calculation of a held base. A calculation of the pass takes the
    /// result of the calculation at the same position that read the same
    /// input.
    held: Option<std::sync::Arc<crate::bgp_build::BgpBuild>>,
    /// The position of the next calculation in the pass, from 0.
    call: usize,
    /// The calculations that take the result of the held base.
    reused: usize,
}

/// The coverage results of the config of a device.
#[derive(Clone, Debug)]
pub(crate) struct Covered {
    /// True if an unhandled stanza of the config can hold a BGP neighbour.
    hidden: bool,
    coverage: Coverage,
    /// The first line of each stanza that a handler read, and the unread
    /// stanzas with these lines.
    read: BTreeSet<u32>,
    unread: Vec<String>,
}

/// The coverage results of the configs of a pass.
struct CoverageReuse {
    /// The results of the base pass of a held base, by device.
    held: Option<std::sync::Arc<BTreeMap<String, Covered>>>,
    /// The results of the pass, if it keeps them.
    kept: Option<BTreeMap<String, Covered>>,
}

/// The unread stanzas of a vendor.
type Unread = fn(&Document, &Table, &BTreeSet<u32>) -> Vec<String>;

impl CoverageReuse {
    /// The results of the held base for a device with no candidate config.
    fn held(&self, patches: &Patches, device: &str) -> Option<&Covered> {
        if patches.contains_key(device) {
            return None;
        }
        self.held.as_ref()?.get(device)
    }

    /// The coverage and the unread stanzas of the config `doc` of a device
    /// with the coverage table `table` and the read lines `read`: the
    /// results of the held base, or the results of `classify` and
    /// `unread`.
    #[allow(clippy::too_many_arguments)]
    fn of(
        &mut self,
        device: &str,
        patches: &Patches,
        hidden: bool,
        doc: &Document,
        table: &Table,
        read: &BTreeSet<u32>,
        unread: Unread,
    ) -> (Coverage, Vec<String>) {
        let held = self.held(patches, device);
        let coverage = match held {
            Some(c) => c.coverage.clone(),
            None => classify(doc, table),
        };
        let unread = match held.filter(|c| c.read == *read) {
            Some(c) => c.unread.clone(),
            None => unread(doc, table, read),
        };
        if let Some(kept) = &mut self.kept {
            kept.insert(
                device.to_string(),
                Covered {
                    hidden,
                    coverage: coverage.clone(),
                    read: read.clone(),
                    unread: unread.clone(),
                },
            );
        }
        (coverage, unread)
    }
}

/// What a pass takes from the base of a scenario, and what it keeps for
/// the passes of later scenarios.
#[derive(Clone, Default)]
struct Reuse {
    /// The functions of the twin of the base. A function of the pass with
    /// the identifier and the content of one of them gives place to it.
    share: Option<std::sync::Arc<Functions>>,
    /// The BGP calculation of a held base. A BGP calculation of the pass
    /// takes the result of the calculation at the same position that read
    /// the same input.
    bgp: Option<std::sync::Arc<crate::bgp_build::BgpBuild>>,
    /// The coverage results of the base pass of a held base. The config of
    /// a device with no candidate config takes them.
    covered: Option<std::sync::Arc<BTreeMap<String, Covered>>>,
    /// The parsed inputs of the base pass of a held base. A device with no
    /// candidate config and with the input key of the base takes them.
    parsed: Option<std::sync::Arc<HeldParsed>>,
    /// The summaries of the first lowerings of the base pass of a held
    /// base. A device with the parsed input of the base and with no
    /// interface down takes its summary.
    summaries: Option<std::sync::Arc<HeldSummaries>>,
    join: Option<std::sync::Arc<HeldJoin>>,
    /// The final lowerings of the base pass of a held base. A device of a
    /// scenario pass with the inputs of the base takes its lowering.
    lowerings: Option<std::sync::Arc<HeldLowerings>>,
    /// The OSPF builds of the base pass of a held base. An OSPF build of a
    /// scenario pass takes the result of the build at the same position
    /// with the same input.
    ospf: Option<std::sync::Arc<Vec<Option<OspfBuild>>>>,
    /// True if the pass keeps the collected selection and the result of
    /// each BGP calculation, the coverage results and the parsed input of
    /// each config.
    keep: bool,
}

impl BgpCalls<'_> {
    /// Only the first calculation can supply next hops without a full result.
    fn calculate(
        &mut self,
        devices: &BTreeMap<String, crate::bgp_build::DeviceInput>,
        facts: &BTreeMap<String, Vec<crate::links::BgpPeerFact>>,
        before: &crate::bgp_build::Rounds,
    ) -> std::ops::ControlFlow<crate::bgp_build::Rounds, crate::bgp_build::BgpBuild> {
        let held = self.held.as_ref().and_then(|b| b.reads.get(self.call));
        use crate::bgp_build::Stage;
        let stage = if self.call != 0 {
            Stage::Later
        } else if !self.keep && self.scenario.is_none() && self.held.is_none() {
            Stage::SnapshotStart
        } else {
            Stage::Initial
        };
        let mut built = match crate::bgp_build::build_round(
            devices,
            facts,
            before,
            stage,
            self.scenario.as_ref(),
            held,
            Some(&self.paths),
            &mut self.budget,
        ) {
            std::ops::ControlFlow::Continue(built) => built,
            std::ops::ControlFlow::Break(next) => {
                self.call += 1;
                return std::ops::ControlFlow::Break(next);
            }
        };
        let taken = held
            .and_then(|r| r.result.as_ref()?.result.as_ref())
            .zip(built.result.as_ref())
            .is_some_and(|(a, b)| std::sync::Arc::ptr_eq(a, b));
        if taken {
            self.reused += 1;
        }
        self.call += 1;
        if let Some(s) = &mut self.scenario {
            s.call += 1;
        }
        if self.keep {
            let mut read = built.read(self.results);
            // Equal IGP tables and equal results of 2 calculations of the
            // pass are held once.
            if let Some(result) = self.reads.last().and_then(|r| read.share(r)) {
                built.result = Some(result);
            }
            self.reads.push(read);
        }
        std::ops::ControlFlow::Continue(built)
    }

    fn build(
        &mut self,
        devices: &BTreeMap<String, crate::bgp_build::DeviceInput>,
        facts: &BTreeMap<String, Vec<crate::links::BgpPeerFact>>,
        before: &crate::bgp_build::Rounds,
    ) -> crate::bgp_build::BgpBuild {
        self.calculate(devices, facts, before)
            .continue_value()
            .expect("only the initial snapshot calculation can defer hosts")
    }
}

/// An OSPF adjacency layer with the 2 ends of its link.
struct OspfEdit {
    /// The position of the layer in the scenario, from 0. `None` for an
    /// adjacency that the filter check takes down.
    index: Option<usize>,
    /// The text of the layer.
    layer: String,
    ends: [(String, String); 2],
    up: bool,
    /// True for an adjacency that the filter check takes down.
    check: bool,
}

/// A layer that sets the cost of the OSPF interfaces `end` of a device.
struct CostEdit {
    /// The position of the layer in the scenario, from 0.
    index: usize,
    /// The text of the layer.
    layer: String,
    end: (String, String),
    cost: u32,
}

/// An OSPF interface whose adjacencies the filter check, the MTU check or
/// a port channel make unknown.
struct OspfGap {
    device: String,
    /// The interface of an OSPF process. `None` for each interface of the
    /// matching version(s) of the device.
    interface: Option<String>,
    /// The OSPF version affected, or `None` for both versions.
    version: Option<rsim_routing::ospf::Version>,
    text: String,
    span: SourceSpan,
}

/// The inputs of the pass of a scenario.
#[derive(Default)]
struct ScenarioPlan {
    tree_base: std::sync::Arc<crate::stp::Network>,
    gateways: std::sync::Arc<crate::scenario::fhrp::View>,
    opaque_topology: BTreeSet<usize>,
    /// The inputs of each router and switch.
    devices: BTreeMap<String, DeviceScenario>,
    /// The spans of the layers.
    spans: Vec<SourceSpan>,
    /// The devices that a layer takes down.
    off: BTreeSet<String>,
    ospf: Vec<OspfEdit>,
    /// The cost layers in the order of the scenario. A later layer of an
    /// interface replaces the cost of an earlier one.
    costs: Vec<CostEdit>,
    ospf_gaps: Vec<OspfGap>,
    /// Surviving channels and peers whose observed bandwidth predates a member loss.
    partial: BTreeMap<SwitchPort, usize>,
    /// VLANs with no surviving local port after the link layers.
    lost_vlans: BTreeMap<String, BTreeSet<u16>>,
    sessions: Vec<crate::bgp_build::SessionEdit>,
    graceful: Vec<crate::bgp_build::GracefulEdit>,
    /// The VLANs whose spanning tree the layers change.
    stp: StpScope,
    /// The position of the link-down layer of each device and interface.
    named: BTreeMap<(String, String), usize>,
    filters: Vec<crate::session_check::FilterCheck>,
    /// The sessions that the base does not have and whose packets the
    /// filter check lets through.
    cleared: Vec<rsim_routing::bgp::Session>,
    /// With a filter check: the span of a changed filter and the OSPFv2
    /// interfaces of the base that are up and not passive.
    checked: Option<(SourceSpan, Vec<crate::session_check::OspfPort>)>,
    routes: Vec<crate::bgp_build::RouteEdit>,
    /// The BGP calculation of the base.
    base_bgp: Option<std::sync::Arc<crate::bgp_build::BgpBuild>>,
    /// The placed host endpoints of the base snapshot.
    base_endpoints: BTreeMap<String, Vec<crate::links::Placed>>,
    /// The router facts of each UniFi site in the base snapshot.
    base_unifi_routers: BTreeMap<String, unifi::RouterFacts>,
    /// The clients and ports behind another device of each UniFi site in the
    /// base snapshot.
    base_unifi_behind: BTreeMap<String, unifi::BehindFacts>,
    /// The segment facts of each Proxmox VE node bridge domain in the base
    /// snapshot.
    base_pve_segments: BTreeMap<(String, rsim_core::BridgeDomainId), crate::links::VlanInfo>,
    /// The addresses observed for declared MACs in the base snapshot, by device.
    base_pve_seen: SeenAddresses,
    /// The links that the layers add.
    added: Vec<AddedLink>,
    /// The devices added by `add-device` layers.
    added_devices: BTreeSet<String>,
    /// The OSPF processes that the check of the collected neighbours leaves
    /// out in the base.
    base_contradicted: BTreeSet<rsim_routing::ospf::build::ProcessKey>,
    /// The devices with a source layer.
    sourced: BTreeSet<String>,
    /// The ends of the links of the link-override layers, each with the
    /// span of its layer.
    mtu: Vec<((String, String), SourceSpan)>,
    /// The MTU of each interface of a link-override layer, by device and
    /// interface. A later layer of an interface replaces an earlier one.
    mtu_layers: BTreeMap<(String, String), u32>,
    /// The devices whose tunnel stanzas a source layer changes.
    tunnel_changed: BTreeSet<String>,
    fhrp_changed: BTreeSet<(String, crate::links::GatewayKey)>,
    fhrp: crate::scenario::fhrp::Results,
}

/// The link of a link-add layer.
struct AddedLink {
    /// The position of the layer, from 0.
    layer: usize,
    text: String,
    near: (String, String),
    far: (String, String),
    span: SourceSpan,
}

/// The vendors and the links of a scenario: those of the base, with the
/// devices and the links that the layers add.
struct Topology {
    vendors: BTreeMap<String, String>,
    links: BTreeMap<(String, String), Vec<(String, String)>>,
}

/// The input of a device with the empty config of its vendor and no
/// collected state.
fn new_input(device: &str, vendor: &str, file: String) -> Option<Input> {
    let name = device.to_string();
    let collected = Collected::default();
    let sections = BTreeMap::new();
    Some(match vendor {
        "vyos" => Input::Vyos {
            name,
            config: b"{}".to_vec(),
            file,
            collected,
        },
        "nxos" => Input::Nxos {
            name,
            config: Vec::new(),
            file,
            collected,
            sections,
        },
        "iosxr" => Input::Iosxr {
            name,
            config: Vec::new(),
            file,
            collected,
            sections,
        },
        "iosxe" => Input::Iosxe {
            name,
            config: Vec::new(),
            file,
            collected,
            sections,
        },
        _ => return None,
    })
}

impl Plan {
    /// A source layer may create both switch ports of an added link.
    /// Read their VLANs before a subsequent loss removes either port
    /// from the active summaries.
    fn added_switch_port(
        &mut self,
        device: &str,
        port: &str,
        mode: Option<nxos::config::PortMode>,
        access: Option<u16>,
        allowed: Option<&[(u16, u16)]>,
    ) {
        let Self::Scenario(sc) = self else { return };
        let Some(link) = sc.added.iter().find(|a| {
            [&a.near, &a.far]
                .iter()
                .any(|e| e.0 == device && e.1 == port)
        }) else {
            return;
        };
        use nxos::config::PortMode;
        let membership = match mode {
            Some(PortMode::Trunk) => {
                allowed.map(|ranges| ranges.iter().flat_map(|&(lo, hi)| lo..=hi).collect())
            }
            Some(PortMode::Access | PortMode::Tunnel) => access.map(|v| BTreeSet::from([v])),
            None => return,
        };
        sc.stp.change(device, &membership, true, link.layer);
        for end in [&link.near, &link.far] {
            if let Some(&loss) = sc.named.get(end) {
                sc.stp.change(device, &membership, false, loss);
            }
        }
    }

    /// On a Cisco switch, loss of every local VLAN port also takes down
    /// the SVI. Apply this before the forwarding and routing inputs diverge.
    fn svi_down<'a>(
        &mut self,
        device: &str,
        doc: &Document,
        names: impl Iterator<Item = &'a String>,
        default_autostate: bool,
        overlay: impl Fn(u16) -> bool,
    ) {
        let Self::Scenario(sc) = self else { return };
        let Some(vlans) = sc.lost_vlans.get(device) else {
            return;
        };
        let Some(change) = sc.devices.get_mut(device) else {
            return;
        };
        for name in names {
            let Some(vlan) = nxos::layer2::svi_vlan(name) else {
                continue;
            };
            if !vlans.contains(&vlan) || overlay(vlan) {
                continue;
            }
            // NX-OS 9.3(x) gives the individual SVI setting precedence
            // over the system default, in either direction.
            let autostate = doc
                .root
                .children()
                .iter()
                .filter(|s| {
                    s.key
                        .strip_prefix("interface ")
                        .is_some_and(|i| i.eq_ignore_ascii_case(name))
                })
                .flat_map(|s| s.children())
                .fold(default_autostate, |current, line| {
                    if line.key.eq_ignore_ascii_case("no autostate") {
                        false
                    } else if line.key.eq_ignore_ascii_case("autostate") {
                        true
                    } else {
                        current
                    }
                });
            if autostate {
                change.down.insert(name.clone());
            }
        }
    }

    /// The interfaces of a device that a layer takes down.
    fn down(&self, device: &str) -> Option<BTreeSet<String>> {
        match self {
            Plan::Scenario(sc) => sc
                .devices
                .get(device)
                .map(|s| s.down.clone())
                .filter(|d| !d.is_empty()),
            _ => None,
        }
    }

    fn gateway_groups(
        &mut self,
        groups_by_device: &mut BTreeMap<String, crate::scenario::fhrp::DeviceGroups>,
        name: &str,
        root: &Stanza,
        has_down: bool,
    ) {
        let groups = crate::scenario::fhrp::device_groups(root);
        if groups.is_empty() {
            return;
        }
        if let Plan::Scenario(sc) = self
            && has_down
        {
            for (g, _) in groups.iter().filter(|(g, _)| g.tracked) {
                sc.fhrp_changed.extend(
                    g.vips
                        .iter()
                        .map(|&v| (name.to_string(), (g.interface.clone(), g.hsrp, g.group, v))),
                );
            }
        }
        groups_by_device.insert(name.to_string(), groups);
    }

    fn fhrp_of(&self, device: &str) -> crate::links::Elections {
        match self {
            Plan::Scenario(sc) => sc.fhrp.get(device).cloned().unwrap_or_default(),
            _ => Default::default(),
        }
    }

    /// Adds interfaces to the down interfaces of a device.
    fn add_down(&mut self, device: &str, more: BTreeSet<String>) {
        if let Plan::Scenario(sc) = self
            && let Some(s) = sc.devices.get_mut(device)
        {
            s.down.extend(more);
        }
    }

    /// True if a layer takes the device down.
    fn off(&self, device: &str) -> bool {
        matches!(self, Plan::Scenario(sc) if sc.off.contains(device))
    }

    /// Adds each interface of `names` to the down interfaces of a device
    /// that a layer takes down.
    fn all_down<'a>(&mut self, device: &str, names: impl Iterator<Item = &'a String>) {
        if self.off(device) {
            self.add_down(device, names.cloned().collect());
        }
    }

    /// Sets the passive state of the OSPF adjacency layers on the
    /// interfaces of a device. `seen` gets each end that the config has,
    /// with true for an interface that was passive.
    fn passive(
        &self,
        device: &str,
        cfg: &mut rsim_routing::ospf::config::RouterConfig,
        seen: &mut BTreeMap<(String, String), bool>,
    ) {
        let Plan::Scenario(sc) = self else {
            return;
        };
        for edit in &sc.ospf {
            for end in edit.ends.iter().filter(|e| e.0 == device) {
                if let Some(was) = crate::scenario::set_passive(cfg, &end.1, !edit.up) {
                    let entry = seen.entry(end.clone()).or_insert(was);
                    *entry = *entry || was;
                }
            }
        }
    }

    /// Sets the cost of the OSPF interfaces of the cost layers of a device.
    /// `seen` gets each interface of a cost layer that the config has.
    fn costs(
        &self,
        device: &str,
        cfg: &mut rsim_routing::ospf::config::RouterConfig,
        seen: &mut BTreeSet<(String, String)>,
    ) {
        let Plan::Scenario(sc) = self else {
            return;
        };
        for edit in sc.costs.iter().filter(|e| e.end.0 == device) {
            if crate::scenario::set_cost(cfg, &edit.end.1, edit.cost) {
                seen.insert(edit.end.clone());
            }
        }
    }

    /// The BGP config of a device: none for a device that a layer takes
    /// down.
    fn bgp(&self, device: &str, bgp: crate::bgp_config::DeviceBgp) -> crate::bgp_config::DeviceBgp {
        if self.off(device) {
            crate::bgp_config::DeviceBgp::default()
        } else {
            bgp
        }
    }

    /// True if `device` was added by an `add-device` layer.
    fn is_added_device(&self, device: &str) -> bool {
        match self {
            Plan::Snapshot => false,
            Plan::Base(added) => added.contains(device),
            Plan::Scenario(sc) => sc.added_devices.contains(device),
        }
    }

    /// The ports of `device` on a link of a `link-add` layer.
    fn added_ports(&self, device: &str) -> BTreeSet<String> {
        match self {
            Plan::Scenario(sc) => sc
                .added
                .iter()
                .flat_map(|a| [&a.near, &a.far])
                .filter(|(d, _)| d == device)
                .map(|(_, p)| p.clone())
                .collect(),
            _ => BTreeSet::new(),
        }
    }

    /// Re-evaluate the collected ports after scenario changes even when
    /// the device configuration and its initial summary were reusable.
    fn attach_hosts(&self, device: &str, sum: &Summary, x: &mut crate::bgp_build::DeviceInput) {
        let Some(p) = x
            .bgp
            .processes
            .iter_mut()
            .find(|p| p.vrf == crate::bgp_peers::DEFAULT_VRF)
        else {
            return;
        };
        let sc = match self {
            Plan::Scenario(sc) => Some(sc.as_ref()),
            _ => None,
        };
        let changes = sc.and_then(|s| s.devices.get(device));
        for binding in &sum.evpn_hosts {
            let mut route = binding.route.clone();
            let mut possible = false;
            let mut known = false;
            let mut flushed = false;
            for port in binding.ports.iter() {
                if changes.is_some_and(|d| is_down(&d.down, &port.port)) {
                    continue;
                }
                let stable = changes
                    .and_then(|s| s.stp.tree(binding.vlan))
                    .and_then(|tree| tree.as_ref().ok())
                    .and_then(|tree| tree.ports.get(&(device.to_owned(), port.port.clone())));
                if stable.is_some_and(|decision| !decision.forwarding) {
                    continue;
                }
                if let Some(decision) = stable {
                    route.spans.extend_from_slice(&decision.spans);
                }
                let transit = changes.is_some_and(|s| s.stp.flushes(&port.port, binding.vlan));
                flushed |= transit;
                let stale = transit
                    || (port.forwarding == Some(false)
                        && changes.is_some_and(|s| s.stp.has(binding.vlan)));
                if port.forwarding == Some(false) && !stale {
                    continue;
                }
                possible = true;
                known |= !stale
                    && port.forwarding == Some(true)
                    && !changes.is_some_and(|d| is_down(&d.uncertain, &port.port));
                route.spans.push(port.span.clone());
                route.spans.extend(port.tree.iter().cloned());
            }
            if !possible {
                continue;
            }
            if let Some(why) = &binding.unread {
                p.uncertain_attachments.insert(route.nlri(), why.clone());
            } else if !known {
                let cause = if flushed {
                    if let Some(d) = changes {
                        route
                            .spans
                            .extend(d.stp.causes(binding.vlan).map(|i| d.spans[i].clone()));
                    }
                    "the bridge topology changed and the learned MAC was flushed"
                } else {
                    "port state not known"
                };
                p.uncertain_attachments.insert(route.nlri(), cause.into());
            }
            x.evpn_hosts.push(route);
        }
    }

    /// Pass used during pass 1 (summary lowering) so added devices synthesize
    /// admin state and MACs.
    fn summary_pass(&self, device: &str) -> Pass {
        if self.is_added_device(device) {
            Pass::Scenario(DeviceScenario {
                added_device: true,
                ..DeviceScenario::default()
            })
        } else {
            Pass::Snapshot
        }
    }

    /// The pass of the lowering of a router or a switch.
    fn pass(&mut self, device: &str) -> Pass {
        match self {
            Plan::Snapshot => Pass::Snapshot,
            Plan::Base(added) if added.contains(device) => Pass::Scenario(DeviceScenario {
                added_device: true,
                ..DeviceScenario::default()
            }),
            Plan::Base(_) => Pass::Base,
            Plan::Scenario(sc) => {
                let mut d = sc.devices.remove(device).unwrap_or_else(|| DeviceScenario {
                    spans: sc.spans.clone(),
                    ..DeviceScenario::default()
                });
                d.added_device = sc.added_devices.contains(device);
                Pass::Scenario(d)
            }
        }
    }

    /// A function of a device whose vendor has no route calculation.
    fn function(
        &self,
        f: std::sync::Arc<dyn rsim_core::NetFunction>,
    ) -> std::sync::Arc<dyn rsim_core::NetFunction> {
        match self {
            Plan::Scenario(sc) => {
                let empty = BTreeSet::new();
                let d = f.device().and_then(|d| sc.devices.get(d.as_str()));
                let down = d.map_or(&empty, |s| &s.down);
                let uncertain = d.map_or(&empty, |s| &s.uncertain);
                crate::scenario::not_recomputed(
                    f,
                    down,
                    uncertain,
                    &sc.spans,
                    d.is_none_or(|s| s.routing),
                )
            }
            _ => f,
        }
    }
}

/// The section of the config of a VyOS, NX-OS, IOS-XR or IOS-XE device.
use crate::scenario::CONFIG;

/// The hash of each section in the manifest of the snapshot, in hex, by
/// device and section.
pub type SectionHashes = BTreeMap<(String, String), String>;

/// The line map of each device with a candidate config.
type Patches = BTreeMap<String, crate::source::LineMap>;

/// The config file of a device for the spans of its lines.
fn source<'a>(patches: &'a Patches, device: &str, file: &'a str) -> SourceFile<'a> {
    SourceFile::patched(file, patches.get(device))
}

fn short(h: &Hash) -> String {
    h.to_string().chars().take(12).collect()
}

/// The sections of a device, each with its file name.
type Sections = BTreeMap<String, (Vec<u8>, String)>;

struct Router {
    cfg: vyos::Config,
    col: Collected,
    file: String,
}

mod unavailable;
pub use unavailable::Unavailable;

mod bfd;
/// The sections of one device.
#[derive(Clone)]
pub enum Input {
    /// A VyOS router: its config section, the file name of the config for
    /// the provenance, and its collected state.
    Vyos {
        name: String,
        config: Vec<u8>,
        file: String,
        collected: Collected,
    },
    /// An NX-OS switch: its running config, the file name of the config
    /// for the provenance, its collected state, and the JSON sections that
    /// the lowering reads, each with its file name.
    Nxos {
        name: String,
        config: Vec<u8>,
        file: String,
        collected: Collected,
        sections: BTreeMap<String, (Vec<u8>, String)>,
    },
    /// An IOS-XR router: its running config, the file name of the config
    /// for the provenance, its collected state, and the text sections that
    /// the lowering reads, each with its file name.
    Iosxr {
        name: String,
        config: Vec<u8>,
        file: String,
        collected: Collected,
        sections: BTreeMap<String, (Vec<u8>, String)>,
    },
    /// An IOS-XE router or switch: its running config, the file name of
    /// the config for the provenance, its collected state, and the text
    /// sections that the lowering reads, each with its file name.
    Iosxe {
        name: String,
        config: Vec<u8>,
        file: String,
        collected: Collected,
        sections: BTreeMap<String, (Vec<u8>, String)>,
    },
    /// A UniFi site: each section with its file name.
    Unifi {
        name: String,
        sections: BTreeMap<String, (Vec<u8>, String)>,
    },
    /// A VeloCloud enterprise: each section with its file name.
    Velocloud {
        name: String,
        sections: BTreeMap<String, (Vec<u8>, String)>,
    },
    /// An Equinix Fabric account: each section with its file name.
    Equinix {
        name: String,
        sections: BTreeMap<String, (Vec<u8>, String)>,
    },
    /// A Proxmox VE cluster: each section with its file name.
    Pve {
        name: String,
        sections: BTreeMap<String, (Vec<u8>, String)>,
    },
    /// An Infrahub branch: each section with its file name, and the facts
    /// of each device of the snapshot for the match of the devices.
    Infrahub {
        name: String,
        sections: BTreeMap<String, (Vec<u8>, String)>,
        facts: BTreeMap<String, DeviceFacts>,
    },
    /// The other names of a device in the inventory, from its manifest.
    /// The link join matches them as the names of the summary of the device.
    Names {
        name: String,
        other_names: Vec<String>,
    },
    /// The geographic site of a network device at collection time.
    Site { name: String, site: String },
    /// The HA setting of a device in the inventory, from its manifest. The
    /// lowering of a VeloCloud enterprise takes the setting of its store
    /// device for a hub of a cluster that is not collected.
    Ha { name: String, ha: HaSetting },
    /// A device with a failed configuration or inventory read.
    Unavailable(Unavailable),
    /// A device skipped by the lowering, with known addresses.
    Skipped {
        name: String,
        addresses: Vec<IpAddr>,
    },
}

/// Reads the inputs of the devices of a snapshot. A device with other
/// names also gives an [`Input::Names`], and a device with an HA setting
/// other than `none` an [`Input::Ha`].
pub fn inputs(store: &Store, snap: &Snapshot) -> Result<(Vec<Input>, Vec<String>), StoreError> {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut unavailable = BTreeMap::new();
    for (device, manifest) in &snap.devices {
        if let Some(identity) = Unavailable::read(store, manifest)? {
            unavailable.insert(device.clone(), identity);
        }
    }
    let mut states = if snap
        .devices
        .values()
        .any(|m| matches!(m.vendor.as_str(), "vyos" | "nxos" | "iosxr" | "iosxe"))
    {
        collected::read_for_estate(store, snap, &mut unavailable)?
    } else {
        BTreeMap::new()
    };
    for (device, m) in &snap.devices {
        if let Some(site) = snap.manifest.sites.get(device) {
            out.push(Input::Site {
                name: device.clone(),
                site: site.clone(),
            });
        }
        if !m.other_names.is_empty() {
            out.push(Input::Names {
                name: device.clone(),
                other_names: m.other_names.clone(),
            });
        }
        if !m.ha.is_none() {
            out.push(Input::Ha {
                name: device.clone(),
                ha: m.ha,
            });
        }
        if unavailable.contains_key(device) {
            continue;
        }
        for child in Unavailable::children(store, m)? {
            if !snap.devices.contains_key(&child.name) {
                unavailable.insert(child.name.clone(), child);
            }
        }
        let mut stale = Vec::new();
        let mut section = |name: &str| -> Result<Option<(Vec<u8>, String)>, StoreError> {
            let Some(entry) = m.section(name) else {
                return Ok(None);
            };
            match &entry.status {
                SectionStatus::Fresh => match entry.blob {
                    Some(b) => Ok(Some((
                        store.read_blob(&b)?,
                        format!("{device}/{name}@{}", short(&b)),
                    ))),
                    None => Ok(None),
                },
                SectionStatus::Old { error } => {
                    stale.push(format!("{device}/{name}: stale section not used: {error}"));
                    Ok(None)
                }
                SectionStatus::Missing { error } => {
                    stale.push(format!("{device}/{name}: missing section: {error}"));
                    Ok(None)
                }
                SectionStatus::Absent { .. } => Ok(None),
            }
        };
        let skip_device = |out: &mut Vec<Input>,
                           skipped: &mut Vec<String>,
                           states: &mut BTreeMap<String, Collected>,
                           reason: String| {
            skipped.push(reason);
            let mut addresses = Vec::new();
            if let Some(addr) = m
                .management_address
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok())
            {
                addresses.push(addr);
            }
            if let Some(col) = states.remove(device) {
                addresses.extend(col.retained_addresses);
                for a in &col.addresses {
                    if let Some(ip) = a.prefix.split('/').next().and_then(|s| s.parse().ok()) {
                        addresses.push(ip);
                    }
                }
            }
            out.push(Input::Skipped {
                name: device.clone(),
                addresses,
            });
        };
        match m.vendor.as_str() {
            "vyos" => match section("config")? {
                Some((config, file)) => {
                    let mut collected = states.remove(device).unwrap_or_default();
                    if let Some((bytes, file)) = section("version")?
                        && let facts::Fact::Known {
                            value,
                            span: Some(span),
                        } = facts::vyos_release(&String::from_utf8_lossy(&bytes), &file)
                    {
                        collected.vyos_version = Some((value, span));
                    }
                    collected.lldp = section(vyos::lldp::SECTION)?.map(|(b, f)| {
                        vyos::lldp::read_with_protocols(&b, &f, &mut collected.lldp_via)
                    });
                    let [ipv4, ipv6] = vyos::ROUTE_SECTIONS;
                    if let Some((b, _)) = section(ipv4)? {
                        collected.route_vrfs.extend(vyos::route_vrfs(&b));
                    }
                    if let Some((b, _)) = section(ipv6)? {
                        collected.route_vrfs_ipv6.extend(vyos::route_vrfs(&b));
                    }
                    out.push(Input::Vyos {
                        name: device.clone(),
                        config,
                        file,
                        collected,
                    });
                }
                None => skip_device(
                    &mut out,
                    &mut skipped,
                    &mut states,
                    format!("{device}: no config section"),
                ),
            },
            "nxos" => match section("config")? {
                Some((config, file)) => {
                    let mut sections = BTreeMap::new();
                    for name in nxos::SECTIONS {
                        if let Some(x) = section(name)? {
                            sections.insert(name.to_string(), x);
                        }
                    }
                    out.push(Input::Nxos {
                        name: device.clone(),
                        config,
                        file,
                        collected: states.remove(device).unwrap_or_default(),
                        sections,
                    })
                }
                None => skip_device(
                    &mut out,
                    &mut skipped,
                    &mut states,
                    format!("{device}: no config section"),
                ),
            },
            "iosxr" => match section("config")? {
                Some((config, file)) => {
                    let mut sections = BTreeMap::new();
                    for name in iosxr::SECTIONS {
                        if let Some(x) = section(name)? {
                            sections.insert(name.to_string(), x);
                        }
                    }
                    out.push(Input::Iosxr {
                        name: device.clone(),
                        config,
                        file,
                        collected: states.remove(device).unwrap_or_default(),
                        sections,
                    })
                }
                None => skip_device(
                    &mut out,
                    &mut skipped,
                    &mut states,
                    format!("{device}: no config section"),
                ),
            },
            "iosxe" => match section("config")? {
                Some((config, file)) => {
                    let mut sections = BTreeMap::new();
                    for name in iosxe::SECTIONS {
                        if let Some(x) = section(name)? {
                            sections.insert(name.to_string(), x);
                        }
                    }
                    out.push(Input::Iosxe {
                        name: device.clone(),
                        config,
                        file,
                        collected: states.remove(device).unwrap_or_default(),
                        sections,
                    })
                }
                None => skip_device(
                    &mut out,
                    &mut skipped,
                    &mut states,
                    format!("{device}: no config section"),
                ),
            },
            "unifi" => {
                let mut sections = BTreeMap::new();
                for name in ["networks", "wlans", "devices", "clients", "port_profiles"] {
                    if let Some(x) = section(name)? {
                        sections.insert(name.to_string(), x);
                    }
                }
                out.push(Input::Unifi {
                    name: device.clone(),
                    sections,
                });
            }
            "velocloud" => {
                let mut sections = BTreeMap::new();
                for name in velocloud::SECTIONS {
                    if let Some(x) = section(name)? {
                        sections.insert(name.to_string(), x);
                    }
                }
                out.push(Input::Velocloud {
                    name: device.clone(),
                    sections,
                });
            }
            "equinix" => {
                let mut sections = BTreeMap::new();
                for name in equinix::SECTIONS {
                    if let Some(x) = section(name)? {
                        sections.insert(name.to_string(), x);
                    }
                }
                out.push(Input::Equinix {
                    name: device.clone(),
                    sections,
                });
            }
            "pve" => {
                let mut sections = BTreeMap::new();
                for name in pve::SECTIONS {
                    if let Some(x) = section(name)? {
                        sections.insert(name.to_string(), x);
                    }
                }
                out.push(Input::Pve {
                    name: device.clone(),
                    sections,
                });
            }
            "infrahub" => {
                let mut sections = BTreeMap::new();
                for name in crate::infrahub::SECTIONS {
                    if let Some(x) = section(name)? {
                        sections.insert(name.to_string(), x);
                    }
                }
                out.push(Input::Infrahub {
                    name: device.clone(),
                    sections,
                    facts: facts::of_snapshot(store, snap)?,
                });
            }
            other => skip_device(
                &mut out,
                &mut skipped,
                &mut states,
                format!("{device}: vendor {other} not lowered"),
            ),
        }
        skipped.extend(stale);
    }
    out.extend(unavailable.into_values().map(Input::Unavailable));
    Ok((out, skipped))
}

/// Reads the BGP session sections of each router and switch of a
/// snapshot, with the status of each section.
pub fn session_inputs(
    store: &Store,
    snap: &Snapshot,
) -> Result<BTreeMap<String, SessionSections>, StoreError> {
    let mut out = BTreeMap::new();
    for (device, m) in &snap.devices {
        let mut sections = SessionSections::new();
        if m.vendor == "vyos"
            && let Some(entry) = m.section(rsim_store::transport::WIREGUARD)
        {
            let key = rsim_store::transport::WIREGUARD;
            let evidence = if let Some(blob) = entry.blob
                && entry
                    .collected_at
                    .is_some_and(|at| at >= snap.manifest.time && at <= m.collected_at)
            {
                bgp::Collected::of(
                    entry,
                    Some(store.read_blob(&blob)?),
                    format!("{device}/{key}@{}", short(&blob)),
                )
            } else {
                bgp::Collected::Failed("no current WireGuard observation in this cycle".into())
            };
            sections.insert(key.into(), evidence);
        }
        for name in bgp::sections(&m.vendor) {
            let entry = m.section(name);
            if entry.is_none() && *name != crate::bgp_routes::ROUTES {
                continue;
            }
            let (bytes, file) = match entry.and_then(|e| e.blob) {
                Some(b) => (
                    Some(store.read_blob(&b)?),
                    format!("{device}/{name}@{}", short(&b)),
                ),
                None => (None, format!("{device}/{name}")),
            };
            let section = if *name == crate::bgp_routes::ROUTES {
                bgp::Collected::Recorded {
                    snapshot: snap.manifest.cycle,
                    requested: m.capture_bgp,
                    entry: entry.cloned().map(Box::new),
                    bytes,
                    file,
                }
            } else if let Some(entry) = entry {
                bgp::Collected::of(entry, bytes, file)
            } else {
                continue;
            };
            sections.insert((*name).to_string(), section);
        }
        out.insert(device.clone(), sections);
    }
    Ok(out)
}

/// Builds the twin of the devices of a snapshot.
pub fn build(store: &Store, snap: &Snapshot) -> Result<Estate, StoreError> {
    share_span_files(|| {
        let (inputs, skipped, sessions) = read(store, snap)?;
        let mut e = assemble_with(inputs, &sessions);
        e.facts = facts::of_snapshot(store, snap)?;
        for s in skipped {
            e.notes.entry("estate".into()).or_default().push(s);
        }
        Ok(e)
    })
}

/// Builds the twin of a scenario on a snapshot: the snapshot with the
/// layers in order. With no layer, it is the twin of [`build`].
pub fn build_scenario(
    store: &Store,
    snap: &Snapshot,
    layers: &[Layer],
) -> Result<Estate, ScenarioError> {
    build_scenario_as(store, snap, layers, &positions(layers))
}

/// The labels of the layers of a scenario with no label: the positions
/// from 1.
fn positions(layers: &[Layer]) -> Vec<String> {
    (1..=layers.len()).map(|n| n.to_string()).collect()
}

/// [`build_scenario`] with the label of each layer for the files of its
/// spans. The labels are unique.
pub fn build_scenario_as(
    store: &Store,
    snap: &Snapshot,
    layers: &[Layer],
    labels: &[String],
) -> Result<Estate, ScenarioError> {
    share_span_files(|| {
        let (inputs, skipped, sessions) = read(store, snap)?;
        let hashes = section_hashes(snap);
        let mut e = assemble_scenario_as(inputs, &sessions, &hashes, layers, labels)
            .map_err(ScenarioError::Layer)?;
        e.facts = facts::of_snapshot(store, snap)?;
        for s in skipped {
            e.notes.entry("estate".into()).or_default().push(s);
        }
        Ok(e)
    })
}

/// The inputs of the devices of a snapshot with their OSPF databases, the
/// devices that are not lowered, and the BGP session sections.
#[allow(clippy::type_complexity)]
fn read(store: &Store, snap: &Snapshot) -> Result<Read, StoreError> {
    let (mut inputs, skipped) = inputs(store, snap)?;
    let mut ospf = crate::ospf::of_snapshot(store, snap)?;
    for i in &mut inputs {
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
    Ok((inputs, skipped, sessions))
}

/// Builds the twin of the inputs with no BGP session section.
pub fn assemble(inputs: Vec<Input>) -> Estate {
    assemble_with(inputs, &BTreeMap::new())
}

/// Builds the twin of the inputs with the BGP session sections of each
/// device. The first lowering of each NX-OS switch, each IOS-XR router and
/// each IOS-XE router or switch gives its summary, and the VeloCloud edges,
/// the VyOS routers and the devices of the UniFi sites give theirs;
/// each router and switch adds its BGP peer facts, its local addresses and
/// the addresses of its ports to its summary. The link join of the
/// summaries gives the links. Then each UniFi site, each VyOS router, each
/// NX-OS switch, each IOS-XR router, each IOS-XE device and each VeloCloud
/// edge is lowered with its links.
pub fn assemble_with(inputs: Vec<Input>, sessions: &BTreeMap<String, SessionSections>) -> Estate {
    share_span_files(|| {
        assemble_pass(
            inputs,
            sessions,
            Plan::Snapshot,
            &Patches::new(),
            Reuse::default(),
        )
        .0
    })
}

/// Builds the twin of a scenario on the inputs with the BGP session
/// sections of each device: the base is the twin of [`assemble_with`], and
/// the layers apply in order. With no layer, it is the twin of
/// [`assemble_with`]. The guard rows are the rows of the base.
///
/// - A link-down layer takes down the interface and the far end of each
///   link of the interface in the base.
/// - A device-down layer takes down each interface of the device with the
///   far end of each of its links, and the device has no BGP process.
/// - A session layer of an OSPF adjacency sets the passive state of the
///   interface and of the far end of its link. The interface must have one
///   link with one far end.
/// - A session layer of a BGP session and an external-route layer go to the
///   BGP calculation of [`crate::bgp_build::build`].
///
/// - A replace-section layer puts its text in place of the config of its
///   device. Its base hash must be the hash of the config in `hashes`. A
///   span of a stanza that the base config has too is a span of the base
///   config, and each other span of the config has the file of the layer.
///
/// Each device of a layer must be in the twin, and each named interface
/// must be on that device.
pub fn assemble_scenario(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
) -> Result<Estate, String> {
    assemble_scenario_as(inputs, sessions, hashes, layers, &positions(layers)).map_err(|r| r.text)
}

/// [`assemble_scenario`] with the label of each layer for the files of its
/// spans. The labels are unique. The error has the position of the layer
/// that is refused.
pub fn assemble_scenario_as(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
    labels: &[String],
) -> Result<Estate, Refused> {
    assemble_on(inputs, sessions, hashes, layers, labels, None)
}

/// [`assemble_scenario_as`] on the base `held` with the twin of the base,
/// or on a base that it builds.
fn assemble_on(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
    labels: &[String],
    held: Option<(&Base, &Twin)>,
) -> Result<Estate, Refused> {
    let unique: BTreeSet<&String> = labels.iter().collect();
    if labels.len() != layers.len() || unique.len() != labels.len() {
        return Err(Refused {
            layer: None,
            text: "the layers need one unique label each".into(),
        });
    }
    let at = std::cell::Cell::new(None);
    share_span_files(|| assemble_layers(inputs, sessions, hashes, layers, labels, &at, held))
        .map_err(|text| Refused {
            layer: at.get(),
            text,
        })
}

/// The base of the scenarios of a snapshot: the base pass with no
/// function.
pub struct Base {
    /// The cycle of the snapshot of a base of a store.
    cycle: Option<u64>,
    parts: BaseParts,
    facts: BTreeMap<String, DeviceFacts>,
    /// The inputs, the skipped devices and the session sections of the
    /// snapshot of a base of a store.
    read: Option<Read>,
}

impl Base {
    /// What each BGP calculation of the base pass reads, in the order of
    /// the calculations. The first calculation reads no BGP route of a
    /// round before.
    pub fn bgp_reads(&self) -> &[crate::bgp_build::Read] {
        self.parts
            .bgp
            .as_deref()
            .map_or(&[], |b| b.reads.as_slice())
    }
}

/// The inputs of the devices of a snapshot, the notes of the skipped
/// devices and the BGP session sections of each device.
type Read = (Vec<Input>, Vec<String>, BTreeMap<String, SessionSections>);

/// The parts of the base pass of a scenario that a scenario build reads.
struct BaseParts {
    tree_base: std::sync::Arc<crate::stp::Network>,
    gateways: std::sync::Arc<crate::scenario::fhrp::View>,
    links: BTreeMap<(String, String), Vec<(String, String)>>,
    ospf_ports: Vec<crate::session_check::OspfPort>,
    ospf_active: BTreeSet<(String, String)>,
    ospf_contradicted: BTreeSet<rsim_routing::ospf::build::ProcessKey>,
    bridge_ports: BTreeMap<SwitchPort, Membership>,
    access_ports: BTreeMap<SwitchPort, Membership>,
    channels: BTreeMap<(String, String), String>,
    member_links: BTreeMap<SwitchPort, SwitchPort>,
    capacities: BTreeMap<SwitchPort, iosxr::state::BundleCapacity>,
    channel_min_links: BTreeMap<(String, String), u32>,
    endpoints: BTreeMap<String, Vec<crate::links::Placed>>,
    unifi_routers: BTreeMap<String, unifi::RouterFacts>,
    unifi_behind: BTreeMap<String, unifi::BehindFacts>,
    pve_segments: BTreeMap<(String, rsim_core::BridgeDomainId), crate::links::VlanInfo>,
    pve_seen: SeenAddresses,
    vendors: BTreeMap<String, String>,
    guard: BTreeMap<String, Vec<rsim_guard::Row>>,
    unguarded: BTreeMap<String, BTreeMap<String, String>>,
    ospf_differs: OspfDifferences,
    ospf_guard: BTreeMap<String, Vec<rsim_guard::ospf::LsaRow>>,
    /// The tables of each VRF with a guard of each device.
    tables: BTreeMap<String, std::sync::Arc<BTreeMap<String, BaseVrf>>>,
    bgp: Option<std::sync::Arc<crate::bgp_build::BgpBuild>>,
    covered: std::sync::Arc<BTreeMap<String, Covered>>,
    parsed: std::sync::Arc<HeldParsed>,
    summaries: std::sync::Arc<HeldSummaries>,
    join: Option<std::sync::Arc<HeldJoin>>,
    lowerings: std::sync::Arc<HeldLowerings>,
    ospf: std::sync::Arc<Vec<Option<OspfBuild>>>,
}

impl BaseParts {
    /// A cost change cannot move traffic on a routed link or on the only
    /// bridge link between two otherwise isolated switches.
    fn channel_cost_matters(&self, end: &SwitchPort, vlan: u16) -> bool {
        if self.tree_base.configured_cost(end, vlan) {
            return false;
        }
        let carries = |port: &SwitchPort| {
            self.bridge_ports
                .get(port)
                .or_else(|| self.access_ports.get(port))
                .is_some_and(|vs| vs.as_ref().is_none_or(|vs| vs.contains(&vlan)))
        };
        let other_link = |port: &SwitchPort| {
            self.links
                .range((port.0.clone(), String::new())..)
                .take_while(|(p, _)| p.0 == port.0)
                .any(|(p, peers)| p != port && carries(p) && peers.iter().any(carries))
        };
        self.links.get(end).is_some_and(|peers| {
            // A downstream switch with only one bridge path sees a vPC
            // as one logical link. Its local cost cannot select a different
            // uplink. The two peer switches may have independent paths.
            if peers.len() > 1
                && self
                    .bridge_ports
                    .range((end.0.clone(), String::new())..)
                    .take_while(|(p, _)| p.0 == end.0)
                    .all(|(p, _)| p == end || !carries(p))
                && !other_link(end)
            {
                return false;
            }
            peers.iter().any(|peer| {
                carries(peer) && (peers.len() > 1 || other_link(end) || other_link(peer))
            })
        })
    }

    /// The parts of a base pass, and its functions.
    fn of(e: Estate) -> (BaseParts, TwinBuilder) {
        let parts = BaseParts {
            tree_base: e.tree_base,
            gateways: e.gateways,
            links: e.links,
            ospf_ports: e.ospf_ports,
            ospf_active: e.ospf_active,
            ospf_contradicted: e.ospf_contradicted,
            bridge_ports: e.bridge_ports,
            access_ports: e.access_ports,
            channels: e.channels,
            member_links: e.member_links,
            capacities: e.capacities,
            channel_min_links: e.channel_min_links,
            endpoints: e.endpoints,
            unifi_routers: e.unifi_routers,
            unifi_behind: e.unifi_behind,
            pve_segments: e.pve_segments,
            pve_seen: e.pve_seen,
            vendors: e.vendors,
            guard: e.guard,
            unguarded: e.unguarded,
            ospf_differs: e.ospf_differs,
            ospf_guard: e.ospf_guard,
            tables: e.base,
            bgp: e.bgp_routing.map(std::sync::Arc::new),
            covered: std::sync::Arc::new(e.covered),
            parsed: std::sync::Arc::new(e.parsed),
            summaries: std::sync::Arc::new(e.summaries),
            join: e.join,
            lowerings: std::sync::Arc::new(e.lowerings),
            ospf: std::sync::Arc::new(e.ospf_builds),
        };
        (parts, e.builder)
    }
}

/// Builds the base of the scenarios of a snapshot. `twin` is the twin of
/// [`build`] on the snapshot.
pub fn base(store: &Store, snap: &Snapshot, twin: &Twin) -> Result<Base, StoreError> {
    share_span_files(|| {
        let (inputs, skipped, sessions) = read(store, snap)?;
        let mut base = assemble_base(inputs.clone(), &sessions, twin);
        base.cycle = Some(snap.manifest.cycle);
        base.facts = facts::of_snapshot(store, snap)?;
        base.read = Some((inputs, skipped, sessions));
        Ok(base)
    })
}

/// Builds the base of the scenarios of the inputs. `twin` is the twin of
/// [`assemble_with`] on the inputs.
pub fn assemble_base(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    twin: &Twin,
) -> Base {
    let reuse = Reuse {
        share: Some(twin.shared_functions()),
        bgp: None,
        covered: None,
        parsed: None,
        summaries: None,
        join: None,
        lowerings: None,
        ospf: None,
        keep: true,
    };
    let (estate, _) = share_span_files(|| {
        assemble_pass(
            inputs,
            sessions,
            Plan::Base(BTreeSet::new()),
            &Patches::new(),
            reuse,
        )
    });
    let (parts, builder) = BaseParts::of(estate);
    // The filter check of a build on the base takes `twin` as the twin of
    // the base pass.
    debug_assert!(
        builder
            .build()
            .is_ok_and(|t| t.not_shared_with(twin).is_empty())
    );
    Base {
        cycle: None,
        parts,
        facts: BTreeMap::new(),
        read: None,
    }
}

/// [`build_scenario_as`] on the base `base` of the snapshot, which
/// [`base`] gives with the twin `twin`. The twin has the functions of
/// `twin` in place of its functions with the same identifier and content.
/// With no labels, the labels are the positions of the layers from 1.
pub fn build_scenario_on(
    base: &Base,
    twin: &Twin,
    store: &Store,
    snap: &Snapshot,
    layers: &[Layer],
    labels: Option<&[String]>,
) -> Result<Estate, ScenarioError> {
    let positions = positions(layers);
    let labels = labels.unwrap_or(&positions);
    if base.cycle != Some(snap.manifest.cycle) {
        return Err(ScenarioError::Layer(Refused {
            layer: None,
            text: "the base is of another snapshot".into(),
        }));
    }
    share_span_files(|| {
        let (inputs, skipped, sessions) = match &base.read {
            Some(r) => r.clone(),
            None => read(store, snap)?,
        };
        let hashes = section_hashes(snap);
        let held = Some((base, twin));
        let mut e = assemble_on(inputs, &sessions, &hashes, layers, labels, held)
            .map_err(ScenarioError::Layer)?;
        e.facts = base.facts.clone();
        for s in skipped {
            e.notes.entry("estate".into()).or_default().push(s);
        }
        Ok(e)
    })
}

/// [`assemble_scenario`] on the base `base` of the inputs, which
/// [`assemble_base`] gives with the twin `twin`. The twin has the functions
/// of `twin` in place of its functions with the same identifier and
/// content.
pub fn assemble_scenario_on(
    base: &Base,
    twin: &Twin,
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
) -> Result<Estate, String> {
    let labels = positions(layers);
    assemble_on(
        inputs,
        sessions,
        hashes,
        layers,
        &labels,
        Some((base, twin)),
    )
    .map_err(|r| r.text)
}

/// The hash of the config of each device in the manifest of a snapshot.
fn section_hashes(snap: &Snapshot) -> SectionHashes {
    snap.devices
        .iter()
        .filter_map(|(d, m)| {
            let entry = m.section(CONFIG)?;
            if entry.status != SectionStatus::Fresh {
                return None;
            }
            let blob = entry.blob?;
            Some(((d.clone(), CONFIG.to_string()), blob.to_string()))
        })
        .collect()
}

/// The build of [`assemble_scenario_as`]. `at` holds the position of the
/// layer that the build reads.
fn assemble_layers(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    hashes: &SectionHashes,
    layers: &[Layer],
    labels: &[String],
    at: &std::cell::Cell<Option<usize>>,
    held: Option<(&Base, &Twin)>,
) -> Result<Estate, String> {
    // The pass of the scenario takes the functions and the BGP results of
    // a held base.
    let reuse = Reuse {
        share: held.map(|(_, twin)| twin.shared_functions()),
        bgp: held.and_then(|(b, _)| b.parts.bgp.clone()),
        covered: held.map(|(b, _)| b.parts.covered.clone()),
        parsed: held.map(|(b, _)| b.parts.parsed.clone()),
        summaries: held.map(|(b, _)| b.parts.summaries.clone()),
        join: held.and_then(|(b, _)| b.parts.join.clone()),
        lowerings: held.map(|(b, _)| b.parts.lowerings.clone()),
        ospf: held.map(|(b, _)| b.parts.ospf.clone()),
        keep: false,
    };
    if layers.is_empty() {
        let plan = Plan::Snapshot;
        return Ok(assemble_pass(inputs, sessions, plan, &Patches::new(), reuse).0);
    }
    for (n, l) in layers.iter().enumerate() {
        at.set(Some(n));
        l.check()?;
    }
    at.set(None);
    let mut inputs = inputs;
    let mut own = None;
    let mut own_builder = None;
    let parts: &BaseParts = match held {
        Some((b, _)) => &b.parts,
        None => {
            let pass = assemble_pass(
                inputs.clone(),
                sessions,
                Plan::Base(BTreeSet::new()),
                &Patches::new(),
                Reuse::default(),
            );
            let (parts, builder) = BaseParts::of(pass.0);
            own_builder = Some(builder);
            own.insert(parts)
        }
    };
    let base = parts;
    let expanded = expand(layers, base, at)?;
    let flat: Vec<(usize, &Layer)> = expanded.iter().map(|(n, l)| (*n, l.as_ref())).collect();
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
            inputs.push(input);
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
                let s = inputs
                    .iter()
                    .find_map(|i| Stack::of(i, device))
                    .ok_or_else(|| format!("{l}: no config of {device}"))?;
                stacks.entry(device.to_string()).or_insert(s)
            }
        };
        let now = stack.texts.last().expect("a stack has the base config");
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
        stack.read(&candidate).map_err(|e| format!("{l}: {e}"))?;
        stack.texts.push(candidate);
        stack.layers.push((n, l.file(&labels[n])));
    }
    at.set(None);
    let mut bundles_changed = false;
    for (device, stack) in &stacks {
        let docs: Vec<Document> = stack
            .texts
            .iter()
            .map(|t| stack.read(t))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("the config of {device}: {e}"))?;
        let roots: Vec<&Stanza> = docs.iter().map(|d| &d.root).collect();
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
            if affects_routes && domains.contains(&ImpactDomain::L2Topology) {
                stp.source(device, *n);
                if d.leaves.iter().any(|path| {
                    preview::domains(stack.impact, path).len() == ImpactDomain::ALL.len()
                }) {
                    opaque_topology.insert(*n);
                }
            }
            if let Some(tunnel) = stack.tunnel
                && d.leaves.iter().any(|p| tunnel(roots[i], roots[i + 1], p))
            {
                tunnel_changed.insert(device.clone());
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
        for i in inputs.iter_mut() {
            if let Some((config, file)) = config_of(i, device) {
                *config = stack.texts.last().expect("a stack has a config").clone();
                *file = last.clone();
            }
        }
    }
    // Keep the original snapshot for guard comparison. Only membership,
    // thresholds and link placement come from the edited source pass.
    let mut edited = (bundles_changed
        && flat.iter().any(|(_, l)| {
            matches!(
                l,
                Layer::State(
                    StateOp::LinkDown { .. } | StateOp::LinkAdd { .. } | StateOp::DeviceDown { .. }
                )
            )
        }))
    .then(|| {
        BaseParts::of(
            assemble_pass(
                inputs.clone(),
                sessions,
                Plan::Base(added_devices.clone()),
                &patches,
                Reuse {
                    keep: false,
                    ..reuse.clone()
                },
            )
            .0,
        )
    });
    let effective = if let Some((now, _)) = &edited {
        topo.links.clone_from(&now.links);
        for (near, far) in &now.member_links {
            topo.links.insert(near.clone(), vec![far.clone()]);
        }
        now
    } else {
        parts
    };
    let spans: Vec<SourceSpan> = layers
        .iter()
        .zip(labels)
        .map(|(l, label)| l.span(label))
        .collect();
    let mut added: Vec<AddedLink> = Vec::new();
    for (n, l) in layers.iter().enumerate() {
        let Layer::State(StateOp::LinkAdd {
            device,
            interface,
            far_device,
            far_interface,
        }) = l
        else {
            continue;
        };
        at.set(Some(n));
        let near = (device.clone(), interface.clone());
        let far = (far_device.clone(), far_interface.clone());
        if near == far {
            return Err(format!("{l}: the 2 ends are the same interface"));
        }
        for end in [&near, &far] {
            device_exists(&topo, l, &end.0)?;
            if let Some((d, p)) = far_ends(&topo, end).into_iter().next() {
                return Err(format!("{l}: {}:{} has a link to {d}:{p}", end.0, end.1));
            }
            let key = effective
                .channels
                .get(end)
                .map(|p| (end.0.clone(), p.clone()));
            let key = key.as_ref().unwrap_or(end);
            if let Some(vlans) = effective
                .bridge_ports
                .get(key)
                .or_else(|| effective.access_ports.get(key))
            {
                stp.change(&end.0, vlans, true, n);
            }
        }
        topo.links
            .entry(near.clone())
            .or_default()
            .push(far.clone());
        topo.links
            .entry(far.clone())
            .or_default()
            .push(near.clone());
        added.push(AddedLink {
            layer: n,
            text: l.summary(),
            near,
            far,
            span: spans[n].clone(),
        });
    }
    let mut loss = layer_downs(
        &topo,
        &effective.channels,
        &effective.channel_min_links,
        &flat,
        at,
    )?;
    let mut uncertain = BTreeSet::new();
    let mut failed = Vec::new();
    for (port, &n) in &loss.partial {
        let Some(cap) = effective.capacities.get(port) else {
            continue;
        };
        match loss.downs.get(&port.0).and_then(|down| cap.survives(down)) {
            Some(true) => {}
            Some(false) => failed.push((port.clone(), n)),
            None => {
                uncertain.insert(port.clone());
                uncertain.extend(far_ends(&topo, port));
            }
        }
    }
    loss.take_channels_down(&topo, failed);
    at.set(None);
    let disabled: BTreeMap<_, _> = flat
        .iter()
        .filter_map(|(n, l)| match l {
            Layer::State(StateOp::DeviceDown { device }) => Some((device, *n)),
            _ => None,
        })
        .collect();
    // A logical port shared by a vPC pair loses carrier when its final
    // confirmed peer disappears. It stays live after losing one chassis.
    let mut shared_down = Vec::new();
    for (end, peers) in &effective.links {
        if peers.len() > 1
            && peers
                .iter()
                .all(|p| disabled.contains_key(&p.0) || loss.first.contains_key(p))
            && let Some(last) = peers
                .iter()
                .filter_map(|p| loss.first.get(p).or_else(|| disabled.get(&p.0)))
                .max()
        {
            shared_down.push((end.clone(), *last));
        }
    }
    loss.take_channels_down(&topo, shared_down);
    let Downs {
        downs,
        derived: far,
        partial,
        first,
    } = loss;
    let gone = |(d, p): &SwitchPort| {
        disabled.contains_key(d) || downs.get(d).is_some_and(|ports| ports.contains(p))
    };
    for (end, vlans) in &effective.bridge_ports {
        if let Some(&layer) = partial.get(end) {
            let affected = vlans.as_ref().map(|vs| {
                vs.iter()
                    .copied()
                    .filter(|&v| effective.channel_cost_matters(end, v))
                    .collect()
            });
            stp.change(&end.0, &affected, true, layer);
        }
        if gone(end)
            && effective
                .links
                .get(end)
                .is_none_or(|far| far.is_empty() || far.iter().any(gone))
            && let Some(&layer) = first.get(end).or_else(|| disabled.get(&end.0))
        {
            stp.change(&end.0, vlans, false, layer);
        }
    }
    let membership = |end: &SwitchPort| {
        effective
            .bridge_ports
            .get(end)
            .or_else(|| effective.access_ports.get(end))
    };
    for (end, peers) in &effective.links {
        if let Some(left) = membership(end) {
            for peer in peers {
                if let Some(right) = membership(peer) {
                    stp.link(&end.0, &peer.0, left, right);
                } else {
                    stp.routed_peer(&peer.0, &end.0);
                }
            }
        }
    }
    // Only a known membership can prove a VLAN lost its final port.
    // A surviving access port keeps the SVI up even if the bridge splits.
    let mut lost_vlans = BTreeMap::<String, BTreeSet<u16>>::new();
    for end in first.keys() {
        if let Some(Some(vlans)) = membership(end) {
            lost_vlans.entry(end.0.clone()).or_default().extend(vlans);
        }
    }
    for (end, member) in effective.bridge_ports.iter().chain(&effective.access_ports) {
        if let Some(lost) = lost_vlans.get_mut(&end.0)
            && !gone(end)
        {
            match member {
                Some(vlans) => lost.retain(|v| !vlans.contains(v)),
                None => lost.clear(),
            }
        }
    }
    lost_vlans.retain(|d, vlans| {
        !vlans.is_empty()
            && (edited.is_some() || !stacks.contains_key(d))
            && !added.iter().any(|a| &a.near.0 == d || &a.far.0 == d)
    });
    let named = flat
        .iter()
        .filter_map(|(n, l)| match l {
            Layer::State(StateOp::LinkDown { device, interface }) => {
                Some(((device.clone(), interface.clone()), *n))
            }
            _ => None,
        })
        .collect();
    let mut plan = ScenarioPlan {
        tree_base: parts.tree_base.clone(),
        gateways: parts.gateways.clone(),
        opaque_topology,
        stp,
        lost_vlans,
        named,
        spans: spans.clone(),
        base_bgp: parts.bgp.clone(),
        base_endpoints: parts.endpoints.clone(),
        base_unifi_routers: parts.unifi_routers.clone(),
        base_unifi_behind: parts.unifi_behind.clone(),
        base_pve_segments: parts.pve_segments.clone(),
        base_pve_seen: parts.pve_seen.clone(),
        base_contradicted: parts.ospf_contradicted.clone(),
        sourced: routing_sources,
        tunnel_changed,
        fhrp_changed,
        added,
        added_devices,
        ..ScenarioPlan::default()
    };
    let mut filter_notes: Vec<(String, String)> = Vec::new();
    if !filters.is_empty() {
        let build = |b: TwinBuilder, what: &str| {
            b.build().map_err(|errors| {
                let text: Vec<String> = errors.iter().map(ToString::to_string).collect();
                format!("the twin {what} does not build: {}", text.join("; "))
            })
        };
        let own_twin;
        let twin: &Twin = match (held, own_builder.take()) {
            (Some((_, twin)), _) => twin,
            (None, builder) => {
                own_twin = build(builder.unwrap_or_default(), "of the base")?;
                &own_twin
            }
        };
        let (source_bgp, source) = match edited.take() {
            Some((parts, builder)) => (parts.bgp, builder),
            None => {
                let estate = assemble_pass(
                    inputs.clone(),
                    sessions,
                    Plan::Base(plan.added_devices.clone()),
                    &patches,
                    Reuse {
                        keep: false,
                        ..reuse.clone()
                    },
                )
                .0;
                (estate.bgp_routing.map(std::sync::Arc::new), estate.builder)
            }
        };
        let now = build(source, "with the source layers")?;
        let rules = |d: &str| topo.vendors.get(d).and_then(|v| filter_rules(v));
        // True if the base config or a config after a layer of the device
        // has the word, or a config is not read.
        let word = |d: &str, word: &str| {
            let texts = |s: &Stack| {
                s.texts
                    .iter()
                    .any(|t| !matches!(s.read(t), Ok(doc) if !preview::has_word(&doc.root, word)))
            };
            match stacks.get(d) {
                Some(s) => texts(s),
                None => inputs
                    .iter()
                    .find_map(|i| Stack::of(i, d))
                    .is_none_or(|s| texts(&s)),
            }
        };
        let bfd = |d: &str, scope: &crate::session_check::BfdScope| {
            let texts = |s: &Stack| {
                s.texts
                    .iter()
                    .any(|t| matches!(s.read(t), Ok(doc) if stanza_has_bfd(&doc.root, scope)))
            };
            match stacks.get(d) {
                Some(s) => texts(s),
                None => inputs
                    .iter()
                    .find_map(|i| Stack::of(i, d))
                    .is_some_and(|s| texts(&s)),
            }
        };
        let no_tables = BTreeMap::new();
        let check = crate::session_check::Check {
            base: twin,
            now: &now,
            changed: &filters,
            igp: plan.base_bgp.as_ref().map_or(&no_tables, |b| &b.igp),
            now_igp: source_bgp.as_ref().map_or(&no_tables, |b| &b.igp),
            rules: &rules,
            word: &word,
            bfd: &bfd,
        };
        let sessions = plan
            .base_bgp
            .as_ref()
            .map(|b| &b.input.sessions[..])
            .unwrap_or_default();
        let mut checked = check.sessions(sessions);
        let new: Vec<rsim_routing::bgp::Session> = source_bgp
            .iter()
            .flat_map(|b| &b.input.sessions)
            .filter(|s| !sessions.contains(s))
            .cloned()
            .collect();
        let (new_checks, cleared) = check.new_sessions(&new);
        checked.extend(new_checks);
        plan.filters = checked;
        plan.cleared = cleared;
        plan.checked = filters
            .values()
            .find_map(|c| c.spans.first().cloned())
            .map(|span| (span, base.ospf_ports.clone()));
        for (version, adj_checks) in [
            (
                rsim_routing::ospf::Version::V2,
                check.adjacencies(&base.ospf_ports),
            ),
            (
                rsim_routing::ospf::Version::V3,
                check.adjacencies_v3(&base.ospf_ports, &base.links),
            ),
        ] {
            for a in adj_checks {
                if a.down {
                    for (device, interface) in &a.ends {
                        filter_notes.push((
                            device.clone(),
                            format!(
                                "ospf adjacency on {interface}: the filters of the scenario take it down"
                            ),
                        ));
                    }
                    plan.ospf.push(OspfEdit {
                        index: None,
                        layer: String::new(),
                        ends: a.ends,
                        up: false,
                        check: true,
                    });
                    continue;
                }
                let Some(span) = a.spans.first() else {
                    continue;
                };
                for (device, interface) in a.ends {
                    plan.ospf_gaps.push(OspfGap {
                        version: Some(version),
                        text: format!(
                            "adjacency on {interface}: session filters not decided: {}",
                            a.text
                        ),
                        device,
                        interface: Some(interface),
                        span: span.clone(),
                    });
                }
            }
        }
    }
    let mut overrides = crate::mtu::Mtus::new();
    for &(n, l) in &flat {
        let span = &spans[n];
        at.set(Some(n));
        match l {
            // The expansion leaves no macro.
            Layer::Source(_) | Layer::Macro(_) => {}
            Layer::State(StateOp::LinkDown { .. } | StateOp::LinkAdd { .. }) => {}
            Layer::State(StateOp::LinkOverride {
                device,
                interface,
                attribute,
            }) => {
                let key = (device.clone(), interface.clone());
                let far = far_ends(&topo, &key);
                if far.is_empty() {
                    return Err(format!("{l}: the interface has no link in the twin"));
                }
                let LinkAttribute::Mtu(bytes) = attribute;
                for end in std::iter::once(key).chain(far) {
                    plan.mtu.push((end.clone(), span.clone()));
                    plan.mtu_layers.insert(end.clone(), *bytes);
                    overrides.insert(
                        end,
                        crate::mtu::InterfaceMtu {
                            bytes: u64::from(*bytes),
                            span: span.clone(),
                            layer: true,
                        },
                    );
                }
            }
            Layer::State(StateOp::HaActive { device }) => {
                if !topo.vendors.contains_key(device) {
                    return Err(format!("{l}: no device {device} in the twin"));
                }
                return Err(format!("{l}: no HA pair of {device} in the twin"));
            }
            Layer::State(StateOp::DeviceDown { device }) => {
                plan.off.insert(device.clone());
            }
            Layer::State(StateOp::SessionDown(a) | StateOp::SessionUp(a)) => {
                let up = matches!(l, Layer::State(StateOp::SessionUp(_)));
                match a {
                    Adjacency::Bgp {
                        device,
                        vrf,
                        neighbor,
                    } => {
                        device_exists(&topo, l, device)?;
                        plan.sessions.push(crate::bgp_build::SessionEdit {
                            device: device.clone(),
                            vrf: vrf.clone(),
                            neighbor: *neighbor,
                            up,
                            layer: l.summary(),
                            index: n,
                        });
                    }
                    Adjacency::Ospf { device, interface } => plan.ospf.push(OspfEdit {
                        index: Some(n),
                        layer: l.summary(),
                        ends: ospf_ends(&topo, l, device, interface)?,
                        up,
                        check: false,
                    }),
                }
            }
            Layer::State(StateOp::ExternalRoute(r)) => {
                device_exists(&topo, l, &r.device)?;
                plan.routes.push(crate::bgp_build::RouteEdit {
                    route: r.clone(),
                    layer: l.summary(),
                    index: n,
                    span: span.clone(),
                });
            }
            Layer::Semantic(SemanticPatch::OspfCost {
                device,
                interface,
                cost,
            }) => {
                device_exists(&topo, l, device)?;
                plan.costs.push(CostEdit {
                    index: n,
                    layer: l.summary(),
                    end: (device.clone(), interface.clone()),
                    cost: *cost,
                });
            }
            Layer::Semantic(SemanticPatch::BgpGracefulShutdown {
                device,
                vrf,
                neighbor,
            }) => {
                device_exists(&topo, l, device)?;
                plan.graceful.push(crate::bgp_build::GracefulEdit {
                    device: device.clone(),
                    vrf: vrf.clone(),
                    neighbor: *neighbor,
                    layer: l.summary(),
                    index: n,
                    span: span.clone(),
                });
            }
        }
    }
    at.set(None);
    // A link-override layer on an OSPF interface can change the OSPF
    // adjacencies of its segment.
    let routing = !plan.sourced.is_empty()
        || !plan.filters.is_empty()
        || !plan.cleared.is_empty()
        || !plan.ospf.is_empty()
        || !plan.ospf_gaps.is_empty()
        || flat.iter().any(|(_, l)| {
            !matches!(
                l,
                Layer::Source(_)
                    | Layer::State(StateOp::LinkOverride { .. } | StateOp::HaActive { .. })
            )
        })
        || plan
            .mtu
            .iter()
            .any(|(end, _)| base.ospf_active.contains(end));
    plan.devices = topo
        .vendors
        .keys()
        .map(|d| {
            (
                d.clone(),
                DeviceScenario {
                    base: base.tables.get(d).cloned().unwrap_or_default(),
                    down: downs.get(d).cloned().unwrap_or_default(),
                    far: far.get(d).cloned().unwrap_or_default(),
                    uncertain: BTreeSet::new(),
                    spans: spans.clone(),
                    stp: crate::scenario::StpChange::default(),
                    added_device: plan.added_devices.contains(d),
                    routing,
                    ospf_differs: base.ospf_differs.get(d).cloned().unwrap_or_default(),
                    ospf_cost_conflicts: Default::default(),
                },
            )
        })
        .collect();
    for (device, port) in partial.keys() {
        if uncertain.contains(&(device.clone(), port.clone()))
            && let Some(change) = plan.devices.get_mut(device)
        {
            change.uncertain.insert(port.clone());
        }
        if let Some(change) = plan.devices.get_mut(device)
            && base
                .bridge_ports
                .contains_key(&(device.clone(), port.clone()))
        {
            change.stp.ports_mut().reduced.insert(port.clone());
        }
    }
    plan.partial = partial;
    let (mut e, missing) = assemble_pass(
        inputs,
        sessions,
        Plan::Scenario(Box::new(plan)),
        &patches,
        reuse,
    );
    if !missing.is_empty() {
        at.set(missing.iter().find_map(|m| m.0));
        let texts: Vec<String> = missing.into_iter().map(|m| m.1).collect();
        return Err(texts.join("; "));
    }
    let (guard, ospf_guard, unguarded) = match (held, own) {
        (Some((b, _)), _) => (
            b.parts.guard.clone(),
            b.parts.ospf_guard.clone(),
            b.parts.unguarded.clone(),
        ),
        (None, Some(parts)) => (parts.guard, parts.ospf_guard, parts.unguarded),
        (None, None) => Default::default(),
    };
    (e.guard, e.ospf_guard) = (guard, ospf_guard);
    // The VRFs of the base, and of each lowering of this pass.
    for (d, vrfs) in std::mem::replace(&mut e.unguarded, unguarded) {
        e.unguarded.entry(d).or_default().extend(vrfs);
    }
    crate::mtu::attach(&mut e.builder, |d, i| {
        overrides
            .get(&(d.to_string(), i.to_string()))
            .map(|m| m.bytes)
    });
    e.mtu.extend(overrides);
    for (device, note) in filter_notes {
        e.notes.entry(device).or_default().push(note);
    }
    for (device, stack) in &stacks {
        let (Some(map), Some(cov)) = (patches.get(device), e.coverage.get(device)) else {
            continue;
        };
        for (first, last, path) in &cov.at {
            let owner = (*first..=*last).filter_map(|n| map.owner.get(&n)).max();
            let layer = owner.and_then(|i| stack.layers.get(*i));
            if let Some(p) = layer.and_then(|(n, _)| previews.get_mut(n)) {
                p.unhandled_lines.push(UnhandledLine {
                    line: *first,
                    path: path.clone(),
                });
            }
        }
    }
    e.source_changes = patches.keys().cloned().collect();
    e.previews = previews.into_values().collect();
    Ok(e)
}

/// The config and the file of the config of the input of `device`, of a
/// vendor with source layers.
fn config_of<'a>(i: &'a mut Input, device: &str) -> Option<(&'a mut Vec<u8>, &'a mut String)> {
    match i {
        Input::Vyos {
            name, config, file, ..
        }
        | Input::Nxos {
            name, config, file, ..
        }
        | Input::Iosxr {
            name, config, file, ..
        }
        | Input::Iosxe {
            name, config, file, ..
        } if name == device => Some((config, file)),
        _ => None,
    }
}

/// The rules of the filters of a vendor with source layers.
fn filter_rules(vendor: &str) -> Option<&'static FilterRules> {
    match vendor {
        "vyos" => Some(&vyos::profile::FILTERS),
        "nxos" => Some(&nxos::profile::FILTERS),
        "iosxr" => Some(&iosxr::profile::FILTERS),
        "iosxe" => Some(&iosxe::profile::FILTERS),
        _ => None,
    }
}

/// The mask of the path of a stanza.
#[derive(Clone, Copy)]
enum Mask {
    /// The mask of each key, a line of an indented config.
    Line(fn(&str) -> String),
    Path(fn(&[String]) -> Vec<String>),
}

impl Mask {
    fn path(self, keys: &[String]) -> Vec<String> {
        match self {
            Mask::Line(m) => keys.iter().map(|k| m(k)).collect(),
            Mask::Path(m) => m(keys),
        }
    }
}

/// A test of a stanza path with the config before and after a layer.
type TunnelTest = fn(&Stanza, &Stanza, &[String]) -> bool;

/// The config of a device after each of its source layers.
struct Stack {
    format: Format,
    /// The reader and the merge rules of an indented config. A JSON config
    /// has none.
    rules: Option<(patch::Reader, &'static patch::MergeRules)>,
    mask: Mask,
    impact: &'static ImpactTable,
    filters: &'static FilterRules,
    /// The test of a stanza that sets a VXLAN tunnel end, with the config
    /// before and after a layer.
    tunnel: Option<TunnelTest>,
    /// The file of the base config.
    file: String,
    /// The base config, then the config after each layer.
    texts: Vec<Vec<u8>>,
    /// The position in the scenario, from 0, and the file of each layer.
    layers: Vec<(usize, String)>,
    /// True after a replace-section layer.
    replaced: bool,
}

impl Stack {
    /// The stack of the input of `device`, with its base config.
    fn of(i: &Input, device: &str) -> Option<Stack> {
        let tunnel =
            matches!(i, Input::Nxos { .. }).then_some(nxos::profile::tunnel_stanza as TunnelTest);
        let (format, rules, mask, impact, filters, config, file) = match i {
            Input::Vyos {
                name, config, file, ..
            } if name == device => (
                Format::Json,
                None,
                Mask::Path(vyos::mask::path),
                vyos::profile::IMPACT,
                &vyos::profile::FILTERS,
                config,
                file,
            ),
            Input::Nxos {
                name, config, file, ..
            } if name == device => (
                Format::Text,
                Some((nxos::read_text as patch::Reader, &nxos::profile::MERGE)),
                Mask::Line(nxos::mask),
                nxos::profile::IMPACT,
                &nxos::profile::FILTERS,
                config,
                file,
            ),
            Input::Iosxr {
                name, config, file, ..
            } if name == device => (
                Format::Text,
                Some((iosxr::read_text as patch::Reader, &iosxr::profile::MERGE)),
                Mask::Line(iosxr::mask),
                iosxr::profile::IMPACT,
                &iosxr::profile::FILTERS,
                config,
                file,
            ),
            Input::Iosxe {
                name, config, file, ..
            } if name == device => (
                Format::Text,
                Some((iosxe::read_text as patch::Reader, &iosxe::profile::MERGE)),
                Mask::Line(iosxe::mask),
                iosxe::profile::IMPACT,
                &iosxe::profile::FILTERS,
                config,
                file,
            ),
            _ => return None,
        };
        Some(Stack {
            format,
            rules,
            mask,
            impact,
            filters,
            tunnel,
            file: file.clone(),
            texts: vec![config.clone()],
            layers: Vec::new(),
            replaced: false,
        })
    }

    fn read(&self, bytes: &[u8]) -> Result<Document, String> {
        match self.rules {
            Some((read, rules)) => {
                let mut doc = read(bytes);
                rules.comparison_keys(&mut doc);
                Ok(doc)
            }
            None => read_json(bytes),
        }
    }
}

/// Refuses a layer on a device that is not in the twin.
fn device_exists(topo: &Topology, l: &Layer, d: &str) -> Result<(), String> {
    if topo.vendors.contains_key(d) {
        Ok(())
    } else {
        Err(format!("{l}: no device {d} in the twin"))
    }
}

/// The far ends of the links of a port in the scenario, with the ports
/// that have the port as their far end.
fn far_ends(topo: &Topology, key: &(String, String)) -> BTreeSet<(String, String)> {
    let mut far: BTreeSet<(String, String)> =
        topo.links.get(key).into_iter().flatten().cloned().collect();
    for (end, ends) in &topo.links {
        if ends.contains(key) {
            far.insert(end.clone());
        }
    }
    far
}

/// The 2 ends of the link of the interface of an OSPF adjacency layer. The
/// interface must have one link, and its far end one link.
fn ospf_ends(
    base: &Topology,
    l: &Layer,
    device: &str,
    interface: &str,
) -> Result<[(String, String); 2], String> {
    device_exists(base, l, device)?;
    let near = (device.to_string(), interface.to_string());
    let far = far_ends(base, &near);
    let mut ends = far.iter();
    let (Some(end), None) = (ends.next(), ends.next()) else {
        return Err(format!(
            "{l}: the interface has {} far ends, and the layer needs 1",
            far.len()
        ));
    };
    device_exists(base, l, &end.0)?;
    let back = far_ends(base, end).len();
    if back != 1 {
        return Err(format!(
            "{l}: the far end {}:{} has {back} far ends, and the layer needs 1",
            end.0, end.1
        ));
    }
    Ok([near, end.clone()])
}

/// The layers with each macro as its state layers and semantic layers on
/// the base, each with the position of its layer in the scenario.
///
/// - `drain-device` gives the cost [`OSPF_COST_MAX`] on each OSPF interface
///   of the device that is up and not passive in the base, and a
///   `bgp-graceful-shutdown` layer for each BGP neighbour of the device
///   that is not shut down in the base. Active sessions stay up.
/// - `fail-selector devices` gives a device-down layer for each device.
/// - `fail-selector links` gives a link-down layer for each port of the
///   first device with a far end on the second device.
///
/// A macro with a device that the base does not have, and a macro that
/// gives no layer, are refused. `drain-device` is refused for a device with
/// a source layer in the scenario and in a scenario with a session-up
/// layer, and `fail-selector links` for 2 devices that a link-add layer of
/// the scenario joins.
fn expand<'a>(
    layers: &'a [Layer],
    base: &BaseParts,
    at: &std::cell::Cell<Option<usize>>,
) -> Result<Vec<(usize, std::borrow::Cow<'a, Layer>)>, String> {
    use std::borrow::Cow;
    let mut out: Vec<(usize, Cow<Layer>)> = Vec::new();
    for (n, l) in layers.iter().enumerate() {
        let Layer::Macro(m) = l else {
            out.push((n, Cow::Borrowed(l)));
            continue;
        };
        at.set(Some(n));
        let known = |d: &str| {
            if base.vendors.contains_key(d) {
                Ok(())
            } else {
                Err(format!("{l}: no device {d} in the base of the scenario"))
            }
        };
        let mut add = |layer: Layer| out.push((n, Cow::Owned(layer)));
        match m {
            Macro::DrainDevice { device } => {
                known(device)?;
                let source = |x: &Layer| matches!(x, Layer::Source(p) if p.target().0 == device);
                if layers.iter().any(source) {
                    return Err(format!(
                        "{l}: a source layer of the scenario changes the config of {device}"
                    ));
                }
                let up = |x: &Layer| matches!(x, Layer::State(StateOp::SessionUp(_)));
                if layers.iter().any(up) {
                    return Err(format!("{l}: the scenario has a session-up layer"));
                }
                let Some(bgp) = &base.bgp else {
                    return Err(format!("{l}: the base has no BGP calculation"));
                };
                let interfaces: Vec<&String> = base
                    .ospf_active
                    .iter()
                    .filter(|(d, _)| d == device)
                    .map(|(_, i)| i)
                    .collect();
                let neighbors: BTreeSet<(&String, IpAddr)> = bgp
                    .input
                    .processes
                    .iter()
                    .filter(|p| &p.device == device)
                    .flat_map(|p| {
                        let open = p.neighbors.iter().filter(|(_, n)| !n.shutdown);
                        open.map(move |(a, _)| (&p.vrf, *a))
                    })
                    .collect();
                if interfaces.is_empty() && neighbors.is_empty() {
                    return Err(format!(
                        "{l}: {device} has no OSPF interface and no BGP neighbour in the base"
                    ));
                }
                for interface in interfaces {
                    add(Layer::Semantic(SemanticPatch::OspfCost {
                        device: device.clone(),
                        interface: interface.clone(),
                        cost: OSPF_COST_MAX,
                    }));
                }
                for (vrf, neighbor) in neighbors {
                    add(Layer::Semantic(SemanticPatch::BgpGracefulShutdown {
                        device: device.clone(),
                        vrf: vrf.clone(),
                        neighbor,
                    }));
                }
            }
            Macro::FailDevices { devices } => {
                for device in devices {
                    known(device)?;
                    add(Layer::State(StateOp::DeviceDown {
                        device: device.clone(),
                    }));
                }
            }
            Macro::FailLinks { a, b } => {
                known(a)?;
                known(b)?;
                let joins = |x: &Layer| {
                    let Layer::State(StateOp::LinkAdd {
                        device, far_device, ..
                    }) = x
                    else {
                        return false;
                    };
                    (device == a && far_device == b) || (device == b && far_device == a)
                };
                if layers.iter().any(joins) {
                    return Err(format!(
                        "{l}: a link-add layer of the scenario joins {a} and {b}"
                    ));
                }
                let mut ports: BTreeSet<&String> = BTreeSet::new();
                for (end, ends) in &base.links {
                    if &end.0 == a && ends.iter().any(|e| &e.0 == b) {
                        ports.insert(&end.1);
                    }
                    if &end.0 == b {
                        ports.extend(ends.iter().filter(|e| &e.0 == a).map(|e| &e.1));
                    }
                }
                if ports.is_empty() {
                    return Err(format!("{l}: no link between {a} and {b} in the base"));
                }
                for interface in ports {
                    add(Layer::State(StateOp::LinkDown {
                        device: a.clone(),
                        interface: interface.clone(),
                    }));
                }
            }
        }
    }
    at.set(None);
    Ok(out)
}

/// The interfaces that the layers of a scenario take down.
struct Downs {
    /// The layer that first takes down each port.
    first: BTreeMap<SwitchPort, usize>,
    /// The down interfaces of each device.
    downs: BTreeMap<String, BTreeSet<String>>,
    /// The far sub-interfaces of `downs` that no layer names, by device.
    derived: BTreeMap<String, BTreeSet<String>>,
    /// The port channels with a down member and a member that is up, and
    /// the far ends of their links, each with the position of the first
    /// layer that takes down a member.
    partial: BTreeMap<(String, String), usize>,
}

/// The down interfaces of each device of the layers: the interface of a
/// link-down layer, and the far end of each link of the interface in the
/// base, with the links that name the interface as their far end. A
/// sub-interface, for example `eth1.10`, with no link of its own or with
/// only the far ends of the links of its interface, is a VLAN on the trunk
/// of its interface. It takes down the sub-interface with the same number
/// of each far end on a device of a vendor with a route calculation, for
/// example `eth3.10`, and no port of another far device. The far
/// sub-interfaces that no layer names are in [`Downs::derived`]. A
/// device-down layer gives the far end of each link of the device. A far
/// port with 2 or more peers stays up through the other peers.
///
/// `channels` holds the port channel of each member port. A port channel
/// whose members are each down is down, with the far end of each of its
/// links. A port channel with a down member and a member that is up is in
/// [`Downs::partial`], with the far end of each of its links.
fn layer_downs(
    base: &Topology,
    channels: &BTreeMap<(String, String), String>,
    min_links: &BTreeMap<(String, String), u32>,
    layers: &[(usize, &Layer)],
    at: &std::cell::Cell<Option<usize>>,
) -> Result<Downs, String> {
    let mut downs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut derived: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // The position of the first layer that takes down each port.
    let mut first: BTreeMap<(String, String), usize> = BTreeMap::new();
    let far_of = |key: &(String, String)| -> BTreeSet<(String, String)> {
        let mut far = far_ends(base, key);
        far.retain(|f| base.links.get(f).is_none_or(|ends| ends.len() <= 1));
        far
    };
    let mut named: BTreeSet<(&str, &str)> = BTreeSet::new();
    for &(n, l) in layers {
        at.set(Some(n));
        let mut add = |d: String, port: String| {
            first.entry((d.clone(), port.clone())).or_insert(n);
            downs.entry(d).or_default().insert(port);
        };
        match l {
            Layer::State(StateOp::LinkDown { device, interface }) => {
                named.insert((device, interface));
                device_exists(base, l, device)?;
                let key = (device.clone(), interface.clone());
                // A failed logical leg also loses its proven physical
                // cables. The remote shared channel may keep other legs.
                for (member, group) in channels {
                    if &member.0 == device
                        && group == interface
                        && let Some(peers) = base.links.get(member)
                    {
                        for (d, port) in peers {
                            add(d.clone(), port.clone());
                        }
                    }
                }
                let mut far = far_of(&key);
                let vlan = interface
                    .rsplit_once('.')
                    .map(|(port, number)| (far_of(&(device.clone(), port.to_string())), number));
                if let Some((trunk, number)) = vlan
                    && (far.is_empty() || (!trunk.is_empty() && far.is_subset(&trunk)))
                {
                    far.clear();
                    for (d, p) in trunk {
                        let routed = base
                            .vendors
                            .get(&d)
                            .is_some_and(|v| crate::scenario::VENDORS.contains(&v.as_str()));
                        if !routed {
                            continue;
                        }
                        let sub = format!("{p}.{number}");
                        derived.entry(d.clone()).or_default().insert(sub.clone());
                        far.insert((d, sub));
                    }
                }
                add(device.clone(), interface.clone());
                for (d, port) in far {
                    device_exists(base, l, &d)?;
                    add(d, port);
                }
            }
            Layer::State(StateOp::DeviceDown { device }) => {
                device_exists(base, l, device)?;
                let ports: BTreeSet<(String, String)> = base
                    .links
                    .iter()
                    .flat_map(|(end, ends)| std::iter::once(end).chain(ends))
                    .filter(|end| &end.0 == device)
                    .cloned()
                    .collect();
                for port in ports {
                    for (d, far) in far_of(&port) {
                        device_exists(base, l, &d)?;
                        add(d, far);
                    }
                }
            }
            _ => {}
        }
    }
    at.set(None);
    for (d, subs) in &mut derived {
        subs.retain(|s| !named.contains(&(d.as_str(), s.as_str())));
    }
    // The members of each port channel, by device and port channel.
    let mut members: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for ((d, member), channel) in channels {
        members
            .entry((d.as_str(), channel.as_str()))
            .or_default()
            .insert(member.as_str());
    }
    let mut gone: Vec<((String, String), usize)> = Vec::new();
    let mut partial: BTreeMap<(String, String), usize> = BTreeMap::new();
    for ((d, channel), ms) in &members {
        let Some(down) = downs.get(*d) else {
            continue;
        };
        if down.contains(*channel) {
            continue;
        }
        let Some(n) = ms
            .iter()
            .filter_map(|m| first.get(&(d.to_string(), m.to_string())))
            .min()
            .copied()
        else {
            continue;
        };
        let key = (d.to_string(), channel.to_string());
        let up_count = ms.iter().filter(|m| !down.contains(**m)).count();
        let req = min_links.get(&key).copied().unwrap_or(1) as usize;
        if up_count == 0 || up_count < req {
            gone.push((key, n));
        } else {
            // The loss of a cable to one chassis does not reduce a
            // different chassis's bundle. On a shared port the physical
            // pairing, when known, already removes the actual far member.
            let peers = far_ends(base, &key);
            let one = (peers.len() == 1).then_some(peers).into_iter().flatten();
            for port in std::iter::once(key.clone()).chain(one) {
                let first_loss = partial.entry(port).or_insert(n);
                *first_loss = (*first_loss).min(n);
            }
        }
    }
    let mut loss = Downs {
        first,
        downs,
        derived,
        partial,
    };
    loss.take_channels_down(base, gone);
    Ok(loss)
}

impl Downs {
    fn take_channels_down(&mut self, base: &Topology, gone: Vec<(SwitchPort, usize)>) {
        for (key, n) in gone {
            let mut lost = far_ends(base, &key);
            lost.retain(|f| base.links.get(f).is_none_or(|ends| ends.len() <= 1));
            lost.insert(key);
            for (d, port) in lost {
                self.first.entry((d.clone(), port.clone())).or_insert(n);
                self.downs.entry(d).or_default().insert(port);
            }
        }
        self.partial.retain(|(device, name), _| {
            !self
                .downs
                .get(device)
                .is_some_and(|ports| ports.contains(name))
        });
    }
}

/// A missing entry is a routed interface with no known bridge. A mapped
/// interface with no island has an unproven bridge path.
pub(crate) type BridgeEnds = BTreeMap<SwitchPort, Option<(u16, String)>>;

/// Two routers can be collected without discovery. Each must actually
/// select a gateway owned by the opposite interface in this VRF. This
/// establishes a routed next hop, never a cable or a shared VLAN.
fn reciprocal_gateways(
    interfaces: &BTreeMap<String, InterfaceAddresses>,
    owners: &crate::bgp_build::GatewayOwners,
    selected: &BTreeSet<(String, String, String, IpAddr)>,
    summaries: &BTreeMap<String, Summary>,
    links: &BTreeMap<SwitchPort, Vec<SwitchPort>>,
    bridges: &BridgeEnds,
) -> crate::bgp_build::GatewayPaths {
    let mut discovered = BTreeSet::new();
    for (device, summary) in summaries {
        for row in &summary.neighbours {
            let port = summary.names.resolve(&row.port);
            let name = summary.channel.get(&port).unwrap_or(&port);
            discovered.insert((device.clone(), name.clone()));
        }
    }
    let unmapped = |key: &SwitchPort| {
        !links.contains_key(key) && !bridges.contains_key(key) && !discovered.contains(key)
    };
    let mut paths = crate::bgp_build::GatewayPaths::new();
    for (device, vrf, port, gateway) in selected {
        let here = (device.clone(), port.clone());
        let Some(Some(far)) = owners.get(&(vrf.clone(), *gateway)) else {
            continue;
        };
        if far.0 == *device || !unmapped(&here) || !unmapped(far) {
            continue;
        }
        let Some((local_vrf, addresses)) = interfaces.get(device).and_then(|i| i.get(port)) else {
            continue;
        };
        if vrf == local_vrf
            && addresses.iter().any(|&a| {
                a.is_ipv4() == gateway.is_ipv4()
                    && owners.get(&(vrf.clone(), a)).and_then(Option::as_ref) == Some(&here)
                    && selected.contains(&(far.0.clone(), vrf.clone(), far.1.clone(), a))
            })
        {
            paths.insert((here, *gateway), far.clone());
        }
    }
    paths
}

fn bridge_attachments(
    plan: &Plan,
    base: &crate::stp::Network,
    summaries: &BTreeMap<String, Summary>,
    joined: &crate::links::Joined,
    svis: &BTreeSet<(u16, String)>,
) -> BridgeEnds {
    let island = |device: &str, vlan: u16, port: Option<&str>| {
        if let Plan::Scenario(sc) = plan {
            if let Some(change) = sc.devices.get(device).filter(|c| c.stp.has(vlan)) {
                let tree = change.stp.tree(vlan)?.as_ref().ok()?;
                if let Some(name) = port
                    && !tree
                        .routed
                        .contains_key(&(device.to_owned(), name.to_owned()))
                {
                    return None;
                }
                return change.stp.island(vlan);
            }
            return sc.tree_base.island(device, vlan, port);
        }
        base.island(device, vlan, port)
    };
    let mut ends = BridgeEnds::new();
    for (vlan, device) in svis {
        ends.insert(
            (device.clone(), format!("Vlan{vlan}")),
            island(device, *vlan, None),
        );
    }
    for (device, sum) in summaries {
        let Some(ext) = joined.devices.get(device) else {
            continue;
        };
        for a in &sum.port_addresses {
            let Some(peers) = ext.peers.get(&a.port) else {
                continue;
            };
            let Some(interface) = a.interface.as_ref() else {
                continue;
            };
            for peer in peers {
                let (switch, port) = &peer.far;
                let Some(membership) = summaries.get(switch).and_then(|s| s.ports.get(port)) else {
                    continue;
                };
                let id = membership
                    .as_ref()
                    .filter(|_| peers.len() == 1)
                    .and_then(|p| match a.vlan {
                        None => p.native,
                        Some(tag) => p.tagged.contains(&tag).then_some(tag),
                    })
                    .and_then(|vlan| island(switch, vlan, Some(port)));
                ends.entry((device.clone(), interface.clone()))
                    .and_modify(|prior| {
                        if *prior != id {
                            *prior = None
                        }
                    })
                    .or_insert(id);
            }
        }
    }
    ends
}

/// The OSPF neighbour or selected OSPF gateway of an interface corroborates
/// its attachment when the collector has no cable mapping.
type OspfPeers = BTreeSet<(String, String, String, IpAddr)>;

/// A peer can be identified by router ID alone in an FRR neighbour row.
/// Bind it to this process and port through the local router LSA. OSPFv3
/// uses interface IDs, not the global addresses of the link.
fn observed_router_ids(
    db: &rsim_routing::ospf::Database,
) -> BTreeMap<(rsim_routing::ospf::AreaId, String), BTreeSet<rsim_routing::ospf::RouterId>> {
    use rsim_routing::ospf::{Body, LinkKind, Version};
    let mut result = BTreeMap::new();
    for lsa in db
        .iter_lsas()
        .filter(|l| Some(l.adv_router) == db.router_id)
    {
        let (Some(area), Body::Router { links }) = (lsa.area, &lsa.body) else {
            continue;
        };
        for link in links.iter().filter(|l| l.kind == LinkKind::PointToPoint) {
            let mut matching = db.interfaces.iter().filter(|i| {
                i.area == Some(area)
                    && match db.version {
                        Version::V2 => link.data.is_some_and(|a| {
                            i.address
                                .is_some_and(|(address, _)| address == IpAddr::V4(a))
                        }),
                        Version::V3 => {
                            link.interface_id.is_some() && link.interface_id == i.interface_id
                        }
                    }
            });
            let Some(port) = matching.next() else {
                continue;
            };
            if matching.next().is_none()
                && db.neighbors.iter().any(|n| {
                    n.router_id == link.id
                        && n.state.is_some()
                        && neighbour_up(n.state.as_deref())
                        && n.interface.as_ref().is_none_or(|i| i == &port.name)
                })
            {
                result
                    .entry((area, port.name.clone()))
                    .or_insert_with(BTreeSet::new)
                    .insert(link.id);
            }
        }
    }
    result
}

/// A single tagged trunk with no alternate VLAN port can corroborate an
/// observed SVI peer even when neither switch supplies a tree. A known
/// tree, a changed tree or any unplaced port precludes this inference.
fn single_svi_trunks(
    plan: &Plan,
    base: &crate::stp::Network,
    summaries: &BTreeMap<String, Summary>,
    joined: &crate::links::Joined,
    svis: &BTreeSet<(u16, String)>,
) -> BTreeMap<SwitchPort, SwitchPort> {
    let mut result = BTreeMap::new();
    for (vlan, device) in svis {
        let tree = match plan {
            Plan::Scenario(sc) => {
                if sc.devices.get(device).is_some_and(|d| d.stp.has(*vlan)) {
                    continue;
                }
                &*sc.tree_base
            }
            _ => base,
        };
        if tree.observed(device) {
            continue;
        }
        let Some(summary) = summaries.get(device) else {
            continue;
        };
        let mut ports = summary.ports.iter().filter(|(_, vlans)| {
            vlans
                .as_ref()
                .is_none_or(|v| v.native == Some(*vlan) || v.tagged.contains(vlan))
        });
        let Some((name, Some(member))) = ports.next() else {
            continue;
        };
        if !member.tagged.contains(vlan) || ports.next().is_some() {
            continue;
        }
        let Some([peer]) = joined
            .devices
            .get(device)
            .and_then(|d| d.peers.get(name))
            .map(Vec::as_slice)
        else {
            continue;
        };
        let far = &peer.far.0;
        if svis.contains(&(*vlan, far.clone())) {
            let interface = format!("Vlan{vlan}");
            result.insert(
                (device.clone(), interface.clone()),
                (far.clone(), interface),
            );
        }
    }
    result
}

struct OspfEnd {
    key: SwitchPort,
    address: IpAddr,
    rid: Option<rsim_routing::ospf::RouterId>,
    neighbors: BTreeSet<rsim_routing::ospf::RouterId>,
}

fn check_bridge_adjacencies(
    bridges: &BridgeEnds,
    observed: &OspfPeers,
    collected: &BTreeMap<String, crate::ospf::DeviceOspf>,
    trunks: &BTreeMap<SwitchPort, SwitchPort>,
    joined: &crate::links::Joined,
    routers: &mut BTreeMap<String, rsim_routing::ospf::build::RouterInput>,
) {
    let mut segments = BTreeMap::new();
    for (device, router) in routers.iter() {
        for process in &router.config.processes {
            let scope = (
                process.vrf.clone(),
                process.version,
                process.process.clone(),
            );
            let rid = process
                .router_id
                .or_else(|| router.collected.get(&scope)?.router_id);
            let database = collected
                .get(device)
                .filter(|o| o.neighbor_tables.contains(&scope))
                .and_then(|o| {
                    o.databases.iter().find(|db| {
                        db.vrf == process.vrf
                            && db.version == process.version
                            && db.process == process.process
                            && db.router_id == rid
                    })
                });
            let mut ids = database.map(observed_router_ids).unwrap_or_default();
            if let Some(db) = database {
                for n in db
                    .neighbors
                    .iter()
                    .filter(|n| neighbour_up(n.state.as_deref()))
                {
                    if let Some(name) = &n.interface
                        && let Some(iface) = process.interfaces.iter().find(|f| f.name == *name)
                    {
                        ids.entry((iface.area, name.clone()))
                            .or_default()
                            .insert(n.router_id);
                    }
                }
            }

            for iface in &process.interfaces {
                if !iface.up
                    || iface.passive
                    || iface.loopback
                    || router.added_links.contains_key(&iface.name)
                {
                    continue;
                }
                let Some((addr, len)) = iface.address else {
                    continue;
                };
                if len > if addr.is_ipv4() { 32 } else { 128 } {
                    continue;
                }
                let key = (
                    process.vrf.clone(),
                    process.version,
                    iface.area,
                    iface.network,
                    Prefix::new(addr, len),
                );
                segments.entry(key).or_insert_with(Vec::new).push(OspfEnd {
                    key: (device.clone(), iface.name.clone()),
                    address: addr,
                    rid,
                    neighbors: ids
                        .get(&(iface.area, iface.name.clone()))
                        .cloned()
                        .unwrap_or_default(),
                });
            }
        }
    }
    for ((vrf, version, _, _, prefix), ends) in segments {
        // A proven bridge can carry an adjacency between different local
        // VRF names. Keep the mapping even for a singleton in this VRF.
        for end in &ends {
            let (device, name) = &end.key;
            let Some(input) = routers.get_mut(device) else {
                continue;
            };
            if let Some(Some(island)) = bridges.get(&end.key) {
                input
                    .bridge_islands
                    .insert((version, name.clone()), island.clone());
            }
            if !end.neighbors.is_empty() {
                input
                    .interface_peers
                    .insert((version, name.clone()), end.neighbors.clone());
            }
        }
        if ends.len() < 2 {
            continue;
        }
        let switched = ends.iter().any(|end| bridges.contains_key(&end.key));
        let sees = |a: &OspfEnd, b: &OspfEnd| {
            a.key.0 != b.key.0
                && a.address != b.address
                && (observed.contains(&(a.key.0.clone(), vrf.clone(), a.key.1.clone(), b.address))
                    || b.rid.is_some_and(|id| a.neighbors.contains(&id)))
        };
        let pair = match ends.as_slice() {
            [a, b] if switched => {
                trunks.get(&a.key) == Some(&b.key)
                    && trunks.get(&b.key) == Some(&a.key)
                    && sees(a, b)
                    && sees(b, a)
            }
            [a, b] => sees(a, b) || sees(b, a),
            _ => false,
        };
        for end in &ends {
            let key = &end.key;
            let (device, name) = key;
            let Some(input) = routers.get_mut(device) else {
                continue;
            };
            if matches!(bridges.get(key), Some(Some(_))) {
                continue;
            }
            if pair || input.far_ports.contains_key(name) {
                continue;
            }
            let wired = joined.devices.get(device).and_then(|ext| ext.peers.get(name))
                .is_some_and(|links| matches!(links.as_slice(), [p] if ends.iter().any(|end| end.key == p.far)));
            let confirmed = !switched && ends.iter().any(|other| sees(end, other));
            if !wired && !confirmed {
                input
                    .undecided
                    .entry((version, name.clone()))
                    .or_default()
                    .push(format!(
                        "adjacency on {name}: no proven bridge path across {prefix}"
                    ));
            }
        }
    }
}

use bfd::stanza_has_bfd;

/// The OSPF gaps of the link-override layers with the ends `ends`, on the
/// OSPF interfaces of a scenario pass. When every OSPF router on a segment
/// or link has a known MTU (or `mtu-ignore`), the OSPF builder decides the
/// MTU check directly; a gap is emitted only when a router on the segment
/// lacks a known MTU and has no `mtu-ignore`.
fn mtu_gaps(
    ends: &[((String, String), SourceSpan)],
    ports: &[crate::session_check::OspfPort],
    ospf_in: &BTreeMap<String, rsim_routing::ospf::build::RouterInput>,
) -> Vec<OspfGap> {
    let mtu_known = |device: &str, interface: &str, version: rsim_routing::ospf::Version| -> bool {
        let Some(input) = ospf_in.get(device) else {
            return false;
        };
        input
            .config
            .processes
            .iter()
            .filter(|p| p.version == version)
            .flat_map(|p| &p.interfaces)
            .filter(|x| x.name == interface && x.up && !x.passive)
            .all(|x| x.mtu_ignore || x.mtu.is_some() || input.mtus.contains_key(&x.name))
    };
    let network = |p: &crate::session_check::OspfPort| {
        let max = if p.address.is_ipv4() { 32 } else { 128 };
        (p.len <= max).then(|| Prefix::new(p.address, p.len))
    };
    let mut out: Vec<OspfGap> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for ((device, interface), span) in ends {
        for p in ports
            .iter()
            .filter(|p| p.address.is_ipv4() && &p.device == device && &p.interface == interface)
        {
            let Some(net) = network(p) else {
                continue;
            };
            let segment: Vec<&crate::session_check::OspfPort> = ports
                .iter()
                .filter(|q| q.address.is_ipv4() && network(q) == Some(net))
                .collect();
            if segment
                .iter()
                .all(|q| mtu_known(&q.device, &q.interface, rsim_routing::ospf::Version::V2))
            {
                continue;
            }
            for q in segment {
                if seen.insert((q.device.clone(), q.interface.clone())) {
                    out.push(OspfGap {
                        device: q.device.clone(),
                        interface: Some(q.interface.clone()),
                        version: Some(rsim_routing::ospf::Version::V2),
                        text: format!(
                            "adjacency on {}: the MTU check of the network {net} is not known after a link-override layer",
                            q.interface
                        ),
                        span: span.clone(),
                    });
                }
            }
        }
        let v3_unknown = ospf_in.get(device).is_some_and(|i| {
            i.config.processes.iter().any(|p| {
                p.version == rsim_routing::ospf::Version::V3
                    && p.interfaces.iter().any(|x| {
                        &x.name == interface
                            && x.up
                            && !x.passive
                            && !x.mtu_ignore
                            && x.mtu.is_none()
                            && !i.mtus.contains_key(&x.name)
                    })
            })
        });
        if v3_unknown && seen.insert((device.clone(), String::new())) {
            out.push(OspfGap {
                device: device.clone(),
                interface: Some(interface.clone()),
                version: Some(rsim_routing::ospf::Version::V3),
                text: format!(
                    "adjacency on {interface}: the MTU check of the OSPFv3 link is not known after a link-override layer"
                ),
                span: span.clone(),
            });
        }
    }
    out
}

/// Builds the twin of the inputs in a pass. Gives the interfaces of the
/// layers that no config has.
fn assemble_pass(
    inputs: Vec<Input>,
    sessions: &BTreeMap<String, SessionSections>,
    mut plan: Plan,
    patches: &Patches,
    reuse: Reuse,
) -> (Estate, Vec<(Option<usize>, String)>) {
    // The devices that a layer takes down.
    let mut off: BTreeSet<String> = match &plan {
        Plan::Scenario(sc) => sc.off.clone(),
        _ => BTreeSet::new(),
    };
    // The interfaces of the layers that a config has.
    let mut found: BTreeSet<(String, String)> = BTreeSet::new();
    // The ends of the OSPF adjacency layers that a config has, with true
    // for an interface that was passive.
    let mut ospf_seen: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut cost_seen: BTreeSet<(String, String)> = BTreeSet::new();
    // The OSPF databases of each IOS-XR and IOS-XE device, for its final
    // lowering.
    let mut ios_ospf: BTreeMap<String, crate::ospf::DeviceOspf> = BTreeMap::new();
    let mut builder = TwinBuilder::new();
    if let Some(functions) = reuse.share {
        builder.share(functions);
    }
    let mut e = Estate {
        builder,
        coverage: BTreeMap::new(),
        previews: Vec::new(),
        source_changes: BTreeSet::new(),
        unread: BTreeMap::new(),
        unread_sections: BTreeMap::new(),
        notes: BTreeMap::new(),
        bgp: BTreeMap::new(),
        bgp_coverage: BTreeMap::new(),
        facts: BTreeMap::new(),
        seen: Vec::new(),
        cable_guard: Vec::new(),
        fabric: BTreeMap::new(),
        guests: Vec::new(),
        mtu: BTreeMap::new(),
        guard: BTreeMap::new(),
        unguarded: BTreeMap::new(),
        ospf_guard: BTreeMap::new(),
        links: BTreeMap::new(),
        ospf_ports: Vec::new(),
        ospf_active: BTreeSet::new(),
        ospf_contradicted: BTreeSet::new(),
        bridge_ports: BTreeMap::new(),
        access_ports: BTreeMap::new(),
        channels: BTreeMap::new(),
        member_links: BTreeMap::new(),
        capacities: BTreeMap::new(),
        channel_min_links: BTreeMap::new(),
        endpoints: BTreeMap::new(),
        unifi_routers: BTreeMap::new(),
        unifi_behind: BTreeMap::new(),
        pve_segments: BTreeMap::new(),
        pve_seen: BTreeMap::new(),
        vendors: BTreeMap::new(),
        base: BTreeMap::new(),
        covered: BTreeMap::new(),
        parsed: BTreeMap::new(),
        summaries: BTreeMap::new(),
        join: None,
        lowerings: BTreeMap::new(),
        ospf_differs: BTreeMap::new(),
        ospf_builds: Vec::new(),
        reused: Reused::default(),
        spanning_tree: Default::default(),
        tree_base: Default::default(),
        gateways: Default::default(),
        bgp_routing: None,
        control: Default::default(),
    };
    let mut covered = CoverageReuse {
        held: reuse.covered,
        kept: reuse.keep.then(BTreeMap::new),
    };
    let mut routers: BTreeMap<String, Router> = BTreeMap::new();
    let mut parsed_of: BTreeMap<String, std::sync::Arc<Parsed>> = BTreeMap::new();
    // The NX-OS, IOS-XR and IOS-XE devices with no candidate config, not
    // added by a layer, with no interface down and with no port of an added
    // link. The first lowering of each reads only its input.
    let mut gateway_groups = BTreeMap::new();
    let mut unavailable_gateways = BTreeSet::new();
    let mut pristine: BTreeSet<String> = BTreeSet::new();
    #[allow(clippy::type_complexity)]
    let mut switches: BTreeMap<
        String,
        (
            nxos::Config,
            Collected,
            String,
            BTreeMap<String, (Vec<u8>, String)>,
        ),
    > = BTreeMap::new();
    let mut xr: BTreeMap<String, (iosxr::Config, String, Sections)> = BTreeMap::new();
    let mut xe: BTreeMap<String, (iosxe::Config, String, Sections)> = BTreeMap::new();
    let mut inventory_sites = BTreeMap::new();
    let mut sites = Vec::new();
    let mut enterprises: Vec<(String, Sections)> = Vec::new();
    let mut accounts: Vec<(String, Sections)> = Vec::new();
    let mut clusters: Vec<(String, Sections)> = Vec::new();
    // The Infrahub branches, each with the facts of the devices of the
    // snapshot.
    let mut branches: Vec<(String, Sections, BTreeMap<String, DeviceFacts>)> = Vec::new();
    // The other names of each device.
    let mut other_names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // The HA setting of each device with a setting other than `none`.
    let mut ha_settings: BTreeMap<String, HaSetting> = BTreeMap::new();
    // Devices skipped from lowering (missing config or unlowered vendor) and
    // any addresses known for them.
    let mut skipped_addresses: BTreeSet<IpAddr> = BTreeSet::new();
    let mut gateway_causes = BTreeMap::new();
    let mut unavailable = BTreeMap::new();
    // The interfaces of each device that are administratively or
    // operationally down: of a VyOS router and an NX-OS switch from the
    // config and the collected state, of an IOS-XR and an IOS-XE device from
    // the config.
    let mut down_ports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // True for each device with a BGP stanza that can hold a neighbour and
    // that is not handled when no route rows are collected.
    let mut bgp_hidden: BTreeMap<String, bool> = BTreeMap::new();
    // The input of the OSPF database builder of each router.
    let mut ospf_in: BTreeMap<String, rsim_routing::ospf::build::RouterInput> = BTreeMap::new();
    // The BGP config and the collected BGP routes of each VyOS router,
    // NX-OS switch and IOS-XR and IOS-XE device.
    #[allow(clippy::type_complexity)]
    let mut bgp_in: BTreeMap<
        String,
        (
            rsim_routing::Platform,
            crate::bgp_config::DeviceBgp,
            Vec<crate::bgp_build::CollectedBgp>,
        ),
    > = BTreeMap::new();
    // The MTU of the collected `links` rows, by device and interface.
    let mut link_mtu: BTreeMap<(String, String), u64> = BTreeMap::new();
    for input in &inputs {
        if let Input::Vyos {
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
        } = input
        {
            for (interface, m) in &collected.link_mtu {
                link_mtu.insert((name.clone(), interface.clone()), *m);
            }
            if matches!(collected.lldp, Some(Err(_))) {
                e.unread_sections
                    .entry(name.clone())
                    .or_default()
                    .insert("lldp".into());
            }
        }
    }
    let mut tree = match &plan {
        Plan::Base(_) | Plan::Snapshot => Some(crate::stp::Network::read(
            &inputs,
            patches,
            None,
            &mut e.spanning_tree,
        )),
        Plan::Scenario(sc) if !sc.stp.is_empty() => Some(crate::stp::Network::read(
            &inputs,
            patches,
            Some(&sc.tree_base),
            &mut e.spanning_tree,
        )),
        _ => None,
    };
    let mut nxos_tables = NxosTables::default();
    for input in inputs {
        let own = input
            .device()
            .filter(|d| !patches.contains_key(*d) && !plan.is_added_device(d))
            .map(str::to_string);
        let key = own
            .as_ref()
            .filter(|_| reuse.keep || reuse.parsed.is_some())
            .map(|_| input_key(&input));
        let held = match (&reuse.parsed, &own, key) {
            (Some(h), Some(d), Some(k)) => h.get(d).filter(|(at, _)| *at == k),
            _ => None,
        };
        let parsed = match held {
            Some((_, p)) => {
                e.reused.parsed.extend(own.clone());
                Some(Ok(p.clone()))
            }
            None => {
                Parsed::of(&input, patches, &mut nxos_tables).map(|r| r.map(std::sync::Arc::new))
            }
        };
        if let (true, Some(d), Some(k), Some(Ok(p))) = (reuse.keep, &own, key, &parsed) {
            e.parsed.insert(d.clone(), (k, p.clone()));
        }
        if let Some(Ok(p)) = &parsed {
            parsed_of.insert(p.name.clone(), p.clone());
        }
        match input {
            Input::Vyos {
                name,
                file,
                collected: mut col,
                ..
            } => {
                // A fresh kernel address can be a DHCP lease absent from
                // the config. Even a port without enough state to forward
                // still identifies an internal next hop.
                skipped_addresses.extend(
                    col.addresses
                        .iter()
                        .filter_map(|row| address_of(&row.prefix)),
                );
                for &ip in &col.retained_addresses {
                    skipped_addresses.insert(ip);
                    gateway_causes.insert(ip, format!("{name}: address observation is stale"));
                }
                let p = match parsed {
                    Some(Ok(p)) => p,
                    Some(Err(_)) => {
                        let failed = Unavailable::malformed(&name, &col);
                        for &ip in &failed.addresses {
                            skipped_addresses.insert(ip);
                            gateway_causes.insert(ip, failed.detail.clone());
                        }
                        e.notes
                            .entry(name.clone())
                            .or_default()
                            .push(failed.detail.clone());
                        e.vendors.insert(name.clone(), failed.vendor.clone());
                        unavailable.insert(name, failed);
                        continue;
                    }
                    None => continue,
                };
                let (doc, table) = (&p.doc, &p.table);
                skipped_addresses.extend(unavailable::vrrp_addresses(&doc.root));
                let hidden = match covered.held(patches, &name) {
                    Some(c) => c.hidden,
                    None => {
                        let vrfs = RouteTables::uniform(false, vyos::dynamic_vrfs(doc));
                        peers_hidden(doc, &vyos::table(&vrfs))
                    }
                };
                bgp_hidden.insert(name.clone(), hidden);
                let ParsedConfig::Vyos(cfg) = &p.config else {
                    continue;
                };
                let mut cfg = cfg.clone();
                if !patches.contains_key(&name)
                    && let Some(observed) = sessions
                        .get(&name)
                        .and_then(|s| s.get(rsim_store::transport::WIREGUARD))
                {
                    let notes = vyos::wireguard::apply(&mut cfg, observed.answer());
                    e.notes.entry(name.clone()).or_default().extend(notes);
                }
                e.notes
                    .entry(name.clone())
                    .or_default()
                    .extend(col.unread_notes());
                if plan.is_added_device(&name) && col.links.is_empty() {
                    let src = source(patches, &name, &file);
                    for i in &cfg.interfaces {
                        if i.disabled
                            || i.kind != vyos::config::Kind::Ethernet
                            || i.name.contains('.')
                        {
                            continue;
                        }
                        col.links.push(collected::LinkRow {
                            interface: i.name.as_str().into(),
                            mac: Some(Typed::new(&format!(
                                "{:?}",
                                crate::scenario::synthetic_mac(&name, &i.name)
                            ))),
                            admin_up: None,
                            oper_state: None,
                            parent: None,
                            vlan: None,
                            span: src
                                .span(i.lines.first.max(1), i.lines.last.max(i.lines.first).max(1)),
                        });
                    }
                }
                for i in vyos::lower::disable_down_links(&mut cfg, &col.links) {
                    e.notes.entry(name.clone()).or_default().push(format!(
                        "{i}: the link is not up, interface lowered as disabled"
                    ));
                }
                plan.all_down(&name, cfg.interfaces.iter().map(|i| &i.name));
                let down = plan.down(&name);
                if let Some(down) = &down {
                    // A PPPoE interface goes down with its underlay.
                    let mut gone = BTreeSet::new();
                    for i in &mut cfg.interfaces {
                        let under = i
                            .source_interface
                            .as_deref()
                            .is_some_and(|s| is_down(down, s));
                        if is_down(down, &i.name) || under {
                            i.disabled = true;
                            found.insert((name.clone(), i.name.clone()));
                            gone.insert(i.name.clone());
                        }
                    }
                    plan.add_down(&name, gone);
                }
                let down = plan.down(&name);
                let mut ospf_cfg = p.ospf.clone();
                if let Some(down) = &down {
                    crate::scenario::down_ospf(&mut ospf_cfg, down);
                }
                plan.passive(&name, &mut ospf_cfg, &mut ospf_seen);
                plan.costs(&name, &mut ospf_cfg, &mut cost_seen);
                let ifaces: Vec<ospf_inputs::Iface> = cfg
                    .interfaces
                    .iter()
                    .map(|i| ospf_inputs::Iface {
                        name: i.name.clone(),
                        vrf: i.vrf.clone().unwrap_or_else(|| "default".into()),
                        up: !i.disabled,
                        loopback: matches!(
                            i.kind,
                            vyos::config::Kind::Loopback | vyos::config::Kind::Dummy
                        ),
                        addresses: i
                            .addresses
                            .iter()
                            .filter_map(|a| ospf_inputs::address(a))
                            .collect(),
                    })
                    .collect();
                let statics = vyos_statics(&cfg.static_routes);
                let mut input = ospf_inputs::router_input(
                    ospf_cfg,
                    rsim_routing::Platform::FrrTraditional,
                    &ifaces,
                    &statics,
                    p.default_seeds(&plan),
                    p.bandwidths.clone(),
                );
                vyos::ospf_config::apply_timers(doc, &mut input);
                input
                    .default_route_unknown
                    .extend(p.defaults_unknown.iter().cloned());
                ospf_in.insert(name.clone(), input);
                let (coverage, unread) =
                    covered.of(&name, patches, hidden, doc, table, &cfg.read, vyos::unread);
                vyos::config::set_unhandled(&mut cfg, &coverage.at);
                e.coverage.insert(name.clone(), coverage);
                e.unread.insert(name.clone(), unread);
                e.vendors.insert(name.clone(), "vyos".into());
                let bgp = plan.bgp(&name, p.bgp.clone());
                // Every VyOS VRF uses the same system profile. Both FRR
                // profiles use the same distance for an unresolved route.
                let platform = bgp
                    .processes
                    .first()
                    .and_then(|p| p.platform)
                    .unwrap_or(rsim_routing::Platform::FrrTraditional);
                bgp_in.insert(name.clone(), (platform, bgp, p.collected_bgp.clone()));
                let not_up = cfg.interfaces.iter().filter(|i| i.disabled);
                down_ports.insert(name.clone(), not_up.map(|i| i.name.clone()).collect());
                routers.insert(name, Router { cfg, col, file });
            }
            Input::Nxos {
                name,
                file,
                collected: col,
                sections,
                ..
            } => {
                let Some(Ok(p)) = parsed else {
                    continue;
                };
                let (doc, table) = (&p.doc, &p.table);
                let hidden = match covered.held(patches, &name) {
                    Some(c) => c.hidden,
                    None => {
                        // Without collected rows, every named VRF and every
                        // shared routing line has the same unhandled state.
                        peers_hidden(doc, &nxos_tables.get(RouteTables::default()))
                    }
                };
                bgp_hidden.insert(name.clone(), hidden);
                let ParsedConfig::Nxos(cfg, st) = &p.config else {
                    continue;
                };
                let mut cfg = cfg.clone();
                if matches!(&plan, Plan::Scenario(sc) if !sc.added.is_empty()) {
                    for i in &cfg.interfaces {
                        plan.added_switch_port(
                            &name,
                            &i.name,
                            i.mode,
                            i.access_vlan,
                            i.allowed.as_deref(),
                        );
                    }
                }
                e.notes
                    .entry(name.clone())
                    .or_default()
                    .extend(col.unread_notes());
                plan.svi_down(
                    &name,
                    doc,
                    cfg.interfaces.iter().map(|i| &i.name),
                    cfg.default_autostate.unwrap_or(true),
                    |v| cfg.segments.contains_key(&v),
                );
                plan.all_down(&name, cfg.interfaces.iter().map(|i| &i.name));
                let down = plan.down(&name);
                plan.gateway_groups(&mut gateway_groups, &name, &doc.root, down.is_some());
                if down.is_none() && own.is_some() && plan.added_ports(&name).is_empty() {
                    pristine.insert(name.clone());
                }
                if let Some(down) = &down {
                    for i in &mut cfg.interfaces {
                        if down.contains(&i.name) {
                            found.insert((name.clone(), i.name.clone()));
                        }
                        if is_down(down, &i.name) {
                            i.admin_up = Some(false);
                        }
                    }
                }
                let not_up = cfg.interfaces.iter().filter(|i| {
                    let s = st.interfaces.get(&i.name);
                    i.admin_up.or(s.and_then(|s| s.admin_up)) == Some(false)
                        || s.and_then(|s| s.oper_up) == Some(false)
                });
                down_ports.insert(name.clone(), not_up.map(|i| i.name.clone()).collect());
                let mut ospf_cfg = match &down {
                    Some(_) => nxos::ospf_config::read(doc, &cfg, source(patches, &name, &file)),
                    None => p.ospf.clone(),
                };
                if let Some(down) = &down {
                    crate::scenario::down_ospf(&mut ospf_cfg, down);
                }
                plan.passive(&name, &mut ospf_cfg, &mut ospf_seen);
                plan.costs(&name, &mut ospf_cfg, &mut cost_seen);
                let mut input = ospf_inputs::router_input(
                    ospf_cfg,
                    rsim_routing::Platform::Nxos,
                    &cisco_ifaces(cfg.interfaces.iter().map(|i| {
                        (
                            i.name.as_str(),
                            i.vrf.clone(),
                            !down_ports[&name].contains(&i.name),
                            i.addresses.iter().map(|a| a.prefix.as_str()).collect(),
                            i.ipv6.iter().map(|(a, _)| a.as_str()).collect(),
                        )
                    })),
                    &cisco_statics(&cfg.static_routes),
                    p.default_seeds(&plan),
                    p.bandwidths.clone(),
                );
                input
                    .default_route_unknown
                    .extend(p.defaults_unknown.iter().cloned());
                ospf_in.insert(name.clone(), input);
                bgp_in.insert(
                    name.clone(),
                    (
                        rsim_routing::Platform::Nxos,
                        plan.bgp(&name, p.bgp.clone()),
                        p.collected_bgp.clone(),
                    ),
                );
                let (coverage, unread) =
                    covered.of(&name, patches, hidden, doc, table, &cfg.read, nxos::unread);
                e.coverage.insert(name.clone(), coverage);
                e.unread.insert(name.clone(), unread);
                e.vendors.insert(name.clone(), "nxos".into());
                switches.insert(name, (cfg, col, file, sections));
            }
            Input::Iosxr {
                name,
                file,
                sections,
                collected,
                ..
            } => {
                if let Some(o) = collected.ospf {
                    ios_ospf.insert(name.clone(), o);
                }
                let Some(Ok(p)) = parsed else {
                    continue;
                };
                let (doc, table) = (&p.doc, &p.table);
                let hidden = match covered.held(patches, &name) {
                    Some(c) => c.hidden,
                    None => {
                        let vrfs = RouteTables::uniform(false, iosxr::dynamic_vrfs(doc));
                        peers_hidden(doc, &iosxr::table(&vrfs))
                    }
                };
                bgp_hidden.insert(name.clone(), hidden);
                let ParsedConfig::Iosxr(cfg, st) = &p.config else {
                    continue;
                };
                let mut cfg = cfg.clone();
                plan.all_down(&name, cfg.interfaces.iter().map(|i| &i.name));
                let down = plan.down(&name);
                plan.gateway_groups(&mut gateway_groups, &name, &doc.root, down.is_some());
                if down.is_none() && own.is_some() && plan.added_ports(&name).is_empty() {
                    pristine.insert(name.clone());
                }
                if let Some(down) = &down {
                    for i in &mut cfg.interfaces {
                        if down.contains(&i.name) {
                            found.insert((name.clone(), i.name.clone()));
                        }
                        if is_down(down, &i.name) {
                            i.shutdown = true;
                        }
                    }
                }
                let mut ospf_cfg = match &down {
                    Some(_) => iosxr::ospf_router_config(&cfg, source(patches, &name, &file)),
                    None => p.ospf.clone(),
                };
                if let Some(down) = &down {
                    crate::scenario::down_ospf(&mut ospf_cfg, down);
                }
                plan.passive(&name, &mut ospf_cfg, &mut ospf_seen);
                plan.costs(&name, &mut ospf_cfg, &mut cost_seen);
                let states = st.interfaces.as_ref().and_then(|rows| rows.as_ref().ok());
                let up = |interface: &str| {
                    states
                        .and_then(|rows| rows.get(interface))
                        .is_none_or(|row| row.oper_up != Some(false) && !row.admin_down)
                };
                ospf_in.insert(
                    name.clone(),
                    ospf_inputs::router_input(
                        ospf_cfg,
                        rsim_routing::Platform::Iosxr,
                        &cisco_ifaces(cfg.interfaces.iter().map(|i| {
                            (
                                i.name.as_str(),
                                i.vrf.as_ref().map(|v| v.0.clone()),
                                !i.shutdown && up(&i.name),
                                i.addresses.iter().map(|a| a.prefix.as_str()).collect(),
                                i.ipv6.iter().map(|(a, _)| a.as_str()).collect(),
                            )
                        })),
                        &cisco_statics(&cfg.static_routes),
                        p.default_seeds(&plan),
                        p.bandwidths.clone(),
                    ),
                );
                bgp_in.insert(
                    name.clone(),
                    (
                        rsim_routing::Platform::Iosxr,
                        plan.bgp(&name, p.bgp.clone()),
                        p.collected_bgp.clone(),
                    ),
                );
                let (coverage, unread) =
                    covered.of(&name, patches, hidden, doc, table, &cfg.read, iosxr::unread);
                e.coverage.insert(name.clone(), coverage);
                e.unread.insert(name.clone(), unread);
                e.vendors.insert(name.clone(), "iosxr".into());
                let not_up = cfg.interfaces.iter().filter(|i| i.shutdown);
                down_ports.insert(name.clone(), not_up.map(|i| i.name.clone()).collect());
                xr.insert(name, (cfg, file, sections));
            }
            Input::Iosxe {
                name,
                file,
                sections,
                collected,
                ..
            } => {
                if let Some(o) = collected.ospf {
                    ios_ospf.insert(name.clone(), o);
                }
                let Some(Ok(p)) = parsed else {
                    continue;
                };
                let (doc, table) = (&p.doc, &p.table);
                let hidden = match covered.held(patches, &name) {
                    Some(c) => c.hidden,
                    None => {
                        let vrfs = RouteTables::uniform(false, iosxe::dynamic_vrfs(doc));
                        peers_hidden(doc, &iosxe::table(&vrfs))
                    }
                };
                bgp_hidden.insert(name.clone(), hidden);
                let ParsedConfig::Iosxe(cfg, st) = &p.config else {
                    continue;
                };
                let mut cfg = cfg.clone();
                if matches!(&plan, Plan::Scenario(sc) if !sc.added.is_empty()) {
                    for i in &cfg.interfaces {
                        plan.added_switch_port(
                            &name,
                            &i.name,
                            i.mode,
                            i.access_vlan,
                            i.allowed.as_deref(),
                        );
                    }
                }
                plan.svi_down(
                    &name,
                    doc,
                    cfg.interfaces.iter().map(|i| &i.name),
                    true,
                    |_| false,
                );
                plan.all_down(&name, cfg.interfaces.iter().map(|i| &i.name));
                let down = plan.down(&name);
                plan.gateway_groups(&mut gateway_groups, &name, &doc.root, down.is_some());
                if down.is_none() && own.is_some() && plan.added_ports(&name).is_empty() {
                    pristine.insert(name.clone());
                }
                if let Some(down) = &down {
                    for i in &mut cfg.interfaces {
                        if down.contains(&i.name) {
                            found.insert((name.clone(), i.name.clone()));
                        }
                        if is_down(down, &i.name) {
                            i.admin_up = Some(false);
                        }
                    }
                }
                let mut ospf_cfg = match &down {
                    Some(_) => {
                        iosxe::router_config(source(patches, &name, &file), doc, &cfg, table)
                    }
                    None => p.ospf.clone(),
                };
                if let Some(down) = &down {
                    crate::scenario::down_ospf(&mut ospf_cfg, down);
                }
                plan.passive(&name, &mut ospf_cfg, &mut ospf_seen);
                plan.costs(&name, &mut ospf_cfg, &mut cost_seen);
                let states = st
                    .l3
                    .interfaces
                    .as_ref()
                    .and_then(|rows| rows.as_ref().ok());
                let up = |interface: &str| {
                    states
                        .and_then(|rows| rows.get(interface))
                        .is_none_or(|row| row.oper_up != Some(false) && !row.admin_down)
                };
                ospf_in.insert(
                    name.clone(),
                    ospf_inputs::router_input(
                        ospf_cfg,
                        rsim_routing::Platform::Iosxe,
                        &cisco_ifaces(cfg.interfaces.iter().map(|i| {
                            (
                                i.name.as_str(),
                                i.vrf.as_ref().map(|v| v.0.clone()),
                                i.admin_up != Some(false) && up(&i.name),
                                i.addresses.iter().map(|a| a.prefix.as_str()).collect(),
                                i.ipv6.iter().map(|(a, _)| a.as_str()).collect(),
                            )
                        })),
                        &cisco_statics(&cfg.static_routes),
                        p.default_seeds(&plan),
                        p.bandwidths.clone(),
                    ),
                );
                let (coverage, unread) =
                    covered.of(&name, patches, hidden, doc, table, &cfg.read, iosxe::unread);
                e.coverage.insert(name.clone(), coverage);
                e.unread.insert(name.clone(), unread);
                e.vendors.insert(name.clone(), "iosxe".into());
                bgp_in.insert(
                    name.clone(),
                    (
                        rsim_routing::Platform::Iosxe,
                        plan.bgp(&name, p.bgp.clone()),
                        p.collected_bgp.clone(),
                    ),
                );
                let not_up = cfg.interfaces.iter().filter(|i| i.admin_up == Some(false));
                down_ports.insert(name.clone(), not_up.map(|i| i.name.clone()).collect());
                xe.insert(name, (cfg, file, sections));
            }
            Input::Unifi { name, sections } => {
                e.vendors.insert(name.clone(), "unifi".into());
                sites.push((name, sections))
            }
            Input::Velocloud { name, sections } => {
                e.vendors.insert(name.clone(), "velocloud".into());
                enterprises.push((name, sections))
            }
            Input::Equinix { name, sections } => {
                e.vendors.insert(name.clone(), "equinix".into());
                accounts.push((name, sections))
            }
            Input::Pve { name, sections } => {
                e.vendors.insert(name.clone(), "pve".into());
                clusters.push((name, sections))
            }
            Input::Infrahub {
                name,
                sections,
                facts,
            } => branches.push((name, sections, facts)),
            Input::Site { name, site } => {
                inventory_sites.insert(name, site);
            }
            Input::Names {
                name,
                other_names: names,
            } => {
                other_names.insert(name, names);
            }
            Input::Ha { name, ha } => {
                ha_settings.insert(name, ha);
            }
            Input::Unavailable(mut device) => {
                let name = device.name.clone();
                if !device.groups.is_empty() && !matches!(plan, Plan::Snapshot) {
                    unavailable_gateways.insert(name.clone());
                    gateway_groups.insert(name.clone(), std::mem::take(&mut device.groups));
                }
                skipped_addresses.extend(device.addresses.iter().copied());
                e.notes
                    .entry(name.clone())
                    .or_default()
                    .push(device.detail.clone());
                e.vendors.insert(name.clone(), device.vendor.clone());
                for &ip in &device.addresses {
                    gateway_causes.insert(ip, device.detail.clone());
                }
                unavailable.insert(name, device);
            }
            Input::Skipped { name, addresses } => {
                for ip in addresses {
                    skipped_addresses.insert(ip);
                    gateway_causes.insert(ip, format!("{name}: configuration unavailable"));
                }
            }
        }
    }
    drop(nxos_tables);
    e.covered = covered.kept.unwrap_or_default();
    let mut missing: Vec<(Option<usize>, String)> = Vec::new();
    // The parsed sections of each NX-OS, IOS-XR and IOS-XE device, for each
    // of its lowerings in the pass.
    let mut vendor_states = States::default();
    let mut listeners = BTreeMap::new();
    for (d, p) in std::mem::take(&mut parsed_of) {
        if p.peer_config().has_listeners() && !plan.off(&d) {
            listeners.insert(d.clone(), p.clone());
        }
        match &p.config {
            ParsedConfig::Vyos(_) => {}
            ParsedConfig::Nxos(_, st) => _ = vendor_states.nxos.insert(d, st.clone()),
            ParsedConfig::Iosxr(_, st) => _ = vendor_states.iosxr.insert(d, st.clone()),
            ParsedConfig::Iosxe(_, st) => _ = vendor_states.iosxe.insert(d, st.clone()),
        }
    }
    vendor_states.unread_sections(&mut e.unread_sections);

    // The OSPF databases of the twin from the router configs. The collected
    // database of each device is the reference of the database guard, and
    // the built databases take its place for the computed routes. The first
    // build has no installed BGP route in each VRF with a BGP process.
    let bgp_vrfs: BTreeMap<String, BTreeSet<String>> = bgp_in
        .iter()
        .map(|(d, (_, b, _))| {
            (
                d.clone(),
                b.processes.iter().map(|p| p.vrf.clone()).collect(),
            )
        })
        .collect();
    for (d, input) in ospf_in.iter_mut() {
        input.bgp = bgp_routes(&crate::bgp_build::Rounds::new(), d, bgp_vrfs.get(d), None);
    }
    {
        use rsim_routing::ospf::Version;
        for (d, input) in &ospf_in {
            let interfaces = input.config.processes.iter().flat_map(|p| &p.interfaces);
            for i in interfaces.filter(|i| i.up && !i.passive) {
                e.ospf_active.insert((d.clone(), i.name.clone()));
            }
            for p in &input.config.processes {
                for i in p.interfaces.iter().filter(|i| i.up && !i.passive) {
                    match p.version {
                        Version::V2 => {
                            if let Some((address, len)) = i.address {
                                e.ospf_ports.push(crate::session_check::OspfPort {
                                    device: d.clone(),
                                    interface: i.name.clone(),
                                    address,
                                    len,
                                });
                            }
                        }
                        Version::V3 => {
                            let addr = input
                                .link_local
                                .get(&i.name)
                                .map(|ll| (std::net::IpAddr::V6(*ll), 64))
                                .or_else(|| i.address.filter(|(a, _)| a.is_ipv6()));
                            if let Some((address, len)) = addr {
                                e.ospf_ports.push(crate::session_check::OspfPort {
                                    device: d.clone(),
                                    interface: i.name.clone(),
                                    address,
                                    len,
                                });
                            }
                        }
                    }
                }
            }
        }
        if let Plan::Scenario(sc) = &mut plan {
            for ((device, channel), layer) in &sc.partial {
                let Some(input) = ospf_in.get_mut(device) else {
                    continue;
                };
                if let Some((cfg, ..)) = switches.get(device)
                    && let Some(rate) = nxos::state::surviving_rate(
                        cfg,
                        &vendor_states.nxos[device],
                        &input.bandwidths,
                        channel,
                        &sc.devices[device].down,
                    )
                {
                    // OSPF gives a configured bandwidth or cost priority
                    // over this reconstructed operational bandwidth.
                    input.bandwidths.insert(channel.clone(), Some(rate.kbps));
                    if let Some(network) = &mut tree {
                        network
                            .reduced_rates
                            .insert((device.clone(), channel.clone()), rate);
                    }
                    continue;
                }
                for process in &input.config.processes {
                    for iface in &process.interfaces {
                        let unknown_state = sc
                            .devices
                            .get(device)
                            .is_some_and(|change| change.uncertain.contains(channel));
                        let automatic = iface.cost.is_none() && iface.bandwidth_kbps.is_none();
                        if !iface.up
                            || !(automatic || unknown_state)
                            || !(iface.name == *channel
                                || iface
                                    .name
                                    .strip_prefix(channel.as_str())
                                    .is_some_and(|suffix| suffix.starts_with('.')))
                        {
                            continue;
                        }
                        if automatic {
                            input.bandwidths.remove(&iface.name);
                        }
                        if let Some(change) = sc.devices.get_mut(device) {
                            change.uncertain.insert(iface.name.clone());
                        }
                        sc.ospf_gaps.push(OspfGap {
                            device: device.clone(),
                            interface: Some(iface.name.clone()),
                            version: Some(process.version),
                            text: format!(
                                "port channel {channel}: {}",
                                crate::scenario::CHANNEL_NOT_KNOWN
                            ),
                            span: sc.spans[*layer].clone(),
                        });
                    }
                }
            }
            // Populate collected/override MTUs on OSPF inputs before checking
            // `mtu_gaps` so interfaces with known MTU do not emit false gaps.
            for (d, input) in ospf_in.iter_mut() {
                let if_names: BTreeSet<String> = input
                    .config
                    .processes
                    .iter()
                    .flat_map(|p| p.interfaces.iter().map(|x| x.name.clone()))
                    .collect();
                for name in if_names {
                    let key = (d.clone(), name.clone());
                    let collected = link_mtu
                        .get(&key)
                        .copied()
                        .or_else(|| e.mtu.get(&key).map(|m| m.bytes))
                        .and_then(|m| u32::try_from(m).ok());
                    if let Some(m) = collected {
                        input.mtus.insert(name, m);
                    }
                }
                for x in input
                    .config
                    .processes
                    .iter_mut()
                    .flat_map(|p| p.interfaces.iter_mut())
                {
                    if let Some(m) = sc.mtu_layers.get(&(d.clone(), x.name.clone())) {
                        x.mtu = Some(*m);
                    }
                }
            }
            let new = sc.checked.iter().flat_map(|(span, was)| {
                e.ospf_ports
                    .iter()
                    .filter(|p| !was.contains(p))
                    .map(|p| OspfGap {
                        device: p.device.clone(),
                        interface: Some(p.interface.clone()),
                        version: Some(if p.address.is_ipv6() {
                            Version::V3
                        } else {
                            Version::V2
                        }),
                        text: format!(
                            "adjacency on {}: session filters not decided: the base does not have the OSPF interface",
                            p.interface
                        ),
                        span: span.clone(),
                    })
            });
            let mut new: Vec<OspfGap> = new.collect();
            new.extend(mtu_gaps(&sc.mtu, &e.ospf_ports, &ospf_in));
            for g in sc.ospf_gaps.iter().chain(&new) {
                let Some(input) = ospf_in.get_mut(&g.device) else {
                    continue;
                };
                let on = |version: Version, name: &str| {
                    if let Some(v) = g.version
                        && v != version
                    {
                        return false;
                    }
                    match &g.interface {
                        Some(i) => name == i,
                        None => true,
                    }
                };
                let names: BTreeSet<(Version, String)> = input
                    .config
                    .processes
                    .iter()
                    .flat_map(|p| {
                        p.interfaces
                            .iter()
                            .map(move |x| (p.version, x.name.clone()))
                    })
                    .filter(|(v, name)| on(*v, name))
                    .collect();
                let detail = format!("{} at {} line {}", g.text, g.span.file, g.span.first_line);
                for key in names {
                    let reasons = input.undecided.entry(key).or_default();
                    if !reasons.contains(&detail) {
                        reasons.push(detail.clone());
                    }
                }
            }
        }
    }
    let mut collected_ospf: BTreeMap<String, crate::ospf::DeviceOspf> = BTreeMap::new();
    for (device, r) in &routers {
        if let Some(o) = &r.col.ospf {
            collected_ospf.insert(device.clone(), o.clone());
        }
    }
    for (device, (_, col, _, _)) in &switches {
        if let Some(o) = &col.ospf {
            collected_ospf.insert(device.clone(), o.clone());
        }
    }
    collected_ospf.extend(ios_ospf.iter().map(|(d, o)| (d.clone(), o.clone())));
    let ios_names: Vec<(String, rsim_routing::Platform)> = xr
        .keys()
        .map(|d| (d.clone(), rsim_routing::Platform::Iosxr))
        .chain(
            xe.keys()
                .map(|d| (d.clone(), rsim_routing::Platform::Iosxe)),
        )
        .collect();
    for (device, o) in &collected_ospf {
        if let Plan::Scenario(sc) = &plan
            && sc.sourced.contains(device)
        {
            continue;
        }
        let Some(input) = ospf_in.get_mut(device) else {
            continue;
        };
        ospf_inputs::link_locals(input, o);
        for d in &o.databases {
            if o.outcomes.get(&d.version).map(|x| x.outcome) != Some(crate::bgp::Outcome::Complete)
            {
                continue;
            }
            let c = input
                .collected
                .entry((d.vrf.clone(), d.version, d.process.clone()))
                .or_default();
            c.router_id = d.router_id;
            c.costs.extend(
                d.interfaces
                    .iter()
                    .filter_map(|f| Some((f.name.clone(), f.cost?))),
            );
            c.default_originate = collected_default(d);
        }
    }
    match &plan {
        Plan::Snapshot | Plan::Base(_) => {
            for (device, o) in &collected_ospf {
                let Some(input) = ospf_in.get_mut(device) else {
                    continue;
                };
                for d in &o.databases {
                    if !o
                        .neighbor_tables
                        .contains(&(d.vrf.clone(), d.version, d.process.clone()))
                    {
                        continue;
                    }
                    input
                        .neighbors
                        .entry((d.vrf.clone(), d.version, d.process.clone()))
                        .or_default()
                        .extend(
                            d.neighbors
                                .iter()
                                .filter(|n| neighbour_up(n.state.as_deref()))
                                .map(|n| n.router_id),
                        );
                }
            }
        }
        Plan::Scenario(sc) => {
            for (device, vrf, version, process) in &sc.base_contradicted {
                let Some(input) = ospf_in.get_mut(device) else {
                    continue;
                };
                for p in &mut input.config.processes {
                    if &p.vrf == vrf && p.version == *version && &p.process == process {
                        p.unhandled.push((
                            "the collected OSPF neighbours of the base contradict an adjacency of the process".to_string(),
                            SourceSpan::line(format!("{device}/ospf"), 1),
                        ));
                    }
                }
            }
        }
    }
    // The devices with BGP with the tables of the neighbours of the section
    // `bgp_routes` and the router IDs of the neighbour detail.
    let mut bgp_devices: BTreeMap<String, crate::bgp_build::DeviceInput> = BTreeMap::new();
    for (device, (platform, bgp, collected)) in bgp_in {
        let vendor = e.vendors.get(&device).map_or("", String::as_str);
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
        e.bgp_coverage.insert(device.clone(), coverage);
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

    // The next hops of the routes of the routers: the collected route table
    // and the static routes.
    let mut next_hops: BTreeSet<IpAddr> = BTreeSet::new();
    for r in routers.values() {
        next_hops.extend(
            r.col
                .routes
                .iter()
                .filter_map(|x| x.next_hop.as_ref()?.value()),
        );
        next_hops.extend(
            r.cfg
                .static_routes
                .iter()
                .flat_map(|x| x.gateways.iter())
                .filter_map(|g| g.parse::<IpAddr>().ok()),
        );
        // A neighbour address in a VRF with an unread route row is a next
        // hop.
        next_hops.extend(r.col.gated_neighbours(|name| {
            r.cfg.interfaces.iter().find(|i| i.name == name).map(|i| {
                i.vrf
                    .clone()
                    .unwrap_or_else(|| vyos::lower::VRF.to_string())
            })
        }));
    }

    // The first lowering of each NX-OS, IOS-XR and IOS-XE device runs on the
    // collected OSPF databases and gives its summary. The next hops of an
    // NX-OS switch join the set, and the summaries give the links and the
    // places of the endpoints.
    let nx_profile = nxos::profile();
    let mut summaries: BTreeMap<String, crate::links::Summary> = BTreeMap::new();
    let held_summaries = reuse.summaries.as_deref();
    // The summary of the base for a device whose parsed input is the input
    // of the base. Gateway ownership is applied after the port join.
    let mut held_summary = |d: &String| {
        let held = held_summaries?.get(d)?;
        (pristine.contains(d) && e.reused.parsed.contains(d)).then(|| {
            e.reused.summaries.insert(d.clone());
            held.clone()
        })
    };
    let mut kept_summaries: HeldSummaries = BTreeMap::new();
    let mut keep_summary = |d: &String, sum: &Summary, hop: Option<IpAddr>| {
        if reuse.keep && pristine.contains(d) {
            kept_summaries.insert(d.clone(), (sum.clone(), hop));
        }
    };
    for (d, (cfg, col, file, _)) in &switches {
        if let Some((sum, hop)) = held_summary(d) {
            if let Some(x) = bgp_devices.get_mut(d) {
                x.evpn_next_hop = hop;
            }
            summaries.insert(d.clone(), sum);
            continue;
        }
        let ext = crate::links::External {
            pass: plan.summary_pass(d),
            added_ports: plan.added_ports(d),
            ..Default::default()
        };
        let (low, sum) = nxos::lower::lower_state(
            d,
            source(patches, d, file),
            &nx_profile,
            cfg,
            col,
            vendor_states.nxos[d].clone(),
            &ext,
        );
        if let Some(x) = bgp_devices.get_mut(d) {
            x.evpn_next_hop = low.evpn_next_hop;
        }
        keep_summary(d, &sum, low.evpn_next_hop);
        summaries.insert(d.clone(), sum);
    }
    // The first lowering of each IOS-XR router gives its summary.
    let xr_profile = iosxr::profile();
    for (d, (cfg, file, sections)) in &xr {
        if matches!(plan, Plan::Base(_)) {
            for (name, cap) in
                iosxr::state::bundle_capacities(cfg, &vendor_states.iosxr[d], sections)
            {
                e.capacities.insert((d.clone(), name), cap);
            }
        }
        if let Some((sum, _)) = held_summary(d) {
            summaries.insert(d.clone(), sum);
            continue;
        }
        let ext = crate::links::External {
            ospf: ios_ospf.get(d).cloned(),
            pass: plan.summary_pass(d),
            ..Default::default()
        };
        let (_, sum) = iosxr::lower::lower_state(
            d,
            source(patches, d, file),
            &xr_profile,
            cfg,
            vendor_states.iosxr[d].clone(),
            &ext,
        );
        keep_summary(d, &sum, None);
        summaries.insert(d.clone(), sum);
    }
    // The first lowering of each IOS-XE device gives its summary.
    let xe_profile = iosxe::profile();
    for (d, (cfg, file, _)) in &xe {
        if let Some((sum, _)) = held_summary(d) {
            summaries.insert(d.clone(), sum);
            continue;
        }
        let ext = crate::links::External {
            ospf: ios_ospf.get(d).cloned(),
            pass: plan.summary_pass(d),
            ..Default::default()
        };
        let (_, sum) = iosxe::lower::lower_state(
            d,
            source(patches, d, file),
            &xe_profile,
            cfg,
            vendor_states.iosxe[d].clone(),
            &ext,
        );
        keep_summary(d, &sum, None);
        summaries.insert(d.clone(), sum);
    }
    e.summaries = kept_summaries;
    // The VeloCloud enterprises: the coverage of the shared stanzas and of
    // each edge, and the summary of each edge, whose ports the join links by
    // address.
    let mut ents: Vec<velocloud::Enterprise> = Vec::new();
    for (device, sections) in &enterprises {
        let p = velocloud::Parsed::new(sections);
        let ent = velocloud::read(device, &velocloud::enterprise_of(device, &p), &p, &[]);
        e.coverage.insert(
            device.clone(),
            velocloud::coverage::classify_part(&p, velocloud::coverage::Part::Shared),
        );
        let ent_off = plan.off(device);
        for edge in &ent.edges {
            e.vendors.insert(edge.device.clone(), "velocloud".into());
            e.coverage.insert(
                edge.device.clone(),
                velocloud::coverage::classify_part(
                    &p,
                    velocloud::coverage::Part::Edge(&edge.logical_id),
                ),
            );
            let names = velocloud::port_names(edge);
            if ent_off {
                off.insert(edge.device.clone());
                plan.add_down(&edge.device, names.iter().cloned().collect());
            } else {
                plan.all_down(&edge.device, names.iter());
            }
            if let Some(down) = plan.down(&edge.device) {
                for name in &names {
                    if down.contains(name) {
                        found.insert((edge.device.clone(), name.clone()));
                    }
                }
            }
        }
        summaries.extend(velocloud::summaries(&ent));
        e.mtu.extend(velocloud::mtus(&ent));
        ents.push(ent);
    }
    // The Equinix accounts: the coverage, the summary of the gates and the
    // bindings of the Fabric ports and the Network Edge interfaces, and the
    // summary of each Network Edge device that no binding names.
    let mut fabric_accounts: Vec<(String, equinix::Account)> = Vec::new();
    let mut fabric_macs: Vec<(String, Vec<equinix::MacBinding>)> = Vec::new();
    for (device, sections) in &accounts {
        let p = velocloud::Parsed::new(sections);
        let account = equinix::read(device, &p);
        e.coverage
            .insert(device.clone(), equinix::coverage::classify(&p));
        let sums = equinix::summary(&account);
        let n = e.notes.entry(device.clone()).or_default();
        n.extend(p.notes);
        n.extend(sums.notes);
        let acct_off = plan.off(device);
        let acct_ports: Vec<String> = sums.account.entries.keys().cloned().collect();
        plan.all_down(device, acct_ports.iter());
        if let Some(down) = plan.down(device) {
            for name in &acct_ports {
                if down.contains(name) {
                    found.insert((device.clone(), name.clone()));
                }
            }
        }
        summaries.insert(device.clone(), sums.account);
        for (d, sum) in &sums.devices {
            e.vendors.insert(d.clone(), "equinix".into());
            let d_ports: Vec<String> = sum.entries.keys().cloned().collect();
            if acct_off {
                off.insert(d.clone());
                plan.add_down(d, d_ports.iter().cloned().collect());
            } else {
                plan.all_down(d, d_ports.iter());
            }
            if let Some(down) = plan.down(d) {
                for name in &d_ports {
                    if down.contains(name) {
                        found.insert((d.clone(), name.clone()));
                    }
                }
            }
        }
        summaries.extend(sums.devices);
        fabric_macs.push((device.clone(), sums.macs));
        fabric_accounts.push((device.clone(), account));
    }
    for s in summaries.values() {
        next_hops.extend(s.next_hops.iter().copied());
    }
    // The VyOS routers give their summaries too: the ports that can end a
    // link.
    for (d, r) in &routers {
        summaries.insert(
            d.clone(),
            vyos::link_summary(d, source(patches, d, &r.file), &r.cfg, &r.col),
        );
    }
    // The MACs of the collected devices: the interfaces of the routers and
    // of the switches, and the UniFi devices. None of them is an endpoint.
    let mut device_macs: BTreeSet<rsim_core::Mac> = BTreeSet::new();
    let mut macs_unknown: Vec<crate::links::UnknownMac> = Vec::new();
    for (d, r) in &routers {
        let ethernet: BTreeSet<&str> = r
            .cfg
            .interfaces
            .iter()
            .filter(|i| i.kind == vyos::config::Kind::Ethernet)
            .map(|i| i.name.as_str())
            .collect();
        macs_unknown.extend(unknown_device_macs(d, &r.col, &ethernet, |i| {
            let (p, t) = vyos::lower::physical(i);
            (p.to_string(), t)
        }));
    }
    for (d, (cfg, col, _, _)) in &switches {
        let names = nxos::names::new(cfg.interfaces.iter().map(|i| i.name.as_str()));
        macs_unknown.extend(
            unknown_device_macs(d, col, &BTreeSet::new(), |i| (names.resolve(i), None))
                .into_iter()
                .map(|u| crate::links::UnknownMac {
                    svi: u.port.as_deref().and_then(nxos::layer2::svi_vlan),
                    ..u
                }),
        );
    }
    for r in routers.values() {
        device_macs.extend(
            r.col
                .links
                .iter()
                .filter_map(|l| nxos::state::mac(&l.mac.as_ref()?.text())),
        );
    }
    let ios = xr
        .iter()
        .map(|(d, (cfg, _, sections))| (d, iosxr::interface_states(cfg, sections)))
        .chain(
            xe.iter()
                .map(|(d, (cfg, _, sections))| (d, iosxe::interface_states(cfg, sections))),
        );
    for (device, states) in ios {
        for (name, s) in states {
            device_macs.extend(s.mac);
            if let Some(bytes) = s.mtu {
                e.mtu.insert(
                    (device.clone(), name),
                    crate::mtu::InterfaceMtu {
                        bytes,
                        span: s.span,
                        layer: false,
                    },
                );
            }
        }
    }
    for (_, col, _, _) in switches.values() {
        device_macs.extend(
            col.links
                .iter()
                .filter_map(|l| nxos::state::mac(&l.mac.as_ref()?.text())),
        );
    }
    for (_, sections) in &sites {
        let devices = sections
            .get("devices")
            .and_then(|(b, _)| serde_json::from_slice::<Value>(b).ok())
            .unwrap_or(Value::Null);
        let site = unifi::read(
            &Value::Null,
            &Value::Null,
            &devices,
            &Value::Null,
            &Value::Null,
        );
        device_macs.extend(site.devices.iter().filter_map(|d| nxos::state::mac(&d.mac)));
    }
    // The UniFi sites: their coverage, and the summaries of their devices
    // for the join.
    let mut parsed: Vec<(String, unifi::Site, unifi::Files)> = Vec::new();
    for (device, sections) in &sites {
        let mut cov = Coverage::default();
        let mut docs: BTreeMap<&str, (Value, String)> = BTreeMap::new();
        for (name, (bytes, file)) in sections {
            let v: Value = match serde_json::from_slice(bytes) {
                Ok(v) => {
                    if !unifi::site::has_items(&v) {
                        e.notes.entry(device.clone()).or_default().push(format!(
                            "{file}: unexpected JSON shape (expected array or data array)"
                        ));
                    }
                    v
                }
                Err(err) => {
                    e.notes
                        .entry(device.clone())
                        .or_default()
                        .push(format!("{file}: invalid JSON: {err}"));
                    Value::Null
                }
            };
            if let Ok(doc) = read_json(bytes) {
                let rules = match name.as_str() {
                    "networks" => Some(&unifi::coverage::NETWORKS),
                    "wlans" => Some(&unifi::coverage::WLANS),
                    "port_profiles" => Some(&unifi::coverage::PORT_PROFILES),
                    _ => None,
                };
                if let Some(r) = rules {
                    unifi::coverage::classify(&doc, name, r, &mut cov);
                }
            }
            docs.insert(name.as_str(), (v, file.clone()));
        }
        for name in ["networks", "wlans", "devices", "clients", "port_profiles"] {
            if !docs.contains_key(name) {
                e.notes
                    .entry(device.clone())
                    .or_default()
                    .push(format!("{device}/{name}: section not collected"));
            }
        }
        e.coverage.insert(device.clone(), cov);
        let get = |n: &str| docs.get(n).map_or(Value::Null, |x| x.0.clone());
        let file = |n: &str| {
            docs.get(n)
                .map_or_else(|| format!("{device}/{n}"), |x| x.1.clone())
        };
        let site = unifi::read(
            &get("networks"),
            &get("wlans"),
            &get("devices"),
            &get("clients"),
            &get("port_profiles"),
        );
        let files = unifi::Files {
            port_profiles: file("port_profiles"),
            devices: file("devices"),
            clients: file("clients"),
            networks: file("networks"),
            wlans: file("wlans"),
        };
        parsed.push((device.clone(), site, files));
    }
    let mut labels = BTreeMap::<String, usize>::new();
    for (_, site, _) in &parsed {
        for d in &site.devices {
            *labels.entry(d.name.clone()).or_default() += 1;
        }
    }
    for (site_device, site, _) in &mut parsed {
        for d in &mut site.devices {
            if labels[&d.name] > 1
                || e.vendors.contains_key(&d.name)
                || summaries.contains_key(&d.name)
            {
                let name = unifi::site::scoped_name(site_device, &d.mac);
                e.notes
                    .entry(site_device.clone())
                    .or_default()
                    .push(format!("duplicate device label {}, using {name}", d.name));
                d.name = name;
            }
        }
    }
    for (site_device, site, files) in &parsed {
        let site_off = plan.off(site_device);
        for d in &site.devices {
            e.vendors.insert(d.name.clone(), "unifi".into());
            if d.kind == unifi::site::DeviceKind::Other {
                continue;
            }
            let names = unifi::port_names(site, d);
            if site_off {
                off.insert(d.name.clone());
                plan.add_down(&d.name, names.iter().cloned().collect());
            } else {
                plan.all_down(&d.name, names.iter());
            }
            if let Some(down) = plan.down(&d.name) {
                for name in &names {
                    if down.contains(name) {
                        found.insert((d.name.clone(), name.clone()));
                    }
                }
            }
        }
        summaries.extend(unifi::link_summary(site, files));
        if !gateway_groups.is_empty() {
            unifi::lower::gateway_bridges(site, files, &mut summaries);
        }
        e.mtu.extend(unifi::mtus(site, files));
    }
    // The Proxmox VE clusters: their coverage, and the summaries of their
    // nodes for the join.
    let pve_profile = pve::profile();
    let mut pve_clusters: Vec<pve::Cluster> = Vec::new();
    let mut guest_links = pve::lower::GuestLinks::new();
    for (device, sections) in &clusters {
        let p = velocloud::Parsed::new(sections);
        e.coverage
            .insert(device.clone(), pve::coverage::classify(&p));
        let cluster = pve::read(device, &p);
        let cluster_off = plan.off(&cluster.device);
        for node in &cluster.nodes {
            let dev = pve::device_name(&cluster.device, &node.name);
            e.vendors.insert(dev.clone(), "pve".into());
            let names = pve::port_names(&cluster, node, &pve_profile);
            if cluster_off {
                off.insert(dev.clone());
                plan.add_down(&dev, names.iter().cloned().collect());
            } else {
                plan.all_down(&dev, names.iter());
            }
            if let Some(down) = plan.down(&dev) {
                for name in &names {
                    if down.contains(name) {
                        found.insert((dev.clone(), name.clone()));
                    }
                }
            }
        }
        summaries.extend(pve::lower::guest_links(
            &cluster,
            &pve_profile,
            &mut guest_links,
        ));
        pve_clusters.push(cluster);
    }
    // A current discovery row can supply the far port even at cold start.
    // These are terminal ingresses only. Normal join ambiguity checks apply.
    if !unavailable.is_empty() {
        for row in summaries.values().flat_map(|s| &s.neighbours) {
            if let (Some(name), Some(port)) = (&row.name, &row.remote_port)
                && let Some(device) = unavailable.get_mut(name)
                && !port.is_empty()
            {
                device.port(port, row.span.clone());
            }
        }
        for (name, device) in unavailable {
            let summary = device.lower(&mut e.builder);
            found.extend(
                summary
                    .entries
                    .keys()
                    .map(|port| (name.clone(), port.clone())),
            );
            summaries.insert(name, summary);
        }
    }
    if let Plan::Scenario(sc) = &plan {
        for (d, s) in &sc.devices {
            for i in &s.down {
                if !found.contains(&(d.clone(), i.clone())) && !s.far.contains(i) {
                    missing.push((
                        sc.named.get(&(d.clone(), i.clone())).copied(),
                        format!("no interface {i} in the config of {d}"),
                    ));
                }
            }
        }
        for edit in sc.ospf.iter().filter(|e| !e.check) {
            for (d, i) in edit.ends.iter().filter(|e| !ospf_seen.contains_key(*e)) {
                missing.push((
                    edit.index,
                    format!("{}: no OSPF interface {i} in the config of {d}", edit.layer),
                ));
            }
            if edit.up && !edit.ends.iter().any(|e| ospf_seen.get(e) == Some(&true)) {
                missing.push((
                    edit.index,
                    format!("{}: the adjacency is not passive", edit.layer),
                ));
            }
        }
        for edit in sc.costs.iter().filter(|e| !cost_seen.contains(&e.end)) {
            missing.push((
                Some(edit.index),
                format!(
                    "{}: no OSPF interface {} in the config of {}",
                    edit.layer, edit.end.1, edit.end.0
                ),
            ));
        }
    }
    // The addresses of the interfaces of each device that a layer takes
    // down.
    let mut down_addresses: BTreeMap<String, BTreeSet<(String, IpAddr)>> = BTreeMap::new();
    // The addresses of the port channels whose state the scenario does not
    // know, by device.
    let mut uncertain_addresses: BTreeMap<String, BTreeSet<(String, IpAddr)>> = BTreeMap::new();
    let mut peer_addresses = Vec::new();
    let mut transport_interfaces = BTreeMap::new();
    let check_paths = bgp_devices.values().any(|d| !d.bgp.processes.is_empty());
    let mut gone = |d: &str, all: &InterfaceAddresses| {
        if check_paths {
            transport_interfaces.insert(d.to_owned(), all.clone());
            for (name, (vrf, addresses)) in all {
                for &address in addresses {
                    peer_addresses.push(((d.to_owned(), vrf.clone(), address), name.clone()));
                }
            }
        }
        let on = |names: &BTreeSet<String>| -> BTreeSet<(String, IpAddr)> {
            all.iter()
                .filter(|(name, _)| is_down(names, name))
                .flat_map(|(_, (vrf, addrs))| addrs.iter().map(move |a| (vrf.clone(), *a)))
                .collect()
        };
        if let Some(down) = plan.down(d) {
            let set = on(&down);
            if !set.is_empty() {
                down_addresses.insert(d.to_string(), set);
            }
        }
        if let Plan::Scenario(sc) = &plan
            && let Some(x) = sc.devices.get(d)
            && !x.uncertain.is_empty()
        {
            let set = on(&x.uncertain);
            if !set.is_empty() {
                uncertain_addresses.insert(d.to_string(), set);
            }
        }
    };
    // The BGP peers and the local addresses of each router and switch.
    let mut peers = Peers {
        sessions,
        summaries: &mut summaries,
        hidden: &bgp_hidden,
        unread: &e.unread,
        patches,
    };
    for (d, r) in &routers {
        let i = r.cfg.interfaces.iter().map(|i| {
            let addrs = i.addresses.iter().filter_map(|a| address_of(a)).collect();
            (i.name.clone(), i.vrf.clone(), addrs)
        });
        let all = interfaces(i);
        gone(d, &all);
        peers.add(d, "vyos", &r.file, &r.cfg.bgp, all);
        if let Some(sum) = peers.summaries.get_mut(d) {
            vyos::bgp::update_sources(&r.cfg, &mut sum.bgp_peers, source(patches, d, &r.file));
        }
    }
    for (d, (cfg, _, file, _)) in &switches {
        let i = cfg.interfaces.iter().map(|i| {
            let v4 = i.addresses.iter().map(|a| a.prefix.as_str());
            let v6 = i.ipv6.iter().map(|a| a.0.as_str());
            let addrs = v4.chain(v6).filter_map(address_of).collect();
            (i.name.clone(), i.vrf.clone(), addrs)
        });
        let all = interfaces(i);
        gone(d, &all);
        peers.add(d, "nxos", file, &cfg.bgp, all);
    }
    for (d, (cfg, file, _)) in &xr {
        let i = cfg.interfaces.iter().map(|i| {
            let v4 = i.addresses.iter().map(|a| a.prefix.as_str());
            let v6 = i.ipv6.iter().map(|a| a.0.as_str());
            let addrs = v4.chain(v6).filter_map(address_of).collect();
            (i.name.clone(), i.vrf.as_ref().map(|v| v.0.clone()), addrs)
        });
        let all = interfaces(i);
        gone(d, &all);
        peers.add(d, "iosxr", file, &cfg.bgp, all);
    }
    for (d, (cfg, file, _)) in &xe {
        let i = cfg.interfaces.iter().map(|i| {
            let v4 = i.addresses.iter().map(|a| a.prefix.as_str());
            let v6 = i.ipv6.iter().map(|a| a.0.as_str());
            let addrs = v4.chain(v6).filter_map(address_of).collect();
            (i.name.clone(), i.vrf.as_ref().map(|v| v.0.clone()), addrs)
        });
        let all = interfaces(i);
        gone(d, &all);
        peers.add(d, "iosxe", file, &cfg.bgp, all);
    }
    // Session summaries are snapshot inputs outside the parsed config cache.
    // Bind listeners after source lookup on every pass, including reuse.
    for (d, p) in listeners {
        let facts = &summaries[&d].bgp_peers;
        let (config, gaps) = crate::bgp_config::routing_peers(p.peer_config(), &p.bgp, facts);
        let mask = |k: &str| p.table.report_key(k);
        let read = &mut BTreeSet::new();
        let mut bgp = match &p.config {
            ParsedConfig::Vyos(_) => {
                let router = &routers[&d];
                let mut b = vyos::bgp_config::read(
                    &p.doc.root,
                    &config,
                    source(patches, &d, &router.file),
                    read,
                );
                vyos::bgp_config::apply_release(&mut b, &router.col);
                crate::bgp_config::unread_route_gaps(&mut b, &router.col);
                b
            }
            ParsedConfig::Nxos(_, _) => {
                let (_, col, file, _) = &switches[&d];
                let mut b =
                    nxos::bgp_config::read(&p.doc, &config, source(patches, &d, file), &mask, read);
                crate::bgp_config::unread_route_gaps(&mut b, col);
                b
            }
            ParsedConfig::Iosxr(_, _) => iosxr::bgp_config::read(
                &p.doc,
                &config,
                source(patches, &d, &xr[&d].1),
                &mask,
                read,
            ),
            ParsedConfig::Iosxe(_, _) => iosxe::bgp_config::read(
                &p.doc,
                &config,
                source(patches, &d, &xe[&d].1),
                &mask,
                read,
            ),
        };
        bgp.gaps.extend(gaps);
        for f in facts {
            if let (crate::links::PeerSource::Dynamic(_), crate::links::BgpPeer::Address(a)) =
                (&f.source, &f.peer)
                && let Some(n) = bgp
                    .processes
                    .iter_mut()
                    .find(|p| p.vrf == f.vrf)
                    .and_then(|p| p.neighbors.get_mut(a))
            {
                n.spans
                    .extend(f.sessions.iter().map(|row| row.span.clone()));
            }
        }
        if let Some(device) = bgp_devices.get_mut(&d) {
            device.bgp = bgp;
        }
    }
    // The VRFs of the next hops of the collected route tables.
    for (d, r) in &routers {
        if let Some(s) = summaries.get_mut(d) {
            s.next_hop_vrfs = hop_vrfs(&r.col);
        }
    }
    for (d, (_, col, _, _)) in &switches {
        if let Some(s) = summaries.get_mut(d) {
            s.next_hop_vrfs = hop_vrfs(col);
        }
    }
    // The Network Edge interfaces of the bound devices, by MAC.
    for (device, macs) in &fabric_macs {
        let (bindings, notes) = equinix::mac_bindings(macs, &summaries);
        e.notes.entry(device.clone()).or_default().extend(notes);
        if let Some(s) = summaries.get_mut(device) {
            s.bindings.extend(bindings);
        }
    }
    // The links that the layers add: a binding of the near port. Each end
    // that no layer takes down is a port of its device.
    if let Plan::Scenario(sc) = &plan {
        for a in &sc.added {
            for (d, port) in [&a.near, &a.far] {
                let down = sc.devices.get(d).is_some_and(|s| is_down(&s.down, port));
                if !down
                    && !summaries
                        .get(d)
                        .is_some_and(|s| s.entries.contains_key(port))
                {
                    missing.push((
                        Some(a.layer),
                        format!("{}: {d} has no port {port} that can end a link", a.text),
                    ));
                }
            }
            if let Some(s) = summaries.get_mut(&a.near.0) {
                s.bindings.push(crate::links::Binding {
                    port: a.near.1.clone(),
                    device: a.far.0.clone(),
                    far_port: a.far.1.clone(),
                    span: a.span.clone(),
                });
            }
        }
    }
    // The cable links of each Infrahub branch, on the summary of the device
    // of their near port. A device of the twin that a device of the branch
    // matches is a device of a cable source. An older snapshot without
    // inventory sites still uses the available identity evidence.
    for (d, s) in &mut summaries {
        s.down_ports = down_ports.remove(d).unwrap_or_default();
    }
    let mut traced_members = BTreeMap::<SwitchPort, BTreeSet<SwitchPort>>::new();
    for (device, sections, facts) in &branches {
        let branch = crate::infrahub::read(device, &velocloud::Parsed::new(sections));
        let twins: Vec<crate::infrahub::TwinDevice> = summaries
            .iter()
            .map(|(d, s)| {
                crate::infrahub::TwinDevice::of(
                    d,
                    s,
                    facts.get(d),
                    inventory_sites.get(d).map(String::as_str),
                )
            })
            .collect();
        let found = crate::infrahub::cables(&branch, &twins, &summaries);
        e.notes
            .entry(device.clone())
            .or_default()
            .extend(found.notes);
        for m in found.devices.values() {
            if let Some(s) = summaries.get_mut(&m.device) {
                s.cable_source = true;
            }
        }
        for link in found.links {
            let member = |d: &str, p: &str| {
                let name = &found.devices.get(d)?.device;
                let s = summaries.get(name)?;
                let p = s.names.resolve(p);
                s.channel.contains_key(&p).then(|| (name.clone(), p))
            };
            for cable in &link.cables {
                if let Some(a) = member(&cable.a.device, &cable.a.interface)
                    && let Some(b) = member(&cable.b.device, &cable.b.interface)
                {
                    traced_members
                        .entry(a.clone())
                        .or_default()
                        .insert(b.clone());
                    traced_members.entry(b).or_default().insert(a);
                }
            }
            let (near, port) = link.a;
            let Some(s) = summaries.get_mut(&near) else {
                continue;
            };
            s.cables.push(crate::links::CableLink {
                port,
                far: link.b,
                cables: link.cables.into_iter().flat_map(|t| t.cables).collect(),
                spans: link.spans,
            });
        }
    }
    // A port or device that a layer takes down ends no link. Such a port of
    // a cable link is down for the cable guard.
    if let Plan::Scenario(sc) = &plan {
        let port_gone = |dev: &str, port: &str| {
            off.contains(dev) || sc.devices.get(dev).is_some_and(|s| is_down(&s.down, port))
        };
        let cabled: BTreeSet<(String, String)> = summaries
            .iter()
            .flat_map(|(d, s)| {
                s.cables.iter().flat_map(move |c| {
                    std::iter::once((d.clone(), c.port.clone())).chain(c.far.iter().cloned())
                })
            })
            .collect();
        for (d, port) in cabled {
            if port_gone(&d, &port)
                && let Some(s) = summaries.get_mut(&d)
            {
                s.down_ports.insert(port);
            }
        }
        for (d, sum) in &mut summaries {
            let dev_off = off.contains(d);
            sum.tunnel_changed = sc.tunnel_changed.contains(d) && !sc.added_devices.contains(d);
            sum.entries.retain(|p, _| !port_gone(d, p));
            sum.port_macs.retain(|p, _| !port_gone(d, p));
            sum.l3.retain(|p, _| !port_gone(d, p));
            sum.ports.retain(|p, _| !port_gone(d, p));
            sum.routed.retain(|p| !port_gone(d, p));
            sum.port_addresses.retain(|pa| !port_gone(d, &pa.port));
            sum.address_peers.retain(|ap| !port_gone(d, &ap.port));
            sum.behind.retain(|p, _| !port_gone(d, p));
            sum.fabric_ports.retain(|fp| !port_gone(d, &fp.port));
            sum.descriptions.retain(|p, _| !port_gone(d, p));
            let names = &sum.names;
            let channel = &sum.channel;
            let raw_gone = |raw: &str| {
                let resolved = names.resolve(raw);
                port_gone(d, &resolved) || channel.get(&resolved).is_some_and(|ch| port_gone(d, ch))
            };
            sum.neighbours.retain(|n| !raw_gone(&n.port));
            sum.sightings.retain(|sg| !raw_gone(&sg.port));
            sum.transits
                .retain(|t| !port_gone(d, &t.a.0) && !port_gone(d, &t.b.0));
            sum.bindings
                .retain(|b| !port_gone(d, &b.port) && !port_gone(&b.device, &b.far_port));
            sum.macs.retain(|_, (p, _)| !port_gone(d, p));
            if dev_off {
                sum.arp.clear();
                sum.vlans.clear();
            }
        }
    }
    for (d, s) in &summaries {
        for (port, vlans) in &s.ports {
            let ports = if vlans.as_ref().is_some_and(|v| v.edge) {
                &mut e.access_ports
            } else {
                &mut e.bridge_ports
            };
            let vlans = vlans
                .as_ref()
                .map(|v| v.native.iter().chain(&v.tagged).copied().collect());
            ports.insert((d.clone(), port.clone()), vlans);
        }
        let down = plan.down(d);
        for (member, channel) in &s.channel {
            if s.down_ports.contains(member)
                || s.down_ports.contains(channel)
                || off.contains(d)
                || down
                    .as_ref()
                    .is_some_and(|ports| is_down(ports, member) || is_down(ports, channel))
            {
                continue;
            }
            e.channels
                .insert((d.clone(), member.clone()), channel.clone());
        }
        for (channel, min) in &s.min_links {
            e.channel_min_links
                .insert((d.clone(), channel.clone()), *min);
        }
    }
    for (_, site, _) in &parsed {
        for ((d, port), vlans) in unifi::bridge_ports(site) {
            let down = off.contains(&d) || plan.down(&d).is_some_and(|s| is_down(&s, &port));
            if !down {
                e.bridge_ports.insert((d, port), vlans);
            }
        }
    }
    // Include synthetic MACs of added devices so they are never placed as host endpoints.
    for s in summaries.values() {
        device_macs.extend(s.port_macs.values().copied());
    }
    for (d, names) in &other_names {
        if let Some(s) = summaries.get_mut(d) {
            s.other_names = names.iter().cloned().collect();
        }
    }
    let scenario_pass = matches!(plan, Plan::Scenario(_));
    let keep_lowerings = reuse.keep && matches!(plan, Plan::Base(_));
    let gateway_work = match &plan {
        Plan::Scenario(sc) if !gateway_groups.is_empty() => {
            !sc.fhrp_changed.is_empty()
                || !sc.stp.is_empty()
                || !sc.added.is_empty()
                || !sc.off.is_empty()
                || sc
                    .devices
                    .values()
                    .any(|d| !d.down.is_empty() || !d.uncertain.is_empty())
                || sc.sourced.iter().any(|d| gateway_groups.contains_key(d))
        }
        _ => false,
    };
    let held_join = reuse.join.as_deref().filter(|h| {
        !gateway_work
            && scenario_pass
            && h.next_hops == next_hops
            && h.device_macs == device_macs
            && h.macs_unknown == macs_unknown
            && h.summaries == summaries
    });
    let mut placement = None;
    let mut joined = if let Some(h) = held_join {
        e.reused.joined = true;
        h.result.clone()
    } else {
        let (j, p) = crate::links::join_ports(&summaries);
        placement = Some(p);
        j
    };
    // A switch port of a link that only the cables give is not an edge
    // port.
    for row in &joined.cable_guard {
        if row.status != crate::links::CableStatus::CableOnly {
            continue;
        }
        let near = (row.device.clone(), row.port.clone());
        for (d, port) in std::iter::once(&near).chain(&row.cabled) {
            if let Some(Some(v)) = summaries.get(d).and_then(|s| s.ports.get(port)) {
                let vlans = v.native.iter().chain(&v.tagged).copied().collect();
                e.bridge_ports
                    .entry((d.clone(), port.clone()))
                    .or_insert(Some(vlans));
            }
        }
    }
    if let Plan::Scenario(sc) = &mut plan {
        let membership =
            |end: &SwitchPort| e.bridge_ports.get(end).or_else(|| e.access_ports.get(end));
        for (d, ext) in &joined.devices {
            for (p, peers) in &ext.peers {
                let Some(left) = membership(&(d.clone(), p.clone())) else {
                    continue;
                };
                for peer in peers {
                    if let Some(right) = membership(&peer.far) {
                        sc.stp.link(d, &peer.far.0, left, right);
                    } else {
                        sc.stp.routed_peer(&peer.far.0, d);
                    }
                }
            }
        }
        for (site_name, site, _) in &parsed {
            for device in &site.devices {
                sc.stp.link(site_name, &device.name, &None, &None);
            }
        }
        std::mem::take(&mut sc.stp).resolve(&mut sc.devices);
        let mut flushed = false;
        for (d, sum) in &mut summaries {
            let Some(changes) = sc
                .devices
                .get_mut(d)
                .map(|d| &mut d.stp)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            for (p, membership) in &sum.ports {
                let linked = joined
                    .devices
                    .get(d)
                    .is_some_and(|ext| ext.peers.contains_key(p));
                if linked || !membership.as_ref().is_some_and(|v| v.edge) {
                    changes.ports_mut().transit.insert(p.clone());
                }
            }
            let before = sum.macs.len();
            sum.macs.retain(|(v, _), (p, _)| !changes.flushes(p, *v));
            flushed |= before != sum.macs.len();
        }
        // Placement and link inference both read the learned MAC rows.
        if flushed {
            let (j, p) = crate::links::join_ports(&summaries);
            joined = j;
            placement = Some(p);
            e.reused.joined = false;
        }
    }
    let svis: BTreeSet<_> = e
        .ospf_active
        .iter()
        .map(|(d, name)| (d, name))
        .chain(peer_addresses.iter().map(|((d, _, _), name)| (d, name)))
        .filter_map(|(d, name)| Some((nxos::layer2::svi_vlan(name)?, d.clone())))
        .collect();
    if let Some(mut network) = tree.take() {
        network.connect(&summaries, &joined);
        if let Plan::Scenario(sc) = &mut plan {
            network.resolve(
                &sc.tree_base,
                &mut sc.devices,
                &sc.opaque_topology,
                &mut e.spanning_tree,
            );
        } else {
            network.validate_islands(&svis);
            e.tree_base = std::sync::Arc::new(network);
        }
    }
    if let Some(placement) = placement {
        if !gateway_groups.is_empty() {
            use crate::scenario::fhrp::{Network, View};
            let empty = BTreeMap::new();
            let changes = match &plan {
                Plan::Scenario(sc) => &sc.devices,
                _ => &empty,
            };
            let network = Network {
                summaries: &summaries,
                joined: &joined,
                placement: &placement,
                observed: &|d, p, v, bridge| vendor_states.forwarding(d, p, v, bridge),
                changes,
            };
            let none = BTreeSet::new();
            let opaque = match &plan {
                Plan::Scenario(sc) => &sc.opaque_topology,
                _ => &none,
            };
            let mut view = View::read(&gateway_groups, &network, &off, opaque);
            view.profiles(&e.vendors, &unavailable_gateways);
            if let Plan::Scenario(sc) = &mut plan {
                sc.fhrp = sc.gateways.elections(&view, &sc.fhrp_changed);
            } else {
                e.gateways = std::sync::Arc::new(view);
            }
            // Refresh only gateway facts. The join has already resolved
            // cables, channel members, transit links and learned MACs.
            if let Plan::Scenario(sc) = &plan {
                for (d, results) in &sc.fhrp {
                    let ext = crate::links::External {
                        pass: plan.summary_pass(d),
                        added_ports: plan.added_ports(d),
                        ospf: ios_ospf.get(d).cloned(),
                        fhrp: results.clone(),
                        ..Default::default()
                    };
                    let fresh = if let Some((cfg, col, file, _)) = switches.get(d) {
                        nxos::lower::lower_state(
                            d,
                            source(patches, d, file),
                            &nx_profile,
                            cfg,
                            col,
                            vendor_states.nxos[d].clone(),
                            &ext,
                        )
                        .1
                    } else if let Some((cfg, file, _)) = xr.get(d) {
                        iosxr::lower::lower_state(
                            d,
                            source(patches, d, file),
                            &xr_profile,
                            cfg,
                            vendor_states.iosxr[d].clone(),
                            &ext,
                        )
                        .1
                    } else if let Some((cfg, file, _)) = xe.get(d) {
                        iosxe::lower::lower_state(
                            d,
                            source(patches, d, file),
                            &xe_profile,
                            cfg,
                            vendor_states.iosxe[d].clone(),
                            &ext,
                        )
                        .1
                    } else {
                        continue;
                    };
                    if let Some(sum) = summaries.get_mut(d) {
                        sum.vlans = fresh.vlans;
                        sum.fhrp = fresh.fhrp;
                    }
                }
            }
        }
        placement.finish(
            &summaries,
            &mut joined,
            &next_hops,
            &device_macs,
            &macs_unknown,
        );
    }
    let original = keep_lowerings.then(|| (next_hops.clone(), joined.clone()));
    for (d, sum) in &summaries {
        if !sum.evpn_hosts.is_empty()
            && let Some(x) = bgp_devices.get_mut(d)
        {
            plan.attach_hosts(d, sum, x);
        }
    }
    let bridges = bridge_attachments(&plan, &e.tree_base, &summaries, &joined, &svis);
    let mut bridge_ends = BTreeMap::new();
    let mut owners = crate::bgp_build::GatewayOwners::new();
    for (key, interface) in peer_addresses {
        owners
            .entry((key.1.clone(), key.2))
            .and_modify(|owner| *owner = None)
            .or_insert(Some((key.0.clone(), interface.clone())));
        if let Some(island) = bridges.get(&(key.0.clone(), interface.clone())) {
            bridge_ends
                .entry(key)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(crate::bgp_build::BridgeInterface {
                    interface,
                    island: island.clone(),
                }));
        }
    }
    let scenario = match &plan {
        Plan::Scenario(sc) => Some(crate::bgp_build::Scenario {
            bridge_ends: &bridge_ends,
            base: sc.base_bgp.as_deref(),
            call: 0,
            down_addresses: &down_addresses,
            uncertain_addresses: &uncertain_addresses,
            sessions: &sc.sessions,
            graceful: &sc.graceful,
            filters: &sc.filters,
            cleared: &sc.cleared,
            checked: sc.checked.is_some(),
            routes: &sc.routes,
            spans: &sc.spans,
            sourced: &sc.sourced,
        }),
        _ => None,
    };
    // Synthesize peer neighbour entries for each `link-add` layer so paths
    // over newly added routed links resolve with an explicit assumption.
    if let Plan::Scenario(sc) = &plan {
        for a in &sc.added {
            for ((d1, p1), (d2, p2)) in [(&a.near, &a.far), (&a.far, &a.near)] {
                let (Some(near_sum), Some(far_sum)) = (summaries.get(d1), summaries.get(d2)) else {
                    continue;
                };
                if !joined
                    .devices
                    .get(d1)
                    .is_some_and(|e| e.peers.contains_key(p1))
                {
                    continue;
                }
                let Some(&far_mac) = far_sum.port_macs.get(p2) else {
                    continue;
                };
                let assumption = if sc.added_devices.contains(d1) || sc.added_devices.contains(d2) {
                    format!(
                        "{}; {}",
                        crate::scenario::ADDED_LINK_ARP_ASSUMPTION,
                        crate::scenario::ADDED_DEVICE_ASSUMPTION
                    )
                } else {
                    crate::scenario::ADDED_LINK_ARP_ASSUMPTION.to_string()
                };
                for pa in &far_sum.port_addresses {
                    if pa.port != *p2 {
                        continue;
                    }
                    let assumption = match pa.vlan {
                        Some(v)
                            if near_sum.port_mac_subs.contains(&(p1.clone(), v))
                                || far_sum.port_mac_subs.contains(&(p2.clone(), v)) =>
                        {
                            format!(
                                "{assumption}; {}",
                                crate::scenario::ADDED_SUB_INTERFACE_MAC_ASSUMPTION
                            )
                        }
                        _ => assumption.clone(),
                    };
                    let local_iface = match pa.vlan {
                        None => p1.clone(),
                        Some(v) => {
                            match near_sum
                                .port_addresses
                                .iter()
                                .find(|x| x.port == *p1 && x.vlan == Some(v))
                                .and_then(|x| x.interface.clone())
                            {
                                Some(name) => name,
                                None => continue,
                            }
                        }
                    };
                    let mut spans = vec![a.span.clone()];
                    spans.extend(pa.spans.iter().cloned());
                    joined
                        .devices
                        .entry(d1.clone())
                        .or_default()
                        .added_neighbours
                        .push(crate::links::AddedNeighbour {
                            interface: local_iface,
                            address: pa.address,
                            far_device: d2.clone(),
                            mac: far_mac,
                            spans,
                            assumption: assumption.clone(),
                        });
                }
            }
        }
    }
    if matches!(plan, Plan::Base(_)) {
        for (d, ext) in &joined.devices {
            if !ext.endpoints.is_empty() {
                e.endpoints.insert(d.clone(), ext.endpoints.clone());
            }
        }
    }
    if let Plan::Scenario(sc) = &plan {
        // Physical host attachment is a property of the base snapshot. Keep
        // base endpoints whose own access port is still up and an unlinked
        // edge port, and restore missing host table entries when an upstream
        // link failure splits a broadcast domain.
        for (d, eps) in &sc.base_endpoints {
            if sc.off.contains(d) {
                continue;
            }
            let Some(sum) = summaries.get(d) else {
                continue;
            };
            let ext = joined.devices.entry(d.clone()).or_default();
            let mut added_any = false;
            for ep in eps {
                let port_up_edge = matches!(
                    sum.ports.get(&ep.port),
                    Some(Some(pv)) if pv.edge
                );
                if !port_up_edge || ext.peers.contains_key(&ep.port) {
                    continue;
                }
                if let Some(existing) = ext
                    .endpoints
                    .iter_mut()
                    .find(|x| x.port == ep.port && x.mac == ep.mac)
                {
                    let mut hosts = None;
                    for (prefix, host) in ep.hosts.entries() {
                        if existing.hosts.get(&prefix).is_none()
                            && !existing.conflicts.contains_key(&prefix)
                        {
                            hosts
                                .get_or_insert_with(|| (*existing.hosts).clone())
                                .insert(prefix, host.clone());
                        }
                    }
                    if let Some(table) = hosts {
                        existing.hosts = std::sync::Arc::new(table);
                    }
                    for (prefix, owners) in ep.conflicts.iter() {
                        if existing.hosts.get(prefix).is_none()
                            && !existing.conflicts.contains_key(prefix)
                        {
                            std::sync::Arc::make_mut(&mut existing.conflicts)
                                .insert(*prefix, owners.clone());
                        }
                    }
                    if existing.gateway.is_empty() {
                        existing.gateway = ep.gateway.clone();
                    }
                    for prefix in &ep.local {
                        if !existing.local.contains(prefix) {
                            existing.local.push(*prefix);
                        }
                    }
                    for (addr, span) in &ep.addrs {
                        if !existing.addrs.iter().any(|(a, _)| a == addr) {
                            existing.addrs.push((*addr, span.clone()));
                        }
                    }
                } else {
                    ext.endpoints.push(ep.clone());
                    added_any = true;
                }
            }
            if added_any {
                ext.endpoints
                    .sort_by(|a, b| (&a.port, a.mac).cmp(&(&b.port, b.mac)));
            }
        }
    }
    for (d, ext) in &joined.devices {
        for (port, peers) in &ext.peers {
            e.links.insert(
                (d.clone(), port.clone()),
                peers.iter().map(|p| p.far.clone()).collect(),
            );
        }
    }
    for (_, site, _) in &parsed {
        for (a, b) in unifi::intra_links(site) {
            let a_down = off.contains(&a.0) || plan.down(&a.0).is_some_and(|s| is_down(&s, &a.1));
            let b_down = off.contains(&b.0) || plan.down(&b.0).is_some_and(|s| is_down(&s, &b.1));
            if a_down || b_down {
                continue;
            }
            let list_a = e.links.entry(a.clone()).or_default();
            if !list_a.contains(&b) {
                list_a.push(b.clone());
            }
            let list_b = e.links.entry(b).or_default();
            if !list_b.contains(&a) {
                list_b.push(a);
            }
        }
    }
    for (d, notes) in std::mem::take(&mut joined.notes) {
        e.notes.entry(d).or_default().extend(notes);
    }
    // Carry a cable through aggregation only when its logical link survived
    // the guard. Reject conflicting member pairings even on the same bundle.
    let aggregate = |p: &SwitchPort| Some((p.0.clone(), e.channels.get(p)?.clone()));
    let rejected: BTreeSet<_> = joined
        .cable_guard
        .iter()
        .filter(|r| r.status == crate::links::CableStatus::Differ)
        .map(|r| (r.device.clone(), r.port.clone()))
        .collect();
    for (a, candidates) in &mut traced_members {
        candidates.retain(|b| {
            let (Some(a), Some(b)) = (aggregate(a), aggregate(b)) else {
                return false;
            };
            !rejected.contains(&a)
                && !rejected.contains(&b)
                && e.links.get(&a).is_some_and(|peers| peers.contains(&b))
        });
    }
    for (a, b) in std::mem::take(&mut joined.member_links) {
        if e.channels.contains_key(&a) && e.channels.contains_key(&b) {
            traced_members.entry(a).or_default().insert(b);
        }
    }
    for (a, candidates) in &traced_members {
        if candidates.len() == 1
            && let Some(b) = candidates.first()
            && traced_members
                .get(b)
                .is_some_and(|ends| ends.len() == 1 && ends.contains(a))
        {
            e.member_links.insert(a.clone(), b.clone());
        }
    }
    let paired: BTreeSet<_> = e.member_links.keys().filter_map(aggregate).collect();
    for (member, channel) in &e.channels {
        if !e.member_links.contains_key(member)
            && paired.contains(&(member.0.clone(), channel.clone()))
        {
            e.notes.entry(member.0.clone()).or_default().push(format!(
                "{channel}: member {} has no confirmed far member",
                member.1
            ));
        }
    }
    // The BGP peers with their far ends; a peer outside the twin is a
    // router, not an endpoint.
    e.bgp = std::mem::take(&mut joined.bgp);
    e.seen = std::mem::take(&mut joined.seen);
    e.cable_guard = std::mem::take(&mut joined.cable_guard);
    // The OSPF databases of the twin over the link join, and the IGP view of
    // each device with BGP over them.
    let ospf_routers: BTreeSet<String> = ospf_in.keys().cloned().collect();
    let added_ends: BTreeSet<(String, String)> = match &plan {
        Plan::Scenario(sc) => sc
            .added
            .iter()
            .flat_map(|a| [a.near.clone(), a.far.clone()])
            .collect(),
        _ => BTreeSet::new(),
    };
    let mut added_ospf = match &plan {
        Plan::Scenario(sc) => added_links(&sc.added, &summaries),
        _ => BTreeMap::new(),
    };
    for (d, input) in ospf_in.iter_mut() {
        input.direct = direct_links(d, &summaries, &joined, &ospf_routers, &added_ends);
        input.far_ports = far_ports(d, &summaries, &joined, &ospf_routers, &added_ends);
        input.added_links = added_ospf.remove(d).unwrap_or_default();
        for name in input.added_links.keys() {
            let key = (d.clone(), name.clone());
            let collected = link_mtu
                .get(&key)
                .copied()
                .or_else(|| e.mtu.get(&key).map(|m| m.bytes))
                .and_then(|m| u32::try_from(m).ok());
            if let Some(m) = collected {
                input.mtus.insert(name.clone(), m);
            }
        }
        if let Plan::Scenario(sc) = &plan {
            for x in input
                .config
                .processes
                .iter_mut()
                .flat_map(|p| p.interfaces.iter_mut())
            {
                if let Some(m) = sc.mtu_layers.get(&(d.clone(), x.name.clone())) {
                    x.mtu = Some(*m);
                }
            }
        }
    }
    let mut observed = OspfPeers::new();
    let mut selected = BTreeSet::new();
    for (device, ospf) in &collected_ospf {
        for database in &ospf.databases {
            if !ospf.neighbor_tables.contains(&(
                database.vrf.clone(),
                database.version,
                database.process.clone(),
            )) {
                continue;
            }
            for n in &database.neighbors {
                if neighbour_up(n.state.as_deref())
                    && let (Some(interface), Some(address)) = (&n.interface, n.address)
                {
                    observed.insert((
                        device.clone(),
                        database.vrf.clone(),
                        interface.clone(),
                        address,
                    ));
                }
            }
        }
    }
    for (device, state) in vendor_states.iosxr.iter().chain(
        vendor_states
            .iosxe
            .iter()
            .map(|(device, state)| (device, &state.l3)),
    ) {
        if let Some(Ok(rib)) = &state.rib {
            for r in &rib.paths {
                if !r.backup
                    && r.other_vrf.is_none()
                    && let (Some(interface), Some(gateway)) = (&r.interface, r.gateway)
                {
                    let protocol = r.protocol.split_whitespace().next();
                    if protocol == Some("O") {
                        observed.insert((
                            device.clone(),
                            r.vrf.clone(),
                            interface.clone(),
                            gateway,
                        ));
                    }
                    if check_paths && matches!(protocol, Some("O" | "S" | "S*")) {
                        selected.insert((
                            device.clone(),
                            r.vrf.clone(),
                            interface.clone(),
                            gateway,
                        ));
                    }
                }
            }
        }
    }
    for (device, data) in routers
        .iter()
        .map(|(d, r)| (d, &r.col))
        .chain(switches.iter().map(|(d, (_, data, ..))| (d, data)))
    {
        for r in &data.routes {
            if r.selected
                && r.active != Some(false)
                && let (Some(interface), Some(gateway)) =
                    (&r.interface, r.next_hop.as_ref().and_then(Typed::value))
            {
                let protocol = r.protocol.as_str();
                if protocol.starts_with("ospf") {
                    observed.insert((
                        device.clone(),
                        r.vrf.to_string(),
                        interface.to_string(),
                        gateway,
                    ));
                }
                if check_paths && (protocol.starts_with("ospf") || protocol == "static") {
                    selected.insert((
                        device.clone(),
                        r.vrf.to_string(),
                        interface.to_string(),
                        gateway,
                    ));
                }
            }
        }
    }
    let reciprocal = reciprocal_gateways(
        &transport_interfaces,
        &owners,
        &selected,
        &summaries,
        &e.links,
        &bridges,
    );
    for ((device, port), gateway) in reciprocal.keys() {
        let (vrf, _) = &transport_interfaces[device][port];
        observed.insert((device.clone(), vrf.clone(), port.clone(), *gateway));
    }
    check_bridge_adjacencies(
        &bridges,
        &observed,
        &collected_ospf,
        &single_svi_trunks(&plan, &e.tree_base, &summaries, &joined, &svis),
        &joined,
        &mut ospf_in,
    );
    let mut ospf_calls = OspfCalls {
        held: reuse.ospf.clone().filter(|_| scenario_pass),
        kept: reuse.keep.then(Vec::new),
        call: 0,
        reused: 0,
    };
    let (mut ospf_notes, contradicted) = ospf_calls.run(
        &ospf_in,
        &mut routers,
        &mut switches,
        &mut ios_ospf,
        &ios_names,
    );
    e.ospf_contradicted = contradicted;
    bgp_igp(
        &mut bgp_devices,
        &routers,
        &switches,
        &xr,
        &xe,
        &vendor_states,
        &ios_ospf,
        &ospf_in,
        patches,
        &plan,
    );
    // The BGP calculation over the sessions of the join. The base pass of
    // a scenario keeps what each calculation reads.
    let mut calls = BgpCalls {
        paths: crate::bgp_build::TransportPaths {
            links: &e.links,
            reciprocal: &reciprocal,
            attachments: &bridges,
            owners: &owners,
            interfaces: &transport_interfaces,
            bridges: &bridge_ends,
        },
        budget: Default::default(),
        scenario,
        keep: matches!(plan, Plan::Base(_)),
        results: matches!(plan, Plan::Base(_)),
        reads: Vec::new(),
        held: reuse.bgp,
        call: 0,
        reused: 0,
    };
    let mut resolving = crate::bgp_build::Rounds::new();
    let mut first = match calls.calculate(&bgp_devices, &e.bgp, &resolving) {
        std::ops::ControlFlow::Continue(full) => full,
        std::ops::ControlFlow::Break(next) => {
            resolving = next;
            calls.build(&bgp_devices, &e.bgp, &resolving)
        }
    };
    // The first round with an unknown route runs again with the routes of
    // the calculation before that resolve a next hop, until these routes do
    // not change.
    for _ in calls.call..crate::bgp_build::FIRST_ROUND_CALCULATIONS {
        let next = crate::bgp_build::resolving(&first.installed);
        if next == resolving || first.installed.values().all(|i| i.unknown.is_empty()) {
            break;
        }
        drop(first);
        first = calls.build(&bgp_devices, &e.bgp, &next);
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
        let start = first.installed.clone();
        let mut last = first;
        let mut changed: BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>> = BTreeMap::new();
        let rounds = rsim_routing::rounds::run(start, rsim_routing::rounds::MAX_ROUNDS, |state| {
            for (d, input) in ospf_in.iter_mut() {
                input.bgp = bgp_routes(state, d, bgp_vrfs.get(d), last.vrfs.get(d));
            }
            ospf_notes = ospf_calls
                .run(
                    &ospf_in,
                    &mut routers,
                    &mut switches,
                    &mut ios_ospf,
                    &ios_names,
                )
                .0;
            bgp_igp(
                &mut bgp_devices,
                &routers,
                &switches,
                &xr,
                &xe,
                &vendor_states,
                &ios_ospf,
                &ospf_in,
                patches,
                &plan,
            );
            last = calls.build(&bgp_devices, &e.bgp, state);
            let next = last.installed.clone();
            add_changed(&mut changed, state, &next);
            next
        });
        let note = match rounds {
            rsim_routing::rounds::Rounds::Converged { rounds, .. } => {
                format!("routing rounds: {} rounds", rounds + 1)
            }
            rsim_routing::rounds::Rounds::Cycle { first, states } => {
                let why = format!(
                    "routing rounds: a cycle of {} rounds from round {}",
                    states.len(),
                    first + 1
                );
                let oscillating = oscillating_prefixes(&states);
                let settled = settled_with_unknown(&states[0], &oscillating);
                for (d, input) in ospf_in.iter_mut() {
                    input.bgp = bgp_routes(&settled, d, bgp_vrfs.get(d), last.vrfs.get(d));
                }
                ospf_notes = ospf_calls
                    .run(
                        &ospf_in,
                        &mut routers,
                        &mut switches,
                        &mut ios_ospf,
                        &ios_names,
                    )
                    .0;
                bgp_igp(
                    &mut bgp_devices,
                    &routers,
                    &switches,
                    &xr,
                    &xe,
                    &vendor_states,
                    &ios_ospf,
                    &ospf_in,
                    patches,
                    &plan,
                );
                last = calls.build(&bgp_devices, &e.bgp, &settled);
                mark_oscillating(
                    &mut last,
                    &bgp_devices,
                    &e.bgp,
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
                add_changed(&mut changed, &prev, &last_state);
                let mut adj = bgp_adjacency(&bgp_devices, &e.bgp);
                connect_igp(&mut adj, &bgp_devices, &ospf_in);
                let oscillating = unsettled_components(&changed, &[&prev, &last_state], &adj);
                let settled = settled_with_unknown(&prev, &oscillating);
                for (d, input) in ospf_in.iter_mut() {
                    input.bgp = bgp_routes(&settled, d, bgp_vrfs.get(d), last.vrfs.get(d));
                }
                ospf_notes = ospf_calls
                    .run(
                        &ospf_in,
                        &mut routers,
                        &mut switches,
                        &mut ios_ospf,
                        &ios_names,
                    )
                    .0;
                bgp_igp(
                    &mut bgp_devices,
                    &routers,
                    &switches,
                    &xr,
                    &xe,
                    &vendor_states,
                    &ios_ospf,
                    &ospf_in,
                    patches,
                    &plan,
                );
                last = calls.build(&bgp_devices, &e.bgp, &settled);
                mark_oscillating(
                    &mut last,
                    &bgp_devices,
                    &e.bgp,
                    &ospf_in,
                    &oscillating,
                    &why,
                    rsim_routing::bgp::ConvergenceKind::Unknown,
                );
                why
            }
        };
        e.notes.entry("estate".to_string()).or_default().push(note);
        last.reads = std::mem::take(&mut calls.reads);
        bgp_build = Some(last);
    }
    e.reused.ospf = ospf_calls.reused;
    e.reused.bgp = calls.reused;
    e.ospf_builds = ospf_calls.kept.unwrap_or_default();
    // The notes of the last OSPF build, and the database guard of its
    // databases against the collected databases.
    for (device, n) in &ospf_notes {
        e.notes
            .entry(device.clone())
            .or_default()
            .push(format!("{} {}: {}", n.kind, n.subject, n.detail));
    }
    let mut ospf_rows: BTreeMap<String, Vec<rsim_guard::ospf::LsaRow>> = BTreeMap::new();
    let mut differences = BTreeMap::new();
    for (device, collected) in &collected_ospf {
        let built = routers
            .get(device)
            .and_then(|r| r.col.ospf.as_ref())
            .or_else(|| switches.get(device).and_then(|s| s.1.ospf.as_ref()))
            .or_else(|| ios_ospf.get(device));
        let mine = built.map(|b| b.databases.as_slice()).unwrap_or_default();
        let rows = compare_ospf(mine, collected, |db, row| {
            use rsim_guard::ospf::Category;
            if matches!(
                row.category,
                Category::Differ | Category::OnlyBuilt | Category::OnlyCollected
            ) {
                let key = (
                    device.clone(),
                    db.vrf.clone(),
                    db.version,
                    db.process.clone(),
                );
                differences
                    .entry(key)
                    .or_insert_with(BTreeSet::new)
                    .insert(row.area);
            }
        });
        if !rows.is_empty() {
            ospf_rows.insert(device.clone(), rows);
        }
    }
    e.ospf_guard = ospf_rows;
    if matches!(plan, Plan::Base(_)) && !differences.is_empty() {
        for (area, members) in rsim_routing::ospf::build::flooding_domains(&ospf_in) {
            if !members.iter().any(|key| {
                differences
                    .get(key)
                    .is_some_and(|areas| area.is_none() || areas.contains(&area))
            }) {
                continue;
            }
            // An ABR advertises an area's costs beyond the area where
            // the LSAs differ. Retain the source prefixes for the AS
            // component only, with each process's own VRF and ID.
            let mut prefixes = BTreeSet::new();
            let mut costs = crate::ospf::routes::CostGuard::default();
            for key in &members {
                let Some(areas) = differences.get(key) else {
                    continue;
                };
                let (device, vrf, version, process) = key;
                let built = routers
                    .get(device)
                    .and_then(|r| r.col.ospf.as_ref())
                    .or_else(|| switches.get(device).and_then(|s| s.1.ospf.as_ref()))
                    .or_else(|| ios_ospf.get(device));
                if let Some(area) = area {
                    if areas.contains(&Some(area))
                        && let Some(base) = built
                            .and_then(|o| o.of(*version, vrf).find(|db| db.process == *process))
                        && let Some(observed) = collected_ospf
                            .get(device)
                            .and_then(|o| o.of(*version, vrf).find(|db| db.process == *process))
                    {
                        costs.compare(area, base, observed);
                    }
                    continue;
                }
                for o in built.into_iter().chain(collected_ospf.get(device)) {
                    for db in o.of(*version, vrf).filter(|db| db.process == *process) {
                        for source in areas.iter().flatten() {
                            prefixes.extend(crate::ospf::routes::summary_sources(db, *source));
                        }
                    }
                }
            }
            let costs = std::sync::Arc::new(costs);
            let summary_prefixes = std::sync::Arc::new(prefixes);
            for (device, vrf, version, process) in members {
                let scopes = e.ospf_differs.entry(device).or_default();
                std::sync::Arc::make_mut(scopes).insert((
                    vrf,
                    Some(crate::scenario::OspfScope {
                        process: Some((version, process)),
                        area,
                        summary_prefixes: summary_prefixes.clone(),
                        costs: costs.clone(),
                    }),
                ));
            }
        }
    }
    let ospf_devices: BTreeSet<&String> = routers
        .keys()
        .chain(switches.keys())
        .chain(ios_ospf.keys())
        .collect();
    let mut cost_databases = BTreeMap::new();
    for device in ospf_devices {
        let built = routers
            .get(device)
            .and_then(|r| r.col.ospf.as_ref())
            .or_else(|| switches.get(device).and_then(|s| s.1.ospf.as_ref()))
            .or_else(|| ios_ospf.get(device));
        if let Some(b) = built {
            if let Plan::Scenario(sc) = &plan
                && sc
                    .devices
                    .get(device)
                    .is_some_and(|s| !s.ospf_differs.is_empty())
            {
                for db in &b.databases {
                    cost_databases.insert(
                        (
                            device.clone(),
                            db.vrf.clone(),
                            db.version,
                            db.process.clone(),
                        ),
                        db,
                    );
                }
            }
            // External LSAs reach OSPF-only devices as well. Use the
            // receiving database's VRF and flooding scope.
            if let Some(build) = &mut bgp_build {
                for db in &b.databases {
                    for gap in &db.gaps {
                        if let rsim_routing::ospf::GapReach::Import(range) = &gap.reach {
                            build
                                .vrfs
                                .entry(device.clone())
                                .or_default()
                                .entry(db.vrf.clone())
                                .or_default()
                                .include_import(range);
                        }
                    }
                }
            }
            e.control
                .adjacencies
                .extend(crate::control::adjacencies(device, &b.databases));
        }
    }
    if let Plan::Scenario(sc) = &mut plan
        && !cost_databases.is_empty()
    {
        crate::ospf::routes::check_costs(&mut sc.devices, &ospf_in, &cost_databases);
    }
    e.control.adjacencies.sort();
    e.control.adjacencies.dedup();
    let mut bgp_vrfs = BTreeMap::new();
    if let Some(b) = &mut bgp_build {
        missing.extend(b.refused.iter().map(|(n, text)| (Some(*n), text.clone())));
        for (d, n) in b.notes.iter().chain(&b.gaps) {
            e.notes
                .entry(d.clone())
                .or_default()
                .extend(n.iter().cloned());
        }
        bgp_vrfs = std::mem::take(&mut b.vrfs);
    }
    next_hops.extend(joined.bgp_outside.iter().copied());

    // The addresses behind the uplinks of the devices, and the segment
    // facts of the ports of the UniFi devices with a link of the join.
    let behind: BTreeSet<std::net::IpAddr> = summaries
        .values()
        .flat_map(|s| s.behind.values())
        .flat_map(|b| b.addresses.iter().map(|(a, _)| *a))
        .collect();
    let mut segments: BTreeMap<(String, String, Option<u16>), crate::links::VlanInfo> =
        BTreeMap::new();
    let base_pve_seen = match &plan {
        Plan::Scenario(sc) => Some(&sc.base_pve_seen),
        _ => None,
    };
    let mut segment_routers = BTreeMap::new();
    let mut l2: BTreeMap<String, vyos::Layer2Links> = BTreeMap::new();
    let mut extra: BTreeMap<String, Vec<collected::NeighbourRow>> = BTreeMap::new();
    let scenario_down: BTreeMap<String, BTreeSet<String>> = match &plan {
        Plan::Scenario(sc) => sc
            .devices
            .iter()
            .map(|(d, s)| (d.clone(), s.down.clone()))
            .collect(),
        _ => BTreeMap::new(),
    };
    let added_ports: BTreeMap<String, BTreeSet<String>> = match &plan {
        Plan::Scenario(sc) => {
            let mut m: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for a in &sc.added {
                m.entry(a.near.0.clone())
                    .or_default()
                    .insert(a.near.1.clone());
                m.entry(a.far.0.clone())
                    .or_default()
                    .insert(a.far.1.clone());
            }
            m
        }
        _ => BTreeMap::new(),
    };
    let profile = unifi_profile();
    for (device, site, files) in &parsed {
        // The far end of the link of the device with no uplink peer, from
        // the join.
        let mut router = site
            .devices
            .iter()
            .filter(|d| d.uplink_peer.is_none())
            .find_map(|d| {
                let port = d.uplink_port?;
                let peers = joined
                    .devices
                    .get(&d.name)?
                    .peers
                    .get(&format!("port/{port}"))?;
                let [p] = peers.as_slice() else {
                    return None;
                };
                let far = summaries.get(&p.far.0)?;
                Some(unifi::RouterPort {
                    device: p.far.0.clone(),
                    interface: p.far.1.clone(),
                    switch: d.mac.clone(),
                    port,
                    mac: *far.port_macs.get(&p.far.1)?,
                    handoff: p.target.clone(),
                    facts: far.facts.get(&p.far.1).cloned(),
                    vlans: far.l3.get(&p.far.1).cloned().unwrap_or_default(),
                    provenance: p.provenance.clone(),
                })
            });
        // The router keeps the addresses of a VLAN only when the MAC of the
        // sub-interface of the VLAN is the MAC of the port.
        if let Some(r) = &mut router
            && let Some(far) = summaries.get(&r.device)
        {
            let mut dropped = Vec::new();
            let (dev, port) = (r.device.clone(), r.interface.clone());
            r.vlans
                .retain(|tag, _| match crate::links::address_mac(far, &port, *tag) {
                    Ok(_) => true,
                    Err(why) => {
                        dropped.push(format!("router {dev} {why}, no router address on the site"));
                        false
                    }
                });
            e.notes.entry(device.clone()).or_default().extend(dropped);
        }
        if matches!(plan, Plan::Base(_))
            && let Some(r) = &router
        {
            e.unifi_routers
                .insert(device.clone(), unifi::RouterFacts::from_port(r));
        }
        let low = unifi::lower(
            device,
            site,
            &profile,
            files,
            router.as_ref(),
            &next_hops,
            unifi::Joins {
                router_state: router
                    .as_ref()
                    .and_then(|r| routers.get(&r.device))
                    .map(|r| &r.col),
                external: &joined.devices,
                behind: &behind,
                stp: match &plan {
                    Plan::Scenario(sc) => sc.devices.get(device).map(|d| (&d.stp, &sc.spans[..])),
                    _ => None,
                },
                scenario: match &plan {
                    Plan::Scenario(sc) => Some(unifi::Scenario {
                        down: &scenario_down,
                        off: &off,
                        spans: &sc.spans,
                        base_router: sc.base_unifi_routers.get(device),
                        base_behind: sc.base_unifi_behind.get(device),
                        added_ports: &added_ports,
                    }),
                    _ => None,
                },
            },
        );
        if matches!(plan, Plan::Base(_)) {
            e.unifi_behind.insert(device.clone(), low.behind);
        }
        segment_routers.extend(low.segment_routers);
        segments.extend(low.segments.clone());
        if let Some(r) = &router {
            // The clients of the site are neighbours of the router on the
            // interface of their VLAN.
            for c in &site.clients {
                let network = low.client_networks.get(&c.index);
                let (Some(ip), Some(net)) = (&c.ip, network.and_then(|n| site.network(n))) else {
                    continue;
                };
                if !r.vlans.contains_key(&net.vlan) {
                    continue;
                }
                let interface = match net.vlan {
                    Some(v) => format!("{}.{v}", r.interface),
                    None => r.interface.clone(),
                };
                extra
                    .entry(r.device.clone())
                    .or_default()
                    .push(collected::NeighbourRow {
                        interface: interface.into(),
                        ip: Typed::new(ip),
                        mac: Some(Typed::new(&c.mac)),
                        state: Some("CLIENT".into()),
                        span: SourceSpan::row(
                            &files.clients,
                            u32::try_from(c.index + 1).unwrap_or(u32::MAX),
                        ),
                    });
            }
        }
        e.notes.entry(device.clone()).or_default().extend(low.notes);
        for f in low.functions {
            e.builder.add_arc(plan.function(f));
        }
        for x in low.endpoints {
            e.builder.endpoint(x);
        }
        for a in low.attachments {
            e.builder.attachment(a);
        }
    }

    let mut guest_facts = pve::lower::GuestFacts::new(&pve_clusters);
    if !pve_clusters.is_empty() {
        let routes = GuestSegments {
            joined: &joined,
            summaries: &summaries,
            segment_routers: &segment_routers,
        };
        let observations = routers
            .iter()
            .map(|(d, r)| (d, &r.col))
            .chain(switches.iter().map(|(d, (_, col, _, _))| (d, col)));
        guest_facts.seen = routes.addresses(&guest_links, &parsed, &segments, observations);
        if matches!(plan, Plan::Base(_)) {
            e.pve_seen.clone_from(&guest_facts.seen);
        }
        guest_facts.routes = pve_host_routes(
            &pve_clusters,
            &routes,
            &guest_facts.seen,
            base_pve_seen,
            &routers,
            &switches,
            &mut e.notes,
        );
    }

    // The links of the routers from the join.
    for r in routers.keys() {
        let Some(ext) = joined.devices.get(r) else {
            continue;
        };
        for (iface, peers) in &ext.peers {
            if let [p] = peers.as_slice() {
                l2.entry(r.clone()).or_default().insert(
                    iface.clone(),
                    (p.target.clone(), p.provenance.clone(), p.remote.clone()),
                );
            }
        }
    }

    // The raw sections of the sites, enterprises, accounts and clusters are
    // not read after this point.
    drop((sites, enterprises, accounts, clusters));

    // The final lowerings of the base for a scenario pass, and the final
    // lowerings that a base pass keeps.
    let held_lowerings = reuse.lowerings.as_deref().filter(|_| scenario_pass);
    // A device takes the final lowering of the base when it takes the
    // parsed input of the base and a layer takes no interface of it down.
    let held_for = |device: &String, reused: &Reused| {
        held_lowerings
            .and_then(|h| h.get(device))
            .filter(|_| reused.parsed.contains(device) && !off.contains(device))
    };

    // The routers, with the layer 2 links and the addresses of the devices
    // of the twin.
    let profile = vyos::profile();
    let mut twin_addresses = device_addresses(&summaries);
    twin_addresses.extend(skipped_addresses);
    // Election states decide forwarding. A configured virtual address is
    // internal even when no router can currently be identified as active.
    for (group, _) in gateway_groups.values().flatten() {
        twin_addresses.extend(group.vips.iter().copied());
    }
    // A failed address observation is local to the interface. An ARP
    // response from a known port remains internal even if DHCP is stale.
    let mut unresolved_macs = BTreeMap::new();
    for (name, router) in &routers {
        let col = &router.col;
        for link in &col.links {
            if let Some(mac) = link.mac.as_ref().and_then(|m| m.value())
                && (col
                    .unread_of(rsim_store::ADDRESSES.name)
                    .any(|row| row.interface.as_ref().is_none_or(|i| i == &link.interface))
                    || col.sections.get("addresses").is_some_and(|s| {
                        matches!(
                            s.state,
                            collected::Freshness::Stale | collected::Freshness::Missing
                        )
                    }))
            {
                unresolved_macs.insert(
                    mac,
                    format!("{name}: address of {} was not read", link.interface),
                );
            }
        }
    }
    if !unresolved_macs.is_empty() {
        for summary in summaries.values() {
            for (_, ip, mac, _) in &summary.arp {
                if let Some(detail) = unresolved_macs.get(mac) {
                    twin_addresses.insert(*ip);
                    gateway_causes.entry(*ip).or_insert_with(|| detail.clone());
                }
            }
        }
    }
    // VyOS and Cisco routers use the same address set to classify exits.
    let same_addresses = reuse
        .join
        .as_deref()
        .is_some_and(|h| h.gateway_causes == gateway_causes && h.addresses == twin_addresses);
    let same_gateway_evidence = |device: &str, held: &Lowering| {
        // Only the local port's neighbour can invalidate a gateway mark.
        // A pure bridge has no routed handoff to invalidate at all.
        (same_addresses
            && reuse.join.as_deref().is_some_and(|h| {
                h.result.internal_peers.get(device) == joined.internal_peers.get(device)
            }))
            || !held.added.functions.iter().any(|f| {
                let any: &dyn std::any::Any = f.as_ref();
                any.downcast_ref::<rsim_functions::Egress>()
                    .is_some_and(|out| {
                        out.mode == rsim_functions::EgressMode::Routed && out.links.is_empty()
                    })
            })
    };
    if let Some((next_hops, result)) = original {
        e.join = Some(std::sync::Arc::new(HeldJoin {
            summaries,
            next_hops,
            device_macs,
            macs_unknown,
            result,
            addresses: twin_addresses.clone(),
            gateway_causes: gateway_causes.clone(),
        }));
    }
    for (device, r) in routers {
        let device = &device;
        let links = l2.get(device).cloned().unwrap_or_default();
        let mut col = r.col;
        // A client row replaces an ARP entry with no MAC or a failed
        // state, and does not replace a usable ARP entry.
        let mut clients = Vec::new();
        for row in extra.remove(device).unwrap_or_default() {
            let usable = |n: &collected::NeighbourRow| {
                n.mac.is_some()
                    && !n
                        .state
                        .as_deref()
                        .is_some_and(|s| s.contains("FAILED") || s.contains("INCOMPLETE"))
            };
            let same = |n: &collected::NeighbourRow| n.ip == row.ip && n.interface == row.interface;
            if col.neighbours.iter().any(|n| same(n) && usable(n)) {
                continue;
            }
            col.neighbours.retain(|n| !same(n));
            clients.push(row);
        }
        col.neighbours.extend(clients);
        let pass = plan.pass(device);
        let bgp_routes = bgp_vrfs.remove(device).unwrap_or_default();
        let added_neighbours = joined
            .devices
            .get(device)
            .map(|e| e.added_neighbours.as_slice())
            .unwrap_or(&[]);
        let tunnels = || {
            r.cfg
                .interfaces
                .iter()
                .filter(|i| i.kind == vyos::config::Kind::Wireguard)
        };
        let held = held_for(device, &e.reused).filter(|h| {
            same_gateway_evidence(device, h)
                && h.steady_in(&pass, false)
                && h.bgp == bgp_routes
                && same_ospf(col.ospf.as_ref(), h.ospf.as_ref())
                && matches!(&h.joins, Joins::Vyos(v) if v.wireguard.iter().eq(tunnels()) && v.links == links
                    && v.neighbours == col.neighbours && v.added == added_neighbours)
        });
        if let Some(h) = held {
            e.reused.lowered.insert(device.clone());
            h.added.clone().put(&mut e, device);
            continue;
        }
        let mut low = vyos::lower_in(
            device,
            source(patches, device, &r.file),
            &profile,
            &r.cfg,
            &col,
            &links,
            &twin_addresses,
            true,
            &pass,
            &bgp_routes,
            added_neighbours,
        );
        mark_gateways(
            &mut low,
            &profile,
            &twin_addresses,
            &gateway_causes,
            None,
            Some(&col),
            joined.internal_peers.get(device),
        );
        let steady = low.steady;
        let added = add_lowering(&mut e, device, low);
        if keep_lowerings {
            e.lowerings.insert(
                device.clone(),
                Lowering {
                    joins: Joins::Vyos(Box::new(VyosInputs {
                        wireguard: tunnels().cloned().collect(),
                        links,
                        neighbours: col.neighbours,
                        added: added_neighbours.to_vec(),
                    })),
                    bgp: bgp_routes,
                    ospf: col.ospf,
                    steady,
                    added,
                },
            );
        }
    }

    // The NX-OS switches, with their links and endpoints.
    for (device, (cfg, col, file, _)) in switches {
        let (device, cfg, col, file) = (&device, &cfg, &col, &file);
        let mut ext = joined.devices.remove(device).unwrap_or_default();
        ext.pass = plan.pass(device);
        ext.bgp = bgp_vrfs.remove(device).unwrap_or_default();
        ext.fhrp = plan.fhrp_of(device);
        ext.added_ports = plan.added_ports(device);
        let state = vendor_states.nxos.remove(device).unwrap_or_default();
        let held = held_for(device, &e.reused).filter(|h| {
            same_gateway_evidence(device, h)
                && h.steady_in(&ext.pass, true)
                && h.bgp == ext.bgp
                && same_ospf(col.ospf.as_ref(), h.ospf.as_ref())
                && h.joins.same_joins(&ext)
        });
        if let Some(h) = held {
            e.reused.lowered.insert(device.clone());
            h.added.clone().put(&mut e, device);
            continue;
        }
        let (mut low, _) = nxos::lower::lower_state(
            device,
            source(patches, device, file),
            &nx_profile,
            cfg,
            col,
            state,
            &ext,
        );
        let ospf = col.ospf.clone();
        mark_gateways(
            &mut low,
            &nx_profile,
            &twin_addresses,
            &gateway_causes,
            Some(&ext),
            Some(col),
            joined.internal_peers.get(device),
        );
        lowered(&mut e, device, low, ext, ospf, keep_lowerings);
    }

    // The IOS-XR routers, with their links.
    for (device, (cfg, file, _)) in xr {
        let (device, cfg, file) = (&device, &cfg, &file);
        let mut ext = joined.devices.remove(device).unwrap_or_default();
        ext.ospf = ios_ospf.remove(device);
        ext.pass = plan.pass(device);
        ext.bgp = bgp_vrfs.remove(device).unwrap_or_default();
        ext.fhrp = plan.fhrp_of(device);
        let state = vendor_states.iosxr.remove(device).unwrap_or_default();
        let held = held_for(device, &e.reused).filter(|h| {
            same_gateway_evidence(device, h)
                && h.steady_in(&ext.pass, false)
                && h.bgp == ext.bgp
                && same_ospf(ext.ospf.as_ref(), h.ospf.as_ref())
                && h.joins.same_joins(&ext)
        });
        if let Some(h) = held {
            e.reused.lowered.insert(device.clone());
            h.added.clone().put(&mut e, device);
            continue;
        }
        let (mut low, _) = iosxr::lower::lower_state(
            device,
            source(patches, device, file),
            &xr_profile,
            cfg,
            state,
            &ext,
        );
        let ospf = ext.ospf.take();
        mark_gateways(
            &mut low,
            &xr_profile,
            &twin_addresses,
            &gateway_causes,
            Some(&ext),
            None,
            joined.internal_peers.get(device),
        );
        lowered(&mut e, device, low, ext, ospf, keep_lowerings);
    }

    // The IOS-XE routers and switches, with their links and endpoints.
    for (device, (cfg, file, _)) in xe {
        let (device, cfg, file) = (&device, &cfg, &file);
        let mut ext = joined.devices.remove(device).unwrap_or_default();
        ext.ospf = ios_ospf.remove(device);
        ext.pass = plan.pass(device);
        ext.bgp = bgp_vrfs.remove(device).unwrap_or_default();
        ext.fhrp = plan.fhrp_of(device);
        let state = vendor_states.iosxe.remove(device).unwrap_or_default();
        let held = held_for(device, &e.reused).filter(|h| {
            same_gateway_evidence(device, h)
                && h.steady_in(&ext.pass, true)
                && h.bgp == ext.bgp
                && same_ospf(ext.ospf.as_ref(), h.ospf.as_ref())
                && h.joins.same_joins(&ext)
        });
        if let Some(h) = held {
            e.reused.lowered.insert(device.clone());
            h.added.clone().put(&mut e, device);
            continue;
        }
        let (mut low, _) = iosxe::lower::lower_state(
            device,
            source(patches, device, file),
            &xe_profile,
            cfg,
            state,
            &ext,
        );
        let ospf = ext.ospf.take();
        mark_gateways(
            &mut low,
            &xe_profile,
            &twin_addresses,
            &gateway_causes,
            Some(&ext),
            None,
            joined.internal_peers.get(device),
        );
        lowered(&mut e, device, low, ext, ospf, keep_lowerings);
    }

    // The Equinix accounts: the gate and the circuits of each Fabric port,
    // with the peer of each bound Fabric port.
    let eq_profile = equinix::profile();
    for (device, account) in &fabric_accounts {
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
            match &plan {
                Plan::Scenario(sc) => Some(equinix::Scenario {
                    down: &scenario_down,
                    off: &off,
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
    for ent in &mut ents {
        if let Plan::Scenario(sc) = &plan {
            velocloud::apply_down(ent, &scenario_down, &off, &sc.spans);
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
            &twin_addresses,
            true,
        );
        for (d, notes) in low.notes {
            e.notes.entry(d).or_default().extend(notes);
        }
        e.unguarded.extend(low.unguarded);
        for f in low.functions {
            e.builder.add_arc(f);
        }
        for x in low.edges {
            e.builder.edge_interface(x);
        }
    }
    // The Proxmox VE clusters: the functions of each node, with the links
    // of the join, the segments of the far ends and the BGP host routes.
    for cluster in &pve_clusters {
        let low = pve::lower::lower_estate(
            cluster,
            &pve_profile,
            pve::Joins {
                external: &joined.devices,
                segments: &segments,
                host_routes: &BTreeMap::new(),
                scenario: match &plan {
                    Plan::Scenario(sc) => Some(pve::Scenario {
                        down: &scenario_down,
                        off: &off,
                        spans: &sc.spans,
                        base_segments: &sc.base_pve_segments,
                        base_seen: &sc.base_pve_seen,
                    }),
                    _ => None,
                },
            },
            &guest_facts,
        );
        if matches!(plan, Plan::Base(_)) {
            e.pve_segments.extend(low.segments);
        }
        for d in &low.devices {
            e.vendors.insert(d.clone(), "pve".into());
        }
        for (d, notes) in low.notes {
            e.notes.entry(d).or_default().extend(notes);
        }
        e.mtu.extend(low.mtu);
        e.guests.extend(low.guests);
        for f in low.functions {
            e.builder.add_arc(plan.function(f));
        }
        for x in low.endpoints {
            e.builder.endpoint(x);
        }
        for a in low.attachments {
            e.builder.attachment(a);
        }
    }
    let changed = bgp_build.as_ref().map(|b| b.changed.as_slice());
    e.control.sessions = crate::control::sessions(&e.bgp, changed.unwrap_or_default(), &off);
    if !scenario_pass {
        for session in &mut e.control.sessions {
            session.layer = false;
        }
    }
    e.control.convergence = bgp_build
        .as_ref()
        .map(crate::control::convergence)
        .unwrap_or_default();
    e.bgp_routing = bgp_build;
    let mtu = std::mem::take(&mut e.mtu);
    crate::mtu::attach(&mut e.builder, |d, i| {
        let key = (d.to_string(), i.to_string());
        let estate = mtu.get(&key);
        estate
            .filter(|m| m.layer)
            .map(|m| m.bytes)
            .or_else(|| link_mtu.get(&key).copied())
            .or_else(|| estate.map(|m| m.bytes))
    });
    e.mtu = mtu;
    (e, missing)
}

struct GuestNic<'a> {
    device: String,
    port: String,
    mac: rsim_core::Mac,
    span: &'a SourceSpan,
}

struct GuestSegments<'a> {
    joined: &'a crate::links::Joined,
    summaries: &'a BTreeMap<String, Summary>,
    segment_routers: &'a unifi::lower::SegmentRouters,
}

impl GuestSegments<'_> {
    /// Each sighting must agree with the far port and its network. A
    /// neighbour must be on the routing interface of that same segment.
    fn addresses<'a>(
        &self,
        links: &pve::lower::GuestLinks,
        sites: &[(String, unifi::Site, unifi::Files)],
        segments: &BTreeMap<(String, String, Option<u16>), crate::links::VlanInfo>,
        devices: impl Iterator<Item = (&'a String, &'a Collected)>,
    ) -> SeenAddresses {
        if links.is_empty() {
            return SeenAddresses::new();
        }
        let declared: BTreeSet<_> = links.keys().map(|(_, _, _, mac)| *mac).collect();
        let mut clients = BTreeMap::new();
        for (_, site, files) in sites {
            for c in site.clients.iter().filter(|c| c.wired) {
                let (Some((sw, idx)), Some(ip), Ok(mac)) = (
                    &c.switch,
                    c.ip.as_deref().and_then(|a| a.parse::<IpAddr>().ok()),
                    c.mac.parse::<rsim_core::Mac>(),
                ) else {
                    continue;
                };
                if !declared.contains(&mac) {
                    continue;
                }
                let Some(d) = site.device(sw).filter(|d| !d.disconnected) else {
                    continue;
                };
                let Some(p) = d.ports.iter().find(|p| p.idx == *idx && p.forwarding()) else {
                    continue;
                };
                let Some(net) = c.network.as_deref().and_then(|id| site.network(id)) else {
                    continue;
                };
                let tag = if p.native.as_ref() == Some(&net.id) {
                    None
                } else if net.vlan.is_some() {
                    net.vlan
                } else {
                    continue;
                };
                let key = (d.name.clone(), format!("port/{idx}"), tag);
                if segments.contains_key(&key) {
                    let span = SourceSpan::row(
                        &files.clients,
                        u32::try_from(c.index + 1).unwrap_or(u32::MAX),
                    );
                    clients
                        .entry((key, mac))
                        .or_insert_with(Vec::new)
                        .push((ip, span));
                }
            }
        }

        let mut neighbours = BTreeMap::new();
        let mut routed = BTreeMap::new();
        for (device, col) in devices {
            let Some(sum) = self.summaries.get(device) else {
                continue;
            };
            let mut scopes = BTreeMap::new();
            for a in &sum.port_addresses {
                if let Some(i) = &a.interface {
                    scopes
                        .entry(i)
                        .or_insert_with(BTreeSet::new)
                        .insert((a.vlan, &a.vrf));
                    routed
                        .entry((device.clone(), a.port.clone(), a.vlan))
                        .or_insert_with(BTreeSet::new)
                        .insert((device.clone(), i.clone()));
                }
            }
            let arp: BTreeSet<_> = sum
                .arp
                .iter()
                .filter(|(_, _, mac, _)| declared.contains(mac))
                .cloned()
                .collect();
            if arp.is_empty() {
                continue;
            }
            for n in col.read_neighbours() {
                let (Some(ip), Some(mac)) = (n.ip.value(), n.mac.as_ref().and_then(Typed::value))
                else {
                    continue;
                };
                if !declared.contains(&mac) {
                    continue;
                }
                let i = sum.names.resolve(&n.interface);
                let Some(scope) = scopes.get(&i).filter(|s| s.len() == 1) else {
                    continue;
                };
                let vlan = scope.first().expect("one routing scope").0;
                if !arp.contains(&(vlan, ip, mac, n.span.clone()))
                    || n.state
                        .as_deref()
                        .is_some_and(|s| s.contains("FAILED") || s.contains("INCOMPLETE"))
                {
                    continue;
                }
                neighbours
                    .entry(((device.clone(), i), mac))
                    .or_insert_with(Vec::new)
                    .push((ip, n.span.clone()));
            }
        }

        let mut out = SeenAddresses::new();
        for ((d, uplink, tag, mac), owner) in links {
            let Some(port) = owner else { continue };
            let Some(peer) = self
                .joined
                .devices
                .get(d)
                .and_then(|ext| ext.declared_peer(uplink, *mac))
            else {
                continue;
            };
            let (sw, p) = &peer.far;
            let key = (sw.clone(), p.clone(), *tag);
            let router = self.segment_routers.get(&key).cloned().or_else(|| {
                if let Some(Some(vlans)) = self.summaries.get(sw)?.ports.get(p) {
                    let vlan = match tag {
                        Some(v) => vlans.tagged.contains(v).then_some(*v),
                        None => vlans.native,
                    }?;
                    Some((sw.clone(), format!("Vlan{vlan}")))
                } else {
                    let interfaces = routed.get(&key)?;
                    (interfaces.len() == 1)
                        .then(|| interfaces.first().expect("one interface").clone())
                }
            });
            let arp = router.and_then(|r| neighbours.get(&(r, *mac)));
            for (ip, span) in [clients.get(&(key, *mac)), arp]
                .into_iter()
                .flatten()
                .flatten()
            {
                let spans = out
                    .entry(d.clone())
                    .or_default()
                    .entry(port.clone())
                    .or_default()
                    .entry(*ip)
                    .or_default();
                if spans.is_empty() {
                    spans.extend(peer.provenance.iter().cloned());
                }
                if !spans.contains(span) {
                    spans.push(span.clone());
                }
            }
        }
        out
    }

    /// The link that puts the guest on the segment of the routing interface.
    fn link(
        &self,
        guest: &GuestNic<'_>,
        router: &str,
        interface: &str,
    ) -> Option<&crate::links::Peer> {
        let node = self.summaries.get(&guest.device)?;
        let ext = self.joined.devices.get(&guest.device)?;
        if ext.seen_elsewhere.contains_key(&guest.mac) {
            return None;
        }
        for (port, behind) in &node.behind {
            let Some(declared) = behind
                .macs
                .iter()
                .find(|m| m.mac == guest.mac && &m.span == guest.span)
            else {
                continue;
            };
            for peer in ext.peers.get(port).into_iter().flatten() {
                let (d, p) = &peer.far;
                let key = (d.clone(), p.clone(), declared.tag);
                if self
                    .segment_routers
                    .get(&key)
                    .is_some_and(|(r, i)| r == router && i == interface)
                {
                    return Some(peer);
                }
                if d != router {
                    continue;
                }
                let sum = &self.summaries[d];
                if let Some(Some(vlans)) = sum.ports.get(p) {
                    let vlan = match declared.tag {
                        Some(v) => vlans.tagged.contains(&v).then_some(v),
                        None => vlans.native,
                    };
                    if vlan.is_some_and(|v| interface == format!("Vlan{v}")) {
                        return Some(peer);
                    }
                } else if sum.port_addresses.iter().any(|a| {
                    a.port == *p
                        && a.vlan == declared.tag
                        && a.interface.as_deref() == Some(interface)
                }) {
                    return Some(peer);
                }
            }
        }
        None
    }

    /// A guest needs a joined path in the route's VRF. When the address
    /// is reused, only a matching neighbour can select the right NIC.
    fn owner<'a>(
        &self,
        guests: &'a [GuestNic<'a>],
        device: &str,
        row: &collected::RouteRow,
        hop: IpAddr,
        col: &Collected,
    ) -> Option<(&'a GuestNic<'a>, Vec<SourceSpan>)> {
        let mut spans = vec![row.span.clone()];
        let sum = self.summaries.get(device)?;
        let mut neighbours = BTreeSet::new();
        let in_scope = |interface: &str| {
            row.interface
                .as_ref()
                .is_none_or(|i| sum.names.resolve(i) == interface)
                && sum.port_addresses.iter().any(|a| {
                    a.interface.as_deref() == Some(interface)
                        && a.vrf.as_deref().unwrap_or(crate::bgp_peers::DEFAULT_VRF)
                            == row.vrf.as_ref()
                })
        };
        for n in col.read_neighbours().filter(|n| n.ip.value() == Some(hop)) {
            let interface = sum.names.resolve(&n.interface);
            if !in_scope(&interface) {
                continue;
            }
            if n.state
                .as_deref()
                .is_some_and(|s| s.contains("FAILED") || s.contains("INCOMPLETE"))
            {
                return None;
            }
            neighbours.insert((interface, n.mac.as_ref()?.value()?));
            spans.push(n.span.clone());
        }
        if neighbours.is_empty()
            && let [only] = guests
        {
            // A selected connected route plus the observed guest on that
            // segment suffices even before the router has an ARP entry.
            let mut candidates = BTreeSet::new();
            for connected in &col.routes {
                if connected.selected
                    && connected.active != Some(false)
                    && connected.vrf == row.vrf
                    && matches!(connected.protocol.as_str(), "connected" | "direct")
                    && connected.prefix.value().is_some_and(|p| p.contains(hop))
                    && let Some(i) = &connected.interface
                {
                    let i = sum.names.resolve(i);
                    if in_scope(&i) {
                        candidates.insert(i);
                        spans.push(connected.span.clone());
                    }
                }
            }
            if candidates.len() == 1 {
                neighbours.insert((candidates.pop_first()?, only.mac));
            }
        }
        if neighbours.len() != 1 {
            return None;
        }
        let (interface, mac) = neighbours.first()?;
        let mut proven = guests
            .iter()
            .filter(|g| g.mac == *mac)
            .filter_map(|g| Some((g, self.link(g, device, interface)?)));
        let (only, peer) = proven.next()?;
        spans.extend(peer.provenance.iter().cloned());
        proven.next().is_none().then_some((only, spans))
    }
}

/// Selected BGP host routes for which every next hop identifies a guest NIC.
#[allow(clippy::type_complexity)]
fn pve_host_routes(
    clusters: &[pve::Cluster],
    segments: &GuestSegments<'_>,
    seen: &SeenAddresses,
    base_seen: Option<&SeenAddresses>,
    routers: &BTreeMap<String, Router>,
    switches: &BTreeMap<
        String,
        (
            nxos::Config,
            Collected,
            String,
            BTreeMap<String, (Vec<u8>, String)>,
        ),
    >,
    notes: &mut BTreeMap<String, Vec<String>>,
) -> pve::lower::GuestRoutes {
    let mut out = pve::lower::GuestRoutes::new();
    let mut guests: BTreeMap<IpAddr, Vec<GuestNic<'_>>> = BTreeMap::new();
    for c in clusters {
        for g in c
            .guests
            .iter()
            .filter(|g| !g.template && c.node(&g.node).is_some())
        {
            let device = pve::device_name(&c.device, &g.node);
            let current = seen.get(&device);
            let base = base_seen.and_then(|m| m.get(&device));
            for nic in g.nics.as_deref().unwrap_or(&[]) {
                let Some(mac) = nic.mac else {
                    continue;
                };
                let mut addresses = pve::lower::own_addresses(g, nic, &mut Vec::new())
                    .into_iter()
                    .map(|(a, _)| a)
                    .collect::<BTreeSet<_>>();
                let port = pve::lower::port_name(g, nic);
                for node in [current, base].into_iter().flatten() {
                    addresses.extend(
                        node.get(&port)
                            .into_iter()
                            .flat_map(|m| m.keys().copied())
                            .filter(|a| !pve::lower::local_only(*a)),
                    );
                }
                for address in addresses {
                    guests.entry(address).or_default().push(GuestNic {
                        device: device.clone(),
                        port: port.clone(),
                        mac,
                        span: &nic.span,
                    });
                }
            }
        }
    }
    let rows = routers
        .iter()
        .flat_map(|(d, r)| {
            selected_bgp_rows(&r.col, |p| *p == collected::RouteProtocol::Bgp)
                .into_iter()
                .map(move |x| (d, x))
        })
        .chain(switches.iter().flat_map(|(d, (_, col, _, _))| {
            selected_bgp_rows(col, |p| p.as_str().split('-').next() == Some("bgp"))
                .into_iter()
                .map(move |x| (d, x))
        }));
    let mut groups: BTreeMap<(&String, String, String), Vec<&collected::RouteRow>> =
        BTreeMap::new();
    for (d, r) in rows {
        groups
            .entry((d, r.vrf.to_string(), r.prefix.text()))
            .or_default()
            .push(r);
    }
    for ((device, vrf, prefix), list) in groups {
        let Some((a, len)) = pve::read::cidr(&prefix) else {
            continue;
        };
        if len != if a.is_ipv4() { 32 } else { 128 } {
            continue;
        }
        let hops: Vec<(std::net::IpAddr, &collected::RouteRow)> = list
            .iter()
            .filter_map(|r| Some((r.next_hop.as_ref()?.value()?, *r)))
            .collect();
        if hops.is_empty()
            || hops.len() != list.len()
            || !hops.iter().all(|(h, _)| guests.contains_key(h))
        {
            continue;
        }
        let col = routers
            .get(device)
            .map(|r| &r.col)
            .unwrap_or_else(|| &switches[device].1);
        let mut owners = Vec::new();
        for (h, r) in hops {
            if let Some(owner) = segments.owner(&guests[&h], device, r, h, col) {
                owners.push(owner);
            } else {
                notes.entry(device.clone()).or_default().push(format!(
                    "BGP route {prefix} in VRF {vrf} has no unique guest on the segment of next hop {h}"
                ));
            }
        }
        if owners.len() != list.len() {
            continue;
        }
        for (nic, spans) in owners {
            let proof = out
                .entry((nic.device.clone(), nic.port.clone()))
                .or_default()
                .entry(a)
                .or_default();
            for span in spans {
                if !proof.contains(&span) {
                    proof.push(span);
                }
            }
        }
    }
    out
}

/// The selected route rows of `col` whose protocol `bgp` takes, with no row
/// of a VRF with an unread route row.
fn selected_bgp_rows(
    col: &Collected,
    bgp: fn(&collected::RouteProtocol) -> bool,
) -> Vec<&collected::RouteRow> {
    let gated = col.unread_route_vrfs();
    col.routes
        .iter()
        .filter(|r| r.selected && bgp(&r.protocol) && !gated.contains_key(&*r.vrf))
        .collect()
}

/// The metric and the metric type of the AS-external LSA of the default
/// route that the router of the collected database `d` originates, or
/// `None` when the LSA has a forwarding address.
fn collected_default(
    d: &rsim_routing::ospf::Database,
) -> Option<(u32, rsim_routing::ospf::build::ExternalType)> {
    let rid = d.router_id?;
    d.iter_lsas()
        .find_map(|l| match &l.body {
            rsim_routing::ospf::Body::External {
                prefix,
                metric,
                metric_type,
                forwarding,
                ..
            } if l.lsa_type == rsim_routing::ospf::LsaType::External
                && l.adv_router == rid
                && prefix.len() == 0
                && !l.expired() =>
            {
                Some((*metric, *metric_type, *forwarding))
            }
            _ => None,
        })
        .and_then(|(metric, kind, forwarding)| {
            if forwarding.is_some_and(|a| !a.is_unspecified()) {
                return None;
            }
            Some((metric, rsim_routing::ospf::build::ExternalType::of(kind?)?))
        })
}

/// Adds to `changed` each prefix of each device and VRF whose installed
/// route, unknown flag or next hops differ between `prev` and `next`.
fn add_changed(
    changed: &mut BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>>,
    prev: &crate::bgp_build::Rounds,
    next: &crate::bgp_build::Rounds,
) {
    for (k, v) in oscillating_prefixes(&[prev, next]) {
        changed.entry(k).or_default().extend(v);
    }
}

/// The prefixes whose installed BGP state differs across `states`, by
/// `(device, vrf)`.
fn oscillating_prefixes<S: std::borrow::Borrow<crate::bgp_build::Rounds>>(
    states: &[S],
) -> BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>> {
    let states: Vec<&crate::bgp_build::Rounds> = states.iter().map(|s| s.borrow()).collect();
    let mut keys: BTreeSet<(String, String)> = BTreeSet::new();
    for s in &states {
        keys.extend(s.keys().cloned());
    }
    let mut out: BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>> = BTreeMap::new();
    let Some(first) = states.first() else {
        return out;
    };
    for key in keys {
        let mut prefixes: BTreeSet<rsim_core::Prefix> = BTreeSet::new();
        for s in &states {
            if let Some(inst) = s.get(&key) {
                prefixes.extend(inst.routes.keys().copied());
                prefixes.extend(inst.unknown.iter().copied());
                prefixes.extend(inst.next_hops.keys().copied());
                prefixes.extend(inst.metrics.keys().copied());
            }
        }
        let status = |s: &crate::bgp_build::Rounds, p: rsim_core::Prefix| {
            s.get(&key)
                .map(|i| {
                    (
                        i.routes.get(&p).copied(),
                        i.unknown.contains(&p),
                        i.next_hops.get(&p).cloned(),
                        i.metrics.get(&p).copied(),
                    )
                })
                .unwrap_or((None, false, None, None))
        };
        for p in prefixes {
            let base = status(first, p);
            if states.iter().skip(1).any(|s| status(s, p) != base) {
                out.entry(key.clone()).or_default().insert(p);
            }
        }
    }
    out
}

/// A copy of `base` in which each oscillating `(device, vrf, prefix)` is
/// removed from `routes` and added to `unknown`.
fn settled_with_unknown(
    base: &crate::bgp_build::Rounds,
    oscillating: &BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>>,
) -> crate::bgp_build::Rounds {
    let mut out = base.clone();
    for (key, prefixes) in oscillating {
        let entry = out.entry(key.clone()).or_default();
        for &p in prefixes {
            entry.routes.remove(&p);
            entry.metrics.remove(&p);
            entry.next_hops.remove(&p);
            entry.unknown.insert(p);
        }
    }
    out
}

/// The graph of the `(device, vrf)` BGP processes: an edge for each session
/// between 2 processes of the twin, for each EVPN link of a VRF to the
/// default VRF of its device, and for each route-target leak between 2 VRFs
/// of a device.
fn bgp_adjacency(
    bgp_devices: &BTreeMap<String, crate::bgp_build::DeviceInput>,
    peers: &BTreeMap<String, Vec<BgpPeerFact>>,
) -> BTreeMap<(String, String), BTreeSet<(String, String)>> {
    let mut adj: BTreeMap<(String, String), BTreeSet<(String, String)>> = BTreeMap::new();
    let mut connect = |a: (String, String), b: (String, String)| {
        if a != b {
            adj.entry(a.clone()).or_default().insert(b.clone());
            adj.entry(b).or_default().insert(a);
        }
    };
    for facts in peers.values() {
        for fact in facts {
            if let Some(crate::links::BgpFar::Device { device, vrf, .. }) = &fact.far {
                connect(
                    (fact.device.clone(), fact.vrf.clone()),
                    (device.clone(), vrf.clone()),
                );
            }
        }
    }
    for (device, dev) in bgp_devices {
        for p in &dev.bgp.processes {
            let a = (device.clone(), p.vrf.clone());
            if p.vrf != "default" && (p.targets.advertise_evpn || p.targets.imports_evpn()) {
                connect(a.clone(), (device.clone(), "default".to_string()));
            }
            for q in &dev.bgp.processes {
                if p.vrf != q.vrf
                    && (p.targets.leaks_to(&q.targets) || q.targets.leaks_to(&p.targets))
                {
                    connect(a.clone(), (device.clone(), q.vrf.clone()));
                }
            }
        }
    }
    adj
}

/// Connects in `adj` the `(device, vrf)` BGP processes with an OSPF process
/// in their VRF whose OSPF processes are in one OSPF domain
/// (`rsim_routing::ospf::build::domains`). Each pair of them can exchange
/// routes through OSPF.
fn connect_igp(
    adj: &mut BTreeMap<(String, String), BTreeSet<(String, String)>>,
    bgp_devices: &BTreeMap<String, crate::bgp_build::DeviceInput>,
    ospf_in: &BTreeMap<String, rsim_routing::ospf::build::RouterInput>,
) {
    let domains = rsim_routing::ospf::build::domains(ospf_in);
    let mut by_domain: BTreeMap<
        &rsim_routing::ospf::build::ProcessKey,
        BTreeSet<(String, String)>,
    > = BTreeMap::new();
    for (key, domain) in &domains {
        let has_bgp = bgp_devices
            .get(&key.0)
            .is_some_and(|d| d.bgp.processes.iter().any(|p| p.vrf == key.1));
        if has_bgp {
            by_domain
                .entry(domain)
                .or_default()
                .insert((key.0.clone(), key.1.clone()));
        }
    }
    for members in by_domain.values() {
        let members: Vec<&(String, String)> = members.iter().collect();
        for pair in members.windows(2) {
            adj.entry(pair[0].clone())
                .or_default()
                .insert(pair[1].clone());
            adj.entry(pair[1].clone())
                .or_default()
                .insert(pair[0].clone());
        }
    }
}

/// The `(device, vrf)` processes that `adj` connects to `start`, with
/// `start`.
fn component_of(
    adj: &BTreeMap<(String, String), BTreeSet<(String, String)>>,
    start: &(String, String),
) -> BTreeSet<(String, String)> {
    let mut seen = BTreeSet::from([start.clone()]);
    let mut queue = std::collections::VecDeque::from([start.clone()]);
    while let Some(u) = queue.pop_front() {
        if let Some(ns) = adj.get(&u) {
            for v in ns {
                if seen.insert(v.clone()) {
                    queue.push_back(v.clone());
                }
            }
        }
    }
    seen
}

/// The prefixes of the routing components that do not settle: for each
/// component of `adj` with a `(device, vrf)` of `changed`, each prefix of
/// `changed` and of `states` at any member, at each member.
fn unsettled_components(
    changed: &BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>>,
    states: &[&crate::bgp_build::Rounds],
    adj: &BTreeMap<(String, String), BTreeSet<(String, String)>>,
) -> BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>> {
    let mut out: BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>> = BTreeMap::new();
    for dv in changed.keys() {
        if out.contains_key(dv) {
            continue;
        }
        let members = component_of(adj, dv);
        let mut prefixes: BTreeSet<rsim_core::Prefix> = BTreeSet::new();
        for m in &members {
            if let Some(ps) = changed.get(m) {
                prefixes.extend(ps.iter().copied());
            }
            for s in states {
                if let Some(inst) = s.get(m) {
                    prefixes.extend(inst.routes.keys().copied());
                    prefixes.extend(inst.unknown.iter().copied());
                    prefixes.extend(inst.next_hops.keys().copied());
                    prefixes.extend(inst.metrics.keys().copied());
                }
            }
        }
        for m in members {
            out.insert(m, prefixes.clone());
        }
    }
    out
}

/// Attaches the gap `why` to the redistributing and OSPF-metric-dependent
/// BGP processes, and marks the oscillating prefixes and their BGP group
/// dependents unknown in `build` at each process that the sessions, the
/// leaks and the OSPF domains join to a process of `oscillating`.
#[allow(clippy::too_many_arguments)]
fn mark_oscillating(
    build: &mut crate::bgp_build::BgpBuild,
    bgp_devices: &BTreeMap<String, crate::bgp_build::DeviceInput>,
    peers: &BTreeMap<String, Vec<BgpPeerFact>>,
    ospf_in: &BTreeMap<String, rsim_routing::ospf::build::RouterInput>,
    oscillating: &BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>>,
    why: &str,
    kind: rsim_routing::bgp::ConvergenceKind,
) {
    let mut gap_vrfs: BTreeSet<(String, String)> = BTreeSet::new();
    for (device, dev) in bgp_devices {
        for p in &dev.bgp.processes {
            let has_ospf_proc = ospf_in
                .get(device)
                .is_some_and(|o| o.config.processes.iter().any(|op| op.vrf == p.vrf));
            let has_ospf_routes = build
                .igp
                .get(&(device.clone(), p.vrf.clone()))
                .is_some_and(|t| !t.ospf.is_empty() || !t.gap_prefixes.is_empty());
            if !p.redistributions.is_empty() || has_ospf_proc || has_ospf_routes {
                gap_vrfs.insert((device.clone(), p.vrf.clone()));
            }
        }
    }
    if oscillating.is_empty() {
        return;
    }
    let mut adj = bgp_adjacency(bgp_devices, peers);
    connect_igp(&mut adj, bgp_devices, ospf_in);
    let mut affected_by_vrf = BTreeMap::new();
    use rsim_routing::bgp::{Convergence, ConvergenceKind, GroupResult, Reason, RouteKey, Unknown};
    let mut summaries = BTreeMap::new();
    for (dv, prefixes) in oscillating {
        if affected_by_vrf.contains_key(dv) {
            continue;
        }
        let members = component_of(&adj, dv);
        let mut expanded = prefixes.clone();
        for member in &members {
            if let Some(ps) = oscillating.get(member) {
                expanded.extend(ps.iter().copied());
            }
        }
        // A vanished contributor no longer appears in the final solver
        // group. Look up its covering aggregates in the owning processes.
        // More-specific prefixes immediately follow their network in
        // address and length order.
        for (device, vrf) in &members {
            let Some((device, dev)) = bgp_devices.get_key_value(device) else {
                continue;
            };
            for process in dev.bgp.processes.iter().filter(|p| &p.vrf == vrf) {
                for aggregate in &process.aggregates {
                    use std::ops::Bound::{Excluded, Unbounded};
                    let p = aggregate.key.prefix;
                    if aggregate.key == RouteKey::unicast(p)
                        && expanded
                            .range((Excluded(p), Unbounded))
                            .next()
                            .is_some_and(|child| p.contains(child.addr()) && child.len() > p.len())
                    {
                        expanded.insert(p);
                        summaries
                            .entry((device.as_str(), process.vrf.as_str()))
                            .or_insert_with(BTreeMap::new)
                            .insert(p, aggregate.spans.clone());
                    }
                }
            }
        }
        if let Some(Ok(res)) = build.result.as_deref() {
            for g in &res.groups {
                if g.keys.iter().any(|k| expanded.contains(&k.prefix)) {
                    expanded.extend(g.keys.iter().map(|k| k.prefix));
                }
            }
        }
        let expanded = std::sync::Arc::new(expanded);
        for member in members {
            affected_by_vrf.insert(member, std::sync::Arc::clone(&expanded));
        }
    }
    for dv @ (device, vrf) in &gap_vrfs {
        if !affected_by_vrf.contains_key(dv) {
            continue;
        }
        let text = if vrf == "default" {
            format!("bgp gap: {why} on {device}")
        } else {
            format!("bgp gap: {why} in vrf {vrf} on {device}")
        };
        let list = build.gaps.entry(device.clone()).or_default();
        if !list.contains(&text) {
            list.push(text);
        }
    }
    // A repeat of the outer synchronous rounds does not prove that the
    // inner BGP problem lacks a stable assignment.
    let reason = match kind {
        ConvergenceKind::Unknown => Reason::ResourceLimit,
        ConvergenceKind::NoConvergence => Reason::ConvergenceNotDetermined,
        _ => Reason::Internal,
    };
    let unknown = Unknown::new(reason, why.to_string());
    let mut route_vrfs: BTreeMap<(String, String), BTreeSet<rsim_core::Prefix>> = BTreeMap::new();
    if let Some(Ok(res)) = build.result.as_mut().map(std::sync::Arc::make_mut) {
        // A prefix can disappear entirely in the last round. Retain its
        // key even when there is no final row to replace.
        let mut affected: BTreeSet<_> = oscillating
            .values()
            .flatten()
            .copied()
            .map(RouteKey::unicast)
            .collect();
        affected.extend(
            summaries
                .values()
                .flat_map(|ps| ps.keys().copied().map(RouteKey::unicast)),
        );
        let hit: Vec<_> = res
            .routes
            .iter_resolved()
            .filter_map(|(pos, _)| {
                let dv = (pos.device().to_string(), pos.vrf().to_string());
                let key = pos.key();
                affected_by_vrf
                    .get(&dv)?
                    .contains(&key.prefix)
                    .then_some((pos.indices(), dv, key))
            })
            .collect();
        for (at, dv, key) in hit {
            res.routes
                .set(at, rsim_routing::bgp::RouteState::Unknown(unknown.clone()));
            affected.insert(key);
            route_vrfs.entry(dv).or_default().insert(key.prefix);
        }
        res.affected.extend(&affected);
        res.worst = ConvergenceKind::Unknown;
        let unresolved = Convergence::Unknown {
            reason: unknown.clone(),
        };
        for group in &mut res.groups {
            if !group.keys.is_disjoint(&affected) {
                group.convergence = unresolved.clone();
            }
        }
        // Keep the solver's component history intact. A vanished key has
        // no solver rounds or components in this calculation.
        for group in &res.groups {
            for key in &group.keys {
                affected.remove(key);
            }
        }
        for key in affected {
            res.groups.push(GroupResult {
                keys: BTreeSet::from([key]),
                convergence: unresolved.clone(),
                rounds: 0,
                fixed_point: false,
                parts: Vec::new(),
                used_observed: false,
            });
        }
        let mut macs = rsim_routing::bgp::remote_macs(res, &build.input.processes);
        for (device, vrfs) in &mut build.vrfs {
            if let Some(vrf) = vrfs.get_mut("default") {
                vrf.macs = macs.remove(device).unwrap_or_default();
            }
        }
    }
    for ((device, vrf), prefixes) in &affected_by_vrf {
        let dist = bgp_devices
            .get(device)
            .map_or(20, |d| crate::bgp_build::bgp_distance(d.platform));
        let dev_vrf_osc = oscillating.get(&(device.clone(), vrf.clone()));
        let dev_vrf_routes = route_vrfs.get(&(device.clone(), vrf.clone()));
        let has_vrf = build.vrfs.get(device).is_some_and(|m| m.contains_key(vrf));
        let aggregate_spans = summaries.get(&(device.as_str(), vrf.as_str()));
        if !has_vrf
            && aggregate_spans.is_none()
            && dev_vrf_osc.is_none()
            && dev_vrf_routes.is_none()
        {
            continue;
        }
        let vb = build
            .vrfs
            .entry(device.clone())
            .or_default()
            .entry(vrf.clone())
            .or_default();
        for c in &mut vb.candidates {
            if prefixes.contains(&c.prefix) {
                c.distance = dist;
                c.route = rsim_functions::Route::unknown(
                    rsim_functions::RouteKind::Learned(rsim_functions::RouteProtocol::Bgp),
                    why,
                    c.route.spans.clone(),
                );
                c.gateways.clear();
            }
        }
        let mut moved = Vec::new();
        vb.overlay.retain(|o| {
            if prefixes.contains(&o.prefix) {
                moved.push(rsim_routing::Candidate::new(
                    o.prefix,
                    dist,
                    rsim_functions::Route::unknown(
                        rsim_functions::RouteKind::Learned(rsim_functions::RouteProtocol::Bgp),
                        why,
                        o.spans.clone(),
                    ),
                ));
                false
            } else {
                true
            }
        });
        vb.candidates.extend(moved);
        let inst = build
            .installed
            .entry((device.clone(), vrf.clone()))
            .or_default();
        let existing: BTreeSet<_> = vb.candidates.iter().map(|c| c.prefix).collect();
        for &p in prefixes.iter() {
            let aggregate = aggregate_spans.and_then(|m| m.get(&p));
            let direct = aggregate.is_some()
                || dev_vrf_osc.is_some_and(|s| s.contains(&p))
                || dev_vrf_routes.is_some_and(|s| s.contains(&p));
            let has_cand = existing.contains(&p);
            if direct && !has_cand {
                vb.candidates.push(rsim_routing::Candidate::new(
                    p,
                    dist,
                    rsim_functions::Route::unknown(
                        rsim_functions::RouteKind::Learned(rsim_functions::RouteProtocol::Bgp),
                        why,
                        aggregate.cloned().unwrap_or_default(),
                    ),
                ));
            }
            if direct || has_cand || vb.classes.contains_key(&p) {
                vb.classes
                    .insert(p, rsim_guard::Class::NotComputed(why.to_string()));
                inst.routes.remove(&p);
                inst.metrics.remove(&p);
                inst.next_hops.remove(&p);
                inst.unknown.insert(p);
            }
        }
    }
}

/// The installed BGP routes of `state` of each VRF of `vrfs` of `device`,
/// the VRFs with a BGP process of the device. A VRF with no BGP process has
/// no entry.
fn bgp_routes(
    state: &crate::bgp_build::Rounds,
    device: &str,
    vrfs: Option<&BTreeSet<String>>,
    previous: Option<&BTreeMap<String, crate::bgp_build::VrfBgp>>,
) -> BTreeMap<String, rsim_routing::ospf::build::BgpRoutes> {
    vrfs.into_iter()
        .flatten()
        .map(|v| {
            let i = state.get(&(device.to_string(), v.clone()));
            (
                v.clone(),
                rsim_routing::ospf::build::BgpRoutes {
                    imports: previous
                        .and_then(|m| m.get(v))
                        .map(|view| view.imports.clone())
                        .unwrap_or_default(),
                    routes: i.map(|x| x.routes.clone()).unwrap_or_default(),
                    unknown: i.map(|x| x.unknown.clone()).unwrap_or_default(),
                    next_hops: i.map(|x| x.next_hops.clone()).unwrap_or_default(),
                },
            )
        })
        .collect()
}

/// The built OSPF databases in the place of the OSPF state of each VyOS
/// router, each NX-OS switch and each IOS device of `ios` with its platform,
/// with the OSPF routes of each VRF of the databases. A device with no built
/// database gets none.
#[allow(clippy::type_complexity)]
fn place_ospf(
    databases: BTreeMap<rsim_routing::ospf::build::ProcessKey, rsim_routing::ospf::Database>,
    routers: &mut BTreeMap<String, Router>,
    switches: &mut BTreeMap<String, (nxos::Config, Collected, String, Sections)>,
    ios_ospf: &mut BTreeMap<String, crate::ospf::DeviceOspf>,
    ios: &[(String, rsim_routing::Platform)],
) {
    let mut by_device: BTreeMap<String, Vec<rsim_routing::ospf::Database>> = BTreeMap::new();
    for ((device, ..), db) in databases {
        by_device.entry(device).or_default().push(db);
    }
    let mut take = |d: &str| {
        Some(crate::ospf::DeviceOspf::built(
            by_device.remove(d).unwrap_or_default(),
        ))
    };
    for (device, r) in routers.iter_mut() {
        r.col.ospf = take(device);
    }
    for (device, s) in switches.iter_mut() {
        s.1.ospf = take(device);
    }
    for (device, _) in ios {
        if let Some(o) = take(device) {
            ios_ospf.insert(device.clone(), o);
        }
    }
    let mut devices: Vec<(&crate::ospf::DeviceOspf, rsim_routing::Platform)> = Vec::new();
    devices.extend(
        routers
            .values()
            .filter_map(|r| r.col.ospf.as_ref())
            .map(|o| (o, vyos::lower::PLATFORM)),
    );
    devices.extend(
        switches
            .values()
            .filter_map(|s| s.1.ospf.as_ref())
            .map(|o| (o, nxos::lower::PLATFORM)),
    );
    devices.extend(
        ios.iter()
            .filter_map(|(d, p)| ios_ospf.get(d).map(|o| (o, *p))),
    );
    crate::ospf::routes::fill(&devices);
}

/// The far device and the far port of each port of `device` that the link
/// join links to exactly 1 port of another device of `routers` by an LLDP or
/// CDP record, or by a link-add layer of a port of `added`. Neither port is
/// a switch port or a member of a port channel.
fn far_ports(
    device: &str,
    summaries: &BTreeMap<String, crate::links::Summary>,
    joined: &crate::links::Joined,
    routers: &BTreeSet<String>,
    added: &BTreeSet<(String, String)>,
) -> BTreeMap<String, (String, String)> {
    let mut out = BTreeMap::new();
    let (Some(near), Some(ext)) = (summaries.get(device), joined.devices.get(device)) else {
        return out;
    };
    let routed =
        |s: &crate::links::Summary, p: &str| !s.ports.contains_key(p) && !s.channel.contains_key(p);
    for (port, peers) in &ext.peers {
        let [peer] = peers.as_slice() else {
            continue;
        };
        let (far_device, far_port) = &peer.far;
        let stated = crate::links::from_neighbour_record(peer)
            || added.contains(&(device.to_string(), port.clone()));
        if !stated || far_device == device || !routers.contains(far_device) {
            continue;
        }
        let Some(far) = summaries.get(far_device) else {
            continue;
        };
        if routed(near, port) && routed(far, far_port) {
            out.insert(port.clone(), (far_device.clone(), far_port.clone()));
        }
    }
    out
}

/// The far device of each port of `far_ports` whose far port has an
/// untagged layer 3 address.
fn direct_links(
    device: &str,
    summaries: &BTreeMap<String, crate::links::Summary>,
    joined: &crate::links::Joined,
    routers: &BTreeSet<String>,
    added: &BTreeSet<(String, String)>,
) -> BTreeMap<String, String> {
    far_ports(device, summaries, joined, routers, added)
        .into_iter()
        .filter(|(_, (far_device, far_port))| {
            summaries
                .get(far_device)
                .and_then(|far| far.l3.get(far_port))
                .and_then(|v| v.get(&None))
                .is_some_and(|a| !a.is_empty())
        })
        .map(|(port, (far_device, _))| (port, far_device))
        .collect()
}

/// The interfaces of the ports of the links of the link-add layers, by
/// device, each with the far device and the interface of the far port in
/// the same VLAN, or `None` if the far port has no interface in that VLAN.
/// The untagged interface of a port is in no VLAN. Both ports are routed
/// ports: neither is a switch port or a member of a port channel.
fn added_links(
    added: &[AddedLink],
    summaries: &BTreeMap<String, crate::links::Summary>,
) -> BTreeMap<String, BTreeMap<String, (String, Option<String>)>> {
    let routed =
        |s: &crate::links::Summary, p: &str| !s.ports.contains_key(p) && !s.channel.contains_key(p);
    // The interface of each VLAN of a port. An address of a VLAN with no
    // known interface gives no entry.
    let vlans = |s: &crate::links::Summary, port: &str| -> BTreeMap<Option<u16>, String> {
        s.port_addresses
            .iter()
            .filter(|x| x.port == port)
            .filter_map(|x| {
                let name = match x.vlan {
                    None => x.interface.clone().unwrap_or_else(|| port.to_string()),
                    Some(_) => x.interface.clone()?,
                };
                Some((x.vlan, name))
            })
            .collect()
    };
    let mut out: BTreeMap<String, BTreeMap<String, (String, Option<String>)>> = BTreeMap::new();
    for a in added {
        for ((d1, p1), (d2, p2)) in [(&a.near, &a.far), (&a.far, &a.near)] {
            let (Some(s1), Some(s2)) = (summaries.get(d1), summaries.get(d2)) else {
                continue;
            };
            if !routed(s1, p1) || !routed(s2, p2) {
                continue;
            }
            let far = vlans(s2, p2);
            for (vlan, name) in vlans(s1, p1) {
                out.entry(d1.clone())
                    .or_default()
                    .insert(name, (d2.clone(), far.get(&vlan).cloned()));
            }
        }
    }
    out
}

/// The parsed sections of each NX-OS, IOS-XR and IOS-XE device of a pass.
#[derive(Default)]
struct States {
    nxos: BTreeMap<String, nxos::state::State>,
    iosxr: BTreeMap<String, iosxr::state::State>,
    iosxe: BTreeMap<String, iosxe::state::State>,
}

impl States {
    /// Keep a parser failure distinct from an absent or collected empty
    /// section. No diagnostic string is used to infer a section name.
    fn unread_sections(&self, out: &mut BTreeMap<String, BTreeSet<String>>) {
        fn unread<T>(v: &Option<Result<T, String>>) -> bool {
            matches!(v, Some(Err(_)))
        }
        let mut add = |d: &String, sections: &[(&str, bool)]| {
            for &(section, failed) in sections {
                if failed {
                    out.entry(d.clone())
                        .or_default()
                        .insert(section.to_string());
                }
            }
        };
        for (d, s) in self
            .iosxr
            .iter()
            .chain(self.iosxe.iter().map(|(d, s)| (d, &s.l3)))
        {
            add(
                d,
                &[
                    ("interfaces", unread(&s.interfaces)),
                    ("vrfs", unread(&s.vrfs)),
                    ("rib", unread(&s.rib)),
                    ("arp", unread(&s.arp)),
                    ("ipv6_neighbors", unread(&s.nd)),
                    ("lldp", unread(&s.lldp) || !s.lldp_unread.is_empty()),
                    ("cdp", unread(&s.cdp)),
                    ("hsrp", unread(&s.hsrp)),
                    ("vrrp", unread(&s.vrrp)),
                    ("bundle_members", unread(&s.bundles)),
                ],
            );
        }
        for (d, s) in &self.iosxe {
            add(
                d,
                &[
                    ("acls", unread(&s.acls)),
                    ("vrrp", unread(&s.vrrp)),
                    ("hsrp_detail", unread(&s.hsrp_detail)),
                    ("vrrp_detail", unread(&s.vrrp_detail)),
                    ("mac_table", unread(&s.mac_table)),
                    ("spanning_tree", unread(&s.stp)),
                    ("vlans", unread(&s.vlans)),
                    ("arp_vrfs", unread(&s.arp_vrfs)),
                    ("ipv6_neighbors_vrfs", unread(&s.nd_vrfs)),
                ],
            );
        }
        for (d, s) in &self.nxos {
            add(
                d,
                &[
                    ("bundle_members", unread(&s.bundles)),
                    ("spanning_tree", s.stp_unread.is_some()),
                    ("lldp", s.neighbour_unread.contains("lldp")),
                    ("cdp", s.neighbour_unread.contains("cdp")),
                    ("vlans", unread(&s.vlan_ports)),
                    ("nve_peers", unread(&s.nve_peers)),
                    ("nve_vnis", unread(&s.nve_vnis)),
                    ("nve_ir", unread(&s.nve_ir)),
                    ("mroutes", unread(&s.mroutes)),
                ],
            );
        }
    }

    /// A frame to a routed peer needs no spanning tree row when the
    /// device has no spanning tree section.
    fn forwarding(&self, device: &str, port: &str, vlan: u16, bridge: bool) -> Option<bool> {
        let key = (port.to_owned(), vlan);
        if let Some(st) = self.iosxe.get(device) {
            use iosxe::state::StpState;
            let Some(rows) = &st.stp else {
                return (!bridge).then_some(true);
            };
            return match rows.as_ref().ok()?.get(&key)?.0 {
                StpState::Forwarding => Some(true),
                StpState::NotForwarding => Some(false),
                _ => None,
            };
        }
        let st = self.nxos.get(device)?;
        if st.stp_conflicts.contains_key(&key) || st.stp_unread.is_some() {
            return None;
        }
        match &st.stp {
            Some(rows) => rows.get(&key)?.0,
            None => (!bridge).then_some(true),
        }
    }
}

/// The summary and the EVPN next hop of the first lowering of each device of
/// a base pass, by device.
pub(crate) type HeldSummaries = BTreeMap<String, (Summary, Option<IpAddr>)>;

/// The devices of a pass whose parsed input or first lowering comes from a
/// held base.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reused {
    pub parsed: BTreeSet<String>,
    pub summaries: BTreeSet<String>,
    /// The link join reused the result before scenario edits.
    pub joined: bool,
    /// The devices that take the functions of their final lowering in the
    /// base.
    pub lowered: BTreeSet<String>,
    /// The OSPF builds that take the databases and the routes of the build
    /// of the base.
    pub ospf: usize,
    /// The BGP calculations that take the result of the calculation of the
    /// base.
    pub bgp: usize,
}

/// What the final lowering of a device adds to the estate.
#[derive(Clone, Default)]
struct Added {
    functions: Vec<std::sync::Arc<dyn rsim_core::NetFunction>>,
    edges: Vec<rsim_engine::EdgeInterface>,
    endpoints: Vec<rsim_engine::Endpoint>,
    attachments: Vec<rsim_engine::AttachmentRecord>,
    notes: Vec<String>,
}

impl Added {
    /// Adds the notes, the functions, the edge interfaces, the endpoints and
    /// the attachment records to the estate, and gives them with the
    /// functions that the builder holds.
    fn put(self, e: &mut Estate, device: &str) -> Added {
        e.notes
            .entry(device.to_string())
            .or_default()
            .extend(self.notes.iter().cloned());
        let functions = self
            .functions
            .into_iter()
            .map(|f| e.builder.add_held(f))
            .collect();
        for x in &self.edges {
            e.builder.edge_interface(x.clone());
        }
        for x in &self.endpoints {
            e.builder.endpoint(x.clone());
        }
        for a in &self.attachments {
            e.builder.attachment(a.clone());
        }
        Added { functions, ..self }
    }
}

/// The inputs and result of the base link join, before scenario edits.
/// The address set and its completeness are shared by all VyOS lowerings.
struct HeldJoin {
    summaries: BTreeMap<String, Summary>,
    next_hops: BTreeSet<IpAddr>,
    device_macs: BTreeSet<rsim_core::Mac>,
    macs_unknown: Vec<crate::links::UnknownMac>,
    result: crate::links::Joined,
    addresses: BTreeSet<IpAddr>,
    gateway_causes: BTreeMap<IpAddr, String>,
}

struct VyosInputs {
    wireguard: Vec<vyos::config::Interface>,
    links: vyos::Layer2Links,
    neighbours: Vec<collected::NeighbourRow>,
    added: Vec<crate::links::AddedNeighbour>,
}

enum Joins {
    External(Box<crate::links::External>),
    Vyos(Box<VyosInputs>),
}

impl Joins {
    fn same_joins(&self, ext: &crate::links::External) -> bool {
        matches!(self, Self::External(h) if h.same_joins(ext))
    }
}

/// The final lowering of a router or switch in a base pass,
/// with its inputs that are not in the parsed input of the device.
pub(crate) struct Lowering {
    /// The facts of the link join, with no OSPF, no BGP and the snapshot pass.
    joins: Joins,
    bgp: BTreeMap<String, crate::bgp_build::VrfBgp>,
    ospf: Option<crate::ospf::DeviceOspf>,
    steady: crate::scenario::Steady,
    added: Added,
}

/// The final lowerings of a base pass, by device.
pub(crate) type HeldLowerings = BTreeMap<String, Lowering>;

impl Lowering {
    /// True if the lowering of the device in the pass `pass` gives this
    /// lowering when its other inputs are equal: a scenario pass with no
    /// down interface on the device, with no device of an add-device layer,
    /// with tables that stay those of the base, and with no spanning tree
    /// change for a vendor that reads it (`stp`).
    fn steady_in(&self, pass: &crate::scenario::Pass, stp: bool) -> bool {
        let crate::scenario::Pass::Scenario(d) = pass else {
            return false;
        };
        d.down.is_empty()
            && d.far.is_empty()
            && d.uncertain.is_empty()
            // An unchanged summary at this router can have a different
            // winning ABR under a disputed metric in its source area.
            && d.ospf_cost_conflicts.is_empty()
            && !d.added_device
            && (!stp || d.stp.is_empty())
            // Only a scenario applies the gaps of unenumerated imports.
            && self.bgp.values().all(|b| b.unseen.is_empty())
            && self.steady.holds(d.routing)
    }
}

fn add_lowering(e: &mut Estate, device: &str, low: vyos::Lowered) -> Added {
    if !low.guard.is_empty() {
        e.guard.insert(device.to_string(), low.guard);
    }
    if !low.unguarded.is_empty() {
        e.unguarded.insert(device.to_string(), low.unguarded);
    }
    if !low.base.is_empty() {
        let tables: BTreeMap<String, BaseVrf> = low.base.into_iter().collect();
        e.base
            .insert(device.to_string(), std::sync::Arc::new(tables));
    }
    Added {
        functions: low.functions,
        edges: low.edges,
        endpoints: low.endpoints,
        attachments: low.attachments,
        notes: low.notes,
    }
    .put(e, device)
}

/// The exact next hop of an observed, installed main-table default.
/// For a recursive default the selected row can lack its output interface.
/// Require the covering path to resolve to this same immediate gateway.
fn observed_gateway(
    col: &Collected,
    vrf: &str,
    prefix: Prefix,
    table: &rsim_functions::Fib,
    hop: &rsim_functions::RouteNextHop,
    ip: IpAddr,
    nxos: bool,
) -> bool {
    col.routes.iter().any(|r| {
        if !r.selected
            || r.active == Some(false)
            || r.vrf.as_ref() != vrf
            || r.prefix.value() != Some(prefix)
            || r.kind.as_deref().is_some_and(|k| k != "forward")
        {
            return false;
        }
        let Some(gateway) = r.next_hop.as_ref().and_then(|n| {
            n.value().or_else(|| {
                let text = n.text();
                let (addr, suffix) = text.split_once('%')?;
                if !nxos || suffix != vrf {
                    return None;
                }
                addr.parse().ok()
            })
        }) else {
            return false;
        };
        let interface = hop.interface.as_str();
        if let Some(port) = r.interface.as_deref()
            && port != interface
            && (!nxos || nxos::names::new([interface]).resolve(port) != interface)
        {
            return false;
        }
        if gateway == ip && r.interface.is_some() {
            return true;
        }
        // A selected row can omit its interface. A direct gateway then
        // needs a connected covering path on this interface. A recursive
        // gateway must resolve through this same immediate neighbour.
        gateway.is_ipv4() == ip.is_ipv4()
            && table.lookup(gateway).is_some_and(|(p, group)| {
                p.len() != 0
                    && group.next_hops.iter().any(|h| {
                        h.interface == hop.interface
                            && if gateway == ip {
                                group.kind == rsim_functions::RouteKind::Connected
                                    && h.gateway.is_none()
                            } else {
                                h.gateway == Some(ip)
                            }
                    })
            })
    })
}

/// Only a gateway of the installed main default can identify an external exit.
/// IOS-XE and IOS-XR supply the operational RIB directly. VyOS and NX-OS
/// can also produce a configuration-only FIB, so check the observed rows.
fn mark_gateways(
    low: &mut vyos::Lowered,
    profile: &rsim_functions::VendorProfile,
    addresses: &BTreeSet<IpAddr>,
    causes: &BTreeMap<IpAddr, String>,
    ext: Option<&crate::links::External>,
    col: Option<&Collected>,
    internal_peers: Option<&BTreeMap<String, &'static str>>,
) {
    use rsim_functions::{Egress, EgressMode, ExitMark, RouteLookup};
    let Some(vrf) = &profile.default_vrf else {
        return;
    };
    let mut gateways: BTreeMap<rsim_core::InterfaceId, BTreeSet<IpAddr>> = BTreeMap::new();
    let mut refused: BTreeMap<rsim_core::InterfaceId, BTreeMap<IpAddr, String>> = BTreeMap::new();
    for f in &low.functions {
        let any: &dyn std::any::Any = f.as_ref();
        let Some(lookup) = any.downcast_ref::<RouteLookup>() else {
            continue;
        };
        if !lookup.meta.id.as_str().ends_with("/route") {
            continue;
        }
        let Some(table) = lookup.tables.get(vrf) else {
            continue;
        };
        for text in ["0.0.0.0/0", "::/0"] {
            let prefix = text.parse::<Prefix>().expect("default prefix");
            let Some(route) = table.get(&prefix) else {
                continue;
            };
            for hop in route.next_hops() {
                let Some(ip) = hop.gateway else { continue };
                let local = match ip {
                    IpAddr::V4(a) => a.is_link_local(),
                    IpAddr::V6(a) => a.is_unicast_link_local(),
                };
                if local || prefix.addr().is_ipv4() != ip.is_ipv4() {
                    continue;
                }
                let cause = if let Some(cause) = causes.get(&ip) {
                    Some(cause.clone())
                } else if col.is_some_and(|c| {
                    !observed_gateway(c, vrf.as_str(), prefix, table, hop, ip, ext.is_some())
                }) {
                    Some(format!(
                        "default route not observed in VRF {vrf} via this next hop"
                    ))
                } else {
                    None
                };
                if let Some(cause) = cause {
                    refused
                        .entry(hop.interface.clone())
                        .or_default()
                        .insert(ip, cause);
                } else if !addresses.contains(&ip) {
                    gateways
                        .entry(hop.interface.clone())
                        .or_default()
                        .insert(ip);
                }
            }
        }
    }
    for f in &mut low.functions {
        let any: &dyn std::any::Any = f.as_ref();
        if let Some(out) = any.downcast_ref::<Egress>()
            && out.mode == EgressMode::Routed
            && out.links.is_empty()
            && !matches!(out.exit, Some(ExitMark::AccessLink | ExitMark::Owner))
            && (out.exit.is_some()
                || gateways.contains_key(&out.interface)
                || refused.contains_key(&out.interface))
        {
            let mut out = out.clone();
            let mut external = gateways.get(&out.interface).cloned().unwrap_or_default();
            let mut unavailable = refused.get(&out.interface).cloned().unwrap_or_default();
            let interface = out.interface.as_str();
            let parent = interface
                .split_once('.')
                .map_or(interface, |(port, _)| port);
            let internal = [interface, parent].into_iter().find_map(|port| {
                internal_peers
                    .and_then(|ports| ports.get(port))
                    .copied()
                    .or_else(|| {
                        ext.is_some_and(|e| {
                            e.peers.get(port).is_some_and(|v| !v.is_empty())
                                || e.bridge_links.contains(port)
                        })
                        .then_some("internal neighbour observed, link unresolved")
                    })
            });
            if let Some(why) = internal {
                let cause = format!("{interface}: {why}");
                for ip in std::mem::take(&mut external) {
                    unavailable.insert(ip, cause.clone());
                }
            } else if ext.is_none() {
                // Keep the VyOS reader's exclusions for local addresses,
                // WireGuard and other interfaces without a default edge.
                external.retain(|ip| matches!(&out.exit, Some(ExitMark::DefaultRoute { gateways }) if gateways.contains(ip)));
            }
            for (ip, why) in &unavailable {
                low.notes.push(format!(
                    "{interface}: gateway {ip} cannot prove an external handoff, {why}"
                ));
            }
            out.exit = if external.is_empty() && unavailable.is_empty() {
                None
            } else {
                Some(ExitMark::GatewayEvidence {
                    vrf: vrf.clone(),
                    external,
                    unavailable,
                })
            };
            *f = std::sync::Arc::new(out);
        }
    }
}

/// Adds the final lowering `low` of an NX-OS, IOS-XR or IOS-XE device with
/// the facts `ext` and the OSPF state `ospf` to the estate, and with `keep`
/// keeps it with these inputs.
fn lowered(
    e: &mut Estate,
    device: &str,
    low: vyos::Lowered,
    mut ext: crate::links::External,
    ospf: Option<crate::ospf::DeviceOspf>,
    keep: bool,
) {
    let steady = low.steady;
    let added = add_lowering(e, device, low);
    if keep {
        let bgp = std::mem::take(&mut ext.bgp);
        ext.pass = crate::scenario::Pass::Snapshot;
        ext.ospf = None;
        e.lowerings.insert(
            device.to_string(),
            Lowering {
                joins: Joins::External(Box::new(ext)),
                bgp,
                ospf,
                steady,
                added,
            },
        );
    }
}

/// True if 2 OSPF states of a device are the same.
fn same_ospf(a: Option<&crate::ospf::DeviceOspf>, b: Option<&crate::ospf::DeviceOspf>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.same(b),
        (None, None) => true,
        _ => false,
    }
}

/// An OSPF build of a base pass whose check of the collected neighbours
/// leaves out no process, so the collected neighbours do not change it.
#[derive(Clone)]
pub(crate) struct OspfBuild {
    /// The input of each router, with no collected neighbours.
    input: std::sync::Arc<BTreeMap<String, rsim_routing::ospf::build::RouterInput>>,
    notes: Vec<(String, rsim_routing::ospf::Note)>,
    /// The built databases of each device with their OSPF routes.
    placed: std::sync::Arc<BTreeMap<String, crate::ospf::DeviceOspf>>,
}

/// The OSPF builds of a pass, in order.
struct OspfCalls {
    /// The builds of the base pass of a held base, in a scenario pass.
    held: Option<std::sync::Arc<Vec<Option<OspfBuild>>>>,
    /// The builds of the pass, in a pass that keeps them.
    kept: Option<Vec<Option<OspfBuild>>>,
    /// The position of the next build in the pass, from 0.
    call: usize,
    /// The count of the builds that take the build of the base.
    reused: usize,
}

impl OspfCalls {
    /// Builds the OSPF databases of `input` and places them in each router,
    /// switch and IOS device of `ios`, or places the databases of the build
    /// of the held base at the same position with the same input. Gives the
    /// notes and the processes that the check of the collected neighbours
    /// leaves out.
    #[allow(clippy::type_complexity)]
    fn run(
        &mut self,
        input: &BTreeMap<String, rsim_routing::ospf::build::RouterInput>,
        routers: &mut BTreeMap<String, Router>,
        switches: &mut BTreeMap<String, (nxos::Config, Collected, String, Sections)>,
        ios_ospf: &mut BTreeMap<String, crate::ospf::DeviceOspf>,
        ios: &[(String, rsim_routing::Platform)],
    ) -> (
        Vec<(String, rsim_routing::ospf::Note)>,
        BTreeSet<rsim_routing::ospf::build::ProcessKey>,
    ) {
        let call = self.call;
        self.call += 1;
        let devices: BTreeSet<&String> = routers
            .keys()
            .chain(switches.keys())
            .chain(ios.iter().map(|(d, _)| d))
            .collect();
        let held = self
            .held
            .as_ref()
            .and_then(|h| h.get(call))
            .and_then(Option::as_ref)
            .filter(|h| *h.input == *input && h.placed.keys().eq(devices.iter().copied()));
        if let Some(h) = held {
            for (d, r) in routers.iter_mut() {
                r.col.ospf = h.placed.get(d).cloned();
            }
            for (d, s) in switches.iter_mut() {
                s.1.ospf = h.placed.get(d).cloned();
            }
            for (d, _) in ios {
                if let Some(o) = h.placed.get(d) {
                    ios_ospf.insert(d.clone(), o.clone());
                }
            }
            self.reused += 1;
            return (h.notes.clone(), BTreeSet::new());
        }
        let built = rsim_routing::ospf::build::build(input);
        place_ospf(built.databases, routers, switches, ios_ospf, ios);
        if let Some(kept) = &mut self.kept {
            let entry = built.contradicted.is_empty().then(|| {
                let mut plain = input.clone();
                for i in plain.values_mut() {
                    i.neighbors.clear();
                }
                let mut placed: BTreeMap<String, crate::ospf::DeviceOspf> = BTreeMap::new();
                for (d, r) in routers.iter() {
                    placed.extend(r.col.ospf.clone().map(|o| (d.clone(), o)));
                }
                for (d, s) in switches.iter() {
                    placed.extend(s.1.ospf.clone().map(|o| (d.clone(), o)));
                }
                for (d, _) in ios {
                    placed.extend(ios_ospf.get(d).cloned().map(|o| (d.clone(), o)));
                }
                // Equal inputs and equal databases of 2 builds of the pass
                // are held once.
                let last = kept.iter().rev().flatten().next();
                OspfBuild {
                    input: match last.filter(|l| *l.input == plain) {
                        Some(l) => l.input.clone(),
                        None => std::sync::Arc::new(plain),
                    },
                    notes: built.notes.clone(),
                    placed: match last.filter(|l| *l.placed == placed) {
                        Some(l) => l.placed.clone(),
                        None => std::sync::Arc::new(placed),
                    },
                }
            });
            kept.push(entry);
        }
        (built.notes, built.contradicted)
    }
}

/// The parsed input of each device of a base pass, by device, with the key
/// of the input (`input_key`).
pub(crate) type HeldParsed = BTreeMap<String, ([u8; 32], std::sync::Arc<Parsed>)>;

/// One pass shares the immutable NX-OS rules across devices with equal
/// route table inputs. Each device still classifies its own document.
#[derive(Default)]
struct NxosTables(BTreeMap<RouteTables, std::sync::Arc<Table>>);

impl NxosTables {
    fn get(&mut self, tables: RouteTables) -> std::sync::Arc<Table> {
        self.0
            .entry(tables)
            .or_insert_with_key(|t| std::sync::Arc::new(nxos::table(t)))
            .clone()
    }
}

/// The config and the sections of a device in the parsed form that each
/// pass reads before its scenario edits.
pub(crate) struct Parsed {
    name: String,
    doc: Document,
    table: std::sync::Arc<Table>,
    config: ParsedConfig,
    ospf: rsim_routing::ospf::config::RouterConfig,
    bgp: crate::bgp_config::DeviceBgp,
    collected_bgp: Vec<crate::bgp_build::CollectedBgp>,
    defaults: BTreeSet<(String, rsim_routing::ospf::Version)>,
    /// The VRFs and OSPF versions of the OSPF processes whose default route
    /// is not known ([`unknown_defaults`]).
    defaults_unknown: BTreeSet<(String, rsim_routing::ospf::Version)>,
    bandwidths: BTreeMap<String, Option<u64>>,
}

/// The config of a vendor, and the sections of the lowering of the vendor.
#[allow(clippy::large_enum_variant)]
enum ParsedConfig {
    Vyos(vyos::Config),
    Nxos(nxos::Config, nxos::state::State),
    Iosxr(iosxr::Config, iosxr::state::State),
    Iosxe(iosxe::Config, iosxe::state::State),
}

impl Parsed {
    fn peer_config(&self) -> &BgpConfig {
        match &self.config {
            ParsedConfig::Vyos(c) => &c.bgp,
            ParsedConfig::Nxos(c, _) => &c.bgp,
            ParsedConfig::Iosxr(c, _) => &c.bgp,
            ParsedConfig::Iosxe(c, _) => &c.bgp,
        }
    }

    fn default_seeds(&self, plan: &Plan) -> BTreeSet<(String, rsim_routing::ospf::Version)> {
        let mut seeds = self.defaults.clone();
        if let Plan::Scenario(sc) = plan
            && let Some(device) = sc.devices.get(&self.name)
        {
            seeds.retain(|(vrf, version)| {
                let Some(base) = device.base.get(vrf) else {
                    return true;
                };
                let addr = match version {
                    rsim_routing::ospf::Version::V2 => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    rsim_routing::ospf::Version::V3 => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                };
                let prefix = rsim_core::Prefix::new(addr, 0);
                if sc.sourced.contains(&self.name)
                    && base.computed.get(&prefix).is_some()
                    && base
                        .routes
                        .get(&prefix)
                        .is_some_and(|r| r.class == rsim_guard::Class::Compared)
                {
                    return false;
                }
                base.collected.get(&prefix).is_none_or(|route| {
                    let hops = route.next_hops();
                    hops.is_empty()
                        || hops
                            .iter()
                            .any(|hop| !is_down(&device.down, hop.interface.as_str()))
                })
            });
        }
        for row in &self.collected_bgp {
            if row.prefix.len() == 0 && self.bgp.processes.iter().any(|p| p.vrf == row.vrf) {
                let v = if row.prefix.addr().is_ipv4() {
                    rsim_routing::ospf::Version::V2
                } else {
                    rsim_routing::ospf::Version::V3
                };
                seeds.remove(&(row.vrf.clone(), v));
            }
        }
        seeds
    }

    /// The parsed input of a VyOS, NX-OS, IOS-XR or IOS-XE device, or the
    /// error of a VyOS config that is not JSON; `None` for another input.
    fn of(
        input: &Input,
        patches: &Patches,
        nxos_tables: &mut NxosTables,
    ) -> Option<Result<Parsed, String>> {
        Some(Ok(match input {
            Input::Vyos {
                name,
                config,
                file,
                collected: col,
            } => {
                let doc = match read_json(config) {
                    Ok(d) => d,
                    Err(err) => return Some(Err(err)),
                };
                let tables = RouteTables::new(
                    col.routes
                        .iter()
                        .map(|r| r.vrf.to_string())
                        .chain(col.route_vrfs.iter().cloned())
                        .chain(col.route_vrfs_ipv6.iter().cloned()),
                    vyos::dynamic_vrfs(&doc),
                );
                let table = std::sync::Arc::new(vyos::table(&tables));
                let cfg = vyos::read(&doc);
                let src = source(patches, name, file);
                let ospf = vyos::ospf_config::read(&doc, src);
                let mut bgp =
                    vyos::bgp_config::read(&doc.root, &cfg.bgp, src, &mut BTreeSet::new());
                vyos::bgp_config::apply_release(&mut bgp, col);
                crate::bgp_config::unread_route_gaps(&mut bgp, col);
                let defaults_unknown = unknown_defaults(
                    col,
                    ospf.processes.iter().map(|p| (p.vrf.clone(), p.version)),
                );
                Parsed {
                    name: name.clone(),
                    ospf,
                    bgp,
                    collected_bgp: vyos::bgp_config::collected(col),
                    defaults: collected_defaults(col),
                    defaults_unknown,
                    bandwidths: vyos_bandwidths(col),
                    config: ParsedConfig::Vyos(cfg),
                    doc,
                    table,
                }
            }
            Input::Nxos {
                name,
                config,
                file,
                collected: col,
                sections,
            } => {
                let doc = nxos::read_text(config);
                let tables = RouteTables::new(
                    col.routes
                        .iter()
                        .map(|r| r.vrf.to_string())
                        .chain(nxos::rib_vrfs(sections)),
                    nxos::dynamic_vrfs(&doc),
                );
                let table = nxos_tables.get(tables);
                let mut cfg = nxos::read(&doc, &table);
                let st = nxos::lower::state_of(&cfg, col, sections);
                // Running config omits defaults. Feed OSPF the same
                // observed administrative state as interface lowering.
                for i in &mut cfg.interfaces {
                    if i.admin_up.is_none() {
                        i.admin_up = st.interfaces.get(&i.name).and_then(|s| s.admin_up);
                    }
                }
                let src = source(patches, name, file);
                let ospf = nxos::ospf_config::read(&doc, &cfg, src);
                let mut bgp = nxos::bgp_config::read(
                    &doc,
                    &cfg.bgp,
                    src,
                    &|k| table.report_key(k),
                    &mut BTreeSet::new(),
                );
                crate::bgp_config::unread_route_gaps(&mut bgp, col);
                let defaults_unknown = unknown_defaults(
                    col,
                    ospf.processes.iter().map(|p| (p.vrf.clone(), p.version)),
                );
                Parsed {
                    name: name.clone(),
                    ospf,
                    bgp,
                    collected_bgp: nxos::bgp_config::collected(col),
                    defaults: collected_defaults(col),
                    defaults_unknown,
                    bandwidths: known(nxos::interface_bandwidths(sections)),
                    config: ParsedConfig::Nxos(cfg, st),
                    doc,
                    table,
                }
            }
            Input::Iosxr {
                name,
                config,
                file,
                sections,
                ..
            } => {
                let doc = iosxr::read_text(config);
                let tables = RouteTables::new(iosxr::rib_vrfs(sections), iosxr::dynamic_vrfs(&doc));
                let table = std::sync::Arc::new(iosxr::table(&tables));
                let cfg = iosxr::read(&doc, &table);
                let src = source(patches, name, file);
                let ospf = iosxr::ospf_router_config(&cfg, src);
                let bgp = iosxr::bgp_config::read(
                    &doc,
                    &cfg.bgp,
                    src,
                    &|k| table.report_key(k),
                    &mut BTreeSet::new(),
                );
                let st = iosxr::lower::state_of(&cfg, sections);
                let collected_bgp = match &st.rib {
                    Some(Ok(rib)) => iosxr::bgp_config::collected_of(rib),
                    _ => Vec::new(),
                };
                Parsed {
                    name: name.clone(),
                    ospf,
                    bgp,
                    collected_bgp,
                    defaults: iosxr::rib_defaults(sections),
                    defaults_unknown: BTreeSet::new(),
                    bandwidths: known(iosxr::interface_bandwidths(sections)),
                    config: ParsedConfig::Iosxr(cfg, st),
                    doc,
                    table,
                }
            }
            Input::Iosxe {
                name,
                config,
                file,
                sections,
                ..
            } => {
                let doc = iosxe::read_text(config);
                let tables = RouteTables::new(iosxe::rib_vrfs(sections), iosxe::dynamic_vrfs(&doc));
                let table = std::sync::Arc::new(iosxe::table(&tables));
                let cfg = iosxe::read(&doc, &table);
                let src = source(patches, name, file);
                let ospf = iosxe::router_config(src, &doc, &cfg, &table);
                let bgp = iosxe::bgp_config::read(
                    &doc,
                    &cfg.bgp,
                    src,
                    &|k| table.report_key(k),
                    &mut BTreeSet::new(),
                );
                let st = iosxe::lower::state_of(&cfg, sections);
                let collected_bgp = match &st.l3.rib {
                    Some(Ok(rib)) => iosxr::bgp_config::collected_of(rib),
                    _ => Vec::new(),
                };
                Parsed {
                    name: name.clone(),
                    ospf,
                    bgp,
                    collected_bgp,
                    defaults: iosxe::rib_defaults(sections),
                    defaults_unknown: BTreeSet::new(),
                    bandwidths: known(iosxe::interface_bandwidths(sections)),
                    config: ParsedConfig::Iosxe(cfg, st),
                    doc,
                    table,
                }
            }
            _ => return None,
        }))
    }
}

impl Input {
    /// The device of a VyOS, NX-OS, IOS-XR or IOS-XE input.
    fn device(&self) -> Option<&str> {
        match self {
            Input::Vyos { name, .. }
            | Input::Nxos { name, .. }
            | Input::Iosxr { name, .. }
            | Input::Iosxe { name, .. } => Some(name),
            _ => None,
        }
    }
}

/// The BLAKE3 hash of each part of an input, each part with its length.
/// The collected state goes in as its debug text.
fn input_key(input: &Input) -> [u8; 32] {
    struct Text<'a>(&'a mut blake3::Hasher);
    impl std::fmt::Write for Text<'_> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0.update(s.as_bytes());
            Ok(())
        }
    }
    let mut h = blake3::Hasher::new();
    let part = |h: &mut blake3::Hasher, b: &[u8]| {
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
    };
    let (vendor, name, config, file, col, sections) = match input {
        Input::Vyos {
            name,
            config,
            file,
            collected,
        } => ("vyos", name, config, file, collected, None),
        Input::Nxos {
            name,
            config,
            file,
            collected,
            sections,
        } => ("nxos", name, config, file, collected, Some(sections)),
        Input::Iosxr {
            name,
            config,
            file,
            collected,
            sections,
        } => ("iosxr", name, config, file, collected, Some(sections)),
        Input::Iosxe {
            name,
            config,
            file,
            collected,
            sections,
        } => ("iosxe", name, config, file, collected, Some(sections)),
        _ => return [0; 32],
    };
    part(&mut h, vendor.as_bytes());
    part(&mut h, name.as_bytes());
    part(&mut h, config);
    part(&mut h, file.as_bytes());
    for (n, (bytes, f)) in sections.into_iter().flatten() {
        part(&mut h, n.as_bytes());
        part(&mut h, bytes);
        part(&mut h, f.as_bytes());
    }
    _ = std::fmt::Write::write_fmt(&mut Text(&mut h), format_args!("{col:?}"));
    *h.finalize().as_bytes()
}

/// The IGP view of each device with BGP from the route tables of the device
/// over its OSPF state (`igp_tables` of its vendor).
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn bgp_igp(
    bgp_devices: &mut BTreeMap<String, crate::bgp_build::DeviceInput>,
    routers: &BTreeMap<String, Router>,
    switches: &BTreeMap<String, (nxos::Config, Collected, String, Sections)>,
    xr: &BTreeMap<String, (iosxr::Config, String, Sections)>,
    xe: &BTreeMap<String, (iosxe::Config, String, Sections)>,
    states: &States,
    ios_ospf: &BTreeMap<String, crate::ospf::DeviceOspf>,
    ospf_in: &BTreeMap<String, rsim_routing::ospf::build::RouterInput>,
    patches: &Patches,
    plan: &Plan,
) {
    for (device, x) in bgp_devices.iter_mut() {
        // The IGP uses the same static seed eligibility as the final install.
        let igp_pass = || match plan {
            Plan::Scenario(sc) if !plan.is_added_device(device) => Pass::Scenario(DeviceScenario {
                base: sc
                    .devices
                    .get(device)
                    .map(|d| d.base.clone())
                    .unwrap_or_default(),
                ..Default::default()
            }),
            _ => plan.summary_pass(device),
        };
        let ext = || crate::links::External {
            ospf: ios_ospf.get(device).cloned(),
            pass: igp_pass(),
            fhrp: plan.fhrp_of(device),
            ..Default::default()
        };
        let (fibs, ospf) = if let Some(r) = routers.get(device) {
            (
                vyos::lower::igp_tables(
                    device,
                    source(patches, device, &r.file),
                    &vyos::profile(),
                    &r.cfg,
                    &r.col,
                ),
                r.col.ospf.as_ref(),
            )
        } else if let (Some((cfg, col, file, _)), Some(st)) =
            (switches.get(device), states.nxos.get(device))
        {
            let ext = crate::links::External {
                pass: igp_pass(),
                fhrp: plan.fhrp_of(device),
                added_ports: plan.added_ports(device),
                ..Default::default()
            };
            let fibs = nxos::lower::igp_tables(
                device,
                source(patches, device, file),
                &nxos::profile(),
                cfg,
                col,
                st,
                &ext,
            );
            (fibs, col.ospf.as_ref())
        } else if let (Some((cfg, file, _)), Some(st)) = (xr.get(device), states.iosxr.get(device))
        {
            let fibs = iosxr::lower::igp_tables(
                device,
                source(patches, device, file),
                &iosxr::profile(),
                cfg,
                st,
                &ext(),
            );
            (fibs, ios_ospf.get(device))
        } else if let (Some((cfg, file, _)), Some(st)) = (xe.get(device), states.iosxe.get(device))
        {
            let fibs = iosxe::lower::igp_tables(
                device,
                source(patches, device, file),
                &iosxe::profile(),
                cfg,
                st,
                &ext(),
            );
            (fibs, ios_ospf.get(device))
        } else {
            (Vec::new(), None)
        };
        x.igp = igp_tables(fibs, ospf_in.get(device), ospf, x.platform);
    }
}

/// The IGP view of each VRF of a device with BGP before the install: the
/// candidates `fibs` of each VRF other than BGP, the metric of each computed
/// OSPF route, and the reason of each family whose OSPF version has a
/// process of the VRF in the config and is not computed in full.
fn igp_tables(
    fibs: Vec<(String, crate::guard::IgpRoutes)>,
    input: Option<&rsim_routing::ospf::build::RouterInput>,
    ospf: Option<&crate::ospf::DeviceOspf>,
    platform: rsim_routing::Platform,
) -> BTreeMap<String, crate::bgp_build::IgpTable> {
    use rsim_routing::ospf::Version;
    fibs.into_iter()
        .map(|(vrf, fib)| {
            let routes = crate::ospf::routes::OspfRoutes::of(ospf, &vrf, platform);
            let mut incomplete = BTreeMap::new();
            if let Some(v4) = fib.missing_ipv4 {
                incomplete.insert(v4, crate::route_tables::TABLE_NOT_COLLECTED.to_owned());
            }
            let mut gap_prefixes = BTreeMap::new();
            for (v4, version) in [(true, Version::V2), (false, Version::V3)] {
                let runs = input.is_some_and(|i| {
                    i.config
                        .processes
                        .iter()
                        .any(|p| p.vrf == vrf && p.version == version)
                });
                if !runs {
                    continue;
                }
                if let Some(why) = routes.incomplete(version) {
                    incomplete.insert(v4, why);
                }
                gap_prefixes.extend(routes.gap_prefixes(version));
            }
            let mut t = crate::bgp_build::IgpTable::new(
                fib.cands,
                fib.through_default,
                crate::bgp_build::bgp_distance(platform),
            );
            t.platform = Some(platform);
            t.ospf = routes.metrics().into_iter().collect();
            t.ospf_types = routes.route_types().into_iter().collect();
            t.ospf_tags = routes.tags().into_iter().collect();
            t.incomplete = incomplete;
            t.gap_prefixes = gap_prefixes;
            (vrf, t)
        })
        .collect()
}

/// The addresses of each interface with its VRF, `default` for an
/// interface with no VRF.
fn interfaces(
    i: impl Iterator<Item = (String, Option<String>, Vec<IpAddr>)>,
) -> InterfaceAddresses {
    i.map(|(name, vrf, addrs)| {
        (
            name,
            (
                vrf.unwrap_or_else(|| crate::bgp_peers::DEFAULT_VRF.to_string()),
                addrs,
            ),
        )
    })
    .collect()
}

/// True if an unhandled or unread stanza of a BGP path can hold a neighbour
/// or a listen range that the peer facts do not have: the stanza is a BGP
/// process, a VRF, an address family, or a neighbour, group, template or
/// listen stanza itself. A setting line, for example a password or a policy
/// line below a neighbour, holds none. A segment `*` or `..` is the value of
/// the segment before it.
pub fn hides_peers(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    if !p.split(['/', ' ']).any(|w| w == "bgp") {
        return false;
    }
    // Read the original, unescaped reports too. A prefix length is part
    // of the neighbour key, never a setting below that neighbour.
    let mut segs: Vec<&str> = p.split('/').collect();
    if let [.., key, len] = segs.as_slice()
        && let Some(ip) = key.split_whitespace().last()
        && format!("{ip}/{len}").parse::<Prefix>().is_ok()
    {
        segs.pop();
    }
    let mut last = segs.last().copied().unwrap_or_default();
    let value = last.replace("~1", "/").replace("~0", "~");
    if (matches!(last, "*" | "..")
        || value.parse::<Prefix>().is_ok()
        || value.parse::<IpAddr>().is_ok())
        && segs.len() > 1
    {
        last = segs[segs.len() - 2];
    }
    let words: Vec<&str> = last.split_whitespace().collect();
    match words.first().copied().unwrap_or_default() {
        "router" | "vrf" | "address-family" => true,
        "bgp" => words.len() == 1 || words.get(1) == Some(&"listen"),
        "neighbor" | "neighbour" | "neighbor-group" | "session-group" | "peer-group"
        | "template" | "listen" | "range" => words.len() <= 2,
        _ => false,
    }
}

/// True if a stanza of a BGP path that can hold a neighbour or a listen
/// range is unhandled with the table `bare`, the table of the device with
/// no collected route rows. The collected rows make the routing lines of a
/// BGP stanza known-irrelevant, and such a stanza can still hold a
/// neighbour that the reader does not read.
fn peers_hidden(doc: &Document, bare: &Table) -> bool {
    classify(doc, bare).unhandled.keys().any(|p| hides_peers(p))
}

/// The layer 3 addresses of the devices of the twin: the local addresses,
/// the addresses of the ports and the host addresses of the VLANs, which
/// hold the SVI addresses and the active virtual addresses.
fn device_addresses(summaries: &BTreeMap<String, Summary>) -> BTreeSet<IpAddr> {
    let mut out = BTreeSet::new();
    for s in summaries.values() {
        out.extend(s.local_addresses.values().flatten().copied());
        for vlans in s.l3.values() {
            out.extend(vlans.values().flatten().map(|(a, _)| *a));
        }
        for v in s.vlans.values() {
            for (p, _) in v.hosts.entries() {
                if p.len() == if p.addr().is_ipv4() { 32 } else { 128 } {
                    out.insert(p.addr());
                }
            }
        }
        for facts in s.fhrp.values().flatten() {
            out.extend(facts.addresses.iter().map(|(a, _)| *a));
        }
    }
    out
}

/// The VRFs of the next hops of the route rows of `col`: the VRF of a
/// `%<vrf>` suffix, else the VRF of the row. The rows of a VRF with an
/// unread route row are left out.
fn hop_vrfs(col: &Collected) -> BTreeMap<IpAddr, BTreeSet<String>> {
    let gated = col.unread_route_vrfs();
    let mut out: BTreeMap<IpAddr, BTreeSet<String>> = BTreeMap::new();
    for r in col.routes.iter().filter(|r| !gated.contains_key(&*r.vrf)) {
        let Some(hop) = r.next_hop.as_ref().map(Typed::text) else {
            continue;
        };
        let (addr, vrf) = hop.split_once('%').unwrap_or((&hop, &r.vrf));
        if let Ok(a) = addr.parse::<IpAddr>() {
            out.entry(a).or_default().insert(vrf.to_string());
        }
    }
    out
}

/// The layer 3 address of each port of a summary with its VRF: the
/// addresses of `l3`, the addresses of each other port that ends a link,
/// and the host addresses of the VLANs, which hold the SVI addresses and
/// the active virtual addresses, at the port `Vlan<n>` with their VLAN. The
/// VRF of an address is the one VRF of the interfaces with the address,
/// and of a VLAN host the VRF of its SVI; none for the default VRF or for
/// an address of more than one VRF.
fn port_addresses(sum: &Summary, interfaces: &InterfaceAddresses) -> Vec<PortAddress> {
    let vrf_of = |a: IpAddr| -> Option<String> {
        let vrfs: BTreeSet<&String> = interfaces
            .values()
            .filter(|(_, addrs)| addrs.contains(&a))
            .map(|(v, _)| v)
            .collect();
        match vrfs.into_iter().collect::<Vec<_>>().as_slice() {
            [one] if one.as_str() != crate::bgp_peers::DEFAULT_VRF => Some((*one).clone()),
            _ => None,
        }
    };
    let interface_of = |a: IpAddr| -> Option<String> {
        let names: Vec<&String> = interfaces
            .iter()
            .filter(|(_, (_, addrs))| addrs.contains(&a))
            .map(|(name, _)| name)
            .collect();
        match names.as_slice() {
            [one] => Some((*one).clone()),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for (port, vlans) in &sum.l3 {
        let spans: Vec<SourceSpan> = sum.port_spans.get(port).cloned().into_iter().collect();
        for (vlan, addrs) in vlans {
            for (a, _) in addrs {
                out.push(PortAddress {
                    port: port.clone(),
                    address: *a,
                    vlan: *vlan,
                    vrf: vrf_of(*a),
                    interface: interface_of(*a),
                    spans: spans.clone(),
                });
            }
        }
    }
    for port in sum.entries.keys() {
        if sum.l3.contains_key(port) || sum.ports.contains_key(port) {
            continue;
        }
        let Some((_, addrs)) = interfaces.get(port) else {
            continue;
        };
        let spans: Vec<SourceSpan> = sum.port_spans.get(port).cloned().into_iter().collect();
        for a in addrs {
            out.push(PortAddress {
                port: port.clone(),
                address: *a,
                vlan: None,
                vrf: vrf_of(*a),
                interface: Some(port.clone()),
                spans: spans.clone(),
            });
        }
    }
    let svi_vrfs = vlan_vrfs(interfaces);
    for (n, v) in &sum.vlans {
        let port = format!("Vlan{n}");
        for (p, host) in v.hosts.entries() {
            if p.len() != if p.addr().is_ipv4() { 32 } else { 128 } {
                continue;
            }
            let a = p.addr();
            if out.iter().any(|x| x.port == port && x.address == a) {
                continue;
            }
            out.push(PortAddress {
                port: port.clone(),
                address: a,
                vlan: Some(*n),
                vrf: svi_vrfs.get(n).cloned(),
                interface: Some(port.clone()),
                spans: host.spans.clone(),
            });
        }
    }
    out
}

/// The VRF of each SVI `Vlan<n>` in a VRF other than the default VRF.
fn vlan_vrfs(interfaces: &InterfaceAddresses) -> BTreeMap<u16, String> {
    interfaces
        .iter()
        .filter(|(_, (vrf, _))| vrf != crate::bgp_peers::DEFAULT_VRF)
        .filter_map(|(name, (vrf, _))| {
            let n = name.strip_prefix("Vlan")?.parse::<u16>().ok()?;
            Some((n, vrf.clone()))
        })
        .collect()
}

/// The BGP peer facts of the devices, into the summary of each device.
struct Peers<'a> {
    sessions: &'a BTreeMap<String, SessionSections>,
    summaries: &'a mut BTreeMap<String, Summary>,
    /// The devices with a BGP stanza that can hold a neighbour and that is
    /// not handled.
    hidden: &'a BTreeMap<String, bool>,
    unread: &'a BTreeMap<String, Vec<String>>,
    patches: &'a Patches,
}

impl Peers<'_> {
    fn add(
        &mut self,
        device: &str,
        vendor: &str,
        file: &str,
        cfg: &BgpConfig,
        interfaces: InterfaceAddresses,
    ) {
        let none = SessionSections::new();
        let s = bgp::read(vendor, self.sessions.get(device).unwrap_or(&none));
        let mut facts = crate::bgp_peers::facts(
            device,
            source(self.patches, device, file),
            cfg,
            &s,
            &interfaces,
        );
        let sum = self.summaries.entry(device.to_string()).or_default();
        let routes = std::mem::take(&mut sum.routes);
        crate::bgp_peers::lookup_sources(&mut facts, &routes, &interfaces);
        sum.local_addresses = crate::bgp_peers::local_addresses(&interfaces);
        sum.port_addresses = port_addresses(sum, &interfaces);
        sum.vlan_vrfs = vlan_vrfs(&interfaces);
        sum.bgp_read = !self.hidden.get(device).copied().unwrap_or(false)
            && !self
                .unread
                .get(device)
                .is_some_and(|u| u.iter().any(|p| hides_peers(p)));
        sum.bgp_peers = facts;
    }
}

/// The vendor profile of UniFi switches and access points. They have no
/// ACL, firewall or NAT functions, so only the name and the source matter.
pub fn unifi_profile() -> rsim_functions::VendorProfile {
    rsim_functions::VendorProfile {
        name: "unifi".to_string(),
        acl_default: rsim_functions::RuleAction::Deny,
        firewall_default: rsim_functions::RuleAction::Deny,
        unzoned_interface: rsim_functions::UnzonedInterface::Unknown,
        snat_port: rsim_functions::PortTranslation::Preserve,
        intra_zone_default: None,
        default_vrf: None,
        processing_delay_ns: None,
        source: vec![SourceSpan::line(
            "profiles/unifi: switches and access points",
            1,
        )],
    }
}

/// The interfaces of an NX-OS, IOS-XR or IOS-XE config for the OSPF
/// database builder: the name, the VRF, the admin state, the IPv4 address
/// texts and the IPv6 address lines.
fn cisco_ifaces<'a>(
    list: impl Iterator<Item = (&'a str, Option<String>, bool, Vec<&'a str>, Vec<&'a str>)>,
) -> Vec<ospf_inputs::Iface> {
    list.map(|(name, vrf, up, v4, v6)| ospf_inputs::Iface {
        name: name.to_string(),
        vrf: vrf.unwrap_or_else(|| "default".into()),
        up,
        loopback: ospf_inputs::loopback_name(name),
        addresses: v4
            .into_iter()
            .filter_map(ospf_inputs::address)
            .chain(
                v6.into_iter().filter_map(|a| {
                    ospf_inputs::address(a.split_whitespace().next().unwrap_or(""))
                }),
            )
            .collect(),
    })
    .collect()
}

/// The next hops of the static routes of the main table of a VyOS config.
/// A route with no next hop that the reader reads has one next hop that is
/// not known.
fn vyos_statics(routes: &[vyos::config::StaticRoute]) -> Vec<ospf_inputs::StaticHop> {
    let mut out = Vec::new();
    for r in routes.iter().filter(|r| r.table.is_none()) {
        let Ok(prefix) = r.prefix.parse::<Prefix>() else {
            continue;
        };
        let hop =
            |key: String, gateway, interface, discard| ospf_inputs::StaticHop {
                vrf: "default".to_string(),
                prefix,
                gateway,
                interface,
                distance: r.distances.get(&key).copied().unwrap_or_else(|| {
                    vyos::lower::PLATFORM.distance(rsim_routing::Origin::Static)
                }),
                discard,
                unread: !r.unhandled.is_empty(),
            };
        let before = out.len();
        for g in &r.gateways {
            let gateway = g.parse().ok();
            let mut h = hop(format!("next-hop {g}"), gateway, None, false);
            h.unread |= gateway.is_none();
            out.push(h);
        }
        for i in &r.interfaces {
            out.push(hop(format!("interface {i}"), None, Some(i.clone()), false));
        }
        if r.blackhole {
            out.push(hop("blackhole".to_string(), None, None, true));
        }
        if out.len() == before {
            let mut h = hop(String::new(), None, None, false);
            h.unread = true;
            out.push(h);
        }
    }
    out
}

/// The next hops of the static routes of an NX-OS, IOS-XR or IOS-XE config.
/// A `Null0` interface is a discard route.
fn cisco_statics(routes: &[nxos::config::StaticRoute]) -> Vec<ospf_inputs::StaticHop> {
    routes
        .iter()
        .filter_map(|r| {
            let gateway = r.next_hop.as_deref().and_then(|g| g.parse().ok());
            let discard = r
                .interface
                .as_deref()
                .is_some_and(|i| i.to_ascii_lowercase().starts_with("null"));
            Some(ospf_inputs::StaticHop {
                vrf: r.vrf.clone(),
                prefix: r.prefix.parse().ok()?,
                gateway,
                interface: r.interface.clone().filter(|_| !discard),
                distance: r.preference,
                discard,
                unread: !r.unhandled.is_empty()
                    || (r.next_hop.is_some() && gateway.is_none())
                    || (r.next_hop.is_none() && r.interface.is_none()),
            })
        })
        .collect()
}

/// True for a collected OSPF neighbour state FULL or 2WAY, in each form of
/// the vendors, such as `FULL/DR`, `2-Way/DROther`, `2WAY/DROTHER`,
/// `Twoway` and `TWOWAY`, and for a neighbour with no state.
fn neighbour_up(state: Option<&str>) -> bool {
    let Some(s) = state else { return true };
    let word: String = s
        .split('/')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(word.as_str(), "full" | "2way" | "twoway")
}

/// The interfaces of the collected device `device` whose MAC is not known:
/// each unread links row, and each links row of an interface of `with_mac`
/// with no MAC or with a MAC cell that is not a MAC. `port_of` gives the
/// port and the tag of an interface name.
fn unknown_device_macs(
    device: &str,
    col: &Collected,
    with_mac: &BTreeSet<&str>,
    port_of: impl Fn(&str) -> (String, Option<u16>),
) -> Vec<crate::links::UnknownMac> {
    let mut out: Vec<crate::links::UnknownMac> = col
        .unread_of(rsim_store::LINKS.name)
        .map(|u| {
            let at = u.interface.as_deref().map(&port_of);
            crate::links::UnknownMac {
                device: device.to_string(),
                tag: at.as_ref().and_then(|(_, t)| *t),
                port: at.map(|(p, _)| p),
                svi: None,
                reason: format!("{device}: links row {} not read", u.span),
            }
        })
        .collect();
    for l in col
        .links
        .iter()
        .filter(|l| with_mac.contains(&*l.interface))
    {
        let reason = match &l.mac {
            Some(m) if nxos::state::mac(&m.text()).is_none() => {
                format!("{device}: MAC {} of {} is not a MAC", m.text(), l.interface)
            }
            Some(_) => continue,
            None => format!("{device}: no MAC of {}", l.interface),
        };
        let (port, tag) = match (&l.parent, l.vlan.map(u16::try_from)) {
            (Some(p), Some(Ok(v))) => (Some(p.to_string()), Some(v)),
            (_, Some(Err(_))) => (None, None),
            (None, Some(Ok(_))) | (_, None) => {
                let (p, t) = port_of(&l.interface);
                (Some(p), t)
            }
        };
        out.push(crate::links::UnknownMac {
            device: device.to_string(),
            port,
            tag,
            svi: None,
            reason,
        });
    }
    out
}

/// The bandwidth in kbit/s of each VyOS interface of the collected link
/// speeds, `None` for a speed that is not known.
fn vyos_bandwidths(col: &Collected) -> BTreeMap<String, Option<u64>> {
    col.read_speeds()
        .iter()
        .map(|r| {
            (
                r.interface.to_string(),
                r.mbps.filter(|m| *m > 0).and_then(|m| m.checked_mul(1000)),
            )
        })
        .collect()
}

/// The bandwidths of a Cisco section as known values.
fn known(b: BTreeMap<String, u64>) -> BTreeMap<String, Option<u64>> {
    b.into_iter().map(|(k, v)| (k, Some(v))).collect()
}

/// The keys of `keys` whose VRF has an unread route row and whose VRF and
/// version have no collected default route ([`collected_defaults`]).
fn unknown_defaults(
    col: &Collected,
    keys: impl IntoIterator<Item = (String, rsim_routing::ospf::Version)>,
) -> BTreeSet<(String, rsim_routing::ospf::Version)> {
    let known = collected_defaults(col);
    keys.into_iter()
        .filter(|k| !known.contains(k) && !col.unread_routes_of(&k.0).is_empty())
        .collect()
}

/// The `(vrf, version)` pairs whose collected route table has a selected
/// default route that is not from OSPF.
fn collected_defaults(col: &Collected) -> BTreeSet<(String, rsim_routing::ospf::Version)> {
    col.routes
        .iter()
        .filter(|r| {
            r.selected && r.active != Some(false) && !r.protocol.as_str().starts_with("ospf")
        })
        .filter_map(|r| match r.prefix.text().as_str() {
            "0.0.0.0/0" => Some((r.vrf.to_string(), rsim_routing::ospf::Version::V2)),
            "::/0" => Some((r.vrf.to_string(), rsim_routing::ospf::Version::V3)),
            _ => None,
        })
        .collect()
}

type OspfDifferences = BTreeMap<String, std::sync::Arc<crate::scenario::OspfDiffers>>;

#[cfg(test)]
fn ospf_guard(
    built: &[rsim_routing::ospf::Database],
    collected: &crate::ospf::DeviceOspf,
) -> Vec<rsim_guard::ospf::LsaRow> {
    compare_ospf(built, collected, |_, _| {})
}

/// The database guard rows of a device: each built database against the
/// collected database of the same VRF, version and process, else the one
/// collected database of the same VRF and version when it is the one built
/// database of that VRF and version and no other built database takes it,
/// else an empty database.
/// Then each collected database that no built database takes, against an
/// empty database. A version whose collected sections are not read in full
/// is not compared.
fn compare_ospf(
    built: &[rsim_routing::ospf::Database],
    collected: &crate::ospf::DeviceOspf,
    mut observe: impl FnMut(&rsim_routing::ospf::Database, &rsim_guard::ospf::LsaRow),
) -> Vec<rsim_guard::ospf::LsaRow> {
    use crate::bgp::Outcome;
    use rsim_routing::ospf::Database;
    let complete = |v: rsim_routing::ospf::Version| {
        matches!(
            collected.outcomes.get(&v).map(|o| o.outcome),
            Some(Outcome::Complete | Outcome::CompleteEmpty)
        )
    };
    let mut rows = Vec::new();
    let mut taken: BTreeSet<usize> = BTreeSet::new();
    for b in built {
        if !complete(b.version) {
            continue;
        }
        let same: Vec<usize> = collected
            .databases
            .iter()
            .enumerate()
            .filter(|(_, c)| c.version == b.version && c.vrf == b.vrf)
            .map(|(i, _)| i)
            .collect();
        let built_same = built
            .iter()
            .filter(|x| x.version == b.version && x.vrf == b.vrf)
            .count();
        let pick = same
            .iter()
            .copied()
            .find(|i| collected.databases[*i].process == b.process)
            .or(match same.as_slice() {
                [one] if !taken.contains(one) && built_same == 1 => Some(*one),
                _ => None,
            });
        let start = rows.len();
        match pick {
            Some(i) => {
                taken.insert(i);
                rows.extend(rsim_guard::ospf::compare_databases(
                    b,
                    &collected.databases[i],
                ));
            }
            None => {
                let empty = Database::new(b.version, &b.vrf, &b.process);
                rows.extend(rsim_guard::ospf::compare_databases(b, &empty));
            }
        }
        for row in &rows[start..] {
            observe(b, row);
        }
    }
    for (i, c) in collected.databases.iter().enumerate() {
        if taken.contains(&i) || !complete(c.version) {
            continue;
        }
        let empty = Database::new(c.version, &c.vrf, &c.process);
        rows.extend(rsim_guard::ospf::compare_databases(&empty, c));
    }
    rows
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use crate::coverage::State::{Irrelevant, Unhandled};

    #[test]
    fn nxos_tables_share_only_matching_inputs_in_one_pass() {
        let mut pass = NxosTables::default();
        let rows = RouteTables::new(["BLUE".into()], BTreeMap::new());
        let table = pass.get(rows.clone());
        assert!(std::sync::Arc::ptr_eq(&table, &pass.get(rows.clone())));
        assert!(!std::sync::Arc::ptr_eq(
            &table,
            &pass.get(RouteTables::default())
        ));
        assert!(!std::sync::Arc::ptr_eq(
            &table,
            &NxosTables::default().get(rows)
        ));
    }

    #[test]
    fn nxos_coverage_keeps_collected_and_dynamic_vrfs_local() {
        let input = |name: &str, collected: &str, dynamic: &str| {
            let rib = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":collected}]}});
            Input::Nxos {
                name: name.into(),
                config: format!(
                    "hostname {name}\nvrf context {dynamic}\n  rd 64500:1\nip pim foo\n"
                )
                .into_bytes(),
                file: format!("{name}/config"),
                sections: BTreeMap::from([(
                    "rib".into(),
                    (rib.to_string().into_bytes(), format!("{name}/rib")),
                )]),
                collected: Collected::default(),
            }
        };
        let devices = [
            ("one", "BLUE", "BLUE"),
            ("two", "RED", "BLUE"),
            ("three", "BLUE", "RED"),
            ("four", "BLUE", "BLUE"),
        ];
        for reverse in [false, true] {
            let mut inputs: Vec<_> = devices.iter().map(|(d, c, v)| input(d, c, v)).collect();
            if reverse {
                inputs.reverse();
            }
            let (estate, _) = assemble_pass(
                inputs,
                &BTreeMap::new(),
                Plan::Base(BTreeSet::new()),
                &Patches::new(),
                Reuse {
                    keep: true,
                    ..Reuse::default()
                },
            );
            for (device, collected, dynamic) in devices {
                let parsed = &estate.parsed[device].1;
                let shared = if collected == dynamic {
                    Irrelevant
                } else {
                    Unhandled
                };
                assert_eq!(parsed.table.state(&["ip pim foo"]), shared);
                for vrf in ["BLUE", "RED"] {
                    let state = if collected == vrf {
                        Irrelevant
                    } else {
                        Unhandled
                    };
                    assert_eq!(
                        parsed
                            .table
                            .state(&[&format!("vrf context {vrf}"), "rd 64500:1"]),
                        state
                    );
                }
                let bare = RouteTables::uniform(false, nxos::dynamic_vrfs(&parsed.doc));
                assert_eq!(
                    estate.covered[device].hidden,
                    peers_hidden(&parsed.doc, &nxos::table(&bare))
                );
            }
        }
    }
}

#[cfg(test)]
mod layer_tests {
    use super::*;

    fn end(d: &str, p: &str) -> (String, String) {
        (d.to_string(), p.to_string())
    }

    type Ends<'a> = &'a [(&'a str, &'a str)];

    fn estate(links: &[((&str, &str), Ends)]) -> Topology {
        let mut e = Topology {
            vendors: BTreeMap::new(),
            links: BTreeMap::new(),
        };
        for ((d, p), ends) in links {
            e.links
                .insert(end(d, p), ends.iter().map(|(a, b)| end(a, b)).collect());
            e.vendors.insert(d.to_string(), "nxos".to_string());
        }
        e
    }

    fn down(e: &Topology, layer: &str) -> BTreeMap<String, BTreeSet<String>> {
        layer_downs(
            e,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[(0, &Layer::link_down(layer).unwrap())],
            &std::cell::Cell::new(None),
        )
        .unwrap()
        .downs
    }

    fn set(items: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
        items
            .iter()
            .map(|(d, ps)| (d.to_string(), ps.iter().map(|p| p.to_string()).collect()))
            .collect()
    }

    #[test]
    fn a_link_override_on_a_network_with_an_ospf_interface_that_is_no_end_leaves_out_the_network() {
        let port = |d: &str, i: &str, a: &str, len: u8| crate::session_check::OspfPort {
            device: d.into(),
            interface: i.into(),
            address: a.parse().unwrap(),
            len,
        };
        let ports = [
            port("r1", "eth1", "198.51.100.17", 29),
            port("r2", "eth1", "198.51.100.18", 29),
            port("r3", "eth1", "198.51.100.19", 29),
            port("r4", "eth2", "198.51.100.1", 30),
            port("r5", "eth2", "198.51.100.2", 30),
        ];
        let span = SourceSpan::line("layer 1: link-override", 1);
        let ends: Vec<((String, String), SourceSpan)> = [
            ("r1", "eth1"),
            ("r2", "eth1"),
            ("r4", "eth2"),
            ("r5", "eth2"),
        ]
        .into_iter()
        .map(|(d, i)| (end(d, i), span.clone()))
        .collect();
        let gaps = mtu_gaps(&ends, &ports, &BTreeMap::new());
        let at: Vec<(&str, Option<&str>)> = gaps
            .iter()
            .map(|g| (g.device.as_str(), g.interface.as_deref()))
            .collect();
        assert_eq!(
            at,
            [
                ("r1", Some("eth1")),
                ("r2", Some("eth1")),
                ("r3", Some("eth1")),
                ("r4", Some("eth2")),
                ("r5", Some("eth2")),
            ]
        );
        assert_eq!(
            gaps[2].text,
            "adjacency on eth1: the MTU check of the network 198.51.100.16/29 is not known after a link-override layer"
        );
        // When all routers on a segment have a known MTU in ospf_in, no gap is emitted.
        let mut known_in = BTreeMap::new();
        for d in ["r1", "r2", "r3", "r4", "r5"] {
            let mut input = rsim_routing::ospf::build::RouterInput::new(
                rsim_routing::ospf::config::RouterConfig::default(),
                rsim_routing::Platform::FrrTraditional,
            );
            input.mtus.insert("eth1".into(), 1500);
            input.mtus.insert("eth2".into(), 1500);
            known_in.insert(d.to_string(), input);
        }
        assert!(mtu_gaps(&ends, &ports, &known_in).is_empty());
    }

    #[test]
    fn a_layer_on_each_member_of_a_port_channel_takes_down_the_channel_and_its_far_end() {
        let e = estate(&[
            (("r1", "port-channel1"), &[("r2", "port-channel1")]),
            (("r2", "port-channel1"), &[("r1", "port-channel1")]),
        ]);
        let channels: BTreeMap<(String, String), String> = [
            ("r1", "Ethernet1/1"),
            ("r1", "Ethernet1/2"),
            ("r2", "Ethernet1/1"),
            ("r2", "Ethernet1/2"),
        ]
        .into_iter()
        .map(|(d, m)| ((d.to_string(), m.to_string()), "port-channel1".to_string()))
        .collect();
        let run_with = |names: &[&str], mins: &BTreeMap<(String, String), u32>| {
            let ls: Vec<Layer> = names.iter().map(|n| Layer::link_down(n).unwrap()).collect();
            let ls: Vec<(usize, &Layer)> = ls.iter().enumerate().collect();
            layer_downs(&e, &channels, mins, &ls, &std::cell::Cell::new(None)).unwrap()
        };
        let no_mins = BTreeMap::new();
        let both = run_with(&["r1:Ethernet1/1", "r1:Ethernet1/2"], &no_mins);
        assert_eq!(
            both.downs,
            set(&[
                ("r1", &["Ethernet1/1", "Ethernet1/2", "port-channel1"]),
                ("r2", &["port-channel1"]),
            ])
        );
        assert!(both.partial.is_empty(), "{:?}", both.partial);
        // With default min-links 1, losing 1 of 2 members keeps port-channel1 up.
        let one = run_with(&["r1:Ethernet1/2"], &no_mins);
        assert_eq!(one.downs, set(&[("r1", &["Ethernet1/2"])]));
        assert_eq!(
            one.partial,
            BTreeMap::from([
                (end("r1", "port-channel1"), 0),
                (end("r2", "port-channel1"), 0)
            ])
        );
        // With min-links 2, losing 1 of 2 members takes down port-channel1 and its far end.
        let min2 = BTreeMap::from([(end("r1", "port-channel1"), 2)]);
        let below = run_with(&["r1:Ethernet1/2"], &min2);
        assert_eq!(
            below.downs,
            set(&[
                ("r1", &["Ethernet1/2", "port-channel1"]),
                ("r2", &["port-channel1"]),
            ])
        );
    }

    #[test]
    fn a_layer_on_a_vpc_member_keeps_the_port_of_the_leaf_up() {
        let e = estate(&[
            (("leaf", "Po1"), &[("swA", "Po10"), ("swB", "Po10")]),
            (("swA", "Po10"), &[("leaf", "Po1")]),
            (("swB", "Po10"), &[("leaf", "Po1")]),
        ]);
        assert_eq!(down(&e, "swA:Po10"), set(&[("swA", &["Po10"])]));
        assert_eq!(
            down(&e, "leaf:Po1"),
            set(&[("leaf", &["Po1"]), ("swA", &["Po10"]), ("swB", &["Po10"])])
        );
    }

    #[test]
    fn a_layer_on_a_sub_interface_takes_down_the_sub_interface_of_the_far_end() {
        let e = estate(&[
            (("r1", "eth1"), &[("r2", "eth3")]),
            (("r2", "eth3"), &[("r1", "eth1")]),
        ]);
        assert_eq!(
            down(&e, "r1:eth1.10"),
            set(&[("r1", &["eth1.10"]), ("r2", &["eth3.10"])])
        );
        let far = layer_downs(
            &e,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[(0, &Layer::link_down("r1:eth1.10").unwrap())],
            &std::cell::Cell::new(None),
        )
        .unwrap()
        .derived;
        assert_eq!(far, set(&[("r2", &["eth3.10"])]));
        // A layer on the far sub-interface too makes it a named interface.
        let both = [
            Layer::link_down("r1:eth1.10").unwrap(),
            Layer::link_down("r2:eth3.10").unwrap(),
        ];
        let both: Vec<(usize, &Layer)> = both.iter().enumerate().collect();
        let Downs {
            downs,
            derived: far,
            ..
        } = layer_downs(
            &e,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &both,
            &std::cell::Cell::new(None),
        )
        .unwrap();
        assert_eq!(downs, set(&[("r1", &["eth1.10"]), ("r2", &["eth3.10"])]));
        assert!(far.values().all(BTreeSet::is_empty), "{far:?}");
        // A port with a link keeps its own far end.
        assert_eq!(
            down(&e, "r1:eth1"),
            set(&[("r1", &["eth1"]), ("r2", &["eth3"])])
        );
    }

    #[test]
    fn a_layer_on_a_vlan_of_a_trunk_keeps_the_far_port_up() {
        let mut e = estate(&[
            (("r1", "eth0"), &[("sw", "port/25")]),
            (("r1", "eth0.10"), &[("sw", "port/25")]),
            (("sw", "port/25"), &[("r1", "eth0")]),
            (("r1", "eth1"), &[("r2", "eth3")]),
            (("r1", "eth1.20"), &[("r2", "eth3")]),
            (("r2", "eth3"), &[("r1", "eth1")]),
        ]);
        e.vendors.insert("r1".into(), "vyos".into());
        e.vendors.insert("sw".into(), "unifi".into());
        assert_eq!(down(&e, "r1:eth0.10"), set(&[("r1", &["eth0.10"])]));
        assert_eq!(
            down(&e, "r1:eth1.20"),
            set(&[("r1", &["eth1.20"]), ("r2", &["eth3.20"])])
        );
        // A layer on the physical port takes down the far port on any vendor.
        assert_eq!(
            down(&e, "r1:eth0"),
            set(&[("r1", &["eth0"]), ("sw", &["port/25"])])
        );
        assert_eq!(
            down(&e, "sw:port/25"),
            set(&[("r1", &["eth0", "eth0.10"]), ("sw", &["port/25"])])
        );
    }

    #[test]
    fn layer_downs_propagates_across_non_routing_vendors() {
        let mut e = estate(&[
            (("sw1", "port/3"), &[("ap1", "port/1")]),
            (("ap1", "port/1"), &[("sw1", "port/3")]),
            (("nx1", "Ethernet1/1"), &[("pve/node/n1", "eth0")]),
            (("pve/node/n1", "eth0"), &[("nx1", "Ethernet1/1")]),
        ]);
        e.vendors.insert("sw1".into(), "unifi".into());
        e.vendors.insert("ap1".into(), "unifi".into());
        e.vendors.insert("nx1".into(), "nxos".into());
        e.vendors.insert("pve/node/n1".into(), "pve".into());
        assert_eq!(
            down(&e, "sw1:port/3"),
            set(&[("sw1", &["port/3"]), ("ap1", &["port/1"])])
        );
        assert_eq!(
            down(&e, "nx1:Ethernet1/1"),
            set(&[("nx1", &["Ethernet1/1"]), ("pve/node/n1", &["eth0"])])
        );
        assert_eq!(
            down(&e, "pve/node/n1:eth0"),
            set(&[("nx1", &["Ethernet1/1"]), ("pve/node/n1", &["eth0"])])
        );
    }

    #[test]
    fn the_neighbour_states_full_and_2way_of_each_vendor_are_up() {
        for s in [
            "FULL/  -",
            "FULL",
            "Full/-",
            "Full",
            "FULL/DR",
            "2WAY/DROTHER",
            "2-Way/DROther",
            "Twoway",
            "TWOWAY",
        ] {
            assert!(neighbour_up(Some(s)), "{s}");
        }
        for s in ["INIT/DROTHER", "EXSTART/BDR", "Loading", "Down/-"] {
            assert!(!neighbour_up(Some(s)), "{s}");
        }
        assert!(neighbour_up(None));
    }

    #[test]
    fn a_vyos_interface_with_a_speed_that_is_not_known_has_no_bandwidth_value() {
        let row = |interface: &str, mbps| crate::collected::SpeedRow {
            interface: interface.into(),
            mbps,
            duplex: None,
            span: SourceSpan::line("r1/link_speeds", 1),
        };
        let col = Collected {
            speeds: vec![
                row("eth0", Some(1000)),
                row("eth1", None),
                row("dum0", Some(0)),
            ],
            ..Collected::default()
        };
        assert_eq!(
            vyos_bandwidths(&col).into_iter().collect::<Vec<_>>(),
            vec![
                ("dum0".to_string(), None),
                ("eth0".to_string(), Some(1_000_000)),
                ("eth1".to_string(), None),
            ]
        );
    }

    #[test]
    fn a_speed_row_that_is_not_read_leaves_out_the_bandwidth_of_each_vyos_interface() {
        let mut col = Collected {
            speeds: vec![crate::collected::SpeedRow {
                interface: "eth0".into(),
                mbps: Some(1000),
                duplex: None,
                span: SourceSpan::line("r1/link_speeds", 1),
            }],
            ..Collected::default()
        };
        assert_eq!(vyos_bandwidths(&col).len(), 1);
        col.unread_rows.push(crate::collected::UnreadRow {
            table: "link_speeds",
            interface: None,
            span: SourceSpan::line("r1/link_speeds", 2),
        });
        assert!(vyos_bandwidths(&col).is_empty());
    }

    #[test]
    fn a_prefix_that_changes_only_in_an_early_round_is_a_changed_prefix_of_rounds_that_do_not_settle()
     {
        use crate::bgp_build::{Installed, Rounds};
        let early: Prefix = "203.0.113.0/24".parse().unwrap();
        let late: Prefix = "198.51.100.0/24".parse().unwrap();
        let key = ("r1".to_string(), "default".to_string());
        let state = |n: usize| {
            let mut routes = BTreeMap::new();
            if n > 0 {
                routes.insert(early, false);
            }
            routes.insert(late, n.is_multiple_of(2));
            Rounds::from([(
                key.clone(),
                Installed {
                    routes,
                    unknown: BTreeSet::new(),
                    next_hops: BTreeMap::new(),
                    metrics: BTreeMap::new(),
                },
            )])
        };
        let states: Vec<Rounds> = (0..20).map(state).collect();
        let mut changed = BTreeMap::new();
        for w in states.windows(2) {
            add_changed(&mut changed, &w[0], &w[1]);
        }
        assert_eq!(changed[&key], BTreeSet::from([early, late]));
        assert!(!oscillating_prefixes(&states[4..])[&key].contains(&early));
    }

    #[test]
    fn the_collected_default_is_the_default_external_lsa_of_the_own_router() {
        use rsim_routing::ospf::build::ExternalType;
        use rsim_routing::ospf::{Body, Database, Lsa, LsaType, Version};
        let ext = |adv: &str, prefix: &str, metric: u32| Lsa {
            lsa_type: LsaType::External,
            area: None,
            lsid: prefix.split('/').next().unwrap().parse().unwrap(),
            adv_router: adv.parse().unwrap(),
            seq: None,
            age: None,
            body: Body::External {
                prefix: prefix.parse().unwrap(),
                metric,
                metric_type: Some(1),
                forwarding: None,
                tag: None,
                p_bit: false,
            },
            span: SourceSpan::line("r1/ospf", 1),
        };
        let mut d = Database::new(Version::V2, "default", "1");
        d.router_id = Some("192.0.2.1".parse().unwrap());
        d.insert(ext("192.0.2.2", "0.0.0.0/0", 30));
        d.insert(ext("192.0.2.1", "198.51.100.0/24", 40));
        assert_eq!(collected_default(&d), None);
        d.insert(ext("192.0.2.1", "0.0.0.0/0", 50));
        assert_eq!(collected_default(&d), Some((50, ExternalType::E1)));
        let mut with_fa = ext("192.0.2.1", "0.0.0.0/0", 50);
        with_fa.seq = Some(2);
        if let Body::External { forwarding, .. } = &mut with_fa.body {
            *forwarding = Some("192.0.2.9".parse().unwrap());
        }
        d.insert(with_fa);
        assert_eq!(collected_default(&d), None);
    }

    #[test]
    fn rounds_that_do_not_settle_mark_each_prefix_of_the_component_with_a_changed_prefix() {
        use crate::bgp_build::{BgpBuild, DeviceInput, Installed, Rounds, VrfBgp};
        use crate::bgp_config::DeviceBgp;
        use rsim_functions::{Route, RouteKind, RouteNextHop, RouteProtocol};
        use rsim_routing::Platform;
        use rsim_routing::bgp::{Asn, BgpProcess};

        let moving: Prefix = "203.0.113.0/24".parse().unwrap();
        let still: Prefix = "198.51.100.0/24".parse().unwrap();
        let apart: Prefix = "192.0.2.0/24".parse().unwrap();
        let dv = |d: &str| (d.to_string(), "default".to_string());
        let (r1, r2, r3, r4) = (dv("r1"), dv("r2"), dv("r3"), dv("r4"));
        let inst = |ps: &[Prefix]| Installed {
            routes: ps.iter().map(|p| (*p, false)).collect(),
            unknown: BTreeSet::new(),
            next_hops: BTreeMap::new(),
            metrics: BTreeMap::new(),
        };
        let prev = Rounds::from([
            (r1.clone(), inst(&[moving])),
            (r2.clone(), inst(&[still])),
            (r3.clone(), inst(&[still])),
            (r4.clone(), inst(&[apart])),
        ]);
        let last = Rounds::from([
            (r1.clone(), inst(&[])),
            (r2.clone(), inst(&[still])),
            (r3.clone(), inst(&[still])),
            (r4.clone(), inst(&[apart])),
        ]);
        let mut changed = BTreeMap::new();
        add_changed(&mut changed, &prev, &last);
        assert_eq!(
            changed,
            BTreeMap::from([(r1.clone(), BTreeSet::from([moving]))])
        );

        // r1 and r2 have a session. r2 and r3 have an OSPF adjacency and no
        // session. r4 has neither.
        let mut bgp_devices = BTreeMap::new();
        let mut ospf_in = BTreeMap::new();
        for (name, asn) in [("r1", 65001), ("r2", 65002), ("r3", 65003), ("r4", 65004)] {
            bgp_devices.insert(
                name.to_string(),
                DeviceInput {
                    platform: Platform::Iosxe,
                    bgp: DeviceBgp {
                        processes: vec![BgpProcess::new(
                            name,
                            "default",
                            Some(Platform::Iosxe),
                            Asn(asn),
                            "192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap(),
                        )],
                        gaps: Vec::new(),
                    },
                    igp: BTreeMap::new(),
                    tables: Vec::new(),
                    collected: Vec::new(),
                    observation: Default::default(),
                    router_ids: BTreeMap::new(),
                    evpn_next_hop: None,
                    evpn_hosts: Vec::new(),
                },
            );
        }
        ospf_in.insert("r2".to_string(), ospf_router("192.0.2.2", "198.51.100.1"));
        ospf_in.insert("r3".to_string(), ospf_router("192.0.2.3", "198.51.100.2"));
        let mut adj = BTreeMap::from([
            (r1.clone(), BTreeSet::from([r2.clone()])),
            (r2.clone(), BTreeSet::from([r1.clone()])),
        ]);
        connect_igp(&mut adj, &bgp_devices, &ospf_in);
        let unsettled = unsettled_components(&changed, &[&prev, &last], &adj);
        let both = BTreeSet::from([moving, still]);
        assert_eq!(
            unsettled,
            BTreeMap::from([
                (r1.clone(), both.clone()),
                (r2.clone(), both.clone()),
                (r3.clone(), both.clone()),
            ])
        );
        let settled = settled_with_unknown(&prev, &unsettled);
        assert!(settled[&r3].routes.is_empty());
        assert!(settled[&r3].unknown.contains(&still));
        assert_eq!(settled[&r4].routes, BTreeMap::from([(apart, false)]));

        let hop = RouteNextHop {
            interface: rsim_core::InterfaceId::new("eth0"),
            gateway: None,
            next: rsim_core::FunctionId::new("r3/out"),
        };
        let bgp_kind = RouteKind::Learned(RouteProtocol::Bgp);
        let vrf_bgp = |p: Prefix| {
            let mut v = VrfBgp::default();
            v.candidates.push(rsim_routing::Candidate::new(
                p,
                20,
                Route::new(bgp_kind, vec![hop.clone()], Vec::new()),
            ));
            v
        };
        let mut build = BgpBuild {
            as_path_sources: Default::default(),
            input: Default::default(),
            igp: BTreeMap::new(),
            result: None,
            vrfs: BTreeMap::from([
                (
                    "r3".into(),
                    BTreeMap::from([("default".into(), vrf_bgp(still))]),
                ),
                (
                    "r4".into(),
                    BTreeMap::from([("default".into(), vrf_bgp(apart))]),
                ),
            ]),
            gaps: BTreeMap::new(),
            notes: BTreeMap::new(),
            installed: settled,
            refused: Vec::new(),
            changed: Vec::new(),
            reads: Vec::new(),
        };
        let why = "routing rounds: did not settle in 64 rounds";
        mark_oscillating(
            &mut build,
            &bgp_devices,
            &BTreeMap::new(),
            &ospf_in,
            &unsettled,
            why,
            rsim_routing::bgp::ConvergenceKind::Unknown,
        );
        let c_still = &build.vrfs["r3"]["default"].candidates[0];
        assert_eq!(c_still.route.unknown_reason(), Some(why));
        let c_apart = &build.vrfs["r4"]["default"].candidates[0];
        assert_eq!(c_apart.route.unknown_reason(), None);
    }

    #[test]
    fn outer_metrics_can_converge_on_the_last_allowed_round() {
        use crate::bgp_build::{Installed, Rounds};
        use rsim_routing::rounds::{self, MAX_ROUNDS};
        let key = ("border".to_owned(), "red".to_owned());
        let prefix = "2001:db8:40::/64".parse().unwrap();
        let start = Rounds::from([(
            key.clone(),
            Installed {
                routes: BTreeMap::from([(prefix, true)]),
                metrics: BTreeMap::from([(prefix, (MAX_ROUNDS - 1) as u32)]),
                ..Default::default()
            },
        )]);
        let step = |before: &Rounds| {
            let mut next = before.clone();
            let metric = next
                .get_mut(&key)
                .unwrap()
                .metrics
                .get_mut(&prefix)
                .unwrap();
            *metric = metric.saturating_sub(1);
            next
        };
        let history: Vec<_> = std::iter::successors(Some(start.clone()), |s| Some(step(s)))
            .take(MAX_ROUNDS + 1)
            .collect();
        assert_eq!(
            history.windows(2).position(|w| w[0] == w[1]),
            Some(MAX_ROUNDS - 1)
        );
        assert_eq!(
            rounds::run(start.clone(), MAX_ROUNDS, step),
            rounds::Rounds::Converged {
                state: history[MAX_ROUNDS].clone(),
                rounds: MAX_ROUNDS
            }
        );
        assert!(
            matches!(rounds::run(start,MAX_ROUNDS-1,step),rounds::Rounds::NotSettled{last,prev,..} if last==history[MAX_ROUNDS-1] && prev==history[MAX_ROUNDS-2])
        );
    }

    #[test]
    fn outer_cap_recomputes_remote_mac_evidence_without_changing_the_other_binding() {
        use rsim_routing::Platform;
        use rsim_routing::bgp::{
            self, Asn, BgpProcess, ConvergenceKind, Family, MacIp, Neighbor, RouteDistinguisher,
            RouteKey, Session, SessionEnd,
        };
        use std::net::IpAddr;
        struct Reachable;
        impl bgp::IgpView for Reachable {
            fn resolve(&self, _: &str, _: &str, _: IpAddr) -> bgp::Resolution {
                bgp::Resolution::Resolved { cost: 0 }
            }
            fn network_route(&self, _: &str, _: &str, _: rsim_core::Prefix) -> bgp::NetworkRoute {
                bgp::NetworkRoute::Absent
            }
        }
        let devices = BTreeMap::from([("leaf".to_owned(), bgp_device("leaf", 64500, false))]);
        let mut build =
            crate::bgp_build::build(&devices, &BTreeMap::new(), &BTreeMap::new(), None, None);
        let mut input = bgp::BgpInput::default();
        let ends = [
            ("leaf", "192.0.2.1", "192.0.2.2"),
            ("origin", "192.0.2.2", "192.0.2.1"),
        ]
        .map(|(name, local, far)| {
            let mut p = BgpProcess::new(
                name,
                "default",
                Some(Platform::Nxos),
                Asn(64500),
                local.parse::<std::net::Ipv4Addr>().unwrap(),
            );
            let mut n = Neighbor::new(far.parse().unwrap(), Asn(64500));
            n.local_address = Some(local.parse().unwrap());
            n.send_community_extended = true;
            n.activated.insert(Family::EvpnIpPrefix);
            p.neighbors.insert(n.address, n);
            input.processes.push(p);
            SessionEnd {
                device: name.into(),
                vrf: "default".into(),
                neighbor: far.parse().unwrap(),
            }
        });
        let [a, b] = ends;
        input.sessions.push(Session { a, b });
        let vtep: IpAddr = "192.0.2.2".parse().unwrap();
        for host in [11, 12] {
            input.processes[1].mac_ips.push(MacIp {
                key: RouteKey::evpn_mac_ip(
                    RouteDistinguisher("192.0.2.2:10".parse().unwrap()),
                    format!("198.51.100.{host}/32").parse().unwrap(),
                ),
                mac: [2, 0, 0, 0, 0, host],
                vni: 10010,
                next_hop: Some(vtep),
                route_targets: BTreeSet::from(["64500:10010".parse().unwrap()]),
                router_mac: None,
                spans: vec![rsim_core::SourceSpan::line("origin/hosts", host.into())],
            });
        }
        let key = input.processes[1].mac_ips[0].nlri();
        let result = bgp::compute(&input, &Reachable).unwrap();
        let macs = bgp::remote_macs(&result, &input.processes)
            .remove("leaf")
            .unwrap();
        assert_eq!(macs.len(), 2);
        assert!(macs.iter().all(|m| m.tunnel_end == Ok(vtep)));
        build
            .vrfs
            .entry("leaf".into())
            .or_default()
            .entry("default".into())
            .or_default()
            .macs = macs;
        build.input = input;
        build.result = Some(std::sync::Arc::new(Ok(result)));
        mark_oscillating(
            &mut build,
            &devices,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeMap::from([(
                ("leaf".into(), "default".into()),
                BTreeSet::from([key.prefix]),
            )]),
            "did not settle in 64 rounds",
            ConvergenceKind::Unknown,
        );
        let macs = &build.vrfs["leaf"]["default"].macs;
        assert_eq!(macs.len(), 2);
        let affected = macs.iter().find(|m| m.mac[5] == 11).unwrap();
        assert!(
            affected
                .tunnel_end
                .as_ref()
                .unwrap_err()
                .contains("64 rounds")
        );
        assert!(!affected.spans.is_empty());
        assert_eq!(
            macs.iter().find(|m| m.mac[5] == 12).unwrap().tunnel_end,
            Ok(vtep)
        );
        let result = build.result.as_deref().unwrap().as_ref().unwrap();
        assert!(result.affected.contains(&key));
        assert_eq!(result.worst, ConvergenceKind::Unknown);
        assert!(
            crate::control::convergence(&build)
                .iter()
                .any(|g| g.state == "unknown" && g.detail.contains("64 rounds"))
        );
    }

    #[test]
    fn outer_cap_preserves_a_vanished_contributors_aggregate_and_overlay_gap() {
        use rsim_routing::bgp::{Aggregate, ConvergenceKind, OverlayCandidate, RouteKey};
        let mut dev = bgp_device("r1", 64501, false);
        let source: Prefix = "203.0.113.0/25".parse().unwrap();
        let summary: Prefix = "203.0.113.0/24".parse().unwrap();
        let unrelated: Prefix = "198.51.100.0/24".parse().unwrap();
        let span = SourceSpan::line("r1/config", 12);
        for prefix in [summary, unrelated] {
            dev.bgp.processes[0].aggregates.push(Aggregate {
                key: RouteKey::unicast(prefix),
                summary_only: true,
                as_set: false,
                spans: vec![span.clone()],
            });
        }
        let devices = BTreeMap::from([("r1".to_string(), dev)]);
        for overlay in [false, true] {
            let mut build =
                crate::bgp_build::build(&devices, &BTreeMap::new(), &BTreeMap::new(), None, None);
            let key = ("r1".to_string(), "default".to_string());
            if overlay {
                build
                    .vrfs
                    .entry(key.0.clone())
                    .or_default()
                    .entry(key.1.clone())
                    .or_default()
                    .overlay
                    .push(OverlayCandidate {
                        prefix: summary,
                        distance: 200,
                        tunnel_ends: vec!["192.0.2.2".parse().unwrap()],
                        spans: vec![span.clone()],
                    });
            }
            mark_oscillating(
                &mut build,
                &devices,
                &BTreeMap::new(),
                &BTreeMap::new(),
                &BTreeMap::from([(key.clone(), BTreeSet::from([source]))]),
                "routing rounds: did not settle in 64 rounds",
                ConvergenceKind::Unknown,
            );
            let result = build.result.as_deref().unwrap().as_ref().unwrap();
            let vrf = &build.vrfs["r1"]["default"];
            assert!(!result.affected.contains(&RouteKey::unicast(unrelated)));
            assert!(vrf.overlay.is_empty());
            for prefix in [source, summary] {
                assert!(
                    result.affected.contains(&RouteKey::unicast(prefix)),
                    "{prefix} {:?}",
                    result.affected
                );
                assert!(build.installed[&key].unknown.contains(&prefix));
                let c = vrf.candidates.iter().find(|c| c.prefix == prefix).unwrap();
                assert!(c.route.unknown_reason().unwrap().contains("64 rounds"));
                if prefix == summary {
                    assert!(c.route.spans.contains(&span));
                }
            }
        }
    }

    #[test]
    fn outer_cap_keeps_a_disappearing_prefix_unresolved() {
        use rsim_routing::bgp::{ConvergenceKind, RouteKey};
        let devices = BTreeMap::from([("r1".to_string(), bgp_device("r1", 64501, false))]);
        let mut build =
            crate::bgp_build::build(&devices, &BTreeMap::new(), &BTreeMap::new(), None, None);
        let prefix = "203.0.113.0/24".parse().unwrap();
        let key = ("r1".to_string(), "default".to_string());
        let affected = BTreeMap::from([(key.clone(), BTreeSet::from([prefix]))]);
        mark_oscillating(
            &mut build,
            &devices,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &affected,
            "routing rounds: did not settle in 64 rounds",
            ConvergenceKind::Unknown,
        );
        let result = build.result.as_deref().unwrap().as_ref().unwrap();
        assert!(build.installed[&key].unknown.contains(&prefix));
        assert_eq!(result.worst, ConvergenceKind::Unknown);
        assert!(result.affected.contains(&RouteKey::unicast(prefix)));
        let reports = crate::control::convergence(&build);
        assert!(
            reports
                .iter()
                .any(|r| r.scope == "bgp group of 203.0.113.0/24"
                    && r.state == "unknown"
                    && r.detail.contains("BGP resource limit"))
        );
    }

    #[test]
    fn metric_only_round_changes_clear_stale_resolution() {
        use crate::bgp_build::{Installed, Rounds};
        let key = ("x1".to_string(), "default".to_string());
        let p = "203.0.113.64/26".parse().unwrap();
        let other = "203.0.113.128/26".parse().unwrap();
        let state = |metric| {
            Rounds::from([(
                key.clone(),
                Installed {
                    routes: BTreeMap::from([(p, false), (other, false)]),
                    next_hops: BTreeMap::from([(
                        p,
                        BTreeSet::from(["192.0.2.1".parse().unwrap()]),
                    )]),
                    metrics: BTreeMap::from([(p, metric)]),
                    ..Default::default()
                },
            )])
        };
        let changed = oscillating_prefixes(&[state(7), state(42)]);
        assert_eq!(changed.get(&key), Some(&BTreeSet::from([p])));
        let held = settled_with_unknown(&state(7), &changed);
        assert!(held[&key].unknown.contains(&p));
        assert!(!held[&key].metrics.contains_key(&p));
        assert!(!held[&key].next_hops.contains_key(&p));
    }

    #[test]
    fn cycle_diff_marks_only_oscillating_prefixes_and_attaches_ospf_metric_gaps() {
        use crate::bgp_build::{BgpBuild, DeviceInput, IgpTable, Installed, Rounds, VrfBgp};
        use crate::bgp_config::DeviceBgp;
        use rsim_core::Prefix;
        use rsim_functions::{Route, RouteKind, RouteNextHop, RouteProtocol};
        use rsim_routing::Platform;
        use rsim_routing::bgp::{Asn, BgpProcess, RouteKey};
        use rsim_routing::ospf::Version;
        use rsim_routing::ospf::build::RouterInput;
        use rsim_routing::ospf::config::{Process as OspfProcess, RouterConfig};

        let p_osc: Prefix = "10.1.0.0/24".parse().unwrap();
        let p_stable: Prefix = "10.2.0.0/24".parse().unwrap();
        let mut s0 = Rounds::new();
        s0.insert(
            ("r1".into(), "default".into()),
            Installed {
                routes: BTreeMap::from([(p_osc, false), (p_stable, false)]),
                unknown: BTreeSet::new(),
                next_hops: BTreeMap::new(),
                metrics: BTreeMap::new(),
            },
        );
        let mut s1 = Rounds::new();
        s1.insert(
            ("r1".into(), "default".into()),
            Installed {
                routes: BTreeMap::from([(p_stable, false)]),
                unknown: BTreeSet::new(),
                next_hops: BTreeMap::new(),
                metrics: BTreeMap::new(),
            },
        );
        let osc = oscillating_prefixes(&[s0.clone(), s1]);
        assert_eq!(
            osc,
            BTreeMap::from([(("r1".into(), "default".into()), BTreeSet::from([p_osc]))])
        );
        let settled = settled_with_unknown(&s0, &osc);
        let r1 = &settled[&("r1".into(), "default".into())];
        assert_eq!(r1.routes, BTreeMap::from([(p_stable, false)]));
        assert_eq!(r1.unknown, BTreeSet::from([p_osc]));

        let bgp_proc = BgpProcess::new(
            "r1",
            "default",
            Some(Platform::Iosxe),
            Asn(65001),
            "10.0.0.1".parse::<std::net::Ipv4Addr>().unwrap(),
        );
        let mut bgp_devices = BTreeMap::new();
        bgp_devices.insert(
            "r1".to_string(),
            DeviceInput {
                platform: Platform::Iosxe,
                bgp: DeviceBgp {
                    processes: vec![bgp_proc],
                    gaps: Vec::new(),
                },
                igp: BTreeMap::new(),
                tables: Vec::new(),
                collected: Vec::new(),
                observation: Default::default(),
                router_ids: BTreeMap::new(),
                evpn_next_hop: None,
                evpn_hosts: Vec::new(),
            },
        );
        let ospf_proc = OspfProcess {
            version: Version::V2,
            vrf: "default".into(),
            process: "1".into(),
            router_id: None,
            reference_bandwidth_mbps: None,
            max_paths: None,
            areas: BTreeMap::new(),
            interfaces: Vec::new(),
            redistribute: Vec::new(),
            default_originate: None,
            passive_default: false,
            unhandled: Vec::new(),
            span: SourceSpan::line("r1/config", 1),
        };
        let mut ospf_in = BTreeMap::new();
        ospf_in.insert(
            "r1".to_string(),
            RouterInput::new(
                RouterConfig {
                    processes: vec![ospf_proc],
                },
                Platform::Iosxe,
            ),
        );
        let bgp_kind = RouteKind::Learned(RouteProtocol::Bgp);
        let hop = RouteNextHop {
            interface: rsim_core::InterfaceId::new("eth0"),
            gateway: None,
            next: rsim_core::FunctionId::new("r1/out"),
        };
        let mut vrf_bgp = VrfBgp::default();
        vrf_bgp.candidates.push(rsim_routing::Candidate::new(
            p_osc,
            20,
            Route::new(bgp_kind, vec![hop.clone()], Vec::new()),
        ));
        vrf_bgp.candidates.push(rsim_routing::Candidate::new(
            p_stable,
            20,
            Route::new(bgp_kind, vec![hop], Vec::new()),
        ));
        let mut build = BgpBuild {
            as_path_sources: Default::default(),
            input: Default::default(),
            igp: BTreeMap::from([(("r1".into(), "default".into()), IgpTable::default())]),
            result: Some(std::sync::Arc::new(Ok(rsim_routing::bgp::BgpResult {
                routes: Default::default(),
                groups: vec![
                    rsim_routing::bgp::GroupResult {
                        keys: BTreeSet::from([RouteKey::unicast(p_osc)]),
                        convergence: rsim_routing::bgp::Convergence::Converged { note: None },
                        rounds: 1,
                        fixed_point: true,
                        parts: Vec::new(),
                        used_observed: false,
                    },
                    rsim_routing::bgp::GroupResult {
                        keys: BTreeSet::from([RouteKey::unicast(p_stable)]),
                        convergence: rsim_routing::bgp::Convergence::Converged { note: None },
                        rounds: 1,
                        fixed_point: true,
                        parts: Vec::new(),
                        used_observed: false,
                    },
                ],
                worst: rsim_routing::bgp::ConvergenceKind::Converged,
                affected: BTreeSet::new(),
                events: Vec::new(),
            }))),
            vrfs: BTreeMap::from([("r1".into(), BTreeMap::from([("default".into(), vrf_bgp)]))]),
            gaps: BTreeMap::new(),
            notes: BTreeMap::new(),
            installed: s0,
            refused: Vec::new(),
            changed: Vec::new(),
            reads: Vec::new(),
        };
        let why = "routing rounds: a cycle of 2 rounds from round 1";
        mark_oscillating(
            &mut build,
            &bgp_devices,
            &BTreeMap::new(),
            &ospf_in,
            &osc,
            why,
            rsim_routing::bgp::ConvergenceKind::NoConvergence,
        );
        assert!(
            build
                .gaps
                .get("r1")
                .is_some_and(|g| g.iter().any(|s| s.contains(why)))
        );
        let cands = &build.vrfs["r1"]["default"].candidates;
        let c_osc = cands.iter().find(|c| c.prefix == p_osc).unwrap();
        let c_stable = cands.iter().find(|c| c.prefix == p_stable).unwrap();
        assert_eq!(c_osc.route.unknown_reason(), Some(why));
        assert!(c_osc.route.next_hops().is_empty());
        assert_eq!(c_stable.route.unknown_reason(), None);
        assert_eq!(c_stable.route.next_hops().len(), 1);
    }

    /// An OSPFv2 database of the VRF `vrf` and the process `process` with
    /// the router LSA of 192.0.2.1 in area 0.0.0.0.
    fn ospf_database(vrf: &str, process: &str) -> rsim_routing::ospf::Database {
        use rsim_routing::ospf::{Body, Database, LinkKind, Lsa, LsaType, RouterLink, Version};
        let rid: std::net::Ipv4Addr = "192.0.2.1".parse().unwrap();
        let mut db = Database::new(Version::V2, vrf, process);
        db.router_id = Some(rid);
        db.insert(Lsa {
            lsa_type: LsaType::Router,
            area: Some("0.0.0.0".parse().unwrap()),
            lsid: rid,
            adv_router: rid,
            seq: Some(0x8000_0001),
            age: Some(10),
            body: Body::Router {
                links: vec![RouterLink {
                    kind: LinkKind::Stub,
                    id: "203.0.113.0".parse().unwrap(),
                    data: Some("255.255.255.0".parse().unwrap()),
                    metric: 10,
                    interface_id: None,
                    neighbor_interface_id: None,
                }],
            },
            span: SourceSpan::line("r1/ospf", 1),
        });
        db
    }

    #[test]
    fn the_database_guard_compares_a_database_that_only_one_side_holds() {
        use rsim_guard::ospf::Category;
        let collected = crate::ospf::DeviceOspf::built(vec![
            ospf_database("default", "1"),
            ospf_database("RED", "2"),
        ]);
        let built = [ospf_database("default", "1")];
        let rows = ospf_guard(&built, &collected);
        let got: Vec<(String, Category)> =
            rows.iter().map(|r| (r.vrf.clone(), r.category)).collect();
        assert_eq!(
            got,
            [
                ("default".to_string(), Category::Match),
                ("RED".to_string(), Category::OnlyCollected),
            ]
        );

        let built = [ospf_database("default", "1"), ospf_database("BLUE", "3")];
        let collected = crate::ospf::DeviceOspf::built(vec![ospf_database("default", "1")]);
        let rows = ospf_guard(&built, &collected);
        let got: Vec<(String, Category)> =
            rows.iter().map(|r| (r.vrf.clone(), r.category)).collect();
        assert_eq!(
            got,
            [
                ("default".to_string(), Category::Match),
                ("BLUE".to_string(), Category::OnlyBuilt),
            ]
        );
    }

    #[test]
    fn a_collected_database_of_another_process_is_not_compared_with_2_built_databases_of_its_vrf() {
        use rsim_guard::ospf::Category;
        let collected = crate::ospf::DeviceOspf::built(vec![ospf_database("default", "7")]);
        let built = [ospf_database("default", "1"), ospf_database("default", "2")];
        let rows = ospf_guard(&built, &collected);
        let got: Vec<Category> = rows.iter().map(|r| r.category).collect();
        assert_eq!(
            got,
            [
                Category::OnlyBuilt,
                Category::OnlyBuilt,
                Category::OnlyCollected
            ]
        );
    }

    /// The BGP input of a device with one process in the VRF `default` and
    /// the `redistribute connected` statement with `redistribute`.
    fn bgp_device(name: &str, asn: u32, redistribute: bool) -> crate::bgp_build::DeviceInput {
        use rsim_routing::Platform;
        use rsim_routing::bgp::{Asn, BgpProcess, Family, RedistSource, Redistribution};
        let mut p = BgpProcess::new(
            name,
            "default",
            Some(Platform::Iosxe),
            Asn(asn),
            "192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap(),
        );
        if redistribute {
            p.redistributions.push(Redistribution {
                family: Family::Ipv4Unicast,
                source: RedistSource::Connected,
                ospf_match: None,
                policy: None,
                metric: None,
                spans: Vec::new(),
            });
        }
        crate::bgp_build::DeviceInput {
            platform: Platform::Iosxe,
            bgp: crate::bgp_config::DeviceBgp {
                processes: vec![p],
                gaps: Vec::new(),
            },
            igp: BTreeMap::new(),
            tables: Vec::new(),
            collected: Vec::new(),
            observation: Default::default(),
            router_ids: BTreeMap::new(),
            evpn_next_hop: None,
            evpn_hosts: Vec::new(),
        }
    }

    /// The OSPF input of a device with process 1 in the VRF `default`, the
    /// router ID `rid` and an up point-to-point interface `eth1` in area 0
    /// with the address `addr`/30.
    fn ospf_router(rid: &str, addr: &str) -> rsim_routing::ospf::build::RouterInput {
        use rsim_routing::Platform;
        use rsim_routing::ospf::Version;
        use rsim_routing::ospf::build::RouterInput;
        use rsim_routing::ospf::config::{
            NetworkType, OspfInterface, Process as OspfProcess, RouterConfig,
        };
        let span = SourceSpan::line("config", 1);
        let interface = OspfInterface {
            name: "eth1".into(),
            area: "0.0.0.0".parse().unwrap(),
            address: Some((addr.parse().unwrap(), 30)),
            unnumbered: false,
            secondaries: Vec::new(),
            cost: Some(10),
            bandwidth_kbps: None,
            network: NetworkType::PointToPoint,
            loopback: false,
            passive: false,
            priority: 1,
            mtu: None,
            mtu_ignore: false,
            mtu_cap: None,
            up: true,
            span: span.clone(),
        };
        let process = OspfProcess {
            version: Version::V2,
            vrf: "default".into(),
            process: "1".into(),
            router_id: Some(rid.parse().unwrap()),
            reference_bandwidth_mbps: None,
            max_paths: None,
            areas: BTreeMap::new(),
            interfaces: vec![interface],
            redistribute: Vec::new(),
            default_originate: None,
            passive_default: false,
            unhandled: Vec::new(),
            span,
        };
        RouterInput::new(
            RouterConfig {
                processes: vec![process],
            },
            Platform::Iosxe,
        )
    }

    #[test]
    fn rounds_that_do_not_settle_leave_out_a_site_whose_ospf_has_no_adjacency_to_the_component() {
        use crate::bgp_build::{Installed, Rounds};
        let moving: Prefix = "203.0.113.0/24".parse().unwrap();
        let dv = |d: &str| (d.to_string(), "default".to_string());
        let inst = |ps: &[Prefix]| Installed {
            routes: ps.iter().map(|p| (*p, false)).collect(),
            unknown: BTreeSet::new(),
            next_hops: BTreeMap::new(),
            metrics: BTreeMap::new(),
        };
        let prev = Rounds::from([(dv("r1"), inst(&[moving]))]);
        let last = Rounds::from([(dv("r1"), inst(&[]))]);
        let mut changed = BTreeMap::new();
        add_changed(&mut changed, &prev, &last);
        // r1 and r2 have a session. The OSPF of r2 and r3 is adjacent on
        // 198.51.100.0/30. r5 has OSPF in the VRF `default` on another
        // network, and r6 has only `redistribute connected`.
        let bgp_devices = BTreeMap::from([
            ("r1".to_string(), bgp_device("r1", 64501, false)),
            ("r2".to_string(), bgp_device("r2", 64502, false)),
            ("r3".to_string(), bgp_device("r3", 64503, false)),
            ("r5".to_string(), bgp_device("r5", 64505, false)),
            ("r6".to_string(), bgp_device("r6", 64506, true)),
        ]);
        let ospf_in = BTreeMap::from([
            ("r2".to_string(), ospf_router("192.0.2.2", "198.51.100.1")),
            ("r3".to_string(), ospf_router("192.0.2.3", "198.51.100.2")),
            ("r5".to_string(), ospf_router("192.0.2.5", "198.51.100.9")),
        ]);
        let mut adj = BTreeMap::from([
            (dv("r1"), BTreeSet::from([dv("r2")])),
            (dv("r2"), BTreeSet::from([dv("r1")])),
        ]);
        connect_igp(&mut adj, &bgp_devices, &ospf_in);
        let unsettled = unsettled_components(&changed, &[&prev, &last], &adj);
        let members: Vec<&str> = unsettled.keys().map(|(d, _)| d.as_str()).collect();
        assert_eq!(members, ["r1", "r2", "r3"]);
    }

    #[test]
    fn a_cycle_marks_the_prefixes_of_a_process_that_ospf_joins_with_no_session() {
        use crate::bgp_build::{BgpBuild, VrfBgp};
        use rsim_functions::{Route, RouteKind, RouteNextHop, RouteProtocol};
        let p: Prefix = "203.0.113.0/24".parse().unwrap();
        let dv = |d: &str| (d.to_string(), "default".to_string());
        // r1 and r3 have no session, and their OSPF is adjacent. r5 has
        // OSPF on another network.
        let bgp_devices = BTreeMap::from([
            ("r1".to_string(), bgp_device("r1", 64501, true)),
            ("r3".to_string(), bgp_device("r3", 64503, false)),
            ("r5".to_string(), bgp_device("r5", 64505, false)),
        ]);
        let ospf_in = BTreeMap::from([
            ("r1".to_string(), ospf_router("192.0.2.1", "198.51.100.1")),
            ("r3".to_string(), ospf_router("192.0.2.3", "198.51.100.2")),
            ("r5".to_string(), ospf_router("192.0.2.5", "198.51.100.9")),
        ]);
        let hop = RouteNextHop {
            interface: rsim_core::InterfaceId::new("eth1"),
            gateway: None,
            next: rsim_core::FunctionId::new("out"),
        };
        let bgp_kind = RouteKind::Learned(RouteProtocol::Bgp);
        let vrf_bgp = || {
            let mut v = VrfBgp::default();
            v.candidates.push(rsim_routing::Candidate::new(
                p,
                20,
                Route::new(bgp_kind, vec![hop.clone()], Vec::new()),
            ));
            v
        };
        let mut build = BgpBuild {
            as_path_sources: Default::default(),
            input: Default::default(),
            igp: BTreeMap::new(),
            result: None,
            vrfs: BTreeMap::from([
                ("r3".into(), BTreeMap::from([("default".into(), vrf_bgp())])),
                ("r5".into(), BTreeMap::from([("default".into(), vrf_bgp())])),
            ]),
            gaps: BTreeMap::new(),
            notes: BTreeMap::new(),
            installed: Default::default(),
            refused: Vec::new(),
            changed: Vec::new(),
            reads: Vec::new(),
        };
        let oscillating = BTreeMap::from([(dv("r1"), BTreeSet::from([p]))]);
        let why = "routing rounds: a cycle of 2 rounds from round 1";
        mark_oscillating(
            &mut build,
            &bgp_devices,
            &BTreeMap::new(),
            &ospf_in,
            &oscillating,
            why,
            rsim_routing::bgp::ConvergenceKind::NoConvergence,
        );
        let at = |d: &str| {
            build.vrfs[d]["default"].candidates[0]
                .route
                .unknown_reason()
        };
        assert_eq!(at("r3"), Some(why));
        assert_eq!(at("r5"), None);
        assert!(build.gaps.contains_key("r1"));
        assert!(build.gaps.contains_key("r3"));
        assert!(!build.gaps.contains_key("r5"));
    }
}

#[cfg(test)]
mod direct_link_tests {
    use super::*;
    use crate::links::{External, Joined, Peer};

    fn routed(port: &str, addr: &str) -> Summary {
        let mut s = Summary::default();
        let vlans = BTreeMap::from([(None, vec![(addr.parse().unwrap(), 30)])]);
        s.l3.insert(port.to_string(), vlans);
        s
    }

    /// r1 eth0 and r2 eth0 with one link whose provenance is `span`.
    fn pair(span: &str) -> (BTreeMap<String, Summary>, Joined) {
        let summaries = BTreeMap::from([
            ("r1".to_string(), routed("eth0", "192.0.2.1")),
            ("r2".to_string(), routed("eth0", "192.0.2.2")),
        ]);
        let mut joined = Joined::default();
        for (near, far) in [("r1", "r2"), ("r2", "r1")] {
            let mut ext = External::default();
            ext.peers.insert(
                "eth0".to_string(),
                vec![Peer {
                    target: rsim_core::FunctionId::new(format!("{far}/handoff/eth0")),
                    far: (far.to_string(), "eth0".to_string()),
                    provenance: vec![SourceSpan::line(format!("{near}/{span}"), 1)],
                    remote: None,
                }],
            );
            joined.devices.insert(near.to_string(), ext);
        }
        (summaries, joined)
    }

    fn routers() -> BTreeSet<String> {
        ["r1", "r2"].iter().map(|r| r.to_string()).collect()
    }

    #[test]
    fn a_link_of_an_lldp_record_or_a_link_add_layer_is_direct_and_an_inferred_link_is_not() {
        let none = BTreeSet::new();
        let (s, j) = pair("lldp@b1");
        assert_eq!(
            direct_links("r1", &s, &j, &routers(), &none),
            BTreeMap::from([("eth0".to_string(), "r2".to_string())])
        );
        let (s, j) = pair("neighbours@b3");
        assert!(direct_links("r1", &s, &j, &routers(), &none).is_empty());
        let added = BTreeSet::from([("r1".to_string(), "eth0".to_string())]);
        assert_eq!(
            direct_links("r1", &s, &j, &routers(), &added),
            BTreeMap::from([("eth0".to_string(), "r2".to_string())])
        );
        // A far device that is not an OSPF router gives no entry.
        let (s, j) = pair("lldp@b1");
        let only_r1 = BTreeSet::from(["r1".to_string()]);
        assert!(direct_links("r1", &s, &j, &only_r1, &none).is_empty());
    }

    #[test]
    fn a_far_port_with_no_address_is_a_far_port_and_not_direct() {
        let none = BTreeSet::new();
        let (mut s, j) = pair("lldp@b1");
        s.insert("r2".to_string(), Summary::default());
        assert!(direct_links("r1", &s, &j, &routers(), &none).is_empty());
        assert_eq!(
            far_ports("r1", &s, &j, &routers(), &none),
            BTreeMap::from([("eth0".to_string(), ("r2".to_string(), "eth0".to_string()))])
        );
    }
}

#[cfg(test)]
mod collected_route_tests {
    use super::*;
    use crate::collected::{RouteRow, UnreadRoute, row_span};
    use rsim_routing::ospf::Version;

    fn row(vrf: &str, prefix: &str, protocol: &str, hop: Option<&str>, i: u64) -> RouteRow {
        RouteRow {
            vrf: vrf.into(),
            prefix: prefix.into(),
            protocol: protocol.into(),
            selected: true,
            next_hop: hop.map(Into::into),
            interface: None,
            kind: None,
            active: None,
            span: row_span("r1", "routes", "b1", i),
            distance: None,
            metric: None,
        }
    }

    /// The rows `routes` with an unread row of the VRF `vrf`.
    fn with_unread(routes: Vec<RouteRow>, vrf: Option<&str>) -> Collected {
        Collected {
            routes,
            unread_routes: vec![UnreadRoute {
                vrf: vrf.map(Into::into),
                span: row_span("r1", "routes", "b1", 9),
            }],
            ..Collected::default()
        }
    }

    #[test]
    fn a_default_without_an_interface_requires_a_matching_resolved_path() {
        use rsim_core::{FunctionId, InterfaceId};
        use rsim_functions::{Fib, Route, RouteKind, RouteNextHop};
        let ip = "198.51.100.2".parse().unwrap();
        let hop = RouteNextHop {
            interface: InterfaceId::new("Ethernet1/2"),
            gateway: Some(ip),
            next: FunctionId::new("leaf/out/Ethernet1/2"),
        };
        let observed = |gateway: &str, table: &Fib| {
            observed_gateway(
                &Collected {
                    routes: vec![row("default", "0.0.0.0/0", "static", Some(gateway), 0)],
                    ..Default::default()
                },
                "default",
                "0.0.0.0/0".parse().unwrap(),
                table,
                &hop,
                ip,
                true,
            )
        };
        let mut table = Fib::new();
        assert!(!observed("198.51.100.2", &table));
        table.insert(
            "0.0.0.0/0".parse().unwrap(),
            Route::new(RouteKind::Static, vec![hop.clone()], vec![]),
        );
        assert!(!observed("192.0.2.1", &table));
        for (port, matches) in [("Ethernet1/3", false), ("Ethernet1/2", true)] {
            let path = RouteNextHop {
                interface: InterfaceId::new(port),
                ..hop.clone()
            };
            table.insert(
                "198.51.100.0/30".parse().unwrap(),
                Route::new(
                    RouteKind::Connected,
                    vec![RouteNextHop {
                        gateway: None,
                        ..path.clone()
                    }],
                    vec![],
                ),
            );
            table.insert(
                "192.0.2.1/32".parse().unwrap(),
                Route::new(RouteKind::Static, vec![path], vec![]),
            );
            assert_eq!(observed("198.51.100.2", &table), matches);
            assert_eq!(observed("192.0.2.1", &table), matches);
        }
    }

    #[test]
    fn only_a_selected_default_on_the_same_interface_can_identify_the_gateway() {
        let ip = "198.51.100.2".parse().unwrap();
        let prefix = "0.0.0.0/0".parse().unwrap();
        let hop = rsim_functions::RouteNextHop {
            interface: rsim_core::InterfaceId::new("Ethernet1/2"),
            gateway: Some(ip),
            next: rsim_core::FunctionId::new("r1/out/Ethernet1/2"),
        };
        let observed = |record| {
            observed_gateway(
                &Collected {
                    routes: vec![record],
                    ..Default::default()
                },
                "default",
                prefix,
                &rsim_functions::Fib::new(),
                &hop,
                ip,
                true,
            )
        };
        let mut record = row("default", "0.0.0.0/0", "static", Some("198.51.100.2"), 0);
        record.interface = Some("Eth1/2".into());
        assert!(observed(record.clone()));
        for wrong in [
            RouteRow {
                vrf: "BLUE".into(),
                ..record.clone()
            },
            RouteRow {
                prefix: "::/0".into(),
                ..record.clone()
            },
            RouteRow {
                prefix: "198.18.0.0/15".into(),
                ..record.clone()
            },
            RouteRow {
                next_hop: Some("198.51.100.3".into()),
                ..record.clone()
            },
            RouteRow {
                next_hop: Some("198.51.100.2%BLUE".into()),
                ..record.clone()
            },
            RouteRow {
                next_hop: None,
                ..record.clone()
            },
            RouteRow {
                interface: Some("Eth1/3".into()),
                ..record.clone()
            },
            RouteRow {
                selected: false,
                ..record.clone()
            },
            RouteRow {
                active: Some(false),
                ..record.clone()
            },
            RouteRow {
                kind: Some("blackhole".into()),
                ..record
            },
        ] {
            assert!(!observed(wrong.clone()), "{wrong:?}");
        }
    }

    #[test]
    fn the_default_route_of_a_vrf_with_an_unread_route_row_is_not_known() {
        let routes = vec![
            row("default", "0.0.0.0/0", "static", Some("192.0.2.1"), 0),
            row("RED", "192.0.2.0/24", "static", Some("192.0.2.1"), 1),
        ];
        let key = |v: &str, version| (v.to_string(), version);
        let keys = [
            key("default", Version::V2),
            key("RED", Version::V2),
            key("RED", Version::V3),
            key("BLUE", Version::V2),
        ];
        let col = with_unread(routes.clone(), Some("RED"));
        assert_eq!(
            unknown_defaults(&col, keys.clone()),
            BTreeSet::from([key("RED", Version::V2), key("RED", Version::V3)])
        );
        // A read default route stays known with a row with no VRF.
        let col = with_unread(routes, None);
        assert_eq!(
            unknown_defaults(&col, keys),
            BTreeSet::from([
                key("RED", Version::V2),
                key("RED", Version::V3),
                key("BLUE", Version::V2)
            ])
        );
    }

    #[test]
    fn the_next_hops_of_a_vrf_with_an_unread_route_row_have_no_vrf() {
        let col = with_unread(
            vec![
                row("default", "198.51.100.0/24", "static", Some("192.0.2.1"), 0),
                row("RED", "198.51.100.0/24", "static", Some("192.0.2.2"), 1),
                row(
                    "BLUE",
                    "198.51.100.0/24",
                    "static",
                    Some("192.0.2.3%default"),
                    2,
                ),
            ],
            Some("RED"),
        );
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let vrfs = |v: &str| BTreeSet::from([v.to_string()]);
        assert_eq!(
            hop_vrfs(&col),
            BTreeMap::from([
                (ip("192.0.2.1"), vrfs("default")),
                (ip("192.0.2.3"), vrfs("default"))
            ])
        );
        assert!(hop_vrfs(&with_unread(col.routes.clone(), None)).is_empty());
    }

    #[test]
    fn the_bgp_rows_of_a_vrf_with_an_unread_route_row_are_left_out() {
        let col = with_unread(
            vec![
                row("default", "192.0.2.10/32", "bgp", Some("192.0.2.1"), 0),
                row("RED", "192.0.2.11/32", "bgp", Some("192.0.2.1"), 1),
                row("default", "192.0.2.12/32", "static", Some("192.0.2.1"), 2),
            ],
            Some("RED"),
        );
        let bgp = |p: &collected::RouteProtocol| *p == collected::RouteProtocol::Bgp;
        let prefixes: Vec<String> = selected_bgp_rows(&col, bgp)
            .iter()
            .map(|r| r.prefix.text())
            .collect();
        assert_eq!(prefixes, ["192.0.2.10/32"]);
        assert!(selected_bgp_rows(&with_unread(col.routes.clone(), None), bgp).is_empty());
    }
}
