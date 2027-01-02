//! Lowering of an NX-OS running config and its collected state into the
//! function instances of a switch.

use crate::source::SourceFile;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{
    AddrCond, FieldValue, FunctionId, InterfaceId, Match, MatchFields, NeighbourTarget,
    NetFunction, ObjectId, PortCond, Prefix, Rewrite, RulePredicate, SourceSpan, ValueCond, VrfId,
};
use rsim_engine::EdgeInterface;
use rsim_functions::forwarding::{IpIngress, IpProcessing};
use rsim_functions::{
    AclMatch, DestinationNat, DeviceDelivery, Egress, EgressMode, Fib, Ingress, Link, LocalInput,
    Meta, NatAction, NatOrder, NatOrderAcl, NatScope, Neighbour, NextHopResolution,
    PolicerNotEvaluated, PortTranslation, QosNotEvaluated, Route, RouteKind, RouteLookup,
    RouteNextHop, Rule as FRule, RuleAction, SessionCommit, SessionLookup, SourceNat, StateActions,
    Tag, VendorProfile, VrfSelection,
};

use super::config::{
    AclAction, AddrSpec, Config, Interface, Lines, NatKind, NatRole, NatTarget, PortSpec,
};
use super::names::Names;
use crate::collected::{Collected, ROUTES_NOT_READ, RouteProtocol, Typed};
use crate::links::{External, Summary};
use crate::resolve::{Origin, Path, Resolver, Target, through_default};
use crate::route_tables::{TABLE_NOT_COLLECTED, route_kind, unread_fib};
use crate::vyos::Lowered;
use rsim_routing::{Candidate, Platform, install};

use crate::ospf::routes::OspfRoutes;

/// The VRF of an interface with no `vrf member`.
pub(super) const DEFAULT_VRF: &str = "default";

/// The inside and the outside interfaces of each VRF of the config, for the
/// NAT rules with a VRF.
pub(crate) type NatVrfs = BTreeMap<String, (BTreeSet<InterfaceId>, BTreeSet<InterfaceId>)>;

/// The VXLAN facts that the FIB build reads: the VXLAN paths of the route
/// table, the tunnel end and its layer 3 encapsulation.
pub(super) struct Vx<'a> {
    pub st: &'a super::state::State,
    pub tunnel: &'a super::vxlan::Plan,
    pub encap: Option<&'a FunctionId>,
    /// The collected routes of each VRF, for the resolution of a next hop
    /// with no interface.
    pub resolver: &'a Resolver,
    pub pass: &'a crate::scenario::Pass,
    /// The BGP routes of each VRF from the BGP calculation.
    pub bgp: &'a BTreeMap<String, crate::bgp_build::VrfBgp>,
    /// The rules of the device for a computed next hop whose longest match
    /// is a default route.
    pub rules: rsim_routing::DefaultRules,
    /// The rules that the collected route table of the device shows for a
    /// next hop whose longest match is a default route.
    pub observed_rules: rsim_routing::DefaultRules,
}

/// The lowering of one device: its name, the file of its config, its
/// profile, the typed config that the ACL functions read, and the functions
/// and notes so far.
pub(crate) struct L<'a> {
    pub(crate) dev: &'a str,
    file: SourceFile<'a>,
    pub(super) profile: &'a VendorProfile,
    pub(crate) cfg: &'a Config,
    /// Implicit ICMPv6 rules of an IPv6 ACL, initialised from `cfg.acl6_implicit`
    /// and refined from the collected `version` section when the platform is known.
    pub(super) acl6_implicit: &'static [(u8, bool)],
    nxos_later: Option<super::profile::LaterMatch>,
    n9k_release: Vec<SourceSpan>,
    /// The reason and the span of each gate of the collected rows that
    /// gives `Unknown` for each packet that enters the device.
    pub(crate) gates: Vec<(String, SourceSpan)>,
    /// The spans of the unread MAC table rows.
    pub(crate) unread_macs: Vec<SourceSpan>,
    /// The interface and the span of each gate of an interface
    /// ([`Collected::interface_gates`]), with the full interface names.
    pub(crate) iface_gates: Vec<(String, SourceSpan)>,
    pub(crate) channels: crate::bundles::Selection,
    pub(crate) observed_acls:
        BTreeMap<(String, String), std::sync::Arc<rsim_functions::policy::ObservedAcl>>,
    pub(crate) out: Lowered,
}

/// The name of the function between the local input and the delivery of a
/// device with a gate of the scope `LocalInput`.
pub(crate) const LOCAL_GATE: &str = "local/gate";

/// An unevaluated local restriction after the management ACL.
pub(crate) const LOCAL_RESIDUAL: &str = "local/unhandled";

/// The name of the function before the delivery of a device with a control
/// plane policy.
pub(crate) const LOCAL_POLICER: &str = "local/policer";

impl<'a> L<'a> {
    pub(crate) fn new(
        dev: &'a str,
        file: SourceFile<'a>,
        profile: &'a VendorProfile,
        cfg: &'a Config,
    ) -> L<'a> {
        L {
            dev,
            file,
            profile,
            cfg,
            acl6_implicit: cfg.acl6_implicit,
            nxos_later: None,
            n9k_release: Vec::new(),
            gates: Vec::new(),
            unread_macs: Vec::new(),
            iface_gates: Vec::new(),
            channels: crate::bundles::Selection::default(),
            observed_acls: BTreeMap::new(),
            out: Lowered::default(),
        }
    }
    /// True if a gate of an interface applies to the interface `iface`.
    pub(crate) fn iface_gated(&self, iface: &str) -> bool {
        self.iface_gates
            .iter()
            .any(|(g, _)| crate::collected::gates_interface(g, iface))
    }
    pub(crate) fn id(&self, f: &str) -> FunctionId {
        FunctionId::new(format!("{}/{f}", self.dev))
    }
    /// The TPIDs of a VLAN tag that a port of the device reads, from the
    /// profile of its vendor. A vendor with none gives no TPID.
    pub(crate) fn port_tpids(&self) -> &'static [u16] {
        match self.profile.name.as_str() {
            "nxos" => super::profile::PORT_TPIDS,
            "iosxe" => crate::iosxe::profile::PORT_TPIDS,
            "iosxr" => crate::iosxr::profile::PORT_TPIDS,
            _ => &[],
        }
    }
    /// Whether a static NAT rule with no port keeps the port, from the
    /// profile of the vendor. A vendor with no such value gives an unknown
    /// port.
    fn static_nat_keeps_port(&self) -> bool {
        match self.profile.name.as_str() {
            "nxos" => super::profile::STATIC_NAT_KEEPS_PORT,
            "iosxe" => crate::iosxe::profile::STATIC_NAT_KEEPS_PORT,
            _ => false,
        }
    }
    /// The span of line 1 of the config, in the base config for a candidate
    /// config.
    pub(crate) fn first_line(&self) -> SourceSpan {
        self.file.first_line()
    }
    pub(crate) fn span(&self, l: Lines) -> SourceSpan {
        self.file.span(l.first.max(1), l.last.max(l.first).max(1))
    }
    /// The meta of the function `f` with the spans `spans`, else with
    /// line 1 of the config when `spans` is empty.
    pub(crate) fn meta(&self, f: &str, spans: Vec<SourceSpan>) -> Meta {
        let mut m = Meta::new(self.id(f), self.dev, self.profile);
        m.provenance = crate::source::or_span(spans, || self.first_line());
        m
    }
    pub(crate) fn add(&mut self, mut f: impl NetFunction + 'static) {
        f.shrink_to_fit();
        self.out.functions.push(Arc::new(f));
    }
    pub(crate) fn note(&mut self, s: String) {
        self.out.notes.push(s);
    }
    /// The generic input policy used by IOS. NX-OS can additionally
    /// distinguish management ingress and the observed CoPP attachment.
    pub(crate) fn local_input(
        &mut self,
        gates: &[crate::gate::Gate],
        policer: Option<&(String, Lines)>,
    ) {
        let policer = policer.map(|(policy, lines)| PolicerNotEvaluated {
            meta: self.meta(LOCAL_POLICER, vec![self.span(*lines)]),
            policy: ObjectId::new(format!("{}:control-plane:{policy}", self.dev)),
            next: self.id("deliver"),
        });
        self.local_input_with(gates, policer, Vec::new());
    }

    /// Build the local gate, any hardware policer, then delivery. Transit
    /// packets never visit these functions.
    pub(crate) fn local_input_with(
        &mut self,
        gates: &[crate::gate::Gate],
        policer: Option<impl NetFunction + 'static>,
        management: Vec<rsim_functions::policy::IngressRule>,
    ) {
        let local: Vec<&crate::gate::Gate> = gates
            .iter()
            .filter(|g| g.scope == crate::gate::Scope::LocalInput)
            .collect();
        let after_gate = if policer.is_some() {
            LOCAL_POLICER
        } else {
            "deliver"
        };
        let residual = if management.is_empty() {
            LOCAL_GATE
        } else {
            LOCAL_RESIDUAL
        };
        let after_management = if local.is_empty() {
            after_gate
        } else {
            residual
        };
        let next = if management.is_empty() {
            after_management
        } else {
            LOCAL_GATE
        };
        let meta = self.meta("local", vec![self.first_line()]);
        self.add(LocalInput {
            meta,
            zone: None,
            next: self.id(next),
        });
        if !management.is_empty() {
            let mut spans: Vec<_> = management
                .iter()
                .flat_map(|(_, rule)| rule.spans.iter().cloned())
                .collect();
            spans.sort();
            spans.dedup();
            self.add(rsim_functions::policy::IngressAcl::new(
                self.meta(LOCAL_GATE, spans),
                ObjectId::new(format!("{}:{LOCAL_GATE}", self.dev)),
                management,
                self.id(after_management),
            ));
        }
        if let Some(first) = local.first() {
            let spans: Vec<SourceSpan> = local.iter().map(|g| self.span(g.lines)).collect();
            let why = local
                .iter()
                .map(|g| g.reason())
                .collect::<Vec<_>>()
                .join(", ");
            let mut rule = FRule::unhandled(why, self.span(first.lines));
            rule.spans = spans.clone();
            let meta = self.meta(residual, spans);
            self.add(AclMatch {
                meta,
                acl: ObjectId::new(format!("{}:{residual}", self.dev)),
                rules: vec![rule],
                default: RuleAction::Permit,
                next: self.id(after_gate),
                skips_local: false,
            });
        }
        if let Some(policer) = policer {
            self.add(policer);
        }
        let meta = self.meta("deliver", vec![self.first_line()]);
        self.add(DeviceDelivery { meta });
    }
}

/// A profile line and an explicit binding can select the same policy.
/// An observed binding can also establish it on its own. An edit that
/// selects a new policy has no corresponding observation in the base.
fn control_plane(
    l: &mut L,
    state: &super::state::State,
    names: &Names,
) -> Option<rsim_functions::qos::InBandPolicer> {
    use super::state::CoppPolicy;
    use rsim_functions::qos::{InBandPolicer, PolicingAction};
    let mut spans: Vec<_> = l.cfg.copp_strict.iter().map(|line| l.span(*line)).collect();
    let configured = !spans.is_empty();
    let edited = spans.iter().any(|s| s.file != l.first_line().file);
    let status = state.copp.as_ref().filter(|_| !edited);
    if let Some((_, span)) = status {
        spans.push(span.clone());
    }
    let strict = super::profile::STRICT_COPP;
    let (policy, action) = match (configured, status.map(|(policy, _)| *policy)) {
        (false, None) => return None,
        (true, Some(CoppPolicy::Other)) => {
            l.note("control-plane policy differs between the strict configuration and show copp status".into());
            (strict, PolicingAction::ConflictingAttachment)
        }
        (false, Some(CoppPolicy::Other)) => {
            l.note("unsupported control-plane policy in show copp status".into());
            ("other", PolicingAction::UnsupportedPolicy)
        }
        (_, Some(CoppPolicy::Unread)) => {
            l.note("control-plane attachment unread in show copp status".into());
            if configured {
                (strict, PolicingAction::TransmitOrDrop)
            } else {
                ("unread", PolicingAction::UnreadAttachment)
            }
        }
        (_, Some(CoppPolicy::Strict)) | (true, None) => (strict, PolicingAction::TransmitOrDrop),
    };
    Some(InBandPolicer {
        meta: l.meta(LOCAL_POLICER, spans),
        policy: ObjectId::new(format!("{}:control-plane:{policy}", l.dev)),
        management: InterfaceId::new(names.resolve(super::profile::COPP_BYPASS)),
        action,
        next: l.id("deliver"),
    })
}

/// The spans of the tunnel end of an exact plan.
fn tunnel_spans(tunnel: &super::vxlan::Plan) -> Vec<SourceSpan> {
    match tunnel {
        super::vxlan::Plan::Exact(t) => t.spans.clone(),
        _ => Vec::new(),
    }
}

fn vrf_of(i: &Interface) -> &str {
    i.vrf.as_deref().unwrap_or(DEFAULT_VRF)
}

/// An interface address: the address and the prefix length.
pub(crate) fn iface_addr(s: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = s.split_once('/')?;
    Some((a.parse().ok()?, l.parse().ok()?))
}

/// The IPv6 addresses of an interface other than the link-local addresses:
/// the address, the prefix length and the lines.
pub(super) fn ipv6_addresses(i: &Interface) -> impl Iterator<Item = (IpAddr, u8, Lines)> + '_ {
    i.ipv6.iter().filter_map(|(a, lines)| {
        let (ip, len) = iface_addr(a)?;
        let link_local = matches!(ip, IpAddr::V6(x) if x.is_unicast_link_local());
        (!link_local).then_some((ip, len, *lines))
    })
}

/// The reason of a collected BGP host route of a VRF with a layer 3 VNI that
/// the BGP calculation does not give, for a host that no tunnel end of the
/// twin advertises.
pub(crate) const EVPN_HOST_NOT_COMPUTED: &str =
    "EVPN MAC-IP host route with no host entry in the twin";

/// The subnets of the SVIs of the VRF `vrf` whose VLAN has a layer 2 VNI of
/// the NVE interface, when the VRF has a layer 3 VNI. The IPv6 subnets are
/// in with `v6`.
fn stretched(cfg: &Config, vrf: &str, active: &[Interface], v6: bool) -> Vec<Prefix> {
    if !cfg.vrf_vnis.contains_key(vrf) {
        return Vec::new();
    }
    let l2 = |vlan: u16| {
        cfg.segments.get(&vlan).is_some_and(|(vni, _)| {
            cfg.nve
                .as_ref()
                .is_some_and(|n| n.members.iter().any(|m| !m.l3 && m.vni == *vni))
        })
    };
    let mut out = Vec::new();
    for i in active.iter().filter(|i| vrf_of(i) == vrf) {
        if !super::layer2::svi_vlan(&i.name).is_some_and(l2) {
            continue;
        }
        let v4 = i
            .addresses
            .iter()
            .filter_map(|a| iface_addr(&a.prefix).map(|(ip, len)| (ip, len, a.lines)));
        let v6s = ipv6_addresses(i).filter(|_| v6);
        for (ip, len, _) in v4.chain(v6s) {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if len < max {
                out.push(Prefix::new(ip, len));
            }
        }
    }
    out
}

/// The problem of the `ip unnumbered` line of an interface, or `None` when
/// the named interface gives the source address of the interface. The
/// interface is a port or a port channel of `profile::UNNUMBERED_KINDS` with
/// `medium p2p` and no `ip address` line. The named interface is in the
/// config and in the same VRF, is not shut down and has a primary IPv4
/// address.
pub(crate) fn unnumbered_problem(interfaces: &[Interface], i: &Interface) -> Option<String> {
    let (name, _) = i.unnumbered.as_ref()?;
    let line = format!("ip unnumbered {name}");
    let kind = i.name.to_ascii_lowercase();
    if i.name.contains('.')
        || !super::profile::UNNUMBERED_KINDS
            .iter()
            .any(|k| kind.starts_with(k))
    {
        return Some(format!(
            "{line} on an interface that is not a port or a port channel"
        ));
    }
    if !i.medium_p2p {
        return Some(format!("{line} with no medium p2p line"));
    }
    if !i.addresses.is_empty() || i.dynamic_address {
        return Some(format!("{line} with an ip address line"));
    }
    let Some(named) = interfaces
        .iter()
        .find(|x| x.name.eq_ignore_ascii_case(name))
    else {
        return Some(format!(
            "{line}, address not known, {name} not in the config"
        ));
    };
    if named.admin_up == Some(false) {
        return Some(format!("{line}, address not known, {name} shut down"));
    }
    if vrf_of(named) != vrf_of(i) {
        return Some(format!(
            "{line}, address not known, {name} in VRF {}",
            vrf_of(named)
        ));
    }
    let primary = named
        .addresses
        .iter()
        .any(|a| !a.secondary && iface_addr(&a.prefix).is_some_and(|(ip, _)| ip.is_ipv4()));
    if !primary {
        return Some(format!("{line}, address not known, {name} with no address"));
    }
    None
}

/// The port of a routed interface: the parent port of a sub-interface, and
/// the interface itself for another interface.
fn routed_port(i: &Interface) -> &str {
    i.name.split_once('.').map_or(i.name.as_str(), |x| x.0)
}

/// The parsed sections of an NX-OS switch for [`lower_state`] and
/// [`igp_tables`].
pub fn state_of(
    cfg: &Config,
    col: &Collected,
    sections: &BTreeMap<String, (Vec<u8>, String)>,
) -> super::state::State {
    let names = super::names::new(cfg.interfaces.iter().map(|i| i.name.as_str()));
    let mut st = super::state::read_with_mst(sections, &names, cfg.mst.as_ref());
    for row in &col.routes {
        if row.selected
            && row.active != Some(false)
            && !null_path(row)
            && matches!(
                row.protocol,
                RouteProtocol::Direct | RouteProtocol::Connected | RouteProtocol::Local
            )
            && row.prefix.value().is_some()
            && let Some(port) = &row.interface
        {
            st.bundle_coverage.working(&names.resolve(port), &row.span);
        }
    }
    if let Some(stp) = &st.stp {
        for ((port, _), (forward, span)) in stp {
            if *forward == Some(true) {
                st.bundle_coverage.working(port, span);
            }
        }
    }
    st.no_mac_table = !col.unread_macs().is_empty()
        || !super::state::mac_table_collected(sections, !col.macs.is_empty());
    st
}

/// The collected state of a device of an add-device layer with no link
/// rows: a link row with a synthetic MAC for each interface that is not
/// shut down.
fn added_links(l: &L, device: &str, cfg: &Config, col: &Collected) -> Collected {
    let mut c = col.clone();
    for i in &cfg.interfaces {
        if i.admin_up == Some(false) {
            continue;
        }
        c.links.push(crate::collected::LinkRow {
            interface: i.name.as_str().into(),
            mac: Some(Typed::new(&format!(
                "{:?}",
                crate::scenario::synthetic_mac(device, &i.name)
            ))),
            admin_up: None,
            oper_state: None,
            parent: None,
            vlan: None,
            span: l.span(i.lines),
        });
    }
    c
}

/// Every interface alias must agree on the address. A missing field
/// on an additional row says nothing about the known address.
pub(super) fn link_macs<'a>(
    col: &'a Collected,
    names: &super::names::Names,
) -> BTreeMap<String, &'a crate::collected::LinkRow> {
    let mut resolved = BTreeMap::new();
    for row in &col.links {
        let Some(mac) = row.mac.as_ref().and_then(|v| super::state::mac(&v.text())) else {
            continue;
        };
        let found = resolved
            .entry(names.resolve(&row.interface))
            .or_insert(Some((mac, row)));
        if found.is_some_and(|(previous, _)| previous != mac) {
            *found = None;
        }
    }
    resolved
        .into_iter()
        .filter_map(|(name, result)| Some((name, result?.1)))
        .collect()
}

/// The collected state with a link row for each routed sub-interface with
/// a dot1q VLAN on a port of `ports` that is not shut down and has no row
/// and no `mac-address` line: the MAC and the span of the row of its port.
/// Gives the names of these sub-interfaces, and `None` as the state when
/// there is none.
fn port_mac_rows(
    cfg: &Config,
    col: &Collected,
    names: &super::names::Names,
    ports: &BTreeSet<String>,
) -> (Option<Collected>, BTreeSet<String>) {
    let mut out: Option<Collected> = None;
    let mut subs = BTreeSet::new();
    let macs = std::cell::OnceCell::new();
    for i in &cfg.interfaces {
        let Some((port, _)) = i.name.split_once('.') else {
            continue;
        };
        if i.dot1q.is_none()
            || !ports.contains(port)
            || i.admin_up == Some(false)
            || super::config::configured_mac(i).is_some()
            || col
                .links
                .iter()
                .any(|r| names.resolve(&r.interface) == i.name)
        {
            continue;
        }
        let Some(row) = macs.get_or_init(|| link_macs(col, names)).get(port) else {
            continue;
        };
        let row = crate::collected::LinkRow {
            interface: i.name.as_str().into(),
            mac: row.mac.clone(),
            admin_up: None,
            oper_state: None,
            parent: None,
            vlan: None,
            span: row.span.clone(),
        };
        out.get_or_insert_with(|| col.clone()).links.push(row);
        subs.insert(i.name.clone());
    }
    (out, subs)
}

/// Keep the processing evidence separate from the address rows. An
/// unnumbered or forwarding-only interface needs no global address.
#[derive(Default)]
struct Processing {
    ipv4: Option<SourceSpan>,
    ipv6: Option<SourceSpan>,
}

fn observed_families(
    cfg: &Config,
    file: SourceFile<'_>,
    col: &Collected,
    names: &Names,
) -> BTreeMap<String, Processing> {
    let ports: BTreeMap<_, _> = cfg
        .interfaces
        .iter()
        .filter(|i| i.switchport != Some(true))
        .map(|i| (i.name.as_str(), i))
        .collect();
    let mut families = BTreeMap::<String, Processing>::new();
    let mut record = |name: &str, vrf: Option<&str>, ipv4: bool, span: &SourceSpan| {
        let name = names.resolve(name);
        let Some(i) = ports.get(name.as_str()) else {
            return;
        };
        if vrf.is_some_and(|v| vrf_of(i) != v) || file.addressing_changed(i.lines.first, ipv4) {
            return;
        }
        let proof = families.entry(name).or_default();
        let row = if ipv4 {
            &mut proof.ipv4
        } else {
            &mut proof.ipv6
        };
        row.get_or_insert_with(|| span.clone());
    };
    for row in &col.addresses {
        if let Some((ip, len)) = iface_addr(&row.prefix)
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && len <= if ip.is_ipv4() { 32 } else { 128 }
        {
            record(&row.interface, None, ip.is_ipv4(), &row.span);
        }
    }
    for row in &col.routes {
        if row.selected
            && row.active != Some(false)
            && !null_path(row)
            && matches!(
                row.protocol,
                RouteProtocol::Direct | RouteProtocol::Connected | RouteProtocol::Local
            )
            && let Some(iface) = &row.interface
            && let Some(prefix) = row.prefix.value()
        {
            record(iface, Some(&row.vrf), prefix.is_ipv4(), &row.span);
        }
    }
    families
}

/// The layer 3 interfaces that the lowering lowers: each interface that is
/// not down and has an address or an `ip unnumbered` line, with its
/// unhandled lines.
fn active_interfaces(
    l: &mut L,
    cfg: &Config,
    st: &super::state::State,
    added: bool,
    families: &BTreeMap<String, Processing>,
) -> Vec<Interface> {
    let mut active: Vec<Interface> = Vec::new();
    l.channels = super::layer2::channels(cfg, st.bundles.as_ref(), &st.bundle_coverage, |name| {
        crate::bundles::Port::switch(st.interfaces.get(name))
    });
    for i in &cfg.interfaces {
        let collected = st.interfaces.get(&i.name);
        if let Some(row) = collected
            && let Some(span) = &row.span
            && i.channel_group.is_none()
            && i.admin_up != Some(false)
            && row.oper_up != Some(false)
        {
            l.channels.observe_port(&i.name, &row.evidence, span);
        }
        let admin = i
            .admin_up
            .or(collected.and_then(|s| s.enabled()))
            .or_else(|| added.then_some(true));
        let oper = collected.and_then(|s| s.oper_up);
        // A port channel whose member state is not known stays when it is
        // operationally down.
        let down =
            oper == Some(false) && crate::bundles::reason(&l.channels.uncertain, &i.name).is_none();
        if admin == Some(false)
            || down
            || crate::scenario::is_down(&l.channels.down, &i.name)
            || (i.addresses.is_empty()
                && i.ipv6.is_empty()
                && i.ipv6_enable.is_none()
                && !families.contains_key(&i.name)
                && !i.dynamic_address
                && !i.ip_forward
                && i.unnumbered.is_none())
        {
            continue;
        }
        let mut i = i.clone();
        if let Some(why) = unnumbered_problem(&cfg.interfaces, &i) {
            i.unhandled.push(why);
        }
        let lower_name = i.name.to_ascii_lowercase();
        if admin.is_none() && !lower_name.starts_with("loopback") && !lower_name.starts_with("mgmt")
        {
            i.unhandled
                .push("no shutdown line, no collected state, admin state not known".into());
        }
        if i.dynamic_address {
            l.note(format!(
                "{}: address not in the config, not lowered",
                i.name
            ));
        }
        if let Some((role, _)) = i.nat
            && vrf_of(&i) != DEFAULT_VRF
        {
            let r = match role {
                NatRole::Inside => "inside",
                NatRole::Outside => "outside",
            };
            i.unhandled
                .push(format!("ip nat {r} in VRF {}", vrf_of(&i)));
        }
        if i.acl_out.is_some() && i.nat.is_some() {
            i.unhandled
                .push("ip access-group out on an interface with a NAT role".into());
        }
        if let Some(v) = super::layer2::svi_vlan(&i.name) {
            let has = |ranges: &[(u16, u16)]| ranges.iter().any(|(a, b)| (*a..=*b).contains(&v));
            let mut filtered = false;
            for (line, ranges) in &cfg.vlan_filters {
                if has(ranges.as_slice()) {
                    i.unhandled.push(line.clone());
                    filtered = true;
                }
            }
            if !filtered && has(cfg.unknown_vlans.as_slice()) {
                i.unhandled
                    .push(format!("VLAN {v} with a line not lowered"));
            }
        }
        active.push(i);
    }
    active
}

/// The IGP candidates of each VRF of the route tables of [`lower_state`],
/// with no other function of the lowering.
pub fn igp_tables(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    col: &Collected,
    st: &super::state::State,
    ext: &External,
) -> Vec<(String, crate::guard::IgpRoutes)> {
    let mut l = L::new(device, file, profile, cfg);
    let names = super::names::new(cfg.interfaces.iter().map(|i| i.name.as_str()));
    let added = matches!(&ext.pass, crate::scenario::Pass::Scenario(sc) if sc.added_device);
    let synthetic = (added && col.links.is_empty()).then(|| added_links(&l, device, cfg, col));
    let col = synthetic.as_ref().unwrap_or(col);
    let (port_macs, _) = port_mac_rows(cfg, col, &names, &ext.added_ports);
    let col = port_macs.as_ref().unwrap_or(col);
    let families = observed_families(cfg, file, col, &names);
    let active = active_interfaces(&mut l, cfg, st, added, &families);
    if active.is_empty() {
        return Vec::new();
    }
    let gws = l.gateways(
        &active,
        st,
        col,
        &names,
        super::layer2::vpc_ok(cfg, st),
        &ext.fhrp,
    );
    let tunnel = super::vxlan::plan(
        cfg,
        st,
        &active,
        &gws,
        ext.vpc_peer.as_ref(),
        &ext.tunnel_ends,
        added,
        ext.local_tunnel_changed(),
        &ext.changed_tunnel_peers,
        &mut l,
    );
    let mut vrfs: BTreeSet<String> = cfg.vrfs.keys().cloned().collect();
    vrfs.insert(DEFAULT_VRF.to_string());
    vrfs.extend(active.iter().map(|i| vrf_of(i).to_string()));
    let encap_l3 = l.vxlan_encap_l3(&tunnel);
    let resolver = resolver(col, &names, st);
    let observed_rules = ext.pass.observed_rules(|| observed_rules(cfg, col));
    let vx = Vx {
        st,
        tunnel: &tunnel,
        encap: encap_l3.as_ref(),
        resolver: &resolver,
        pass: &ext.pass,
        bgp: &ext.bgp,
        observed_rules,
        rules: super::profile::computed_through_default(
            observed_rules,
            cfg.bgp_suppress_default.is_some(),
        ),
    };
    for v in &vrfs {
        let vips: Vec<(IpAddr, Vec<SourceSpan>)> = active
            .iter()
            .filter(|i| vrf_of(i) == v.as_str())
            .filter_map(|i| gws.get(&i.name))
            .flat_map(|g| g.active.iter().map(|(_, a, s)| (*a, s.clone())))
            .collect();
        l.fib(v, &active, col, &names, &vips, "snat", &vx, true);
    }
    l.out.igp
}

/// Lowers one NX-OS switch. `sections` holds the JSON sections of
/// [`super::SECTIONS`], each with its file name. `ext` gives the links and
/// the endpoints from the estate. Gives the summary of the switch for the
/// estate too.
pub fn lower(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    col: &Collected,
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    ext: &External,
) -> (Lowered, Summary) {
    let st = state_of(cfg, col, sections);
    lower_state(device, file, profile, cfg, col, st, ext)
}

/// [`lower`] with the sections parsed by [`state_of`].
pub fn lower_state(
    device: &str,
    file: SourceFile<'_>,
    profile: &VendorProfile,
    cfg: &Config,
    col: &Collected,
    st: super::state::State,
    ext: &External,
) -> (Lowered, Summary) {
    let mut sum = Summary::default();
    let mut l = L::new(device, file, profile, cfg);
    for protocol in &st.neighbour_unread {
        l.note(format!(
            "section {protocol} not fully read, no link disproved by a missing row"
        ));
    }
    let (implicit, later) = super::profile::acl_profile(st.chassis_id.as_deref());
    l.acl6_implicit = implicit;
    l.nxos_later = Some(later);
    if ["config", "version"].iter().all(|name| {
        col.sections
            .get(*name)
            .is_none_or(|s| s.state == crate::collected::Freshness::Fresh)
    }) {
        l.n9k_release.clone_from(&st.n9k_release);
    }
    l.gates = col.device_gates();
    l.unread_macs = col.unread_macs();
    let names = super::names::new(cfg.interfaces.iter().map(|i| i.name.as_str()));
    l.iface_gates = col
        .interface_gates()
        .into_iter()
        .map(|(i, span)| (names.resolve(&i), span))
        .collect();
    let added = matches!(&ext.pass, crate::scenario::Pass::Scenario(sc) if sc.added_device);
    let synthetic = (added && col.links.is_empty()).then(|| added_links(&l, device, cfg, col));
    let col = synthetic.as_ref().unwrap_or(col);
    let (port_macs, port_mac_subs) = port_mac_rows(cfg, col, &names, &ext.added_ports);
    let col = port_macs.as_ref().unwrap_or(col);
    let families = observed_families(cfg, file, col, &names);
    let active = active_interfaces(&mut l, cfg, &st, added, &families);
    let nat_ifs = |role: NatRole| -> BTreeSet<InterfaceId> {
        active
            .iter()
            .filter(|i| vrf_of(i) == DEFAULT_VRF && i.nat.map(|n| n.0) == Some(role))
            .map(|i| InterfaceId::new(&i.name))
            .collect()
    };
    let gws = l.gateways(
        &active,
        &st,
        col,
        &names,
        super::layer2::vpc_ok(cfg, &st),
        &ext.fhrp,
    );
    let tunnel = super::vxlan::plan(
        cfg,
        &st,
        &active,
        &gws,
        ext.vpc_peer.as_ref(),
        &ext.tunnel_ends,
        added,
        ext.local_tunnel_changed(),
        &ext.changed_tunnel_peers,
        &mut l,
    );
    if let super::vxlan::Plan::Exact(t) = &tunnel {
        l.out.evpn_next_hop = Some(t.routed_source);
    }
    let svi_links = l.layer2(&active, &gws, &st, col, &names, ext, &tunnel, &mut sum);
    if let super::vxlan::Plan::Exact(t) = &tunnel {
        sum.evpn_hosts = super::evpn::hosts(&l, cfg, col, &names, t, &sum, &st);
    }
    for (name, g) in &gws {
        sum.fhrp_sources.extend(g.sources.clone());
        sum.fhrp_peers.extend(g.peers.clone());
        for (what, group, state) in &g.states {
            sum.fhrp_states
                .insert((name.clone(), (*what).to_string(), *group), state.clone());
        }
    }
    // The routed ports that can end a link: a physical port or a port
    // channel with a collected MAC of the port or of a routed sub-interface
    // with a dot1q VLAN.
    sum.routed = active
        .iter()
        .filter(|i| {
            let n = routed_port(i).to_ascii_lowercase();
            (n.starts_with("ethernet") || n.starts_with("port-channel"))
                && (!i.name.contains('.') || i.dot1q.is_some())
                && gws.get(&i.name).is_some_and(|g| g.svi_mac.is_some())
        })
        .map(|i| routed_port(i).to_string())
        .collect();
    // The far device and the MAC of the far port of each unnumbered port
    // with one link to a routed port, else `None`.
    let unnumbered: BTreeMap<String, Option<(String, rsim_core::Mac)>> = active
        .iter()
        .filter(|i| i.unnumbered.is_some())
        .map(|i| {
            let far = match ext.peers.get(&i.name).map(Vec::as_slice) {
                Some([p]) if sum.routed.contains(&i.name) => {
                    ext.far_macs.get(&i.name).map(|m| (p.far.0.clone(), *m))
                }
                _ => None,
            };
            (i.name.clone(), far)
        })
        .collect();
    // The unnumbered ports of `profile::UNNUMBERED_NO_ARP`, with the far
    // device as the owner of the next hop.
    let unnumbered_p2p: BTreeMap<InterfaceId, String> = unnumbered
        .iter()
        .filter(|_| super::profile::UNNUMBERED_NO_ARP)
        .map(|(n, far)| {
            let owner = far
                .as_ref()
                .map_or_else(|| "far end not known".to_string(), |f| f.0.clone());
            (InterfaceId::new(n), owner)
        })
        .collect();
    // The entry function and the MAC of each port that can end a link.
    for p in sum.ports.keys() {
        sum.entries.insert(p.clone(), l.id(&format!("port/{p}/in")));
    }
    for p in &sum.routed {
        sum.entries.insert(p.clone(), l.id(&format!("handoff/{p}")));
    }
    // The layer 3 addresses of each routed port: `None` for the untagged
    // interface, and the VLAN of each sub-interface with a dot1q VLAN.
    for i in active.iter() {
        let port = routed_port(i);
        let vlan = if i.name == port {
            None
        } else if let Some(v) = i.dot1q {
            Some(v)
        } else {
            continue;
        };
        if !sum.routed.contains(port) {
            continue;
        }
        let list = sum
            .l3
            .entry(port.to_string())
            .or_default()
            .entry(vlan)
            .or_default();
        list.extend(i.addresses.iter().filter_map(|a| iface_addr(&a.prefix)));
        list.extend(i.ipv6.iter().filter_map(|(a, _)| iface_addr(a)));
    }
    // The ARP rows of the routed ports: `None` for the untagged interface,
    // and the VLAN of each sub-interface with a dot1q VLAN.
    for n in col.read_neighbours() {
        let iface = names.resolve(&n.interface);
        let port = iface.split_once('.').map_or(iface.as_str(), |x| x.0);
        let vlan = if port == iface {
            None
        } else {
            match active
                .iter()
                .find(|i| i.name == iface)
                .and_then(|i| i.dot1q)
            {
                Some(v) => Some(v),
                None => continue,
            }
        };
        if let (true, Some(ip), Some(m)) = (
            sum.routed.contains(port),
            n.ip.value(),
            n.mac.as_ref().and_then(|m| super::state::mac(&m.text())),
        ) {
            sum.arp.push((vlan, ip, m, n.span.clone()));
        }
    }
    let macs = link_macs(col, &names);
    for (p, r) in &macs {
        if sum.entries.contains_key(p)
            && let Some(m) = r.mac.as_ref().and_then(|m| super::state::mac(&m.text()))
        {
            sum.port_macs.insert(p.clone(), m);
        }
    }
    // The MAC of each routed sub-interface with a dot1q VLAN: the MAC of its
    // row of the links table and of its `mac-address` line.
    for i in active.iter() {
        let port = routed_port(i);
        let Some(v) = i.dot1q else { continue };
        if i.name == port || !sum.routed.contains(port) {
            continue;
        }
        let collected = macs
            .get(&i.name)
            .and_then(|r| Some((super::state::mac(&r.mac.as_ref()?.text())?, r.span.clone())));
        let configured = super::config::configured_mac(i).map(|m| (m, l.span(i.lines)));
        sum.sub_macs.insert(
            (port.to_string(), v),
            crate::links::sub_interface_mac(&i.name, collected, configured),
        );
        if port_mac_subs.contains(&i.name) {
            sum.port_mac_subs.insert((port.to_string(), v));
        }
    }
    // The FHRP facts of each routed port and sub-interface with a group.
    for i in active.iter() {
        let port = routed_port(i);
        let tag = if i.name == port {
            None
        } else if let Some(v) = i.dot1q {
            Some(v)
        } else {
            continue;
        };
        let g = gws.get(&i.name);
        if !sum.routed.contains(port)
            || (i.fhrp_unread.is_empty() && !g.is_some_and(|g| g.virtual_gateway))
        {
            continue;
        }
        let facts = match (i.fhrp_unread.first(), g) {
            (Some((what, _)), _) => Err(format!("{}: {what} group not read", i.name)),
            (None, Some(g)) => match &g.unknown {
                Some(why) => Err(format!("{}: {why}", i.name)),
                None => crate::links::fhrp_facts(&i.name, &g.active),
            },
            (None, None) => continue,
        };
        sum.gateway_ports
            .insert(i.name.clone(), (port.to_string(), tag));
        sum.fhrp.insert((port.to_string(), tag), facts);
    }
    // NX-OS accepts the command on a static aggregate but only enforces
    // it on an LACP channel.
    let lacp: BTreeSet<_> = cfg
        .interfaces
        .iter()
        .filter(|i| i.lacp)
        .filter_map(|i| i.channel_group)
        .collect();
    for i in &cfg.interfaces {
        if let Some(m) = i.min_links
            && i.name
                .to_ascii_lowercase()
                .strip_prefix("port-channel")
                .and_then(|n| n.parse::<u32>().ok())
                .is_some_and(|group| lacp.contains(&group))
        {
            sum.min_links.insert(i.name.clone(), m);
        }
        if let Some((text, lines)) = &i.description
            && (sum.entries.contains_key(&i.name) || sum.channel.contains_key(&i.name))
        {
            sum.descriptions
                .insert(i.name.clone(), (text.clone(), l.span(*lines)));
        }
    }
    // A switch with no layer 3 interface has no layer 3 chain.
    if active.is_empty() {
        return (l.out, sum);
    }
    let inside = nat_ifs(NatRole::Inside);
    let outside = nat_ifs(NatRole::Outside);

    // The VXLAN packets to a local tunnel end, which are `Unknown` at an
    // underlay interface with an input ACL or a NAT role
    // (`profile::VXLAN_ENTRY`).
    let to_tunnel_end = match &tunnel {
        super::vxlan::Plan::Exact(t) => Some((
            t.underlay.clone(),
            RulePredicate::exact(MatchFields {
                dst_ip: AddrCond::In(t.local_ends().into_iter().map(Prefix::host).collect()),
                protocol: ValueCond::one(rsim_core::PROTO_UDP),
                dst_port: PortCond::one(super::profile::VXLAN_UDP_PORT),
                ..MatchFields::any()
            }),
        )),
        super::vxlan::Plan::Unknown { underlay, .. } => Some((
            underlay.clone(),
            RulePredicate::exact(MatchFields {
                protocol: ValueCond::one(rsim_core::PROTO_UDP),
                dst_port: PortCond::one(super::profile::VXLAN_UDP_PORT),
                ..MatchFields::any()
            }),
        )),
        super::vxlan::Plan::None => None,
    };
    let proved_empty = !l.n9k_release.is_empty();
    let filtering = |bound: &Option<(String, Lines)>, v6: bool| {
        bound
            .as_ref()
            .is_some_and(|(name, _)| !proved_empty || !empty_interface_acl(cfg, name, v6))
    };
    let vxlan_gate = |i: &Interface| -> Option<RulePredicate> {
        let (underlay, to_end) = to_tunnel_end.as_ref()?;
        (vrf_of(i) == underlay.as_str()
            && (filtering(&i.acl_in, false) || filtering(&i.acl6_in, true) || i.nat.is_some()))
        .then(|| to_end.clone())
    };

    // The interfaces with an input ACL and with an output ACL, for the NAT
    // rules whose order with an ACL is not known (`profile::NAT_ACL_ORDER_KNOWN`).
    let acl_ifs = |out: bool| -> BTreeSet<InterfaceId> {
        active
            .iter()
            .filter(|i| filtering(if out { &i.acl_out } else { &i.acl_in }, false))
            .map(|i| InterfaceId::new(&i.name))
            .collect()
    };
    let (acl_in_ifs, acl_out_ifs) = (acl_ifs(false), acl_ifs(true));
    let (dnat, dnat_scopes) = l.destination_nat(&outside, &NatVrfs::new());
    let snat_rules = l.source_nat(&active, &inside, &outside, &NatVrfs::new());
    let nat_gates = nat_acl_gates(&dnat, &dnat_scopes, &snat_rules);

    // Ingress and the input ACLs.
    for i in &active {
        let gate = vxlan_gate(i);
        let filtered = i.acl_in.is_some()
            || crate::bundles::reason(&l.channels.uncertain, &i.name).is_some()
            || i.acl6_in.is_some()
            || !i.epbr.is_empty()
            || !i.unhandled.is_empty()
            || !i.gates.is_empty()
            || !l.gates.is_empty()
            || l.iface_gated(&i.name)
            || gate.is_some();
        let after_qos = if filtered {
            format!("acl-in/{}", i.name)
        } else {
            "vrf".to_string()
        };
        let span = l.span(i.lines);
        let meta = l.meta(&format!("in/{}", i.name), vec![span]);
        let entry = Ingress {
            meta,
            interface: InterfaceId::new(&i.name),
            next: l.id(&match &i.qos_in {
                Some(_) => format!("qos-in/{}", i.name),
                None => after_qos.clone(),
            }),
        };
        let proof = families.get(&i.name);
        let ipv4 = if !i.addresses.is_empty() || i.ip_forward || i.unnumbered.is_some() {
            IpProcessing::Enabled
        } else if let Some(row) = proof.and_then(|p| p.ipv4.as_ref()) {
            IpProcessing::Observed(vec![row.clone()])
        } else if i.dynamic_address {
            IpProcessing::Unsupported(vec![l.span(i.lines)])
        } else {
            IpProcessing::Disabled(vec![l.span(i.lines)])
        };
        let ipv6 = if !i.ipv6.is_empty() || i.ipv6_enable.is_some() {
            IpProcessing::Enabled
        } else if let Some(row) = proof.and_then(|p| p.ipv6.as_ref()) {
            IpProcessing::Observed(vec![row.clone()])
        } else {
            IpProcessing::Disabled(vec![l.span(i.lines)])
        };
        if matches!(
            (&ipv4, &ipv6),
            (IpProcessing::Enabled, IpProcessing::Enabled)
        ) {
            l.add(entry);
        } else {
            l.add(IpIngress { entry, ipv4, ipv6 });
        }
        if let Some((policy, lines)) = &i.qos_in {
            let f = l.qos(&format!("qos-in/{}", i.name), policy, *lines, &after_qos);
            l.add(f);
        }
        if filtered {
            let mut f = l.interface_acl(i, i.acl_in.as_ref(), "in", "vrf");
            if let Some(to_end) = gate {
                let span = l.span(i.lines);
                f.filter.rules.insert(
                    0,
                    FRule::unhandled_within(
                        format!(
                            "{}: input ACL or NAT role on a VXLAN packet to the tunnel end",
                            i.name
                        ),
                        to_end,
                        span,
                    ),
                );
            }
            let id = InterfaceId::new(&i.name);
            let nat: Vec<NatOrder> = nat_gates
                .iter()
                .filter(|_| i.nat.is_some() && i.acl_in.is_some())
                .filter(|(on, _)| on.as_ref().is_none_or(|s| s.contains(&id)))
                .map(|(_, n)| {
                    let mut n = n.clone();
                    if n.spans.is_empty() {
                        n.spans.push(l.span(i.lines));
                    }
                    n
                })
                .collect();
            if nat.is_empty() {
                l.add(f);
            } else {
                let dependencies = f.dependencies;
                let f = f.filter;
                l.add(NatOrderAcl {
                    dependencies,
                    meta: f.meta,
                    acl: f.acl,
                    rules: f.rules,
                    default: f.default,
                    next: f.next,
                    nat,
                });
            }
        }
    }
    let vrf_spans = cfg.vrfs.values().map(|v| l.span(*v)).collect();
    let vrf_meta = l.meta("vrf", vrf_spans);
    l.add(VrfSelection {
        meta: vrf_meta,
        by_interface: active
            .iter()
            .map(|i| (InterfaceId::new(&i.name), VrfId::new(vrf_of(i))))
            .collect(),
        default_vrf: profile.default_vrf.clone(),
        next: l.id("session-lookup"),
    });
    let meta = l.meta("session-lookup", vec![l.first_line()]);
    l.add(SessionLookup {
        meta,
        next: l.id("dnat"),
        states: StateActions::default(),
    });

    let mut vrfs: BTreeSet<String> = cfg.vrfs.keys().cloned().collect();
    vrfs.insert(DEFAULT_VRF.to_string());
    vrfs.extend(active.iter().map(|i| vrf_of(i).to_string()));

    // The multicast routes, before the unicast route lookup.
    let vpc = super::layer2::vpc_ok(cfg, &st);
    let mut mcast = l.mcast(&st, &tunnel, &active, vpc);
    let missing_multicast = profile.name == "nxos" && mcast.is_none();
    if let Some(m) = &mut mcast {
        // A missing route still depends on the table of the selected VRF.
        for vrf in &vrfs {
            m.received.entry(VrfId::new(vrf)).or_default();
        }
        m.sent.entry(VrfId::new(tunnel.underlay())).or_default();
        let mut spans: Vec<SourceSpan> = m
            .received
            .values()
            .flatten()
            .flat_map(|r| r.spans.iter().cloned())
            .collect();
        spans.sort();
        spans.dedup();
        spans.extend(st.mroute_error_span.clone());
        let meta = l.meta("mroute", spans);
        l.add(rsim_functions::MulticastLookup {
            compiled: Default::default(),
            meta,
            routes: m.received.clone(),
            unicast: Some(l.id("route")),
            rpf_interface: None,
            unknown: m.unknown.clone(),
        });
    }

    // NAT in the outside to inside direction, before the route lookup. An
    // input ACL of an inside interface meets the replies at the gates of
    // `nat_acl_gates`.
    let dnat = dnat
        .into_iter()
        .zip(&dnat_scopes)
        .map(|(r, ingress)| {
            nat_acl_order(
                r,
                ingress.as_ref(),
                None,
                Some(&outside),
                &acl_in_ifs,
                &acl_out_ifs,
            )
        })
        .collect();
    let meta = l.meta("dnat", crate::source::rule_spans(&dnat));
    l.add(DestinationNat {
        meta,
        table: ObjectId::new(format!("{device}:nat:outside")),
        rules: dnat,
        ingress: dnat_scopes,
        next: l.id(if mcast.is_some() { "mroute" } else { "route" }),
    });

    // The route lookup in the FIB of each VRF.
    let encap_l3 = l.vxlan_encap_l3(&tunnel);
    let resolver = resolver(col, &names, &st);
    sum.routes = resolver.clone();
    let observed_rules = ext.pass.observed_rules(|| observed_rules(cfg, col));
    let vx = Vx {
        st: &st,
        tunnel: &tunnel,
        encap: encap_l3.as_ref(),
        resolver: &resolver,
        pass: &ext.pass,
        bgp: &ext.bgp,
        observed_rules,
        rules: super::profile::computed_through_default(
            observed_rules,
            cfg.bgp_suppress_default.is_some(),
        ),
    };
    let mut tables = BTreeMap::new();
    for v in &vrfs {
        let vips: Vec<(IpAddr, Vec<SourceSpan>)> = active
            .iter()
            .filter(|i| vrf_of(i) == v.as_str())
            .filter_map(|i| gws.get(&i.name))
            .flat_map(|g| g.active.iter().map(|(_, a, s)| (*a, s.clone())))
            .collect();
        let mut fib = l.fib(v, &active, col, &names, &vips, "snat", &vx, true);
        if missing_multicast {
            fib.mark_missing_multicast();
        }
        tables.insert(VrfId::new(v), fib);
    }
    if !st.ipv6_routes {
        l.note("IPv6 route tables not collected".into());
    }
    let dev = l.dev;
    let bd = move |v: u16| super::layer2::bd_of(dev, v);
    let local = l
        .vxlan_decap(&tunnel, "local", &bd)
        .unwrap_or_else(|| l.id("local"));
    let meta = l.meta("route", vec![l.first_line()]);
    l.add(RouteLookup {
        meta,
        tables,
        fallback: None,
        local: Some(local.clone()),
    });
    // The underlay lookup exists when a function sends packets to it.
    let entry = l.id(super::profile::VXLAN_ENTRY);
    let encapsulates = l
        .out
        .functions
        .iter()
        .any(|f| f.successors().contains(&entry));
    if encapsulates {
        let underlay = tunnel.underlay().to_string();
        let fib = l.fib(
            &underlay,
            &active,
            col,
            &names,
            &[],
            "vxlan/nexthop",
            &vx,
            false,
        );
        let meta = l.meta(super::profile::VXLAN_ENTRY, tunnel_spans(&tunnel));
        l.add(RouteLookup {
            meta,
            tables: [(VrfId::new(&underlay), fib)].into_iter().collect(),
            fallback: None,
            local: Some(local),
        });
    }
    // The multicast lookup of a flood copy that the tunnel end sends to a
    // group: the reverse path check takes the source interface.
    let mut vxlan_out: BTreeSet<String> = BTreeSet::new();
    let mroute_id = l.id("vxlan/mroute");
    let sends_to_group = l
        .out
        .functions
        .iter()
        .any(|f| f.successors().contains(&mroute_id));
    if let (true, super::vxlan::Plan::Exact(t)) = (sends_to_group, &tunnel) {
        let mut spans = t.spans.clone();
        spans.extend(st.mroute_error_span.clone());
        let meta = l.meta("vxlan/mroute", spans);
        let (routes, unknown) = match &mcast {
            Some(m) => (
                vxlan_mcast_out(&l, &m.sent, &active, &mut vxlan_out),
                m.unknown.clone(),
            ),
            None => (
                BTreeMap::new(),
                Some("no multicast route section".to_string()),
            ),
        };
        l.add(rsim_functions::MulticastLookup {
            compiled: Default::default(),
            meta,
            routes,
            unicast: None,
            rpf_interface: Some(InterfaceId::new(&t.source_if)),
            unknown,
        });
    }
    let policer = control_plane(&mut l, &st, &names);
    l.local_input_with(&cfg.gates, policer, Vec::new());

    // The NAT, the next hops and the routed egress exist when a route
    // sends packets to the NAT.
    let snat_id = l.id("snat");
    let routed = l
        .out
        .functions
        .iter()
        .any(|f| f.successors().contains(&snat_id));
    // NAT in the inside to outside direction, after the route lookup.
    if routed {
        let snat: Vec<_> = snat_rules
            .into_iter()
            .map(|(scope, r)| {
                let r = nat_acl_order(
                    r,
                    scope.ingress.as_ref(),
                    scope.egress.as_ref(),
                    scope.egress.as_ref(),
                    &acl_in_ifs,
                    &acl_out_ifs,
                );
                (scope, r)
            })
            .collect();
        let meta = l.meta("snat", crate::source::rule_spans(snat.iter().map(|x| &x.1)));
        l.add(SourceNat::with_scopes(
            meta,
            ObjectId::new(format!("{device}:nat:inside")),
            snat,
            l.id("session-commit"),
        ));
        let meta = l.meta("session-commit", vec![l.first_line()]);
        l.add(SessionCommit {
            meta,
            next: l.id("nexthop"),
            keep_untranslated: super::profile::KEEPS_UNTRANSLATED_FLOWS,
        });
    }

    // Next hops, the output ACLs and egress.
    let mut rows: Vec<(std::net::IpAddr, Neighbour)> = Vec::new();
    for n in col.read_neighbours() {
        let Some(ip) = n.ip.value() else {
            continue;
        };
        let Some(mac) = n.mac.as_ref().and_then(Typed::value) else {
            continue;
        };
        rows.push((
            ip,
            Neighbour {
                interface: InterfaceId::new(names.resolve(&n.interface)),
                target: NeighbourTarget::Link,
                owner: format!("{mac:?}"),
                mac: Some(mac),
                spans: vec![n.span.clone()],
                assumption: None,
            },
        ));
    }
    let mut neighbours: rsim_functions::NeighbourTable = rows.into_iter().collect();
    for row in col.unread_of("neighbours") {
        if let Some(name) = &row.interface {
            neighbours.unread_row(InterfaceId::new(names.resolve(name)), row.span.clone());
        } else {
            for i in &active {
                neighbours.unread_row(InterfaceId::new(&i.name), row.span.clone());
            }
        }
    }
    for an in &ext.added_neighbours {
        let iface = InterfaceId::new(&an.interface);
        if !neighbours.get(an.address).any(|n| n.interface == iface) {
            neighbours.push(
                an.address,
                Neighbour {
                    interface: iface,
                    target: NeighbourTarget::Link,
                    owner: an.far_device.clone(),
                    mac: Some(an.mac),
                    spans: an.spans.clone(),
                    assumption: Some(an.assumption.clone()),
                },
            );
        }
    }
    let gated: BTreeSet<String> = active
        .iter()
        .filter(|i| l.iface_gated(&i.name))
        .map(|i| i.name.clone())
        .collect();
    let pending_bundles: BTreeSet<String> = active
        .iter()
        .filter(|i| crate::bundles::reason(&l.channels.uncertain, &i.name).is_some())
        .map(|i| i.name.clone())
        .collect();
    let filtered_out = |i: &Interface| {
        i.acl_out.is_some()
            || i.acl6_out.is_some()
            || !i.unhandled.is_empty()
            || gated.contains(&i.name)
            || pending_bundles.contains(&i.name)
    };
    // The next hops of the outer header of a VXLAN packet. An egress with an
    // output ACL, a NAT role or a line not lowered gives Unknown
    // (`profile::VXLAN_ENTRY`), also for a flood copy of `vxlan/mroute`.
    for i in &active {
        if (encapsulates || vxlan_out.contains(&i.name)) && (filtered_out(i) || i.nat.is_some()) {
            let (why, span) = if let Some((_, span)) = l
                .iface_gates
                .iter()
                .find(|(g, _)| crate::collected::gates_interface(g, &i.name))
            {
                (
                    format!("{}: {}", i.name, crate::collected::LINKS_NOT_READ),
                    span.clone(),
                )
            } else if let Some(why) = crate::bundles::reason(&l.channels.uncertain, &i.name) {
                (
                    format!("{}: {why}", i.name),
                    l.channels
                        .spans(&i.name)
                        .first()
                        .cloned()
                        .unwrap_or_else(|| l.span(i.lines)),
                )
            } else if let Some(why) = unnumbered_problem(&cfg.interfaces, i) {
                (format!("{}: {why}", i.name), l.span(i.lines))
            } else if let Some((acl, lines)) = i.acl_out.as_ref().or(i.acl6_out.as_ref()) {
                (
                    format!(
                        "{}: output ACL {acl} not lowered on the egress of a VXLAN packet",
                        i.name
                    ),
                    l.span(*lines),
                )
            } else if let Some((role, lines)) = i.nat {
                let name = match role {
                    NatRole::Inside => "inside",
                    NatRole::Outside => "outside",
                };
                (
                    format!(
                        "{}: NAT role {name} not lowered on the egress of a VXLAN packet",
                        i.name
                    ),
                    l.span(lines),
                )
            } else {
                (
                    format!(
                        "{}: {} not lowered on the egress of a VXLAN packet",
                        i.name,
                        i.unhandled.join(", ")
                    ),
                    l.span(i.lines),
                )
            };
            let s = l.sink(&format!("vxlan/acl-out/{}", i.name), why, span);
            l.add(s);
        }
    }
    if encapsulates {
        let mut egress = BTreeMap::new();
        for i in &active {
            let f = if filtered_out(i) || i.nat.is_some() {
                format!("vxlan/acl-out/{}", i.name)
            } else if i.qos_out.is_some() {
                format!("qos-out/{}", i.name)
            } else {
                format!("out/{}", i.name)
            };
            egress.insert(InterfaceId::new(&i.name), l.id(&f));
        }
        let meta = l.meta("vxlan/nexthop", tunnel_spans(&tunnel));
        l.add(NextHopResolution {
            meta,
            neighbours: neighbours.clone(),
            complete: false,
            egress,
            point_to_point: unnumbered_p2p.clone(),
        });
    }
    let meta = l.meta("nexthop", vec![l.first_line()]);
    let nexthop = NextHopResolution {
        meta,
        neighbours,
        complete: false,
        egress: active
            .iter()
            .map(|i| {
                let f = if filtered_out(i) {
                    format!("acl-out/{}", i.name)
                } else if i.qos_out.is_some() {
                    format!("qos-out/{}", i.name)
                } else {
                    format!("out/{}", i.name)
                };
                (InterfaceId::new(&i.name), l.id(&f))
            })
            .chain(match (&tunnel, &encap_l3) {
                (super::vxlan::Plan::Exact(t), Some(e)) => {
                    Some((InterfaceId::new(&t.nve), e.clone()))
                }
                _ => None,
            })
            .collect(),
        point_to_point: match (&tunnel, &encap_l3) {
            (super::vxlan::Plan::Exact(t), Some(_)) => unnumbered_p2p
                .into_iter()
                .chain([(InterfaceId::new(&t.nve), "peer tunnel end".to_string())])
                .collect(),
            _ => unnumbered_p2p,
        },
    };
    if routed {
        l.add(nexthop);
    }
    for i in &active {
        // True if `nexthop` or `vxlan/nexthop` sends packets to the egress
        // functions of the interface.
        let reached = routed || (encapsulates && !filtered_out(i));
        let out = format!("out/{}", i.name);
        let after_acl = match &i.qos_out {
            Some(_) => format!("qos-out/{}", i.name),
            None => out.clone(),
        };
        if routed && filtered_out(i) {
            let f = l.interface_acl(i, i.acl_out.as_ref(), "out", &after_acl);
            l.add(f);
        }
        if reached && let Some((policy, lines)) = &i.qos_out {
            let f = l.qos(&after_acl, policy, *lines, &out);
            l.add(f);
        }
        let span = l.span(i.lines);
        let meta = l.meta(&format!("out/{}", i.name), vec![span]);
        // The routed egress of an SVI goes into its VLAN through the SVI
        // port, with the MAC of the SVI as the source MAC. A routed port with
        // a link goes to the far end, and a routed port with a link to the 2
        // switches of a vPC pair goes to each of them.
        let port = routed_port(i);
        let sub_tag = i.dot1q.map(|v| Tag::Vlan(rsim_core::VlanTag::dot1q(v)));
        let routed_peers = ext
            .peers
            .get(port)
            .filter(|_| sum.routed.contains(port))
            .filter(|_| port == i.name || sub_tag.is_some())
            .map(Vec::as_slice)
            .unwrap_or_default();
        let own_mac = gws
            .get(&i.name)
            .and_then(|g| g.svi_mac.as_ref())
            .map(|x| x.0);
        let svi = svi_links.contains_key(&i.name);
        if !svi && !routed_peers.is_empty() && own_mac.is_none() {
            l.note(format!("{}: no collected MAC, no link", i.name));
        }
        // An unnumbered port sends its routed packets to the MAC of the far
        // port. With no MAC of the far port, the port has no link.
        let far = unnumbered.get(&i.name);
        let far_unknown = matches!(far, Some(None));
        if far_unknown && !routed_peers.is_empty() && own_mac.is_some() {
            l.note(format!(
                "{}: unnumbered, MAC of the far end not known, no link",
                i.name
            ));
        }
        let target = match svi_links.get(&i.name) {
            Some((peer, m)) => Some((
                vec![Link {
                    peer: Some(peer.clone()),
                    delay_ns: None,
                    provenance: vec![l.span(i.lines)],
                    facts: None,
                }],
                *m,
            )),
            None => own_mac
                .filter(|_| !routed_peers.is_empty() && !far_unknown)
                .map(|m| {
                    let links = routed_peers
                        .iter()
                        .map(|p| Link {
                            peer: Some(p.target.clone()),
                            delay_ns: None,
                            provenance: p.provenance.clone(),
                            facts: Some(rsim_functions::LinkFacts {
                                local: sum.facts.get(port).cloned().unwrap_or_default(),
                                remote: p.remote.clone(),
                            }),
                        })
                        .collect();
                    (links, m)
                }),
        };
        let (link, rewrite, tag) = match target {
            Some((links, m)) => (
                links,
                Rewrite {
                    src_mac: Some(FieldValue::Known(m)),
                    ..Rewrite::default()
                },
                match sub_tag {
                    Some(t) if !svi => t,
                    _ => Tag::Untagged,
                },
            ),
            None => (Vec::new(), Rewrite::default(), Tag::Keep),
        };
        if mcast.as_ref().is_some_and(|m| m.oifs.contains(&i.name)) {
            let meta = l.meta(&format!("mcast/out/{}", i.name), vec![l.span(i.lines)]);
            l.add(Egress {
                mtu: None,
                meta,
                interface: InterfaceId::new(&i.name),
                mode: EgressMode::Transparent,
                links: link.clone(),
                rewrite: rewrite.clone(),
                tag,
                exit: None,
            });
        }
        if reached {
            let rewrite = match far {
                Some(Some((_, m))) if !link.is_empty() => Rewrite {
                    dst_mac: Some(FieldValue::Known(*m)),
                    ..rewrite.clone()
                },
                _ => rewrite.clone(),
            };
            l.add(Egress {
                mtu: None,
                meta,
                interface: InterfaceId::new(&i.name),
                mode: EgressMode::Routed,
                links: link.clone(),
                rewrite,
                tag,
                exit: None,
            });
        }
    }

    // The hand-off of a routed port with one or more links: the MACs of the
    // port and of its routed sub-interfaces and their active virtual MACs
    // go to the ingress of the interface of the tag of the frame.
    for port in &sum.routed {
        if ext.peers.get(port).is_none_or(Vec::is_empty) {
            continue;
        }
        let members: Vec<&Interface> = active
            .iter()
            .filter(|i| routed_port(i) == port && (i.name == *port || i.dot1q.is_some()))
            .collect();
        let f = format!("handoff/{port}");
        let mut spans = Vec::new();
        let mut macs = BTreeSet::new();
        let mut why = None;
        for i in &members {
            let g = gws.get(&i.name).cloned().unwrap_or_default();
            spans.push(l.span(i.lines));
            match (&g.unknown, &g.svi_mac) {
                (None, Some((m, mspan))) => {
                    spans.push(mspan.clone());
                    spans.extend(g.active.iter().flat_map(|a| a.2.clone()));
                    macs.insert(*m);
                    macs.extend(g.active.iter().map(|a| a.0));
                }
                (w, _) => {
                    let w = w.clone().unwrap_or_else(|| "no collected MAC".into());
                    why.get_or_insert((format!("{}: {w}", i.name), l.span(i.lines)));
                }
            }
        }
        if let Some((why, span)) = why {
            let s = l.sink(&f, why, span);
            l.add(s);
            continue;
        }
        macs.extend(mcast.iter().flat_map(|x| x.macs.iter().copied()));
        let meta = l.meta(&f, spans);
        let handoff = rsim_functions::Layer3HandOff {
            compiled: Default::default(),
            tags: rsim_functions::TagRules::not_known(l.port_tpids(), None),
            meta,
            macs,
            untagged: members
                .iter()
                .find(|i| i.name == *port)
                .map(|i| l.id(&format!("in/{}", i.name))),
            tagged: members
                .iter()
                .filter_map(|i| {
                    Some((
                        rsim_core::VlanTag::dot1q(i.dot1q?),
                        l.id(&format!("in/{}", i.name)),
                    ))
                })
                .collect(),
            stacked: BTreeMap::new(),
            unknown_mac_reason: None,
        };
        l.add(handoff.with_multicast(mcast.is_some() || missing_multicast));
    }

    // Edge interfaces: each interface with a connected network.
    for i in &active {
        let nets: Vec<Prefix> = i
            .addresses
            .iter()
            .filter_map(|a| iface_addr(&a.prefix))
            .filter(|(_, len)| *len < 32)
            .chain(
                ipv6_addresses(i)
                    .filter(|(_, len, _)| *len < 128)
                    .map(|(ip, len, _)| (ip, len)),
            )
            .map(|(a, len)| Prefix::new(a, len))
            .collect();
        if !nets.is_empty() {
            l.out.edges.push(EdgeInterface {
                device: device.into(),
                interface: InterfaceId::new(&i.name),
                networks: nets,
                provenance: vec![l.span(i.lines)],
            });
        }
    }
    // With no `nexthop`, no function sends packets to `vxlan/encap-l3`. With
    // no route of the underlay to a tunnel end, no function sends packets to
    // `vxlan/nexthop`.
    if let (false, Some(encap)) = (routed, &encap_l3) {
        crate::route_tables::remove_with_successors(&mut l.out.functions, encap);
    }
    let tunnel_hops = l.id("vxlan/nexthop");
    if !crate::route_tables::has_predecessor(&l.out.functions, std::slice::from_ref(&tunnel_hops)) {
        crate::route_tables::remove_with_successors(&mut l.out.functions, &tunnel_hops);
    }
    (l.out, sum)
}

/// The routes of the flood copies that the tunnel end sends, with
/// `vxlan/acl-out/<interface>` as the next function of an outgoing interface
/// with an output ACL, a NAT role, a line not lowered or an unread links row.
/// `filtered` gets the names of those interfaces.
fn vxlan_mcast_out(
    l: &L,
    sent: &BTreeMap<VrfId, Vec<rsim_functions::McastRoute>>,
    active: &[Interface],
    filtered: &mut BTreeSet<String>,
) -> BTreeMap<VrfId, Vec<rsim_functions::McastRoute>> {
    let mut sent = sent.clone();
    for r in sent.values_mut().flatten() {
        for (o, next) in r.oifs.iter_mut().flatten() {
            let gated = active.iter().any(|i| {
                i.name == o.as_str()
                    && (i.acl_out.is_some()
                        || i.acl6_out.is_some()
                        || !i.unhandled.is_empty()
                        || crate::bundles::reason(&l.channels.uncertain, &i.name).is_some()
                        || i.nat.is_some()
                        || l.iface_gated(&i.name))
            });
            if gated {
                filtered.insert(o.as_str().to_string());
                *next = l.id(&format!("vxlan/acl-out/{}", o.as_str()));
            }
        }
    }
    sent
}

/// The name of a NAT rule in its rules and notes.
fn nat_name(k: &NatKind) -> String {
    match k {
        NatKind::Static { local, global, .. } => format!("static {local} to {global}"),
        NatKind::List { acl, .. } => format!("list {acl}"),
        NatKind::RouteMap { name, .. } => format!("route-map {name}"),
        NatKind::Other(text) => text.clone(),
    }
}

/// The NAT rule `rule`, or an unhandled rule within its match set when it
/// translates and the order of the NAT and an ACL is not known: an
/// interface of `ingress` has an input or an output ACL, an interface of
/// `egress` has an output ACL, or an interface of `reply_in`, where the
/// replies enter, has an input ACL. An absent set holds each interface.
fn nat_acl_order(
    rule: FRule<NatAction>,
    ingress: Option<&BTreeSet<InterfaceId>>,
    egress: Option<&BTreeSet<InterfaceId>>,
    reply_in: Option<&BTreeSet<InterfaceId>>,
    acl_in: &BTreeSet<InterfaceId>,
    acl_out: &BTreeSet<InterfaceId>,
) -> FRule<NatAction> {
    if super::profile::NAT_ACL_ORDER_KNOWN {
        return rule;
    }
    let meets = |set: Option<&BTreeSet<InterfaceId>>, acl: &BTreeSet<InterfaceId>| {
        set.map_or(!acl.is_empty(), |s| !s.is_disjoint(acl))
    };
    let rsim_functions::RuleBody::Handled {
        predicate,
        action: NatAction::Translate { .. } | NatAction::TranslatePool { .. },
    } = &rule.body
    else {
        return rule;
    };
    if !meets(ingress, acl_in)
        && !meets(ingress, acl_out)
        && !meets(egress, acl_out)
        && !meets(reply_in, acl_in)
    {
        return rule;
    }
    FRule {
        name: format!("{}: order of the NAT and an ACL not known", rule.name),
        body: rsim_functions::RuleBody::UnhandledWithin {
            within: predicate.clone(),
        },
        spans: rule.spans.clone(),
    }
}

/// The NAT rules at an input ACL of a NAT interface, each with the
/// interfaces where it applies (`None` for each NAT interface). A NAT rule
/// applies with its match set and its rewrite on its ingress interfaces,
/// where the ACL action of a packet that the ACL permits before the rewrite
/// stays, and with its replies on its egress interfaces. A reply gets an
/// unknown address and, for a translated port, an unknown port. Empty when
/// the order of the NAT and an ACL is known.
fn nat_acl_gates(
    dnat: &[FRule<NatAction>],
    dnat_scopes: &[Option<BTreeSet<InterfaceId>>],
    snat: &[(NatScope, FRule<NatAction>)],
) -> Vec<(Option<BTreeSet<InterfaceId>>, NatOrder)> {
    use rsim_functions::RuleBody;
    if super::profile::NAT_ACL_ORDER_KNOWN {
        return Vec::new();
    }
    let port_of = |port: PortTranslation| match port {
        PortTranslation::To(p) => Some(FieldValue::Known(p)),
        PortTranslation::Allocate => Some(FieldValue::Unknown),
        PortTranslation::Preserve => None,
    };
    let reply_port = |port: PortTranslation| match port {
        PortTranslation::To(_) | PortTranslation::Allocate => Some(FieldValue::Unknown),
        PortTranslation::Preserve => None,
    };
    let sides = dnat
        .iter()
        .zip(dnat_scopes)
        .map(|(r, ingress)| (true, r, ingress.clone(), None))
        .chain(
            snat.iter()
                .map(|(s, r)| (false, r, s.ingress.clone(), s.egress.clone())),
        );
    let mut out = Vec::new();
    for (is_dnat, r, ingress, egress) in sides {
        let name = format!("{}: order of the NAT and an ACL not known", r.name);
        let order = |within, rewrite, only_denied| NatOrder {
            name: name.clone(),
            within,
            rewrite,
            only_denied,
            spans: r.spans.clone(),
        };
        match &r.body {
            RuleBody::Handled {
                predicate,
                action: NatAction::Translate { addr, port },
            } => {
                let host = AddrCond::In(vec![Prefix::host(*addr)]);
                let reply_match = match port {
                    PortTranslation::To(p) => PortCond::one(*p),
                    PortTranslation::Preserve | PortTranslation::Allocate => PortCond::Any,
                };
                let (forward, reply, back) = if is_dnat {
                    (
                        Rewrite {
                            dst_ip: Some(FieldValue::Known(*addr)),
                            dst_port: port_of(*port),
                            ..Rewrite::default()
                        },
                        MatchFields {
                            src_ip: host,
                            src_port: reply_match,
                            ..MatchFields::any()
                        },
                        Rewrite {
                            src_ip: Some(FieldValue::Unknown),
                            src_port: reply_port(*port),
                            ..Rewrite::default()
                        },
                    )
                } else {
                    (
                        Rewrite {
                            src_ip: Some(FieldValue::Known(*addr)),
                            src_port: port_of(*port),
                            ..Rewrite::default()
                        },
                        MatchFields {
                            dst_ip: host,
                            dst_port: reply_match,
                            ..MatchFields::any()
                        },
                        Rewrite {
                            dst_ip: Some(FieldValue::Unknown),
                            dst_port: reply_port(*port),
                            ..Rewrite::default()
                        },
                    )
                };
                out.push((ingress, order(Some(predicate.clone()), Some(forward), true)));
                out.push((
                    egress,
                    order(Some(RulePredicate::exact(reply)), Some(back), false),
                ));
            }
            RuleBody::Handled {
                predicate,
                action: NatAction::TranslatePool { start, end, port },
            } => {
                let pool = AddrCond::In(rsim_functions::nat::prefixes_of_range(*start, *end));
                let reply_match = match port {
                    PortTranslation::To(p) => PortCond::one(*p),
                    PortTranslation::Preserve | PortTranslation::Allocate => PortCond::Any,
                };
                let (forward, reply, back) = if is_dnat {
                    (
                        Rewrite {
                            dst_ip: Some(FieldValue::Unknown),
                            dst_port: port_of(*port),
                            ..Rewrite::default()
                        },
                        MatchFields {
                            src_ip: pool,
                            src_port: reply_match,
                            ..MatchFields::any()
                        },
                        Rewrite {
                            src_ip: Some(FieldValue::Unknown),
                            src_port: reply_port(*port),
                            ..Rewrite::default()
                        },
                    )
                } else {
                    (
                        Rewrite {
                            src_ip: Some(FieldValue::Unknown),
                            src_port: port_of(*port),
                            ..Rewrite::default()
                        },
                        MatchFields {
                            dst_ip: pool,
                            dst_port: reply_match,
                            ..MatchFields::any()
                        },
                        Rewrite {
                            dst_ip: Some(FieldValue::Unknown),
                            dst_port: reply_port(*port),
                            ..Rewrite::default()
                        },
                    )
                };
                out.push((ingress, order(Some(predicate.clone()), Some(forward), true)));
                out.push((
                    egress,
                    order(Some(RulePredicate::exact(reply)), Some(back), false),
                ));
            }
            RuleBody::Handled {
                action: NatAction::NoTranslate,
                ..
            } => {}
            RuleBody::Handled {
                predicate: within,
                action: NatAction::TranslatePrefix { .. } | NatAction::Deny,
            }
            | RuleBody::UnhandledWithin { within } => {
                out.push((ingress, order(Some(within.clone()), None, false)));
                out.push((egress, order(None, None, false)));
            }
            RuleBody::Unhandled => {
                out.push((ingress, order(None, None, false)));
                out.push((egress, order(None, None, false)));
            }
        }
    }
    out
}

/// The protocol number of a protocol of an ACL entry, or `None` for all
/// IPv4 protocols.
pub(crate) fn protocol_number(p: &str) -> Result<Option<u8>, String> {
    let n = match p {
        "ip" => return Ok(None),
        "icmp" => 1,
        "igmp" => 2,
        "tcp" => 6,
        "udp" => 17,
        "gre" => 47,
        "esp" => 50,
        "ahp" => 51,
        "eigrp" => 88,
        "ospf" => 89,
        "nos" => 94,
        "pim" => 103,
        "pcp" => 108,
        "sctp" => 132,
        other => {
            return other
                .parse()
                .map(Some)
                .map_err(|_| format!("protocol {other}"));
        }
    };
    Ok(Some(n))
}

/// The protocol words of ICMPv6 in an entry of an IPv6 access list.
pub(crate) const ICMPV6_WORDS: &[&str] = &["icmp", "icmpv6", "58"];

/// The protocol number of a protocol of an entry of an IPv6 access list,
/// or `None` for all IPv6 protocols.
fn protocol_number6(p: &str) -> Result<Option<u8>, String> {
    let n = match p {
        "ipv6" => return Ok(None),
        "icmp" | "icmpv6" => 58,
        "tcp" => 6,
        "udp" => 17,
        "gre" => 47,
        "esp" => 50,
        "ahp" => 51,
        "eigrp" => 88,
        "ospf" => 89,
        "pim" => 103,
        "pcp" => 108,
        "sctp" => 132,
        other => {
            return other
                .parse()
                .map(Some)
                .map_err(|_| format!("protocol {other}"));
        }
    };
    Ok(Some(n))
}

/// The ICMPv6 type and the code of an ICMPv6 name of an entry of an IPv6
/// access list, or of a type number. The numbers are those of RFC 4443,
/// RFC 4861, RFC 2710, RFC 3810, RFC 2894, RFC 4620 and RFC 6275.
pub fn icmp6_type(name: &str) -> Option<(u8, Option<u8>)> {
    if let Ok(n) = name.parse::<u8>() {
        return Some((n, None));
    }
    let t = match name {
        "unreachable" | "destination-unreachable" => (1, None),
        "no-route" => (1, Some(0)),
        "no-admin" => (1, Some(1)),
        "beyond-scope" => (1, Some(2)),
        "address-unreachable" => (1, Some(3)),
        "port-unreachable" => (1, Some(4)),
        "packet-too-big" => (2, None),
        "time-exceeded" => (3, None),
        "hop-limit" => (3, Some(0)),
        "reassembly-timeout" => (3, Some(1)),
        "parameter-problem" => (4, None),
        "header" => (4, Some(0)),
        "next-header" => (4, Some(1)),
        "parameter-option" => (4, Some(2)),
        "echo-request" => (128, None),
        "echo-reply" => (129, None),
        "mld-query" => (130, None),
        "mld-report" => (131, None),
        "mld-reduction" => (132, None),
        "router-solicitation" => (133, None),
        "router-advertisement" => (134, None),
        "nd-ns" => (135, None),
        "nd-na" => (136, None),
        "redirect" => (137, None),
        "router-renumbering" => (138, None),
        "renum-command" => (138, Some(0)),
        "renum-result" => (138, Some(1)),
        "renum-seq-number" => (138, Some(255)),
        "ni-query" => (139, None),
        "ni-response" => (140, None),
        "mldv2" => (143, None),
        "dhaad-request" => (144, None),
        "dhaad-reply" => (145, None),
        "mpd-solicitation" => (146, None),
        "mpd-advertisement" => (147, None),
        _ => return None,
    };
    Some(t)
}

/// The number of a port name of an NX-OS ACL entry.
pub fn port_number(name: &str) -> Option<u16> {
    let n = match name {
        "bgp" => 179,
        "biff" => 512,
        "bootpc" => 68,
        "bootps" => 67,
        "chargen" => 19,
        "cmd" => 514,
        "daytime" => 13,
        "discard" => 9,
        "dnsix" => 195,
        "domain" => 53,
        "drip" => 3949,
        "echo" => 7,
        "exec" => 512,
        "finger" => 79,
        "ftp" => 21,
        "ftp-data" => 20,
        "gopher" => 70,
        "hostname" => 101,
        "ident" => 113,
        "irc" => 194,
        "isakmp" => 500,
        "klogin" => 543,
        "kshell" => 544,
        "login" => 513,
        "lpd" => 515,
        "mobile-ip" => 434,
        "nameserver" => 42,
        "netbios-dgm" => 138,
        "netbios-ns" => 137,
        "netbios-ss" => 139,
        "nntp" => 119,
        "non500-isakmp" => 4500,
        "ntp" => 123,
        "pim-auto-rp" => 496,
        "pop2" => 109,
        "pop3" => 110,
        "rip" => 520,
        "smtp" => 25,
        "snmp" => 161,
        "snmptrap" => 162,
        "sunrpc" => 111,
        "syslog" => 514,
        "tacacs" => 49,
        "talk" => 517,
        "telnet" => 23,
        "tftp" => 69,
        "time" => 37,
        "uucp" => 540,
        "who" => 513,
        "whois" => 43,
        "www" => 80,
        "xdmcp" => 177,
        _ => return None,
    };
    Some(n)
}

/// The ICMP type and the code of an ICMP name of an NX-OS ACL entry, or of
/// a type number.
pub fn icmp_type(name: &str) -> Option<(u8, Option<u8>)> {
    if let Ok(n) = name.parse::<u8>() {
        return Some((n, None));
    }
    let t = match name {
        "echo-reply" => (0, None),
        "unreachable" => (3, None),
        "net-unreachable" => (3, Some(0)),
        "host-unreachable" => (3, Some(1)),
        "protocol-unreachable" => (3, Some(2)),
        "port-unreachable" => (3, Some(3)),
        "packet-too-big" => (3, Some(4)),
        "source-quench" => (4, None),
        "redirect" => (5, None),
        "alternate-address" => (6, None),
        "echo" => (8, None),
        "router-advertisement" => (9, None),
        "router-solicitation" => (10, None),
        "time-exceeded" => (11, None),
        "ttl-exceeded" => (11, Some(0)),
        "parameter-problem" => (12, None),
        "timestamp-request" => (13, None),
        "timestamp-reply" => (14, None),
        "information-request" => (15, None),
        "information-reply" => (16, None),
        "mask-request" => (17, None),
        "mask-reply" => (18, None),
        "traceroute" => (30, None),
        "conversion-error" => (31, None),
        "mobile-redirect" => (32, None),
        _ => return None,
    };
    Some(t)
}

/// A port as a number.
fn port(p: &str) -> Result<u16, String> {
    p.parse::<u16>()
        .ok()
        .or_else(|| port_number(p))
        .ok_or_else(|| format!("port {p}"))
}

/// The Cisco IOS Security Command Reference, permit (IP), defines
/// established as ACK or RST. Keep both alternatives in the same entry.
pub(crate) fn tcp_flag_alternatives(e: &super::config::Ace) -> Vec<rsim_core::FlagsCond> {
    use rsim_core::FlagsCond::Bits;
    let mut flags = e.tcp_flags.clone();
    if e.established {
        flags.extend([
            Bits {
                mask: 16,
                value: 16,
            },
            Bits { mask: 4, value: 4 },
        ]);
    }
    flags
}

/// A match of all IPv4 packets.
pub(crate) fn ipv4() -> MatchFields {
    MatchFields {
        src_ip: AddrCond::In(vec!["0.0.0.0/0".parse().expect("a valid prefix")]),
        ..MatchFields::any()
    }
}

/// A match of all IPv6 packets.
fn ipv6() -> MatchFields {
    MatchFields {
        src_ip: AddrCond::In(vec!["::/0".parse().expect("a valid prefix")]),
        ..MatchFields::any()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AclUse {
    Ipv4,
    Ipv6,
    Nat,
}

/// Missing and empty lists have the same interface behaviour on selected
/// Nexus releases. An unread entry cannot prove an empty list.
fn empty_interface_acl(cfg: &Config, name: &str, v6: bool) -> bool {
    let lists = if v6 { &cfg.acls6 } else { &cfg.acls };
    lists.get(name).is_none_or(|acl| {
        acl.entries.is_empty() && acl.unreadable.is_empty() && acl.fragment_default.is_none()
    })
}

/// The prefix of an address with a wildcard mask, if the mask is
/// contiguous.
fn wildcard_prefix(addr: &str, wildcard: &str) -> Option<Prefix> {
    let w: std::net::Ipv4Addr = wildcard.parse().ok()?;
    let inv = !u32::from(w);
    let len = super::config::mask_len(&std::net::Ipv4Addr::from(inv).to_string())?;
    format!("{addr}/{len}").parse().ok()
}

impl L<'_> {
    /// The prefixes of an address of an ACL entry, or `None` for any
    /// address.
    pub(crate) fn addr(&self, a: &AddrSpec, depth: u8) -> Result<Option<Vec<Prefix>>, String> {
        match a {
            AddrSpec::Any => Ok(None),
            AddrSpec::Prefix(p) => p
                .parse::<Prefix>()
                .map(|p| Some(vec![p]))
                .map_err(|_| format!("address {p}")),
            AddrSpec::Wildcard(a, w) => wildcard_prefix(a, w)
                .map(|p| Some(vec![p]))
                .ok_or_else(|| format!("wildcard {a} {w}")),
            AddrSpec::Group(g) => {
                let members = self
                    .cfg
                    .address_groups
                    .get(g)
                    .filter(|_| depth == 0)
                    .ok_or_else(|| format!("address group {g}"))?;
                let mut out = Vec::new();
                for m in members {
                    match self.addr(m, depth + 1)? {
                        Some(v) => out.extend(v),
                        None => return Ok(None),
                    }
                }
                Ok(Some(out))
            }
        }
    }

    /// The port ranges of a port condition of an ACL entry, or `None` for
    /// any port.
    pub(crate) fn ports(&self, p: &PortSpec, depth: u8) -> Result<Option<Vec<(u16, u16)>>, String> {
        let v = match p {
            PortSpec::Any => return Ok(None),
            PortSpec::Eq(list) => {
                let mut v = Vec::new();
                for x in list {
                    let n = port(x)?;
                    v.push((n, n));
                }
                v
            }
            PortSpec::Neq(x) => {
                let n = port(x)?;
                let mut v = Vec::new();
                if n > 0 {
                    v.push((0, n - 1));
                }
                if n < u16::MAX {
                    v.push((n + 1, u16::MAX));
                }
                v
            }
            PortSpec::Lt(x) => {
                let n = port(x)?;
                if n == 0 { Vec::new() } else { vec![(0, n - 1)] }
            }
            PortSpec::Gt(x) => {
                let n = port(x)?;
                if n == u16::MAX {
                    Vec::new()
                } else {
                    vec![(n + 1, u16::MAX)]
                }
            }
            PortSpec::Range(a, b) => {
                let (a, b) = (port(a)?, port(b)?);
                vec![(a.min(b), a.max(b))]
            }
            PortSpec::Group(g) => {
                let members = self
                    .cfg
                    .port_groups
                    .get(g)
                    .filter(|_| depth == 0)
                    .ok_or_else(|| format!("port group {g}"))?;
                let mut v = Vec::new();
                for m in members {
                    match self.ports(m, depth + 1)? {
                        Some(x) => v.extend(x),
                        None => return Ok(None),
                    }
                }
                v
            }
        };
        Ok(Some(v))
    }

    /// The alternatives of an ACL entry stay together in the rule order.
    /// Each one keeps the entry name and source span.
    fn ace_predicates(
        &mut self,
        e: &super::config::Ace,
        name: &str,
        usage: AclUse,
        has_fragment_default: bool,
    ) -> Vec<RulePredicate> {
        use super::profile::LaterMatch;
        use rsim_core::{FlagsCond, Fragment, FragmentCond};
        let v6 = usage == AclUse::Ipv6;
        let mut problems = Vec::new();
        // The first unsupported option is a known keyword. Do not copy
        // arbitrary values from the config into a public reason.
        let mut unsupported = e.unhandled.first().map(String::as_str);
        let mut upper = if v6 { ipv6() } else { ipv4() };
        let number = if v6 {
            protocol_number6(&e.protocol)
        } else {
            protocol_number(&e.protocol)
        };
        match number {
            Ok(Some(n)) => upper.protocol = ValueCond::one(n),
            Ok(None) => {}
            Err(_) => problems.push("protocol".into()),
        }
        for (side, target) in [(&e.source, 0), (&e.destination, 1)] {
            match self.addr(side, 0) {
                Ok(Some(v)) if v.iter().any(|p| p.is_ipv4() == v6) => {
                    problems.push("address of another family".into());
                }
                Ok(Some(v)) if target == 0 => upper.src_ip = AddrCond::In(v),
                Ok(Some(v)) => upper.dst_ip = AddrCond::In(v),
                Ok(None) => {}
                Err(_) => problems.push(match side {
                    AddrSpec::Group(g) => crate::rule_group("address group", g),
                    // The reader has parsed both numbers as IPv4 addresses.
                    AddrSpec::Wildcard(a, w) => format!("wildcard {a} {w}"),
                    _ if target == 0 => "source address".into(),
                    _ => "destination address".into(),
                }),
            }
        }
        if let Some(value) = e.dscp {
            upper.dscp = ValueCond::one(value);
        }
        let later = FragmentCond::In(BTreeSet::from([Fragment::Later]));
        let has_ports = e.source_port != PortSpec::Any || e.destination_port != PortSpec::Any;
        let has_transport =
            has_ports || e.icmp.is_some() || e.established || !e.tcp_flags.is_empty();
        let mut matches = Vec::new();
        // Keep the IP conditions and the position of the ACE. A NAT selector
        // does not inherit the fragment behavior of an interface ACL.
        if e.fragments {
            upper.fragment = later;
            if has_transport {
                unsupported = Some("fragments with a transport condition");
            }
            return vec![self.ace_bound(name, upper, &problems, unsupported)];
        }
        let behavior = self
            .nxos_later
            .or((usage == AclUse::Ipv4 && e.permit_later).then_some(LaterMatch::Permit));
        if has_transport
            && usage != AclUse::Nat
            && let Some(behavior) = behavior
        {
            let mut ip = upper.clone();
            ip.fragment = later;
            // The NX-OS hardening guide shows a later IPv4 fragment matching
            // a TCP port permit even when the first fragment missed that port.
            let port_permit = !v6
                && has_ports
                && !e.established
                && e.tcp_flags.is_empty()
                && matches!(e.protocol.as_str(), "tcp" | "udp" | "6" | "17");
            match behavior {
                // Cisco document 214384, Fragments Handling. On Nexus 7000
                // the ACL-wide command replaces the extra entry per L4 rule.
                _ if e.action == AclAction::Permit
                    && !has_fragment_default
                    && (behavior == LaterMatch::Permit || port_permit) =>
                {
                    matches.push(self.ace_bound(name, ip, &problems, unsupported));
                }
                LaterMatch::Permit => {}
                LaterMatch::PortPermit { .. } => {
                    // Only the matching later fragments can take either path.
                    // A common action of both continuations remains exact.
                    let nothing = MatchFields {
                        src_ip: AddrCond::In(Vec::new()),
                        ..MatchFields::any()
                    };
                    matches.push(RulePredicate::bounded(nothing, ip).with_unsupported_option(
                        "NX-OS transport match on later fragments".into(),
                    ));
                }
            }
            upper.fragment =
                FragmentCond::In(BTreeSet::from([Fragment::Unfragmented, Fragment::First]));
        }
        for (side, target) in [(&e.source_port, 0), (&e.destination_port, 1)] {
            match self.ports(side, 0) {
                Ok(Some(v)) if target == 0 => upper.src_port = PortCond::In(v),
                Ok(Some(v)) => upper.dst_port = PortCond::In(v),
                Ok(None) => {}
                Err(_) => problems.push(match side {
                    PortSpec::Group(g) => crate::rule_group("port group", g),
                    _ if target == 0 => "source port".into(),
                    _ => "destination port".into(),
                }),
            }
        }
        if let Some((t, code)) = &e.icmp {
            let ty = if v6 { icmp6_type(t) } else { icmp_type(t) };
            match ty {
                Some((ty, c)) => {
                    upper.icmp_type = ValueCond::one(ty);
                    let c = code.as_deref().and_then(|x| x.parse::<u8>().ok()).or(c);
                    if let Some(c) = c {
                        upper.icmp_code = ValueCond::one(c);
                    }
                }
                None => problems.push("ICMP type".into()),
            }
        }
        if e.established && !e.tcp_flags.is_empty() {
            unsupported = Some("established with other TCP flags");
        }
        let mut flags = tcp_flag_alternatives(e);
        if flags.is_empty() {
            flags.push(FlagsCond::Any);
        }
        for flag in flags {
            upper.tcp_flags = flag;
            matches.push(self.ace_bound(name, upper.clone(), &problems, unsupported));
        }
        matches
    }

    fn ace_bound(
        &mut self,
        name: &str,
        upper: MatchFields,
        problems: &[String],
        unsupported: Option<&str>,
    ) -> RulePredicate {
        if problems.is_empty() && unsupported.is_none() {
            return RulePredicate::exact(upper);
        }
        let causes = unsupported
            .into_iter()
            .chain(problems.iter().map(String::as_str))
            .collect::<Vec<_>>();
        self.note(format!("{name}: match bounds for {}", causes.join(", ")));
        let nothing = MatchFields {
            src_ip: AddrCond::In(Vec::new()),
            ..MatchFields::any()
        };
        let mut predicate = RulePredicate::bounded(nothing, upper);
        if let Some(option) = unsupported {
            predicate = predicate.with_unsupported_option(option.into());
        }
        if !problems.is_empty() {
            predicate = predicate.with_unknown_members(problems.join(", "));
        }
        predicate
    }

    /// An ACL selects the packets to translate. An unresolved target affects
    /// only its permits. A trailing deny in an intermediate list is equivalent
    /// to the implicit deny, so the packet reaches the next ACL or NAT rule.
    /// An earlier deny can exclude a later permit of this same list.
    fn nat_acl_rules(
        &mut self,
        name: &str,
        bind: Lines,
        permit: Option<NatAction>,
        deny: Option<NatAction>,
    ) -> Vec<FRule<NatAction>> {
        let tail = if deny.is_none() {
            self.cfg
                .acls
                .get(name)
                .filter(|acl| !matches!(acl.fragment_default, Some((AclAction::Permit, _))))
                .map(|acl| {
                    acl.entries
                        .iter()
                        .rposition(|e| e.action == AclAction::Permit || !e.other.is_empty())
                        .map_or(0, |i| i + 1)
                })
        } else {
            None
        };
        let rules = self.acl_rules_in(name, bind, permit, deny, AclUse::Nat, tail);
        if self.n9k_release.is_empty() {
            return rules;
        }
        let mut out = Vec::new();
        for rule in rules {
            if let rsim_functions::RuleBody::Handled {
                predicate,
                action: NatAction::Translate { .. } | NatAction::TranslatePool { .. },
            } = &rule.body
            {
                out.extend(self.n9k_fragment_gaps(
                    &rule.name,
                    &predicate.upper().fields(),
                    &rule.spans,
                ));
            }
            out.push(rule);
        }
        out
    }

    pub(crate) fn observed_rules(&mut self, name: &str, bind: Lines) -> Vec<FRule<RuleAction>> {
        self.acl_rules_in(
            name,
            bind,
            Some(RuleAction::Permit),
            Some(RuleAction::Deny),
            AclUse::Ipv4,
            None,
        )
    }

    /// The rules of an interface or NAT ACL up to the optional tail.
    fn acl_rules_in<A: Clone>(
        &mut self,
        name: &str,
        bind: Lines,
        permit: Option<A>,
        deny: Option<A>,
        usage: AclUse,
        tail: Option<usize>,
    ) -> Vec<FRule<A>> {
        let v6 = usage == AclUse::Ipv6;
        let family = |msg: String, span| {
            FRule::unhandled_within(
                msg,
                RulePredicate::exact(if v6 { ipv6() } else { ipv4() }),
                span,
            )
        };
        let lists = if v6 { &self.cfg.acls6 } else { &self.cfg.acls };
        let label = if v6 {
            format!("IPv6 ACL {name}")
        } else {
            format!("ACL {name}")
        };
        if usage != AclUse::Nat
            && !self.n9k_release.is_empty()
            && empty_interface_acl(self.cfg, name, v6)
            && let Some(action) = permit.as_ref()
        {
            let acl = lists.get(name);
            let state = if acl.is_some() { "empty" } else { "undefined" };
            let mut rule = FRule::new(
                format!("{label} {state}"),
                RulePredicate::exact(if v6 { ipv6() } else { ipv4() }),
                action.clone(),
            )
            .with_span(self.span(bind));
            if let Some(acl) = acl {
                rule = rule.with_span(self.span(acl.lines));
            }
            rule.spans.extend(self.n9k_release.iter().cloned());
            return vec![rule];
        }
        let Some(acl) = lists.get(name).cloned() else {
            let msg = format!("{label} does not exist");
            self.note(msg.clone());
            return vec![family(msg, self.span(bind))];
        };
        let mut out = Vec::new();
        if acl.entries.is_empty() && acl.unreadable.is_empty() && acl.fragment_default.is_none() {
            let msg = format!("{label} has no entry");
            self.note(msg.clone());
            return vec![family(msg, self.span(acl.lines))];
        }
        if !acl.unreadable.is_empty() {
            let msg = format!("{label}: lines not read: {}", acl.unreadable.join(", "));
            self.note(msg.clone());
            out.push(family(msg, self.span(acl.lines)));
        }
        let end = tail.unwrap_or(acl.entries.len());
        for e in &acl.entries[..end] {
            let rname = if v6 {
                format!("ipv6 {name}/{}", e.seq)
            } else {
                format!("{name}/{}", e.seq)
            };
            let predicates = self.ace_predicates(e, &rname, usage, acl.fragment_default.is_some());
            let span = self.span(e.lines);
            let action = if !e.other.is_empty() {
                Err(format!("{rname}: {} not lowered", e.other.join(" ")))
            } else {
                match (e.action, &deny) {
                    (AclAction::Permit, _) => permit
                        .as_ref()
                        .ok_or_else(|| format!("{rname}: translation target not known")),
                    (AclAction::Deny, Some(d)) => Ok(d),
                    (AclAction::Deny, None) => Err(format!(
                        "{rname}: a deny of a NAT ACL before another NAT rule"
                    )),
                }
            };
            if let Err(msg) = &action {
                self.note(msg.clone());
            }
            for p in predicates {
                out.push(match &action {
                    Ok(a) => FRule::new(rname.clone(), p, (*a).clone()).with_span(span.clone()),
                    Err(msg) => FRule::unhandled_within(msg.clone(), p, span.clone()),
                });
            }
        }
        // Cisco Nexus 9000 NX-OS 10.4(x), Configure IP ACLs. The ACL-wide
        // fragments command follows all explicit entries, regardless of its
        // position in the running config.
        if let Some((action, lines)) = acl.fragment_default {
            let p = RulePredicate::exact(MatchFields {
                fragment: rsim_core::FragmentCond::In(BTreeSet::from([rsim_core::Fragment::Later])),
                ..if v6 { ipv6() } else { ipv4() }
            });
            let span = self.span(lines);
            let name = format!("{name}/fragments");
            out.push(match (action, permit, deny) {
                (AclAction::Permit, Some(a), _) | (AclAction::Deny, _, Some(a)) => {
                    FRule::new(name, p, a).with_span(span)
                }
                (AclAction::Permit, None, _) => FRule::unhandled_within(
                    format!("{name}: translation target not known"),
                    p,
                    span,
                ),
                (AclAction::Deny, _, None) => return out,
            });
        }
        out
    }

    /// Bind the class definitions to this policy attachment. The rule
    /// spans refer to the source of each class and write.
    pub(crate) fn qos(
        &self,
        f: &str,
        policy: &str,
        lines: Lines,
        next: &str,
    ) -> rsim_functions::qos::MarkingPolicy {
        let attachment = QosNotEvaluated {
            meta: self.meta(f, vec![self.span(lines)]),
            stanza: ObjectId::new(format!("{}:qos:{policy}", self.dev)),
            next: self.id(next),
        };
        self.cfg.marking.lower(self, policy, attachment)
    }

    /// The ACL function of an interface in one direction. In the `in`
    /// direction, the gates of the interface come first, each with the span
    /// of its stanza: an IPv6 gate gives `Unknown` for each IPv6 packet, and
    /// each other gate for each packet. The unhandled options of the
    /// interface come next, so the function gives `Unknown` for each packet.
    /// With no bound ACL, the function permits the other packets. An IPv4
    /// ACL does not filter IPv6 packets, and an IPv6 ACL does not filter
    /// IPv4 packets. After the entries of an IPv6 ACL, each ICMPv6 type of
    /// `Config::acl6_implicit` is permitted or gives `Unknown`. In the `out`
    /// direction, the global switches select which families filter local traffic.
    pub(crate) fn interface_acl(
        &mut self,
        i: &Interface,
        bound: Option<&(String, Lines)>,
        dir: &str,
        next: &str,
    ) -> rsim_functions::InterfaceAcl {
        let mut rules = Vec::new();
        if dir == "in" {
            for (why, span) in &self.gates {
                rules.push(FRule::unhandled(
                    format!("{}: {why}", self.dev),
                    span.clone(),
                ));
            }
            for binding in &i.epbr {
                let msg = format!(
                    "{}: unsupported ePBR service chain: {}",
                    i.name, binding.text
                );
                self.note(msg.clone());
                let family = if binding.ipv6 { ipv6() } else { ipv4() };
                rules.push(FRule::unhandled_within(
                    msg,
                    RulePredicate::exact(family),
                    self.span(binding.lines),
                ));
            }
            for g in &i.gates {
                let span = self.span(g.lines);
                rules.push(match g.scope {
                    crate::gate::Scope::Ipv6Only => {
                        FRule::unhandled_within(g.reason(), RulePredicate::exact(ipv6()), span)
                    }
                    _ => FRule::unhandled(g.reason(), span),
                });
            }
        }
        for (g, span) in &self.iface_gates {
            if crate::collected::gates_interface(g, &i.name) {
                rules.push(FRule::unhandled(
                    format!("{g}: {}", crate::collected::LINKS_NOT_READ),
                    span.clone(),
                ));
            }
        }
        if !i.unhandled.is_empty() {
            let msg = format!(
                "{}: options not lowered: {}",
                i.name,
                i.unhandled.join(", ")
            );
            if dir == "in" {
                self.note(msg.clone());
            }
            let span = self
                .channels
                .spans(&i.name)
                .first()
                .cloned()
                .unwrap_or_else(|| self.span(i.lines));
            rules.push(FRule::unhandled(msg, span));
        }
        let bound6 = if dir == "in" { &i.acl6_in } else { &i.acl6_out }.clone();
        let bound6 = bound6.as_ref();
        if let Some((name, lines)) = bound {
            rules.extend(self.acl_rules_in(
                name,
                *lines,
                Some(RuleAction::Permit),
                Some(RuleAction::Deny),
                AclUse::Ipv4,
                None,
            ));
        }
        if let Some((name, lines)) = bound6 {
            if dir == "out"
                && (self.n9k_release.is_empty() || !empty_interface_acl(self.cfg, name, true))
                && matches!(
                    self.nxos_later,
                    Some(super::profile::LaterMatch::PortPermit {
                        limited_ipv6_egress: true
                    })
                )
            {
                let fragments = MatchFields {
                    fragment: rsim_core::FragmentCond::In(BTreeSet::from([
                        rsim_core::Fragment::First,
                        rsim_core::Fragment::Later,
                    ])),
                    ..ipv6()
                };
                rules.push(FRule::unhandled_within(
                    format!(
                        "ipv6 {name}: egress ACL fragment matching not supported on this chassis"
                    ),
                    RulePredicate::exact(fragments),
                    self.span(*lines),
                ));
            }
            rules.extend(self.acl_rules_in(
                name,
                *lines,
                Some(RuleAction::Permit),
                Some(RuleAction::Deny),
                AclUse::Ipv6,
                None,
            ));
            for (ty, permit) in self.acl6_implicit {
                let m = RulePredicate::exact(MatchFields {
                    protocol: ValueCond::one(58),
                    icmp_type: ValueCond::one(*ty),
                    ..ipv6()
                });
                let span = self.span(*lines);
                rules.push(if *permit {
                    FRule::new(
                        format!("ipv6 {name}/implicit permit of ICMPv6 type {ty}"),
                        m,
                        RuleAction::Permit,
                    )
                    .with_span(span)
                } else {
                    FRule::unhandled_within(
                        format!("ipv6 {name}: implicit rule of ICMPv6 type {ty} not known"),
                        m,
                        span,
                    )
                });
            }
        }
        let other = match (bound, bound6) {
            (Some((name, _)), None) => Some((format!("{name}/IPv6 not filtered"), ipv6())),
            (None, Some((name, _))) => Some((format!("ipv6 {name}/IPv4 not filtered"), ipv4())),
            _ => None,
        };
        if let Some((name, m)) = other {
            let mut rule = FRule::new(name, RulePredicate::exact(m), RuleAction::Permit);
            if let Some(s) = self.profile.source.first() {
                rule = rule.with_span(s.clone());
            }
            rules.push(rule);
        }
        let default = if bound.is_some() || bound6.is_some() {
            self.profile.acl_default
        } else {
            RuleAction::Permit
        };
        let mut spans: Vec<_> = [bound, bound6]
            .into_iter()
            .flatten()
            .map(|(_, l)| self.span(*l))
            .collect();
        if spans.is_empty() {
            spans.push(self.span(i.lines));
        }
        let mut dependencies = Vec::new();
        if let Some((name, _)) = bound6 {
            dependencies.push(ObjectId::new(format!("{}:acl6:{name}", self.dev)));
        }
        let [v4, v6] = self.cfg.match_local;
        let filter_local = if dir == "out" {
            for (family, switch) in [("ip", v4), ("ipv6", v6)] {
                dependencies.push(ObjectId::new(format!(
                    "{}:{family}:match-local-traffic",
                    self.dev
                )));
                if let Some(lines) = switch {
                    spans.push(self.span(lines));
                }
            }
            match (v4, v6) {
                (Some(_), None) => Some(RulePredicate::exact(ipv4())),
                (None, Some(_)) => Some(RulePredicate::exact(ipv6())),
                _ => None,
            }
        } else {
            None
        };
        let bound = bound.or(bound6);
        let fname = format!("acl-{dir}/{}", i.name);
        let meta = self.meta(&fname, spans);
        let acl = bound.map_or_else(
            || format!("{}:{fname}", self.dev),
            |(n, _)| format!("{}:acl:{n}", self.dev),
        );
        let observed = if self.observed_acls.is_empty() {
            None
        } else {
            self.observed_acls
                .get(&(i.name.clone(), dir.to_owned()))
                .cloned()
        };
        let pending_link = crate::bundles::reason(&self.channels.uncertain, &i.name).map(|why| {
            Box::new(rsim_functions::policy::PendingLink {
                interface: InterfaceId::new(
                    i.name.split_once('.').map_or(i.name.as_str(), |(p, _)| p),
                ),
                reason: why.clone(),
                spans: self.channels.spans(&i.name).to_vec(),
            })
        });
        if dir == "in"
            && let Some(link) = &pending_link
        {
            self.note(format!("{}: {}", i.name, link.reason));
        }
        rsim_functions::InterfaceAcl {
            pending_link,
            observed,
            dependencies,
            filter_local,
            filter: AclMatch {
                meta,
                acl: ObjectId::new(acl),
                rules,
                default,
                next: self.id(next),
                skips_local: dir == "out" && (v4.is_none() || v6.is_none()),
            },
        }
    }

    /// The rules of the NAT in the outside to inside direction: the
    /// unhandled forms first, then the static rules, which translate the
    /// global destination to the local address. Each rule applies only on
    /// the outside interfaces of its VRF in `vrfs`, or of the default VRF
    /// in `outside` for a rule with no VRF. A rule with a VRF that `vrfs`
    /// does not hold is an unhandled rule.
    #[allow(clippy::type_complexity)]
    pub(crate) fn destination_nat(
        &mut self,
        outside: &BTreeSet<InterfaceId>,
        vrfs: &NatVrfs,
    ) -> (Vec<FRule<NatAction>>, Vec<Option<BTreeSet<InterfaceId>>>) {
        let mut rules = Vec::new();
        let mut scopes = Vec::new();
        let mut nat_rules = self.cfg.nat_rules.clone();
        nat_rules.sort_by_key(|r| !matches!(r.kind, NatKind::Other(_)));
        let all_outside: BTreeSet<InterfaceId> = vrfs
            .values()
            .flat_map(|x| x.1.iter().cloned())
            .chain(outside.iter().cloned())
            .collect();
        let wide = (!all_outside.is_empty()).then(|| all_outside.clone());
        for r in nat_rules {
            let span = self.span(r.lines);
            let (rule, scope) = match &r.kind {
                NatKind::Static {
                    protocol,
                    local,
                    local_port,
                    global,
                    global_port,
                    uncertain,
                } => {
                    let name = format!("static {global} to {local}");
                    let scope = match &r.vrf {
                        None => Some(outside.clone()),
                        Some(v) => match vrfs.get(v) {
                            Some(x) => Some(x.1.clone()),
                            None => {
                                let why = format!("{name}: VRF {v} not in the config");
                                self.note(why.clone());
                                rules.push(FRule::unhandled(why, span));
                                scopes.push(wide.clone());
                                continue;
                            }
                        },
                    };
                    let rule = match self.static_parts(
                        protocol,
                        global,
                        global_port,
                        local,
                        local_port,
                    ) {
                        Ok((m, addr, port)) => {
                            let fields = MatchFields {
                                dst_ip: m.0,
                                dst_port: m.1,
                                ..m.2
                            };
                            for gap in
                                self.static_fragment_gaps(&name, &fields, &span, r.vrf.is_some())
                            {
                                rules.push(gap);
                                scopes.push(scope.clone());
                            }
                            if self.own_address(addr) {
                                let why = format!(
                                    "{name}: translation to an address of the device not lowered"
                                );
                                self.note(why.clone());
                                FRule::unhandled_within(why, RulePredicate::exact(fields), span)
                            } else {
                                FRule::new(
                                    name.clone(),
                                    self.static_predicate(&name, uncertain, fields),
                                    NatAction::Translate { addr, port },
                                )
                                .with_span(span)
                            }
                        }
                        Err(x) => {
                            self.note(format!("{name}: {x}"));
                            FRule::unhandled(name, span)
                        }
                    };
                    (rule, scope)
                }
                NatKind::List { .. } | NatKind::RouteMap { .. } => continue,
                NatKind::Other(text) => {
                    self.note(format!("NAT rule not lowered: {text}"));
                    // A rule that is not lowered applies on each interface
                    // when the config has no outside interface.
                    (FRule::unhandled(text.clone(), span), wide.clone())
                }
            };
            scopes.push(scope);
            rules.push(rule);
        }
        (rules, scopes)
    }

    /// True if `addr` is an address of an interface of the device.
    fn own_address(&self, addr: IpAddr) -> bool {
        self.cfg.interfaces.iter().any(|i| {
            i.addresses.iter().any(|a| {
                a.prefix
                    .split('/')
                    .next()
                    .and_then(|x| x.parse::<IpAddr>().ok())
                    == Some(addr)
            })
        })
    }

    /// The parts of a static rule from the side `from` to the side `to`: the
    /// address and port conditions of `from` with the protocol, and the
    /// translation to `to`.
    #[allow(clippy::type_complexity)]
    fn static_parts(
        &self,
        protocol: &Option<String>,
        from: &str,
        from_port: &Option<String>,
        to: &str,
        to_port: &Option<String>,
    ) -> Result<((AddrCond, PortCond, MatchFields), IpAddr, PortTranslation), String> {
        let from_ip: IpAddr = from.parse().map_err(|_| format!("address {from}"))?;
        let to_ip: IpAddr = to.parse().map_err(|_| format!("address {to}"))?;
        let mut base = ipv4();
        let mut pc = PortCond::Any;
        let mut pt = if self.static_nat_keeps_port() {
            PortTranslation::Preserve
        } else {
            PortTranslation::Allocate
        };
        if let Some(p) = protocol {
            let n = protocol_number(p)?.ok_or_else(|| format!("protocol {p}"))?;
            base.protocol = ValueCond::one(n);
            let fp = port(from_port.as_deref().unwrap_or_default())?;
            let tp = port(to_port.as_deref().unwrap_or_default())?;
            pc = PortCond::one(fp);
            pt = PortTranslation::To(tp);
        }
        Ok((
            (AddrCond::In(vec![Prefix::host(from_ip)]), pc, base),
            to_ip,
            pt,
        ))
    }

    /// Nexus 9000 Interfaces Configuration Guides, restrictions for static
    /// PAT, VRF-aware NAT and dynamic NAT. Fragment translation is unsupported.
    /// Keep a first fragment's transport conditions. A later fragment has
    /// only the IP conditions and the same interface and VRF scope.
    fn n9k_fragment_gaps(
        &self,
        name: &str,
        fields: &MatchFields,
        spans: &[SourceSpan],
    ) -> Vec<FRule<NatAction>> {
        use rsim_core::{FlagsCond, Fragment, FragmentCond};
        let mut gaps = Vec::new();
        for part in [Fragment::First, Fragment::Later] {
            if let FragmentCond::In(allowed) = &fields.fragment
                && !allowed.contains(&part)
            {
                continue;
            }
            let mut within = fields.clone();
            within.fragment = FragmentCond::In(BTreeSet::from([part]));
            if part == Fragment::Later {
                within.src_port = PortCond::Any;
                within.dst_port = PortCond::Any;
                within.tcp_flags = FlagsCond::Any;
                within.icmp_type = ValueCond::Any;
                within.icmp_code = ValueCond::Any;
            }
            gaps.push(FRule {
                name: format!(
                    "{name}: fragmented translation is unsupported on this Nexus 9000 release"
                ),
                body: rsim_functions::RuleBody::UnhandledWithin {
                    within: RulePredicate::exact(within),
                },
                spans: spans.iter().chain(&self.n9k_release).cloned().collect(),
            });
        }
        gaps
    }

    fn static_fragment_gaps(
        &self,
        name: &str,
        fields: &MatchFields,
        span: &SourceSpan,
        vrf_aware: bool,
    ) -> Vec<FRule<NatAction>> {
        let pat = fields.src_port != PortCond::Any || fields.dst_port != PortCond::Any;
        if !self.n9k_release.is_empty() && (pat || vrf_aware) {
            return self.n9k_fragment_gaps(name, fields, std::slice::from_ref(span));
        }
        // IOS XE 17.x, Virtual Fragmentation Reassembly. NAT enables virtual
        // reassembly on both sides. A later fragment alone does not tell us
        // which port of this protocol the first fragment carried.
        if self.profile.name != "iosxe" || !pat {
            return Vec::new();
        }
        let later = MatchFields {
            src_port: PortCond::Any,
            dst_port: PortCond::Any,
            fragment: rsim_core::FragmentCond::In(BTreeSet::from([rsim_core::Fragment::Later])),
            ..fields.clone()
        };
        vec![FRule::unhandled_within(
            format!("{name}: later fragment without the port of the first fragment"),
            RulePredicate::exact(later),
            span.clone(),
        )]
    }

    /// The predicate of a static rule: exact, or with no definite match
    /// and the rule's match as the upper bound if the line has a word that
    /// the lowering does not model.
    fn static_predicate(
        &mut self,
        name: &str,
        uncertain: &Option<String>,
        m: impl Into<Match>,
    ) -> RulePredicate {
        match uncertain {
            None => RulePredicate::exact(m),
            Some(word) => {
                self.note(format!(
                    "{name}: {word} not lowered, packets the rule can translate unknown"
                ));
                let nothing = MatchFields {
                    src_ip: AddrCond::In(Vec::new()),
                    ..MatchFields::any()
                };
                RulePredicate::bounded(nothing, m.into())
            }
        }
    }

    /// The rules of the NAT in the inside to outside direction. Each rule
    /// applies only from an inside interface to an outside interface of its
    /// VRF in `vrfs`, or of the default VRF in `inside` and `outside` for a
    /// rule with no VRF. A rule with a VRF that `vrfs` does not hold is an
    /// unhandled rule.
    pub(crate) fn source_nat(
        &mut self,
        active: &[Interface],
        inside: &BTreeSet<InterfaceId>,
        outside: &BTreeSet<InterfaceId>,
        vrfs: &NatVrfs,
    ) -> Vec<(NatScope, FRule<NatAction>)> {
        let default_scope = NatScope {
            ingress: Some(inside.clone()),
            egress: Some(outside.clone()),
        };
        // A rule that is not lowered applies on each interface when the
        // config has no inside or no outside interface.
        let any = |s: BTreeSet<InterfaceId>| (!s.is_empty()).then_some(s);
        let wide = NatScope {
            ingress: any(vrfs
                .values()
                .flat_map(|x| x.0.iter().cloned())
                .chain(inside.iter().cloned())
                .collect()),
            egress: any(vrfs
                .values()
                .flat_map(|x| x.1.iter().cloned())
                .chain(outside.iter().cloned())
                .collect()),
        };
        // The unhandled forms come first, then the static rules, then the
        // list and route-map rules in the order of the config. A deny of a
        // list ACL exempts the packet only from its own rule, so it is exact
        // only in the last list rule of its VRF.
        let mut rules = self.cfg.nat_rules.clone();
        rules.sort_by_key(|r| match r.kind {
            NatKind::Other(_) => 0,
            NatKind::Static { .. } => 1,
            NatKind::List { .. } | NatKind::RouteMap { .. } => 2,
        });
        let is_list = |k: &NatKind| matches!(k, NatKind::List { .. } | NatKind::RouteMap { .. });
        let last_list: Vec<bool> = (0..rules.len())
            .map(|i| {
                rules[i + 1..]
                    .iter()
                    .all(|x| !is_list(&x.kind) || x.vrf != rules[i].vrf)
            })
            .collect();
        let mut out = Vec::new();
        for (index, r) in rules.into_iter().enumerate() {
            let span = self.span(r.lines);
            if let NatKind::Other(text) = &r.kind {
                out.push((wide.clone(), FRule::unhandled(text.clone(), span)));
                continue;
            }
            let scope = match &r.vrf {
                None => default_scope.clone(),
                Some(v) => match vrfs.get(v) {
                    Some((i, o)) => NatScope {
                        ingress: Some(i.clone()),
                        egress: Some(o.clone()),
                    },
                    None => {
                        let why = format!("{}: VRF {v} not in the config", nat_name(&r.kind));
                        self.note(why.clone());
                        out.push((wide.clone(), FRule::unhandled(why, span)));
                        continue;
                    }
                },
            };
            match &r.kind {
                NatKind::Static {
                    protocol,
                    local,
                    local_port,
                    global,
                    global_port,
                    uncertain,
                } => {
                    let name = nat_name(&r.kind);
                    let rule =
                        match self.static_parts(protocol, local, local_port, global, global_port) {
                            Ok((m, addr, port)) => {
                                let fields = MatchFields {
                                    src_ip: m.0,
                                    src_port: m.1,
                                    ..m.2
                                };
                                for gap in self.static_fragment_gaps(
                                    &name,
                                    &fields,
                                    &span,
                                    r.vrf.is_some(),
                                ) {
                                    out.push((scope.clone(), gap));
                                }
                                FRule::new(
                                    name.clone(),
                                    self.static_predicate(&name, uncertain, fields),
                                    NatAction::Translate { addr, port },
                                )
                                .with_span(span)
                            }
                            Err(x) => {
                                self.note(format!("{name}: {x}"));
                                FRule::unhandled(name, span)
                            }
                        };
                    out.push((scope, rule));
                }
                NatKind::List {
                    acl,
                    target,
                    overload,
                } => {
                    let name = nat_name(&r.kind);
                    let translate = self.list_translation(&name, active, target, *overload);
                    let deny = last_list[index].then_some(NatAction::NoTranslate);
                    for mut rule in self.nat_acl_rules(acl, r.lines, translate, deny) {
                        rule = rule.with_span(span.clone());
                        out.push((scope.clone(), rule));
                    }
                }
                NatKind::RouteMap {
                    acls,
                    lines,
                    target,
                    overload,
                    ..
                } => {
                    let name = nat_name(&r.kind);
                    let map: Vec<SourceSpan> = lines.iter().map(|x| self.span(*x)).collect();
                    let with_map = |mut rule: FRule<NatAction>| {
                        for m in &map {
                            rule = rule.with_span(m.clone());
                        }
                        rule
                    };
                    let acls = match acls {
                        Ok(a) => a,
                        Err(why) => {
                            self.note(why.clone());
                            out.push((
                                scope,
                                with_map(FRule::unhandled(why.clone(), span.clone())),
                            ));
                            continue;
                        }
                    };
                    let translate = self.list_translation(&name, active, target, *overload);
                    for (k, acl) in acls.iter().enumerate() {
                        let deny = (last_list[index] && k + 1 == acls.len())
                            .then_some(NatAction::NoTranslate);
                        for rule in self.nat_acl_rules(acl, r.lines, translate, deny) {
                            out.push((scope.clone(), with_map(rule.with_span(span.clone()))));
                        }
                    }
                }
                NatKind::Other(_) => {}
            }
        }
        out
    }

    /// The translation of a list or route-map rule to its pool (single address
    /// or inclusive address range) or to the primary address of its interface,
    /// or `None` with a note.
    fn list_translation(
        &mut self,
        name: &str,
        active: &[Interface],
        target: &NatTarget,
        overload: bool,
    ) -> Option<NatAction> {
        let port = if overload {
            PortTranslation::Allocate
        } else {
            self.profile.snat_port
        };
        match target {
            NatTarget::Pool(p) => match self.cfg.nat_pools.get(p) {
                Some(pool) => match (pool.start.parse::<IpAddr>(), pool.end.parse::<IpAddr>()) {
                    (Ok(start), Ok(end)) if start == end => {
                        Some(NatAction::Translate { addr: start, port })
                    }
                    (Ok(start), Ok(end)) if start.is_ipv4() == end.is_ipv4() && start <= end => {
                        Some(NatAction::TranslatePool { start, end, port })
                    }
                    _ => {
                        self.note(format!("{name}: pool {p} has an invalid address range"));
                        None
                    }
                },
                None => {
                    self.note(format!("{name}: pool {p} does not exist"));
                    None
                }
            },
            NatTarget::Interface(i) => {
                let a = active
                    .iter()
                    .find(|x| x.name == *i)
                    .and_then(|x| x.addresses.iter().find(|a| !a.secondary))
                    .and_then(|a| iface_addr(&a.prefix))
                    .map(|x| x.0);
                if a.is_none() {
                    self.note(format!("{name}: interface {i} has no address"));
                }
                a.map(|addr| NatAction::Translate { addr, port })
            }
        }
    }

    /// The FIB of a VRF: the collected route rows of the VRF, or else the
    /// connected and static routes of the config. With no rows and a
    /// dynamic routing protocol in the VRF, only the connected routes give
    /// an answer: the static routes and each other destination are unknown.
    /// The addresses of the interfaces of the VRF are local routes. The
    /// IPv4 table of the VRF holds its IPv4 route rows. Each IPv6 packet is
    /// unknown, unless the VRF has an IPv6 table (`ipv6_table`). The IPv6
    /// route rows then give the IPv6 routes, also with no IPv4 table, and
    /// the IPv6 addresses of the interfaces are local routes too. Each next
    /// hop goes to the function `next`, and each VXLAN path to the
    /// encapsulation of `vx`. A VRF of `State::rib_vrfs` with no IPv4 route
    /// row has an empty collected IPv4 table, and a VRF of
    /// `State::rib_ipv6_vrfs` with no IPv6 route row an empty IPv6 table.
    /// The guard compares a VRF with an IPv4 table. With `guard`, a VRF with
    /// no IPv4 table or with an unread row adds its reason to
    /// `Lowered::unguarded`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn fib(
        &mut self,
        vrf: &str,
        active: &[Interface],
        col: &Collected,
        names: &Names,
        vips: &[(IpAddr, Vec<SourceSpan>)],
        next: &str,
        vx: &Vx<'_>,
        guard: bool,
    ) -> Fib {
        let mut t = Fib::new();
        let hop = |l: &L, iface: &str, gw: Option<IpAddr>| RouteNextHop {
            interface: InterfaceId::new(iface),
            gateway: gw,
            next: l.id(next),
        };
        let collected = col
            .routes
            .iter()
            .any(|r| *r.vrf == *vrf && !r.prefix.text().contains(':'))
            || vx.st.rib_vrfs.contains(vrf);
        let v6 = ipv6_table(vx.st, col, vrf);
        let unread = col.unread_routes_of(vrf);
        let added = matches!(vx.pass, crate::scenario::Pass::Scenario(sc) if sc.added_device);
        if guard {
            if !unread.is_empty() {
                self.out
                    .unguarded
                    .insert(vrf.to_string(), ROUTES_NOT_READ.to_string());
            } else if !collected {
                self.out
                    .unguarded
                    .insert(vrf.to_string(), TABLE_NOT_COLLECTED.to_string());
            } else if !v6 {
                let has_v6 = active
                    .iter()
                    .any(|i| vrf_of(i) == vrf && !i.ipv6.is_empty())
                    || self
                        .cfg
                        .static_routes
                        .iter()
                        .any(|r| r.vrf == vrf && r.prefix.contains(':'));
                if has_v6 {
                    self.out
                        .unguarded
                        .insert(format!("{vrf} (ipv6)"), TABLE_NOT_COLLECTED.to_string());
                }
            }
        }
        if !unread.is_empty() {
            self.note(format!(
                "VRF {vrf}: {ROUTES_NOT_READ}, each route lookup unknown"
            ));
            t = unread_fib(&unread);
        } else if !collected {
            let mut cands = self.config_candidates(vrf, active, names, next, false);
            if added {
                let ospf = OspfRoutes::of(col.ospf.as_ref(), vrf, PLATFORM);
                let interface_of = |gw: IpAddr| {
                    active
                        .iter()
                        .filter(|i| vrf_of(i) == vrf)
                        .find(|i| {
                            i.addresses.iter().any(|a| {
                                iface_addr(&a.prefix).is_some_and(|(ip, len)| {
                                    len < 32 && Prefix::new(ip, len).contains(gw)
                                })
                            })
                        })
                        .map(|i| i.name.clone())
                };
                let nh = |iface: &str, gw: Option<IpAddr>| RouteNextHop {
                    interface: InterfaceId::new(iface),
                    gateway: gw,
                    next: self.id(next),
                };
                let igp = guard.then(|| {
                    let mut igp = cands.clone();
                    for i in active.iter().filter(|i| vrf_of(i) == vrf) {
                        for a in &i.addresses {
                            if let Some((ip, _)) = iface_addr(&a.prefix) {
                                igp.push(Candidate::new(
                                    Prefix::host(ip),
                                    PLATFORM.distance(rsim_routing::Origin::Connected),
                                    Route::new(
                                        RouteKind::Local,
                                        Vec::new(),
                                        vec![self.span(a.lines)],
                                    ),
                                ));
                            }
                        }
                    }
                    igp.extend(ospf.candidates(PLATFORM, true, &nh, &interface_of));
                    igp
                });
                cands.extend(ospf.candidates(PLATFORM, false, &nh, &interface_of));
                if let Some(b) = vx.bgp.get(vrf) {
                    cands.extend(b.candidates.iter().cloned());
                    cands.extend(overlay_candidates(b, vrf, vx.tunnel, &nh));
                }
                if let Some(cands) = igp {
                    self.out.igp.push((
                        vrf.to_string(),
                        crate::guard::IgpRoutes {
                            missing_ipv4: None,
                            cands,
                            through_default: vx.rules,
                        },
                    ));
                }
                t = install(cands, vx.rules);
            } else {
                t = install(cands, vx.rules);
                if let Some(found) = self.cfg.dynamic_vrfs.get(vrf).cloned() {
                    self.note(format!(
                        "VRF {vrf}: dynamic routing protocol, no collected route rows, each destination outside the connected and local routes unknown"
                    ));
                    let spans: Vec<SourceSpan> = found
                        .iter()
                        .map(|(first, last)| {
                            self.span(Lines {
                                first: *first,
                                last: *last,
                            })
                        })
                        .collect();
                    // A learned route can be more specific than a static route,
                    // so only the connected routes stay definite.
                    let not_collected = |mut s: Vec<SourceSpan>| {
                        s.extend(spans.iter().cloned());
                        Route::unknown_with(
                            RouteKind::Static,
                            rsim_core::ReasonCode::NotCollected,
                            TABLE_NOT_COLLECTED,
                            s,
                        )
                    };
                    for (p, r) in t.entries() {
                        if r.kind != RouteKind::Connected {
                            t.insert(p, not_collected(r.spans));
                        }
                    }
                    let all: Prefix = "0.0.0.0/0".parse().expect("a valid prefix");
                    if t.get(&all).is_none() {
                        t.insert(all, not_collected(Vec::new()));
                    }
                }
            }
        }
        let mut selected_rows = Vec::new();
        if unread.is_empty() && (collected || v6) {
            let mut by_prefix: BTreeMap<String, Vec<&crate::collected::RouteRow>> = BTreeMap::new();
            for r in col.routes.iter().filter(|r| r.selected && *r.vrf == *vrf) {
                by_prefix.entry(r.prefix.text()).or_default().push(r);
            }
            for (prefix, mut rows) in by_prefix {
                // `Collected::unread_routes_of` holds each selected row whose
                // prefix does not parse, so the gate above takes its VRF.
                let Ok(p) = prefix.parse::<Prefix>() else {
                    continue;
                };
                let mut spans: Vec<SourceSpan> = rows.iter().map(|r| r.span.clone()).collect();
                let fallback = rows[0];
                active_paths(&mut rows);
                // Keep a guard row for an unknown prefix with no active path.
                if rows.is_empty() {
                    selected_rows.push(fallback);
                } else {
                    selected_rows.extend(rows.iter().copied());
                }
                if rows.is_empty() {
                    t.insert(
                        p,
                        Route::unknown(RouteKind::Static, "no active next hop", spans),
                    );
                    continue;
                }
                let count = rows.len();
                rows.retain(|r| !null_path(r) || r.protocol == RouteProtocol::Local);
                if rows.is_empty() {
                    t.insert(p, Route::new(RouteKind::Null, Vec::new(), spans));
                    continue;
                }
                let discard = count != rows.len();
                let protocol = &rows[0].protocol;
                let kind = match protocol {
                    RouteProtocol::Direct => RouteKind::Connected,
                    RouteProtocol::Local => RouteKind::Local,
                    _ => route_kind(
                        super::profile::protocol_word(protocol.as_str()),
                        super::profile::LEARNED_WORDS,
                        super::profile::STATIC_WORDS,
                    ),
                };
                if kind == RouteKind::Local {
                    t.insert(p, Route::new(kind, Vec::new(), spans));
                    continue;
                }
                // An active virtual address is a local route below.
                if vips.iter().any(|(a, _)| Prefix::host(*a) == p) {
                    continue;
                }
                // The VNI of each path with a VXLAN encapsulation.
                let tunnelled: Vec<Option<u32>> = rows
                    .iter()
                    .map(|r| {
                        vx.st
                            .vxlan_paths
                            .get(&(vrf.to_string(), prefix.clone(), r.next_hop.as_ref()?.text()))
                            .map(|(vni, source)| {
                                spans.push(source.clone());
                                *vni
                            })
                    })
                    .collect();
                let vxlan_problem =
                    tunnelled
                        .iter()
                        .flatten()
                        .find_map(|segid| match (vx.tunnel, vx.encap) {
                            (super::vxlan::Plan::Exact(t), Some(_)) => match t.l3.get(vrf) {
                                Some(x) if x.vni == *segid => None,
                                Some(x) => Some(format!(
                                    "VXLAN path with VNI {segid}, VNI of the VRF {}",
                                    x.vni
                                )),
                                None => Some(format!(
                                    "VXLAN path with VNI {segid} in a VRF with no layer 3 VNI"
                                )),
                            },
                            _ => Some("VXLAN path, tunnel end not lowered".to_string()),
                        });
                // A route stays in the table with no next hop when one of its
                // paths cannot be lowered, so its packets are unknown and do
                // not fall to a shorter prefix.
                let problem = if let Some(why) = &vxlan_problem {
                    Some(why.as_str())
                } else if rows
                    .iter()
                    .any(|r| matches!(r.protocol, RouteProtocol::Hsrp | RouteProtocol::Vrrp))
                {
                    Some("route of a gateway group not active on this switch")
                } else {
                    None
                };
                if let Some(why) = problem {
                    self.note(format!("route {prefix} in VRF {vrf}, {why}"));
                    t.insert(p, Route::new(kind, Vec::new(), spans));
                    continue;
                }
                let mut hops = Vec::new();
                let Some(parsed) = rows
                    .iter()
                    .map(|r| path_of(r, vrf, names))
                    .collect::<Option<Vec<_>>>()
                else {
                    self.note(format!("route {prefix} in VRF {vrf}, invalid gateway"));
                    t.insert(p, Route::new(kind, Vec::new(), spans));
                    continue;
                };
                let mut paths = Vec::new();
                for (path, tun) in parsed.into_iter().zip(&tunnelled) {
                    if tun.is_some()
                        && let super::vxlan::Plan::Exact(tunnel) = vx.tunnel
                    {
                        hops.push(hop(self, &tunnel.nve, path.gateway));
                    } else {
                        paths.push(path);
                    }
                }
                let through = through_default(Origin::Collected, vx.rules);
                match vx.resolver.resolve(vrf, &paths, through) {
                    Ok((found, more)) => {
                        hops.extend(found.iter().map(|h| hop(self, &h.interface, h.gateway)));
                        let mut all = spans;
                        all.extend(more);
                        t.insert(p, Route::new(kind, hops, all).with_discard(discard));
                    }
                    Err(u) => {
                        self.note(format!("route {prefix} in VRF {vrf}, {}", u.why));
                        let mut all = spans;
                        all.extend(u.spans);
                        t.insert(p, Route::unknown(kind, u.reason, all));
                    }
                }
            }
        }
        let mut owners = Vec::new();
        let mut locals = Vec::new();
        let mut local = |prefix, route| locals.push((prefix, route));
        let local_route = |name: &str, span| {
            let mut spans = vec![span];
            spans.extend_from_slice(self.channels.spans(name));
            Route::new(RouteKind::Local, Vec::new(), spans)
        };
        for i in active.iter().filter(|i| vrf_of(i) == vrf) {
            for a in &i.addresses {
                if let Some((ip, _)) = iface_addr(&a.prefix) {
                    owners.push((Prefix::host(ip), i.name.as_str(), self.span(a.lines)));
                    local(Prefix::host(ip), local_route(&i.name, self.span(a.lines)));
                }
            }
        }
        for (a, spans) in vips {
            local(
                Prefix::host(*a),
                Route::new(RouteKind::Local, Vec::new(), spans.clone()),
            );
        }
        // A missing IPv6 route table leaves transit unresolved. The
        // active port still owns its configured global unicast addresses.
        for i in active.iter().filter(|i| vrf_of(i) == vrf) {
            for (ip, _, lines) in ipv6_addresses(i) {
                owners.push((Prefix::host(ip), i.name.as_str(), self.span(lines)));
                local(Prefix::host(ip), local_route(&i.name, self.span(lines)));
            }
        }
        // The unknown `::/0` of `unread_fib` stays in a VRF with an unread row.
        if unread.is_empty() && !v6 {
            let v6: Prefix = "::/0".parse().expect("a valid prefix");
            let span = self
                .cfg
                .vrfs
                .get(vrf)
                .map_or_else(|| self.first_line(), |lines| self.span(*lines));
            t.insert(
                v6,
                Route::unknown_with(
                    RouteKind::Static,
                    rsim_core::ReasonCode::NotCollected,
                    TABLE_NOT_COLLECTED,
                    vec![span],
                ),
            );
        }
        // A scenario pass writes no guard row. A secondary lookup (`!guard`,
        // such as the VXLAN underlay) marks its routes without emitting
        // duplicate guard rows or IGP inputs.
        self.channels.attach_svis(vx.pass);
        let withdrawals = if (collected || v6) && unread.is_empty() {
            self.guard(
                &mut t,
                locals,
                &owners,
                vrf,
                active,
                col,
                &selected_rows,
                names,
                next,
                vx,
                guard,
                collected,
            )
        } else {
            for (p, r) in locals {
                t.insert(p, r);
            }
            Default::default()
        };
        if let Some(paths) = vx.st.unread_paths.get(vrf) {
            for (&prefix, spans) in paths {
                let detail = vx
                    .st
                    .path_counts
                    .get(&(vrf.to_string(), prefix))
                    .map_or_else(
                        || "unreadable ROW_path".to_string(),
                        |(expected, count)| {
                            format!("ucast-nhops {expected}, selected ROW_path count {count}")
                        },
                    );
                self.note(format!("route {prefix} in VRF {vrf}: {detail}"));
                t.insert(
                    prefix,
                    Route::unknown(RouteKind::Static, detail, spans.clone()),
                );
            }
        }
        for default in ["0.0.0.0/0", "::/0"] {
            let all: Prefix = default.parse().expect("a valid prefix");
            if let Some(spans) = vx.st.unread_family(vrf, all.is_ipv4()) {
                let reason = "unreadable route table";
                self.note(format!("VRF {vrf}, {default}: {reason}"));
                let unknown = Route::unknown(RouteKind::Static, reason, spans.clone());
                // An unidentified prefix can supersede any nonlocal route.
                for (prefix, route) in t.entries() {
                    if prefix.is_ipv4() == all.is_ipv4() && route.kind != RouteKind::Local {
                        t.insert(prefix, unknown.clone());
                    }
                }
                t.insert(all, unknown);
            }
        }
        self.channels.apply(&mut t, vx.pass, &owners, &withdrawals);
        t
    }

    /// The connected routes and the static routes of the config of a VRF,
    /// with the connected routes of the IPv6 addresses when `v6` is true.
    fn config_candidates(
        &mut self,
        vrf: &str,
        active: &[Interface],
        names: &Names,
        next: &str,
        v6: bool,
    ) -> Vec<Candidate> {
        let hop = |l: &L, iface: &str, gw: Option<IpAddr>| RouteNextHop {
            interface: InterfaceId::new(iface),
            gateway: gw,
            next: l.id(next),
        };
        let mut out = Vec::new();
        for i in active.iter().filter(|i| vrf_of(i) == vrf) {
            for a in &i.addresses {
                if let Some((ip, len)) = iface_addr(&a.prefix)
                    && len < 32
                {
                    out.push(Candidate::new(
                        Prefix::new(ip, len),
                        PLATFORM.distance(rsim_routing::Origin::Connected),
                        Route::new(
                            RouteKind::Connected,
                            vec![hop(self, &i.name, None)],
                            vec![self.span(a.lines)],
                        ),
                    ));
                }
            }
            for (ip, len, lines) in ipv6_addresses(i).filter(|a| v6 && a.1 < 128) {
                out.push(Candidate::new(
                    Prefix::new(ip, len),
                    PLATFORM.distance(rsim_routing::Origin::Connected),
                    Route::new(
                        RouteKind::Connected,
                        vec![hop(self, &i.name, None)],
                        vec![self.span(lines)],
                    ),
                ));
            }
        }
        for r in self.cfg.static_routes.clone() {
            if r.vrf != vrf || (!v6 && r.prefix.contains(':')) {
                continue;
            }
            // Cisco NX-OS treats administrative distance 255 as untrusted and
            // never installs the static route in the RIB.
            if r.preference == u8::MAX {
                continue;
            }
            let span = vec![self.span(r.lines)];
            let Ok(p) = r.prefix.parse::<Prefix>() else {
                self.note(format!("static route {}: prefix not valid", r.prefix));
                continue;
            };
            let gw = r.next_hop.as_deref().and_then(|g| g.parse::<IpAddr>().ok());
            let iface = r.interface.clone().map(|i| names.resolve(&i));
            let mut cand = if !r.unhandled.is_empty() || (iface.is_none() && gw.is_none()) {
                self.note(format!(
                    "static route {} in VRF {vrf}, next hop not known",
                    r.prefix
                ));
                Candidate::new(
                    p,
                    r.preference,
                    Route::unknown(
                        RouteKind::Static,
                        format!("static route {p} in VRF {vrf}, next hop not known"),
                        span,
                    ),
                )
            } else if r
                .interface
                .as_deref()
                .is_some_and(|i| i.eq_ignore_ascii_case("null0"))
            {
                Candidate::new(
                    p,
                    r.preference,
                    Route::new(RouteKind::Null, Vec::new(), span),
                )
            } else if let Some(i) = iface {
                if active.iter().any(|a| a.name == i) {
                    Candidate::new(
                        p,
                        r.preference,
                        Route::new(RouteKind::Static, vec![hop(self, &i, gw)], span),
                    )
                } else if self
                    .cfg
                    .interfaces
                    .iter()
                    .any(|x| x.name == i && (!x.addresses.is_empty() || !x.ipv6.is_empty()))
                {
                    continue;
                } else {
                    Candidate::new(
                        p,
                        r.preference,
                        Route::unknown(
                            RouteKind::Static,
                            format!("static route {p} in VRF {vrf}, interface {i} not lowered"),
                            span,
                        ),
                    )
                }
            } else {
                Candidate::via(
                    p,
                    r.preference,
                    RouteKind::Static,
                    gw.into_iter().collect(),
                    span,
                )
            };
            cand.tag = r.tag;
            out.push(cand);
        }
        out
    }

    /// The RIB guard of a VRF: the computed route table of the connected,
    /// static, local, OSPFv2 and BGP routes against the collected route
    /// table `t`, whose routes it marks. With the IPv6 route tables in the
    /// snapshot, the IPv6 addresses give connected and local routes, and the
    /// IPv6 static routes and the OSPFv3 routes are candidates. The notes of
    /// the static routes are not kept, as the device forwards on `t`. A VRF with
    /// no BGP routes from the calculation keeps its collected BGP routes not
    /// computed. A collected BGP host route of a VRF with a layer 3 VNI that
    /// the calculation does not give is not computed with the reason
    /// [`EVPN_HOST_NOT_COMPUTED`] when it has a VXLAN path or is inside a
    /// subnet of `stretched`, and no tunnel end of the twin advertises an
    /// EVPN MAC/IP route of its address (`VrfBgp::hosts`). An EVPN IP prefix route that the VRF imports goes through
    /// the NVE interface to each tunnel end of its paths, and is unknown when
    /// the tunnel end of the switch or the layer 3 VNI of the VRF is not
    /// lowered.
    #[allow(clippy::too_many_arguments)]
    fn guard(
        &mut self,
        t: &mut Fib,
        locals: Vec<(Prefix, Route)>,
        owners: &[(Prefix, &str, SourceSpan)],
        vrf: &str,
        active: &[Interface],
        col: &Collected,
        selected_rows: &[&crate::collected::RouteRow],
        names: &Names,
        next: &str,
        vx: &Vx<'_>,
        record: bool,
        v4: bool,
    ) -> crate::bundles::Withdrawals {
        let (pass, bgp) = (vx.pass, vx.bgp.get(vrf).cloned());
        let notes = self.out.notes.len();
        let v6 = ipv6_table(vx.st, col, vrf);
        let mut cands = self.config_candidates(vrf, active, names, next, v6);
        self.out.notes.truncate(notes);
        for i in active.iter().filter(|i| vrf_of(i) == vrf) {
            for a in &i.addresses {
                if let Some((ip, _)) = iface_addr(&a.prefix) {
                    cands.push(Candidate::new(
                        Prefix::host(ip),
                        PLATFORM.distance(rsim_routing::Origin::Connected),
                        Route::new(RouteKind::Local, Vec::new(), vec![self.span(a.lines)]),
                    ));
                }
            }
            for (ip, _, lines) in ipv6_addresses(i).filter(|_| v6) {
                cands.push(Candidate::new(
                    Prefix::host(ip),
                    PLATFORM.distance(rsim_routing::Origin::Connected),
                    Route::new(RouteKind::Local, Vec::new(), vec![self.span(lines)]),
                ));
            }
        }
        let ospf = OspfRoutes::of(col.ospf.as_ref(), vrf, PLATFORM);
        let interface_of = |gw: IpAddr| {
            active
                .iter()
                .filter(|i| vrf_of(i) == vrf)
                .find(|i| {
                    i.addresses.iter().any(|a| {
                        iface_addr(&a.prefix)
                            .is_some_and(|(ip, len)| len < 32 && Prefix::new(ip, len).contains(gw))
                    })
                })
                .map(|i| i.name.clone())
        };
        let next_id = self.id(next);
        let hop = |iface: &str, gw: Option<IpAddr>| RouteNextHop {
            interface: InterfaceId::new(iface),
            gateway: gw,
            next: next_id.clone(),
        };
        let mut igp = cands.clone();
        igp.extend(ospf.candidates(PLATFORM, true, &hop, &interface_of));
        cands.extend(ospf.candidates(PLATFORM, v6, &hop, &interface_of));
        if let Some(b) = &bgp {
            cands.extend(b.candidates.iter().cloned());
            cands.extend(overlay_candidates(b, vrf, vx.tunnel, &hop));
        }
        let observed = |p: Prefix| if p.is_ipv4() { v4 } else { v6 };
        cands.retain(|c| observed(c.prefix));
        // A VRF with no static route of the config in a family takes its
        // collected static routes of that family as inputs.

        let no_statics = |ipv4: bool| {
            !self
                .cfg
                .static_routes
                .iter()
                .any(|r| r.vrf == vrf && r.prefix.contains(':') != ipv4)
        };
        // A host route of a VRF with a layer 3 VNI with a VXLAN path or
        // inside a subnet of `stretched`, which the BGP calculation does not
        // give and no tunnel end of the twin advertises, is an EVPN MAC-IP
        // host route of a host with no entry in the twin.
        let subnets = stretched(self.cfg, vrf, active, v6);
        let vxlan: BTreeSet<&str> = vx
            .st
            .vxlan_paths
            .keys()
            .filter(|(v, _, _)| v == vrf)
            .map(|(_, p, _)| p.as_str())
            .collect();
        // A collected host route describes the base. If the base computed
        // that route, losing its last advertisement is a withdrawal. The
        // scenario guard still requires a matching base before using it.
        let base = match pass {
            crate::scenario::Pass::Scenario(s) => s.base.get(vrf),
            _ => None,
        };
        let evpn_host = |p: Prefix, text: &str, b: &crate::bgp_build::VrfBgp| {
            let max = if p.is_ipv4() { 32 } else { 128 };
            self.cfg.vrf_vnis.contains_key(vrf)
                && p.len() == max
                && (vxlan.contains(text) || subnets.iter().any(|s| s.contains(p.addr())))
                && !b.hosts.contains(&p)
                && !b.candidates.iter().any(|c| c.prefix == p)
                && !b.overlay.iter().any(|o| o.prefix == p)
                && !base.is_some_and(|v| {
                    v.routes
                        .get(&p)
                        .is_some_and(|r| matches!(r.class, rsim_guard::Class::Compared))
                        && v.computed.get(&p).is_some_and(|r| {
                            r.kind == RouteKind::Learned(rsim_functions::RouteProtocol::Bgp)
                        })
                })
        };
        let mut routes = BTreeMap::new();
        for &r in selected_rows {
            let Some(p) = r.prefix.value() else {
                continue;
            };
            if !observed(p) {
                continue;
            }
            routes.entry(p).or_insert_with(|| {
                if super::profile::protocol_word(r.protocol.as_str()).starts_with("ospf") {
                    rsim_guard::CollectedRoute {
                        protocol: r.protocol.to_string(),
                        class: ospf.class(p),
                        distance: None,
                    }
                } else if super::profile::protocol_word(r.protocol.as_str()) == "static"
                    && pass.seed_static(vrf, p, no_statics(p.is_ipv4()))
                {
                    rsim_guard::CollectedRoute {
                        protocol: r.protocol.to_string(),
                        class: rsim_guard::Class::Seeded,
                        distance: None,
                    }
                } else if super::profile::protocol_word(r.protocol.as_str()) == "bgp"
                    && let Some(b) = &bgp
                {
                    let class = if evpn_host(p, &r.prefix.text(), b) {
                        rsim_guard::Class::NotComputed(EVPN_HOST_NOT_COMPUTED.to_string())
                    } else {
                        b.class(p)
                    };
                    rsim_guard::CollectedRoute {
                        protocol: r.protocol.to_string(),
                        class,
                        distance: None,
                    }
                } else {
                    guard_route(r.protocol.as_str())
                }
            });
        }
        crate::guard::set_distances(
            &mut routes,
            selected_rows
                .iter()
                .copied()
                .filter_map(|r| Some((r.prefix.value()?, r.distance))),
        );
        let recursive_seeded = crate::guard::recursive_seeded(
            &routes,
            selected_rows.iter().copied().filter_map(|r| {
                Some((
                    r.prefix.value()?,
                    r.interface.is_some(),
                    r.next_hop.is_some(),
                ))
            }),
        );
        if record {
            let mut input = crate::guard::igp(igp, &routes, t, PLATFORM, vx.rules);
            if !v4 {
                input.cands.retain(|c| !c.prefix.is_ipv4());
                input.missing_ipv4 = Some(true);
            }
            self.out.igp.push((vrf.to_string(), input));
        }
        let outside = crate::guard::outside(&routes, t, PLATFORM, &cands);
        cands.extend(outside);
        let resolve = |cands: &[rsim_routing::Candidate]| {
            crate::guard::install_for_guard(
                cands.to_vec(),
                vx.rules,
                PLATFORM,
                selected_rows.iter().copied().filter_map(|r| {
                    let (d, m) = (r.distance.map(u64::from), r.metric.map(u64::from));
                    Some((r.prefix.value()?, d, m))
                }),
            )
        };
        let (mut computed, mut sides) = resolve(&cands);
        if cands.iter().any(|c| !c.gateways.is_empty()) {
            let backups = pass.recursive_backups(vrf, &computed, &sides);
            if !backups.is_empty() {
                cands.extend(backups);
                (computed, sides) = resolve(&cands);
            }
        }
        let backups = crate::scenario::collect_backups(col, vrf, hop);
        if record {
            crate::scenario::finish(
                pass,
                vrf,
                crate::scenario::ForwardingTable {
                    selected: t,
                    locals,
                    backups,
                },
                &routes,
                computed,
                &sides,
                &ospf,
                &recursive_seeded,
                vx.observed_rules,
                &mut self.out.guard,
                &mut self.out.base,
                &mut self.out.steady,
            );
        } else {
            let mut rows = Vec::new();
            let mut tables = Vec::new();
            crate::scenario::finish(
                pass,
                vrf,
                crate::scenario::ForwardingTable {
                    selected: t,
                    locals,
                    backups,
                },
                &routes,
                computed,
                &sides,
                &ospf,
                &recursive_seeded,
                vx.observed_rules,
                &mut rows,
                &mut tables,
                &mut crate::scenario::Steady::default(),
            );
            // A scenario pass takes the table of `scenario::fallback` for a
            // VRF with no tables in the base.
            if matches!(pass, crate::scenario::Pass::Base) {
                self.out.steady.never();
            }
        }
        crate::scenario::finish_imports(pass, bgp.as_ref(), t, &sides, PLATFORM);
        self.channels
            .withdrawals(pass, vrf, &cands, vx.rules, PLATFORM, owners)
    }
}

/// The routing defaults of NX-OS.
pub(crate) const PLATFORM: Platform = Platform::Nxos;

/// The guard class of a collected route of the `clientname` word `word`.
/// The connected, local and static routes are compared. Each other route is
/// not computed.
fn guard_route(word: &str) -> rsim_guard::CollectedRoute {
    let w = super::profile::protocol_word(word);
    let class = match w {
        "direct" | "local" | "static" => rsim_guard::Class::Compared,
        other => rsim_guard::Class::NotComputed(format!("{other} not computed")),
    };
    rsim_guard::CollectedRoute {
        protocol: word.to_string(),
        class,
        distance: None,
    }
}

fn active_paths(rows: &mut Vec<&crate::collected::RouteRow>) {
    rows.retain(|r| r.active != Some(false));
    if rows.iter().any(|r| null_path(r)) && rows.iter().any(|r| !null_path(r)) {
        let best = rows.iter().filter_map(|r| r.distance).min();
        rows.retain(|r| r.distance.is_none() || r.distance == best);
        rows.sort_by_key(|r| null_path(r));
    }
}

fn null_path(r: &crate::collected::RouteRow) -> bool {
    r.interface
        .as_deref()
        .is_some_and(|i| i.eq_ignore_ascii_case("null0"))
}

/// The path of a collected route row: its interface, and its next hop with
/// the VRF of a `%vrf` suffix that names another VRF. A connected row has
/// no next hop.
fn path_of(r: &crate::collected::RouteRow, vrf: &str, names: &Names) -> Option<Path> {
    let hop = r.next_hop.as_ref().map(Typed::text);
    let (gateway, other) = match hop.as_deref() {
        Some(g) if r.protocol != RouteProtocol::Direct => {
            let (addr, suffix) = match g.split_once('%') {
                Some((a, v)) => (a, Some(v)),
                None => (g, None),
            };
            (
                Some(addr.parse().ok()?),
                suffix.filter(|v| *v != vrf).map(str::to_string),
            )
        }
        _ => (None, None),
    };
    Some(Path {
        interface: r.interface.as_deref().map(|i| names.resolve(i)),
        gateway,
        vrf: other,
    })
}

/// The rules of the device for a next hop whose longest match is a default
/// route, from the static routes of `cfg` and the selected route rows of
/// `col` ([`crate::resolve::observed_rules`]). A VRF with a route row that
/// is not read gives no evidence.
fn observed_rules(cfg: &Config, col: &Collected) -> rsim_routing::DefaultRules {
    let hops: Vec<crate::resolve::StaticHop> = cfg
        .static_routes
        .iter()
        .filter_map(|s| s.static_hop())
        .collect();
    let mut by_prefix: BTreeMap<(&str, Prefix), Vec<&crate::collected::RouteRow>> = BTreeMap::new();
    for r in col.routes.iter().filter(|r| r.selected) {
        if let Some(p) = r.prefix.value() {
            by_prefix.entry((&*r.vrf, p)).or_default().push(r);
        }
    }
    let routes: Vec<crate::resolve::TableRoute> = by_prefix
        .iter()
        .map(|((vrf, prefix), rows)| crate::resolve::TableRoute {
            vrf: (*vrf).to_string(),
            prefix: *prefix,
            is_static: rows.iter().all(|r| r.protocol == RouteProtocol::Static),
            is_bgp: rows.iter().all(|r| r.protocol == RouteProtocol::Bgp),
            gateways: rows
                .iter()
                .filter_map(|r| r.next_hop.as_ref()?.value())
                .collect(),
        })
        .collect();
    crate::resolve::observed_rules(&hops, &routes, |v| col.unread_routes_of(v).is_empty())
}

/// The collected routes of each VRF for the resolution of a next hop: a
/// local route, a discard route, the route of a gateway group and a route
/// with a VXLAN path give no next hop.
fn resolver(col: &Collected, names: &Names, st: &super::state::State) -> Resolver {
    let mut by: BTreeMap<(&str, String), Vec<&crate::collected::RouteRow>> = BTreeMap::new();
    for r in col.routes.iter().filter(|r| r.selected) {
        by.entry((&r.vrf, r.prefix.text())).or_default().push(r);
    }
    let mut out = Resolver::new();
    for (vrf, spans) in col.unread_route_vrfs() {
        out.unknown_vrf(&vrf, spans);
    }
    for ((vrf, prefix), mut rows) in by {
        let Ok(p) = prefix.parse::<Prefix>() else {
            continue;
        };
        if let Some(spans) = st.unread_family(vrf, p.is_ipv4()) {
            out.add(vrf, p, Target::Unknown, spans.clone());
            continue;
        }
        let spans: Vec<SourceSpan> = rows.iter().map(|r| r.span.clone()).collect();
        active_paths(&mut rows);
        let tunnelled = rows.iter().any(|r| {
            r.next_hop.as_ref().is_some_and(|g| {
                st.vxlan_paths
                    .contains_key(&(vrf.to_string(), prefix.to_string(), g.text()))
            })
        });
        let target = if rows.is_empty() {
            Target::Unknown
        } else if rows[0].protocol == RouteProtocol::Local {
            Target::Local
        } else if rows.iter().all(|r| null_path(r)) {
            Target::Null
        } else if rows.iter().any(|r| null_path(r))
            || tunnelled
            || rows
                .iter()
                .any(|r| matches!(r.protocol, RouteProtocol::Hsrp | RouteProtocol::Vrrp))
        {
            Target::Unknown
        } else {
            rows.iter()
                .map(|r| path_of(r, vrf, names))
                .collect::<Option<Vec<_>>>()
                .map_or(Target::Unknown, Target::Paths)
        };
        out.add(vrf, p, target, spans);
    }
    for (&ipv4, gaps) in &st.unread_families {
        let all: Prefix = if ipv4 { "0.0.0.0/0" } else { "::/0" }
            .parse()
            .expect("a valid prefix");
        for (vrf, spans) in gaps {
            if vrf.is_empty() {
                for row in &col.routes {
                    out.add(&row.vrf, all, Target::Unknown, spans.clone());
                }
            } else {
                out.add(vrf, all, Target::Unknown, spans.clone());
            }
        }
    }
    for (vrf, paths) in &st.unread_paths {
        for (&prefix, spans) in paths {
            out.add(vrf, prefix, Target::Unknown, spans.clone());
        }
    }
    out
}

/// The EVPN routes that a VRF imports, as routes to the NVE interface with
/// each tunnel end as the gateway. A VRF with no layer 3 VNI and a tunnel end
/// that is not lowered give unknown routes.
fn overlay_candidates(
    b: &crate::bgp_build::VrfBgp,
    vrf: &str,
    tunnel: &super::vxlan::Plan,
    hop: &dyn Fn(&str, Option<IpAddr>) -> RouteNextHop,
) -> Vec<Candidate> {
    let tunnel = match tunnel {
        super::vxlan::Plan::Exact(x) if x.l3.contains_key(vrf) => Ok(x),
        super::vxlan::Plan::Exact(_) => Err("EVPN route in a VRF with no layer 3 VNI".to_string()),
        _ => Err("EVPN route, tunnel end not lowered".to_string()),
    };
    b.overlay
        .iter()
        .map(|o| {
            let route = match &tunnel {
                Ok(x) => Route::new(
                    RouteKind::Learned(rsim_functions::RouteProtocol::Bgp),
                    o.tunnel_ends
                        .iter()
                        .map(|e| hop(&x.nve, Some(*e)))
                        .collect(),
                    o.spans.clone(),
                ),
                Err(why) => Route::unknown(
                    RouteKind::Learned(rsim_functions::RouteProtocol::Bgp),
                    why.clone(),
                    o.spans.clone(),
                ),
            };
            Candidate::new(o.prefix, o.distance, route)
        })
        .collect()
}

/// True if the snapshot holds the section `rib_ipv6` and the VRF has an
/// IPv6 route row or a VRF row in that section.
fn ipv6_table(st: &super::state::State, col: &Collected, vrf: &str) -> bool {
    st.ipv6_routes
        && (st.rib_ipv6_vrfs.contains(vrf)
            || col
                .routes
                .iter()
                .any(|r| *r.vrf == *vrf && r.prefix.text().contains(':')))
}
