//! The OSPF routes of a VRF for the install stage and for the RIB guard.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use rsim_core::Prefix;
use rsim_functions::{Route, RouteKind, RouteNextHop, RouteProtocol};
use rsim_routing::bgp::OspfRouteType;
use rsim_routing::ospf::build::{ProcessKey, RouterInput};
use rsim_routing::ospf::{
    Body, Calculation, Database, GapReach, LinkKind, LsaType, OspfProfile, PathType, RouterId,
    Version, compute, compute_all, mask_len, threads_for,
};
use rsim_routing::{Candidate, Platform};

use super::DeviceOspf;

/// The OSPF calculations of one VRF, for each version: the calculations, or
/// the reason that the version is not computed. The clones of a value share
/// its calculations.
#[derive(Clone)]
pub struct OspfRoutes(Arc<Routes>);

type MissingRoutes = BTreeMap<Prefix, (String, Vec<rsim_core::SourceSpan>)>;

struct Routes {
    missing: BTreeMap<Version, MissingRoutes>,
    /// Prefixes present in the OSPF LSDBs of each version that have no
    /// computed route and are covered by a wide gap (`All`, `FromCost`,
    /// `InterArea`, `External`, or `Adjacency`). Used in scenarios to prevent
    /// newly added OSPF prefixes from silently falling through to a less
    /// specific route on a router with an incomplete OSPF calculation.
    wide_missing: BTreeMap<Version, MissingRoutes>,
    /// All prefixes present in non-expired LSAs of the OSPF databases of this
    /// VRF (regardless of whether SPF succeeded).
    lsdb_prefixes: BTreeSet<Prefix>,
    by_version: BTreeMap<Version, Result<Vec<Calculation>, String>>,
    /// The process of each calculation of `by_version`, in its order.
    processes: BTreeMap<Version, Vec<String>>,
    /// The calculation and the route of each prefix of each computed
    /// version, in the order of the calculations.
    by_prefix: BTreeMap<Version, BTreeMap<Prefix, Vec<(usize, usize)>>>,
}

const KIND: RouteKind = RouteKind::Learned(RouteProtocol::Ospf);

/// The process and the route type of a computed route, or the reason why
/// the route is unknown.
pub type RouteType = Result<(String, OspfRouteType), String>;

/// The OSPF routes of a [`DeviceOspf`] by VRF and platform. Equality and the
/// debug form ignore the cache.
#[derive(Clone, Default)]
pub(crate) struct Cache(Arc<Mutex<BTreeMap<(String, Platform), OspfRoutes>>>);

impl PartialEq for Cache {
    fn eq(&self, _: &Cache) -> bool {
        true
    }
}

impl Eq for Cache {}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cache")
    }
}

impl Cache {
    /// True if `self` and `other` are clones of one cache.
    pub(crate) fn shared(&self, other: &Cache) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn get(&self, vrf: &str, platform: Platform) -> Option<OspfRoutes> {
        let held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        held.get(&(vrf.to_string(), platform)).cloned()
    }

    fn put(&self, vrf: String, platform: Platform, routes: OspfRoutes) {
        let mut held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        held.insert((vrf, platform), routes);
    }
}

/// The databases of each version of a VRF with their router IDs, or the
/// reason that the version is not computed.
type Plan<'a> = Vec<(Version, Result<Vec<(&'a Database, RouterId)>, String>)>;

/// The plan of the calculations of a VRF. A version whose sections are not
/// read in full, a version with no database of the VRF, or a database with
/// no router ID, is not computed.
fn plan<'a>(ospf: Option<&'a DeviceOspf>, vrf: &str) -> Plan<'a> {
    [Version::V2, Version::V3]
        .into_iter()
        .map(|v| {
            let r = match ospf {
                None => Err(format!("{} not collected", v.name())),
                Some(o) if o.complete(v, vrf) => {
                    let dbs: Vec<_> = o.of(v, vrf).collect();
                    if dbs.is_empty() {
                        Err("no OSPF database of the VRF".to_string())
                    } else {
                        dbs.into_iter()
                            .map(|db| {
                                db.router_id
                                    .map(|id| (db, id))
                                    .ok_or_else(|| format!("{} router ID not known", v.name()))
                            })
                            .collect()
                    }
                }
                Some(_) => Err(format!("{} database not read in full", v.name())),
            };
            (v, r)
        })
        .collect()
}

/// Prefixes advertised by non-expired LSAs in `db`, optionally filtered by
/// gap reach (`All`/`FromCost`/`Adjacency`, `InterArea`, or `External`).
fn db_prefixes(
    db: &Database,
    reach: &GapReach,
    gap_area: Option<rsim_routing::ospf::AreaId>,
) -> Vec<(Prefix, rsim_core::SourceSpan)> {
    prefixes_matching(db, reach, gap_area, false)
}

/// Cost evidence for a single flooding area. The key distinguishes parallel
/// links of one advertiser, including OSPFv3 interface IDs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct MetricKey {
    lsa: rsim_routing::ospf::LsaKey,
    kind: LinkKind,
    id: std::net::Ipv4Addr,
    data: Option<std::net::Ipv4Addr>,
    interface: Option<u32>,
    neighbor: Option<u32>,
}

impl MetricKey {
    fn new(lsa: rsim_routing::ospf::LsaKey, link: &rsim_routing::ospf::RouterLink) -> Self {
        Self {
            lsa,
            kind: link.kind,
            id: link.id,
            data: link.data,
            interface: link.interface_id,
            neighbor: link.neighbor_interface_id,
        }
    }
}

type Metrics = BTreeMap<MetricKey, u32>;

fn metrics(db: &Database, area: rsim_routing::ospf::AreaId) -> Metrics {
    let mut out = Metrics::new();
    for lsa in db
        .iter_lsas()
        .filter(|l| !l.expired() && l.area == Some(area))
    {
        if let Body::Router { links } = &lsa.body {
            for link in links {
                out.insert(MetricKey::new(lsa.key(), link), link.metric);
            }
        }
    }
    out
}

/// Each distinct collected set of conflicting metrics is a separate
/// hypothesis. Never compose conflicting observations into a third graph.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct CostGuard {
    base: Metrics,
    alternatives: BTreeSet<Metrics>,
    pub(crate) incomplete: bool,
}

impl CostGuard {
    pub(crate) fn compare(
        &mut self,
        area: rsim_routing::ospf::AreaId,
        configured: &Database,
        observed: &Database,
    ) {
        let base = metrics(configured, area);
        let mut delta = metrics(observed, area);
        delta.retain(|key, cost| base.get(key).is_some_and(|old| *old != *cost));
        if !self.incomplete {
            self.incomplete = !replayable(configured, observed, &base);
        }
        if !delta.is_empty() {
            self.base = base;
            self.alternatives.insert(delta);
        }
    }
}

/// A stub-only router from outside the configured graph has no reciprocal
/// adjacency. Removing it and restoring the configured metrics must account
/// for every discrepancy before using a link-cut proof.
fn replayable(configured: &Database, observed: &Database, base: &Metrics) -> bool {
    if configured.version != Version::V2
        || configured.router_id != observed.router_id
        || [configured, observed].iter().any(|db| {
            !db.gaps.is_empty() || !db.own_gaps.is_empty() || db.conflicts().next().is_some()
        })
    {
        return false;
    }
    let mut normalized = observed.clone();
    normalized.materialize_lsas();
    normalized.lsas.retain(|key, lsa| {
        let Body::Router { links } = &lsa.body else {
            return true;
        };
        key.adv_router != key.lsid
            || links.iter().any(|link| link.kind != LinkKind::Stub)
            || configured
                .iter_lsas()
                .any(|l| l.adv_router == key.adv_router)
    });
    apply_metrics(&mut normalized, base);
    rsim_guard::ospf::compare_databases(configured, &normalized)
        .iter()
        .all(|row| row.category == rsim_guard::ospf::Category::Match)
}

fn apply_metrics(db: &mut Database, changes: &Metrics) {
    db.materialize_lsas();
    for (&key, lsa) in &mut db.lsas {
        if let Body::Router { links } = &mut lsa.body {
            for link in links {
                if let Some(cost) = changes.get(&MetricKey::new(key, link)) {
                    link.metric = *cost;
                }
            }
        }
    }
}

/// Compare complete SPF results on the surviving graph. Keep each observer's
/// metrics together. An absent route in both worlds is a proven withdrawal.
/// A missing network LSA or another unsupported difference keeps the guard.
pub(crate) fn check_link_cuts(
    devices: &mut BTreeMap<String, crate::scenario::DeviceScenario>,
    input: &BTreeMap<String, RouterInput>,
    built: &BTreeMap<ProcessKey, &Database>,
) {
    for ((device, vrf, version, process), &db) in built {
        let (Some(scenario), Some(router), Some(root)) =
            (devices.get_mut(device), input.get(device), db.router_id)
        else {
            continue;
        };
        let mut scopes = scenario.ospf_differs.iter().filter(|(v, _)| v == vrf);
        // Only a single process's AS scope and its one area can be
        // discharged together. Leave any unqualified scope in force.
        let (Some((_, Some(as_scope))), Some((_, Some(scope))), None) =
            (scopes.next(), scopes.next(), scopes.next())
        else {
            continue;
        };
        if as_scope.process != scope.process
            || as_scope.area.is_some()
            || scope.area.is_none()
            || !scope
                .process
                .as_ref()
                .is_some_and(|(v, p)| v == version && p == process)
            || scope.costs.incomplete
            || !db.gaps.is_empty()
            || !db.own_gaps.is_empty()
        {
            continue;
        }
        let profile = OspfProfile::of(router.platform);
        let mut conflicts = BTreeSet::new();
        let routes = |db: &Database| {
            compute(db, root, &profile)
                .routes
                .into_iter()
                .map(|r| (r.prefix, r))
                .collect::<BTreeMap<_, _>>()
        };
        if !scope.costs.alternatives.is_empty() {
            let primary = routes(db);
            for delta in &scope.costs.alternatives {
                let mut trial = db.clone();
                apply_metrics(&mut trial, delta);
                let other = routes(&trial);
                conflicts.extend(
                    primary
                        .keys()
                        .chain(other.keys())
                        .filter(|p| primary.get(p) != other.get(p))
                        .copied(),
                );
            }
        }
        Arc::make_mut(&mut scenario.ospf_cut_conflicts).insert(vrf.clone(), conflicts);
    }
}

/// Test cost disagreements on a private rebuild of the edited graph. An
/// ABR can change a summary even if the receiving router has no changed
/// links. Only the conflicting winners are returned to the forwarding
/// guard. No alternate route or LSA is installed in the scenario.
pub(crate) fn check_costs(
    devices: &mut BTreeMap<String, crate::scenario::DeviceScenario>,
    input: &BTreeMap<String, RouterInput>,
    built: &BTreeMap<ProcessKey, &Database>,
) {
    // All members of the same flooding area share one set of observations.
    let mut groups = BTreeMap::new();
    for (device, scenario) in devices.iter() {
        for (vrf, scope) in scenario.ospf_differs.iter() {
            let Some(scope) = scope else {
                continue;
            };
            let (Some((version, process)), Some(area)) = (&scope.process, scope.area) else {
                continue;
            };
            if !scope.costs.alternatives.is_empty() {
                groups
                    .entry((area, scope.costs.clone()))
                    .or_insert_with(Vec::new)
                    .push((device.clone(), vrf.clone(), *version, process.clone()));
            }
        }
    }
    for ((area, guard), members) in groups {
        let area_dbs: Vec<_> = members
            .iter()
            .filter_map(|key| built.get(key).map(|db| (key, *db)))
            .collect();
        if !area_dbs.iter().any(|(_, db)| {
            metrics(db, area)
                .iter()
                .any(|(key, value)| guard.base.get(key).is_some_and(|cost| value < cost))
        }) {
            continue;
        }
        for delta in &guard.alternatives {
            let mut probe = input.clone();
            let mut adjusted = false;
            for (key, db) in &area_dbs {
                let Some(root) = db.router_id else {
                    continue;
                };
                let Some(router) = probe.get_mut(&key.0) else {
                    continue;
                };
                let Some(process) = router
                    .config
                    .processes
                    .iter_mut()
                    .find(|p| p.vrf == key.1 && p.version == key.2 && p.process == key.3)
                else {
                    continue;
                };
                for (metric, cost) in delta {
                    if metric.lsa.adv_router != root {
                        continue;
                    }
                    // The configuration of the scenario takes precedence
                    // where its cost has changed since the base.
                    let Some(link) = db.interfaces.iter().find(|f| {
                        f.area == Some(area)
                            && f.cost.as_ref() == guard.base.get(metric)
                            && metric.on(f)
                    }) else {
                        continue;
                    };
                    if let Some(iface) = process
                        .interfaces
                        .iter_mut()
                        .find(|i| i.name == link.name && i.area == area)
                    {
                        iface.cost = Some(*cost);
                        adjusted = true;
                    }
                }
            }
            if !adjusted {
                continue;
            }
            let alternate = rsim_routing::ospf::build::build(&probe);
            for (key, db) in built {
                let Some(scenario) = devices.get_mut(&key.0) else {
                    continue;
                };
                if !scenario.ospf_differs.iter().any(|(vrf, s)| {
                    vrf == &key.1
                        && s.as_ref().is_some_and(|scope| {
                            scope
                                .process
                                .as_ref()
                                .is_some_and(|(version, name)| *version == key.2 && name == &key.3)
                        })
                }) {
                    continue;
                }
                let (Some(root), Some(other), Some(router)) = (
                    db.router_id,
                    alternate.databases.get(key),
                    input.get(&key.0),
                ) else {
                    continue;
                };
                let profile = OspfProfile::of(router.platform);
                let primary = compute(db, root, &profile);
                let trial = compute(other, root, &profile);
                let by_prefix: BTreeMap<_, _> =
                    trial.routes.iter().map(|r| (r.prefix, r)).collect();
                for route in &primary.routes {
                    if matches!(route.path_type, PathType::IntraArea | PathType::InterArea)
                        && by_prefix.get(&route.prefix).is_none_or(|other| {
                            other.next_hops != route.next_hops
                                || other.path_type != route.path_type
                                || other.unknown != route.unknown
                        })
                    {
                        Arc::make_mut(&mut scenario.ospf_cost_conflicts)
                            .entry(key.1.clone())
                            .or_default()
                            .insert(route.prefix);
                    }
                }
            }
        }
    }
}

impl MetricKey {
    fn on(&self, iface: &rsim_routing::ospf::Interface) -> bool {
        if let Some(id) = self.interface {
            return iface.interface_id == Some(id);
        }
        if self.kind == LinkKind::Stub {
            let Some(len) = self.data.and_then(mask_len) else {
                return false;
            };
            let network = Prefix::new(IpAddr::V4(self.id), len);
            return iface
                .address
                .is_some_and(|(ip, bits)| bits == Some(len) && network.contains(ip));
        }
        self.data
            .is_some_and(|address| iface.address.is_some_and(|(a, _)| a == IpAddr::V4(address)))
    }
}

/// A non-backbone area contributes its own networks to summary routes.
/// The backbone also carries summaries received from other areas.
pub(crate) fn summary_sources(
    db: &Database,
    area: rsim_routing::ospf::AreaId,
) -> impl Iterator<Item = Prefix> {
    prefixes_matching(db, &GapReach::All, Some(area), true)
        .into_iter()
        .map(|(prefix, _)| prefix)
}

fn prefixes_matching(
    db: &Database,
    reach: &GapReach,
    gap_area: Option<rsim_routing::ospf::AreaId>,
    summary: bool,
) -> Vec<(Prefix, rsim_core::SourceSpan)> {
    let mut out = Vec::new();
    for lsa in db.iter_lsas() {
        if lsa.expired() {
            continue;
        }
        if summary
            && (matches!(lsa.lsa_type, LsaType::External | LsaType::NssaExternal)
                || (lsa.lsa_type == LsaType::Summary
                    && !lsa.area.is_some_and(|a| a.is_unspecified())))
        {
            continue;
        }
        let area_match = gap_area.is_none() || lsa.area.is_none() || lsa.area == gap_area;
        let include = match reach {
            GapReach::All | GapReach::FromCost(_) | GapReach::Adjacency(_) => area_match,
            GapReach::InterArea => matches!(
                lsa.lsa_type,
                LsaType::Summary | LsaType::External | LsaType::NssaExternal
            ),
            GapReach::External => matches!(lsa.lsa_type, LsaType::External | LsaType::NssaExternal),
            GapReach::Prefixes(_) | GapReach::Import(_) => false,
        };
        if !include {
            continue;
        }
        match &lsa.body {
            Body::Router { links } => {
                for l in links {
                    if l.kind == LinkKind::Stub
                        && let Some(mask) = l.data
                        && let Some(len) = mask_len(mask)
                    {
                        out.push((Prefix::new(IpAddr::V4(l.id), len), lsa.span.clone()));
                    }
                }
            }
            Body::Network {
                mask: Some(mask), ..
            } => {
                if let Some(len) = mask_len(*mask) {
                    out.push((Prefix::new(IpAddr::V4(lsa.lsid), len), lsa.span.clone()));
                }
            }
            Body::Summary { prefix, .. } | Body::External { prefix, .. } => {
                out.push((*prefix, lsa.span.clone()));
            }
            Body::IntraAreaPrefix { prefixes, .. } => {
                for (prefix, _) in prefixes {
                    out.push((*prefix, lsa.span.clone()));
                }
            }
            _ => {}
        }
    }
    out
}

/// The OSPF routes of a plan, with the calculations of its databases from
/// `calcs` in the order of the plan.
fn assemble(
    ospf: Option<&DeviceOspf>,
    vrf: &str,
    plan: Plan<'_>,
    calcs: &mut impl Iterator<Item = Calculation>,
) -> OspfRoutes {
    let mut missing = BTreeMap::new();
    let mut wide_missing = BTreeMap::new();
    let mut lsdb_prefixes = BTreeSet::new();
    let mut by_version = BTreeMap::new();
    let mut processes = BTreeMap::new();
    let mut by_prefix = BTreeMap::new();
    for (v, r) in plan {
        if let Some(o) = ospf {
            processes.insert(v, o.of(v, vrf).map(|db| db.process.clone()).collect());
            for db in o.of(v, vrf) {
                for (p, _) in db_prefixes(db, &GapReach::All, None) {
                    lsdb_prefixes.insert(p);
                }
            }
        }
        let mut r = r.map(|dbs| {
            dbs.iter()
                .map(|_| {
                    calcs
                        .next()
                        .expect("a calculation for each database of the plan")
                })
                .collect::<Vec<Calculation>>()
        });
        if let Ok(list) = &mut r {
            let mut prefixes: BTreeMap<Prefix, Vec<(usize, usize)>> = BTreeMap::new();
            for (i, c) in list.iter().enumerate() {
                for (j, route) in c.routes.iter().enumerate() {
                    prefixes.entry(route.prefix).or_default().push((i, j));
                }
            }
            let gaps = missing.entry(v).or_insert_with(BTreeMap::new);
            let wide = wide_missing.entry(v).or_insert_with(BTreeMap::new);
            for (calc, db) in list.iter().zip(ospf.into_iter().flat_map(|o| o.of(v, vrf))) {
                for gap in &calc.gaps {
                    match &gap.reach {
                        GapReach::Prefixes(affected) => {
                            let spans: Vec<_> = db
                                .iter_lsas()
                                .chain(db.beyond.iter().flat_map(|store| store.lsas().values()))
                                .filter(|l| {
                                    l.lsa_type == LsaType::Router && l.adv_router == gap.lsid
                                })
                                .map(|l| l.span.clone())
                                .collect();
                            for prefix in affected {
                                if calc.route(*prefix).is_none() {
                                    gaps.entry(*prefix).or_insert_with(|| {
                                        (
                                            format!("{} database gap: {}", v.name(), gap.detail),
                                            spans.clone(),
                                        )
                                    });
                                }
                            }
                        }
                        GapReach::All
                        | GapReach::FromCost(_)
                        | GapReach::InterArea
                        | GapReach::External
                        | GapReach::Adjacency(_) => {
                            for (prefix, span) in db_prefixes(db, &gap.reach, gap.area) {
                                if calc.route(prefix).is_none() {
                                    wide.entry(prefix).or_insert_with(|| {
                                        (
                                            format!("{} database gap: {}", v.name(), gap.detail),
                                            vec![span],
                                        )
                                    });
                                }
                            }
                        }
                        GapReach::Import(_) => {}
                    }
                }
            }
            // A missing route in one process can compete with a route in another.
            if list.len() > 1 && !gaps.is_empty() {
                for (prefix, routes) in &prefixes {
                    let Some((why, spans)) = gaps.remove(prefix) else {
                        continue;
                    };
                    for &(i, j) in routes {
                        let route = &mut list[i].routes[j];
                        route.unknown.get_or_insert_with(|| why.clone());
                        route.spans.extend_from_slice(&spans);
                    }
                }
            }
            by_prefix.insert(v, prefixes);
        }
        by_version.insert(v, r);
    }
    OspfRoutes(Arc::new(Routes {
        missing,
        wide_missing,
        lsdb_prefixes,
        by_version,
        processes,
        by_prefix,
    }))
}

/// Computes the OSPF routes of each VRF of the databases of each device of
/// `devices` with its platform, on parallel threads, and keeps them in the
/// cache of the device for [`OspfRoutes::of`]. The databases of a device do
/// not change after the fill.
pub fn fill(devices: &[(&DeviceOspf, Platform)]) {
    let mut keys: Vec<(usize, String)> = Vec::new();
    for (i, (o, _)) in devices.iter().enumerate() {
        let vrfs: BTreeSet<&str> = o.databases.iter().map(|db| db.vrf.as_str()).collect();
        keys.extend(vrfs.into_iter().map(|vrf| (i, vrf.to_string())));
    }
    let plans: Vec<Plan<'_>> = keys
        .iter()
        .map(|(i, vrf)| plan(Some(devices[*i].0), vrf))
        .collect();
    let profiles: Vec<OspfProfile> = devices.iter().map(|(_, p)| OspfProfile::of(*p)).collect();
    let jobs: Vec<(&Database, RouterId, OspfProfile)> = keys
        .iter()
        .zip(&plans)
        .flat_map(|((i, _), plan)| {
            let profile = profiles[*i];
            plan.iter()
                .filter_map(|(_, r)| r.as_ref().ok())
                .flatten()
                .map(move |(db, id)| (*db, *id, profile))
        })
        .collect();
    let mut calcs = compute_all(&jobs, threads_for(jobs.len())).into_iter();
    for ((i, vrf), plan) in keys.into_iter().zip(plans) {
        let (o, platform) = devices[i];
        let routes = assemble(Some(o), &vrf, plan, &mut calcs);
        o.routes.put(vrf, platform, routes);
    }
}

impl OspfRoutes {
    /// The calculations of the databases of a VRF: the routes that
    /// [`fill`] keeps for the VRF and the platform, else a new calculation.
    /// A version whose sections are not read in full, a version with no
    /// database of the VRF, or a database with no router ID, is not
    /// computed.
    pub fn of(ospf: Option<&DeviceOspf>, vrf: &str, platform: Platform) -> OspfRoutes {
        if let Some(held) = ospf.and_then(|o| o.routes.get(vrf, platform)) {
            return held;
        }
        let profile = OspfProfile::of(platform);
        let plan = plan(ospf, vrf);
        let calcs: Vec<Calculation> = plan
            .iter()
            .filter_map(|(_, r)| r.as_ref().ok())
            .flatten()
            .map(|(db, id)| compute(db, *id, &profile))
            .collect();
        assemble(ospf, vrf, plan, &mut calcs.into_iter())
    }

    /// True when `a` and `b` share their calculations.
    pub fn shared(a: &OspfRoutes, b: &OspfRoutes) -> bool {
        Arc::ptr_eq(&a.0, &b.0)
    }

    /// The computed versions, each with its calculations and the routes of
    /// each prefix as indexes of a calculation and a route.
    #[allow(clippy::type_complexity)]
    fn computed(
        &self,
    ) -> impl Iterator<
        Item = (
            Version,
            &[Calculation],
            &BTreeMap<Prefix, Vec<(usize, usize)>>,
        ),
    > {
        self.0.by_version.iter().filter_map(|(v, r)| {
            let calcs = r.as_ref().ok()?;
            Some((*v, calcs.as_slice(), self.0.by_prefix.get(v)?))
        })
    }

    /// The process and route type of each OSPF candidate, or the reason
    /// they are unknown. Redistribution also reads the candidates for
    /// prefixes that a database gap leaves without a computed route.
    pub fn route_types(&self) -> Vec<(Prefix, RouteType)> {
        let mut out = Vec::new();
        for (v, calcs, by_prefix) in self.computed() {
            let names = self.0.processes.get(&v);
            for (prefix, (why, _)) in &self.0.missing[&v] {
                out.push((*prefix, Err(why.clone())));
            }
            for (prefix, list) in by_prefix {
                let t = match list.as_slice() {
                    [(i, j)] => {
                        let r = &calcs[*i].routes[*j];
                        match &r.unknown {
                            Some(why) => Err(why.clone()),
                            None if r.known_type().is_none() => {
                                Err(format!("OSPF route types differ for {prefix}"))
                            }
                            None => {
                                let nssa = r.lsa_type == Some(LsaType::NssaExternal);
                                let route_type = match (r.path_type, nssa) {
                                    (PathType::IntraArea | PathType::InterArea, _) => {
                                        OspfRouteType::Internal
                                    }
                                    (PathType::External1, false) => OspfRouteType::External1,
                                    (PathType::External2, false) => OspfRouteType::External2,
                                    (PathType::External1, true) => OspfRouteType::NssaExternal1,
                                    (PathType::External2, true) => OspfRouteType::NssaExternal2,
                                };
                                let name =
                                    names.and_then(|n| n.get(*i)).cloned().unwrap_or_default();
                                Ok((name, route_type))
                            }
                        }
                    }
                    _ => Err("more than one OSPF process gives the route".to_string()),
                };
                out.push((*prefix, t));
            }
        }
        out
    }

    /// The candidates of the computed OSPF routes. The OSPFv3 routes are
    /// candidates only with `v3`. A next hop with no interface takes the
    /// interface of `interface_of` its gateway. A route with a next hop whose
    /// interface is not known, that depends on a gap of the database, or
    /// whose prefix more than one calculation of its version gives, is
    /// unknown.
    pub fn candidates(
        &self,
        platform: Platform,
        v3: bool,
        hop: &dyn Fn(&str, Option<IpAddr>) -> RouteNextHop,
        interface_of: &dyn Fn(IpAddr) -> Option<String>,
    ) -> Vec<Candidate> {
        let distance = OspfProfile::of(platform).distance();
        let mut out = Vec::new();
        for (v, calcs, by_prefix) in self.computed() {
            if v == Version::V3 && !v3 {
                continue;
            }
            for (prefix, (why, spans)) in &self.0.missing[&v] {
                out.push(Candidate::new(
                    *prefix,
                    distance,
                    Route::unknown(KIND, why.clone(), spans.clone()),
                ));
            }
            for (prefix, list) in by_prefix {
                let c = match list.as_slice() {
                    [(i, j)] => {
                        let r = &calcs[*i].routes[*j];
                        let c = Candidate::new(*prefix, distance, route(r, hop, interface_of));
                        if let Some(metric) = r.known_metric() {
                            c.with_metric(metric)
                        } else {
                            c
                        }
                    }
                    _ => Candidate::new(
                        *prefix,
                        distance,
                        Route::unknown(
                            KIND,
                            "more than one OSPF process gives the route",
                            list.iter()
                                .flat_map(|(i, j)| calcs[*i].routes[*j].spans.iter().cloned())
                                .collect(),
                        ),
                    ),
                };
                out.push(c);
            }
        }
        out
    }

    /// The prefixes of the computed routes of the VRF `vrf` in an area of
    /// `differs`, of summaries that could cross that area, and of
    /// each external route when `differs` has the VRF.
    pub fn in_areas(
        &self,
        differs: &crate::scenario::OspfDiffers,
        vrf: &str,
    ) -> std::collections::BTreeSet<Prefix> {
        let mut out = BTreeSet::new();
        for (vrf_name, scope) in differs {
            if vrf_name != vrf {
                continue;
            }
            for (v, calcs, _) in self.computed() {
                for (process, calc) in self.0.processes[&v].iter().zip(calcs) {
                    if let Some((version, name)) = scope.as_ref().and_then(|s| s.process.as_ref())
                        && (*version != v || name != process)
                    {
                        continue;
                    }
                    for route in &calc.routes {
                        let external =
                            matches!(route.path_type, PathType::External1 | PathType::External2);
                        // A type 3's area is where the ABR flooded it. The
                        // advertised cost can depend on a different area.
                        let summary = route.path_type == PathType::InterArea
                            && scope.as_ref().is_some_and(|s| {
                                // Prefixes sort by address, then length. The
                                // first at or after this summary is the first
                                // possible covered source.
                                s.summary_prefixes
                                    .range(route.prefix..)
                                    .next()
                                    .is_some_and(|net| route.prefix.contains(net.addr()))
                            });
                        if external
                            || summary
                            || route.area.is_some()
                                && route.area == scope.as_ref().and_then(|s| s.area)
                        {
                            out.insert(route.prefix);
                        }
                    }
                }
            }
        }
        out
    }

    /// One fully resolved intra-area result, with no ambiguity about
    /// the process, path limit, or route selection.
    pub(crate) fn intra_area(&self, prefix: Prefix, version: Version, process: &str) -> bool {
        let Some([name]) = self.0.processes.get(&version).map(Vec::as_slice) else {
            return false;
        };
        let Some([calc]) = self
            .0
            .by_version
            .get(&version)
            .and_then(|r| r.as_deref().ok())
        else {
            return false;
        };
        let Some([(0, index)]) = self
            .0
            .by_prefix
            .get(&version)
            .and_then(|by_prefix| by_prefix.get(&prefix))
            .map(Vec::as_slice)
        else {
            return false;
        };
        let route = &calc.routes[*index];
        name == process
            && route.path_type == PathType::IntraArea
            && route.unknown.is_none()
            && route.selection.is_none()
            && route.alternatives.is_empty()
    }

    /// The selected metric when a single process computes the route.
    pub(crate) fn metric(&self, prefix: Prefix) -> Option<u32> {
        let version = if prefix.is_ipv4() {
            Version::V2
        } else {
            Version::V3
        };
        let [(calc, index)] = self.0.by_prefix.get(&version)?.get(&prefix)?.as_slice() else {
            return None;
        };
        let route = &self.0.by_version.get(&version)?.as_ref().ok()?[*calc].routes[*index];
        route.known_metric()
    }

    /// The metric of each computed route of each version that is computed,
    /// or the reason why the route is unknown: a route that depends on a
    /// gap, or whose prefix more than one calculation of its version gives.
    pub fn metrics(&self) -> Vec<(Prefix, Result<u32, String>)> {
        let mut out = Vec::new();
        for (_, calcs, by_prefix) in self.computed() {
            for (prefix, list) in by_prefix {
                let m = match list.as_slice() {
                    [(i, j)] => {
                        let r = &calcs[*i].routes[*j];
                        match &r.unknown {
                            Some(why) => Err(why.clone()),
                            None => r
                                .known_metric()
                                .ok_or_else(|| format!("OSPF metrics differ for {prefix}")),
                        }
                    }
                    _ => Err("more than one OSPF process gives the route".to_string()),
                };
                out.push((*prefix, m));
            }
        }
        out
    }

    /// The external route tag of each computed route of each version that is
    /// computed.
    pub fn tags(&self) -> Vec<(Prefix, Option<u32>)> {
        self.tag_sources().map(|r| (r.prefix, r.tag)).collect()
    }

    pub(crate) fn tag_sources(&self) -> impl Iterator<Item = &rsim_routing::ospf::Route> {
        self.computed().flat_map(|(_, calcs, by_prefix)| {
            by_prefix.values().filter_map(move |list| {
                let [(i, j)] = list.as_slice() else {
                    return None;
                };
                let r = &calcs[*i].routes[*j];
                r.unknown.is_none().then_some(r)
            })
        })
    }

    /// True if `prefix` was advertised by any non-expired LSA in the OSPF
    /// databases of this VRF.
    pub fn knows_lsdb_prefix(&self, prefix: Prefix) -> bool {
        self.0.lsdb_prefixes.contains(&prefix)
    }

    /// Prefixes advertised in this VRF's OSPF LSDBs that have no computed
    /// route because of a wide gap (`All`, `FromCost`, `InterArea`,
    /// `External`, or `Adjacency`).
    pub fn wide_missing(&self) -> impl Iterator<Item = (Prefix, &str, &[rsim_core::SourceSpan])> {
        self.0.wide_missing.values().flat_map(|m| {
            m.iter()
                .map(|(p, (why, spans))| (*p, why.as_str(), spans.as_slice()))
        })
    }

    /// The reason why the version `v` is not computed in full: the version
    /// is not computed, or a calculation has a gap that can reach any
    /// prefix. `None` when it is.
    pub fn incomplete(&self, v: Version) -> Option<String> {
        match self.0.by_version.get(&v)? {
            Err(why) => Some(why.clone()),
            Ok(calcs) => calcs.iter().find_map(|c| {
                c.gaps
                    .iter()
                    .find(|g| !matches!(g.reach, GapReach::Prefixes(_) | GapReach::Import(_)))
                    .map(|g| format!("{} database gap: {}", v.name(), g.detail))
            }),
        }
    }

    /// External import ranges that reached this VRF through OSPF.
    pub(crate) fn import_ranges(
        &self,
        v: Version,
    ) -> impl Iterator<Item = &rsim_routing::ospf::ImportRange> {
        self.0
            .by_version
            .get(&v)
            .and_then(|r| r.as_ref().ok())
            .into_iter()
            .flatten()
            .flat_map(|c| &c.gaps)
            .filter_map(|gap| {
                if let GapReach::Import(range) = &gap.reach {
                    Some(range)
                } else {
                    None
                }
            })
    }

    /// Each prefix that a gap of a calculation of the version `v` reaches
    /// alone (`GapReach::Prefixes`), with the reason of its first gap.
    pub fn gap_prefixes(&self, v: Version) -> BTreeMap<Prefix, String> {
        let mut out = BTreeMap::new();
        if let Some(Ok(calcs)) = self.0.by_version.get(&v) {
            for g in calcs.iter().flat_map(|c| &c.gaps) {
                if let GapReach::Prefixes(list) = &g.reach {
                    for p in list {
                        out.entry(*p)
                            .or_insert_with(|| format!("{} database gap: {}", v.name(), g.detail));
                    }
                }
            }
        }
        out
    }

    /// The guard class of a collected OSPF route of `prefix`. It is not
    /// computed if its version is not computed, if the computed route
    /// depends on a gap of a database, or if the computed tables have no
    /// route of the prefix and a gap of a database covers it.
    pub fn class(&self, prefix: Prefix) -> rsim_guard::Class {
        let v = if prefix.addr().is_ipv4() {
            Version::V2
        } else {
            Version::V3
        };
        match self.0.by_version.get(&v) {
            Some(Ok(calcs)) => {
                let found: Vec<_> = calcs.iter().filter_map(|c| c.route(prefix)).collect();
                if let Some(why) = found.iter().find_map(|r| r.unknown.as_ref()) {
                    return rsim_guard::Class::NotComputed(why.clone());
                }
                if found
                    .iter()
                    .any(|r| r.known_metric().is_none() || r.known_type().is_none())
                {
                    return rsim_guard::Class::NotComputed(format!(
                        "OSPF route attributes differ for {prefix}"
                    ));
                }
                if !found.is_empty() {
                    return rsim_guard::Class::Compared;
                }
                match calcs.iter().find_map(|c| c.absent_gap(prefix)) {
                    Some(g) => {
                        rsim_guard::Class::NotComputed(format!("database gap: {}", g.detail))
                    }
                    None => rsim_guard::Class::Compared,
                }
            }
            Some(Err(why)) => rsim_guard::Class::NotComputed(why.clone()),
            None => rsim_guard::Class::NotComputed(format!("{} not computed", v.name())),
        }
    }
}

/// The route of one computed OSPF route.
fn route(
    r: &rsim_routing::ospf::Route,
    hop: &dyn Fn(&str, Option<IpAddr>) -> RouteNextHop,
    interface_of: &dyn Fn(IpAddr) -> Option<String>,
) -> Route {
    let spans = r.spans.clone();
    if let Some(why) = &r.unknown {
        return Route::unknown(KIND, why.clone(), spans);
    }
    let hops: Option<Vec<RouteNextHop>> = r
        .next_hops
        .iter()
        .map(|n| {
            let i = n.interface.clone().or_else(|| interface_of(n.gateway))?;
            Some(hop(&i, Some(n.gateway)))
        })
        .collect();
    match hops {
        Some(h) if !h.is_empty() => {
            let route = Route::new(KIND, h, spans);
            match &r.selection {
                Some(why) => route.with_selection(why.clone()),
                None => route,
            }
        }
        _ => Route::unknown(KIND, "OSPF next hop interface not known", spans),
    }
}
