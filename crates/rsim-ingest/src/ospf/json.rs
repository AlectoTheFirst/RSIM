//! The JSON OSPF sections: NX-OS `show ip ospf ... vrf all | json` and
//! `show ospfv3 ... vrf all | json`, and the FRR answers of VyOS.
//!
//! NX-OS keys each table by context, one for each process and VRF, under
//! `TABLE_ctx`. A database answer has an area level (`TABLE_area`) with the
//! LSAs below it, or the LSAs right below the context with the area on each
//! LSA. The reader reads both forms. The keys are those of HST, with the
//! names that HST accepts for each field, and they are not confirmed on a
//! device.
//!
//! The FRR OSPFv2 sections hold one object for each VRF, `{"answer": ...}`
//! or `{"failed": ...}`. An LSA is each object with the key
//! `advertisedRouter`, in the area of the member of `areas` above it. The
//! FRR OSPFv3 sections are the answers of the default VRF. An OSPFv3 LSA is
//! each object with the key `advertisingRouter`, in the area of the
//! `areaId` of an object above it.

use rsim_core::SourceSpan;
use std::net::{IpAddr, Ipv4Addr};

use rsim_routing::ospf::{AreaType, Interface, Neighbor, Version};

use super::{
    Build, RawLink, RawLsa, RawPrefix, VersionSections, dotted, num, prefix, truthy, vrf_name,
};
use crate::bgp::Answer;
use crate::stanza::{Body, Document, Stanza, read_json};

fn span(file: &str, s: &Stanza) -> SourceSpan {
    SourceSpan::new(file, s.first_line, s.last_line.max(s.first_line))
}

/// The text of a scalar child, with `null` and an empty text as none.
fn scalar(s: &Stanza, key: &str) -> Option<String> {
    s.get(key)
        .and_then(Stanza::text)
        .filter(|t| *t != "null" && !t.is_empty())
        .map(str::to_string)
}

/// The first of the keys that the stanza has.
fn first(s: &Stanza, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| scalar(s, k))
}

/// The rows of an NX-OS table: `TABLE_<name>/ROW_<name>`, a list or one
/// object.
fn rows<'s>(s: &'s Stanza, name: &str) -> Vec<&'s Stanza> {
    let Some(r) = s
        .get(&format!("TABLE_{name}"))
        .and_then(|t| t.get(&format!("ROW_{name}")))
    else {
        return Vec::new();
    };
    match &r.body {
        Body::Array(items) => items.iter().collect(),
        Body::Object(_) => vec![r],
        Body::Scalar(_) => Vec::new(),
    }
}

/// The document of a fresh JSON answer. Another answer gives `None`. A
/// fresh answer that is not JSON goes in the parts that are not read.
fn doc<'a>(b: &mut Build, name: &str, answer: Answer<'a>) -> Option<(Document, &'a str)> {
    let Answer::Fresh(bytes, file) = answer else {
        return None;
    };
    match read_json(bytes) {
        Ok(d) => Some((d, file)),
        Err(e) => {
            b.unread.push((None, format!("{name} not JSON: {e}")));
            None
        }
    }
}

// NX-OS.

fn nx_context(ctx: &Stanza) -> (String, String) {
    (
        vrf_name(first(ctx, &["cname", "vrf_name_out", "vrf"]).as_deref()),
        first(ctx, &["ptag", "process_tag", "instance"]).unwrap_or_default(),
    )
}

fn nx_area(s: &Stanza) -> Option<String> {
    first(s, &["aid", "area", "area_id"])
}

fn nx_link(row: &Stanza) -> RawLink {
    RawLink {
        kind: first(row, &["type", "link_type", "lnk_type"]),
        id: first(
            row,
            &[
                "id",
                "link_id",
                "lnk_id",
                "nbr_rid",
                "nbr_router_id",
                "neighbor_router_id",
            ],
        ),
        data: first(row, &["data", "link_data", "lnk_data"]),
        metric: first(row, &["metric", "cost", "tos0_metric"]),
        interface_id: first(row, &["intf_id", "if_id", "ifid", "interface_id"]),
        neighbor_interface_id: first(
            row,
            &[
                "nbr_intf_id",
                "nbr_if_id",
                "nbr_ifid",
                "neighbor_interface_id",
            ],
        ),
    }
}

fn nx_lsa(lsa: &Stanza, vrf: &str, process: &str, area: Option<String>, file: &str) -> RawLsa {
    let mut r = RawLsa::new(vrf, process, span(file, lsa));
    r.area = area.or_else(|| nx_area(lsa));
    r.lsid = first(lsa, &["lsid", "id", "link_id", "ls_id"]);
    r.adv = first(lsa, &["advrouter", "adv_router", "adv_rtr", "advrtr"]);
    r.seq = first(lsa, &["seqno", "seq", "seq_no", "seqnum"]);
    r.age = first(lsa, &["age", "lsa_age"]);
    r.checksum = first(
        lsa,
        &["checksum", "cksum", "lsa_checksum", "lsa_cksum", "chksum"],
    )
    .map(|s| {
        if s.bytes().any(|b| b.is_ascii_alphabetic())
            && !s.starts_with("0x")
            && !s.starts_with("0X")
        {
            format!("0x{s}")
        } else {
            s
        }
    });
    r.links = rows(lsa, "link").into_iter().map(nx_link).collect();
    r.attached = match lsa.get("attached_rtr").map(|a| &a.body) {
        Some(Body::Array(items)) => items
            .iter()
            .map(|x| x.text().unwrap_or_default().to_string())
            .collect(),
        _ => rows(lsa, "rtr")
            .into_iter()
            .map(|x| first(x, &["rtr", "rtrid", "attached_rtr", "id"]).unwrap_or_default())
            .collect(),
    };
    r.mask = first(lsa, &["netmask", "mask", "masklen"]);
    r.prefix = first(lsa, &["prefix", "ipv6_prefix", "addr"]);
    r.prefix_len = first(lsa, &["prefixlen", "prefix_len", "plen"]);
    if r.mask.is_none() && r.prefix.is_none() {
        r.mask = r.prefix_len.clone();
    }
    r.metric = first(lsa, &["metric", "cost", "tos0_metric"]);
    for key in ["metrictype", "metric_type", "ext_type"] {
        if let Some(value) = scalar(lsa, key) {
            r.metric_type.observe(&value);
        }
    }
    r.forwarding = first(lsa, &["fwdaddr", "fwd_addr", "forwarding_address"]);
    for key in ["tag", "route_tag", "ext_tag", "external_tag"] {
        if let Some(value) = scalar(lsa, key) {
            r.observe_tag(&value);
        }
    }
    r.p_bit = first(lsa, &["p_bit", "propagate"]).is_some_and(|x| truthy(&x))
        || first(lsa, &["options", "lsa_options"])
            .is_some_and(|o| o.contains("NP") || o.contains("N/P"));
    r.router = first(
        lsa,
        &["dest_rid", "dest_router_id", "destination_router_id"],
    );
    r.link_local = first(
        lsa,
        &[
            "lladdr",
            "link_local_addr",
            "linklocal",
            "link_local_address",
        ],
    );
    r.prefixes = rows(lsa, "prefix")
        .into_iter()
        .map(|p| RawPrefix {
            prefix: first(p, &["prefix", "ipv6_prefix", "addr"]).unwrap_or_default(),
            len: first(p, &["prefixlen", "prefix_len", "plen"]),
            metric: first(p, &["metric", "cost"]),
        })
        .collect();
    r.reference = first(lsa, &["ref_type", "ref_lstype", "reference_type"]);
    r.reference_id = first(lsa, &["ref_lsid", "ref_ls_id", "reference_lsid"]);
    r.reference_adv = first(
        lsa,
        &[
            "ref_advrtr",
            "ref_adv_router",
            "ref_adv_rtr",
            "reference_adv_router",
        ],
    );
    r
}

/// The databases of an NX-OS switch for one version.
pub(crate) fn nxos<'a>(v: &VersionSections, a: &impl Fn(&str) -> Answer<'a>) -> Build {
    let version = v.version;
    let mut b = Build::default();
    if let Some((d, _)) = doc(&mut b, v.process, a(v.process)) {
        for ctx in rows(&d.root, "ctx") {
            let (vrf, process) = nx_context(ctx);
            let db = b.db(version, &vrf, &process);
            db.router_id =
                first(ctx, &["rid", "router_id", "routerid"]).and_then(|r| r.parse().ok());
            for area in rows(ctx, "area") {
                let Some(id) = nx_area(area).as_deref().and_then(dotted) else {
                    continue;
                };
                let kind = if first(area, &["nssa_area", "nssa"]).is_some_and(|x| truthy(&x)) {
                    AreaType::Nssa
                } else if first(area, &["stub_area", "stub"]).is_some_and(|x| truthy(&x)) {
                    AreaType::Stub
                } else {
                    AreaType::Normal
                };
                db.area_types.insert(id, kind);
            }
        }
    }
    if let Some((d, file)) = doc(&mut b, v.interfaces, a(v.interfaces)) {
        for ctx in rows(&d.root, "ctx") {
            let (vrf, process) = nx_context(ctx);
            for row in rows(ctx, "intf") {
                let Some(name) = first(row, &["ifname", "if_name", "intf_name"]) else {
                    continue;
                };
                let address = first(
                    row,
                    &["addr", "ip_addr", "ipaddr", "ipv6_addr", "linklocal"],
                )
                .and_then(|x| {
                    let (a, l) = match x.split_once('/') {
                        Some((a, l)) => (a.to_string(), l.parse().ok()),
                        None => (
                            x.clone(),
                            first(row, &["masklen", "mask_len", "prefixlen"])
                                .and_then(|l| l.parse().ok()),
                        ),
                    };
                    a.parse::<IpAddr>().ok().map(|a| (a, l))
                });
                let interface = Interface {
                    name,
                    area: nx_area(row).as_deref().and_then(dotted),
                    address,
                    prefixes: Vec::new(),
                    extra_addresses: Vec::new(),
                    interface_id: first(row, &["if_id", "ifid", "intf_id", "interface_id"])
                        .as_deref()
                        .and_then(num),
                    cost: first(row, &["cost", "if_cost"]).as_deref().and_then(num),
                    span: span(file, row),
                };
                b.db(version, &vrf, &process).interfaces.push(interface);
            }
        }
    }
    let mut observation = Build::default();
    if let Some((d, file)) = doc(&mut observation, v.neighbors, a(v.neighbors)) {
        for ctx in rows(&d.root, "ctx") {
            let (vrf, process) = nx_context(ctx);
            let neighbors = rows(ctx, "nbr");
            let mut complete = !neighbors.is_empty() || ctx.get("TABLE_nbr").is_some_and(|table| {
                matches!(&table.body, Body::Object(items) | Body::Array(items) if items.is_empty())
                    || table.get("ROW_nbr").is_some_and(
                        |row| matches!(&row.body, Body::Array(items) if items.is_empty()),
                    )
            });
            for row in neighbors {
                let Some(router_id) = first(row, &["rid", "nbr_rid", "router_id"])
                    .and_then(|r| r.parse::<Ipv4Addr>().ok())
                else {
                    complete = false;
                    continue;
                };
                let n = Neighbor {
                    router_id,
                    address: first(row, &["addr", "ipaddr", "nbr_addr"])
                        .and_then(|x| x.parse().ok()),
                    interface: first(row, &["intf", "ifname", "if_name"]),
                    state: first(row, &["state", "nbrstate", "nbr_state"]),
                    span: span(file, row),
                };
                b.db(version, &vrf, &process).neighbors.push(n);
            }
            if complete {
                b.neighbor_tables.insert((vrf, version, process));
            }
        }
    }
    for (name, lsa_type) in v.lsdb {
        let Some((d, file)) = doc(&mut b, name, a(name)) else {
            continue;
        };
        for ctx in rows(&d.root, "ctx") {
            let (vrf, process) = nx_context(ctx);
            let mut raws = Vec::new();
            for area in rows(ctx, "area") {
                for lsa in rows(area, "lsdb") {
                    raws.push(nx_lsa(lsa, &vrf, &process, nx_area(area), file));
                }
            }
            for lsa in rows(ctx, "lsdb") {
                raws.push(nx_lsa(lsa, &vrf, &process, None, file));
            }
            for r in &raws {
                b.add(version, *lsa_type, r);
            }
        }
    }
    b
}

// FRR.

/// The VRFs of a combined OSPF section and their answers. A VRF whose
/// command failed goes in the parts that are not read.
fn frr_vrfs<'d>(b: &mut Build, name: &str, d: &'d Document) -> Vec<(String, &'d Stanza)> {
    let mut out = Vec::new();
    for v in d.root.children() {
        let vrf = vrf_name(Some(&v.key));
        if let Some(e) = scalar(v, "failed") {
            b.missed(&vrf, format!("{name} VRF {} failed: {e}", v.key));
            continue;
        }
        match v.get("answer") {
            Some(answer) if matches!(answer.body, Body::Object(_)) => {
                // FRR may wrap a named VRF in a second object inside
                // the collector's per-command envelope. Resolve it once
                // for the process, interfaces, neighbours and database.
                let payload = |s: &Stanza| {
                    s.children().iter().any(|entry| {
                        matches!(
                            entry.key.as_str(),
                            "routerId" | "areas" | "interfaces" | "neighbors"
                        ) || entry.key.ends_with("LinkStates")
                            || entry.key.ends_with("ScopedLinkStateDb")
                            || (entry.get("areaId").is_some() && entry.get("interfaceId").is_some())
                    })
                };
                let body = if let Some(named) = answer.get(&v.key).filter(|s| payload(s)) {
                    named
                } else if !payload(answer) && answer.children().iter().any(payload) {
                    b.missed(
                        &vrf,
                        format!("{name} VRF {} returned a different VRF", v.key),
                    );
                    continue;
                } else {
                    answer
                };
                out.push((vrf, body));
            }
            _ => b.missed(&vrf, format!("{name} VRF {} answer not JSON", v.key)),
        }
    }
    out
}

/// A default-only OSPFv3 process keeps the historical direct answer.
/// Each combined section identifies its VRFs explicitly.
fn frr_answers<'d>(
    b: &mut Build,
    version: Version,
    name: &str,
    d: &'d Document,
) -> Vec<(String, &'d Stanza)> {
    match version {
        Version::V3
            if !d
                .root
                .children()
                .iter()
                .any(|v| v.get("answer").is_some() || v.get("failed").is_some()) =>
        {
            vec![("default".to_string(), &d.root)]
        }
        Version::V2 | Version::V3 => frr_vrfs(b, name, d),
    }
}

/// The links of an FRR router LSA: a list, or an object of links.
fn frr_links(lsa: &Stanza, version: Version) -> Vec<RawLink> {
    let list = match version {
        Version::V2 => lsa.get("routerLinks"),
        Version::V3 => lsa.get("lsaDescription"),
    };
    let Some(list) = list else {
        return Vec::new();
    };
    list.children()
        .iter()
        .map(|l| match version {
            Version::V2 => RawLink {
                kind: first(l, &["linkType", "type"]),
                id: first(
                    l,
                    &[
                        "linkId",
                        "neighborRouterId",
                        "designatedRouterAddress",
                        "networkAddress",
                    ],
                ),
                data: first(l, &["linkData", "routerInterfaceAddress", "networkMask"]),
                metric: first(l, &["metric", "tos0Metric"]),
                interface_id: None,
                neighbor_interface_id: None,
            },
            Version::V3 => RawLink {
                kind: first(l, &["type"]),
                id: first(l, &["neighborRouterId"]),
                data: None,
                metric: first(l, &["metric"]),
                interface_id: first(l, &["interfaceId"]),
                neighbor_interface_id: first(l, &["neighborInterfaceId"]),
            },
        })
        .collect()
}

/// The attached routers of an FRR network LSA: a list of IDs, or an
/// object of objects with `attachedRouterId`.
fn frr_attached(lsa: &Stanza) -> Vec<String> {
    let Some(a) = lsa
        .get("attachedRouters")
        // FRR 9.1 ospfd spells this key "attchedRouters" in network LSAs.
        .or_else(|| lsa.get("attchedRouters"))
        .or_else(|| lsa.get("attachedRouter"))
    else {
        return Vec::new();
    };
    a.children()
        .iter()
        .map(|c| {
            c.text()
                .map(str::to_string)
                .or_else(|| scalar(c, "attachedRouterId"))
                .unwrap_or_default()
        })
        .collect()
}

fn frr_lsa(
    lsa: &Stanza,
    version: Version,
    vrf: &str,
    area: Option<String>,
    iface: Option<String>,
    file: &str,
) -> RawLsa {
    let mut r = RawLsa::new(vrf, "", span(file, lsa));
    r.area = area;
    r.interface = iface;
    r.links = frr_links(lsa, version);
    r.attached = frr_attached(lsa);
    for key in ["metricType", "externalMetricType"] {
        if let Some(value) = scalar(lsa, key) {
            r.metric_type.observe(&value);
        }
    }
    for key in ["externalRouteTag", "routeTag", "tag"] {
        if let Some(value) = scalar(lsa, key) {
            r.observe_tag(&value);
        }
    }
    match version {
        Version::V2 => {
            r.lsid = first(lsa, &["lsId", "linkStateId"]);
            r.adv = first(lsa, &["advertisedRouter", "advertisingRouter"]);
            r.virtual_link_endpoint = scalar(lsa, "vlEndpoint").is_some_and(|x| truthy(&x));
            r.seq = first(lsa, &["lsaSeqNumber", "sequenceNumber"]).map(|s| {
                if s.starts_with("0x") || s.starts_with("0X") {
                    s
                } else {
                    format!("0x{s}")
                }
            });
            r.age = first(lsa, &["lsaAge", "age"]);
            r.checksum = first(lsa, &["checksum", "lsaChecksum"]).map(|s| {
                if s.starts_with("0x") || s.starts_with("0X") {
                    s
                } else {
                    format!("0x{s}")
                }
            });
            r.mask = first(lsa, &["networkMask"]);
            r.metric = first(lsa, &["metric", "tos0Metric"]);
            r.forwarding = first(
                lsa,
                &["forwardAddress", "forwardingAddress", "nssaForwardAddress"],
            );
            r.p_bit = first(lsa, &["propagate", "pBit"]).is_some_and(|x| truthy(&x))
                || first(lsa, &["options", "lsaOptions"])
                    .is_some_and(|o| o.contains("NP") || o.contains("N/P"));
        }
        Version::V3 => {
            r.lsid = first(lsa, &["linkStateId"]);
            r.adv = first(lsa, &["advertisingRouter"]);
            r.seq = first(lsa, &["lsSequenceNumber"]);
            r.checksum = first(lsa, &["checksum", "lsChecksum"]);
            r.age = first(lsa, &["age"]);
            r.metric = first(lsa, &["metric"]);
            if let Some(bits) = scalar(lsa, "bits") {
                match bits.as_bytes() {
                    [b'E', b'F' | b'-', b'T' | b'-'] => r.metric_type.observe("2"),
                    [b'-', b'F' | b'-', b'T' | b'-'] => r.metric_type.observe("1"),
                    _ => {}
                }
            }
            r.forwarding = first(lsa, &["forwardingAddress"]);
            r.p_bit = scalar(lsa, "prefixOptions").is_some_and(|o| o.contains('P'))
                || first(lsa, &["propagate", "pBit"]).is_some_and(|x| truthy(&x));
            r.router = first(lsa, &["destinationRouterId"]);
            r.link_local = first(lsa, &["linkLocalAddress"]);
            r.reference = first(lsa, &["reference"]);
            r.reference_id = first(lsa, &["referenceId"]);
            r.reference_adv = first(lsa, &["referenceAdv"]);
            match lsa.get("prefix").map(|p| &p.body) {
                Some(Body::Scalar(p)) => r.prefix = Some(p.clone()),
                Some(Body::Array(items)) => {
                    r.prefixes = items
                        .iter()
                        .map(|p| RawPrefix {
                            prefix: scalar(p, "prefix").unwrap_or_default(),
                            len: None,
                            metric: scalar(p, "metric"),
                        })
                        .collect();
                }
                _ => {}
            }
        }
    }
    r
}

/// The LSAs below a stanza: each object with the key of the advertising
/// router, with the area and the interface of the stanzas above it.
fn frr_walk(
    s: &Stanza,
    version: Version,
    vrf: &str,
    area: Option<String>,
    iface: Option<String>,
    file: &str,
    out: &mut Vec<RawLsa>,
) {
    // FRR 9.1 ospfd/ospf_vty.c, show_ip_ospf_database_header.
    // The per-type detail output uses the same advertisingRouter
    // spelling as OSPFv3. Keep rows missing an ID for Build::add to
    // diagnose, including malformed entries among other valid LSAs.
    if s.get("advertisingRouter").is_some()
        || s.get("linkStateId").is_some()
        || version == Version::V2
            && (s.get("advertisedRouter").is_some() || s.get("lsId").is_some())
    {
        out.push(frr_lsa(s, version, vrf, area, iface, file));
        return;
    }
    let area = scalar(s, "areaId").or(area);
    let iface = first(s, &["interface", "interfaceName"]).or(iface);
    let areas_object = s.key == "areas";
    for c in s.children() {
        let a = if areas_object {
            Some(c.key.clone())
        } else {
            area.clone()
        };
        let n = out.len();
        frr_walk(c, version, vrf, a.clone(), iface.clone(), file, out);
        // An empty area has an empty LSA array. A scalar or an
        // unreadable object in its place cannot establish absence.
        if out.len() == n
            && version == Version::V2
            && (matches!(s.body, Body::Array(_))
                || areas_object && !matches!(c.body, Body::Array(_)))
        {
            out.push(frr_lsa(c, version, vrf, a, iface.clone(), file));
        }
    }
}

/// The databases of a VyOS router for one version.
pub(crate) fn frr<'a>(v: &VersionSections, a: &impl Fn(&str) -> Answer<'a>) -> Build {
    let version = v.version;
    let mut b = Build::default();
    if let Some((d, _)) = doc(&mut b, v.process, a(v.process)) {
        for (vrf, ans) in frr_answers(&mut b, version, v.process, &d) {
            b.answers.entry(vrf.clone()).or_default().insert(v.process);
            let db = b.db(version, &vrf, "");
            db.router_id = scalar(ans, "routerId").and_then(|r| r.parse().ok());
            if let Some(areas) = ans.get("areas") {
                for area in areas.children() {
                    let Some(id) = dotted(&area.key) else {
                        continue;
                    };
                    let flag = |keys: &[&str]| first(area, keys).is_some_and(|x| truthy(&x));
                    let kind = if flag(&["nssa", "areaIsNSSA", "areaIsNssa"]) {
                        AreaType::Nssa
                    } else if flag(&["stub", "areaIsStub"]) {
                        AreaType::Stub
                    } else {
                        AreaType::Normal
                    };
                    db.area_types.insert(id, kind);
                }
            }
        }
    }
    if let Some((d, file)) = doc(&mut b, v.interfaces, a(v.interfaces)) {
        for (vrf, ans) in frr_answers(&mut b, version, v.interfaces, &d) {
            b.answers
                .entry(vrf.clone())
                .or_default()
                .insert(v.interfaces);
            let ifaces = ans.get("interfaces").unwrap_or(ans);
            for row in ifaces.children() {
                let Some(area) = first(row, &["area", "areaId"]) else {
                    continue;
                };
                let address = match version {
                    Version::V2 => scalar(row, "ipAddress").and_then(|x| {
                        x.parse::<IpAddr>().ok().map(|ip| {
                            (
                                ip,
                                scalar(row, "ipAddressPrefixlen").and_then(|l| l.parse().ok()),
                            )
                        })
                    }),
                    Version::V3 => row.get("internetAddress").and_then(|list| {
                        list.children().iter().find_map(|x| {
                            let p = scalar(x, "address")?;
                            let pf = prefix(&p, None)?;
                            (!pf.is_ipv4()).then(|| {
                                let (ip, _) = p.split_once('/').unwrap_or((p.as_str(), ""));
                                ip.parse::<IpAddr>().ok().map(|ip| (ip, Some(pf.len())))
                            })?
                        })
                    }),
                };
                let mut extra_addresses = Vec::new();
                let prefixes = match version {
                    Version::V2 => Vec::new(),
                    Version::V3 => row
                        .get("internetAddress")
                        .map(|list| {
                            list.children()
                                .iter()
                                .filter_map(|x| {
                                    let p = scalar(x, "address")?;
                                    let (ip_s, _) = p.split_once('/').unwrap_or((p.as_str(), ""));
                                    if let Ok(IpAddr::V6(v6)) = ip_s.parse::<IpAddr>() {
                                        extra_addresses.push(IpAddr::V6(v6));
                                    }
                                    let pf = prefix(&p, None)?;
                                    match pf.addr() {
                                        IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 != 0xfe80 => {
                                            Some(pf)
                                        }
                                        _ => None,
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                };
                let interface = Interface {
                    name: row.key.clone(),
                    area: dotted(&area),
                    address,
                    prefixes,
                    extra_addresses,
                    interface_id: first(row, &["interfaceId", "ifIndex"])
                        .as_deref()
                        .and_then(num),
                    cost: scalar(row, "cost").as_deref().and_then(num),
                    span: span(file, row),
                };
                b.db(version, &vrf, "").interfaces.push(interface);
            }
        }
    }
    let mut observation = Build::default();
    if let Some((d, file)) = doc(&mut observation, v.neighbors, a(v.neighbors)) {
        for (vrf, ans) in frr_answers(&mut observation, version, v.neighbors, &d) {
            b.answers
                .entry(vrf.clone())
                .or_default()
                .insert(v.neighbors);
            let Some(list) = ans.get("neighbors") else {
                continue;
            };
            let mut complete = matches!(list.body, Body::Object(_) | Body::Array(_));
            let mut found = Vec::new();
            for entry in list.children() {
                let rows: Vec<&Stanza> = match &entry.body {
                    Body::Array(items) => items.iter().collect(),
                    _ => vec![entry],
                };
                for row in rows {
                    let id = scalar(row, "neighborId").unwrap_or_else(|| entry.key.clone());
                    let Ok(router_id) = id.parse::<Ipv4Addr>() else {
                        complete = false;
                        continue;
                    };
                    found.push(Neighbor {
                        router_id,
                        address: scalar(row, "address").and_then(|x| x.parse().ok()),
                        interface: first(row, &["ifaceName", "interfaceName"])
                            .map(|i| i.split(':').next().unwrap_or_default().trim().to_string()),
                        state: first(row, &["nbrState", "state"]).map(|s| {
                            s.split('/')
                                .next()
                                .unwrap_or_default()
                                .trim()
                                .to_uppercase()
                        }),
                        span: span(file, row),
                    });
                }
            }
            b.db(version, &vrf, "").neighbors.extend(found);
            if complete {
                b.neighbor_tables.insert((vrf, version, String::new()));
            }
        }
    }
    for (name, lsa_type) in v.lsdb {
        let Some((d, file)) = doc(&mut b, name, a(name)) else {
            continue;
        };
        for (vrf, ans) in frr_answers(&mut b, version, name, &d) {
            b.answers.entry(vrf.clone()).or_default().insert(*name);
            let mut raws = Vec::new();
            frr_walk(ans, version, &vrf, None, None, file, &mut raws);
            for r in &raws {
                b.add(version, *lsa_type, r);
            }
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use crate::bgp::Collected;
    use crate::ospf::{OspfSections, V2, read};
    use serde_json::json;

    #[test]
    fn nxos_neighbor_evidence_requires_a_readable_table() {
        for (table, complete) in [
            (json!({"ROW_nbr": []}), true),
            (json!({}), true),
            (json!({"ROW_nbr": {"rid": "192.0.2.1"}}), true),
            (json!({"ROW_nbr": null}), false),
            (json!({"ROW_nbr": "invalid"}), false),
            (json!({"unrecognized": []}), false),
            (json!([{"rid": "192.0.2.1"}]), false),
            (json!({"ROW_nbr": [{"rid": "192.0.2.1"}, {}]}), false),
        ] {
            let body = json!({"TABLE_ctx": {"ROW_ctx": {
                "cname": "default", "ptag": "1", "TABLE_nbr": table
            }}});
            let sections = OspfSections::from([(
                V2.neighbors.into(),
                Collected::Fresh(body.to_string().into_bytes(), "neighbors".into()),
            )]);
            let observed = read("nxos", &sections);
            assert_eq!(
                observed
                    .neighbor_tables
                    .contains(&("default".into(), V2.version, "1".into())),
                complete,
                "{body}"
            );
        }
    }
}
