//! The IPv6 route tables of an IOS-XE router or switch, read by their
//! lines.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

use rsim_core::Prefix;

use super::profile::DEFAULT_VRF;
use crate::iosxr::ipv6::{Ipv6Rib, continuation, distance, head, span};
use crate::iosxr::state::{RoutePath, UnreadRoute};
use crate::nxos::names::Names;

/// The start of the header of a table, `IPv6 Routing Table - <name> - <n>
/// entries`. The name of the global table is `default`.
const TABLE_HEADER: &str = "IPv6 Routing Table";
/// The start of the legend of the route codes. The legend ends at the first
/// route line.
const CODES: &str = "Codes:";
/// The start of a path line.
const VIA: &str = "via ";
/// The words after the interface of a connected route.
const CONNECTED: &str = "directly connected";
/// The word after the interface of a route to an address of the device.
const RECEIVE: &str = "receive";
/// The code of the address of an interface with a prefix of 128 bits. The
/// reader gives it the code of a local route.
const LOCAL_CONNECTED: &str = "LC";
const LOCAL: &str = "L";
/// The multicast prefix. The reader skips its routes.
const MULTICAST: Ipv6Addr = Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0);
const MULTICAST_LENGTH: u8 = 8;

/// The gateway and the interface of a path line: `via <interface>,
/// directly connected`, `via <interface>, receive`, `via <gateway>` or
/// `via <gateway>, <interface>`.
fn path(text: &str, names: &Names) -> Option<(Option<IpAddr>, Option<String>)> {
    let mut fields = text.strip_prefix(VIA)?.split(',').map(str::trim);
    let first = fields.next()?;
    let second = fields.next();
    if fields.next().is_some() || first.is_empty() || first.contains(' ') {
        return None;
    }
    match (first.parse::<IpAddr>(), second) {
        (Ok(g), None) if !g.is_unspecified() => Some((Some(g), None)),
        (Ok(g), Some(i)) if !i.is_empty() && !i.contains(' ') => {
            Some(((!g.is_unspecified()).then_some(g), Some(names.resolve(i))))
        }
        (Err(_), Some(CONNECTED | RECEIVE)) if !first.contains('%') => {
            Some((None, Some(names.resolve(first))))
        }
        _ => None,
    }
}

/// Both `IPv6 Routing Table - 4 entries` and
/// `IPv6 Routing Table - default - 4 entries` identify the global table.
/// Older named tables omit the first dash. A partial count cannot
/// establish an empty table.
fn header(line: &str) -> Option<(&str, Option<usize>)> {
    let rest = line.strip_prefix(TABLE_HEADER)?.trim_start();
    let body = rest.strip_prefix("- ").unwrap_or(rest);
    if !rest.starts_with("- ") && !rest.contains(" - ") {
        return Some((DEFAULT_VRF, None));
    }
    let (vrf, count) = body
        .split_once(" - ")
        .or_else(|| body.strip_suffix(" -").map(|v| (v, "")))
        .unwrap_or((DEFAULT_VRF, body));
    let mut fields = count.split_whitespace();
    let number = fields
        .next()
        .filter(|n| n.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|n| n.parse().ok());
    let valid = matches!(
        (number, fields.next(), fields.next()),
        (Some(_), Some("entries"), None) | (Some(1), Some("entry"), None)
    );
    if vrf.is_empty() || vrf.contains(char::is_whitespace) {
        return Some((DEFAULT_VRF, None));
    }
    Some((vrf, number.filter(|_| valid)))
}

fn gap(file: &str, line: usize, vrf: &str, why: &str) -> UnreadRoute {
    UnreadRoute {
        ipv4: false,
        vrf: Some(vrf.to_owned()),
        prefix: None,
        text: why.to_owned(),
        span: span(file, line, line),
    }
}

/// Reads the answer of `show ipv6 route` or `show ipv6 route vrf *`. A
/// table with no header is the global table. A route line, and each path of
/// it, that is not read is an unread line with its prefix.
pub fn routes(text: &str, file: &str, names: &Names) -> Ipv6Rib {
    #[cfg(test)]
    crate::iosxr::state::decode_counts::record(super::profile::PLATFORM, file);
    let lines: Vec<&str> = rsim_textfsm::split_lines(text).collect();
    read(&lines, file, names, DEFAULT_VRF, 0)
}

fn read(lines: &[&str], file: &str, names: &Names, scope: &str, offset: usize) -> Ipv6Rib {
    let multicast = Prefix::new(IpAddr::V6(MULTICAST), MULTICAST_LENGTH);
    let gap = |file: &str, i, vrf: &str, why: &str| gap(file, offset + i, vrf, why);
    let span = |file: &str, i, j| span(file, offset + i, offset + j);
    let mut out = Ipv6Rib::default();
    let mut vrf = scope;
    let mut prefixes = BTreeSet::new();
    let mut counts = Vec::new();
    let mut expected = None;
    let mut legend = false;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let t = line.trim();
        let indented = line.starts_with(char::is_whitespace);
        if t.is_empty() {
            i += 1;
            continue;
        }
        if let Some((name, count)) = header(t) {
            vrf = name;
            prefixes.clear();
            if !out.vrfs.insert(name.to_string()) {
                out.rib
                    .unread
                    .push(gap(file, i, name, "duplicate IPv6 route table"));
            }
            expected = count.map(|n| {
                counts.push((i, name, n, 0usize));
                counts.len() - 1
            });
            if count.is_none() {
                out.rib
                    .unread
                    .push(gap(file, i, name, "invalid IPv6 route count or unit"));
            }
            legend = false;
            i += 1;
            continue;
        }
        if t.starts_with(CODES) && t.contains(" - ") {
            legend = true;
            i += 1;
            continue;
        }
        if legend && indented && t.contains(" - ") && !t.starts_with(['%', '^']) {
            i += 1;
            continue;
        }
        legend = false;
        let route = (!indented)
            .then(|| head(t))
            .flatten()
            .filter(|(_, p, _)| !p.is_ipv4());
        if let Some((_, prefix, _)) = &route {
            if let Some(at) = expected {
                counts[at].3 += 1;
            }
            if !prefixes.insert(*prefix) {
                out.rib.unread.push(UnreadRoute {
                    prefix: Some(*prefix),
                    ..gap(file, i, vrf, "duplicate IPv6 route header")
                });
            }
        }
        let end = continuation(lines, i);
        let prefix = route.as_ref().map(|(_, p, _)| *p);
        let Some((code, prefix, d, m)) = route.and_then(|(code, prefix, rest)| {
            let (d, m, after) = distance(&rest)?;
            after.is_empty().then_some((code, prefix, d, m))
        }) else {
            let next = if prefix.is_some() { end } else { i + 1 };
            out.rib.unread.push(UnreadRoute {
                ipv4: false,
                vrf: Some(vrf.to_string()),
                prefix,
                text: "invalid IPv6 route header".into(),
                span: span(file, i, next - 1),
            });
            i = next;
            continue;
        };
        let excluded = multicast.contains(prefix.addr()) && prefix.len() >= MULTICAST_LENGTH;
        let v = vrf.to_string();
        out.vrfs.insert(v.clone());
        let protocol = if code == LOCAL_CONNECTED {
            LOCAL.to_string()
        } else {
            code
        };
        if end == i + 1 {
            out.rib.unread.push(UnreadRoute {
                ipv4: false,
                vrf: Some(v.clone()),
                prefix: Some(prefix),
                text: "missing IPv6 route path".into(),
                span: span(file, i, i),
            });
        }
        for (k, l) in lines.iter().enumerate().take(end).skip(i + 1) {
            let span = span(file, i, k);
            match path(l.trim(), names) {
                Some(_) if excluded => {}
                Some((gateway, interface)) => out.rib.paths.push(RoutePath {
                    vrf: v.clone(),
                    prefix,
                    protocol: protocol.clone(),
                    gateway,
                    interface,
                    other_vrf: None,
                    backup: false,
                    distance: Some(d),
                    metric: Some(m),
                    span,
                }),
                None => out.rib.unread.push(UnreadRoute {
                    ipv4: false,
                    vrf: Some(v.clone()),
                    prefix: Some(prefix),
                    text: "invalid IPv6 route path".into(),
                    span,
                }),
            }
        }
        i = end;
    }
    for (line, name, advertised, seen) in counts {
        if seen != advertised {
            out.rib.unread.push(gap(
                file,
                line,
                name,
                &format!("expected {advertised} IPv6 routes and read {seen}"),
            ));
        }
    }
    out
}

/// Each reply to "show ipv6 route vrf <name>" must describe its requested
/// VRF. Source lines refer to the combined section, including the headers
/// the collector inserted.
fn scoped_routes(text: &str, file: &str, names: &Names) -> Ipv6Rib {
    let lines: Vec<_> = rsim_textfsm::split_lines(text).collect();
    let mut out = Ipv6Rib::default();
    let mut next = 0;
    while next < lines.len() {
        let start = next;
        next += 1;
        let Some(request) = lines[start].strip_prefix(super::profile::ARP_VRF_LINE) else {
            if !lines[start].trim().is_empty() {
                out.rib
                    .unread
                    .push(gap(file, start, DEFAULT_VRF, "missing IPv6 request scope"));
            }
            continue;
        };
        let request = request.trim();
        let failed = request.strip_suffix(super::profile::ARP_VRF_FAILED);
        let vrf = failed.unwrap_or(request);
        while next < lines.len() && !lines[next].starts_with(super::profile::ARP_VRF_LINE) {
            next += 1;
        }
        if vrf.is_empty()
            || vrf == DEFAULT_VRF
            || vrf.contains(char::is_whitespace)
            || failed.is_some()
        {
            out.rib
                .unread
                .push(gap(file, start, vrf, "invalid or failed IPv6 VRF request"));
            continue;
        }
        let table = read(&lines[start + 1..next], file, names, vrf, start + 1);
        if table.vrfs.len() != 1 || !table.vrfs.contains(vrf) {
            out.rib.unread.push(gap(
                file,
                start,
                vrf,
                "missing or mismatched IPv6 VRF reply",
            ));
            continue;
        }
        if !out.vrfs.insert(vrf.to_string()) {
            out.rib
                .unread
                .push(gap(file, start, vrf, "duplicate IPv6 VRF reply"));
            continue;
        }
        out.rib.paths.extend(table.rib.paths);
        out.rib.unread.extend(table.rib.unread);
    }
    out
}

/// An observation with a gap in its set of prefixes cannot prove absence.
/// A route whose prefix is known but whose path is unread affects only
/// lookups for which that prefix could win.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Coverage {
    Incomplete,
    PathsMissing,
    Complete,
}

#[derive(Default)]
struct Table {
    paths: Vec<RoutePath>,
    gaps: Vec<UnreadRoute>,
}

impl Table {
    fn coverage(&self) -> Coverage {
        if self.gaps.is_empty() {
            Coverage::Complete
        } else if self.gaps.iter().any(|g| g.prefix.is_none()) {
            Coverage::Incomplete
        } else {
            Coverage::PathsMissing
        }
    }
}

/// Prefer a complete read. For equal coverage, the default command owns
/// the default table and the VRF-specific command owns its named table.
pub(super) fn select(
    sections: &BTreeMap<String, (Vec<u8>, String)>,
    names: &Names,
    evidence: &mut Evidence,
) -> Option<Result<Ipv6Rib, String>> {
    let mut candidates = BTreeMap::<String, Vec<(&str, Table)>>::new();
    for section in ["rib_ipv6", "rib_ipv6_global", "rib_ipv6_vrfs"] {
        let Some((bytes, file)) = sections.get(section) else {
            continue;
        };
        let text = String::from_utf8_lossy(bytes);
        let mut read = if section == "rib_ipv6_vrfs" {
            scoped_routes(&text, file, names)
        } else {
            routes(&text, file, names)
        };
        if (read.vrfs.is_empty()
            || (section == "rib_ipv6_global" && !read.vrfs.contains(DEFAULT_VRF)))
            && read.rib.unread.is_empty()
        {
            read.rib
                .unread
                .push(gap(file, 0, DEFAULT_VRF, "no IPv6 route table"));
        }
        if !read.rib.unread.is_empty() {
            evidence.unread.insert(section, read.rib.unread.clone());
        }
        let mut tables = BTreeMap::<String, Table>::new();
        for vrf in read.vrfs {
            tables.entry(vrf).or_default();
        }
        for path in read.rib.paths {
            tables
                .get_mut(&path.vrf)
                .expect("an observed path belongs to a table")
                .paths
                .push(path);
        }
        for issue in read.rib.unread {
            if let Some(table) = issue.vrf.as_ref().and_then(|v| tables.get_mut(v)) {
                table.gaps.push(issue);
            }
        }
        for (vrf, table) in tables {
            candidates.entry(vrf).or_default().push((section, table));
        }
    }

    let mut result = Ipv6Rib::default();
    for (vrf, mut observations) in candidates {
        let specific = if vrf == DEFAULT_VRF {
            "rib_ipv6_global"
        } else {
            "rib_ipv6_vrfs"
        };
        observations.sort_by_key(|(section, table)| {
            (
                table.coverage(),
                *section == specific,
                *section == "rib_ipv6",
            )
        });
        let (source, mut table) = observations.pop().expect("at least one observation");
        if table.coverage() == Coverage::PathsMissing {
            // A companion read may have recovered the entire path group.
            // Replace that prefix as a unit, including all its equal paths.
            let mut missing: BTreeSet<_> = table.gaps.iter().filter_map(|u| u.prefix).collect();
            for (_, other) in observations.into_iter().rev() {
                if other.coverage() == Coverage::Incomplete {
                    continue;
                }
                let damaged: BTreeSet<_> = other.gaps.iter().filter_map(|u| u.prefix).collect();
                let recovered: Vec<_> = other
                    .paths
                    .into_iter()
                    .filter(|p| missing.contains(&p.prefix) && !damaged.contains(&p.prefix))
                    .collect();
                let prefixes: BTreeSet<_> = recovered.iter().map(|p| p.prefix).collect();
                table.paths.retain(|p| !prefixes.contains(&p.prefix));
                table.paths.extend(recovered);
                missing.retain(|p| !prefixes.contains(p));
                table
                    .gaps
                    .retain(|u| u.prefix.is_none_or(|p| missing.contains(&p)));
            }
        }
        evidence.selected.insert(vrf.clone(), source);
        result.vrfs.insert(vrf);
        result.rib.paths.extend(table.paths);
        result.rib.unread.extend(table.gaps);
    }
    (!result.vrfs.is_empty()).then_some(Ok(result))
}

/// Command-level health remains available after selection.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    pub unread: BTreeMap<&'static str, Vec<UnreadRoute>>,
    pub selected: BTreeMap<String, &'static str>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "\
IPv6 Routing Table - default - 7 entries
Codes: C - Connected, L - Local, S - Static, U - Per-user Static route
       B - BGP, R - RIP, H - NHRP, I1 - ISIS L1
       lp - LISP publications, a - Application, m - OMP
S   ::/0 [1/0]
     via 2001:DB8:0:1::2
C   2001:DB8:0:1::/64 [0/0]
     via GigabitEthernet1, directly connected
L   2001:DB8:0:1::1/128 [0/0]
     via GigabitEthernet1, receive
LC  2001:DB8:FFFF::1/128 [0/0]
     via Loopback0, receive
OE2 2001:DB8:100::/48 [110/20]
     via FE80::200:5EFF:FE00:5311, GigabitEthernet1
     via FE80::200:5EFF:FE00:5312, GigabitEthernet2
B   2001:DB8:200::/48 [200/0]
     via 2001:DB8::9%BLUE, indirectly connected
L   FF00::/8 [0/0]
     via Null0, receive
IPv6 Routing Table - BLUE - 1 entries
Codes: C - Connected, L - Local, S - Static, U - Per-user Static route
S   2001:DB8:9::/48 [5/0]
     via Null0, directly connected
";

    #[test]
    fn only_a_complete_count_and_a_path_for_each_route_establish_a_table() {
        let read = |s: &str| routes(s, "e1/rib_ipv6", &Names::default());
        let header = "IPv6 Routing Table - default - 1 entry";
        let row = "S 2001:DB8:ABC::/48 [1/0]";
        let path = "     via 2001:DB8:2::2";
        for at in 0..=header.len() {
            let r = read(&header[..at]);
            assert!(
                !r.vrfs.contains(DEFAULT_VRF) || !r.rib.unread.is_empty(),
                "{at} {r:?}"
            );
        }
        for count in ["0 entries", "1 entry", "1 entries"] {
            let body = if count.starts_with('0') {
                String::new()
            } else {
                format!("{row}\n{path}\n")
            };
            for scope in ["", "default - "] {
                let r = read(&format!("IPv6 Routing Table - {scope}{count}\n{body}"));
                assert!(r.vrfs.contains(DEFAULT_VRF), "{r:?}");
                assert!(r.rib.unread.is_empty(), "{r:?}");
                assert_eq!(r.rib.paths.len(), usize::from(!body.is_empty()));
            }
        }
        let legacy = read(&format!("{row}\n{path}"));
        assert!(legacy.rib.unread.is_empty());
        assert_eq!(legacy.rib.paths.len(), 1);
        for suffix in [
            "bad entries",
            "-1 entries",
            "1 entry extra",
            "0 entry",
            "1 path",
            "1.5 entries",
            "18446744073709551616 entries",
        ] {
            let r = read(&format!("IPv6 Routing Table - default - {suffix}"));
            assert!(
                r.rib
                    .unread
                    .iter()
                    .any(|u| u.span.first_line == 1 && u.vrf.as_deref() == Some(DEFAULT_VRF)),
                "{suffix} {r:?}"
            );
        }
        for body in [
            format!("{row}\n"),
            format!("{row}\n     via"),
            format!("{row}\n{path}\n{row}\n{path}"),
            format!("{row}\n{path}\nIPv6 Routing Table - default - 0 entries"),
            format!("Codes: C - Connected\n     % Command failed\n{row}\n{path}"),
        ] {
            let r = read(&format!("{header}\n{body}"));
            assert!(!r.rib.unread.is_empty(), "{body} {r:?}");
        }
        let r = read(&format!("{header}\n{row}\n{path}\n     via 2001:DB8:2::3"));
        assert!(r.rib.unread.is_empty(), "{r:?}");
        assert_eq!(r.rib.paths.len(), 2);
    }

    #[test]
    fn scoped_reads_validate_the_vrf_and_recover_missing_prefix_paths_as_groups() {
        let first = "S 2001:DB8:ABC::/48 [1/0]";
        let second = "S 2001:DB8:BAD::/48 [1/0]";
        let alternate = format!(
            "IPv6 Routing Table - RED - 2 entries\n{first}\n     via 2001:DB8:2::1\n     via 2001:DB8:2::2\n{second}\n"
        );
        let primary = format!(
            "VRF: BLUE failed\nVRF: RED\nIPv6 Routing Table RED - 2 entries\n{first}\n{second}\n     via 2001:DB8:3::1\n"
        );
        let read = |response: &str| {
            let input = BTreeMap::from([
                (
                    "rib_ipv6".into(),
                    (alternate.as_bytes().to_vec(), "all".into()),
                ),
                (
                    "rib_ipv6_vrfs".into(),
                    (response.as_bytes().to_vec(), "named".into()),
                ),
            ]);
            let mut evidence = Evidence::default();
            let table = select(&input, &Names::default(), &mut evidence)
                .unwrap()
                .unwrap();
            assert!(evidence.unread.contains_key("rib_ipv6"));
            assert!(evidence.unread.contains_key("rib_ipv6_vrfs"));
            assert_eq!(table.vrfs, ["RED".to_string()].into());
            table.rib
        };
        let merged = read(&primary);
        assert!(merged.unread.is_empty());
        assert_eq!(merged.paths.len(), 3);
        for (gateway, file, line) in [
            ("2001:db8:2::1", "all", 2),
            ("2001:db8:2::2", "all", 2),
            ("2001:db8:3::1", "named", 5),
        ] {
            let path = merged
                .paths
                .iter()
                .find(|p| p.gateway == gateway.parse().ok())
                .unwrap();
            assert_eq!(path.span.file.as_ref(), file);
            assert_eq!(path.span.first_line, line);
        }
        let wrong = read(&primary.replace("VRF: RED", "VRF: BLUE"));
        assert_eq!(wrong.paths.len(), 2);
        assert_eq!(wrong.unread.len(), 1);
        assert_eq!(wrong.unread[0].prefix, "2001:db8:bad::/48".parse().ok());
    }

    #[test]
    fn the_routes_of_each_table_with_their_paths() {
        crate::cases::check!(
            the_routes_of_each_table_with_their_paths_case,
            a_route_table_with_lone_cr_line_ends_gives_the_routes_of_lf_line_ends,
        );
    }

    fn the_routes_of_each_table_with_their_paths_case() {
        let r = routes(TABLE, "f", &Names::default());
        assert_eq!(r.vrfs, ["BLUE", "default"].map(String::from).into());
        let of = |p: &str| -> Vec<&RoutePath> {
            r.rib
                .paths
                .iter()
                .filter(|x| x.prefix == p.parse().unwrap())
                .collect()
        };
        let d = of("::/0");
        assert_eq!((d[0].protocol.as_str(), d[0].distance), ("S", Some(1)));
        assert_eq!(d[0].gateway, "2001:db8:0:1::2".parse().ok());
        assert_eq!((d[0].span.first_line, d[0].span.last_line), (5, 6));
        let c = of("2001:db8:0:1::/64");
        assert_eq!(c[0].interface.as_deref(), Some("GigabitEthernet1"));
        assert_eq!(of("2001:db8:ffff::1/128")[0].protocol, "L");
        let o = of("2001:db8:100::/48");
        assert_eq!(o.len(), 2);
        assert_eq!(o[1].interface.as_deref(), Some("GigabitEthernet2"));
        assert_eq!(o[1].metric, Some(20));
        let s = of("2001:db8:9::/48");
        assert_eq!(
            (s[0].vrf.as_str(), s[0].interface.as_deref()),
            ("BLUE", Some("Null0"))
        );
        assert!(of("ff00::/8").is_empty());
        assert_eq!(r.rib.unread.len(), 1);
        assert_eq!(r.rib.unread[0].prefix, "2001:db8:200::/48".parse().ok());
    }

    fn a_route_table_with_lone_cr_line_ends_gives_the_routes_of_lf_line_ends() {
        let want = routes(TABLE, "f", &Names::default());
        assert!(!want.rib.paths.is_empty());
        let cr = TABLE.replace('\n', "\r");
        assert_eq!(routes(&cr, "f", &Names::default()), want);
    }
}
