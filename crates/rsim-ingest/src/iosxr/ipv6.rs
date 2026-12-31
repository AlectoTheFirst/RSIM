//! The IPv6 route table and the IPv6 neighbour table of an IOS-XR router,
//! read by their lines. The IOS-XE reader uses the row types, the merge and
//! the neighbour reader.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

use rsim_core::{Prefix, SourceSpan};

use super::profile::{BACKUP_MARK, DEFAULT_VRF};
use super::state::{ArpRow, Rib, RoutePath, Section, UnreadRoute, is_time_line};
use crate::nxos::names::Names;
use crate::nxos::state::mac;

/// The line before the route table of a VRF.
const VRF_LINE: &str = "VRF: ";
/// The start of the legend of the route codes. The legend ends at an empty
/// line.
const CODES: &str = "Codes:";
/// The start of a line with which the router states that a table has no
/// route.
const NOTE: char = '%';
/// The words of a connected route after its prefix.
const CONNECTED: &str = "is directly connected";
/// The words before the VRF of a next hop in another VRF.
const OTHER_VRF: &str = "(nexthop in vrf ";
/// The start of the header of the neighbour table.
const NEIGHBOUR_HEADER: &str = "IPv6 Address";
/// The start of a row of the neighbour table with no address, for example
/// `[Mcast adjacency]`.
const NO_ADDRESS: char = '[';

/// An IPv6 route table section: the paths and the lines that are not read,
/// and the VRFs whose table the section holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ipv6Rib {
    pub rib: Rib,
    pub vrfs: BTreeSet<String>,
}

pub(crate) fn span(file: &str, first: usize, last: usize) -> SourceSpan {
    let n = |i: usize| u32::try_from(i + 1).unwrap_or(u32::MAX);
    SourceSpan::new(file, n(first), n(last))
}

/// The route code, the prefix and the words after the prefix of a route
/// line: the prefix is the second or the third word.
pub(crate) fn head(line: &str) -> Option<(String, Prefix, String)> {
    let w: Vec<&str> = line.split_whitespace().collect();
    let at =
        (1..w.len().min(3)).find(|i| w[*i].contains('/') && w[*i].parse::<Prefix>().is_ok())?;
    Some((
        w[..at].join(" "),
        w[at].parse().ok()?,
        w[at + 1..].join(" "),
    ))
}

/// The distance and the metric of `[<distance>/<metric>]` at the start of
/// `text`, and the text after it.
pub(crate) fn distance(text: &str) -> Option<(u8, u32, &str)> {
    let (inside, rest) = text.strip_prefix('[')?.split_once(']')?;
    let (d, m) = inside.split_once('/')?;
    Some((d.trim().parse().ok()?, m.trim().parse().ok()?, rest.trim()))
}

/// The lines of a route after its first line: each indented line that is
/// not empty.
pub(crate) fn continuation(lines: &[&str], first: usize) -> usize {
    let mut j = first + 1;
    while j < lines.len()
        && lines[j].starts_with(char::is_whitespace)
        && !lines[j].trim().is_empty()
    {
        j += 1;
    }
    j
}

struct Path {
    gateway: Option<IpAddr>,
    interface: Option<String>,
    other_vrf: Option<String>,
    backup: bool,
    distance: Option<u8>,
    metric: Option<u32>,
}

/// One path of a route: `is directly connected, <time>, <interface>`, or
/// `[<distance>/<metric>] via <gateway>, <time>` with an optional
/// interface, an optional VRF of the next hop and an optional backup mark.
fn path(text: &str, names: &Names) -> Option<Path> {
    let backup = text.trim_end().ends_with(BACKUP_MARK);
    let text = text.trim_end().trim_end_matches(BACKUP_MARK).trim_end();
    if let Some(rest) = text.strip_prefix(CONNECTED) {
        let fields: Vec<&str> = rest.split(',').map(str::trim).collect();
        let [_, _, interface] = fields.as_slice() else {
            return None;
        };
        if interface.is_empty() || interface.contains(' ') {
            return None;
        }
        return Some(Path {
            gateway: None,
            interface: Some(names.resolve(interface)),
            other_vrf: None,
            backup,
            distance: None,
            metric: None,
        });
    }
    let (d, m, rest) = distance(text)?;
    let rest = rest.strip_prefix("via ")?;
    let mut fields = rest.split(',').map(str::trim);
    let hop = fields.next()?;
    let (gateway, other_vrf) = match hop.split_once(' ') {
        None => (hop, None),
        Some((g, v)) => (
            g,
            Some(v.trim().strip_prefix(OTHER_VRF)?.strip_suffix(')')?.trim()),
        ),
    };
    let gateway: IpAddr = gateway.parse().ok()?;
    let _time = fields.next()?;
    let interface = fields.next();
    if fields.next().is_some() || interface.is_some_and(|i| i.is_empty() || i.contains(' ')) {
        return None;
    }
    Some(Path {
        gateway: Some(gateway),
        interface: interface.map(|i| names.resolve(i)),
        other_vrf: other_vrf.map(str::to_string),
        backup,
        distance: Some(d),
        metric: Some(m),
    })
}

/// Reads the answer of `show route vrf all ipv6`. The routes before the
/// first VRF line are the routes of the default VRF. A route line, and each
/// path of it, that is not read is an unread line with its prefix.
pub fn routes(text: &str, file: &str, names: &Names) -> Ipv6Rib {
    #[cfg(test)]
    crate::iosxr::state::decode_counts::record(super::profile::PLATFORM, file);
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Ipv6Rib::default();
    let mut vrf: Option<String> = None;
    let mut legend = false;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let t = line.trim();
        if t.is_empty() {
            legend = false;
            i += 1;
            continue;
        }
        if legend || is_time_line(t) {
            i += 1;
            continue;
        }
        // A VRF header or time stamp alone is not an empty routing table.
        // Count the command's explicit no-match answer or the completed
        // gateway line. A positive default still needs its route row.
        if matches!(
            t,
            "Gateway of last resort is not set" | "% No matching routes found"
        ) {
            out.vrfs
                .insert(vrf.as_deref().unwrap_or(DEFAULT_VRF).to_string());
            i += 1;
            continue;
        }
        if t.starts_with("Gateway of last resort is ") && t.contains(" to network ") {
            i += 1;
            continue;
        }
        if t.starts_with(CODES) {
            legend = true;
            i += 1;
            continue;
        }
        if let Some(v) = t.strip_prefix(VRF_LINE) {
            vrf = Some(v.trim().to_string());
            i += 1;
            continue;
        }
        let read = (!line.starts_with(char::is_whitespace))
            .then(|| head(t))
            .flatten()
            .filter(|(_, p, _)| !p.is_ipv4());
        let Some((protocol, prefix, rest)) = read else {
            out.rib.unread.push(UnreadRoute {
                ipv4: false,
                vrf: vrf.clone(),
                prefix: None,
                text: t.to_string(),
                span: span(file, i, i),
            });
            i += 1;
            continue;
        };
        let v = vrf.clone().unwrap_or_else(|| DEFAULT_VRF.to_string());
        out.vrfs.insert(v.clone());
        let end = continuation(&lines, i);
        // The text of each path with its first and last line. A line that
        // does not start a path goes to the path before it.
        let mut texts: Vec<(String, usize, usize)> = Vec::new();
        if !rest.is_empty() {
            texts.push((rest, i, i));
        }
        for (k, l) in lines.iter().enumerate().take(end).skip(i + 1) {
            let c = l.trim();
            match texts.last_mut() {
                Some(last) if !c.starts_with('[') => {
                    last.0.push(' ');
                    last.0.push_str(c);
                    last.2 = k;
                }
                _ => texts.push((c.to_string(), k, k)),
            }
        }
        if texts.is_empty() {
            out.rib.unread.push(UnreadRoute {
                ipv4: false,
                vrf: Some(v.clone()),
                prefix: Some(prefix),
                text: t.to_string(),
                span: span(file, i, i),
            });
        }
        for (text, first, last) in texts {
            let span = span(file, i.min(first), last);
            match path(&text, names) {
                Some(p) => out.rib.paths.push(RoutePath {
                    vrf: v.clone(),
                    prefix,
                    protocol: protocol.clone(),
                    gateway: p.gateway,
                    interface: p.interface,
                    other_vrf: p.other_vrf,
                    backup: p.backup,
                    distance: p.distance,
                    metric: p.metric,
                    span,
                }),
                None => out.rib.unread.push(UnreadRoute {
                    ipv4: false,
                    vrf: Some(v.clone()),
                    prefix: Some(prefix),
                    text: format!("{protocol} {prefix} {text}"),
                    span,
                }),
            }
        }
        i = end;
    }
    out
}

/// Reads an IPv6 neighbour table of IOS-XR or IOS-XE: each row has the
/// address, the age, the MAC, the state and the interface. A row with no
/// MAC and a row with no address give no neighbour. A line `VRF: <name>`
/// of a section of the VRFs is not a row. Each other line is an error.
pub fn neighbours(text: &str, file: &str, names: &Names) -> Result<Vec<ArpRow>, String> {
    neighbours_from(text, file, names, 0)
}

pub(crate) fn neighbours_from(
    text: &str,
    file: &str,
    names: &Names,
    offset: usize,
) -> Result<Vec<ArpRow>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let i = i + offset;
        let t = line.trim();
        if t.is_empty()
            || is_time_line(t)
            || t.starts_with(NEIGHBOUR_HEADER)
            || t.starts_with(NO_ADDRESS)
            || t.starts_with(NOTE)
            || t.starts_with(VRF_LINE)
        {
            continue;
        }
        let w: Vec<&str> = t.split_whitespace().collect();
        let (Some(ip), true) = (
            w.first().and_then(|a| a.parse::<Ipv6Addr>().ok()),
            w.len() >= 5,
        ) else {
            return Err(format!("line {} not read: {t}", i + 1));
        };
        if w[3].eq_ignore_ascii_case("INCMP") || w[3].eq_ignore_ascii_case("INCOMPLETE") {
            continue;
        }
        let Some(mac) = mac(w[2]) else {
            continue;
        };
        out.push(ArpRow {
            ip: IpAddr::V6(ip),
            mac,
            interface: names.resolve(w[4]),
            span: span(file, i, i),
        });
    }
    Ok(out)
}

/// Adds the IPv6 route table section to the route table section, and gives
/// the VRFs whose IPv6 table is read. The two commands are independent.
/// A successful IPv6 read cannot establish that an IPv4 table is empty.
pub(crate) fn merge(
    rib: &mut Section<Rib>,
    ipv6: Option<Result<Ipv6Rib, String>>,
) -> BTreeSet<String> {
    if let Some(Ok(v6)) = &ipv6
        && !v6.vrfs.is_empty()
        && !matches!(rib, Some(Ok(_)))
    {
        let mut routes = Rib::default();
        if matches!(rib, Some(Err(_))) {
            routes
                .notes
                .push("IPv4 route table section not read".into());
        }
        *rib = Some(Ok(routes));
    }
    let Some(Ok(rib)) = rib else {
        return BTreeSet::new();
    };
    match ipv6 {
        None => BTreeSet::new(),
        Some(Err(e)) => {
            rib.notes.push(format!(
                "IPv6 route table section not read: {e}, each IPv6 route lookup unknown"
            ));
            BTreeSet::new()
        }
        Some(Ok(v6)) => {
            rib.paths.extend(v6.rib.paths);
            rib.unread.extend(v6.rib.unread);
            rib.notes.extend(v6.rib.notes);
            v6.vrfs
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "\
Tue Nov 17 20:52:43.123 UTC

Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path
       U - per-user static route, o - ODR, L - local, G  - DAGR, l - LISP

Gateway of last resort is 2001:db8:0:1::2 to network ::

S*   ::/0
      [1/0] via 2001:db8:0:1::2, 1d02h
C    2001:db8:0:1::/64 is directly connected,
      1d02h, TenGigE0/0/0/1
L    2001:db8:0:1::1/128 is directly connected,
      1d02h, TenGigE0/0/0/1
O E2 2001:db8:100::/48
      [110/20] via fe80::200:5eff:fe00:5311, 00:10:02, TenGigE0/0/0/1
      [110/30] via fe80::200:5eff:fe00:5312, 00:10:02, TenGigE0/0/0/2 (!)
B    2001:db8:200::/48
      [200/0] via 2001:db8::9 (nexthop in vrf BLUE), 00:10:02
B    2001:db8:300::/48
      [200/0] through 2001:db8::9

VRF: RED

% No matching routes found

VRF: BLUE

C    2001:db8:0:2::/64 is directly connected,
      1d02h, TenGigE0/0/0/2
";

    #[test]
    fn the_routes_of_each_vrf_with_their_paths() {
        let r = routes(TABLE, "f", &Names::default());
        assert_eq!(r.vrfs, ["BLUE", "RED", "default"].map(String::from).into());
        let of = |p: &str| -> Vec<&RoutePath> {
            r.rib
                .paths
                .iter()
                .filter(|x| x.prefix.to_string() == p)
                .collect()
        };
        let d = of("::/0");
        assert_eq!(d[0].protocol, "S*");
        assert_eq!(d[0].gateway, "2001:db8:0:1::2".parse().ok());
        assert_eq!((d[0].distance, d[0].metric), (Some(1), Some(0)));
        assert_eq!((d[0].span.first_line, d[0].span.last_line), (8, 9));
        let c = of("2001:db8:0:1::/64");
        assert_eq!(c[0].interface.as_deref(), Some("TenGigE0/0/0/1"));
        assert_eq!(c[0].gateway, None);
        let o = of("2001:db8:100::/48");
        assert_eq!(o.len(), 2);
        assert_eq!(o[0].protocol, "O E2");
        assert!(!o[0].backup && o[1].backup);
        assert_eq!(o[1].interface.as_deref(), Some("TenGigE0/0/0/2"));
        assert_eq!(
            of("2001:db8:200::/48")[0].other_vrf.as_deref(),
            Some("BLUE")
        );
        assert_eq!(of("2001:db8:0:2::/64")[0].vrf, "BLUE");
        assert_eq!(r.rib.unread.len(), 1);
        assert_eq!(r.rib.unread[0].prefix, "2001:db8:300::/48".parse().ok());
        assert_eq!(r.rib.unread[0].vrf.as_deref(), Some("default"));
    }

    #[test]
    fn only_a_completed_empty_vrf_proves_no_ipv6_route() {
        let start = "VRF: default\n\nGateway of last resort is not set\n\nVRF: RED\n";
        for (tail, complete, errors) in [
            ("Gateway of last resort is not set\n", true, 0),
            ("", false, 0),
            ("Gateway of last res", false, 1),
            ("% Invalid input\n", false, 1),
            ("% No matching routes found\n", true, 0),
        ] {
            let r = routes(&format!("{start}{tail}"), "f", &Names::default());
            assert!(r.vrfs.contains("default"));
            assert_eq!(r.vrfs.contains("RED"), complete, "{tail}");
            assert_eq!(r.rib.unread.len(), errors, "{tail}");
            for row in r.rib.unread {
                assert_eq!(row.vrf.as_deref(), Some("RED"));
                assert_eq!(row.span.first_line, 6);
            }
        }
    }

    #[test]
    fn the_neighbours_with_a_mac() {
        let text = "\
Tue Nov 17 20:52:43.123 UTC
IPv6 Address                             Age Link-layer Addr State Interface            Location
2001:db8:0:1::2                           12 0000.5e00.5311  REACH TenGigE0/0/0/1       0/0/CPU0
2001:db8:0:1::3                            - -               INCMP TenGigE0/0/0/1       0/0/CPU0
[Mcast adjacency]                          - 0000.0000.0000  REACH TenGigE0/0/0/1       0/0/CPU0
";
        let rows = neighbours(text, "f", &Names::default()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip, "2001:db8:0:1::2".parse::<IpAddr>().unwrap());
        assert_eq!(rows[0].interface, "TenGigE0/0/0/1");
        assert_eq!(rows[0].span.first_line, 3);
        assert!(neighbours("Neighbor table\n", "f", &Names::default()).is_err());
    }
}
