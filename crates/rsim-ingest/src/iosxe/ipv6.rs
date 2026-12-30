//! The IPv6 route tables of an IOS-XE router or switch, read by their
//! lines.

use std::net::{IpAddr, Ipv6Addr};

use rsim_core::Prefix;

use super::profile::DEFAULT_VRF;
use crate::iosxr::ipv6::{Ipv6Rib, continuation, distance, head, span};
use crate::iosxr::state::{RoutePath, UnreadRoute};
use crate::nxos::names::Names;

/// The start of the header of a table, `IPv6 Routing Table - <name> - <n>
/// entries`. The name of the global table is `default`.
const TABLE_HEADER: &str = "IPv6 Routing Table - ";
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
        (Ok(g), None) => Some((Some(g), None)),
        (Ok(g), Some(i)) if !i.is_empty() && !i.contains(' ') => {
            Some((Some(g), Some(names.resolve(i))))
        }
        (Err(_), Some(CONNECTED | RECEIVE)) if !first.contains('%') => {
            Some((None, Some(names.resolve(first))))
        }
        _ => None,
    }
}

/// Reads the answer of `show ipv6 route` or `show ipv6 route vrf *`. A
/// table with no header is the global table. A route line, and each path of
/// it, that is not read is an unread line with its prefix.
pub fn routes(text: &str, file: &str, names: &Names) -> Ipv6Rib {
    #[cfg(test)]
    crate::iosxr::state::decode_counts::record(super::profile::PLATFORM, file);
    let multicast = Prefix::new(IpAddr::V6(MULTICAST), MULTICAST_LENGTH);
    let lines: Vec<&str> = rsim_textfsm::split_lines(text).collect();
    let mut out = Ipv6Rib::default();
    let mut vrf: Option<String> = None;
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
        if let Some(rest) = t.strip_prefix(TABLE_HEADER) {
            let (name, count) = rest.split_once(" - ").unwrap_or((rest, ""));
            let name = name.trim();
            expected = count.split_once(' ').and_then(|(n, unit)| {
                if !matches!(unit.trim(), "entry" | "entries") {
                    return None;
                }
                let n = n.parse::<usize>().ok()?;
                counts.push((i, name.to_string(), n, 0usize));
                Some(counts.len() - 1)
            });
            vrf = Some(name.to_string());
            out.vrfs.insert(name.to_string());
            legend = false;
            i += 1;
            continue;
        }
        if t.starts_with(CODES) {
            legend = true;
            i += 1;
            continue;
        }
        if legend && indented && !t.starts_with(VIA) {
            i += 1;
            continue;
        }
        legend = false;
        let route = (!indented)
            .then(|| head(t))
            .flatten()
            .filter(|(_, p, _)| !p.is_ipv4());
        if let Some(at) = expected
            && route.is_some()
        {
            counts[at].3 += 1;
        }
        let end = continuation(&lines, i);
        let prefix = route.as_ref().map(|(_, p, _)| *p);
        let Some((code, prefix, d, m)) = route.and_then(|(code, prefix, rest)| {
            let (d, m, after) = distance(&rest)?;
            after.is_empty().then_some((code, prefix, d, m))
        }) else {
            let next = if prefix.is_some() { end } else { i + 1 };
            out.rib.unread.push(UnreadRoute {
                ipv4: false,
                vrf: vrf.clone(),
                prefix,
                text: t.to_string(),
                span: span(file, i, next - 1),
            });
            i = next;
            continue;
        };
        if multicast.contains(prefix.addr()) && prefix.len() >= MULTICAST_LENGTH {
            i = end;
            continue;
        }
        let v = vrf.clone().unwrap_or_else(|| DEFAULT_VRF.to_string());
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
                text: t.to_string(),
                span: span(file, i, i),
            });
        }
        for (k, l) in lines.iter().enumerate().take(end).skip(i + 1) {
            let span = span(file, i, k);
            match path(l.trim(), names) {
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
                    text: format!("{protocol} {prefix} {}", l.trim()),
                    span,
                }),
            }
        }
        i = end;
    }
    for (line, name, advertised, seen) in counts {
        if seen < advertised {
            out.rib.unread.push(UnreadRoute {
                ipv4: false,
                vrf: Some(name),
                prefix: None,
                text: lines[line].trim().to_string(),
                span: span(file, line, line),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "\
IPv6 Routing Table - default - 6 entries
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
    fn the_routes_of_each_table_with_their_paths() {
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

    #[test]
    fn a_route_table_with_lone_cr_line_ends_gives_the_routes_of_lf_line_ends() {
        let want = routes(TABLE, "f", &Names::default());
        assert!(!want.rib.paths.is_empty());
        let cr = TABLE.replace('\n', "\r");
        assert_eq!(routes(&cr, "f", &Names::default()), want);
    }
}
