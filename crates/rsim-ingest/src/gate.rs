//! The gate of the unhandled top-level and VRF stanzas of an indented
//! config: NX-OS, IOS-XE and IOS-XR. An unhandled stanza at the top level,
//! or below the stanza of a VRF, gives `Unknown` for the packets of its
//! scope. The `GATE` table of the vendor profile gives the scope of a path.
//! A top-level path with no entry has the scope [`Scope::Device`], and a
//! path below a VRF stanza with no entry has the scope [`Scope::Vrf`]. An
//! unhandled child of another top-level stanza that is not unhandled gives a
//! gate only with an entry of 2 segments.

use crate::coverage::{State, Table, matches};
use crate::nxos::config::{Interface, Lines, vlan_list};
use crate::stanza::{Document, Stanza};

/// The packets for which an unhandled stanza gives `Unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Each packet that enters the device, at a routed interface or a
    /// switch port.
    Device,
    /// Each packet that enters a routed interface of the VRF: the VRF of
    /// the parent VRF stanza, or for a top-level stanza the VRF after the
    /// word `vrf` of its line. A top-level line with no such word has the
    /// scope [`Scope::Device`].
    Vrf,
    /// Each frame of the VLANs of the last word of the line, at a switch
    /// port, and each packet that enters the SVI of such a VLAN. A line
    /// whose last word is not a VLAN list gives each VLAN.
    Vlan,
    /// Each IPv6 packet that enters a routed interface.
    Ipv6Only,
    /// Each packet to an address of the device, after the route lookup.
    LocalInput,
    /// No packet. Another reader gives `Unknown` for the packets that the
    /// stanza changes, or the stanza changes no forwarding.
    None,
}

/// An entry of the `GATE` table of a vendor profile: the path of the
/// stanza, with the segments of [`crate::coverage::Entry`], and its scope.
/// The entry with the longest path that matches the start of the path of a
/// stanza decides.
pub type Entry = (&'static str, Scope);

/// An unhandled stanza with a scope other than [`Scope::None`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    /// The masked keys of the path of the stanza, joined by `/`.
    pub text: String,
    pub scope: Scope,
    /// The VRF of [`Scope::Vrf`].
    pub vrf: Option<String>,
    /// The VLANs of [`Scope::Vlan`] as ranges.
    pub vlans: Vec<(u16, u16)>,
    pub lines: Lines,
}

impl Gate {
    /// The reason of the `Unknown` result of the gate.
    pub fn reason(&self) -> String {
        format!("{} not lowered", self.text)
    }

    /// True if the gate applies at the routed interface `i`, whose VRF
    /// is `default_vrf` when it has no `vrf` line.
    pub fn routed(&self, i: &Interface, default_vrf: &str) -> bool {
        match self.scope {
            Scope::Device | Scope::Ipv6Only => true,
            Scope::Vrf => self.vrf.as_deref() == Some(i.vrf.as_deref().unwrap_or(default_vrf)),
            Scope::Vlan => crate::nxos::layer2::svi_vlan(&i.name)
                .is_some_and(|v| self.vlans.iter().any(|(a, b)| (*a..=*b).contains(&v))),
            Scope::LocalInput | Scope::None => false,
        }
    }
}

/// The gates of the routed interface `i`.
pub fn of(gates: &[Gate], i: &Interface, default_vrf: &str) -> Vec<Gate> {
    gates
        .iter()
        .filter(|g| g.routed(i, default_vrf))
        .cloned()
        .collect()
}

/// The unhandled stanzas of `doc` with a scope other than
/// [`Scope::None`], in the order of the document. `table` decides which
/// stanzas are unhandled, `entries` gives the scopes, and `vrf_of` gives the
/// VRF of a top-level line that is the stanza of a VRF. Below another
/// top-level stanza that is not unhandled, an unhandled child gives a gate
/// with the scope of the entry of 2 segments that matches it, and no gate
/// with no such entry.
pub fn find(
    doc: &Document,
    table: &Table,
    entries: &[Entry],
    vrf_of: fn(&str) -> Option<&str>,
) -> Vec<Gate> {
    let mut out = Vec::new();
    for s in doc.root.children() {
        let path = [s.key.as_str()];
        if table.state(&path) == State::Unhandled {
            let scope = scope(entries, &path).unwrap_or(Scope::Device);
            let vrf = after_vrf(&s.key);
            let scope = match (scope, &vrf) {
                (Scope::Vrf, None) => Scope::Device,
                (other, _) => other,
            };
            push(&mut out, table, &path, s, scope, vrf);
        } else if let Some(v) = vrf_of(&s.key) {
            let mut path = vec![s.key.as_str()];
            below(&mut out, table, entries, s, &mut path, v);
        } else {
            for c in s.children() {
                let path = [s.key.as_str(), c.key.as_str()];
                if table.state(&path) != State::Unhandled {
                    continue;
                }
                let Some(scope) = child_scope(entries, &path) else {
                    continue;
                };
                let scope = match scope {
                    Scope::Vrf => Scope::Device,
                    other => other,
                };
                push(&mut out, table, &path, c, scope, None);
            }
        }
    }
    out
}

/// The scope of the entry of 2 segments that matches the path of a child
/// of a top-level stanza, by the rule of [`scope`].
fn child_scope(entries: &[Entry], path: &[&str]) -> Option<Scope> {
    let two: Vec<Entry> = entries
        .iter()
        .copied()
        .filter(|(p, _)| p.split('/').count() == 2)
        .collect();
    scope(&two, path)
}

/// The top of each unhandled part below the VRF stanza `s` of the VRF `vrf`.
fn below<'a>(
    out: &mut Vec<Gate>,
    table: &Table,
    entries: &[Entry],
    s: &'a Stanza,
    path: &mut Vec<&'a str>,
    vrf: &str,
) {
    for c in s.children() {
        path.push(&c.key);
        if table.state(path) == State::Unhandled {
            let scope = scope(entries, path).unwrap_or(Scope::Vrf);
            push(out, table, path, c, scope, Some(vrf.to_string()));
        } else {
            below(out, table, entries, c, path, vrf);
        }
        path.pop();
    }
}

fn push(
    out: &mut Vec<Gate>,
    table: &Table,
    path: &[&str],
    s: &Stanza,
    scope: Scope,
    vrf: Option<String>,
) {
    if scope == Scope::None {
        return;
    }
    let vlans = if scope == Scope::Vlan {
        s.key
            .split_whitespace()
            .last()
            .and_then(vlan_list)
            .unwrap_or_else(|| vec![(1, 4094)])
    } else {
        Vec::new()
    };
    out.push(Gate {
        text: path
            .iter()
            .map(|k| table.report_key(k))
            .collect::<Vec<_>>()
            .join("/"),
        scope,
        vrf: if scope == Scope::Vrf { vrf } else { None },
        vlans,
        lines: Lines {
            first: s.first_line,
            last: s.last_line,
        },
    });
}

/// The scope of the entry with the longest path that matches the start of
/// `path`, of 2 entries of the same length the first.
fn scope(entries: &[Entry], path: &[&str]) -> Option<Scope> {
    let mut best: Option<(usize, Scope)> = None;
    for (p, s) in entries {
        let segs: Vec<&str> = p.split('/').collect();
        if segs.len() > path.len() || !segs.iter().zip(path).all(|(a, b)| matches(a, b)) {
            continue;
        }
        if best.is_none_or(|(l, _)| segs.len() > l) {
            best = Some((segs.len(), *s));
        }
    }
    best.map(|b| b.1)
}

/// The word after the word `vrf` of a line.
fn after_vrf(line: &str) -> Option<String> {
    let mut w = line.split_whitespace();
    w.by_ref().find(|x| *x == "vrf")?;
    w.next().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coverage::{Entry as CEntry, Reach, State as S};

    fn table() -> Table {
        Table::new(&[
            CEntry {
                path: "vrf context *",
                state: S::Handled,
                reach: Reach::Node,
            },
            CEntry {
                path: "vrf context */description ..",
                state: S::Irrelevant,
                reach: Reach::Subtree,
            },
            CEntry {
                path: "hostname ..",
                state: S::Irrelevant,
                reach: Reach::Subtree,
            },
            CEntry {
                path: "control-plane",
                state: S::Irrelevant,
                reach: Reach::Node,
            },
            CEntry {
                path: "line *",
                state: S::Handled,
                reach: Reach::Node,
            },
        ])
    }

    #[test]
    fn an_unhandled_child_of_a_top_level_stanza_gets_only_the_scope_of_an_entry_of_2_segments() {
        let doc = crate::stanza::read_indented(
            "control-plane\ncontrol-plane\n  service-policy input COPP\nline vty\n  exec-timeout 5\n",
        );
        let entries: &[Entry] = &[
            ("control-plane/..", Scope::LocalInput),
            ("line ..", Scope::None),
        ];
        let got: Vec<_> = find(&doc, &table(), entries, vrf_of)
            .into_iter()
            .map(|g| (g.text, g.scope, g.lines.first))
            .collect();
        assert_eq!(
            got,
            vec![(
                "control-plane/service-policy input COPP".to_string(),
                Scope::LocalInput,
                3
            )]
        );
    }

    fn vrf_of(line: &str) -> Option<&str> {
        line.strip_prefix("vrf context ")
    }

    #[test]
    fn each_unhandled_stanza_gets_the_scope_of_its_entry_or_the_default() {
        let doc = crate::stanza::read_indented(
            "hostname s1\nip local policy route-map PBR\nipv6 route ::/0 2001:db8::1\nvlan configuration 10-20\n  foo\nmonitor session 1\nip pim rp-address 192.0.2.1 vrf RED\nvrf context BLUE\n  description d\n  ip pim ssm range 232.0.0.0/8\n  rd auto\n",
        );
        let entries: &[Entry] = &[
            ("ipv6 route ..", Scope::Ipv6Only),
            ("vlan configuration ..", Scope::Vlan),
            ("monitor ..", Scope::None),
            ("ip pim ..", Scope::Vrf),
            ("vrf context */rd ..", Scope::None),
        ];
        let got: Vec<_> = find(&doc, &table(), entries, vrf_of)
            .into_iter()
            .map(|g| (g.text, g.scope, g.vrf, g.vlans, g.lines.first))
            .collect();
        let s = |x: &str| x.to_string();
        assert_eq!(
            got,
            vec![
                (
                    s("ip local policy route-map PBR"),
                    Scope::Device,
                    None,
                    vec![],
                    2
                ),
                (
                    s("ipv6 route ::/0 2001:db8::1"),
                    Scope::Ipv6Only,
                    None,
                    vec![],
                    3
                ),
                (
                    s("vlan configuration 10-20"),
                    Scope::Vlan,
                    None,
                    vec![(10, 20)],
                    4
                ),
                (
                    s("ip pim rp-address 192.0.2.1 vrf RED"),
                    Scope::Vrf,
                    Some(s("RED")),
                    vec![],
                    7
                ),
                (
                    s("vrf context BLUE/ip pim ssm range 232.0.0.0/8"),
                    Scope::Vrf,
                    Some(s("BLUE")),
                    vec![],
                    10
                ),
            ]
        );
    }
}
