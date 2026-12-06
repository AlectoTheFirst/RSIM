//! The member state of the port channels of `show port-channel summary`
//! (NX-OS) and `show etherchannel summary` (IOS-XE), and of the bundles of
//! `show bundle` (IOS-XR), in the section `bundle_members`, after HST
//! `cisco_common.parse_mtu`.

use std::collections::BTreeMap;

use crate::nxos::names::Names;

/// The form of the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// `show port-channel summary` and `show etherchannel summary`: a line
    /// `<group> Po<n>(<flags>) ...` with the members as `<port>(<flag>)`.
    Summary,
    /// `show bundle`: a line `Bundle-Ether<n>`, a line `Status: <state>`
    /// and a line `<port> Local <state> ...` for each member.
    Bundle,
}

/// A member port in the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The config name of the port channel or the bundle.
    pub aggregate: String,
    /// The flag or the state word of the member.
    pub status: String,
    /// True for a member that forwards in an aggregate that is up, false for
    /// a known state of a member that does not, and `None` for a state word
    /// that the reader does not know.
    pub bundled: Option<bool>,
}
/// The member flags of a port channel summary that the reader knows.
const SUMMARY_FLAGS: &[&str] = &["P", "D", "H", "I", "s", "r", "M", "w"];
/// The member states of `show bundle` that the reader knows.
const BUNDLE_STATES: &[&str] = &["Active", "Standby", "Configured", "Detached", "Negotiating"];

/// The members of each port channel or bundle of the answer `text`, by the
/// config name of the member port.
pub fn read(text: &str, form: Form, names: &Names) -> BTreeMap<String, Member> {
    let mut out = BTreeMap::new();
    let mut aggregate: Option<String> = None;
    let mut up: Option<bool> = None;
    for line in text.lines() {
        let found: Vec<(String, String)> = match form {
            Form::Bundle => {
                let t = line.trim();
                if let Some(n) = t
                    .strip_prefix("Bundle-Ether")
                    .map(str::trim_start)
                    .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                {
                    aggregate = Some(format!("Bundle-Ether{n}"));
                    up = None;
                } else if t.starts_with("Bundle-") {
                    aggregate = None;
                }
                if line.starts_with(char::is_whitespace)
                    && let Some(v) = t.strip_prefix("Status:")
                    && v.starts_with(char::is_whitespace)
                {
                    up = Some(v.trim() == "Up");
                }
                let w: Vec<&str> = line.split_whitespace().collect();
                match w.as_slice() {
                    [port, "Local", state, ..] if xr_member_name(port) => {
                        let state: String = state
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        vec![((*port).to_string(), state)]
                    }
                    _ => Vec::new(),
                }
            }
            Form::Summary => {
                let mut rest = line;
                if let Some((agg, flags, after)) = summary_head(line) {
                    aggregate = Some(agg.to_string());
                    up = Some(flags.contains('U'));
                    rest = after;
                } else if !line.trim().is_empty() && !line.starts_with(char::is_whitespace) {
                    aggregate = None;
                }
                summary_members(rest)
            }
        };
        let Some(agg) = &aggregate else { continue };
        for (port, status) in found {
            let (eligible, known) = match form {
                Form::Bundle => (status == "Active", BUNDLE_STATES.contains(&status.as_str())),
                Form::Summary => (status == "P", SUMMARY_FLAGS.contains(&status.as_str())),
            };
            out.insert(
                names.resolve(&port),
                Member {
                    aggregate: names.resolve(agg),
                    bundled: known.then_some(eligible && up == Some(true)),
                    status,
                },
            );
        }
    }
    out
}

/// The port channel, its flags and the rest of a line
/// `<group> Po<n>(<flags>) ...` of a port channel summary.
fn summary_head(line: &str) -> Option<(&str, &str, &str)> {
    let t = line.trim_start();
    let group_end = t.find(|c: char| !c.is_ascii_digit())?;
    if group_end == 0 {
        return None;
    }
    let after_group = &t[group_end..];
    let p = after_group.trim_start();
    if p.len() == after_group.len() || !p.starts_with("Po") {
        return None;
    }
    let open = p.find('(')?;
    let name = &p[..open];
    if name.len() == 2 || !name[2..].chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let close = open + p[open..].find(')')?;
    let flags = &p[open + 1..close];
    if flags.is_empty() || !flags.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    Some((name, flags, &p[close + 1..]))
}

/// The `(port, flag)` pairs of a line of a port channel summary: a word of
/// word characters, `/`, `.` and `-`, followed by `(<letters>)`. The port
/// starts at the first ASCII letter of the word and holds a digit after
/// that letter.
fn summary_members(line: &str) -> Vec<(String, String)> {
    let word_char = |c: char| c.is_alphanumeric() || "_/.-".contains(c);
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(open) = rest.find('(') {
        let before = &rest[..open];
        let start = before
            .char_indices()
            .rev()
            .take_while(|(_, c)| word_char(*c))
            .last()
            .map_or(open, |(i, _)| i);
        let word = &before[start..];
        let after = &rest[open + 1..];
        let close = after.find(')');
        if let Some(close) = close
            && !word.is_empty()
            && close > 0
            && after[..close].chars().all(|c| c.is_ascii_alphabetic())
            && let Some(first) = word.find(|c: char| c.is_ascii_alphabetic())
            && word[first + 1..].chars().any(|c| c.is_ascii_digit())
        {
            out.push((word[first..].to_string(), after[..close].to_string()));
        }
        rest = &rest[open + 1..];
    }
    out
}

/// True when `token` has a digit after its first character, with only word
/// characters, `.` and `/` after that digit.
fn xr_member_name(token: &str) -> bool {
    for c in token.chars().skip(1).collect::<Vec<_>>().into_iter().rev() {
        if c.is_ascii_digit() {
            return true;
        }
        if !(c.is_alphanumeric() || "_./".contains(c)) {
            return false;
        }
    }
    false
}

/// Removes from `channel`, the port channel of each member port of the
/// config, each member that `members` does not hold as a bundled member of
/// that port channel, so the link join reads its neighbour records on the
/// port itself. Gives a note for each removed member and for each member
/// whose state the reader does not know.
pub fn keep_bundled(
    channel: &mut BTreeMap<String, String>,
    members: &BTreeMap<String, Member>,
) -> Vec<String> {
    let mut notes = Vec::new();
    channel.retain(|port, ch| match members.get(port) {
        Some(m) if !m.aggregate.eq_ignore_ascii_case(ch) => {
            notes.push(format!(
                "{port}: a member of {} in the section bundle_members, a member of {ch} in the config, not in the port channel",
                m.aggregate
            ));
            false
        }
        Some(Member {
            bundled: Some(true),
            ..
        }) => true,
        Some(Member {
            bundled: None,
            status,
            ..
        }) => {
            notes.push(format!(
                "{port}: member state {status} of {ch} not known, in the port channel"
            ));
            true
        }
        Some(Member { status, .. }) => {
            notes.push(format!(
                "{port}: member state {status} of {ch}, not in the port channel"
            ));
            false
        }
        None => {
            notes.push(format!(
                "{port}: not a member of {ch} in the section bundle_members, not in the port channel"
            ));
            false
        }
    });
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_of_a_port_channel_summary_is_bundled_with_the_flag_p_in_a_channel_that_is_up() {
        let text = "\
Group Port-       Type     Protocol  Member Ports
      Channel
--------------------------------------------------------------------------------
10    Po10(SU)    Eth      LACP      Eth1/1(P)    Eth1/2(s)
                                     Eth1/3(P)
20    Po20(SD)    Eth      LACP      Eth1/4(D)
";
        let m = read(text, Form::Summary, &Names::default());
        let bundled: Vec<(&str, Option<bool>)> =
            m.iter().map(|(p, m)| (p.as_str(), m.bundled)).collect();
        assert_eq!(
            bundled,
            [
                ("Eth1/1", Some(true)),
                ("Eth1/2", Some(false)),
                ("Eth1/3", Some(true)),
                ("Eth1/4", Some(false)),
            ]
        );
        assert_eq!(m["Eth1/3"].aggregate, "Po10");
    }

    #[test]
    fn a_member_of_show_bundle_is_bundled_when_active_in_a_bundle_that_is_up() {
        let text = "\
Bundle-Ether1
  Status:                                    Up
  Port                  Device           State        Port ID         B/W, kbps
  --------------------  ---------------  -----------  --------------  ----------
  Gi0/0/0/0             Local            Active       0x8000, 0x0001     1000000
  Gi0/0/0/1             Local            Standby      0x8000, 0x0002     1000000
  Gi0/0/0/2             Local            Waiting      0x8000, 0x0003     1000000
Bundle-Ether2
  Status:                                    Down
  Gi0/0/0/3             Local            Active       0x8000, 0x0004     1000000
";
        let m = read(text, Form::Bundle, &Names::default());
        assert_eq!(m["Gi0/0/0/0"].bundled, Some(true));
        assert_eq!(m["Gi0/0/0/1"].bundled, Some(false));
        assert_eq!(m["Gi0/0/0/2"].bundled, None);
        assert_eq!(m["Gi0/0/0/3"].bundled, Some(false));
        assert_eq!(m["Gi0/0/0/3"].aggregate, "Bundle-Ether2");
    }

    #[test]
    fn a_member_that_is_not_bundled_leaves_the_channel_map() {
        let mut channel = BTreeMap::from([
            ("a".to_string(), "Po1".to_string()),
            ("b".to_string(), "Po1".to_string()),
            ("c".to_string(), "Po1".to_string()),
            ("d".to_string(), "Po1".to_string()),
        ]);
        let member = |bundled| Member {
            aggregate: "Po1".into(),
            status: "x".into(),
            bundled,
        };
        let members = BTreeMap::from([
            ("a".to_string(), member(Some(true))),
            ("b".to_string(), member(Some(false))),
            ("c".to_string(), member(None)),
        ]);
        let notes = keep_bundled(&mut channel, &members);
        assert_eq!(channel.keys().collect::<Vec<_>>(), ["a", "c"]);
        assert_eq!(notes.len(), 3);
    }
}
