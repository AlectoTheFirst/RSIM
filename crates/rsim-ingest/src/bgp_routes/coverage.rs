//! Evidence for a device's peer commands, including commands with no paths.

use rsim_core::SourceSpan;
use rsim_routing::bgp::Family;
use rsim_store::{CaptureBgp, SectionStatus};
use std::net::IpAddr;

use super::{Direction, ROUTES, Table};
use crate::bgp::{
    Answer, Collected, NXOS_SESSIONS_DEFAULT, Outcome, SESSIONS, SESSIONS_IPV6, SessionSections,
    VRF_SESSIONS, VRF_SESSIONS_IPV6,
};

/// What the snapshot records about the route section. Older manifests
/// without a capture setting cannot distinguish disabled collection from
/// commands that were never requested.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Capture {
    /// No route section and no record of the collection mode.
    NotCaptured,
    /// The device had BGP collection disabled.
    Off,
    /// The collection allowed route commands but recorded no request.
    NotRequested,
    /// Only summaries were requested or only summaries survive in a
    /// snapshot with no recorded mode.
    SessionsOnly,
    Absent(String),
    Failed(String),
    Stale(String),
    Fresh(SourceSpan),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub vrf: String,
    pub peer: IpAddr,
    pub family: Family,
    pub direction: Direction,
    pub outcome: Outcome,
    pub detail: Option<String>,
    pub paths: usize,
}

impl Command {
    /// The address family of the command, independently of other
    /// families configured on the same transport.
    pub fn family_name(&self) -> &'static str {
        match self.family {
            Family::Ipv4Unicast => "ipv4-unicast",
            Family::Ipv6Unicast => "ipv6-unicast",
            Family::EvpnIpPrefix | Family::EvpnMacIp => "l2vpn-evpn",
        }
    }
}

impl Capture {
    /// A public status without the device response or transport error.
    pub fn name(&self) -> &'static str {
        match self {
            Self::NotCaptured => "not-captured",
            Self::Off => "off",
            Self::NotRequested => "not-requested",
            Self::SessionsOnly => "sessions-only",
            Self::Absent(_) => "absent",
            Self::Failed(_) => "failed",
            Self::Stale(_) => "stale",
            Self::Fresh(_) => "fresh",
        }
    }
}

/// One section per device. The section time is the time recorded for the
/// combined answer, not an inferred timestamp for an individual command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coverage {
    pub cycle: Option<u64>,
    /// The requested mode is independent of the outcome of a read.
    /// A snapshot without this metadata leaves it unknown.
    pub requested: Option<CaptureBgp>,
    pub collected_at: Option<u64>,
    pub capture: Capture,
    pub commands: Vec<Command>,
}

impl Coverage {
    pub(crate) fn new(sections: &SessionSections, tables: &[Table]) -> Self {
        let routes = sections.get(ROUTES);
        let mut cycle = None;
        let mut requested = None;
        let mut collected_at = None;
        let mut stale = None;
        if let Some(Collected::Recorded {
            snapshot,
            requested: mode,
            entry,
            ..
        }) = routes
        {
            cycle = Some(*snapshot);
            requested = *mode;
            if let Some(entry) = entry {
                collected_at = entry.collected_at;
                if let SectionStatus::Old { error } = &entry.status {
                    stale = Some(error.clone());
                }
            }
        }
        let capture = match routes.map_or(Answer::NotCollected, Collected::answer) {
            Answer::NotCollected if requested == Some(CaptureBgp::Off) => Capture::Off,
            Answer::NotCollected if requested == Some(CaptureBgp::Sessions) => {
                Capture::SessionsOnly
            }
            Answer::NotCollected if requested == Some(CaptureBgp::All) => Capture::NotRequested,
            Answer::NotCollected
                if [
                    SESSIONS,
                    NXOS_SESSIONS_DEFAULT,
                    VRF_SESSIONS,
                    SESSIONS_IPV6,
                    VRF_SESSIONS_IPV6,
                ]
                .iter()
                .any(|name| sections.contains_key(*name)) =>
            {
                Capture::SessionsOnly
            }
            Answer::NotCollected => Capture::NotCaptured,
            Answer::Absent(why) => Capture::Absent(why.to_owned()),
            Answer::Failed(why) => {
                stale.map_or_else(|| Capture::Failed(why.to_owned()), Capture::Stale)
            }
            Answer::Fresh(bytes, file) => {
                let lines = bytes.iter().filter(|&&b| b == b'\n').count()
                    + usize::from(!bytes.ends_with(b"\n"));
                Capture::Fresh(SourceSpan::new(
                    file,
                    1,
                    u32::try_from(lines.max(1)).unwrap_or(u32::MAX),
                ))
            }
        };
        let commands = tables
            .iter()
            .map(|t| Command {
                vrf: t.vrf.clone(),
                peer: t.peer,
                family: t.command_family(),
                direction: t.direction,
                outcome: t.outcome,
                detail: t.detail.clone(),
                paths: t.rows.len(),
            })
            .collect();
        Self {
            cycle,
            requested,
            collected_at,
            capture,
            commands,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_store::{Class, Format, SectionEntry};

    #[test]
    fn bgp_request_mode_does_not_override_a_failed_or_stale_route_read() {
        for stale in [false, true] {
            let entry = SectionEntry {
                name: ROUTES.into(),
                command: "peer tables".into(),
                class: Class::Observation,
                format: Format::Text,
                change_hash: None,
                blob: None,
                status: if stale {
                    SectionStatus::Old {
                        error: "timeout".into(),
                    }
                } else {
                    SectionStatus::Missing {
                        error: "timeout".into(),
                    }
                },
                collected_at: stale.then_some(100),
            };
            let mut sections = SessionSections::from([(
                ROUTES.into(),
                Collected::Recorded {
                    snapshot: 8,
                    requested: Some(CaptureBgp::All),
                    entry: Some(Box::new(entry)),
                    bytes: stale.then(|| b"{}".to_vec()),
                    file: "edge/routes".into(),
                },
            )]);
            let coverage = Coverage::new(&sections, &[]);
            assert_eq!(coverage.requested, Some(CaptureBgp::All));
            assert_eq!(coverage.collected_at, stale.then_some(100));
            assert_eq!(
                coverage.capture,
                if stale {
                    Capture::Stale("timeout".into())
                } else {
                    Capture::Failed("timeout".into())
                }
            );
            sections.clear();
            assert_eq!(Coverage::new(&sections, &[]).requested, None);
        }
    }

    #[test]
    fn sessions_only_includes_each_summary_section_without_inventing_a_route_time() {
        for section in [
            SESSIONS,
            NXOS_SESSIONS_DEFAULT,
            VRF_SESSIONS,
            SESSIONS_IPV6,
            VRF_SESSIONS_IPV6,
        ] {
            let sections = SessionSections::from([
                (
                    section.into(),
                    Collected::Fresh(vec![], "edge/summary".into()),
                ),
                (
                    ROUTES.into(),
                    Collected::Recorded {
                        snapshot: 37,
                        requested: None,
                        entry: None,
                        bytes: None,
                        file: "edge/routes".into(),
                    },
                ),
            ]);
            let coverage = Coverage::new(&sections, &[]);
            assert_eq!(coverage.capture, Capture::SessionsOnly, "{section}");
            assert_eq!(coverage.cycle, Some(37));
            assert_eq!(coverage.collected_at, None);
            assert!(coverage.commands.is_empty());
        }
    }

    #[test]
    fn empty_stale_and_unrequested_sections_have_different_evidence() {
        let mut sections = SessionSections::new();
        assert_eq!(Coverage::new(&sections, &[]).capture, Capture::NotCaptured);
        sections.insert(
            SESSIONS.into(),
            Collected::Fresh(vec![], "edge/sessions".into()),
        );
        assert_eq!(Coverage::new(&sections, &[]).capture, Capture::SessionsOnly);
        for stale in [false, true] {
            let entry = SectionEntry {
                name: ROUTES.into(),
                command: "peer tables".into(),
                class: Class::Observation,
                format: Format::Text,
                change_hash: None,
                blob: None,
                status: if stale {
                    SectionStatus::Old {
                        error: "timeout".into(),
                    }
                } else {
                    SectionStatus::Fresh
                },
                collected_at: Some(1234),
            };
            sections.insert(ROUTES.into(),Collected::Recorded{
                snapshot:7,requested:None,entry:Some(Box::new(entry)),bytes:Some(b"NEIGHBOR: BLUE 2001:db8::1 routes\nProcessed 0 prefixes, 0 paths\nNEIGHBOR: BLUE 2001:db8::1 received-routes failed\n".to_vec()),file:"edge/routes".into()
            });
            let tables = super::super::read("iosxr", sections[ROUTES].answer());
            let coverage = Coverage::new(&sections, &tables);
            assert_eq!(coverage.cycle, Some(7));
            assert_eq!(coverage.collected_at, Some(1234));
            if stale {
                assert_eq!(coverage.capture, Capture::Stale("timeout".into()));
                assert!(coverage.commands.is_empty());
            } else {
                assert_eq!(
                    coverage.capture,
                    Capture::Fresh(SourceSpan::new("edge/routes", 1, 3))
                );
                assert_eq!(coverage.commands.len(), 2);
                let empty = &coverage.commands[0];
                assert_eq!(empty.family, Family::Ipv6Unicast);
                assert_eq!(empty.direction, Direction::Accepted);
                assert_eq!(empty.vrf, "BLUE");
                assert_eq!(empty.outcome, Outcome::CompleteEmpty);
                assert_eq!(empty.paths, 0);
                assert_eq!(coverage.commands[1].outcome, Outcome::Failed);
            }
        }
    }
}
