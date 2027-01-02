//! The BGP session sections of the collector fixtures: the rows, the
//! outcome of each read and its scope.

use std::collections::BTreeSet;

use rsim_ingest::bgp::{
    self, Answer, IPV4_UNICAST, IPV6_UNICAST, Outcome, Scope, SectionOutcome, SessionRow, Sessions,
};
use rsim_store::{Class, Format, SectionEntry, SectionStatus};

fn fixture(path: &str) -> String {
    let p = format!(
        "{}/../rsim-collect/tests/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn fresh(text: &str) -> Answer<'_> {
    Answer::Fresh(text.as_bytes(), "r1/bgp_sessions")
}

fn scope(pairs: &[(&str, &str)]) -> Scope {
    Scope(
        pairs
            .iter()
            .map(|(v, f)| (v.to_string(), f.to_string()))
            .collect(),
    )
}

/// IPv4 unicast in each of the VRFs.
fn ipv4(vrfs: &[&str]) -> Scope {
    scope(&vrfs.iter().map(|v| (*v, IPV4_UNICAST)).collect::<Vec<_>>())
}

fn unicast(vrfs: &[&str]) -> Scope {
    scope(
        &vrfs
            .iter()
            .flat_map(|v| [(*v, IPV4_UNICAST), (*v, IPV6_UNICAST)])
            .collect::<Vec<_>>(),
    )
}

fn row<'a>(s: &'a Sessions, vrf: &str, peer: &str) -> &'a SessionRow {
    s.rows
        .iter()
        .find(|r| r.vrf == vrf && r.peer.to_string() == peer)
        .unwrap_or_else(|| panic!("no row {vrf} {peer} in {:?}", s.rows))
}

fn outcome(s: &Sessions) -> Outcome {
    s.outcome.outcome
}

#[test]
fn vyos_reads_each_family_of_each_vrf_and_a_down_peer() {
    let text = fixture("vyos/bgp_sessions.json");
    let s = bgp::vyos(fresh(&text));
    assert_eq!(outcome(&s), Outcome::Complete, "{:?}", s.outcome);
    assert_eq!(
        s.outcome.scope,
        scope(&[
            ("RED", IPV4_UNICAST),
            ("default", IPV4_UNICAST),
            ("default", "ipv6-unicast"),
            ("default", "l2vpn-evpn"),
        ])
    );
    assert!(s.outcome.scope.covers("RED", IPV4_UNICAST));
    assert!(!s.outcome.scope.covers("RED", "ipv6-unicast"));
    assert!(!s.outcome.scope.covers("RED", "l2vpn-evpn"));
    assert_eq!(s.rows.len(), 5);
    let up = row(&s, "default", "192.0.2.2");
    assert!(up.established);
    assert_eq!(
        (
            up.prefixes_received,
            up.prefixes_sent,
            up.peer_asn.as_deref()
        ),
        (Some(3), Some(2), Some("64501"))
    );
    assert!(up.span.first_line > 1 && up.span.last_line > up.span.first_line);
    let down = row(&s, "default", "198.51.100.2");
    assert!(!down.established);
    assert_eq!(down.state, "Active");
    assert_eq!(
        row(&s, "default", "2001:db8::2").family.as_deref(),
        Some("ipv6-unicast")
    );
    assert_eq!(
        row(&s, "default", "192.0.2.9").family.as_deref(),
        Some("l2vpn-evpn")
    );
    assert_eq!(
        row(&s, "RED", "203.0.113.2").peer_asn.as_deref(),
        Some("65551")
    );
}

#[test]
fn vyos_outcomes_of_an_empty_a_misread_and_a_missing_answer() {
    let s = bgp::vyos(fresh("{}"));
    assert_eq!(outcome(&s), Outcome::CompleteEmpty);
    assert_eq!(s.outcome.scope, Scope::default());

    assert_eq!(outcome(&bgp::vyos(fresh("not json"))), Outcome::Failed);
    let unread = r#"{"default":{"ipv4Unicast":{"peers":{"192.0.2.2":{"remoteAs":64501}}}}}"#;
    let s = bgp::vyos(fresh(unread));
    assert_eq!(outcome(&s), Outcome::Failed, "{:?}", s.outcome);
    let text = fixture("vyos/bgp_sessions.json").replace("\"state\": \"Active\",", "");
    let s = bgp::vyos(fresh(&text));
    assert_eq!(outcome(&s), Outcome::Partial);
    assert!(s.outcome.detail.unwrap().contains("198.51.100.2"));
    assert_eq!(s.rows.len(), 4);

    assert_eq!(
        outcome(&bgp::vyos(Answer::NotCollected)),
        Outcome::NotCaptured
    );
    assert_eq!(
        outcome(&bgp::vyos(Answer::Absent("% BGP instance not found"))),
        Outcome::NotCaptured
    );
    let old = SectionEntry {
        name: "bgp_sessions".into(),
        command: "vtysh".into(),
        class: Class::Observation,
        format: Format::Json,
        change_hash: None,
        blob: None,
        status: SectionStatus::Old {
            error: "timeout".into(),
        },
        collected_at: None,
    };
    let s = bgp::vyos(Answer::of(Some(&old), Some(text.as_bytes()), "f"));
    assert_eq!(outcome(&s), Outcome::Failed);
    assert!(s.rows.is_empty());
}

#[test]
fn nxos_reads_the_vrf_rows_and_covers_ipv4_and_ipv6_unicast() {
    let text = fixture("nxos/bgp_sessions.json");
    let s = bgp::nxos(fresh(&text), Answer::Absent("not sent"));
    assert_eq!(outcome(&s), Outcome::Complete, "{:?}", s.outcome);
    assert_eq!(s.outcome.scope, unicast(&["RED", "default"]));
    assert!(s.outcome.scope.covers("default", "ipv6-unicast"));
    assert!(!s.outcome.scope.covers("default", "l2vpn-evpn"));
    assert_eq!(s.rows.len(), 4);
    assert_eq!(row(&s, "default", "198.51.100.2").state, "Idle");
    assert!(!row(&s, "default", "198.51.100.2").established);
    assert!(row(&s, "RED", "203.0.113.2").established);
    assert_eq!(row(&s, "RED", "203.0.113.2").family, None);
    assert!(row(&s, "default", "2001:db8::2").established);
}

#[test]
fn nxos_falls_back_to_the_global_table_and_guards_a_misread() {
    let text = fixture("nxos/bgp_sessions.json");
    let s = bgp::nxos(Answer::Absent("% Invalid command"), fresh(&text));
    assert_eq!(s.outcome.scope, unicast(&["default"]));
    let s = bgp::nxos(
        Answer::Absent("% Invalid command"),
        Answer::Absent("% Invalid command"),
    );
    assert_eq!(outcome(&s), Outcome::NotCaptured);
    let s = bgp::nxos(
        Answer::Absent("% Invalid command"),
        Answer::Failed("timeout"),
    );
    assert_eq!(outcome(&s), Outcome::Failed);
    let s = bgp::nxos(Answer::Failed("timeout"), Answer::Absent("not sent"));
    assert_eq!(outcome(&s), Outcome::Failed);

    assert_eq!(
        outcome(&bgp::nxos(fresh("{}"), Answer::Absent("not sent"))),
        Outcome::CompleteEmpty
    );
    assert_eq!(
        outcome(&bgp::nxos(
            fresh(r#"{"peers": 1}"#),
            Answer::Absent("not sent")
        )),
        Outcome::Failed
    );
    let renamed = text.replace("\"state\"", "\"session-state\"");
    assert_eq!(
        outcome(&bgp::nxos(fresh(&renamed), Answer::Absent("not sent"))),
        Outcome::Failed
    );
    let one = text.replacen("\"state\": \"Idle\"", "\"st\": \"Idle\"", 1);
    let s = bgp::nxos(fresh(&one), Answer::Absent("not sent"));
    assert_eq!(outcome(&s), Outcome::Partial);
    assert_eq!(s.rows.len(), 3);

    // A VRF row whose table of neighbours has another key is outside the
    // scope, so its neighbours are not known to be absent.
    let renamed = text.replacen("\"TABLE_neighbor\"", "\"TABLE_peer\"", 1);
    let s = bgp::nxos(fresh(&renamed), Answer::Absent("not sent"));
    assert_eq!(outcome(&s), Outcome::Complete);
    assert_eq!(s.outcome.scope, unicast(&["RED"]));
    assert!(s.outcome.detail.unwrap().contains("VRF default"));
    let all = text.replace("\"TABLE_neighbor\"", "\"TABLE_peer\"");
    let s = bgp::nxos(fresh(&all), Answer::Absent("not sent"));
    assert_eq!(outcome(&s), Outcome::Failed);
    assert_eq!(s.outcome.scope, Scope::default());
}

fn vrfs_text(red: &str) -> String {
    format!("VRF: BLUE failed\nVRF: RED\n{red}")
}

#[test]
fn iosxr_reads_the_columns_of_each_vrf_and_a_failed_vrf_is_partial() {
    crate::cases::check!(
        iosxr_reads_the_columns_of_each_vrf_and_a_failed_vrf_is_partial_case,
        iosxr_outcomes_of_no_bgp_a_misread_and_an_empty_table,
    );
}

fn iosxr_reads_the_columns_of_each_vrf_and_a_failed_vrf_is_partial_case() {
    let global = fixture("iosxr/bgp_sessions.txt");
    let red = fixture("iosxr/bgp_vrf_red.txt");
    let vrfs = vrfs_text(&red);
    let s = bgp::iosxr(fresh(&global), fresh(&vrfs));
    assert_eq!(outcome(&s), Outcome::Partial, "{:?}", s.outcome);
    assert_eq!(s.outcome.scope, ipv4(&["RED", "default"]));
    assert!(s.outcome.detail.as_deref().unwrap().contains("BLUE"));
    assert_eq!(s.rows.len(), 4);
    let up = row(&s, "default", "192.0.2.2");
    assert!(up.established);
    assert_eq!(
        (up.prefixes_received, up.peer_asn.as_deref()),
        (Some(3), Some("64501"))
    );
    assert_eq!((up.span.first_line, up.span.last_line), (19, 19));
    assert_eq!(row(&s, "default", "198.51.100.6").state, "Idle (Admin)");
    assert_eq!(row(&s, "default", "198.51.100.2").state, "Idle");
    let r = row(&s, "RED", "203.0.113.2");
    assert_eq!((r.span.first_line, r.prefixes_received), (22, Some(1)));

    let s = bgp::iosxr(fresh(&global), fresh(&format!("VRF: RED\n{red}")));
    assert_eq!(outcome(&s), Outcome::Complete, "{:?}", s.outcome);
    let s = bgp::iosxr(fresh(&global), fresh(""));
    assert_eq!(outcome(&s), Outcome::Complete);
    assert_eq!(s.outcome.scope, ipv4(&["default"]));
}

fn iosxr_outcomes_of_no_bgp_a_misread_and_an_empty_table() {
    let none = "Tue Nov 17 10:00:00.000 UTC\n% BGP instance 'default' not active\n";
    let s = bgp::iosxr(fresh(none), fresh(""));
    assert_eq!(outcome(&s), Outcome::NotCaptured, "{:?}", s.outcome);

    let global = fixture("iosxr/bgp_sessions.txt");
    let garbled = global
        .replace(" 0 64501 ", " x 64501 ")
        .replace(" 0 64502 ", " x 64502 ")
        .replace(" 0 64503 ", " x 64503 ");
    let s = bgp::iosxr(fresh(&garbled), Answer::NotCollected);
    assert_eq!(outcome(&s), Outcome::Failed, "{:?}", s.outcome);
    assert!(s.outcome.scope.0.is_empty());

    let one = global.replace(" 0 64502 ", " x 64502 ");
    let s = bgp::iosxr(fresh(&one), Answer::NotCollected);
    assert_eq!(outcome(&s), Outcome::Partial);
    assert_eq!(s.rows.len(), 2);

    let no_header = global.replace("BGP router identifier", "BGP router-id");
    assert_eq!(
        outcome(&bgp::iosxr(fresh(&no_header), Answer::NotCollected)),
        Outcome::Failed
    );

    let no_rows: String = global
        .lines()
        .filter(|l| !l.starts_with("192.") && !l.starts_with("198."))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(
        outcome(&bgp::iosxr(fresh(&no_rows), Answer::NotCollected)),
        Outcome::Failed,
        "a column header with no row is a misread"
    );
    let empty: String = no_rows
        .lines()
        .filter(|l| !l.starts_with("Neighbor"))
        .map(|l| format!("{l}\n"))
        .collect();
    let s = bgp::iosxr(fresh(&empty), Answer::NotCollected);
    assert_eq!(outcome(&s), Outcome::CompleteEmpty);
    assert_eq!(s.outcome.scope, ipv4(&["default"]));
    assert_eq!(
        outcome(&bgp::iosxr(Answer::NotCollected, Answer::NotCollected)),
        Outcome::NotCaptured
    );
}

#[test]
fn iosxe_reads_the_template_rows_with_a_dynamic_peer() {
    let global = fixture("iosxe/bgp_sessions.txt");
    let red = fixture("iosxe/bgp_vrf_red.txt");
    let s = bgp::iosxe(fresh(&global), fresh(&format!("VRF: RED\n{red}")));
    assert_eq!(outcome(&s), Outcome::Complete, "{:?}", s.outcome);
    assert_eq!(s.outcome.scope, ipv4(&["RED", "default"]));
    assert_eq!(s.rows.len(), 5);
    let dynamic = row(&s, "default", "203.0.113.7");
    assert!(dynamic.established);
    assert_eq!(dynamic.prefixes_received, Some(1));
    assert_eq!(dynamic.span.first_line, 17);
    assert_eq!(row(&s, "default", "192.0.2.2").span.first_line, 14);
    assert_eq!(row(&s, "default", "198.51.100.6").state, "Idle (Admin)");
    assert_eq!(row(&s, "RED", "203.0.113.2").span.first_line, 12);
    let found: BTreeSet<String> = s.rows.iter().map(|r| r.peer.to_string()).collect();
    assert!(!found.contains("203.0.113.0"));
}

#[test]
fn iosxe_outcomes_of_no_bgp_and_a_misread_row() {
    let s = bgp::iosxe(fresh("% BGP not active\n"), fresh(""));
    assert_eq!(outcome(&s), Outcome::NotCaptured);
    assert_eq!(
        s.outcome,
        SectionOutcome {
            outcome: Outcome::NotCaptured,
            scope: Scope::default(),
            detail: Some("default: % BGP not active".into()),
        }
    );
    let global = fixture("iosxe/bgp_sessions.txt");
    let one = global.replace("198.51.100.2    4 ", "198.51.100.2    v4 ");
    let s = bgp::iosxe(fresh(&one), fresh(""));
    assert_eq!(outcome(&s), Outcome::Partial, "{:?}", s.outcome);
    assert_eq!(s.rows.len(), 3);
    assert!(s.outcome.detail.unwrap().contains("line 15"));
    let s = bgp::iosxe(fresh(&global), Answer::Failed("the connect failed"));
    assert_eq!(outcome(&s), Outcome::Partial);
    assert_eq!(s.outcome.scope, ipv4(&["default"]));
}

const IOSXE_IPV6: &str = "\
BGP router identifier 192.0.2.1, local AS number 64500
BGP table version is 4, main routing table version 4

Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
2001:DB8:0:1::2 4        64501     120     119        4    0    0 1d02h           1
2001:DB8:AAAA:BBBB:CCCC:DDDD:EEEE:2
                4        64502       0       0        1    0    0 never    Idle
";

const IOSXR_IPV6: &str = "\
Tue Nov 17 20:52:43.123 UTC
BGP router identifier 192.0.2.1, local AS number 64500
BGP main routing table version 4

Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd
2001:db8:0:1::2
                  0 64501     120     119        4    0    0    1d02h          1
";

#[test]
fn iosxe_and_iosxr_read_the_ipv6_summaries_into_the_scope_of_ipv6_unicast() {
    let global = fixture("iosxe/bgp_sessions.txt");
    let s = bgp::iosxe_families(
        [fresh(&global), Answer::NotCollected],
        [fresh(IOSXE_IPV6), fresh(&format!("VRF: RED\n{IOSXE_IPV6}"))],
    );
    assert_eq!(outcome(&s), Outcome::Complete, "{:?}", s.outcome);
    assert_eq!(
        s.outcome.scope,
        scope(&[
            ("RED", IPV6_UNICAST),
            ("default", IPV4_UNICAST),
            ("default", IPV6_UNICAST)
        ])
    );
    let up = row(&s, "default", "2001:db8:0:1::2");
    assert_eq!(up.family.as_deref(), Some(IPV6_UNICAST));
    assert_eq!((up.established, up.prefixes_received), (true, Some(1)));
    assert_eq!(up.peer_asn.as_deref(), Some("64501"));
    let down = row(&s, "RED", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:2");
    assert_eq!((down.state.as_str(), down.span.first_line), ("Idle", 7));
    assert_eq!(
        row(&s, "default", "192.0.2.2").family.as_deref(),
        Some(IPV4_UNICAST)
    );

    let global = fixture("iosxr/bgp_sessions.txt");
    let s = bgp::iosxr_families(
        [fresh(&global), Answer::NotCollected],
        [fresh(IOSXR_IPV6), Answer::NotCollected],
    );
    assert_eq!(outcome(&s), Outcome::Complete, "{:?}", s.outcome);
    assert!(s.outcome.scope.covers("default", IPV6_UNICAST));
    assert!(row(&s, "default", "2001:db8:0:1::2").established);

    // An IPv6 summary that the device does not have leaves the scope of
    // IPv4 unicast, and a failed one makes the read partial.
    let s = bgp::iosxr_families(
        [fresh(&global), Answer::NotCollected],
        [Answer::Absent("% Invalid input"), Answer::NotCollected],
    );
    assert_eq!(outcome(&s), Outcome::Complete);
    assert_eq!(s.outcome.scope, ipv4(&["default"]));
    let s = bgp::iosxr_families(
        [fresh(&global), Answer::NotCollected],
        [Answer::Failed("timeout"), Answer::NotCollected],
    );
    assert_eq!(outcome(&s), Outcome::Partial);
    assert_eq!(s.outcome.scope, ipv4(&["default"]));
    assert!(s.outcome.detail.unwrap().contains("default ipv6-unicast"));
}

#[test]
fn iosxr_policy_marker_does_not_change_the_session_state() {
    let text = "\
BGP router identifier 192.0.2.1, local AS number 64502
Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd
198.51.100.1      0 64501     120     118        7    0    0 01:02:03         5!
198.51.100.2      0 64501       0       0        0    0    0 never          Idle!
198.51.100.3      0 64501     120     118        7    0    0 01:02:03          0
";
    let s = bgp::iosxr(fresh(text), Answer::NotCollected);
    let up = row(&s, "default", "198.51.100.1");
    assert_eq!((up.established, up.prefixes_received), (true, Some(5)));
    assert_eq!(up.span.first_line, 3);
    let idle = row(&s, "default", "198.51.100.2");
    assert_eq!((idle.established, idle.prefixes_received), (false, None));
    assert_eq!(idle.state, "Idle!");
    let empty = row(&s, "default", "198.51.100.3");
    assert_eq!(
        (empty.established, empty.prefixes_received),
        (true, Some(0))
    );
}
