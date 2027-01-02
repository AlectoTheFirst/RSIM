//! Independent OSPF command inventory for the static plans.

pub const OSPF: &str = "ospf ospf_interfaces ospf_neighbors ospf_lsdb_router ospf_lsdb_network
    ospf_lsdb_summary ospf_lsdb_asbr_summary ospf_lsdb_external ospf_lsdb_nssa_external
    ospfv3 ospfv3_interfaces ospfv3_neighbors ospfv3_lsdb_router ospfv3_lsdb_network
    ospfv3_lsdb_inter_area_prefix ospfv3_lsdb_inter_area_router ospfv3_lsdb_external
    ospfv3_lsdb_nssa ospfv3_lsdb_link ospfv3_lsdb_intra_area_prefix";

pub fn check<'a>(vendor: &str, commands: impl Iterator<Item = (&'a str, &'a str)>) {
    let v2 = [
        "",
        "interface",
        "neighbor",
        "database router",
        "database network",
        "database summary",
        "database asbr-summary",
        "database external",
        "database nssa-external",
    ];
    let v3 = match vendor {
        "vyos" => [
            "",
            "interface",
            "neighbor",
            "database router detail",
            "database network detail",
            "database inter-prefix detail",
            "database inter-router detail",
            "database as-external detail",
            "database type-7 detail",
            "database link detail",
            "database intra-prefix detail",
        ],
        "nxos" => [
            "",
            "interface",
            "neighbor",
            "database router",
            "database network",
            "database inter-area-prefix",
            "database inter-area-router",
            "database external",
            "database nssa",
            "database link",
            "database intra-area-prefix",
        ],
        "iosxe" | "iosxr" => [
            "",
            "interface",
            "neighbor",
            "database router",
            "database network",
            "database inter-area prefix",
            "database inter-area router",
            "database external",
            "database nssa-external",
            "database link",
            "database prefix",
        ],
        _ => panic!("unsupported OSPF vendor {vendor}"),
    };
    let expected = v2.into_iter().chain(v3).enumerate().map(|(i, words)| {
        let v3 = i >= 9;
        let words = if words.is_empty() {
            String::new()
        } else {
            format!("{words} ")
        };
        match vendor {
            "vyos" => {
                let protocol = if v3 {
                    "ipv6 ospf6"
                } else {
                    "ip ospf [vrf <vrf>]"
                };
                format!(
                    r#"PATH=/usr/sbin:/sbin:/usr/bin:/bin vtysh -c "show {protocol} {words}json""#
                )
            }
            "nxos" => {
                let protocol = if v3 { "ospfv3" } else { "ip ospf" };
                let selector = if words.starts_with("database ") {
                    format!("{words}detail ")
                } else {
                    words.replace("neighbor ", "neighbors ")
                };
                format!("show {protocol} {selector}vrf all | json")
            }
            _ => {
                let protocol = match (vendor, v3) {
                    ("iosxe", true) => "ipv6 ospf",
                    ("iosxe", false) => "ip ospf",
                    (_, true) => "ospfv3",
                    (_, false) => "ospf",
                };
                format!("show {protocol} {words}").trim_end().to_owned()
            }
        }
    });
    let planned = commands
        .filter(|(name, _)| name.starts_with("ospf"))
        .collect::<Vec<_>>();
    assert_eq!(planned.len(), 20, "{vendor}");
    for ((name, command), (expected_name, expected_command)) in planned
        .into_iter()
        .zip(OSPF.split_whitespace().zip(expected))
    {
        assert_eq!(name, expected_name, "{vendor}");
        assert_eq!(command, expected_command, "{vendor} {name}");
    }
}
