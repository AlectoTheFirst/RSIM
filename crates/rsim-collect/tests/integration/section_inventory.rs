//! The collector's read plan, the independent list of model inputs and the
//! sections kept for other purposes. A planned read can still fail.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use rsim_collect::{Capture, RawSection, classify};
use rsim_collect::{
    CaptureBgp, Device, SectionSpec, Source, Timeouts, TransportError, Vendor, equinix,
    fake::FakeTransport, infrahub, iosxe, iosxr, nxos, pve, unifi, velocloud, vyos,
};
use rsim_ingest as ingest;
use rsim_store::{Cell, Format, SectionStatus};

type Names = BTreeSet<&'static str>;

const OSPF: &str = "ospf ospf_interfaces ospf_neighbors ospf_lsdb_router ospf_lsdb_network
    ospf_lsdb_summary ospf_lsdb_asbr_summary ospf_lsdb_external ospf_lsdb_nssa_external
    ospfv3 ospfv3_interfaces ospfv3_neighbors ospfv3_lsdb_router ospfv3_lsdb_network
    ospfv3_lsdb_inter_area_prefix ospfv3_lsdb_inter_area_router ospfv3_lsdb_external
    ospfv3_lsdb_nssa ospfv3_lsdb_link ospfv3_lsdb_intra_area_prefix";
const CISCO: &str = "interfaces cdp bundle_members rib rib_ipv6 arp ipv6_neighbors hsrp vrrp";

fn plan(v: Vendor, mode: CaptureBgp) -> Vec<SectionSpec> {
    match v {
        Vendor::Vyos => vyos::sections_with(mode),
        Vendor::Nxos => nxos::sections_with(false, mode),
        Vendor::Iosxe => iosxe::sections_with(mode),
        Vendor::Iosxr => iosxr::sections_with(mode),
        Vendor::Pve => pve::sections(),
        Vendor::Unifi => unifi::sections("lab"),
        Vendor::Equinix => equinix::sections(&equinix::Account {
            network_edge: true,
            ..Default::default()
        }),
        Vendor::Velocloud => velocloud::sections(velocloud::DEFAULT_BASE, "lab"),
        Vendor::Infrahub => infrahub::sections("lab"),
    }
}

fn names(specs: &[SectionSpec]) -> Names {
    let mut names = Names::new();
    for spec in specs {
        assert!(names.insert(spec.name), "duplicate {}", spec.name);
        assert!(!spec.command.trim().is_empty(), "{}", spec.name);
    }
    names
}

fn device(v: Vendor) -> Device {
    Device {
        id: "d1".into(),
        vendor: v,
        address: "192.0.2.1".into(),
        credential: "lab".into(),
        site: Some("lab".into()),
        capture_bgp: CaptureBgp::All,
        route: Default::default(),
        interval: rsim_collect::DEFAULT_INTERVAL,
    }
}

#[test]
fn the_ssh_plans_select_exactly_the_ospf_and_requested_bgp_inputs() {
    for v in Vendor::ALL.into_iter().filter(|v| v.ssh()) {
        let vendor = v.name();
        let mut common: Names = OSPF.split_whitespace().collect();
        let mut ospf = common.clone();
        if v == Vendor::Iosxe {
            ospf.insert("config");
        }
        assert_eq!(
            ingest::ospf::sections(vendor)
                .into_iter()
                .collect::<Names>(),
            ospf,
            "{v}"
        );
        common.extend(["config", "version", "lldp"]);
        if v != Vendor::Vyos {
            common.extend(CISCO.split_whitespace());
        }
        let (extra, summary) = match v {
            Vendor::Nxos => (
                "vlans bundle_detail copp_status mac_table vrfs vrf_interfaces acl trunks vpc stp
                 spanning_tree nve_peers nve_vnis nve_ir evpn_macs evpn_mac_ips mroutes pim_neighbors",
                "bgp_sessions bgp_sessions_default",
            ),
            Vendor::Iosxe => (
                "inventory vrfs rib_global rib_ipv6_global rib_ipv6_vrfs arp_vrfs ipv6_neighbors_vrfs
                 acls acl_bindings mac_table spanning_tree vlans hsrp_detail vrrp_detail bundle_detail",
                "bgp_sessions bgp_vrf_sessions bgp_sessions_ipv6 bgp_vrf_sessions_ipv6",
            ),
            Vendor::Iosxr => ("inventory vrfs",
                "bgp_sessions bgp_vrf_sessions bgp_sessions_ipv6 bgp_vrf_sessions_ipv6"),
            Vendor::Vyos => ("links addresses neighbours link_speeds routes_ipv4 routes_ipv6",
                                "bgp_sessions"),
            _ => unreachable!(),
        };
        common.extend(extra.split_whitespace());
        assert_eq!(names(&plan(v, CaptureBgp::Off)), common, "{v} off");
        let mut bgp: Names = summary.split_whitespace().collect();
        common.extend(&bgp);
        assert_eq!(
            names(&plan(v, CaptureBgp::Sessions)),
            common,
            "{v} sessions"
        );
        bgp.extend(["bgp_neighbors", "bgp_routes"]);
        if v == Vendor::Iosxr {
            bgp.insert("bgp_vrf_neighbors");
        }
        assert_eq!(
            ingest::bgp::sections(vendor)
                .iter()
                .copied()
                .collect::<Names>(),
            bgp,
            "{v}"
        );
        common.extend(&bgp);
        let full = plan(v, CaptureBgp::All);
        assert_eq!(names(&full), common, "{v} full");
        for s in full {
            let text = match v {
                Vendor::Iosxe | Vendor::Iosxr => true,
                Vendor::Vyos => matches!(s.name, "version" | "link_speeds"),
                Vendor::Nxos => matches!(
                    s.name,
                    "config" | "bundle_members" | "bundle_detail" | "copp_status" | "spanning_tree"
                ),
                _ => unreachable!(),
            };
            assert_eq!(s.format == Format::Text, text, "{v} {}", s.name);
            if s.name == "bgp_routes" {
                assert!(s.command.contains("<address> <direction>"));
            }
            if v == Vendor::Nxos && ospf.contains(s.name) {
                assert!(s.command.ends_with("vrf all | json"));
            }
        }
    }
}

#[test]
fn route_reads_keep_family_vrf_peer_and_direction() {
    for (i, d) in ["received-routes", "routes", "advertised-routes"]
        .into_iter()
        .enumerate()
    {
        let xr = if i == 0 { "received routes" } else { d };
        for (ip, family, vpn) in [
            ("192.0.2.1", "ipv4", "vpnv4"),
            ("2001:db8::1", "ipv6", "vpnv6 unicast"),
        ] {
            let peer = ip.parse().unwrap();
            assert_eq!(
                nxos::bgp_route_command("RED", peer, i),
                format!("show bgp vrf RED {family} unicast neighbors {ip} {d} | json")
            );
            assert_eq!(
                iosxr::bgp_route_command("RED", peer, i),
                format!("show bgp vrf RED {family} unicast neighbors {ip} {xr}")
            );
            let xe = if family == "ipv4" { "ip bgp" } else { "bgp" };
            assert_eq!(
                iosxe::bgp_route_command("RED", peer, i),
                format!("show {xe} {vpn} vrf RED neighbors {ip} {d}")
            );
        }
        assert_eq!(
            vyos::bgp_route_command("RED", "192.0.2.1".parse().unwrap(), i),
            format!(
                r#"PATH=/usr/sbin:/sbin:/usr/bin:/bin vtysh -c "show bgp vrf RED ipv4 unicast neighbors 192.0.2.1 {d} json""#
            )
        );
    }
}

#[test]
fn every_static_read_has_a_known_consumer_or_a_separate_retention_purpose() {
    for v in Vendor::ALL {
        let (lowered, elsewhere): (&[&str], &str) = match v {
            Vendor::Nxos => (
                ingest::nxos::SECTIONS,
                "vrfs vrf_interfaces acl stp evpn_macs evpn_mac_ips pim_neighbors",
            ),
            Vendor::Iosxe => (ingest::iosxe::SECTIONS, "inventory vrfs"),
            Vendor::Iosxr => (ingest::iosxr::SECTIONS, ""),
            Vendor::Vyos => (&ingest::vyos::ROUTE_SECTIONS, ""),
            Vendor::Unifi => (
                &["networks", "wlans", "devices", "clients", "port_profiles"],
                "firewall_rules firewall_groups firewall_zones firewall_policies",
            ),
            Vendor::Pve => (ingest::pve::SECTIONS, ""),
            Vendor::Equinix => (ingest::equinix::SECTIONS, ""),
            Vendor::Velocloud => (ingest::velocloud::SECTIONS, "bgp_peer_status"),
            Vendor::Infrahub => (ingest::infrahub::SECTIONS, ""),
        };
        let mut known: Names = lowered.iter().copied().collect();
        known.extend(ingest::facts::sections(v.name()));
        known.extend(ingest::ospf::sections(v.name()));
        known.extend(ingest::bgp::sections(v.name()));
        if v.ssh() {
            known.insert("config");
        }
        if v == Vendor::Vyos {
            known.insert(ingest::vyos::lldp::SECTION);
        }
        let specs = plan(v, CaptureBgp::All);
        for s in &specs {
            if !s.extracts.is_empty() {
                known.insert(s.name);
            }
        }
        // Outside these loaders, sections include request planning inputs,
        // comparison evidence and captured configuration for inspection.
        for name in elsewhere.split_whitespace() {
            assert!(known.insert(name), "{v} now consumes {name}");
        }
        assert_eq!(names(&specs), known, "{v}");
    }
}

#[test]
fn controller_scopes_and_the_optional_edge_inventory_are_explicit() {
    for (v, expected) in [
        (
            Vendor::Unifi,
            "devices networks port_profiles wlans clients firewall_rules firewall_groups firewall_zones firewall_policies",
        ),
        (
            Vendor::Pve,
            "version cluster_status resources network guest_config guest_interfaces firewall sdn",
        ),
        (
            Vendor::Equinix,
            "ports connections bindings edge_devices edge_links edge_connections",
        ),
        (
            Vendor::Velocloud,
            "aggregates edges edge_state profiles route_table edges_v2 edge_modules sdwan_peers bgp_sessions bgp_peer_status object_groups edge_arp",
        ),
        (
            Vendor::Infrahub,
            "meta locations devices patch_panels cables",
        ),
    ] {
        let specs = plan(v, CaptureBgp::All);
        assert_eq!(
            names(&specs),
            expected.split_whitespace().collect::<Names>(),
            "{v}"
        );
        for s in specs {
            assert_eq!(s.format, Format::Json);
            let request = s.command.as_str();
            match v {
                Vendor::Unifi => assert!(request.contains("/lab/")),
                Vendor::Infrahub => {
                    assert!(request.ends_with("branch=lab") || request.ends_with("/graphql/lab"))
                }
                Vendor::Pve => assert!(request.starts_with("GET /")),
                Vendor::Velocloud if s.name == "bgp_sessions" || s.name == "edges_v2" => {
                    assert!(request.contains("/enterprises/lab/"))
                }
                Vendor::Equinix if s.name == "bindings" => {
                    assert_eq!(request, "inventory bindings")
                }
                _ => {}
            }
        }
    }
    assert_eq!(
        names(&equinix::sections(&Default::default())),
        Names::from(["ports", "connections", "bindings"])
    );
}

#[tokio::test(start_paused = true)]
async fn wireguard_fields_are_conditional_on_the_current_interface() {
    use rsim_store::transport::{WIREGUARD, WIREGUARD_STATS};
    let t = Arc::new(FakeTransport::new(Duration::ZERO));
    t.reply_else(TransportError::NotFound("no reading".into()));
    let source = vyos::VyosSource::new(t.clone());
    let d = device(Vendor::Vyos);
    let config = source
        .sections(&d)
        .into_iter()
        .find(|s| s.name == "config")
        .unwrap();
    for present in [false, true, false] {
        let body = if present {
            r#"{"interfaces":{"wireguard":{"wg0":{}}}}"#
        } else {
            "{}"
        };
        t.reply("d1", &config.command, Ok(body.as_bytes().to_vec()));
        let sections = source
            .fetch(&d, Timeouts::from(Duration::from_secs(30)))
            .await;
        let mut expected = names(&plan(d.vendor, d.capture_bgp));
        if present {
            expected.extend([WIREGUARD, WIREGUARD_STATS]);
        }
        assert_eq!(
            sections.iter().map(|r| r.spec.name).collect::<Names>(),
            expected
        );
        if present {
            let fields = sections.iter().find(|r| r.spec.name == WIREGUARD).unwrap();
            let requests: Vec<_> = fields
                .spec
                .command
                .lines()
                .map(|line| {
                    line.strip_prefix("PATH=/usr/sbin:/sbin:/usr/bin:/bin wg show all ")
                        .unwrap()
                })
                .collect();
            assert_eq!(
                requests,
                [
                    "listen-port",
                    "endpoints",
                    "allowed-ips",
                    "persistent-keepalive",
                    "latest-handshakes",
                    "transfer"
                ]
            );
        }
    }
}

// The classifier accepts normalized transport bytes. Include a literal
// row for every table contributor, with distinct IPv4 and IPv6 values.
// For sections without an extractor the sentinel checks retention only.
fn body(v: Vendor, s: &SectionSpec) -> &'static str {
    match (v, s.name) {
        (Vendor::Nxos, "interfaces") => {
            r#"{"TABLE_interface":{"ROW_interface":[{"interface":"Ethernet1/1","state":"up","admin_state":"up","eth_ip_addr":"192.0.2.1","eth_ip_mask":24,"eth_speed":"10 Gb/s","eth_duplex":"full","eth_mtu":1500}]}}"#
        }
        (Vendor::Nxos, "arp") => {
            r#"{"TABLE_vrf":{"ROW_vrf":[{"TABLE_adj":{"ROW_adj":[{"intf-out":"Ethernet1/1","ip-addr-out":"192.0.2.2"}]}}]}}"#
        }
        (Vendor::Nxos, "ipv6_neighbors") => {
            r#"{"TABLE_vrf":{"ROW_vrf":[{"TABLE_adj":{"ROW_adj":[{"intf-out":"Ethernet1/1","ipv6-addr":"2001:db8::2"}]}}]}}"#
        }
        (Vendor::Nxos, "mac_table") => {
            r#"{"TABLE_mac_address":{"ROW_mac_address":[{"disp_vlan":"10","disp_mac_addr":"0000.5e00.5320","disp_port":"Ethernet1/1"}]}}"#
        }
        (Vendor::Nxos, "rib") => {
            r#"{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"RED","TABLE_addrf":{"ROW_addrf":[{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":[{"ipprefix":"192.0.2.0/24","TABLE_path":{"ROW_path":[{"ifname":"Ethernet1/1","clientname":"direct"}]}}]}}]}}]}}"#
        }
        (Vendor::Nxos, "rib_ipv6") => {
            r#"{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"RED","TABLE_addrf":{"ROW_addrf":[{"addrf":"ipv6","TABLE_prefix":{"ROW_prefix":[{"ipprefix":"2001:db8::/64","TABLE_path":{"ROW_path":[{"ifname":"Ethernet1/1","clientname":"direct"}]}}]}}]}}]}}"#
        }
        (Vendor::Vyos, "links") => r#"[{"ifname":"eth0","flags":["UP"],"mtu":1500}]"#,
        (Vendor::Vyos, "addresses") => {
            r#"[{"ifname":"eth0","addr_info":[{"local":"192.0.2.1","prefixlen":24}]}]"#
        }
        (Vendor::Vyos, "neighbours") => r#"[{"dev":"eth0","dst":"192.0.2.2","state":"REACHABLE"}]"#,
        (Vendor::Vyos, "link_speeds") => "eth0 10000 full\n",
        (Vendor::Vyos, "routes_ipv4") => {
            r#"{"RED":{"192.0.2.0/24":[{"protocol":"connected","selected":true}]}}"#
        }
        (Vendor::Vyos, "routes_ipv6") => {
            r#"{"RED":{"2001:db8::/64":[{"protocol":"connected","selected":true}]}}"#
        }
        (Vendor::Velocloud, "edge_state") => {
            r#"[{"logicalId":"edge1","edgeState":"CONNECTED","links":[{"logicalId":"ge1","state":"STABLE"}]}]"#
        }
        (Vendor::Velocloud, "route_table") => {
            r#"{"subnets":[{"subnet":"192.0.2.0/24:2","preferredExits":[{"exitType":"EDGE"}]}]}"#
        }
        (Vendor::Velocloud, "bgp_sessions") => {
            r#"[{"edge":{"logicalId":"edge1"},"neighborIp":"192.0.2.2","state":"Established"}]"#
        }
        (Vendor::Unifi, "clients") => r#"[{"mac":"00:00:5E:00:53:20","ip":"192.0.2.2","vlan":10}]"#,
        (Vendor::Unifi, _) => "[]",
        _ if s.format == Format::Text => "capture\n",
        _ => "{}",
    }
}

fn tables(v: Vendor, section: &str) -> &'static [&'static str] {
    match (v, section) {
        (Vendor::Nxos, "interfaces") => &["links", "addresses", "link_speeds"],
        (Vendor::Nxos, "arp" | "ipv6_neighbors") | (Vendor::Vyos, "neighbours") => &["neighbours"],
        (Vendor::Nxos, "rib" | "rib_ipv6") | (Vendor::Vyos, "routes_ipv4" | "routes_ipv6") => {
            &["routes"]
        }
        (Vendor::Nxos, "mac_table") => &["mac_table"],
        (Vendor::Vyos, "links") => &["links"],
        (Vendor::Vyos, "addresses") => &["addresses"],
        (Vendor::Vyos, "link_speeds") => &["link_speeds"],
        (Vendor::Velocloud, "edge_state") => &["velocloud_edge_state", "velocloud_link_state"],
        (Vendor::Velocloud, "route_table") => &["velocloud_route"],
        (Vendor::Velocloud, "bgp_sessions") => &["velocloud_bgp_session"],
        (Vendor::Unifi, "clients") => &["clients"],
        _ => &[],
    }
}

fn check_row(table: &str, name: &str, row: &[Cell]) {
    use Cell::{Str, U64};
    let (column, expected) = match table {
        "links" => (2, U64(1500)),
        "addresses" => (1, Str("192.0.2.1/24".into())),
        "link_speeds" => (1, U64(10000)),
        "routes" => {
            assert_eq!(row[0], Str("RED".into()));
            let network = if name.ends_with("ipv6") {
                "2001:db8::/64"
            } else {
                "192.0.2.0/24"
            };
            (1, Str(network.into()))
        }
        "neighbours" if name == "ipv6_neighbors" => (1, Str("2001:db8::2".into())),
        "neighbours" | "velocloud_bgp_session" => (1, Str("192.0.2.2".into())),
        "mac_table" => (1, Str("00:00:5e:00:53:20".into())),
        "clients" => (0, Str("00:00:5e:00:53:20".into())),
        "velocloud_edge_state" => (0, Str("edge1".into())),
        "velocloud_link_state" => (1, Str("ge1".into())),
        "velocloud_route" => {
            assert_eq!(row[0], Str("2".into()));
            (1, Str("192.0.2.0/24".into()))
        }
        _ => panic!("unclassified table {table}"),
    };
    assert_eq!(row[column], expected, "{table} from {name}");
}

fn capture(v: Vendor, at: u64) -> Capture {
    Capture {
        device: device(v),
        collected_at: at,
        sections: plan(v, CaptureBgp::All)
            .into_iter()
            .map(|spec| RawSection {
                result: Ok(body(v, &spec).as_bytes().to_vec()),
                spec,
            })
            .collect(),
    }
}

#[test]
fn the_classifier_retains_the_exact_bytes_and_each_tables_rows() {
    let keys = crate::keys::keys();
    for v in Vendor::ALL {
        let c = capture(v, 1000);
        let fresh = classify(&keys, &c, None, false, &|_| None);
        assert!(
            fresh.extract_errors.is_empty(),
            "{v} {:?}",
            fresh.extract_errors
        );
        assert_eq!(fresh.sections.len(), c.sections.len(), "{v}");
        assert_eq!(fresh.blobs.len(), c.sections.len(), "{v}");
        for (i, section) in fresh.sections.iter().enumerate() {
            let raw = &c.sections[i];
            let spec = &raw.spec;
            let name = spec.name;
            assert_eq!(section.name, name);
            assert_eq!(section.command, spec.command);
            assert_eq!(section.format, spec.format);
            assert_eq!(section.class, spec.class);
            assert_eq!(section.status, SectionStatus::Fresh, "{v} {name}");
            assert_eq!(section.collected_at, Some(1000));
            assert!(section.change_hash.is_some());
            let (index, bytes) = &fresh.blobs[i];
            assert_eq!(*index, i);
            assert_eq!(raw.result.as_ref().unwrap(), bytes);
            assert_eq!(section.blob, Some(keys.hash(bytes)));
            let outputs = tables(v, name);
            assert_eq!(
                spec.extracts
                    .iter()
                    .map(|e| e.table().name)
                    .collect::<Vec<_>>(),
                outputs,
                "{v} {name}"
            );
            for &table in outputs {
                let rows = fresh.tables[table].iter().find(|(j, _)| *j == i).unwrap();
                assert_eq!(rows.1.len(), 1, "{v} {name} {table}");
                check_row(table, name, &rows.1[0]);
            }
        }
    }
}

#[test]
fn refusal_and_an_optional_missing_operation_have_distinct_status() {
    let keys = crate::keys::keys();
    for v in Vendor::ALL {
        let mut c = capture(v, 1000);
        for raw in &mut c.sections {
            raw.result = Err(TransportError::Timeout);
        }
        let missing = classify(&keys, &c, None, false, &|_| None);
        assert!(missing.failed);
        assert!(missing.blobs.is_empty());
        for raw in &mut c.sections {
            raw.result = Err(TransportError::NotFound("unsupported".into()));
        }
        let unsupported = classify(&keys, &c, None, false, &|_| None);
        assert_eq!(unsupported.sections.len(), c.sections.len());
        assert_eq!(missing.sections.len(), c.sections.len());
        for (i, section) in unsupported.sections.iter().enumerate() {
            assert!(matches!(
                missing.sections[i].status,
                SectionStatus::Missing { .. }
            ));
            assert!(missing.sections[i].blob.is_none());
            assert!(section.blob.is_none());
            if c.sections[i].spec.optional {
                assert!(matches!(section.status, SectionStatus::Absent { .. }));
            } else {
                assert!(matches!(section.status, SectionStatus::Missing { .. }));
            }
        }
    }
}

#[test]
fn the_snapshot_loaders_see_each_fresh_input_and_exclude_a_later_stale_read() {
    use ingest::estate::{self, Input};
    use rsim_store::{DeviceUpdate, Store};

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), crate::keys::keys()).unwrap();
    let mut previous = None::<rsim_store::Snapshot>;
    let mut ids = Vec::new();
    for at in [1000, 2000, 3000] {
        let mut cycle = store.begin(at).unwrap();
        for v in Vendor::ALL {
            let name = v.name();
            let mut c = capture(v, at);
            c.device.id = name.into();
            if at == 2000 {
                for raw in &mut c.sections {
                    if raw.spec.name != "config" {
                        raw.result = Err(TransportError::Command("refused".into()));
                    }
                }
            }
            let old = previous.as_ref().map(|snap| &snap.devices[name]);
            let state = classify(&crate::keys::keys(), &c, old, false, &|h| {
                store.read_blob(h).ok()
            });
            for (i, bytes) in state.blobs {
                assert_eq!(
                    Some(store.put_blob(&bytes).unwrap()),
                    state.sections[i].blob
                );
            }
            let tables = state
                .tables
                .into_iter()
                .map(|(table, parts)| {
                    let rows = parts
                        .into_iter()
                        .map(|(i, rows)| (state.sections[i].blob.unwrap(), rows))
                        .collect();
                    (table, rows)
                })
                .collect();
            let update = DeviceUpdate {
                device: name.into(),
                vendor: name.into(),
                collected_at: at,
                sections: state.sections,
                tables,
                management_address: Some(c.device.address),
                ssh_host_key: None,
                other_names: Vec::new(),
                ha: Default::default(),
            };
            let site = matches!(v, Vendor::Unifi | Vendor::Velocloud).then(|| "lab".into());
            cycle
                .add_capture_batches(
                    update,
                    v.ssh().then_some(c.device.capture_bgp),
                    site,
                    || Ok(None),
                )
                .unwrap();
        }
        let snap = cycle.prepare().unwrap().unwrap().publish().unwrap();
        ids.push(snap.manifest.cycle);
        previous = Some(snap);
    }
    drop(store);
    let store = Store::open_read(dir.path(), crate::keys::keys()).unwrap();
    // Read the original after recovery as a guard against later updates
    // changing a pinned answer.
    for i in [2, 1, 0] {
        let snap = store.snapshot(ids[i]).unwrap();
        let stale = i == 1;
        let (inputs, _) = estate::inputs(&store, &snap).unwrap();
        let sessions = estate::session_inputs(&store, &snap).unwrap();
        let ospf = ingest::ospf::inputs(&store, &snap).unwrap();
        for v in Vendor::ALL {
            let name = v.name();
            for entry in &snap.devices[name].sections {
                let expired = stale && entry.name != "config";
                assert_eq!(
                    matches!(entry.status, SectionStatus::Old { .. }),
                    expired,
                    "{v} {}",
                    entry.name
                );
                assert_eq!(
                    entry.collected_at,
                    Some(if i == 2 && entry.name != "config" {
                        3000
                    } else {
                        1000
                    })
                );
            }
            for key in ingest::bgp::sections(name) {
                let evidence = &sessions[name][*key];
                if *key == "bgp_routes" {
                    let ingest::bgp::Collected::Recorded {
                        entry: Some(entry), ..
                    } = evidence
                    else {
                        panic!("{v} missing route entry");
                    };
                    assert_eq!(entry.status == SectionStatus::Fresh, !stale);
                } else {
                    assert_eq!(
                        matches!(evidence, ingest::bgp::Collected::Fresh(..)),
                        !stale,
                        "{v} {key}"
                    );
                }
            }
            for key in ingest::ospf::sections(name) {
                assert_eq!(
                    matches!(ospf[name][key], ingest::bgp::Collected::Fresh(..)),
                    !stale || key == "config",
                    "{v} {key}"
                );
            }
        }
        let mut selected = Names::new();
        for input in &inputs {
            let (v, sections, wanted): (Vendor, _, &[&str]) = match input {
                Input::Nxos { sections, .. } => (Vendor::Nxos, sections, ingest::nxos::SECTIONS),
                Input::Iosxe { sections, .. } => (Vendor::Iosxe, sections, ingest::iosxe::SECTIONS),
                Input::Iosxr { sections, .. } => (Vendor::Iosxr, sections, ingest::iosxr::SECTIONS),
                Input::Pve { sections, .. } => (Vendor::Pve, sections, ingest::pve::SECTIONS),
                Input::Unifi { sections, .. } => (
                    Vendor::Unifi,
                    sections,
                    &["devices", "networks", "wlans", "port_profiles", "clients"],
                ),
                Input::StoredVelocloud {
                    sections, complete, ..
                } => {
                    assert_eq!(*complete, !stale);
                    (Vendor::Velocloud, sections, ingest::velocloud::SECTIONS)
                }
                Input::Equinix { sections, .. } => {
                    (Vendor::Equinix, sections, ingest::equinix::SECTIONS)
                }
                Input::Infrahub { sections, .. } => {
                    (Vendor::Infrahub, sections, ingest::infrahub::SECTIONS)
                }
                Input::Vyos { config, .. } => {
                    assert_eq!(config.as_slice(), b"{}");
                    selected.insert("vyos");
                    continue;
                }
                _ => continue,
            };
            selected.insert(v.name());
            assert_eq!(sections.len(), if stale { 0 } else { wanted.len() }, "{v}");
            if !stale {
                for &key in wanted {
                    let entry = snap.devices[v.name()].section(key).unwrap();
                    let (bytes, file) = &sections[key];
                    assert_eq!(*bytes, store.read_blob(&entry.blob.unwrap()).unwrap());
                    assert!(file.starts_with(&format!("{v}/{key}@")));
                }
            }
        }
        assert_eq!(selected, Names::from(Vendor::ALL.map(Vendor::name)));
    }
}
