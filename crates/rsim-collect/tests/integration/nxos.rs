//! Collection cycles of an NX-OS switch on the fake transport, with the
//! synthetic answers in `tests/fixtures/nxos/`.

mod lifecycle;

use std::sync::Arc;
use std::time::Duration;

use crate::keys;
use arrow_array::{Array, BooleanArray, StringArray, UInt64Array};
use rsim_collect::fake::FakeTransport;
use rsim_collect::nxos::{NxosSource, sections};
use rsim_collect::*;

use rsim_store::{
    LINK_SPEEDS, LINKS, MAC_TABLE, NEIGHBOURS, ROUTES, SectionStatus, Snapshot, Store, TableSchema,
};

const T0: u64 = 1_700_000_000_000;

fn fixture(name: &str) -> String {
    let p = format!("{}/tests/fixtures/nxos/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn switch() -> Device {
    Device {
        id: "n1".into(),
        vendor: Vendor::Nxos,
        address: "192.0.2.10".into(),
        credential: "lab".into(),
        site: None,
        capture_bgp: Default::default(),
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    }
}

/// The fixture of each section that has one. The other commands are
/// refused as on a switch with no such feature.
fn file(section: &str) -> Option<&'static str> {
    Some(match section {
        "config" => "config.txt",
        "version" => "version.json",
        "interfaces" => "interface.json",
        "lldp" => "lldp.json",
        "vlans" => "vlan.json",
        "vrfs" => "vrf.json",
        "rib" => "route.json",
        "mac_table" => "mac.json",
        "arp" => "arp.json",
        "vrf_interfaces" => "vrf_interface.json",
        "stp" => "stp.json",
        "nve_peers" => "nve_peers.json",
        "nve_vnis" => "nve_vni.json",
        "nve_ir" => "nve_ir.json",
        "spanning_tree" => "spanning_tree.txt",
        "evpn_macs" => "evpn_mac.json",
        "evpn_mac_ips" => "evpn_mac_ip.json",
        "mroutes" => "mroute.json",
        "pim_neighbors" => "pim.json",
        _ => return None,
    })
}

fn command(section: &str) -> String {
    sections(false)
        .into_iter()
        .find(|s| s.name == section)
        .unwrap()
        .command
}

fn set(t: &FakeTransport, section: &str, text: &str) {
    t.reply("n1", &command(section), Ok(text.as_bytes().to_vec()));
}

/// Pass the raw command reply through the same normalization as a live fetch.
pub(super) async fn replay_section(name: &str, bytes: Vec<u8>) -> Vec<u8> {
    let device = switch();
    let transport = Arc::new(FakeTransport::new(Duration::ZERO));
    transport.reply_else(TransportError::NotFound("no capture".into()));
    transport.reply(&device.id, &command(name), Ok(bytes));
    NxosSource::new(transport)
        .fetch(&device, Timeouts::from(Duration::from_secs(30)))
        .await
        .into_iter()
        .find(|section| section.spec.name == name)
        .expect("NX-OS command registered")
        .result
        .unwrap_or_else(|_| panic!("cannot collect {name}"))
}

fn load(t: &FakeTransport) {
    for s in sections(false) {
        match (s.name, file(s.name)) {
            (_, Some(f)) => set(t, s.name, &fixture(f).replace("HOST", "n1")),
            ("cdp", None) => set(t, "cdp", "Note: CDP not enabled\n"),
            ("acl" | "trunks", None) => set(t, s.name, "\n"),
            (_, None) => t.reply(
                "n1",
                &s.command,
                Err(TransportError::Command(format!(
                    "exit status 16: Syntax error while parsing '{}'",
                    s.command
                ))),
            ),
        }
    }
}

struct Env {
    _dir: tempfile::TempDir,
    t: Arc<FakeTransport>,
    c: Collector,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(1)));
    load(&t);
    let store = Store::open(dir.path(), keys::keys()).unwrap();
    let c = Collector::new(
        store,
        Box::new(vec![switch()]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(NxosSource::new(t.clone())));
    Env { _dir: dir, t, c }
}

fn latest(e: &Env) -> Snapshot {
    e.c.store().latest().unwrap().unwrap()
}

fn status(e: &Env, section: &str) -> SectionStatus {
    latest(e).devices["n1"]
        .sections
        .iter()
        .find(|s| s.name == section)
        .unwrap()
        .status
        .clone()
}

fn rows(e: &Env, t: &TableSchema) -> Vec<Vec<String>> {
    let s = latest(e);
    let all = e.c.store().read_table(&s, t).unwrap();
    let Some((_, b)) = all.into_iter().find(|(d, _)| d == "n1") else {
        return Vec::new();
    };
    (0..b.num_rows())
        .map(|i| {
            t.columns
                .iter()
                .map(|c| {
                    let a = b.column_by_name(c.name).unwrap();
                    if a.is_null(i) {
                        return "-".to_string();
                    }
                    let any = a.as_any();
                    if let Some(x) = any.downcast_ref::<StringArray>() {
                        x.value(i).to_string()
                    } else if let Some(x) = any.downcast_ref::<UInt64Array>() {
                        x.value(i).to_string()
                    } else {
                        any.downcast_ref::<BooleanArray>()
                            .unwrap()
                            .value(i)
                            .to_string()
                    }
                })
                .collect()
        })
        .collect()
}

fn blob(e: &Env, section: &str) -> String {
    let s = latest(e);
    let entry = s.devices["n1"]
        .sections
        .iter()
        .find(|x| x.name == section)
        .unwrap()
        .clone();
    String::from_utf8(e.c.store().read_blob(entry.blob.as_ref().unwrap()).unwrap()).unwrap()
}

fn v(row: &[&str]) -> Vec<String> {
    row.iter().map(|x| (*x).to_string()).collect()
}

#[tokio::test(start_paused = true)]
async fn ordinary_capture_pairs_the_local_mst_map_with_each_observed_port_state() {
    use rsim_ingest::{nxos, route_tables::RouteTables};
    let mut e = env();
    for (instance, forwarding) in [(1, true), (2, false), (1, true)] {
        let config = format!(
            "hostname n1\nspanning-tree mode mst\nspanning-tree mst configuration\n name LAB\n revision 2\n instance {instance} vlan 10\n!\nvlan 10\ninterface Ethernet1/5\n switchport mode trunk\n"
        );
        let mut tree = String::new();
        for (id, role) in [(1, "Desg FWD"), (2, "Altn BLK")] {
            tree.push_str(&format!("\nMST{id}\n  Spanning tree enabled protocol mstp\nInterface Role Sts Cost Prio.Nbr Type\n----------------\nEth1/5 {role} 4 128.5 P2p\n"));
        }
        e.t.clear_log();
        set(&e.t, "config", &config);
        set(&e.t, "spanning_tree", &tree);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        for command in ["show running-config", "show spanning-tree"] {
            assert!(e.t.log().contains(&("n1".into(), command.into())));
        }
        let stored = blob(&e, "config");
        assert_eq!(stored.trim(), config.trim());
        let doc = nxos::read_text(stored.as_bytes());
        let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
        let cfg = nxos::read(&doc, &table);
        let observed = blob(&e, "spanning_tree");
        assert_eq!(observed.trim(), tree.trim());
        let sections = [(
            "spanning_tree".into(),
            (observed.into_bytes(), "n1/spanning_tree".into()),
        )]
        .into_iter()
        .collect();
        let key = ("Ethernet1/5".to_owned(), 10);
        let state = nxos::lower::state_of(&cfg, &Default::default(), &sections)
            .stp
            .unwrap();
        assert_eq!(state[&key].0, Some(forwarding));
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_cycle_fills_the_tables() {
    let mut e = env();
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some() && r.failed.is_empty(), "{r:?}");
    assert!(r.extract_errors.is_empty(), "{:?}", r.extract_errors);
    assert_eq!(status(&e, "config"), SectionStatus::Fresh);
    assert!(matches!(status(&e, "cdp"), SectionStatus::Absent { .. }));
    assert!(matches!(status(&e, "hsrp"), SectionStatus::Absent { .. }));
    assert_eq!(status(&e, "stp"), SectionStatus::Fresh);
    assert_eq!(status(&e, "acl"), SectionStatus::Fresh);
    assert_eq!(blob(&e, "acl").trim(), "{}");
    assert_eq!(
        rows(&e, &LINKS),
        [
            v(&[
                "Ethernet1/1",
                "00:00:5e:00:53:01",
                "9216",
                "true",
                "up",
                "-",
                "-"
            ]),
            v(&[
                "Ethernet1/2",
                "00:00:5e:00:53:02",
                "1500",
                "true",
                "up",
                "-",
                "-"
            ]),
            v(&[
                "Vlan10",
                "00:00:5e:00:53:10",
                "1500",
                "true",
                "up",
                "-",
                "10"
            ]),
        ]
    );
    assert_eq!(
        rows(&e, &rsim_store::ADDRESSES),
        [
            v(&["Ethernet1/2", "198.51.100.1/24"]),
            v(&["Vlan10", "192.0.2.1/24"])
        ]
    );
    assert_eq!(
        rows(&e, &LINK_SPEEDS),
        [
            v(&["Ethernet1/1", "10000", "full"]),
            v(&["Ethernet1/2", "1000", "-"])
        ]
    );
    assert_eq!(
        rows(&e, &ROUTES),
        [
            v(&[
                "default",
                "192.0.2.0/24",
                "direct",
                "true",
                "0",
                "0",
                "-",
                "Vlan10",
                "-",
                "-"
            ]),
            v(&[
                "default",
                "0.0.0.0/0",
                "static",
                "true",
                "1",
                "0",
                "198.51.100.254%RED",
                "Ethernet1/2",
                "-",
                "-"
            ]),
            v(&[
                "default",
                "0.0.0.0/0",
                "bgp-65001",
                "false",
                "20",
                "0",
                "203.0.113.9",
                "-",
                "-",
                "-"
            ]),
            v(&[
                "RED",
                "198.51.100.0/24",
                "direct",
                "true",
                "0",
                "0",
                "-",
                "Ethernet1/2",
                "-",
                "-"
            ]),
            v(&[
                "RED",
                "203.0.113.20/32",
                "bgp-65001",
                "true",
                "200",
                "0",
                "192.0.2.2",
                "-",
                "-",
                "-"
            ]),
        ]
    );
    assert_eq!(
        rows(&e, &MAC_TABLE),
        [v(&["10", "00:00:5e:00:53:20", "Ethernet1/1", "dynamic"])]
    );
    assert_eq!(
        rows(&e, &NEIGHBOURS),
        [v(&["Vlan10", "192.0.2.20", "00:00:5e:00:53:20", "-"])]
    );
    let rib = blob(&e, "rib");
    assert!(rib.contains("\"ROW_addrf\":["), "{rib}");
    assert!(!rib.contains("\"ROW_path\":{"), "{rib}");
    for s in [
        "nve_peers",
        "nve_vnis",
        "nve_ir",
        "spanning_tree",
        "evpn_macs",
        "evpn_mac_ips",
        "mroutes",
        "pim_neighbors",
    ] {
        assert_eq!(status(&e, s), SectionStatus::Fresh, "{s}");
    }
    let one = blob(&e, "evpn_mac_ips");
    assert!(one.contains("\"ROW_l2route_evpn_mac_ip_all\":["), "{one}");
    let oif = blob(&e, "mroutes");
    assert!(oif.contains("\"ROW_oif\":["), "{oif}");
    let ir = blob(&e, "nve_ir");
    assert!(!ir.contains("\"ROW_peer\":{"), "{ir}");
}

#[tokio::test(start_paused = true)]
async fn a_malformed_vni_row_survives_collection_and_cannot_prove_absence() {
    use rsim_core::{
        Attr, Context, Encap, FieldValue, FlowState, Fragment, FunctionId, Header, Outcome,
        PROTO_UDP, PacketSet, ReasonCode, VrfId,
    };
    use rsim_engine::check_partition;

    let mut e = env();
    assert_eq!(command("nve_vnis"), "show nve vni | json");
    set(
        &e.t,
        "version",
        r#"{"host_name":"n1","nxos_ver_str":"10.3(4a)","chassis_id":"Nexus9000 C93180YC-EX chassis"}"#,
    );
    set(
        &e.t,
        "config",
        "hostname n1
feature nv overlay
feature vn-segment-vlan-based
vlan 1,10
vlan 10
  vn-segment 10010
interface Ethernet1/1
  switchport
  switchport access vlan 10
  no shutdown
interface nve1
  no shutdown
  source-interface loopback1
  member vni 10010
    ingress-replication protocol static
      peer-ip 192.0.2.2
interface loopback1
  ip address 192.0.2.1/32
",
    );
    set(
        &e.t,
        "interfaces",
        r#"{"TABLE_interface":{"ROW_interface":[{"interface":"nve1","state":"up","admin_state":"up"},{"interface":"loopback1","state":"up","admin_state":"up"},{"interface":"Ethernet1/1","state":"up","admin_state":"up"}]}}"#,
    );
    let up = r#"{"vni":"10010","if-name":"nve1","vni-state":"Up","type":"L2 [10]"}"#;
    for row in [up, "7", "[]", up] {
        let body = format!(r#"{{"TABLE_nve_vni":{{"ROW_nve_vni":{row}}}}}"#);
        set(&e.t, "nve_vnis", &body);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        assert_eq!(status(&e, "nve_vnis"), SectionStatus::Fresh);
        if row == "7" {
            assert_eq!(blob(&e, "nve_vnis"), body);
        }
        let snap = latest(&e);
        let estate = rsim_ingest::estate::build(e.c.store(), &snap).unwrap();
        let t = estate.builder.build().unwrap();
        let (src, dst) = ("192.0.2.2".parse().unwrap(), "192.0.2.1".parse().unwrap());
        let mut outer = Header::request(src, dst, PROTO_UDP)
            .with_src_port(49152)
            .with_dst_port(4789)
            .untagged();
        outer.src_mac = FieldValue::Unknown;
        outer.dst_mac = FieldValue::Unknown;
        outer.dscp = FieldValue::Known(0);
        outer.ecn = FieldValue::Known(0);
        outer.fragment = FieldValue::Known(Fragment::Unfragmented);
        outer.encap.push(Encap::Vxlan {
            src,
            dst,
            vni: 10010,
        });
        let inner = Header::request(
            "198.51.100.11".parse().unwrap(),
            "198.51.100.12".parse().unwrap(),
            PROTO_UDP,
        )
        .untagged();
        let packets = PacketSet::single(&t.arena(None), &inner)
            .encapsulate(&outer)
            .done;
        let ctx = Context {
            vrf: Attr::Known(VrfId::new("default")),
            ..Context::default()
        };
        let f = t.function(&FunctionId::new("n1/vxlan-decap")).unwrap();
        let branches = f.apply(&packets, &ctx, &FlowState::default());
        check_partition(&packets, &branches).unwrap();
        let [b] = branches.as_slice() else {
            panic!("expected one decision")
        };
        match row {
            "7" => {
                assert_eq!(b.outcome, Outcome::Unknown);
                assert!(b.reason.detail.contains("ROW_nve_vni"), "{:?}", b.reason);
            }
            "[]" => {
                assert_eq!(b.outcome, Outcome::Drop);
                assert_eq!(b.reason.code, ReasonCode::NoSegment);
            }
            _ => assert!(matches!(b.outcome, Outcome::Forward(_)), "{:?}", b.reason),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_tunnel_and_multicast_state_changes_make_a_snapshot_and_their_times_do_not() {
    let mut e = env();
    let first = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let swap = |f: &str, a: &str, b: &str| fixture(f).replace("HOST", "n1").replace(a, b);
    set(&e.t, "nve_peers", &swap("nve_peers.json", "P2D", "P3D"));
    set(&e.t, "nve_ir", &swap("nve_ir.json", "P2D", "P3D"));
    set(
        &e.t,
        "mroutes",
        &swap(
            "mroute.json",
            "\"oif-uptime\": \"P1D\"",
            "\"oif-uptime\": \"P2D\"",
        ),
    );
    set(&e.t, "pim_neighbors", &swap("pim.json", "PT1M30S", "PT1M"));
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, None, "{r:?}");
    assert_eq!(latest(&e).manifest.cycle, first);

    for (section, file, a, b) in [
        (
            "nve_peers",
            "nve_peers.json",
            "\"peer-state\": \"Up\", \"learn-type\": \"CP\", \"uptime\": \"P2D\"",
            "\"peer-state\": \"Down\", \"learn-type\": \"CP\", \"uptime\": \"P2D\"",
        ),
        (
            "nve_ir",
            "nve_ir.json",
            "\"repl-ip\": \"192.0.2.3\"",
            "\"repl-ip\": \"192.0.2.4\"",
        ),
        ("spanning_tree", "spanning_tree.txt", "Altn BLK", "Desg FWD"),
        (
            "mroutes",
            "mroute.json",
            "\"oif-name\": \"nve1\"",
            "\"oif-name\": \"Ethernet1/2\"",
        ),
        (
            "rib",
            "route.json",
            "\"segid\": \"50001\"",
            "\"segid\": \"50002\"",
        ),
    ] {
        set(&e.t, section, &swap(file, a, b));
        tokio::time::advance(Duration::from_secs(60)).await;
        let r = e.c.run_cycle().await.unwrap();
        assert!(r.snapshot.is_some(), "{section}");
    }
}

#[tokio::test(start_paused = true)]
async fn counters_and_ages_make_no_snapshot() {
    let mut e = env();
    let first = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let swap = |f: &str, a: &str, b: &str| fixture(f).replace("HOST", "n1").replace(a, b);
    set(
        &e.t,
        "interfaces",
        &swap(
            "interface.json",
            "\"eth_inpkts\": 1000",
            "\"eth_inpkts\": 9999",
        ),
    );
    set(
        &e.t,
        "version",
        &swap(
            "version.json",
            "\"kern_uptm_secs\": 3",
            "\"kern_uptm_secs\": 59",
        ),
    );
    set(&e.t, "rib", &swap("route.json", "P1D", "P1DT1M"));
    set(&e.t, "mac_table", &swap("mac.json", "\"120\"", "\"180\""));
    set(&e.t, "arp", &swap("arp.json", "00:01:02", "00:02:02"));
    set(&e.t, "lldp", &swap("lldp.json", "120", "90"));
    set(&e.t, "config", &swap("config.txt", "10:01:00", "10:02:00"));
    set(
        &e.t,
        "stp",
        &swap(
            "stp.json",
            "\"topology_change\": \"5\"",
            "\"topology_change\": \"6\"",
        ),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, None, "{r:?}");
    assert_eq!(latest(&e).manifest.cycle, first);

    set(
        &e.t,
        "interfaces",
        &swap(
            "interface.json",
            "\"state\": \"up\", \"admin_state\": \"up\", \"eth_hw_addr\": \"0000.5e00.5301\"",
            "\"state\": \"down\", \"admin_state\": \"up\", \"eth_hw_addr\": \"0000.5e00.5301\"",
        ),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some());
    assert_eq!(rows(&e, &LINKS)[0][4], "down");

    // The mode of a port is a kept field.
    set(
        &e.t,
        "interfaces",
        &swap(
            "interface.json",
            "\"eth_mode\": \"trunk\"",
            "\"eth_mode\": \"access\"",
        ),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_text_answer_to_a_json_command_fails_alone() {
    let mut e = env();
    set(&e.t, "vlans", "% Some text that is not JSON\nmore text\n");
    set(&e.t, "vrfs", "Note: unexpected\n{}");
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some());
    assert!(
        matches!(status(&e, "vlans"), SectionStatus::Missing { .. }),
        "{:?}",
        status(&e, "vlans")
    );
    assert!(matches!(status(&e, "vrfs"), SectionStatus::Missing { .. }));
    assert_eq!(status(&e, "interfaces"), SectionStatus::Fresh);
    assert_eq!(rows(&e, &LINKS).len(), 3);
}

fn route_lookup(
    e: &Env,
    ingress: &str,
    dst: &str,
) -> (rsim_core::ReasonCode, String, Vec<rsim_core::SourceSpan>) {
    use rsim_core::{Header, PROTO_TCP};
    use rsim_engine::{Executor, Query};

    let store = Store::open_read(e._dir.path(), keys::keys()).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let estate = rsim_ingest::estate::build(&store, &snap).unwrap();
    let twin = estate.builder.build().unwrap();
    let src = if dst.contains(':') {
        "2001:db8:aa::1"
    } else {
        "192.0.2.50"
    };
    let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let a = Executor::new(&twin)
        .run(
            &Query::path(&twin, &h)
                .with_ingress("n1", ingress)
                .without_reply(),
        )
        .unwrap();
    let branch = a.branches().next().unwrap();
    let route = branch
        .steps
        .iter()
        .find(|s| s.function.as_str() == "n1/route")
        .unwrap_or_else(|| panic!("{:?}", branch.steps));
    (
        route.reason.code,
        route.reason.detail.clone(),
        route.provenance.clone(),
    )
}

#[test]
fn each_present_route_table_needs_readable_rows() {
    let extract = sections(false)
        .into_iter()
        .find(|s| s.name == "rib")
        .unwrap()
        .extracts[0];
    for table in ["vrf", "addrf", "prefix"] {
        let path = "/TABLE_vrf/ROW_vrf/0/TABLE_addrf/ROW_addrf/0/TABLE_prefix/ROW_prefix";
        for key in [format!("TABLE_{table}"), format!("ROW_{table}")] {
            let end = path.find(&key).unwrap() + key.len();
            let mut rib = serde_json::from_str(&fixture("route.json")).unwrap();
            rsim_collect::nxos::rows_as_lists(&mut rib);
            *rib.pointer_mut(&path[..end]).unwrap() = "unread".into();
            let bytes = rib.to_string();
            assert!(extract.rows(bytes.as_bytes()).is_err(), "{key}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_malformed_prefix_container_keeps_the_other_vrf() {
    let mut rib: serde_json::Value = serde_json::from_str(&fixture("route.json")).unwrap();
    rib["TABLE_vrf"]["ROW_vrf"][0]["TABLE_addrf"]["ROW_addrf"]["TABLE_prefix"]["ROW_prefix"] =
        "unread".into();
    let mut e = env();
    set(&e.t, "rib", &rib.to_string());
    let report = e.c.run_cycle().await.unwrap();
    assert!(
        report
            .extract_errors
            .iter()
            .any(|(_, s, error)| { s == "rib" && error.contains("ROW_prefix") })
    );
    let (code, _, spans) = route_lookup(&e, "Vlan10", "203.0.113.9");
    assert_eq!(code, rsim_core::ReasonCode::IncompleteTable);
    assert!(spans.iter().any(|s| s.file.contains("n1/rib@")));
    assert!(
        route_lookup(&e, "Ethernet1/2", "198.51.100.9")
            .1
            .contains("198.51.100.0/24")
    );
    let mut prev = latest(&e).devices["n1"].clone();
    assert!(prev.section("rib").unwrap().change_hash.is_none());

    // A manifest with the same malformed bytes and a retained change hash.
    let spec = sections(false)
        .into_iter()
        .find(|s| s.name == "rib")
        .unwrap();
    let hash = rsim_store::change_hash_kept(
        &keys::keys(),
        spec.format,
        blob(&e, "rib").as_bytes(),
        spec.volatile,
        spec.keep,
    )
    .unwrap();
    prev.sections
        .iter_mut()
        .find(|s| s.name == "rib")
        .unwrap()
        .change_hash = Some(hash);
    let capture = Capture {
        device: switch(),
        collected_at: T0 + 60_000,
        sections: NxosSource::new(e.t.clone())
            .fetch(&switch(), Timeouts::from(Duration::from_secs(30)))
            .await,
    };
    let next = classify(&keys::keys(), &capture, Some(&prev), false, &|_| None);
    let entry = next.sections.iter().find(|s| s.name == "rib").unwrap();
    assert_eq!(entry.blob, prev.section("rib").unwrap().blob);
    assert_eq!(entry.status, SectionStatus::Fresh);
    assert!(entry.change_hash.is_none());
    assert!(next.extract_errors.iter().any(|(s, _)| s == "rib"));
}

#[tokio::test(start_paused = true)]
async fn an_empty_path_list_with_a_positive_count_shadows_only_its_prefix() {
    use rsim_core::ReasonCode;
    use serde_json::json;

    let answer = |count: &str| {
        let mut rib: serde_json::Value = serde_json::from_str(&fixture("route.json")).unwrap();
        rib["TABLE_vrf"]["ROW_vrf"][0]["TABLE_addrf"]["ROW_addrf"]["TABLE_prefix"]["ROW_prefix"] = json!([
            {"ipprefix":"0.0.0.0/0","TABLE_path":{"ROW_path":{"ifname":"Null0","clientname":"static"}}},
            {"ipprefix":"203.0.113.0/24","ucast-nhops":count,"TABLE_path":{"ROW_path":[]}}
        ]);
        rib.to_string()
    };
    let mut e = env();
    for count in [" 1 ", "1"] {
        set(&e.t, "rib", &answer(count));
        tokio::time::advance(Duration::from_secs(60)).await;
        e.c.run_cycle().await.unwrap();
        let (code, why, spans) = route_lookup(&e, "Vlan10", "203.0.113.9");
        assert_eq!(code, ReasonCode::IncompleteTable, "{why}");
        assert!(why.contains("203.0.113.0/24"));
        assert!(spans.iter().any(|s| s.file.contains("n1/rib@")));
        assert_eq!(
            route_lookup(&e, "Vlan10", "198.51.100.9").0,
            ReasonCode::NullRoute
        );
        assert!(
            route_lookup(&e, "Ethernet1/2", "198.51.100.9")
                .1
                .contains("198.51.100.0/24")
        );
        assert!(
            latest(&e).devices["n1"]
                .section("rib")
                .unwrap()
                .change_hash
                .is_none()
        );
    }
    for count in ["0", " 1 ", "0"] {
        set(&e.t, "rib", &answer(count));
        tokio::time::advance(Duration::from_secs(60)).await;
        e.c.run_cycle().await.unwrap();
        if count == "0" {
            assert_eq!(status(&e, "rib"), SectionStatus::Fresh);
            assert_eq!(
                route_lookup(&e, "Vlan10", "203.0.113.9").0,
                ReasonCode::NullRoute
            );
        } else {
            assert_eq!(status(&e, "rib"), SectionStatus::Fresh);
            assert_eq!(
                route_lookup(&e, "Vlan10", "203.0.113.9").0,
                ReasonCode::IncompleteTable
            );
            assert_eq!(
                route_lookup(&e, "Vlan10", "198.51.100.9").0,
                ReasonCode::NullRoute
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn wire_state_never_fills_an_absent_shutdown_field() {
    let mut e = env();
    e.c.run_cycle().await.unwrap();
    let pinned = latest(&e);
    for (admin, oper, expected) in [
        (None, "down", None),
        (None, "up", None),
        (Some("unknown"), "unknown", None),
        (Some("down"), "down", Some(false)),
        (Some("up"), "down", Some(true)),
        (Some("up"), "up", Some(true)),
    ] {
        let mut v: serde_json::Value = serde_json::from_str(&fixture("interface.json")).unwrap();
        let row = &mut v["TABLE_interface"]["ROW_interface"][0];
        row["state"] = oper.into();
        if let Some(word) = admin {
            row["admin_state"] = word.into();
        } else {
            row.as_object_mut().unwrap().remove("admin_state");
        }
        e.t.clear_log();
        set(&e.t, "interfaces", &v.to_string());
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        assert!(
            e.t.log()
                .contains(&("n1".into(), "show interface | json".into()))
        );
        let current = latest(&e);
        assert_eq!(current.devices["n1"].tables["links"].version, 2);
        let col = rsim_ingest::collected::read(e.c.store(), &current, "n1").unwrap();
        assert_eq!(col.links.len(), 3);
        assert_eq!(col.links[0].admin_up, expected);
        assert_eq!(col.links[0].oper_state.as_deref(), Some(oper));
        assert_eq!(col.link_mtu["Ethernet1/1"], 9216);
        assert_eq!(
            col.links[0].mac.as_ref().unwrap().text(),
            "00:00:5e:00:53:01"
        );
        assert_eq!(col.links[1].admin_up, Some(true));
        assert_eq!(col.links[2].admin_up, Some(true));
        let original = rsim_ingest::collected::read(e.c.store(), &pinned, "n1").unwrap();
        assert_eq!(original.links[0].admin_up, Some(true));
        assert_eq!(original.links[0].oper_state.as_deref(), Some("up"));
    }
}

#[tokio::test(start_paused = true)]
async fn svi_bandwidth_changes_refresh_the_interface_section() {
    let answer = |bw: u64, packets: u64| {
        let mut v: serde_json::Value = serde_json::from_str(&fixture("interface.json")).unwrap();
        let svi = &mut v["TABLE_interface"]["ROW_interface"][2];
        svi["svi_bw"] = bw.into();
        svi["svi_ucast_pkts_in"] = packets.into();
        v.to_string()
    };
    let mut e = env();
    e.c.run_cycle().await.unwrap();
    for bw in [1_000_000, 10_000_000] {
        set(&e.t, "interfaces", &answer(bw, 5));
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        assert_eq!(status(&e, "interfaces"), SectionStatus::Fresh);
        let sections = std::collections::BTreeMap::from([(
            "interfaces".into(),
            (blob(&e, "interfaces").into_bytes(), "n1/interfaces".into()),
        )]);
        assert_eq!(
            rsim_ingest::nxos::interface_bandwidths(&sections)["Vlan10"],
            bw
        );
    }
    let mut previous = latest(&e).devices["n1"].clone();
    let spec = sections(false)
        .into_iter()
        .find(|s| s.name == "interfaces")
        .unwrap();
    let old_keep: Vec<_> = spec
        .keep
        .iter()
        .copied()
        .filter(|s| !s.ends_with("/svi_bw"))
        .collect();
    let old_hash = rsim_store::change_hash_kept(
        &keys::keys(),
        spec.format,
        blob(&e, "interfaces").as_bytes(),
        spec.volatile,
        &old_keep,
    )
    .unwrap();
    let prior = previous
        .sections
        .iter_mut()
        .find(|s| s.name == "interfaces")
        .unwrap();
    let current_hash = prior.change_hash;
    assert_ne!(current_hash, Some(old_hash));
    prior.change_hash = Some(old_hash);
    let capture = Capture {
        device: switch(),
        collected_at: T0 + 180_000,
        sections: NxosSource::new(e.t.clone())
            .fetch(&switch(), Timeouts::from(Duration::from_secs(30)))
            .await,
    };
    let next = classify(&keys::keys(), &capture, Some(&previous), false, &|_| None);
    let entry = next
        .sections
        .iter()
        .find(|s| s.name == "interfaces")
        .unwrap();
    assert_eq!(entry.change_hash, current_hash);
    assert_eq!(entry.blob, previous.section("interfaces").unwrap().blob);
    assert!(next.tables.contains_key("links"));
    assert!(next.tables.contains_key("link_speeds"));
    assert!(next.tables.contains_key("addresses"));
    let fresh = blob(&e, "interfaces");
    set(&e.t, "interfaces", &answer(10_000_000, 6));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(e.c.run_cycle().await.unwrap().snapshot, None);
    assert_eq!(blob(&e, "interfaces"), fresh);
    e.c.request(["n1".into()]);
    e.c.run_cycle().await.unwrap();
    let forced: serde_json::Value = serde_json::from_str(&blob(&e, "interfaces")).unwrap();
    assert_eq!(
        forced["TABLE_interface"]["ROW_interface"][2]["svi_bw"],
        10_000_000
    );
    set(
        &e.t,
        "interfaces",
        &answer(10_000_000, 6).replace("\"eth_bw\":10000000", "\"eth_bw\":1000000"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
}

#[tokio::test(start_paused = true)]
async fn an_unread_route_path_keeps_only_its_prefix_uncertain_after_a_complete_read() {
    use rsim_core::ReasonCode;
    use serde_json::json;

    let answer = |paths: serde_json::Value| {
        let mut rib: serde_json::Value = serde_json::from_str(&fixture("route.json")).unwrap();
        rib["TABLE_vrf"]["ROW_vrf"][0]["TABLE_addrf"]["ROW_addrf"]["TABLE_prefix"]["ROW_prefix"] = json!([{"ipprefix":"203.0.113.0/24", "ucast-nhops":1, "TABLE_path":{"ROW_path":paths}}]);
        rib.to_string()
    };
    let valid = json!({"clientname":"static","ifname":"Null0","ubest":"true"});
    let bad = answer(json!("bad"));
    let mut e = env();
    set(&e.t, "rib", &bad);
    let report = e.c.run_cycle().await.unwrap();
    let lookup = route_lookup;
    let (code, why, spans) = lookup(&e, "Vlan10", "203.0.113.9");
    assert_eq!(code, ReasonCode::IncompleteTable, "{why}");
    assert!(
        why.contains("ROW_path") && why.contains("203.0.113.0/24") && why.contains("default"),
        "{why}"
    );
    assert!(spans.iter().any(|s| s.file.contains("n1/rib@")));
    assert_eq!(lookup(&e, "Vlan10", "198.51.100.9").0, ReasonCode::NoRoute);
    assert!(
        lookup(&e, "Ethernet1/2", "198.51.100.9")
            .1
            .contains("198.51.100.0/24")
    );
    assert!(
        report
            .extract_errors
            .iter()
            .any(|(_, s, d)| s == "rib" && d.contains("ROW_path"))
    );
    assert!(
        rows(&e, &ROUTES)
            .iter()
            .any(|r| r[0] == "RED" && r[1] == "198.51.100.0/24")
    );
    assert!(
        latest(&e).devices["n1"]
            .section("rib")
            .unwrap()
            .change_hash
            .is_none()
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let repeat = e.c.run_cycle().await.unwrap();
    assert_eq!(repeat.snapshot, None);
    assert_eq!(repeat.extract_errors, report.extract_errors);
    set(&e.t, "rib_ipv6", &fixture("route_ipv6.json"));
    tokio::time::advance(Duration::from_secs(60)).await;
    e.c.run_cycle().await.unwrap();
    let rebuilt = rows(&e, &ROUTES);
    assert!(rebuilt.iter().any(|r| r[1] == "2001:db8:100::/48"));
    assert!(rebuilt.iter().any(|r| r[0] == "RED"));
    set(
        &e.t,
        "rib",
        &bad.replace("203.0.113.0/24", "192.0.2.128/25"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
    assert_eq!(
        lookup(&e, "Vlan10", "192.0.2.150").0,
        ReasonCode::IncompleteTable
    );
    set(&e.t, "rib", &answer(valid.clone()));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().extract_errors.is_empty());
    let good = rows(&e, &ROUTES);
    assert!(
        good.iter()
            .any(|r| r[1] == "203.0.113.0/24" && r[7] == "Null0")
    );
    set(&e.t, "rib", &answer(json!([valid])));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_none());
    let last = latest(&e).devices["n1"].section("rib").unwrap().clone();
    set(&e.t, "rib", &bad);
    tokio::time::advance(Duration::from_secs(60)).await;
    let report = e.c.run_cycle().await.unwrap();
    assert!(
        report
            .extract_errors
            .iter()
            .any(|(_, s, d)| s == "rib" && d.contains("ROW_path"))
    );
    let snap = latest(&e);
    let retained = snap.devices["n1"].section("rib").unwrap();
    assert_eq!(retained.status, SectionStatus::Fresh);
    assert_ne!(retained.blob, last.blob);
    assert_ne!(retained.collected_at, last.collected_at);
    assert!(retained.change_hash.is_none());
    assert_eq!(
        lookup(&e, "Vlan10", "203.0.113.9").0,
        ReasonCode::IncompleteTable
    );
    assert!(
        lookup(&e, "Ethernet1/2", "198.51.100.9")
            .1
            .contains("198.51.100.0/24")
    );
    assert!(!rows(&e, &ROUTES).iter().any(|r| r[1] == "203.0.113.0/24"));
    set(
        &e.t,
        "rib",
        r#"{"TABLE_vrf":{"ROW_vrf":{"vrf-name-out":"default"}}}"#,
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().extract_errors.is_empty());
    assert_eq!(lookup(&e, "Vlan10", "203.0.113.9").0, ReasonCode::NoRoute);
}

#[tokio::test(start_paused = true)]
async fn malformed_mac_container() {
    let mut e = env();
    e.c.run_cycle().await.unwrap();
    let first = latest(&e);
    let last = first.devices["n1"].section("mac_table").unwrap();
    let good = rows(&e, &MAC_TABLE);
    assert!(!good.is_empty());
    set(
        &e.t,
        "mac_table",
        r#"{"TABLE_mac_address":{"ROW_mac_address":"truncated"}}"#,
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let report = e.c.run_cycle().await.unwrap();
    assert!(
        report
            .extract_errors
            .iter()
            .any(|(_, s, _)| s == "mac_table")
    );
    let snap = latest(&e);
    let retained = snap.devices["n1"].section("mac_table").unwrap();
    assert!(matches!(retained.status, SectionStatus::Old { .. }));
    assert_eq!(
        (retained.blob, retained.collected_at),
        (last.blob, last.collected_at)
    );
    assert_eq!(rows(&e, &MAC_TABLE), good);
    set(&e.t, "mac_table", &fixture("mac.json"));
    tokio::time::advance(Duration::from_secs(60)).await;
    e.c.run_cycle().await.unwrap();
    assert_eq!(status(&e, "mac_table"), SectionStatus::Fresh);
    assert_eq!(rows(&e, &MAC_TABLE), good);
}

#[tokio::test(start_paused = true)]
async fn an_answer_of_another_shape_is_an_extract_error() {
    let mut e = env();
    set(&e.t, "interfaces", r#"{"unexpected": 1}"#);
    set(&e.t, "rib", "{}");
    let r = e.c.run_cycle().await.unwrap();
    let errors: Vec<&str> = r.extract_errors.iter().map(|x| x.2.as_str()).collect();
    assert_eq!(
        errors,
        [
            "addresses: the answer has no TABLE_interface",
            "link_speeds: the answer has no TABLE_interface",
            "links: the answer has no TABLE_interface",
        ]
    );
    assert!(rows(&e, &ROUTES).is_empty(), "{{}} is an empty route table");
}

#[tokio::test(start_paused = true)]
async fn the_ipv6_sections_add_their_routes_and_neighbours_and_a_time_makes_no_snapshot() {
    let mut e = env();
    e.c.run_cycle().await.unwrap();
    for s in ["rib_ipv6", "ipv6_neighbors"] {
        assert!(matches!(status(&e, s), SectionStatus::Absent { .. }), "{s}");
    }
    let (routes, neighbours) = (rows(&e, &ROUTES).len(), rows(&e, &NEIGHBOURS).len());
    set(&e.t, "rib_ipv6", &fixture("route_ipv6.json"));
    let nd = fixture("ipv6_neighbors.json");
    set(&e.t, "ipv6_neighbors", &nd);
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some() && r.extract_errors.is_empty(), "{r:?}");
    let all = rows(&e, &ROUTES);
    assert_eq!(all.len(), routes + 2);
    assert!(all.contains(&v(&[
        "default",
        "2001:db8:100::/48",
        "bgp-65001",
        "true",
        "20",
        "0",
        "2001:db8:0:1::2",
        "Ethernet1/1",
        "-",
        "-"
    ])));
    let all = rows(&e, &NEIGHBOURS);
    assert_eq!(all.len(), neighbours + 2);
    assert!(all.contains(&v(&[
        "Ethernet1/1",
        "fe80::200:5eff:fe00:5311",
        "00:00:5e:00:53:11",
        "-"
    ])));
    set(&e.t, "ipv6_neighbors", &nd.replace("00:04:12", "00:09:59"));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_none());
    set(
        &e.t,
        "ipv6_neighbors",
        &nd.replace("0000.5e00.5311", "0000.5e00.5399"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
}

#[tokio::test(start_paused = true)]
async fn an_absent_arp_section_leaves_no_rows() {
    let mut e = env();
    e.c.run_cycle().await.unwrap();
    assert!(!rows(&e, &NEIGHBOURS).is_empty());
    e.t.reply(
        "n1",
        &command("arp"),
        Err(TransportError::NotFound("% Invalid command".into())),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some(), "{r:?}");
    assert!(matches!(status(&e, "arp"), SectionStatus::Absent { .. }));
    assert_eq!(rows(&e, &NEIGHBOURS), Vec::<Vec<String>>::new());
    assert_eq!(latest(&e).devices["n1"].tables["neighbours"].rows, 0);
}

#[tokio::test(start_paused = true)]
async fn a_dead_switch_gets_no_more_commands() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = AtomicUsize::new(0);
    let n = sections(false).len();
    let out = fetch_sections(sections(false), Duration::from_secs(5), true, |_c| {
        calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(TransportError::Connect("device 192.0.2.10: refused".into())) })
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(out.len(), n);
    assert!(matches!(&out[1].result, Err(TransportError::Connect(e)) if e.starts_with("not sent")));

    let calls = AtomicUsize::new(0);
    let out = fetch_sections(sections(false), Duration::from_secs(5), true, |_c| {
        calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(matches!(&out[2].result, Err(TransportError::Connect(e)) if e.contains("timed out")));
}

#[tokio::test(start_paused = true)]
async fn unselected_rows_cannot_supply_a_positive_unicast_count() {
    use rsim_core::ReasonCode;
    use serde_json::json;
    for (count, paths) in [
        ("0", json!([])),
        (
            "1",
            json!([{"ubest":true,"ifname":"Null0","clientname":"static"}]),
        ),
        (
            "2",
            json!([{"ubest":true,"ifname":"Null0","clientname":"static"},{"ubest":false,"ifname":"Ethernet1/2","clientname":"static"}]),
        ),
        ("2", json!([])),
        (
            "2",
            json!([{"ubest":"false","ifname":"Ethernet1/2","clientname":"static"}]),
        ),
    ] {
        let mut e = env();
        let mut rib: serde_json::Value = serde_json::from_str(&fixture("route.json")).unwrap();
        rib["TABLE_vrf"]["ROW_vrf"][0]["TABLE_addrf"]["ROW_addrf"]["TABLE_prefix"]["ROW_prefix"] = json!([
            {"ipprefix":"0.0.0.0/0","TABLE_path":{"ROW_path":{"ifname":"Null0","clientname":"static"}}},
            {"ipprefix":"203.0.113.0/24","ucast-nhops":count,"TABLE_path":{"ROW_path":paths}}
        ]);
        set(&e.t, "rib", &rib.to_string());
        tokio::time::advance(Duration::from_secs(60)).await;
        e.c.run_cycle().await.unwrap();
        assert_eq!(
            route_lookup(&e, "Vlan10", "198.51.100.9").0,
            ReasonCode::NullRoute
        );
        assert!(
            route_lookup(&e, "Ethernet1/2", "198.51.100.9")
                .1
                .contains("198.51.100.0/24")
        );
        let (code, why, spans) = route_lookup(&e, "Vlan10", "203.0.113.9");
        if count == "0" || count == "1" {
            assert_eq!(code, ReasonCode::NullRoute);
            assert!(
                why.contains(if count == "0" {
                    "0.0.0.0/0"
                } else {
                    "203.0.113.0/24"
                }),
                "{why}"
            );
        } else {
            assert_eq!(code, ReasonCode::IncompleteTable, "{why} {paths}");
            assert!(spans.iter().any(|s| s.file.contains("n1/rib@")));
            assert!(
                latest(&e).devices["n1"]
                    .section("rib")
                    .unwrap()
                    .change_hash
                    .is_none()
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_readable_path_count_mismatch_reports_both_counts() {
    use serde_json::json;
    let mut e = env();
    let mut rib: serde_json::Value = serde_json::from_str(&fixture("route.json")).unwrap();
    rib["TABLE_vrf"]["ROW_vrf"][0]["TABLE_addrf"]["ROW_addrf"]["TABLE_prefix"]["ROW_prefix"] = json!([
        {"ipprefix":"203.0.113.0/24","ucast-nhops":2,"TABLE_path":{"ROW_path":[
            {"ubest":true,"ifname":"Null0","clientname":"static"},
            {"ubest":false,"ifname":"Ethernet1/2","clientname":"static"}
        ]}}
    ]);
    set(&e.t, "rib", &rib.to_string());
    let report = e.c.run_cycle().await.unwrap();
    let (code, why, spans) = route_lookup(&e, "Vlan10", "203.0.113.9");
    assert_eq!(code, rsim_core::ReasonCode::IncompleteTable);
    assert!(spans.iter().any(|s| s.file.contains("n1/rib@")));
    let detail = "ucast-nhops 2, selected ROW_path count 1";
    assert!(why.contains(detail), "{why}");
    assert!(
        report
            .extract_errors
            .iter()
            .any(|(_, s, d)| s == "rib" && d.contains(detail))
    );
}

#[tokio::test(start_paused = true)]
async fn the_version_blob_retains_the_chassis_and_release_used_for_acl_semantics() {
    for key in ["nxos_ver_str", "sys_ver_str"] {
        let mut e = env();
        let reply = fixture("version.json")
            .replace("HOST", "n1")
            .replace("nxos_ver_str", key);
        set(&e.t, "version", &reply);
        e.c.run_cycle().await.unwrap();
        assert_eq!(status(&e, "version"), SectionStatus::Fresh);
        let version: serde_json::Value = serde_json::from_str(&blob(&e, "version")).unwrap();
        assert_eq!(version["chassis_id"], "Nexus9000 C93180YC-EX chassis");
        assert_eq!(version[key], "9.3(8)");
        // The raw answer retains the timer. A timer tick alone must not
        // hide a later release or chassis change under the change hash.
        let tick = reply.replace("\"kern_uptm_secs\": 3", "\"kern_uptm_secs\": 4");
        assert_ne!(tick, reply);
        set(&e.t, "version", &tick);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(e.c.run_cycle().await.unwrap().snapshot, None);
        let upgrade = tick.replace("9.3(8)", "10.4(3)F");
        set(&e.t, "version", &upgrade);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        assert!(blob(&e, "version").contains("10.4(3)F"));
        let replacement = upgrade.replace("Nexus9000 C93180YC-EX", "Nexus9000 C9364C");
        set(&e.t, "version", &replacement);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        assert!(blob(&e, "version").contains("C9364C"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_stated_count_of_2_with_1_path_shadows_only_its_prefix() {
    use rsim_core::{Header, PROTO_TCP, ReasonCode};
    use rsim_engine::{Executor, Query};
    use rsim_ingest::scenario::{Layer, SourcePatch};
    use serde_json::json;
    let mut e = env();
    for (count, paths) in [(2, 1), (2, 2), (2, 1), (1, 1)] {
        let partial = count != paths;
        let mut rib: serde_json::Value = serde_json::from_str(&fixture("route.json")).unwrap();
        let routes=rib["TABLE_vrf"]["ROW_vrf"][0]["TABLE_addrf"]["ROW_addrf"]["TABLE_prefix"]["ROW_prefix"].as_array_mut().unwrap();
        routes.truncate(1);
        let selected=(2..2+paths).map(|ip|json!({
            "ubest":true, "clientname":"static", "ifname":"Vlan10","ipnexthop":format!("192.0.2.{ip}"), "metric":"0", "pref":"1"
        })).collect::<Vec<_>>();
        routes.push(json!({"ipprefix":"198.51.100.0/24","ucast-nhops":count,"TABLE_path":{"ROW_path":selected}}));
        routes.push(json!({"ipprefix":"203.0.113.0/24","ucast-nhops":1,"TABLE_path":{"ROW_path":{"ifname":"Null0","clientname":"static","ubest":true}}}));
        set(&e.t, "rib", &rib.to_string());
        tokio::time::advance(Duration::from_secs(60)).await;
        let report = e.c.run_cycle().await.unwrap();
        assert_eq!(
            report.extract_errors.iter().any(|(_, s, _)| s == "rib"),
            partial,
            "{:?}",
            report.extract_errors
        );
        let snap = latest(&e);
        let section = snap.devices["n1"].section("rib").unwrap();
        assert_eq!(section.status, SectionStatus::Fresh);
        assert_eq!(section.change_hash.is_none(), partial);
        let rows = rows(&e, &ROUTES);
        let paths_in = |vrf: &str| {
            rows.iter()
                .filter(|r| r[0] == vrf && r[1] == "198.51.100.0/24" && r[3] == "true")
                .count()
        };
        assert_eq!(paths_in("RED"), 1, "{rows:?}");
        assert_eq!(
            paths_in("default"),
            if partial { 0 } else { paths },
            "{rows:?}"
        );
        let (code, why, spans) = route_lookup(&e, "Vlan10", "198.51.100.9");
        if partial {
            assert_eq!(code, ReasonCode::IncompleteTable, "{why}");
            assert!(
                spans.iter().any(|s| s.file.contains("n1/rib@")),
                "{spans:?}"
            );
            let layer = Layer::Source(SourcePatch::MergeSnippet {
                device: "n1".into(),
                section: "config".into(),
                text: "interface Vlan10\n description users\n".into(),
            });
            let scenario = rsim_ingest::estate::build_scenario(e.c.store(), &snap, &[layer])
                .unwrap()
                .builder
                .build()
                .unwrap();
            let header = Header::request(
                "192.0.2.50".parse().unwrap(),
                "198.51.100.9".parse().unwrap(),
                PROTO_TCP,
            )
            .with_src_port(40000)
            .with_dst_port(443);
            let answer = Executor::new(&scenario)
                .run(
                    &Query::path(&scenario, &header)
                        .with_ingress("n1", "Vlan10")
                        .without_reply(),
                )
                .unwrap();
            let first = answer.branches().next().unwrap();
            let step = first
                .steps
                .iter()
                .find(|s| s.function.as_str() == "n1/route")
                .unwrap();
            assert_eq!(
                step.reason.code,
                ReasonCode::IncompleteTable,
                "{:?}",
                step.reason
            );
            assert!(step.provenance.iter().any(|s| s.file.contains("n1/rib@")));
        } else {
            assert_eq!(code, ReasonCode::Routed, "{why}");
            assert!(why.contains("198.51.100.0/24"), "{why}");
        }
        let (code, why, _) = route_lookup(&e, "Ethernet1/2", "198.51.100.9");
        assert_eq!(code, ReasonCode::Routed, "{why}");
        assert!(
            why.contains("198.51.100.0/24") && why.contains("RED"),
            "{why}"
        );
        assert_eq!(
            route_lookup(&e, "Vlan10", "203.0.113.9").0,
            ReasonCode::NullRoute
        );
    }
}

/// Two 10 Gbit/s links, first crossed and then re-cabled one to one.
/// The new near observation must not inherit the far end's old mapping.
#[tokio::test(start_paused = true)]
async fn an_old_nxos_lldp_table_cannot_override_the_current_member_cables() {
    use rsim_core::{Header, PROTO_TCP, VerdictKind};
    use rsim_engine::{Executor, Query};
    use rsim_ingest::{estate, scenario::Layer};
    use serde_json::json;

    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(1)));
    let devices = vec![
        switch(),
        Device {
            id: "n2".into(),
            address: "192.0.2.11".into(),
            ..switch()
        },
    ];
    for n in [1, 2] {
        let d = format!("n{n}");
        let peer = 3 - n;
        let lan = 4 * (n - 1) + 1;
        let minimum = if n == 2 { "  lacp min-links 2\n" } else { "" };
        let config = format!(
            "hostname {d}\nfeature lacp\nfeature lldp\n\
             interface port-channel1\n  no switchport\n  ip address 198.51.100.{n}/30\n{minimum}  no shutdown\n\
             interface Ethernet1/1\n  no switchport\n  channel-group 1 mode active\n  no shutdown\n\
             interface Ethernet1/4\n  no switchport\n  channel-group 1 mode active\n  no shutdown\n\
             interface Ethernet1/2\n  no switchport\n  ip address 203.0.113.{lan}/30\n  no shutdown\n"
        );
        let interfaces = json!({"TABLE_interface":{"ROW_interface":[
            {"interface":"port-channel1","state":"up","admin_state":"up","eth_mode":"routed","eth_hw_addr":format!("0000.5e00.53{n}1"),"eth_bw":20000000,"eth_ip_addr":format!("198.51.100.{n}"),"eth_ip_mask":30,"eth_mtu":"1500"},
            {"interface":"Ethernet1/1","state":"up","admin_state":"up","eth_mode":"routed","eth_hw_addr":format!("0000.5e00.53{n}1"),"eth_bw":10000000,"eth_speed":"10 Gb/s","eth_mtu":"1500"},
            {"interface":"Ethernet1/4","state":"up","admin_state":"up","eth_mode":"routed","eth_hw_addr":format!("0000.5e00.53{n}4"),"eth_bw":"10000000","eth_speed":"10 Gb/s","eth_mtu":"1500"},
            {"interface":"Ethernet1/2","state":"up","admin_state":"up","eth_mode":"routed","eth_hw_addr":format!("0000.5e00.53{n}2"),"eth_bw":10000000,"eth_speed":"10 Gb/s","eth_ip_addr":format!("203.0.113.{lan}"),"eth_ip_mask":30,"eth_mtu":"1500"}
        ]}});
        let arp = json!({"TABLE_vrf":{"ROW_vrf":{"vrf-name-out":"default","TABLE_adj":{"ROW_adj":{
            "intf-out":"port-channel1","ip-addr-out":format!("198.51.100.{peer}"),"mac":format!("0000.5e00.53{peer}1")
        }}}}});
        let rib = json!({"TABLE_vrf":{"ROW_vrf":{"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":{
            "ipprefix":"198.51.100.0/30","ucast-nhops":1,"attached":"true","TABLE_path":{"ROW_path":{"ifname":"port-channel1","pref":"0","metric":"0","clientname":"direct","ubest":"true"}}
        }}}}}}});
        for s in sections(false) {
            let data = match s.name {
                "config" => config.clone(),
                "version" => fixture("version.json").replace("HOST", &d),
                "interfaces" => interfaces.to_string(),
                "bundle_members" => "Group Port-       Type     Protocol  Member Ports\n      Channel\n--------------------------------------------------------------------------------\n1     Po1(RU)     Eth      LACP      Eth1/1(P)    Eth1/4(P)\n".into(),
                "vrfs" => fixture("vrf.json"),
                "vlans" => fixture("vlan.json"),
                "cdp" => "Note: CDP not enabled\n".into(),
                "arp" => arp.to_string(),
                "rib" => rib.to_string(),
                "lldp" => continue,
                _ => {
                    t.reply(&d, &s.command, Err(TransportError::Command(format!("exit status 16: Syntax error while parsing '{}'", s.command))));
                    continue;
                }
            };
            t.reply(&d, &s.command, Ok(data.into_bytes()));
        }
    }
    let store = Store::open(dir.path(), keys::keys()).unwrap();
    let mut c = Collector::new(
        store,
        Box::new(devices),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(NxosSource::new(t.clone())));
    for cycle in 0..5 {
        for n in [1, 2] {
            let d = format!("n{n}");
            if n == 2 && matches!(cycle, 0 | 2) {
                t.reply(&d, &command("lldp"), Err(TransportError::Timeout));
                continue;
            }
            let rows = [1,4].into_iter().filter(|_| n != 2 || cycle != 3).map(|local| {
                let far = if cycle == 1 { 5 - local } else { local };
                json!({"l_port_id":format!("Eth1/{local}"),"sys_name":format!("n{}", 3-n),"port_id":format!("Ethernet1/{far}")})
            }).collect::<Vec<_>>();
            t.reply(
                &d,
                &command("lldp"),
                Ok(json!({"TABLE_nbor_detail":{"ROW_nbor_detail":rows}})
                    .to_string()
                    .into_bytes()),
            );
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        c.run_cycle().await.unwrap();
        let snap = c.store().latest().unwrap().unwrap();
        let status = &snap.devices["n2"].section("lldp").unwrap().status;
        match cycle {
            0 => assert!(matches!(status, SectionStatus::Missing { .. })),
            2 => assert!(matches!(status, SectionStatus::Old { .. })),
            _ => assert_eq!(status, &SectionStatus::Fresh),
        }
        let base = estate::build(c.store(), &snap).unwrap();
        let expected = if cycle == 1 {
            "Ethernet1/1"
        } else {
            "Ethernet1/4"
        };
        let near = ("n1".to_owned(), "Ethernet1/4".to_owned());
        let far = ("n2".to_owned(), expected.to_owned());
        if cycle == 3 {
            assert!(base.member_links.is_empty());
        } else {
            assert_eq!(
                base.member_links.get(&near),
                Some(&far),
                "cycle {cycle} {:?}",
                base.notes
            );
            assert_eq!(base.member_links.get(&far), Some(&near));
        }
        let check = |e: estate::Estate, joined: bool, disabled: Option<&str>| {
            for n in [1, 2] {
                assert_eq!(
                    e.links
                        .contains_key(&(format!("n{n}"), "port-channel1".into())),
                    joined,
                    "cycle {cycle} {:?}",
                    e.notes
                );
            }
            let twin = e.builder.build().unwrap();
            for n in [1, 2] {
                let header = Header::request(
                    format!("203.0.113.{}", 4 * (n - 1) + 2).parse().unwrap(),
                    format!("198.51.100.{}", 3 - n).parse().unwrap(),
                    PROTO_TCP,
                )
                .with_src_port(40000)
                .with_dst_port(443);
                let answer = Executor::new(&twin)
                    .run(
                        &Query::path(&twin, &header)
                            .with_ingress(format!("n{n}"), "Ethernet1/2")
                            .without_reply(),
                    )
                    .unwrap();
                let b = answer.branches().next().unwrap();
                assert_eq!(answer.branch_count(), 1, "cycle {cycle} n{n}");
                if joined {
                    assert_eq!(b.verdict.kind(), VerdictKind::Deliver);
                    assert!(
                        matches!(b.verdict,rsim_core::Verdict::Deliver(rsim_core::Destination::Device(id)) if id.as_str()==format!("n{}",3-n))
                    );
                } else {
                    // Without current cables only n2's own cut can prove that
                    // the bundle is below its two-member minimum.
                    let (kind, reason) = if cycle == 3 && !(n == 2 && disabled == Some("n2")) {
                        (VerdictKind::Unknown, rsim_core::ReasonCode::NoLink)
                    } else {
                        (VerdictKind::Drop, rsim_core::ReasonCode::NoRoute)
                    };
                    assert_eq!(
                        b.verdict.kind(),
                        kind,
                        "cycle {cycle} n{n} disabled {disabled:?}"
                    );
                    assert_eq!(
                        b.steps.last().unwrap().reason.code,
                        reason,
                        "cycle {cycle} n{n} disabled {disabled:?}"
                    );
                }
            }
        };
        check(base, cycle != 3, None);
        for (d, port) in [near, far] {
            let layer = Layer::link_down(&format!("{d}:{port}")).unwrap();
            check(
                estate::build_scenario(c.store(), &snap, &[layer]).unwrap(),
                false,
                Some(&d),
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn disabled_nxos_discovery_is_absent_and_a_malformed_reply_does_not_replace_an_empty_table() {
    let mut e = env();
    for (i, body) in [
        "Note: LLDP not enabled.\n",
        "% LLDP is not enabled\n",
        r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[]}}"#,
        r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":9}}"#,
        &fixture("lldp.json"),
    ]
    .into_iter()
    .enumerate()
    {
        set(&e.t, "lldp", body);
        tokio::time::advance(Duration::from_secs(60)).await;
        e.c.run_cycle().await.unwrap();
        let state = status(&e, "lldp");
        match i {
            0 | 1 => assert!(matches!(state, SectionStatus::Absent { .. }), "{state:?}"),
            3 => assert!(matches!(state, SectionStatus::Old { .. }), "{state:?}"),
            _ => assert_eq!(state, SectionStatus::Fresh),
        }
        assert_eq!(status(&e, "interfaces"), SectionStatus::Fresh);
        assert_eq!(rows(&e, &LINKS).len(), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn channel_database_recovers_members_only_after_a_successful_update() {
    let mut e = env();
    assert_eq!(command("bundle_detail"), "show port-channel database");
    set(
        &e.t,
        "bundle_members",
        "1 Po1(SU) Eth LACP Ethernet1/1(x) Ethernet1/2(P)\n",
    );
    for (update, active) in [
        ("successful", Some(true)),
        ("failed", None),
        ("successful", Some(true)),
    ] {
        let detail = format!(
            "port-channel1\n Last membership update is {update}\n Ports: Ethernet1/1 [active ] [up]\n        Ethernet1/2 [active ] [up] *\n"
        );
        set(&e.t, "bundle_detail", &detail);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        assert_eq!(status(&e, "bundle_detail"), SectionStatus::Fresh);
        let sections = ["bundle_members", "bundle_detail"]
            .map(|name| (name.into(), (blob(&e, name).into_bytes(), name.into())))
            .into_iter()
            .collect();
        let state = rsim_ingest::nxos::state::read(&sections, &Default::default());
        let members = state.bundles.unwrap().unwrap();
        assert_eq!(members["Ethernet1/1"].bundled, active);
        assert_eq!(members["Ethernet1/2"].bundled, Some(true));
    }
}

#[tokio::test(start_paused = true)]
async fn ordinary_capture_keeps_epbr_direction_and_family_on_the_bound_interface() {
    use rsim_ingest::{nxos, route_tables::RouteTables};
    let mut e = env();
    for (binding, v6) in [
        ("epbr ip policy WEB", false),
        ("epbr ip policy WEB reverse", false),
        ("epbr ipv6 policy WEB reverse", true),
        ("epbr ip policy WEB", false),
    ] {
        e.t.clear_log();
        let config = format!("hostname n1\nfeature epbr\ninterface Vlan10\n  {binding}\n");
        set(&e.t, "config", &config);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        assert!(
            e.t.log()
                .contains(&("n1".into(), "show running-config".into()))
        );
        assert_eq!(status(&e, "config"), SectionStatus::Fresh);
        let bytes = blob(&e, "config");
        assert_eq!(bytes.trim_end(), config.trim_end());
        let doc = nxos::read_text(bytes.as_bytes());
        let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
        let cfg = nxos::read(&doc, &table);
        let i = &cfg.interfaces[0];
        assert_eq!(i.name, "Vlan10");
        assert_eq!(i.epbr.len(), 1);
        assert!(i.unhandled.is_empty());
        let policy = &i.epbr[0];
        assert_eq!(policy.text, binding);
        assert_eq!(policy.ipv6, v6);
        assert_eq!((policy.lines.first, policy.lines.last), (4, 4));
        assert!(nxos::unread(&doc, &table, &cfg.read).is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn ordinary_capture_tracks_control_plane_attachments_across_changes() {
    use rsim_ingest::nxos::state::{CoppPolicy, read};
    let mut e = env();
    assert_eq!(command("copp_status"), "show copp status");
    for (name, policy) in [
        ("copp-system-p-policy-strict", CoppPolicy::Strict),
        ("custom", CoppPolicy::Other),
        ("", CoppPolicy::Unread),
        ("copp-system-p-policy-strict", CoppPolicy::Strict),
    ] {
        let text = format!(
            "Last Config Operation: None\nLast Config Operation Timestamp: None\nLast Config Operation Status: None\nPolicy-map attached to the control-plane: {name}\n"
        );
        set(&e.t, "copp_status", &text);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        assert_eq!(status(&e, "copp_status"), SectionStatus::Fresh);
        let sections = [(
            "copp_status".into(),
            (
                blob(&e, "copp_status").into_bytes(),
                "n1/copp_status".into(),
            ),
        )]
        .into_iter()
        .collect();
        let (observed, span) = read(&sections, &Default::default()).copp.unwrap();
        assert_eq!(observed, policy);
        assert_eq!((span.first_line, span.last_line), (4, 4));
        assert_eq!(status(&e, "interfaces"), SectionStatus::Fresh);
    }
}

#[tokio::test(start_paused = true)]
async fn an_empty_ipv6_response_has_to_match_the_requested_family() {
    use rsim_core::ReasonCode;
    let mut e = env();
    // The device fixture only enables IPv4 on this SVI. Exercise an
    // IPv6 lookup without contributing a global connected prefix.
    let config = fixture("config.txt");
    let svi = "interface Vlan10\n";
    assert_eq!(config.matches(svi).count(), 1);
    set(
        &e.t,
        "config",
        &config.replace(svi, &format!("{svi}  ipv6 address use-link-local-only\n")),
    );
    assert_eq!(command("rib_ipv6"), "show ipv6 route vrf all | json");
    let empty = r#"{"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":[{"addrf":"ipv6","TABLE_prefix":{"ROW_prefix":[]}}]}}]}}"#;
    let ask = |e: &Env| route_lookup(e, "Vlan10", "2001:db8:bb::2");
    e.c.run_cycle().await.unwrap();
    let (reason, detail, _) = ask(&e);
    assert_eq!(reason, ReasonCode::NotCollected, "{detail}");
    let baseline = rows(&e, &ROUTES);
    assert!(!baseline.is_empty());
    for (response, expected) in [
        (empty.to_string(), ReasonCode::NoRoute),
        (empty.replace("ipv6", "ipv4"), ReasonCode::IncompleteTable),
        (
            fixture("route.json").replace("ipv4", "ipv6"),
            ReasonCode::IncompleteTable,
        ),
        (empty.to_string(), ReasonCode::NoRoute),
    ] {
        set(&e.t, "rib_ipv6", &response);
        tokio::time::advance(Duration::from_secs(60)).await;
        let report = e.c.run_cycle().await.unwrap();
        assert!(report.snapshot.is_some(), "{report:?}");
        assert_eq!(
            report
                .extract_errors
                .iter()
                .any(|(_, name, _)| name == "rib_ipv6"),
            expected == ReasonCode::IncompleteTable
        );
        let (reason, detail, spans) = ask(&e);
        assert_eq!(reason, expected, "{detail}");
        if expected == ReasonCode::IncompleteTable {
            assert!(spans.iter().any(|s| s.file.contains("/rib_ipv6@")));
        }
        assert_eq!(rows(&e, &ROUTES), baseline);
    }
}
