//! Collection cycles of an IOS XE router on the fake transport, with the
//! synthetic answers in `tests/fixtures/iosxe/`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsim_collect::fake::FakeTransport;
use rsim_collect::iosxe::{
    ARP_VRFS, IPV6_NEIGHBORS, IPV6_NEIGHBORS_VRFS, IosxeSource, RIB_IPV6, RIB_IPV6_GLOBAL,
    RIB_IPV6_VRFS, arp_vrf_command, ipv6_neighbors_vrf_command, sections,
};
use rsim_collect::*;
use rsim_store::{SectionStatus, Snapshot, Store};

use crate::keys;

const T0: u64 = 1_700_000_000_000;

fn fixture(name: &str) -> String {
    let p = format!("{}/tests/fixtures/iosxe/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn router() -> Device {
    Device {
        id: "e1".into(),
        vendor: Vendor::Iosxe,
        address: "192.0.2.10".into(),
        credential: "lab".into(),
        site: None,
        capture_bgp: Default::default(),
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    }
}

/// The fake transport with a log of the commands in the order they are
/// sent, one at a time.
struct Logged {
    fake: Arc<FakeTransport>,
    log: Mutex<Vec<String>>,
    banner: bool,
}

impl Ssh for Logged {
    fn run<'a>(
        &'a self,
        device: &'a Device,
        command: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        self.log.lock().unwrap().push(command.to_string());
        self.fake.run(device, command)
    }

    fn banner_each_command(&self, _device: &Device) -> bool {
        self.banner
    }

    fn serial(&self, _device: &Device) -> bool {
        true
    }
}

/// The fixture of each section that has one. The other commands are
/// refused as on a router with no such feature.
fn file(section: &str) -> Option<&'static str> {
    Some(match section {
        "config" => "config.txt",
        "version" => "version.txt",
        "interfaces" => "interfaces.txt",
        "vrfs" => "vrfs.txt",
        "rib" => "rib.txt",
        "rib_global" => "rib_global.txt",
        "arp" => "arp.txt",
        "acls" => "acls.txt",
        "mac_table" => "mac_table.txt",
        "spanning_tree" => "spanning_tree.txt",
        "vlans" => "vlans.txt",
        "hsrp_detail" => "hsrp_detail.txt",
        "vrrp_detail" => "vrrp_detail.txt",
        _ => return None,
    })
}

/// The VRFs of `vrfs.txt` with the fixtures of their ARP tables.
const VRF_ARP: [(&str, &str); 2] = [("BLUE", "arp_blue.txt"), ("RED", "arp_red.txt")];

fn command(section: &str) -> String {
    sections()
        .into_iter()
        .find(|s| s.name == section)
        .unwrap()
        .command
}

fn set(t: &FakeTransport, section: &str, text: &str) {
    t.reply("e1", &command(section), Ok(text.as_bytes().to_vec()));
}

fn set_vrf(t: &FakeTransport, vrf: &str, text: &str) {
    t.reply("e1", &arp_vrf_command(vrf), Ok(text.as_bytes().to_vec()));
}

fn refuse(t: &FakeTransport, command: &str) {
    t.reply(
        "e1",
        command,
        Err(TransportError::Command(
            "% Invalid input detected at '^' marker.".into(),
        )),
    );
}

fn load(t: &FakeTransport) {
    for s in sections() {
        if matches!(s.name, ARP_VRFS | IPV6_NEIGHBORS_VRFS | RIB_IPV6_VRFS) {
            continue;
        }
        match file(s.name) {
            Some(f) => set(t, s.name, &fixture(f).replace("HOST", "e1")),
            None => refuse(t, &s.command),
        }
    }
    for (vrf, f) in VRF_ARP {
        set_vrf(t, vrf, &fixture(f));
        refuse(t, &ipv6_neighbors_vrf_command(vrf));
    }
}

struct Env {
    _dir: tempfile::TempDir,
    t: Arc<FakeTransport>,
    ssh: Arc<Logged>,
    c: Collector,
}

fn env_with(banner: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(FakeTransport::new(Duration::from_millis(1)));
    load(&t);
    let ssh = Arc::new(Logged {
        fake: t.clone(),
        log: Mutex::new(Vec::new()),
        banner,
    });
    let store = Store::open(dir.path(), keys::keys()).unwrap();
    let c = Collector::new(
        store,
        Box::new(vec![router()]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(IosxeSource::new(ssh.clone())));
    Env {
        _dir: dir,
        t,
        ssh,
        c,
    }
}

fn env() -> Env {
    env_with(false)
}

fn latest(e: &Env) -> Snapshot {
    e.c.store().latest().unwrap().unwrap()
}

fn status(e: &Env, section: &str) -> SectionStatus {
    latest(e).devices["e1"]
        .sections
        .iter()
        .find(|s| s.name == section)
        .unwrap()
        .status
        .clone()
}

fn blob(e: &Env, section: &str) -> String {
    let s = latest(e);
    let entry = s.devices["e1"]
        .sections
        .iter()
        .find(|x| x.name == section)
        .unwrap()
        .clone();
    String::from_utf8(e.c.store().read_blob(entry.blob.as_ref().unwrap()).unwrap()).unwrap()
}

/// The text of the section `arp_vrfs` with the fixtures of the VRFs.
fn arp_vrfs_text() -> String {
    VRF_ARP
        .iter()
        .map(|(vrf, f)| format!("VRF: {vrf}\n{}", fixture(f)))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn ordinary_capture_pairs_the_local_mst_map_with_each_observed_port_state() {
    use rsim_ingest::{iosxe, route_tables::RouteTables};
    let mut e = env();
    for (instance, forwarding) in [(1, true), (2, false), (1, true)] {
        let config = format!(
            "hostname e1\nspanning-tree mode mst\nspanning-tree mst configuration\n name LAB\n revision 2\n instance {instance} vlan 10\n!\nvlan 10\ninterface GigabitEthernet1/0/5\n switchport mode trunk\n"
        );
        let mut tree = String::new();
        for (id, role) in [(1, "Desg FWD"), (2, "Altn BLK")] {
            tree.push_str(&format!("\nMST{id}\n  Spanning tree enabled protocol mstp\nInterface Role Sts Cost Prio.Nbr Type\n----------------\nGi1/0/5 {role} 4 128.5 P2p\n"));
        }
        e.t.clear_log();
        set(&e.t, "config", &config);
        set(&e.t, "spanning_tree", &tree);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        for command in ["show running-config", "show spanning-tree"] {
            assert!(e.t.log().contains(&("e1".into(), command.into())));
        }
        let stored = blob(&e, "config");
        assert_eq!(stored.trim(), config.trim());
        let doc = iosxe::read_text(stored.as_bytes());
        let table = iosxe::table(&RouteTables::uniform(true, iosxe::dynamic_vrfs(&doc)));
        let cfg = iosxe::read(&doc, &table);
        let observed = blob(&e, "spanning_tree");
        assert_eq!(observed.trim(), tree.trim());
        let sections = [(
            "spanning_tree".into(),
            (observed.into_bytes(), "e1/spanning_tree".into()),
        )]
        .into_iter()
        .collect();
        let key = ("GigabitEthernet1/0/5".to_owned(), 10);
        let state = iosxe::lower::state_of(&cfg, &sections)
            .stp
            .unwrap()
            .unwrap();
        use iosxe::state::StpState;
        let wanted = if forwarding {
            StpState::Forwarding
        } else {
            StpState::NotForwarding
        };
        assert_eq!(state[&key].0, wanted);
    }
}

#[test]
fn the_first_cycle_keeps_each_text_answer() {
    crate::cases::check!(
        the_first_cycle_keeps_each_text_answer_case,
        the_arp_table_of_each_vrf_follows_its_line_in_name_order
    );
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn the_first_cycle_keeps_each_text_answer_case() {
    let mut e = env();
    let r = e.c.run_cycle().await.unwrap();
    assert!(r.snapshot.is_some() && r.failed.is_empty(), "{r:?}");
    for s in [
        "config",
        "version",
        "interfaces",
        "vrfs",
        "rib",
        "rib_global",
        "arp",
        "acls",
        "mac_table",
        "spanning_tree",
        "vlans",
        "hsrp_detail",
        "vrrp_detail",
        ARP_VRFS,
    ] {
        assert_eq!(status(&e, s), SectionStatus::Fresh, "{s}");
    }
    for s in ["lldp", "cdp", "inventory", "hsrp", "vrrp"] {
        assert!(matches!(status(&e, s), SectionStatus::Absent { .. }), "{s}");
    }
    for (s, f) in [
        ("mac_table", "mac_table.txt"),
        ("spanning_tree", "spanning_tree.txt"),
        ("vlans", "vlans.txt"),
        ("hsrp_detail", "hsrp_detail.txt"),
        ("vrrp_detail", "vrrp_detail.txt"),
    ] {
        assert_eq!(blob(&e, s), fixture(f), "{s}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_ipv6_sections_keep_their_answers_and_an_age_makes_no_snapshot() {
    let mut e = env();
    e.c.run_cycle().await.unwrap();
    for s in [RIB_IPV6, RIB_IPV6_GLOBAL, IPV6_NEIGHBORS] {
        assert!(matches!(status(&e, s), SectionStatus::Absent { .. }), "{s}");
    }
    assert_eq!(
        blob(&e, IPV6_NEIGHBORS_VRFS),
        "VRF: BLUE failed\nVRF: RED failed\n"
    );
    let nd = fixture("ipv6_neighbors.txt");
    let blue = fixture("ipv6_neighbors_blue.txt");
    set(&e.t, RIB_IPV6, &fixture("rib_ipv6.txt"));
    set(&e.t, RIB_IPV6_GLOBAL, &fixture("rib_ipv6_global.txt"));
    set(&e.t, IPV6_NEIGHBORS, &nd);
    let reply = |c: &str, text: &str| e.t.reply("e1", c, Ok(text.as_bytes().to_vec()));
    reply(&ipv6_neighbors_vrf_command("BLUE"), &blue);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
    for (s, f) in [
        (RIB_IPV6, "rib_ipv6.txt"),
        (RIB_IPV6_GLOBAL, "rib_ipv6_global.txt"),
        (IPV6_NEIGHBORS, "ipv6_neighbors.txt"),
    ] {
        assert_eq!(status(&e, s), SectionStatus::Fresh, "{s}");
        assert_eq!(blob(&e, s), fixture(f), "{s}");
    }
    assert_eq!(
        blob(&e, IPV6_NEIGHBORS_VRFS),
        format!("VRF: BLUE\n{blue}VRF: RED failed\n")
    );
    set(&e.t, IPV6_NEIGHBORS, &nd.replace("  7 0000", " 19 0000"));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_none());
    set(&e.t, IPV6_NEIGHBORS, &nd.replace("STALE", "REACH"));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn the_arp_table_of_each_vrf_follows_its_line_in_name_order() {
    let mut e = env();
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    assert_eq!(blob(&e, ARP_VRFS), arp_vrfs_text());
    let log = e.ssh.log.lock().unwrap().clone();
    let at = |c: &str| log.iter().position(|x| x == c).unwrap();
    assert!(
        at("show vrf detail") < at("show ip arp vrf BLUE"),
        "{log:#?}"
    );
    assert_eq!(
        log[log.len() - 4..],
        [
            "show ip arp vrf BLUE",
            "show ip arp vrf RED",
            "show ipv6 neighbors vrf BLUE",
            "show ipv6 neighbors vrf RED"
        ],
        "{log:#?}"
    );
    assert!(!log.iter().any(|c| c.contains('<')), "{log:#?}");
}

#[test]
fn a_failed_vrf_command_gives_its_failed_line_and_the_others_stay() {
    crate::cases::check!(
        a_failed_vrf_command_gives_its_failed_line_and_the_others_stay_case,
        a_rejection_in_the_answer_of_a_vrf_fails_that_vrf
    );
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn a_failed_vrf_command_gives_its_failed_line_and_the_others_stay_case() {
    let mut e = env();
    refuse(&e.t, &arp_vrf_command("BLUE"));
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    assert_eq!(
        blob(&e, ARP_VRFS),
        format!("VRF: BLUE failed\nVRF: RED\n{}", fixture("arp_red.txt"))
    );
    assert_eq!(status(&e, ARP_VRFS), SectionStatus::Fresh);
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn a_rejection_in_the_answer_of_a_vrf_fails_that_vrf() {
    let mut e = env();
    set_vrf(&e.t, "RED", "% Invalid input detected at '^' marker.\n");
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    assert_eq!(
        blob(&e, ARP_VRFS),
        format!("VRF: BLUE\n{}VRF: RED failed\n", fixture("arp_blue.txt"))
    );
}

#[test]
fn with_no_vrfs_section_the_arp_of_the_vrfs_is_absent() {
    crate::cases::check!(
        with_no_vrfs_section_the_arp_of_the_vrfs_is_absent_case,
        a_failed_vrfs_section_makes_the_arp_of_the_vrfs_absent
    );
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn with_no_vrfs_section_the_arp_of_the_vrfs_is_absent_case() {
    let mut e = env();
    refuse(&e.t, "show vrf detail");
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    assert!(matches!(status(&e, "vrfs"), SectionStatus::Absent { .. }));
    assert!(matches!(status(&e, ARP_VRFS), SectionStatus::Absent { .. }));
    let log = e.ssh.log.lock().unwrap().clone();
    assert!(
        !log.iter().any(|c| c.starts_with("show ip arp vrf")),
        "{log:#?}"
    );
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn a_failed_vrfs_section_makes_the_arp_of_the_vrfs_absent() {
    let mut e = env();
    e.t.reply(
        "e1",
        "show vrf detail",
        Err(TransportError::Command("exit status 1".into())),
    );
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    assert!(matches!(status(&e, "vrfs"), SectionStatus::Missing { .. }));
    assert!(matches!(status(&e, ARP_VRFS), SectionStatus::Absent { .. }));
}

#[tokio::test(start_paused = true)]
async fn the_banner_of_each_answer_goes_also_from_the_answers_of_the_vrfs() {
    let mut e = env_with(true);
    for s in sections() {
        if let Some(f) = file(s.name) {
            set(&e.t, s.name, &format!("MOTD lab\n{}", fixture(f)));
        }
    }
    for (vrf, f) in VRF_ARP {
        set_vrf(&e.t, vrf, &format!("MOTD lab\n{}", fixture(f)));
    }
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    assert_eq!(blob(&e, ARP_VRFS), arp_vrfs_text());
    assert_eq!(blob(&e, "vlans"), fixture("vlans.txt"));
}

#[tokio::test(start_paused = true)]
async fn the_ages_and_counters_make_no_snapshot_and_a_config_change_makes_one() {
    let mut e = env();
    let first = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let swap = |f: &str, a: &str, b: &str| fixture(f).replace("HOST", "e1").replace(a, b);
    let later = |f: &str| {
        let mut t = swap(f, "09:58:12 UTC", "10:00:59 UTC");
        for (a, b) in [
            ("1234 bytes", "1240 bytes"),
            ("3 minutes", "4 minutes"),
            (
                "Internet  198.51.100.254         12",
                "Internet  198.51.100.254         13",
            ),
            ("(5 matches)", "(9 matches)"),
            ("(1234 matches)", "(1300 matches)"),
            ("3w2d", "3w3d"),
            ("2 days, 4 hours, 1 minute", "2 days, 4 hours, 2 minutes"),
            ("123456 packets input", "123999 packets input"),
            ("3 packets/sec", "7 packets/sec"),
            ("Received 12 broadcast", "Received 19 broadcast"),
            ("Output 2 broadcast", "Output 5 broadcast"),
            ("Last input 00:00:00", "Last input 00:00:01"),
            (
                "reliability 255/255, txload 1/255, rxload 1/255",
                "reliability 254/255, txload 3/255, rxload 2/255",
            ),
        ] {
            t = t.replace(a, b);
        }
        t
    };
    for (s, f) in [
        ("config", "config.txt"),
        ("version", "version.txt"),
        ("rib", "rib.txt"),
        ("rib_global", "rib_global.txt"),
        ("interfaces", "interfaces.txt"),
        ("arp", "arp.txt"),
        ("acls", "acls.txt"),
    ] {
        set(&e.t, s, &later(f));
    }
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, None, "{r:?}");
    assert_eq!(latest(&e).manifest.cycle, first);

    set(
        &e.t,
        "config",
        &swap("config.txt", "description to-core", "description to-core-2"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
    set(
        &e.t,
        "rib",
        &swap("rib.txt", "via 203.0.113.9", "via 203.0.113.8"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
}

#[tokio::test(start_paused = true)]
async fn the_uptime_of_a_stack_member_makes_no_snapshot() {
    let mut e = env();
    let stack = |uptime: &str| {
        format!(
            "{}\nSwitch 02\n---------\nSwitch uptime                      : {uptime}\nBase Ethernet MAC Address          : 00:00:5e:00:53:02\n",
            fixture("version.txt").replace("HOST", "e1")
        )
    };
    set(
        &e.t,
        "version",
        &stack("1 week, 2 days, 3 hours, 4 minutes"),
    );
    let first = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    set(
        &e.t,
        "version",
        &stack("1 week, 2 days, 3 hours, 5 minutes"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, None, "{r:?}");
    assert_eq!(latest(&e).manifest.cycle, first);
}

#[tokio::test(start_paused = true)]
async fn the_timers_of_the_new_sections_make_no_snapshot() {
    let mut e = env();
    let first = e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let swap = |f: &str, pairs: &[(&str, &str)]| {
        let mut t = fixture(f);
        for (a, b) in pairs {
            assert!(t.contains(a), "{f}: {a}");
            t = t.replace(a, b);
        }
        t
    };
    set(
        &e.t,
        "hsrp_detail",
        &swap(
            "hsrp_detail.txt",
            &[
                (
                    "2 state changes, last state change 1w2d",
                    "3 state changes, last state change 1w3d",
                ),
                (
                    "Next hello sent in 1.264 secs",
                    "Next hello sent in 0.512 secs",
                ),
                ("(expires in 9.808 sec)", "(expires in 7.120 sec)"),
            ],
        ),
    );
    set(
        &e.t,
        "vrrp_detail",
        &swap(
            "vrrp_detail.txt",
            &[(
                "Master Down interval is 3.570 sec",
                "Master Down interval is 3.609 sec",
            )],
        ),
    );
    set(
        &e.t,
        "spanning_tree",
        &format!(
            "{}  Number of topology changes 4 last change occurred 00:02:01 ago\n          from Port-channel1\n",
            fixture("spanning_tree.txt")
        ),
    );
    set_vrf(
        &e.t,
        "RED",
        &swap(
            "arp_red.txt",
            &[(
                "Internet  203.0.113.2            21",
                "Internet  203.0.113.2            22",
            )],
        ),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.snapshot, None, "{r:?}");
    assert_eq!(latest(&e).manifest.cycle, first);
}

#[tokio::test(start_paused = true)]
async fn a_change_of_each_new_section_makes_a_snapshot() {
    let mut e = env();
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let changes: [(&str, &str, &str, &str); 5] = [
        ("mac_table", "mac_table.txt", "Gi1/0/2", "Gi1/0/4"),
        ("spanning_tree", "spanning_tree.txt", "Root FWD", "Altn BLK"),
        ("vlans", "vlans.txt", "VOICE", "PHONES"),
        (
            "hsrp_detail",
            "hsrp_detail.txt",
            "Active router is local",
            "Active router is 192.0.2.3, priority 120 (expires in 9.808 sec)",
        ),
        (
            "vrrp_detail",
            "vrrp_detail.txt",
            "Master Router is 198.51.100.2 (local)",
            "Master Router is 198.51.100.3",
        ),
    ];
    for (s, f, a, b) in changes {
        set(&e.t, s, &fixture(f).replacen(a, b, 1));
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some(), "{s}");
    }
    set_vrf(
        &e.t,
        "BLUE",
        &fixture("arp_blue.txt").replace("0000.5e00.5311", "0000.5e00.5312"),
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
    refuse(&e.t, &arp_vrf_command("BLUE"));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
}

#[tokio::test(start_paused = true)]
async fn an_unreachable_router_fails_and_its_arp_of_the_vrfs_keeps_its_blob() {
    let mut e = env();
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let before = blob(&e, ARP_VRFS);
    e.t.clear("e1");
    tokio::time::advance(Duration::from_secs(60)).await;
    let r = e.c.run_cycle().await.unwrap();
    assert_eq!(r.failed, ["e1"], "{r:?}");
    assert!(r.changed.is_empty(), "{r:?}");
    assert!(
        matches!(status(&e, ARP_VRFS), SectionStatus::Old { .. }),
        "{:?}",
        status(&e, ARP_VRFS)
    );
    assert_eq!(blob(&e, ARP_VRFS), before);
}

#[tokio::test(start_paused = true)]
async fn a_lost_connection_after_the_vrfs_keeps_the_blob_of_the_arp_of_the_vrfs() {
    let mut e = env();
    e.c.run_cycle().await.unwrap().snapshot.unwrap();
    let before = blob(&e, ARP_VRFS);
    for (vrf, _) in VRF_ARP {
        e.t.reply(
            "e1",
            &arp_vrf_command(vrf),
            Err(TransportError::Connect("closed".into())),
        );
    }
    tokio::time::advance(Duration::from_secs(60)).await;
    e.c.run_cycle().await.unwrap();
    assert!(
        matches!(status(&e, ARP_VRFS), SectionStatus::Old { .. }),
        "{:?}",
        status(&e, ARP_VRFS)
    );
    assert_eq!(blob(&e, ARP_VRFS), before);
}

const COMPLETE: &str = "\
IPv6 Routing Table - default - 2 entries
C   2001:DB8:2::/64 [0/0]
     via GigabitEthernet0/0/3, directly connected
S   2001:DB8:ABC::/48 [1/0]
     via 2001:DB8:2::2
";
const CUT: &str = "IPv6 Routing Table - default - 1";
const ZERO: &str = "IPv6 Routing Table - default - 0 entries";

fn ipv6_pair(transport: &FakeTransport) {
    transport.reply_else(TransportError::Command(
        "% Invalid input detected at '^' marker.".into(),
    ));
    for (device, port, mac, ip, other, peer, peer_mac, extra) in [
        (
            "e1",
            3,
            "0000.5e00.5303",
            1,
            "far",
            4,
            "0000.5e00.5399",
            "interface GigabitEthernet0/0/2\n ip address 192.0.2.1 255.255.255.0\n ipv6 address 2001:db8:1::1/64\n no shutdown\n!\n",
        ),
        (
            "far",
            4,
            "0000.5e00.5399",
            2,
            "e1",
            3,
            "0000.5e00.5303",
            "interface Loopback0\n ipv6 address 2001:db8:abc::7/128\n no shutdown\n!\n",
        ),
    ] {
        let reply = |name, text: &str| {
            transport.reply(device, &command(name), Ok(text.as_bytes().to_vec()))
        };
        reply(
            "config",
            &format!(
                "hostname {device}\nip routing\nipv6 unicast-routing\ninterface GigabitEthernet0/0/{port}\n ipv6 address 2001:db8:2::{ip}/64\n no shutdown\n!\n{extra}"
            ),
        );
        let interface = |name: &str, address: &str| {
            format!(
                "{name} is up, line protocol is up (connected)\n  Hardware is Gigabit Ethernet, address is {address} (bia {address})\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation ARPA, loopback not set\n"
            )
        };
        let mut interfaces = interface(&format!("GigabitEthernet0/0/{port}"), mac);
        if device == "e1" {
            interfaces.push_str(&interface("GigabitEthernet0/0/2", "0000.5e00.5302"));
        } else {
            interfaces.push_str("Loopback0 is up, line protocol is up\n  Hardware is Loopback\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Encapsulation LOOPBACK, loopback not set\n");
        }
        reply("interfaces", &interfaces);
        reply("version", &fixture("version.txt").replace("HOST", device));
        reply("rib", "Gateway of last resort is not set\n");
        reply(
            "rib_global",
            if device == "e1" {
                "Gateway of last resort is not set\n\nC        192.0.2.0/24 is directly connected, GigabitEthernet0/0/2\nL        192.0.2.1/32 is directly connected, GigabitEthernet0/0/2\n"
            } else {
                "Gateway of last resort is not set\n"
            },
        );
        reply(
            "lldp",
            &format!(
                "------------------------------------------------\nLocal Intf: Gi0/0/{port}\nChassis id: {peer_mac}\nPort id: Gi0/0/{peer}\nSystem Name: {other}\n\nSystem Description:\nExample IOS XE Software, Version 17.09.04\n\nTime remaining: 100 seconds\nSystem Capabilities: R\nEnabled Capabilities: R\n\nTotal entries displayed: 1\n"
            ),
        );
        reply(
            IPV6_NEIGHBORS,
            &format!(
                "IPv6 Address                              Age Link-layer Addr State Interface\n2001:DB8:2::{}                               0 {peer_mac}  REACH Gi0/0/{port}\n",
                3 - ip
            ),
        );
    }
    let far = "\
IPv6 Routing Table - default - 3 entries
C   2001:DB8:2::/64 [0/0]
     via GigabitEthernet0/0/4, directly connected
L   2001:DB8:ABC::7/128 [0/0]
     via Loopback0, receive
S   2001:DB8:1::/64 [1/0]
     via 2001:DB8:2::1
";
    transport.reply("far", "show ipv6 route", Ok(far.as_bytes().to_vec()));
}

fn ipv6_query(twin: &rsim_engine::Twin, source: &str, destination: &str) -> rsim_engine::Answer {
    let packet = rsim_core::Header::request(
        source.parse().unwrap(),
        destination.parse().unwrap(),
        rsim_core::PROTO_TCP,
    )
    .with_src_port(40000)
    .with_dst_port(443)
    .with_tcp_flags(2);
    rsim_engine::Executor::new(twin)
        .run(&rsim_engine::Query::path(twin, &packet).with_ingress("e1", "GigabitEthernet0/0/2"))
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn the_complete_ipv6_observation_supplies_the_route_and_reports_the_other_read() {
    use rsim_core::VerdictKind::{Deliver, Drop, Unknown};
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let store = Store::open(
        data.join("store"),
        rsim_test_support::fixture_store::keys(&data),
    )
    .unwrap();
    let transport = Arc::new(FakeTransport::default());
    ipv6_pair(&transport);
    let far = Device {
        id: "far".into(),
        address: "192.0.2.11".into(),
        ..router()
    };
    let mut collector = Collector::new(
        store,
        Box::new(vec![router(), far]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(IosxeSource::new(transport.clone())));
    let load = |cycle| rsim_cli::model::load_store_at(data.to_str().unwrap(), cycle, &[]).unwrap();
    let mut damaged_cycle = None;
    // Two completions of the same cut. Only one advertises the /48.
    let mut positive = COMPLETE.replace("2 entries", "10 entries");
    positive.push_str(
        "\
C   2001:DB8:1::/64 [0/0]
     via GigabitEthernet0/0/2, directly connected
L   2001:DB8:1::1/128 [0/0]
     via GigabitEthernet0/0/2, receive
L   2001:DB8:2::1/128 [0/0]
     via GigabitEthernet0/0/3, receive
L   FF00::/8 [0/0]
     via Null0, receive
",
    );
    for subnet in 4..8 {
        positive.push_str(&format!(
            "S   2001:DB8:{subnet}::/48 [1/0]\n     via Null0, directly connected\n"
        ));
    }
    let negative = positive.replace("ABC", "BAD");
    assert!(negative.starts_with(CUT) && positive.starts_with(CUT));
    for (all, global, expected, section) in [
        (COMPLETE, Some(COMPLETE), Deliver, RIB_IPV6_GLOBAL),
        (COMPLETE, Some(CUT), Deliver, RIB_IPV6),
        (CUT, Some(CUT), Unknown, RIB_IPV6_GLOBAL),
        (
            positive.as_str(),
            Some(positive.as_str()),
            Deliver,
            RIB_IPV6_GLOBAL,
        ),
        (
            negative.as_str(),
            Some(negative.as_str()),
            Drop,
            RIB_IPV6_GLOBAL,
        ),
        (CUT, Some(COMPLETE), Deliver, RIB_IPV6_GLOBAL),
        (CUT, None, Unknown, RIB_IPV6),
        (COMPLETE, Some(ZERO), Drop, RIB_IPV6_GLOBAL),
        (COMPLETE, Some(COMPLETE), Deliver, RIB_IPV6_GLOBAL),
    ] {
        transport.clear_log();
        set(&transport, RIB_IPV6, all);
        transport.reply(
            "e1",
            "show ipv6 route",
            global
                .map(|s| s.as_bytes().to_vec())
                .ok_or(TransportError::Timeout),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        let id = collector.run_cycle().await.unwrap().snapshot.unwrap();
        if expected == Unknown && global.is_some() {
            damaged_cycle = Some(id);
        }
        for cmd in [
            "show ipv6 route vrf *",
            "show ipv6 route",
            "show ipv6 neighbors",
        ] {
            assert!(transport.log().contains(&("e1".into(), cmd.into())));
        }
        let model = load(None);
        let answer = ipv6_query(&model, "2001:db8:1::2", "2001:db8:abc::7");
        let branches = answer.branches().collect::<Vec<_>>();
        let [b] = branches.as_slice() else {
            panic!("{branches:?}")
        };
        assert_eq!(
            b.verdict.kind(),
            expected,
            "{} {all:?} {global:?} {b:?}",
            model.identity.id
        );
        let devices = rsim_cli::commands::devices("lab", &model);
        let health = devices
            .devices
            .iter()
            .find(|d| d.device == "e1")
            .unwrap()
            .collection
            .as_ref()
            .unwrap();
        for (name, raw) in [(RIB_IPV6, Some(all)), (RIB_IPV6_GLOBAL, global)] {
            assert_eq!(
                health
                    .failed_sections
                    .iter()
                    .any(|s| s.section == name && s.state == "unread"),
                raw == Some(CUT),
                "{health:?}"
            );
        }
        assert_eq!(
            health
                .failed_sections
                .iter()
                .any(|s| s.section == RIB_IPV6_GLOBAL && s.state == "stale"),
            global.is_none(),
            "{health:?}"
        );
        if expected == Deliver {
            assert!(
                b.steps
                    .last()
                    .unwrap()
                    .function
                    .as_str()
                    .starts_with("far/"),
                "{b:?}"
            );
            let route = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "e1/route")
                .unwrap();
            assert!(route.reason.detail.contains("2001:db8:2::2"), "{route:?}");
            for line in [2, 4] {
                assert!(
                    route
                        .provenance
                        .iter()
                        .any(|span| span.file.starts_with(&format!("e1/{section}@"))
                            && span.first_line == line),
                    "{route:?}"
                );
            }
            let local = ipv6_query(&model, "2001:db8:1::1", "2001:db8:abc::7");
            let reply = local.reply_of(0).expect("return to the sending router");
            assert_eq!(
                reply
                    .branches()
                    .map(|b| b.verdict.kind())
                    .collect::<Vec<_>>(),
                [Deliver],
                "{reply:?}"
            );
        } else {
            assert!(answer.replies.is_empty());
            if expected == Unknown {
                assert!(
                    b.steps
                        .iter()
                        .flat_map(|s| s.provenance.iter())
                        .any(|p| p.first_line == 1 && p.file.starts_with("e1/rib_ipv6"))
                );
            } else {
                assert!(
                    matches!(b.verdict,rsim_core::Verdict::Drop(why) if why.code == rsim_core::ReasonCode::NoRoute)
                );
            }
        }
        let control = ipv6_query(&model, "192.0.2.2", "192.0.2.1");
        assert_eq!(
            control
                .branches()
                .map(|b| b.verdict.kind())
                .collect::<Vec<_>>(),
            [Deliver]
        );
    }
    let old = load(Some(damaged_cycle.unwrap()));
    assert_eq!(
        ipv6_query(&old, "2001:db8:1::2", "2001:db8:abc::7")
            .branches()
            .next()
            .unwrap()
            .verdict
            .kind(),
        Unknown
    );
}

#[tokio::test(start_paused = true)]
async fn empty_acl_replies_require_a_complete_unbound_interface_inventory() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let store = Store::open(
        data.join("store"),
        rsim_test_support::fixture_store::keys(&data),
    )
    .unwrap();
    let t = Arc::new(FakeTransport::default());
    load(&t);
    let mut collector = Collector::new(
        store,
        Box::new(vec![router()]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(IosxeSource::new(t.clone())));
    let one = fixture("interfaces.txt");
    let two = one
        .replace("GigabitEthernet1", "GigabitEthernet2")
        .replace("0000.5e00.5302", "0000.5e00.5303")
        .replace("198.51.100.2", "203.0.113.2");
    let both = format!("{one}{two}");
    let first = "Gi1 is up, line protocol is up\n  Inbound access list is not set\n  Outgoing access list is not set\n";
    let complete = format!("{first}{}", first.replace("Gi1", "Gi2"));
    let short = complete
        .strip_suffix("  Outgoing access list is not set\n")
        .unwrap();
    let applied = complete.replacen("not set", "EDGE-IN", 1);
    let conflict = format!("{complete}  Inbound access list is EDGE-IN\n");
    let disabled =
        format!("{first}Gi2 is up, line protocol is up\n  Internet protocol processing disabled\n");
    let lists = fixture("acls.txt");
    let check = |cycle, expected: Option<&str>| {
        let model =
            rsim_cli::model::load_store_at(data.to_str().unwrap(), Some(cycle), &[]).unwrap();
        let devices = rsim_cli::commands::devices("lab", &model);
        let health = devices
            .devices
            .iter()
            .find(|d| d.device == "e1")
            .unwrap()
            .collection
            .as_ref()
            .unwrap();
        let failure = health.failed_sections.iter().find(|s| s.section == "acls");
        assert_eq!(
            failure.map(|s| s.state.as_str()),
            expected,
            "{cycle} {health:?}"
        );
        health.acl_validation.clone()
    };
    let mut damaged = None;
    for (inventory, bindings, reply, expected) in [
        (&both, complete.as_str(), Some(""), None),
        (&both, short, Some(""), Some("unread")),
        (&both, first, Some(""), Some("unread")),
        // Matching cuts in both reports still omit a configured interface.
        (&one, first, Some(""), Some("unread")),
        (&both, &applied, Some(""), Some("unread")),
        // An active list absent from this configuration contradicts
        // the binding even with a readable operational list.
        (&both, &applied, Some(lists.as_str()), Some("conflict")),
        (&both, &conflict, Some(""), Some("unread")),
        (&both, &disabled, Some(""), None),
        (
            &both,
            &complete,
            Some("Extended IP access li\n"),
            Some("unread"),
        ),
        (
            &both,
            &complete,
            Some("Load for five secs: 1%\n"),
            Some("unread"),
        ),
        (&both, &complete, Some(""), None),
        (&both, &complete, None, Some("stale")),
        (&both, &complete, Some(""), None),
    ] {
        t.clear_log();
        set(&t, "interfaces", inventory);
        set(&t, "acl_bindings", bindings);
        t.reply(
            "e1",
            "show ip access-lists",
            reply
                .map(|s| s.as_bytes().to_vec())
                .ok_or(TransportError::Timeout),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        let cycle = collector.run_cycle().await.unwrap().snapshot.unwrap();
        for cmd in [
            "show ip interface",
            "show interfaces",
            "show running-config",
            "show ip access-lists",
        ] {
            assert!(
                t.log().contains(&("e1".to_string(), cmd.to_string())),
                "{cmd}"
            );
        }
        let validation = check(cycle, expected);
        if expected == Some("conflict") {
            assert!(validation.iter().any(|v| {
                v.list == "EDGE-IN"
                    && v.fields == ["binding"]
                    && !v.unread
                    && v.direction.as_deref() == Some("in")
                    && v.provenance
                        .iter()
                        .any(|s| s.file.starts_with("e1/config@"))
                    && v.provenance
                        .iter()
                        .any(|s| s.file.starts_with("e1/acl_bindings@"))
            }));
        }
        if expected == Some("unread") {
            damaged.get_or_insert(cycle);
        }
    }
    // A configured but unused list can still lack an observed counterpart.
    let original = fixture("config.txt").replace("HOST", "e1");
    let added = original.replace(
        "\nend\n",
        "\nip access-list extended UNUSED\n 10 permit ip any any\n!\nend\n",
    );
    for (cfg, missing) in [(&added, true), (&original, false)] {
        set(&t, "config", cfg);
        tokio::time::advance(Duration::from_secs(60)).await;
        let cycle = collector.run_cycle().await.unwrap().snapshot.unwrap();
        let validation = check(cycle, missing.then_some("unread"));
        assert_eq!(validation.len(), usize::from(missing), "{validation:?}");
        if missing {
            assert_eq!(validation[0].list, "UNUSED");
            assert_eq!(validation[0].fields, ["list unavailable"]);
            assert!(validation[0].unread);
        }
    }
    check(damaged.unwrap(), Some("unread"));
}

#[tokio::test(start_paused = true)]
async fn an_active_named_ipv6_table_has_an_independent_read_and_line_numbers() {
    let mut e = env();
    let mut vrfs = fixture("vrfs.txt");
    let at = vrfs
        .rfind("Address family ipv6 unicast not active")
        .unwrap();
    vrfs.replace_range(at.., "Address family ipv6 unicast (Table ID = 0x3):\n");
    set(&e.t, "vrfs", &vrfs);
    set(&e.t, RIB_IPV6, "IPv6 Routing Table - BLUE - 3");
    let command = "show ipv6 route vrf BLUE";
    let good = fixture("rib_ipv6.txt");
    let wrong = good.replace("BLUE", "RED");
    for (reply, selected) in [(&good, true), (&wrong, false), (&good, true)] {
        e.t.reply("e1", command, Ok(reply.as_bytes().to_vec()));
        tokio::time::advance(Duration::from_secs(60)).await;
        e.c.run_cycle().await.unwrap().snapshot.unwrap();
        let scoped = blob(&e, RIB_IPV6_VRFS);
        assert_eq!(scoped, format!("VRF: BLUE\n{reply}"));
        let sections = [RIB_IPV6, RIB_IPV6_VRFS]
            .map(|s| (s.to_string(), (blob(&e, s).into_bytes(), s.to_string())))
            .into();
        let st = rsim_ingest::iosxe::state::read(&sections, &Default::default());
        let rib = st.l3.rib.unwrap().unwrap();
        assert!(st.ipv6_routes.unread.contains_key(RIB_IPV6));
        assert_eq!(st.ipv6_routes.unread.contains_key(RIB_IPV6_VRFS), !selected);
        if selected {
            assert_eq!(rib.paths.len(), 2);
            assert!(rib.unread.is_empty());
            assert_eq!(rib.paths[0].vrf, "BLUE");
            assert_eq!(
                rib.paths[0].span,
                rsim_core::SourceSpan::new(RIB_IPV6_VRFS, 5, 6)
            );
        } else {
            assert!(rib.paths.is_empty());
            assert_eq!(rib.unread[0].vrf.as_deref(), Some("BLUE"));
        }
    }
    let log = e.ssh.log.lock().unwrap();
    assert_eq!(log.iter().filter(|s| *s == command).count(), 3);
    assert!(!log.iter().any(|s| s == "show ipv6 route vrf RED"));
}

#[tokio::test(start_paused = true)]
async fn etherchannel_detail_is_scheduled_and_recovers_a_partial_summary() {
    let mut e = env();
    assert_eq!(command("bundle_detail"), "show etherchannel detail");
    set(
        &e.t,
        "bundle_members",
        "1 Po1(RU) LACP Gi1/0/1(P) Gi1/0/2(\n",
    );
    let mut previous = None;
    for (state, active) in [
        ("Up Mstr In-Bndl", Some(true)),
        ("Down", Some(false)),
        ("Up Mstr In-Bndl", Some(true)),
        ("", None),
        ("Up Mstr In-Bndl", Some(true)),
    ] {
        let detail = format!(
            "Port: Gi1/0/2\nPort state    = {state}\nChannel group = 1        Mode = Active\n"
        );
        let before = e.t.log().len();
        if active.is_some() {
            set(&e.t, "bundle_detail", &detail);
        } else {
            e.t.reply(
                "e1",
                &command("bundle_detail"),
                Err(TransportError::Timeout),
            );
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        assert_eq!(
            e.t.log()[before..]
                .iter()
                .filter(|(id, c)| id == "e1" && c == "show etherchannel detail")
                .count(),
            1
        );
        let snap = latest(&e);
        let entry = snap.devices["e1"].section("bundle_detail").unwrap();
        // Use the ordinary consumer so that a retained old blob cannot
        // supply current membership on the failed refresh.
        let (inputs, _) = rsim_ingest::estate::inputs(e.c.store(), &snap).unwrap();
        let sections = inputs
            .iter()
            .find_map(|i| match i {
                rsim_ingest::estate::Input::Iosxe { name, sections, .. } if name == "e1" => {
                    Some(sections)
                }
                _ => None,
            })
            .unwrap();
        let state = rsim_ingest::iosxe::state::read(sections, &Default::default());
        let members = state.l3.bundles.unwrap().unwrap();
        assert_eq!(members.get("Gi1/0/2").and_then(|m| m.bundled), active);
        if active.is_none() {
            assert!(matches!(entry.status, SectionStatus::Old { .. }));
            assert_eq!(entry.blob, previous);
            assert!(!sections.contains_key("bundle_detail"));
            assert_eq!(members["Gi1/0/1"].bundled, Some(true));
            assert!(state.l3.bundle_coverage.incomplete);
            assert!(
                state.l3.bundle_coverage.groups["Po1"]
                    .spans
                    .iter()
                    .all(|span| !span.file.contains("/bundle_detail@"))
            );
            continue;
        }
        assert_eq!(entry.status, SectionStatus::Fresh);
        assert_eq!(sections["bundle_detail"].0, detail.as_bytes());
        previous = entry.blob;
        assert_eq!(members["Gi1/0/1"].bundled, Some(true));
        assert!(state.l3.bundle_coverage.incomplete);
        assert!(
            state.l3.bundle_coverage.groups["Po1"]
                .spans
                .iter()
                .any(|span| span.file.as_ref() == sections["bundle_detail"].1
                    && span.first_line == 1
                    && span.last_line == 3)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn the_observed_first_match_can_refute_a_configured_delivery() {
    use rsim_contract::{
        args::Form,
        claim::{ClaimArgs, ClaimResult},
        suite::{SuiteFile, SuiteResult},
        table::Selection,
    };
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let store = Store::open(
        data.join("store"),
        rsim_test_support::fixture_store::keys(&data),
    )
    .unwrap();
    let t = Arc::new(FakeTransport::default());
    load(&t);
    let acl = "10 permit tcp any host 198.51.100.2 eq 443";
    let rules = format!("{acl}\n 20 deny ip any host 198.51.100.2\n 30 permit ip any any\n");
    let cfg = fixture("config.txt")
        .replace("HOST", "e1")
        .replace(" description to-core", " ip access-group FROM-USERS in")
        .replace(
            "\nend\n",
            &format!("\nip access-list extended FROM-USERS\n {rules}!\nend\n"),
        );
    set(&t, "config", &cfg);
    set(
        &t,
        "acl_bindings",
        "GigabitEthernet1 is up, line protocol is up\n  Outgoing access list is not set\n  Inbound  access list is FROM-USERS\n",
    );
    let mut collector = Collector::new(
        store,
        Box::new(vec![router()]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(Arc::new(IosxeSource::new(t.clone())));
    let mut original = None;
    for (row, field) in [
        (acl, ""),
        ("10 deny tcp any host 198.51.100.2 eq 443", "action"),
        (
            "10 permit tcp any host 198.51.100.2 eq 8443",
            "destination port",
        ),
        (
            "10 permit 6 any 198.51.100.2 0.0.0.0 eq 443 (7 matches)",
            "",
        ),
        (acl, ""),
    ] {
        t.clear_log();
        set(
            &t,
            "acls",
            &format!(
                "Extended IP access list FROM-USERS\n {}",
                rules.replace(acl, row)
            ),
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        let id = collector.run_cycle().await.unwrap().snapshot.unwrap();
        original.get_or_insert(id);
        for command in [
            "show ip interface",
            "show ip access-lists",
            "show running-config",
        ] {
            assert!(
                t.log().contains(&("e1".to_string(), command.to_string())),
                "{command}"
            );
        }
        let model = rsim_cli::model::load_for_changes(data.to_str().unwrap(), Some(id)).unwrap();
        let devices = rsim_cli::commands::devices("lab", &model);
        let collection = devices
            .devices
            .iter()
            .find(|d| d.device == "e1")
            .unwrap()
            .collection
            .as_ref()
            .unwrap();
        assert_eq!(
            collection.acl_validation.len(),
            usize::from(!field.is_empty()),
            "{collection:?}"
        );
        if !field.is_empty() {
            let item = &collection.acl_validation[0];
            assert_eq!(item.list, "FROM-USERS");
            assert_eq!(item.rule, Some(10));
            assert_eq!(item.fields, [field]);
            assert_eq!(item.interface.as_deref(), Some("GigabitEthernet1"));
            assert_eq!(item.direction.as_deref(), Some("in"));
        }
        let pinned = rsim_cli::model::load_store_at(data.to_str().unwrap(), original, &[]).unwrap();
        let coverage = rsim_cli::impact::report("lab", &model, &pinned, &[], None).unwrap();
        assert_eq!(coverage.acl_validation.is_some(), !field.is_empty());
        if let Some(checks) = coverage.acl_validation {
            assert!(checks.before.is_empty());
            assert_eq!(checks.after[0].fields, [field]);
            assert!(!coverage.unchanged.devices.iter().any(|d| d == "e1"));
        }
        let selection = Selection {
            filters: [("device".into(), vec!["e1".into()])].into(),
            columns: Some(vec!["device".into(), "acl_validation".into()]),
            ..Selection::default()
        };
        let page = rsim_cli::tables::show("lab", &model, "devices", &selection).unwrap();
        let encoded = serde_json::to_string(&collection.acl_validation).unwrap();
        assert_eq!(page.rows, vec![vec![json!("e1"), json!(&encoded)]]);
        let (bytes, _) = rsim_cli::tables::export(&model, "devices", "csv", &selection).unwrap();
        let cell = if field.is_empty() {
            "[]".into()
        } else {
            format!("\"{}\"", encoded.replace('"', "\"\""))
        };
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            format!("device,acl_validation\r\ne1,{cell}\r\n")
        );
        for port in [443, 22] {
            let args = json!({"topology":"lab","source.ip":"198.51.100.4","source.port":40000,"destination.ip":"198.51.100.2","destination.port":port,"network.transport":"tcp","ingress":"e1/GigabitEthernet1"});
            let mut query = args.as_object().unwrap().clone();
            let input = rsim_cli::args::query(&query, &[]).unwrap();
            let answer = rsim_cli::service::path(&input, &model).unwrap();
            let compared = !field.is_empty() && port == 443;
            assert_eq!(
                answer.answer.branches[0].verdict.kind,
                if port == 443 { "deliver" } else { "drop" }
            );
            assert_eq!(answer.answer.acl_validation.len(), usize::from(compared));
            assert_eq!(
                answer
                    .notes
                    .iter()
                    .any(|n| n.contains("Configured permit. Observed deny.")),
                compared
            );
            let summary = rsim_cli::service::path_brief(&input, &model, Form::Summary).unwrap();
            assert_eq!(summary.notes, answer.notes);
            if compared {
                let check = &answer.answer.acl_validation[0];
                assert_eq!(check.configured.as_deref(), Some("permit"));
                assert_eq!(check.observed.as_deref(), Some("deny"));
                for source in ["acls", "config", "acl_bindings"] {
                    assert!(
                        check
                            .provenance
                            .iter()
                            .any(|s| s.file.starts_with(&format!("e1/{source}@")))
                    );
                }
            }
            query.remove("topology");
            let claim = rsim_cli::claims::run(
                "lab",
                &model,
                &ClaimArgs {
                    topology: "lab".into(),
                    claim: if port == 443 { "reachable" } else { "isolated" }.into(),
                    devices: None,
                    query: Some(query.clone()),
                    min: None,
                },
            )
            .unwrap();
            assert_eq!(
                claim.result,
                if compared {
                    ClaimResult::Refuted
                } else {
                    ClaimResult::Confirmed
                },
                "{claim:?}"
            );
            assert_eq!(
                claim.evidence.iter().any(|e| e.reason == "acl_conflict"),
                compared
            );
            let mut suite: SuiteFile = serde_json::from_value(json!({
                "rsim_suite":1, "name":"acl-filter",
                "assertions":[{"name":"inbound","claim":claim.claim,"query":query}]
            }))
            .unwrap();
            let expected = if compared {
                SuiteResult::Fail
            } else {
                SuiteResult::Pass
            };
            let run = rsim_cli::suites::run("lab", &model, &suite).unwrap();
            assert_eq!(run.result, expected);
            assert_eq!(run.assertions[0].claim_result, claim.result);
            let report = |candidate, baseline| {
                rsim_cli::impact::report(
                    "lab",
                    candidate,
                    baseline,
                    std::slice::from_ref(&suite),
                    Some(0),
                )
                .unwrap()
            };
            let impact = report(&model, &pinned);
            assert_eq!(impact.candidate, Some(expected));
            assert_eq!(impact.regression, Some(expected));
            let unchanged = report(&model, &model);
            assert_eq!(unchanged.regression, Some(expected));
            let restored = report(&pinned, &model);
            assert_eq!(restored.candidate, Some(SuiteResult::Pass));
            assert_eq!(restored.regression, Some(SuiteResult::Pass));
            if compared {
                let check = &run.assertions[0].evidence[0];
                assert_eq!(check.reason, "acl_conflict");
                assert_eq!(check.expected.as_ref().unwrap()["configured"], "permit");
                let observed = check.observed.as_ref().unwrap();
                assert_eq!(observed["observed"], "deny");
                assert_eq!(observed["rule"], 10);
                assert_eq!(observed["fields"], json!([field]));
                for source in ["acls", "config", "acl_bindings"] {
                    assert!(
                        check
                            .provenance
                            .iter()
                            .any(|s| s.starts_with(&format!("e1/{source}@")))
                    );
                }
                let candidate = &impact.confirmed.assertions[0];
                assert_eq!(candidate.validation, run.assertions[0].evidence);
                assert!(
                    candidate
                        .rows
                        .iter()
                        .any(|r| r.row.reason == "acl_conflict")
                );
                let same = &unchanged.confirmed.assertions[0];
                assert!(same.rows.is_empty());
                assert_eq!(same.validation, candidate.validation);
                assert!(restored.confirmed.assertions[0].validation.is_empty());
                suite.assertions[0].expect = Some(ClaimResult::Refuted);
                let explicit = rsim_cli::suites::run("lab", &model, &suite).unwrap();
                assert_eq!(explicit.result, SuiteResult::Fail);
            }
        }
    }
    let old = rsim_cli::model::load_store_at(data.to_str().unwrap(), original, &[]).unwrap();
    assert!(old.validation.is_empty());
}
