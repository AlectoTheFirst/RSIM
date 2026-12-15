//! Pairs of routers with at least five access VLANs and one host per VLAN. One pair in ten
//! runs eBGP across a transit link in each VRF. The other pairs use static
//! routes. A withdrawal in the first pair must leave the other pairs up.
//! The fake transport has no network access. All addresses are synthetic.
//! RSIM_ESTATE_PAIR_VRFS=1 gives each pair distinct non-default VRF names
//! so that most pairs cannot share their coverage tables. Set both VRF
//! counts above one to exercise every pair.
//! RSIM_ESTATE_ACL=1 filters a second query in the first non-default
//! VRF. The BGP speakers must have at least two VRFs.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use rsim_cli::args;
use rsim_cli::commands::{self, Loaded};
use rsim_collect::fake::FakeTransport;
use rsim_collect::nxos::{BGP_SESSIONS_COMMAND, NxosSource};
use rsim_collect::{
    CaptureBgp, Clock, Collector, DEFAULT_INTERVAL, Device, Limits, Schedule, TransportError,
    Vendor,
};
use rsim_contract::json::{AnswerJson, FieldJson};
use rsim_store::{SectionStatus, Store};
use serde_json::{Value, json};

use super::phase;

const MIN_HOSTS: u32 = 5;

pub(super) struct Estate {
    routers: u32,
    vrfs: u32,
    bgp_vrfs: u32,
    pair_vrfs: bool,
    acl: bool,
}

fn host_net(device: u32, host: u32, offset: u32) -> Ipv4Addr {
    Ipv4Addr::from(0x0a00_0000 + device * 256 + host * 4 + offset)
}

fn transit(device: u32, tenant: u32) -> Ipv4Addr {
    // One /31 per pair and tenant.
    Ipv4Addr::from(0xc612_0000 + tenant * 10000 + device)
}

fn mac(ip: Ipv4Addr) -> String {
    format!("025e{:08x}", u32::from(ip))
}

fn speaker(i: u32) -> bool {
    (i / 2).is_multiple_of(10)
}

struct Timestamp;

impl Clock for Timestamp {
    fn now_ms(&self) -> u64 {
        rsim_collect::demo::START_MS
    }
}

#[derive(Default)]
struct Router {
    acl: bool,
    config: String,
    bgp: String,
    interfaces: Vec<Value>,
    assignments: Vec<Value>,
    vrfs: Vec<Value>,
    vlans: Vec<Value>,
    macs: Vec<Value>,
    rib: Vec<Value>,
    arp: Vec<Value>,
    sessions: Vec<Value>,
    links: Vec<Value>,
}

fn route(prefix: String, protocol: &str, port: &str, next: Option<Ipv4Addr>) -> Value {
    let mut path = json!({"clientname":protocol,"ifname":port,"ubest":"true"});
    if let Some(ip) = next {
        path["ipnexthop"] = json!(ip);
    }
    json!({"ipprefix":prefix,"TABLE_path":{"ROW_path":[path]}})
}

impl Router {
    // NX-OS joins the ARP of the SVI with the local port of the VLAN's
    // MAC table. A routed neighbour alone does not establish a host.
    fn access(&mut self, vrf: &str, index: u32, device: u32, h: u32) {
        let vlan = 10 + h;
        let port = format!("Ethernet1/{}", h + 1);
        let svi = format!("Vlan{vlan}");
        let gateway = host_net(device, h, 1);
        let host = host_net(device, h, 2);
        writeln!(self.config, "vlan {vlan}\ninterface {svi}\n  no shutdown").unwrap();
        if index != 0 {
            writeln!(self.config, "  vrf member {vrf}").unwrap();
        }
        if self.acl && h == 1 {
            writeln!(self.config, "  ip access-group ACCESS in").unwrap();
        }
        writeln!(self.config,"  ip address {gateway}/30\ninterface {port}\n  switchport\n  switchport access vlan {vlan}\n  no shutdown").unwrap();
        self.interfaces.push(
            json!({"interface":svi,"svi_admin_state":"up","svi_line_proto":"up",
            "svi_mac":mac(gateway),"svi_ip_addr":gateway,"svi_ip_mask":30}),
        );
        self.interfaces
            .push(json!({"interface":port,"admin_state":"up","state":"up",
            "eth_hw_addr":mac(host_net(device,h,0)),"eth_mode":"access"}));
        self.assignments
            .push(json!({"if_name":svi,"vrf_id":index+1,"vrf_name":vrf}));
        self.vlans.push(
            json!({"vlanshowbr-vlanid":vlan.to_string(),"vlanshowbr-vlanstate":"active",
            "vlanshowbr-shutstate":"noshutdown","vlanshowplist-ifidx":port}),
        );
        self.macs.push(
            json!({"disp_vlan":vlan.to_string(),"disp_mac_addr":mac(host),
            "disp_port":port,"disp_type":"dynamic"}),
        );
    }

    fn port(&mut self, vrf: &str, index: u32, port: &str, ip: Ipv4Addr, length: u32) {
        writeln!(self.config, "interface {port}\n  no switchport").unwrap();
        if index != 0 {
            writeln!(self.config, "  vrf member {vrf}").unwrap();
        }
        writeln!(self.config, "  ip address {ip}/{length}\n  no shutdown").unwrap();
        self.interfaces
            .push(json!({"interface":port,"admin_state":"up","state":"up",
            "eth_hw_addr":mac(ip),"eth_ip_addr":ip,"eth_ip_mask":length}));
        self.assignments
            .push(json!({"if_name":port,"vrf_id":index+1,"vrf_name":vrf}));
    }

    fn tenant(&mut self, i: u32, index: u32, count: u32, pair_vrfs: bool) {
        let vrf = if index == 0 {
            "default".to_owned()
        } else if pair_vrfs {
            format!("pair{}-blue{index}", i / 2)
        } else {
            format!("blue{index}")
        };
        let far = i ^ 1;
        let ip = transit(i, index);
        let peer = transit(far, index);
        let port = format!("Ethernet1/{}", 49 + index);
        let local_as = 64512 + i % 2;
        let remote_as = 64512 + far % 2;
        let mut routes = vec![
            route(
                format!("{}/31", transit(i & !1, index)),
                "direct",
                &port,
                None,
            ),
            route(format!("{ip}/32"), "local", &port, None),
        ];
        let mut neighbors = vec![json!({"intf-out":port,"ip-addr-out":peer,"mac":mac(peer)})];
        let mut networks = String::new();
        let mut statics = String::new();
        self.vrfs
            .push(json!({"vrf_name":vrf,"vrf_id":index+1,"vrf_state":"Up"}));
        self.links
            .push(json!({"l_port_id":port,"port_id":port,"sys_name":format!("edge{far}")}));
        for h in (0..MIN_HOSTS.max(count)).filter(|h| h % count == index) {
            let subnet = format!("{}/30", host_net(i, h, 0));
            let remote = format!("{}/30", host_net(far, h, 0));
            let interface = format!("Vlan{}", 10 + h);
            let host = host_net(i, h, 2);
            let gateway = host_net(i, h, 1);
            neighbors.push(json!({"intf-out":interface,"ip-addr-out":host,"mac":mac(host)}));
            routes.push(route(subnet.clone(), "direct", &interface, None));
            routes.push(route(format!("{gateway}/32"), "local", &interface, None));
            if speaker(i) {
                writeln!(networks, "network {subnet}").unwrap();
                routes.push(route(remote, &format!("bgp-{local_as}"), &port, Some(peer)));
            } else {
                let indent = if index == 0 { "" } else { "  " };
                writeln!(statics, "{indent}ip route {remote} {peer}").unwrap();
                routes.push(route(remote, "static", &port, Some(peer)));
            }
        }
        if index != 0 {
            writeln!(self.config, "vrf context {vrf}").unwrap();
        }
        self.config.push_str(&statics);
        self.port(&vrf, index, &port, ip, 31);
        for h in (0..MIN_HOSTS.max(count)).filter(|h| h % count == index) {
            self.access(&vrf, index, i, h);
        }
        if speaker(i) {
            let indent = if index == 0 { "  " } else { "    " };
            if index != 0 {
                writeln!(self.bgp, "  vrf {vrf}").unwrap();
            }
            writeln!(
                self.bgp,
                "{indent}router-id {ip}\n{indent}address-family ipv4 unicast"
            )
            .unwrap();
            for network in networks.lines() {
                writeln!(self.bgp, "{indent}  {network}").unwrap();
            }
            writeln!(self.bgp,"{indent}neighbor {peer}\n{indent}  remote-as {remote_as}\n{indent}  address-family ipv4 unicast\n{indent}    route-map IMPORT in").unwrap();
            self.sessions.push(json!({"vrf-name-out":vrf,"router-id":ip,"local-as":local_as,
                "TABLE_neighbor":{"ROW_neighbor":[{"neighbor-id":peer,"remoteas":remote_as,"state":"Established"}]}}));
        }
        self.rib.push(json!({"vrf-name-out":vrf,"TABLE_addrf":{"ROW_addrf":[{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":routes}}]}}));
        self.arp
            .push(json!({"vrf-name-out":vrf,"TABLE_adj":{"ROW_adj":neighbors}}));
    }

    fn generate(fake: &FakeTransport, i: u32, estate: &Estate) -> Device {
        let count = estate.tenant_count(i);
        let id = format!("edge{i}");
        let mut r = Self {
            acl: estate.acl && speaker(i),
            config: format!("hostname {id}\nfeature interface-vlan\n"),
            ..Self::default()
        };
        if speaker(i) {
            r.config.push_str("feature bgp\n");
            if r.acl {
                r.config.push_str("ip access-list ACCESS\n  10 deny tcp any any eq 22\n  20 deny tcp any any range 8020 8039\n  30 permit ip any any\n");
            }
            writeln!(r.bgp, "router bgp {}", 64512 + i % 2).unwrap();
        }
        for index in 0..count {
            r.tenant(i, index, count, estate.pair_vrfs);
        }
        let reply = |command: &str, value: Value| {
            fake.reply(&id, command, Ok(serde_json::to_vec(&value).unwrap()))
        };
        if speaker(i) {
            for n in 1..=8 {
                writeln!(
                    r.config,
                    "ip prefix-list PEER seq {} deny 172.16.{n}.0/24 le 32",
                    n * 5
                )
                .unwrap();
            }
            r.config.push_str("ip prefix-list PEER seq 50 permit 10.0.0.0/8 le 32\nroute-map IMPORT permit 10\n  match ip address prefix-list PEER\n  set local-preference 150\n");
            r.config.push_str(&r.bgp);
            reply(
                BGP_SESSIONS_COMMAND,
                json!({"TABLE_vrf":{"ROW_vrf":r.sessions}}),
            );
        }
        fake.reply(&id, "show running-config", Ok(r.config.into_bytes()));
        reply("show version | json", json!({"host_name":id}));
        reply(
            "show interface | json",
            json!({"TABLE_interface":{"ROW_interface":r.interfaces}}),
        );
        reply("show vrf | json", json!({"TABLE_vrf":{"ROW_vrf":r.vrfs}}));
        reply(
            "show vrf interface | json",
            json!({"TABLE_if":{"ROW_if":r.assignments}}),
        );
        reply(
            "show ip route vrf all | json",
            json!({"TABLE_vrf":{"ROW_vrf":r.rib}}),
        );
        reply(
            "show ip arp vrf all | json",
            json!({"TABLE_vrf":{"ROW_vrf":r.arp}}),
        );
        reply(
            "show lldp neighbors detail | json",
            json!({"TABLE_nbor_detail":{"ROW_nbor_detail":r.links}}),
        );
        reply(
            "show mac address-table | json",
            json!({"TABLE_mac_address":{"ROW_mac_address":r.macs}}),
        );
        reply(
            "show vlan | json",
            json!({"TABLE_vlanbrief":{"ROW_vlanbrief":r.vlans}}),
        );
        reply("show ip access-lists | json", json!({}));
        Device {
            id,
            vendor: Vendor::Nxos,
            address: transit(i, 0).to_string(),
            credential: "synthetic".into(),
            site: None,
            capture_bgp: if speaker(i) {
                CaptureBgp::Sessions
            } else {
                CaptureBgp::Off
            },
            route: Default::default(),
            interval: DEFAULT_INTERVAL,
        }
    }
}

impl Estate {
    pub(super) fn from_env() -> Option<Self> {
        let routers = std::env::var("RSIM_ESTATE_ROUTERS")
            .ok()?
            .parse::<u32>()
            .unwrap();
        let vrfs = std::env::var("RSIM_ESTATE_VRFS").map_or(1, |s| s.parse().unwrap());
        assert!((2..=10_000).contains(&routers) && routers.is_multiple_of(2));
        let bgp_vrfs = std::env::var("RSIM_ESTATE_BGP_VRFS").map_or(vrfs, |s| s.parse().unwrap());
        let pair_vrfs = std::env::var("RSIM_ESTATE_PAIR_VRFS").as_deref() == Ok("1");
        let acl = std::env::var("RSIM_ESTATE_ACL").as_deref() == Ok("1");
        assert!(!acl || bgp_vrfs > 1, "an ACL needs a non-default VRF");
        assert!((1..=MIN_HOSTS).contains(&vrfs));
        assert!((1..=10).contains(&bgp_vrfs));
        Some(Self {
            routers,
            vrfs,
            bgp_vrfs,
            pair_vrfs,
            acl,
        })
    }

    fn tenant_count(&self, router: u32) -> u32 {
        if speaker(router) {
            self.bgp_vrfs
        } else {
            self.vrfs
        }
    }

    pub(super) fn seed(&self, store: Store) {
        let fake = Arc::new(FakeTransport::new(Duration::ZERO));
        fake.reply_else(TransportError::NotFound("optional section absent".into()));
        let devices: Vec<_> = phase("generate", || {
            (0..self.routers)
                .map(|i| Router::generate(&fake, i, self))
                .collect()
        });
        let mut collector = Collector::new(
            store,
            Box::new(devices),
            Schedule {
                spread: false,
                ..Schedule::default()
            },
            Limits::default(),
            Arc::new(Timestamp),
        )
        .unwrap()
        .with_source(Arc::new(NxosSource::new(fake)));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cycle = phase("collect", || rt.block_on(collector.run_cycle()).unwrap());
        assert!(cycle.failed.is_empty(), "{:?}", cycle.failed.first());
        assert!(
            cycle.extract_errors.is_empty(),
            "{:?}",
            cycle.extract_errors.first()
        );
        assert_eq!(cycle.changed.len(), self.routers as usize);
        let snapshot = phase("read", || collector.store().latest().unwrap().unwrap());
        assert_eq!(snapshot.devices.len(), self.routers as usize);
        for (device, manifest) in &snapshot.devices {
            for s in &manifest.sections {
                assert!(
                    matches!(
                        &s.status,
                        SectionStatus::Fresh | SectionStatus::Absent { .. }
                    ),
                    "{device}/{} {:?}",
                    s.name,
                    s.status
                );
            }
        }
    }

    pub(super) fn check(&self, twin: &Loaded, base: bool) {
        let speakers = (0..self.routers).filter(|&i| speaker(i)).count();
        let hosts: BTreeSet<IpAddr> = twin
            .endpoints()
            .flat_map(|e| e.addresses.iter().copied())
            .collect();
        println!(
            "routers={} speakers={speakers} vrfs={} bgp_vrfs={} endpoints={} sessions={} functions={}",
            self.routers,
            self.vrfs,
            self.bgp_vrfs,
            twin.endpoints().count(),
            twin.control.sessions.len(),
            twin.function_count()
        );
        assert_eq!(twin.devices().len(), self.routers as usize);
        let expected = MIN_HOSTS as usize * self.routers as usize
            + speakers * self.bgp_vrfs.saturating_sub(MIN_HOSTS) as usize;
        assert_eq!(twin.endpoints().count(), expected);
        for i in 0..self.routers {
            for h in 0..MIN_HOSTS.max(self.tenant_count(i)) {
                assert!(
                    hosts.contains(&IpAddr::V4(host_net(i, h, 2))),
                    "missing endpoint {i}/{h}"
                );
            }
        }
        assert_eq!(
            twin.control.sessions.len(),
            speakers * self.bgp_vrfs as usize
        );
        if self.pair_vrfs {
            let names: BTreeSet<_> = twin.control.sessions.iter().map(|s| &s.vrf).collect();
            assert_eq!(names.len(), 1 + speakers / 2 * (self.bgp_vrfs as usize - 1));
            println!("pair_vrfs=true distinct_session_vrfs={}", names.len());
        }
        for session in &twin.control.sessions {
            let down = !base
                && session.vrf == "default"
                && matches!(session.device.as_str(), "edge0" | "edge1");
            assert_eq!(
                session.state.name(),
                if down { "down" } else { "up" },
                "{session:?}"
            );
        }
        let status = twin
            .control
            .convergence
            .iter()
            .find(|r| r.scope == "bgp")
            .unwrap();
        assert_eq!(status.state, "converged", "{status:?}");
    }

    pub(super) fn queries(&self, topology: &str, twin: &Loaded, base: bool) -> Vec<Vec<u8>> {
        let mut answers = Vec::new();
        // One packet of the affected pair, one of a different VRF if
        // present, and one through an unrelated static pair if present.
        let pairs = [
            Some((0, 0)),
            (self.bgp_vrfs > 1).then_some((0, self.bgp_vrfs - 1)),
            (self.routers >= 4).then_some((2, 0)),
        ];
        for (i, h) in pairs.into_iter().flatten() {
            let mut fields = json!({"topology":topology,"source.ip":host_net(i,h,2),
                "destination.ip":host_net(i+1,h,2),"network.transport":"tcp",
                "source.port":40000,"destination.port":443,"reply":true});
            let query = args::query(fields.as_object().unwrap(), &[]).unwrap();
            let path = phase("path", || commands::path(&query, twin).unwrap());
            let reachable = base || i != 0 || h != 0;
            check_answer(&path.answer, reachable);
            answers.push(phase("path_json", || serde_json::to_vec(&path).unwrap()));
            if i == 0 && h == 0 {
                fields["destination.port"] = json!("22,80,443,8000-8099");
                let query = args::set_query(fields.as_object().unwrap(), &[]).unwrap();
                let set = phase("set", || commands::set(&query, twin).unwrap());
                check_answer(&set.answer, reachable);
                check_ports(&set.answer, false);
                answers.push(phase("set_json", || serde_json::to_vec(&set).unwrap()));
            }
        }
        if self.acl {
            let fields = json!({"topology":topology,"source.ip":host_net(0,1,2),
                "destination.ip":host_net(1,1,2),"network.transport":"tcp",
                "source.port":40000,"destination.port":"22,80,443,8000-8099","reply":true});
            let query = args::set_query(fields.as_object().unwrap(), &[]).unwrap();
            let set = phase("acl_set", || commands::set(&query, twin).unwrap());
            check_ports(&set.answer, true);
            answers.push(phase("acl_set_json", || serde_json::to_vec(&set).unwrap()));
        }
        answers
    }
}

// This topology has one forwarding path and no translation. Every
// requested destination port must occur on exactly one forward branch.
fn check_ports(answer: &AnswerJson, acl: bool) {
    assert!(answer.branches_cut.is_none());
    let mut remaining: BTreeSet<u16> = [22, 80, 443].into_iter().chain(8000..=8099).collect();
    for branch in &answer.branches {
        let mut ports = BTreeSet::new();
        for member in &branch.packets.members {
            match &member.original.destination_port {
                FieldJson::Known(port) => {
                    ports.insert(*port);
                }
                FieldJson::In(ranges) => {
                    for range in ranges {
                        let [lo, hi]: [u16; 2] = serde_json::from_value(range.clone()).unwrap();
                        assert!(lo <= hi);
                        ports.extend(lo..=hi);
                    }
                }
                other => panic!("missing requested ports {other:?}"),
            }
        }
        assert!(!ports.is_empty());
        if acl {
            let permit = |p: &u16| !matches!(*p, 22 | 8020..=8039);
            let reachable = permit(ports.first().unwrap());
            assert!(ports.iter().all(|p| permit(p) == reachable));
            check_branch(answer, branch, reachable);
        }
        for port in ports {
            assert!(
                remaining.remove(&port),
                "unexpected or repeated port {port}"
            );
        }
    }
    assert!(
        remaining.is_empty(),
        "missing destination ports {remaining:?}"
    );
}

fn check_answer(answer: &AnswerJson, reachable: bool) {
    assert!(answer.branches_cut.is_none());
    assert!(!answer.branches.is_empty());
    for branch in &answer.branches {
        check_branch(answer, branch, reachable);
    }
}

fn check_branch(answer: &AnswerJson, branch: &rsim_contract::json::BranchJson, reachable: bool) {
    let reply = answer
        .replies
        .iter()
        .find(|r| r.forward_branch == branch.index);
    println!(
        "branch={} verdict={} reply_ran={}",
        branch.index,
        branch.verdict.kind,
        reply.is_some_and(|r| r.ran)
    );
    if reachable {
        assert_eq!(
            branch.verdict.kind, "deliver",
            "{:?}",
            branch.verdict.reason
        );
        let reply = reply.unwrap();
        assert!(reply.ran);
        let back = reply.answer.as_ref().unwrap();
        assert!(back.branches_cut.is_none());
        assert!(!back.branches.is_empty());
        for b in &back.branches {
            assert_eq!(b.verdict.kind, "deliver", "{:?}", b.verdict.reason);
        }
    } else {
        assert_eq!(branch.verdict.kind, "drop", "{:?}", branch.verdict.reason);
        assert!(reply.is_none_or(|r| !r.ran && r.answer.is_none()));
    }
}
