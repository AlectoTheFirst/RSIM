//! A primary advertises both halves of a discard route. A second peer
//! advertises nothing. The third may back up either half or neither.
use super::*;
use Vendor::{Iosxe, Iosxr, Nxos, Vyos};
use rsim_cli::model::{Loaded, load_for_changes, load_on, load_store_at};
use rsim_core::{Destination, FieldValue::Known, Header, PROTO_TCP, ReasonCode, Verdict};
use rsim_engine::{Answer, Executor, Query, ReturnTarget};
use rsim_ingest::bgp::{Answer as Read, Outcome};
use rsim_ingest::bgp_routes::{self, Direction};
use rsim_ingest::scenario::Layer;
use rsim_test_support::delta;
use serde_json::{Value, json};

const LEFT: &str = "198.51.100.0/25";
const RIGHT: &str = "198.51.100.128/25";
const PRIMARY: &str = "203.0.113.2";
const EMPTY: &str = "203.0.113.3";
const BACKUP: &str = "203.0.113.4";
const PEERS: [(&str, &str); 3] = [(PRIMARY, "64502"), (EMPTY, "64503"), (BACKUP, "64504")];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backup {
    Right,
    Lost,
    Left,
    Empty,
}

impl Backup {
    // Lost has one accepted prefix. The RIB does not distinguish Left and
    // Right, since the primary has a shorter AS path to both destinations.
    fn offers(self, peer: &str) -> &'static [&'static str] {
        match (peer, self) {
            (PRIMARY, _) => &[LEFT, RIGHT],
            (BACKUP, Self::Right | Self::Lost) => &[RIGHT],
            (BACKUP, Self::Left) => &[LEFT],
            _ => &[],
        }
    }
}

struct Router {
    vendor: Vendor,
    wan: &'static str,
    lan: &'static str,
}

impl Router {
    fn new(vendor: Vendor) -> Self {
        let (wan, lan) = match vendor {
            Iosxe => ("GigabitEthernet1", "GigabitEthernet2"),
            Iosxr => ("GigabitEthernet0/0/0/0", "GigabitEthernet0/0/0/1"),
            Nxos => ("Ethernet1/2", "Ethernet1/3"),
            Vyos => ("eth0", "eth1"),
            _ => unreachable!(),
        };
        Self { vendor, wan, lan }
    }

    fn interfaces(&self) -> [(&'static str, &'static str, u8, &'static str); 2] {
        [
            (self.wan, "203.0.113.1", 29, "01"),
            (self.lan, "192.0.2.1", 24, "02"),
        ]
    }

    fn neighbours(&self) -> [(&'static str, &'static str, &'static str); 4] {
        [
            (self.wan, PRIMARY, "22"),
            (self.wan, EMPTY, "23"),
            (self.wan, BACKUP, "24"),
            (self.lan, "192.0.2.7", "07"),
        ]
    }

    fn cisco(&self, t: &Logged) {
        let xr = self.vendor == Iosxr;
        let mut config = String::from("hostname r1\n");
        let mut interfaces = String::new();
        let mut rib = String::from(if xr {
            "VRF: default\n"
        } else {
            "Codes: L - local, C - connected, S - static, B - BGP\n"
        });
        rib.push_str("Gateway of last resort is 203.0.113.2 to network 0.0.0.0\n\n");
        let age = if xr { "1d00h, " } else { "" };
        for (port, ip, mask, mac) in self.interfaces() {
            let proto = if xr { "ipv4" } else { "ip" };
            let last = if mask == 29 { 248 } else { 0 };
            config.push_str(&format!(
                "interface {port}\n {proto} address {ip} 255.255.255.{last}\n!\n"
            ));
            let mtu = if xr { 1514 } else { 1500 };
            interfaces.push_str(&format!(
                "{port} is up, line protocol is up
  Hardware is GigabitEthernet, address is 0000.5e00.53{mac} (bia 0000.5e00.53{mac})
  Internet address is {ip}/{mask}
  MTU {mtu} bytes, BW 1000000 Kbit
  Encapsulation ARPA,
"
            ));
            let net = ip.strip_suffix('1').unwrap();
            rib.push_str(&format!("C    {net}0/{mask} is directly connected, {age}{port}\nL    {ip}/32 is directly connected, {age}{port}\n"));
        }
        rib.push_str(&format!(
            "S*   0.0.0.0/0 [1/0] via {PRIMARY}, 1d00h
               [1/0] via {BACKUP}, 1d00h
S    198.51.100.0/24 is directly connected, {age}Null0
B    {LEFT} [20/0] via {PRIMARY}, 1d00h
B    {RIGHT} [20/0] via {PRIMARY}, 1d00h
"
        ));
        config.push_str(if xr {
            "router static
 address-family ipv4 unicast
  0.0.0.0/0 203.0.113.2
  0.0.0.0/0 203.0.113.4
  198.51.100.0/24 Null0
 !
!
route-policy ACCEPT
  pass
end-policy
!
route-policy BLOCK
  drop
end-policy
!
router bgp 64501
 bgp router-id 192.0.2.1
 address-family ipv4 unicast
 !
"
        } else {
            "ip route 0.0.0.0 0.0.0.0 203.0.113.2
ip route 0.0.0.0 0.0.0.0 203.0.113.4
ip route 198.51.100.0 255.255.255.0 Null0
!
route-map BLOCK deny 10
!
router bgp 64501
 bgp router-id 192.0.2.1
"
        });
        for (peer, asn) in PEERS {
            if xr {
                config.push_str(&format!(
                    " neighbor {peer}
  remote-as {asn}
  address-family ipv4 unicast
   route-policy ACCEPT in
   route-policy BLOCK out
   soft-reconfiguration inbound always
  !
 !
"
                ));
            } else {
                config.push_str(&format!(" neighbor {peer} remote-as {asn}\n neighbor {peer} soft-reconfiguration inbound\n neighbor {peer} route-map BLOCK out\n"));
            }
        }
        config.push_str("!\nend\n");
        let mut arp = String::from(if xr {
            "-------------------------------------------------------------------------------\n0/0/CPU0\n-------------------------------------------------------------------------------\nAddress         Age        Hardware Addr   State      Type  Interface\n"
        } else {
            "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
        });
        for (port, ip, mac) in self.neighbours() {
            if xr {
                let name = port.replace("GigabitEthernet", "Gi");
                arp.push_str(&format!(
                    "{ip:<15} 00:01:02   0000.5e00.53{mac}  Dynamic    ARPA  {name}\n"
                ));
            } else {
                arp.push_str(&format!(
                    "Internet  {ip:<15}         12   0000.5e00.53{mac}  ARPA   {port}\n"
                ));
            }
        }
        t.reply("show running-config", &config);
        t.reply("show interfaces", &interfaces);
        if xr {
            t.reply("show arp vrf all", &arp);
            t.reply("show route vrf all ipv4", &rib);
        } else {
            t.reply("show ip arp", &arp);
            t.reply("show ip route", &rib);
            t.reply("show ip route vrf *", &rib);
        }
    }

    fn nxos(&self, t: &Logged) {
        let mut config = String::from("hostname r1\nfeature bgp\n");
        let ports=self.interfaces().map(|(port,ip,len,mac)| {
            config.push_str(&format!("interface {port}\n  no switchport\n  ip address {ip}/{len}\n  no shutdown\n"));
            json!({"interface":port,"state":"up","admin_state":"up","eth_mode":"routed",
                "eth_ip_addr":ip,"eth_ip_mask":len,"eth_mtu":"1500","eth_hw_addr":format!("0000.5e00.53{mac}")})
        });
        config.push_str(
            "ip route 0.0.0.0/0 203.0.113.2
ip route 0.0.0.0/0 203.0.113.4
ip route 198.51.100.0/24 Null0
route-map BLOCK deny 10
router bgp 64501
  router-id 192.0.2.1
  address-family ipv4 unicast
",
        );
        for (peer, asn) in PEERS {
            config.push_str(&format!("  neighbor {peer}\n    remote-as {asn}\n    address-family ipv4 unicast\n      route-map BLOCK out\n      soft-reconfiguration inbound always\n"));
        }
        let arp=self.neighbours().map(|(port,ip,mac)|json!({"intf-out":port,"ip-addr-out":ip,"mac":format!("0000.5e00.53{mac}"),"time-stamp":"00:01:02"}));
        let path = |port: &str, protocol: &str, distance: &str, hop: Option<&str>| {
            let mut value = json!({"ifname":port,"clientname":protocol,"pref":distance,"ubest":"true","metric":"0"});
            if let Some(hop) = hop {
                value["ipnexthop"] = json!(hop);
            }
            value
        };
        let row = |prefix: &str, paths: Vec<Value>| json!({"ipprefix":prefix,"ucast-nhops":paths.len().to_string(),"TABLE_path":{"ROW_path":paths}});
        let prefixes = [
            row("203.0.113.0/29", vec![path(self.wan, "direct", "0", None)]),
            row("203.0.113.1/32", vec![path(self.wan, "local", "0", None)]),
            row("192.0.2.0/24", vec![path(self.lan, "direct", "0", None)]),
            row("192.0.2.1/32", vec![path(self.lan, "local", "0", None)]),
            row(
                "0.0.0.0/0",
                vec![
                    path(self.wan, "static", "1", Some(PRIMARY)),
                    path(self.wan, "static", "1", Some(BACKUP)),
                ],
            ),
            row("198.51.100.0/24", vec![path("Null0", "static", "1", None)]),
            row(LEFT, vec![path(self.wan, "bgp-64501", "20", Some(PRIMARY))]),
            row(
                RIGHT,
                vec![path(self.wan, "bgp-64501", "20", Some(PRIMARY))],
            ),
        ];
        let family = json!({"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":prefixes}});
        t.reply("show running-config", &config);
        t.reply(
            "show interface | json",
            &json!({"TABLE_interface":{"ROW_interface":ports}}).to_string(),
        );
        t.reply("show ip arp vrf all | json",&json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_adj":{"ROW_adj":arp}}]}}).to_string());
        t.reply("show ip route vrf all | json",&json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":[family]}}]}}).to_string());
    }

    fn vyos(&self, t: &Logged) {
        let mut config = json!({
            "interfaces":{"ethernet":{"eth0":{"address":["203.0.113.1/29"]},"eth1":{"address":["192.0.2.1/24"]}}},
            "policy":{"route-map":{"BLOCK":{"rule":{"10":{"action":"deny"}}}}},
            "protocols":{
                "static":{"route":{
                    "0.0.0.0/0":{"next-hop":{(PRIMARY):{},(BACKUP):{}}},
                    "198.51.100.0/24":{"blackhole":{}}
                }},
                "bgp":{"system-as":"64501","parameters":{"router-id":"192.0.2.1"},"neighbor":{}}
            }
        });
        for (peer, asn) in PEERS {
            config["protocols"]["bgp"]["neighbor"][peer] = json!({"remote-as":asn,"address-family":{"ipv4-unicast":{"route-map":{"export":"BLOCK"},"soft-reconfiguration":{"inbound":{}}}}});
        }
        let ports=self.interfaces().map(|(p,_,_,mac)|json!({"ifname":p,"ifindex":if p=="eth0"{2}else{3},"flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP","address":format!("00:00:5e:00:53:{mac}")}));
        let addresses=self.interfaces().map(|(p,ip,len,_)|json!({"ifname":p,"addr_info":[{"family":"inet","local":ip,"prefixlen":len}]}));
        let arp=self.neighbours().map(|(p,ip,mac)|json!({"dst":ip,"dev":p,"lladdr":format!("00:00:5e:00:53:{mac}"),"state":["REACHABLE"]}));
        let direct = |p: &str| json!([{"protocol":"connected","selected":true,"distance":0,"metric":0,"nexthops":[{"directlyConnected":true,"interfaceName":p,"active":true}]}]);
        let hop = |ip: &str| json!({"ip":ip,"interfaceName":"eth0","active":true,"fib":true});
        let learned = json!([{"protocol":"bgp","selected":true,"distance":20,"metric":0,"nexthops":[hop(PRIMARY)]}]);
        let rib = json!({"default":{
            "203.0.113.0/29":direct("eth0"),"192.0.2.0/24":direct("eth1"),
            "0.0.0.0/0":[{"protocol":"static","selected":true,"distance":1,"metric":0,"nexthops":[hop(PRIMARY),hop(BACKUP)]}],
            "198.51.100.0/24":[{"protocol":"static","selected":true,"distance":1,"metric":0,"nexthops":[{"fib":true,"active":true,"blackhole":true}]}],
            (LEFT):learned,(RIGHT):learned
        }});
        for s in base(Vyos) {
            let answer = match s.name {
                "config" => config.to_string(),
                "links" => json!(ports).to_string(),
                "addresses" => json!(addresses).to_string(),
                "neighbours" => json!(arp).to_string(),
                "routes_ipv4" => rib.to_string(),
                "routes_ipv6" => "{}".to_owned(),
                _ => continue,
            };
            t.reply(&s.command, &answer);
        }
    }
}

const VTY: &str = "PATH=/usr/sbin:/sbin:/usr/bin:/bin vtysh";

impl Router {
    fn summary(&self, backup: Backup) -> String {
        let count = |peer: &str| backup.offers(peer).len();
        match self.vendor {
            Nxos => {
                let neighbors = PEERS.map(
                    |(peer, asn)| json!({"neighbor-id":peer,"remoteas":asn,"state":"Established"}),
                );
                json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","local-as":"64501","router-id":"192.0.2.1",
                    "TABLE_neighbor":{"ROW_neighbor":neighbors}}]}}).to_string()
            }
            Vyos => {
                let mut peers = json!({});
                for (peer, asn) in PEERS {
                    peers[peer] = json!({"remoteAs":asn.parse::<u32>().unwrap(),"localAs":64501,"state":"Established","pfxRcd":count(peer),"pfxSnt":0});
                }
                json!({"default":{"ipv4Unicast":{"routerId":"192.0.2.1","as":64501,"vrfName":"default","peerCount":3,"peers":peers}}}).to_string()
            }
            Iosxe | Iosxr => {
                let mut s =
                    String::from("BGP router identifier 192.0.2.1, local AS number 64501\n");
                let speaker = if self.vendor == Iosxr {
                    s.push_str("Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd\n");
                    0
                } else {
                    s.push_str("Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n");
                    4
                };
                for (peer, asn) in PEERS {
                    s.push_str(&format!("{peer:<16}{speaker}       {asn}    1201    1199       12    0    0 1d02h          {}\n",count(peer)));
                }
                s
            }
            _ => unreachable!(),
        }
    }

    fn direction(&self, peer: &str, direction: Direction) -> String {
        let word = match direction {
            Direction::Received => "received-routes",
            Direction::Accepted => "routes",
            Direction::Advertised => "advertised-routes",
        };
        match self.vendor {
            Iosxe => format!("show ip bgp neighbors {peer} {word}"),
            Iosxr => {
                let tail = if direction == Direction::Received {
                    "received routes"
                } else {
                    word
                };
                format!("show bgp neighbors {peer} {tail}")
            }
            Nxos => format!("show bgp ipv4 unicast neighbors {peer} {word} | json"),
            Vyos => format!(r#"{VTY} -c "show bgp ipv4 unicast neighbors {peer} {word} json""#),
            _ => unreachable!(),
        }
    }

    fn table(&self, peer: &str, direction: Direction, prefixes: &[&str]) -> String {
        let n = prefixes.len();
        let best = peer == PRIMARY && direction == Direction::Accepted;
        let path = if peer == PRIMARY {
            "64502"
        } else {
            "64504 64604"
        };
        match self.vendor {
            Iosxe | Iosxr => {
                let xr = self.vendor == Iosxr;
                let mut out = String::from(if xr {
                    "   Network            Next Hop            Metric LocPrf Weight Path\n"
                } else {
                    "     Network          Next Hop            Metric LocPrf Weight Path\n"
                });
                let status = if best { "*>" } else { "* " };
                for prefix in prefixes {
                    if xr {
                        out.push_str(&format!("{status} {prefix:<19}"));
                    } else {
                        out.push_str(&format!(" {status}  {prefix}\n                      "));
                    }
                    out.push_str(&format!("{peer:<20}{:>6}{:>14} {path} i\n", 0, 0));
                }
                if xr {
                    out.push_str(&format!("Processed {n} prefixes, {n} paths\n"));
                } else {
                    out.push_str(&format!("Total number of prefixes {n}\n"));
                }
                out
            }
            Nxos => {
                if n == 0 {
                    return "{}".to_owned();
                }
                let row = json!({"ipnexthop":peer,"best":best.to_string(),"pathvalid":"true","aspath":path,"origin":"i","metric":"0","weight":"0","pathnr":"0"});
                let entries = prefixes
                    .iter()
                    .map(|prefix| json!({"ipprefix":prefix,"TABLE_path":{"ROW_path":[row]}}))
                    .collect::<Vec<_>>();
                let safi = json!({"safi":"1","TABLE_prefix":{"ROW_prefix":entries}});
                let afi = json!({"afi":"1","TABLE_safi":{"ROW_safi":[safi]}});
                json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_afi":{"ROW_afi":[afi]}}]}}).to_string()
            }
            Vyos => {
                let mut entries = json!({});
                for &prefix in prefixes {
                    let mut row =
                        json!({"network":prefix,"path":path,"origin":"IGP","metric":0,"weight":0});
                    entries[prefix] = if direction == Direction::Accepted {
                        row["nexthops"] = json!([{"ip":peer}]);
                        row["valid"] = json!(true);
                        row["bestpath"] = json!(best);
                        json!([row])
                    } else {
                        row["nextHop"] = json!(peer);
                        row
                    };
                }
                match direction {
                    Direction::Received => json!({"receivedRoutes":entries,"totalPrefixCounter":n}),
                    Direction::Accepted => json!({"routes":entries,"numRoutes":n}),
                    Direction::Advertised => {
                        json!({"advertisedRoutes":entries,"totalPrefixCounter":n})
                    }
                }
                .to_string()
            }
            _ => unreachable!(),
        }
    }

    fn read_plan(&self, t: &Logged, backup: Backup) -> Vec<String> {
        let (summary, detail) = match self.vendor {
            Nxos => (
                "show bgp sessions vrf all | json",
                "show bgp vrf all neighbors | json",
            ),
            Iosxe => ("show ip bgp summary", "show bgp all neighbors"),
            Iosxr => ("show bgp summary", "show bgp neighbors"),
            Vyos => (
                r#"PATH=/usr/sbin:/sbin:/usr/bin:/bin vtysh -c "show bgp vrf all summary json""#,
                r#"PATH=/usr/sbin:/sbin:/usr/bin:/bin vtysh -c "show ip bgp vrf all neighbors json""#,
            ),
            _ => unreachable!(),
        };
        t.reply(summary, &self.summary(backup));
        // A site may allow tables without exposing the detail form.
        t.fail(detail, TransportError::Command("detail refused".into()));
        let mut plan = vec![summary.to_string(), detail.to_string()];
        if matches!(self.vendor, Iosxe | Iosxr) {
            plan.push("show bgp ipv6 unicast summary".into());
        }
        if self.vendor == Iosxr {
            plan.push("show bgp vrf all neighbors".into());
        }
        for (peer, _) in PEERS {
            for direction in Direction::ALL {
                let cmd = self.direction(peer, direction);
                if backup == Backup::Lost && peer == BACKUP && direction != Direction::Advertised {
                    t.fail(&cmd, TransportError::Command("read failed".into()));
                } else {
                    let prefixes = if direction == Direction::Advertised {
                        &[][..]
                    } else {
                        backup.offers(peer)
                    };
                    t.reply(&cmd, &self.table(peer, direction, prefixes));
                }
                plan.push(cmd);
            }
        }
        plan
    }
}

impl Router {
    fn check_capture(&self, c: &Collector, backup: Backup) -> u64 {
        use rsim_routing::bgp::AsPath;
        let snap = c.store().latest().unwrap().unwrap();
        let d = &snap.devices["r1"];
        assert_eq!(d.capture_bgp, Some(CaptureBgp::All));
        let routes = d.section(bgp::ROUTES).unwrap();
        assert_eq!(routes.status, SectionStatus::Fresh);
        let bytes = c.store().read_blob(&routes.blob.unwrap()).unwrap();
        let file = "r1/bgp_routes";
        let tables = bgp_routes::read(self.vendor.name(), Read::Fresh(&bytes, file));
        assert_eq!(tables.len(), 9, "{tables:?}");
        for (peer, _) in PEERS {
            let addr = peer.parse::<std::net::IpAddr>().unwrap();
            for direction in Direction::ALL {
                let table = tables
                    .iter()
                    .find(|t| t.peer == addr && t.vrf == "default" && t.direction == direction)
                    .unwrap();
                if peer == BACKUP && backup == Backup::Lost && direction != Direction::Advertised {
                    assert_eq!(table.outcome, Outcome::Failed);
                    assert!(table.rows.is_empty());
                    continue;
                }
                let prefixes = if direction == Direction::Advertised {
                    &[][..]
                } else {
                    backup.offers(peer)
                };
                assert_eq!(
                    table.outcome,
                    if prefixes.is_empty() {
                        Outcome::CompleteEmpty
                    } else {
                        Outcome::Complete
                    },
                    "{table:?}"
                );
                let mut actual = table
                    .rows
                    .iter()
                    .map(|row| row.prefix.to_string())
                    .collect::<Vec<_>>();
                actual.sort();
                assert_eq!(actual, prefixes);
                for row in &table.rows {
                    assert_eq!(row.next_hop, Some(addr));
                    assert_eq!(
                        row.as_path,
                        Some(AsPath::sequence(if peer == PRIMARY {
                            &[64502]
                        } else {
                            &[64504, 64604]
                        }))
                    );
                    assert!(row.span.file.starts_with(file));
                    assert_eq!(row.span.is_row(), matches!(self.vendor, Nxos | Vyos));
                    if !row.span.is_row() {
                        assert!(
                            String::from_utf8_lossy(&bytes)
                                .lines()
                                .nth(row.span.first_line as usize - 1)
                                .unwrap()
                                .contains(&row.prefix.to_string())
                        );
                    }
                }
            }
        }
        snap.manifest.cycle
    }

    fn check_table(&self, t: &Loaded, backup: Backup) {
        let table = rsim_cli::tables::show("lab", t, "bgp-sessions", &Default::default()).unwrap();
        let col = |key| table.columns.iter().position(|k| k == key).unwrap();
        assert_eq!(table.rows.len(), 3, "{:?}", table.rows);
        for (peer, _) in PEERS {
            let row = table.rows.iter().find(|r| r[col("peer")] == peer).unwrap();
            assert_eq!(row[col("device")], "r1");
            assert_eq!(row[col("vrf")], "default");
            assert_eq!(row[col("established")], true, "{row:?}");
            assert_eq!(row[col("route_capture_mode")], "all");
            assert_eq!(row[col("route_section")], "fresh");
            let count = backup.offers(peer).len();
            if self.vendor == Nxos {
                // show bgp sessions reports state, without a prefix count.
                assert!(row[col("prefixes_received")].is_null());
            } else {
                assert_eq!(row[col("prefixes_received")], count, "{row:?}");
            }
            let inbound = if peer == BACKUP && backup == Backup::Lost {
                "failed".to_owned()
            } else if count == 0 {
                "complete-empty 0".to_owned()
            } else {
                format!("complete {count}")
            };
            let commands = row[col("route_commands")].as_array().unwrap();
            assert_eq!(commands.len(), 3);
            for text in [
                format!("ipv4-unicast received-routes {inbound}"),
                format!("ipv4-unicast routes {inbound}"),
                "ipv4-unicast advertised-routes complete-empty 0".to_owned(),
            ] {
                assert!(commands.contains(&json!(text)), "{peer} {commands:?}");
            }
            let spans = row[col("provenance")].to_string();
            for section in ["bgp_sessions", "bgp_routes"] {
                assert!(spans.contains(&format!("r1/{section}@")), "{spans}");
            }
        }
    }

    fn query(&self, t: &Loaded, src: &str, dst: &str, ingress: &str) -> Answer {
        let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        let q = Query::path(&t.twin, &h).with_ingress("r1", ingress);
        let answer = Executor::new(&t.twin).run(&q).unwrap();
        assert_eq!(
            answer.branch_count(),
            1,
            "{} {src} {dst} {answer:?}",
            self.vendor
        );
        delta::assert_reply_coverage(&answer);
        answer
    }

    fn via(&self, answer: &Answer, expected: Decision) {
        assert_eq!(answer.branch_count(), 1);
        let b = answer.branches().next().unwrap();
        let route = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "r1/route")
            .unwrap();
        match expected {
            Decision::Via(ip) => {
                assert!(
                    route.reason.detail.contains(&format!("via {ip}")),
                    "{route:?}"
                );
                assert!(
                    matches!(b.verdict,Verdict::Exit(e) if e.device.as_str()=="r1" && e.interface.as_str()==self.wan),
                    "{b:?}"
                );
                let mac = if ip == PRIMARY {
                    "00:00:5e:00:53:22"
                } else {
                    "00:00:5e:00:53:24"
                };
                assert_eq!(
                    b.packets.witness().unwrap().current.dst_mac,
                    Known(mac.parse().unwrap())
                );
                let hop = b
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "r1/nexthop")
                    .unwrap();
                let section = if matches!(self.vendor, Vyos | Nxos) {
                    "/neighbours@"
                } else {
                    "/arp@"
                };
                assert!(
                    hop.provenance.iter().any(|s| s.file.contains(section)),
                    "{hop:?}"
                );
            }
            Decision::Missing => {
                assert!(
                    matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(BACKUP)),
                    "{b:?}"
                );
                assert!(!route.reason.detail.contains(EMPTY), "{route:?}");
            }
            Decision::Discard => assert!(
                matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::NullRoute),
                "{b:?}"
            ),
        }
        assert!(answer.reply_for(&b).is_none());
    }

    fn traffic(&self, t: &Loaded, right: Decision) -> Vec<Answer> {
        let mut cases = Vec::new();
        for (dst, expected) in [
            ("198.51.100.130", right),
            ("198.51.100.70", Decision::Via(PRIMARY)),
        ] {
            let a = self.query(t, "192.0.2.7", dst, self.lan);
            self.via(&a, expected);
            cases.push(a);

            // The same lookup now belongs to the reply. The SYN always
            // reaches r1 independently of the external path back to dst.
            let a = self.query(t, dst, "192.0.2.1", self.wan);
            assert!(
                matches!(a.verdict(),Some(Verdict::Deliver(Destination::Device(id))) if id.as_str()=="r1"),
                "{a:?}"
            );
            let back = a.reply_of(0).unwrap();
            self.via(back, expected);
            check_reply(back, dst);
            cases.push(a);
        }
        let local = self.query(t, "192.0.2.7", "192.0.2.1", self.lan);
        assert!(
            matches!(local.verdict(),Some(Verdict::Deliver(Destination::Device(id))) if id.as_str()=="r1")
        );
        let reply = local.reply_of(0).unwrap();
        assert_eq!(reply.branch_count(), 1);
        let b = reply.branches().next().unwrap();
        assert!(
            matches!(b.verdict, Verdict::Deliver(Destination::Endpoint(_))),
            "{b:?}"
        );
        assert_eq!(reply.runs[b.run].return_target(b.end), ReturnTarget::Sender);
        assert_eq!(
            b.packets.witness().unwrap().current.dst_mac,
            Known("00:00:5e:00:53:07".parse().unwrap())
        );
        check_reply(reply, "192.0.2.7");
        cases.push(local);
        cases
    }

    fn replay(&self, folder: &str, cycle: u64, backup: Backup) {
        let base = load_for_changes(folder, Some(cycle)).unwrap();
        self.check_table(&base, backup);
        let ordinary = self.traffic(&base, Decision::Via(PRIMARY));
        let layers =
            [
                Layer::parse("external-route withdraw r1 default 203.0.113.2 198.51.100.128/25")
                    .unwrap(),
            ];
        let full = load_store_at(folder, Some(cycle), &layers).unwrap();
        let held = load_on(&base, folder, &layers, None).unwrap();
        let expected = match backup {
            Backup::Right => Decision::Via(BACKUP),
            Backup::Lost => Decision::Missing,
            Backup::Left | Backup::Empty => Decision::Discard,
        };
        // An edit to one offer leaves the observed commands unchanged.
        self.check_table(&full, backup);
        self.check_table(&held, backup);
        let compare = |a: Vec<Answer>, b: Vec<Answer>| {
            assert_eq!(a.len(), b.len());
            for (fresh, cached) in a.iter().zip(&b) {
                delta::same_path(fresh, cached);
            }
        };
        compare(self.traffic(&full, expected), self.traffic(&held, expected));
        let restored = load_store_at(folder, Some(cycle), &[]).unwrap();
        compare(self.traffic(&restored, Decision::Via(PRIMARY)), ordinary);
    }
}

#[derive(Clone, Copy, Debug)]
enum Decision {
    Via(&'static str),
    Missing,
    Discard,
}

fn check_reply(reply: &Answer, recipient: &str) {
    let h = reply
        .branches()
        .next()
        .unwrap()
        .packets
        .witness()
        .unwrap()
        .current;
    assert_eq!(
        (h.src_ip, h.src_port, h.dst_ip, h.dst_port, h.tcp_flags),
        (
            Known("192.0.2.1".parse().unwrap()),
            Known(443),
            Known(recipient.parse().unwrap()),
            Known(40000),
            Known(18)
        )
    );
}

// ARP on a routed port proves a MAC, not the sender's attachment.
// Locate the sender by the access switch's LLDP and forwarding table.
fn access_switch(t: &Logged, lan: &str) -> Device {
    let mut access = device(Nxos, CaptureBgp::Off);
    access.id = "access".into();
    access.address = "192.0.2.11".into();
    let reply = |cmd, text: String| t.fake.reply("access", cmd, Ok(text.into_bytes()));
    reply("show version | json", "{}".into());
    let mut config = "hostname access\nvlan 10\n".to_string();
    let ports = [1,2].map(|n| {
        let name=format!("Ethernet1/{n}");
        config.push_str(&format!("interface {name}\n  switchport\n  switchport mode access\n  switchport access vlan 10\n  no shutdown\n"));
        json!({"interface":name,"state":"up","admin_state":"up","eth_mode":"access",
               "eth_mtu":"1500","eth_hw_addr":format!("0000.5e00.53b{n}")})
    });
    config.push_str("interface Vlan10\n  no shutdown\n  ip address 192.0.2.254/24\n");
    let mut ports = Vec::from(ports);
    ports.push(json!({"interface":"Vlan10","state":"up","admin_state":"up","eth_ip_addr":"192.0.2.254","eth_ip_mask":24,"eth_hw_addr":"0000.5e00.53fe"}));
    reply("show ip arp vrf all | json",json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_adj":{"ROW_adj":[
        {"intf-out":"Vlan10","ip-addr-out":"192.0.2.7","mac":"0000.5e00.5307","time-stamp":"00:01:02"}]}}]}}).to_string());
    reply("show ip route vrf all | json",json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":[{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":[
        {"ipprefix":"192.0.2.0/24","ucast-nhops":"1","TABLE_path":{"ROW_path":[{"ifname":"Vlan10","clientname":"direct","pref":"0","ubest":"true","metric":"0"}]}},
        {"ipprefix":"192.0.2.254/32","ucast-nhops":"1","TABLE_path":{"ROW_path":[{"ifname":"Vlan10","clientname":"local","pref":"0","ubest":"true","metric":"0"}]}}
    ]}}]}}]}}).to_string());
    reply("show running-config", config);
    reply(
        "show interface | json",
        json!({"TABLE_interface":{"ROW_interface":ports}}).to_string(),
    );
    reply("show vlan | json", json!({"TABLE_vlanbrief":{"ROW_vlanbrief":[
        {"vlanshowbr-vlanid":"10","vlanshowbr-vlanname":"LAN","vlanshowbr-vlanstate":"active","vlanshowbr-shutstate":"noshutdown","vlanshowplist-ifidx":"Ethernet1/1,Ethernet1/2"}]}}).to_string());
    reply("show lldp neighbors detail | json", json!({"TABLE_nbor_detail":{"ROW_nbor_detail":[
        {"l_port_id":"Eth1/1","sys_name":"r1","chassis_id":"0000.5e00.5302","port_id":lan,"ttl":120}]}}).to_string());
    let macs = [(1, "02"), (2, "07")].map(|(n, last)| {
        json!({"disp_mac_addr":format!("0000.5e00.53{last}"),
        "disp_port":format!("Eth1/{n}"),"disp_type":"dynamic","disp_vlan":"10"})
    });
    reply(
        "show mac address-table | json",
        json!({"TABLE_mac_address":{"ROW_mac_address":macs}}).to_string(),
    );
    access
}

async fn scheduled(vendor: Vendor) {
    use Backup::*;
    let r = Router::new(vendor);
    let t = transport(&base(vendor));
    match vendor {
        Iosxe | Iosxr => r.cisco(&t),
        Nxos => r.nxos(&t),
        Vyos => r.vyos(&t),
        _ => unreachable!(),
    }
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let store = Store::open(
        data.join("store"),
        rsim_test_support::fixture_store::keys(&data),
    )
    .unwrap();
    let mut c = Collector::new(
        store,
        Box::new(vec![
            device(vendor, CaptureBgp::All),
            access_switch(&t, r.lan),
        ]),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        Arc::new(TokioClock::new(T0)),
    )
    .unwrap()
    .with_source(source(Nxos, &t))
    .with_source(source(vendor, &t));
    let mut pins = Vec::new();
    for state in [Right, Lost, Left, Empty, Right] {
        let plan = r.read_plan(&t, state);
        t.fake.clear_log();
        let report = c.run_cycle().await.unwrap();
        assert!(
            report.failed.is_empty() && report.snapshot.is_some(),
            "{vendor} {state:?} {report:?}"
        );
        assert!(report.extract_errors.is_empty(), "{report:?}");
        let sent: Vec<_> = t
            .fake
            .log()
            .into_iter()
            .filter_map(|(id, command)| (id == "r1").then_some(command))
            .collect();
        for command in &plan {
            assert_eq!(
                sent.iter().filter(|s| *s == command).count(),
                1,
                "{command} in {sent:?}"
            );
        }
        assert_eq!(
            sent.iter()
                .filter(|s| s.contains(" neighbors 203.0.113."))
                .count(),
            9
        );
        let cycle = r.check_capture(&c, state);
        pins.push((cycle, state));
        tokio::time::advance(Duration::from_secs(60)).await;
    }
    // Read every old pin after the last recovery. No later successful
    // command can resolve which half of the aggregate the lost read held.
    for (cycle, state) in pins {
        r.replay(data.to_str().unwrap(), cycle, state);
    }
}

#[tokio::test(start_paused = true)]
async fn iosxe_withdrawal_with_a_lost_peer_and_an_empty_sibling() {
    scheduled(Iosxe).await
}
#[tokio::test(start_paused = true)]
async fn iosxr_withdrawal_with_a_lost_peer_and_an_empty_sibling() {
    scheduled(Iosxr).await
}
#[tokio::test(start_paused = true)]
async fn nxos_withdrawal_with_a_lost_peer_and_an_empty_sibling() {
    scheduled(Nxos).await
}
#[tokio::test(start_paused = true)]
async fn vyos_withdrawal_with_a_lost_peer_and_an_empty_sibling() {
    scheduled(Vyos).await
}
