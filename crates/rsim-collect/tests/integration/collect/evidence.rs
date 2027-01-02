use super::*;
use rsim_core::{Destination, EndpointId, Header, PROTO_TCP, ReasonCode, Verdict};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::{collected, estate};
use serde_json::{Value, json};

fn site_fixture(section: &str) -> Value {
    let path = format!(
        "{}/../rsim-ingest/tests/fixtures/unifi/{section}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn joined_site() -> Env {
    let router = vyos("r1");
    let controller = site("site1");
    let e = env(vec![router.clone(), controller.clone()], Limits::default());
    for section in ["networks", "wlans", "devices", "clients", "port_profiles"] {
        let mut data = site_fixture(section);
        if section == "clients" {
            // The reported native network conflicts with the active guest WLAN.
            data["data"][1]["network_id"] = json!("n-default");
        }
        set(&e.t, &controller, section, data.to_string().into_bytes());
    }
    let mac = "00:00:5e:00:53:01";
    let connected = |name: &str| json!([{"selected":true,"protocol":"connected","nexthops":[{"interfaceName":name,"active":true}]}]);
    for (name, data) in [
        (
            "config",
            json!({
                "system":{"host-name":"r1"},
                "interfaces":{"ethernet":{
                    "eth0":{"address":["192.0.2.193/27"],"vif":{
                        "10":{"address":["192.0.2.1/26"]},
                        "110":{"address":["192.0.2.65/26"]}
                    }},
                    "eth1":{"address":["198.51.100.1/24"]}
                }}
            }),
        ),
        (
            "links",
            json!([
                {"ifname":"eth0","flags":["UP"],"operstate":"UP","address":mac},
                {"ifname":"eth0.10","link":"eth0","flags":["UP"],"operstate":"UP","address":mac},
                {"ifname":"eth0.110","link":"eth0","flags":["UP"],"operstate":"UP","address":mac},
                {"ifname":"eth1","flags":["UP"],"operstate":"UP","address":"00:00:5e:00:53:02"}
            ]),
        ),
        ("addresses", json!([])),
        (
            "routes_ipv4",
            json!({"default":{
                "192.0.2.0/26":connected("eth0.10"),
                "192.0.2.64/26":connected("eth0.110"),
                "192.0.2.192/27":connected("eth0"),
                "198.51.100.0/24":connected("eth1")
            }}),
        ),
        ("routes_ipv6", json!({"default":{}})),
        ("bgp_sessions", json!({})),
    ] {
        set(&e.t, &router, name, data.to_string().into_bytes());
    }
    e
}

fn query(twin: &Twin, src: &str, dst: &str) -> Answer {
    let header = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(8123)
        .with_tcp_flags(2);
    Executor::new(twin)
        .run(&Query::path(twin, &header))
        .unwrap()
}

fn delivered(answer: &Answer, endpoint: &str, sender: &str) {
    let target = |id: &str| Verdict::Deliver(Destination::Endpoint(EndpointId::new(id)));
    assert_eq!(answer.verdict(), Some(&target(endpoint)));
    assert_eq!(answer.branch_count(), 1);
    assert_eq!(answer.reply_of(0).unwrap().verdict(), Some(&target(sender)));
}

fn check_station(e: &Env, confirmed: bool, resolved: bool) {
    let store = Store::open_read(e.dir.path(), keys()).unwrap();
    let snapshot = store.latest().unwrap().unwrap();
    let data = collected::read(&store, &snapshot, "r1").unwrap();
    let hash = snapshot.devices["r1"]
        .section("neighbours")
        .unwrap()
        .blob
        .unwrap();
    assert_eq!(
        data.neighbours[0].span,
        collected::row_span("r1", "neighbours", &hash.to_string(), 0)
    );
    let twin = estate::build(&store, &snapshot)
        .unwrap()
        .builder
        .build()
        .unwrap();
    let guest = query(&twin, "192.0.2.70", "192.0.2.50");
    let host = twin
        .attachments()
        .iter()
        .find(|a| a.address.to_string() == "192.0.2.70")
        .unwrap();
    assert_eq!(
        host.provenance.contains(&data.neighbours[0].span),
        confirmed
    );
    if confirmed {
        delivered(&guest, "h1-005351", "g1-005352");
    } else {
        assert!(
            matches!(guest.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::UnknownAttribute)
        );
        assert_eq!(
            guest.branches().next().unwrap().steps[0].function.as_str(),
            "ap1/unplaced/g1-005352"
        );
        assert!(guest.reply_of(0).is_none());
    }
    let other = query(&twin, "192.0.2.71", "192.0.2.50");
    delivered(&other, "h1-005351", "g2-005354");
    let direct = query(&twin, "192.0.2.50", "198.51.100.10");
    let branch = direct.branches().next().unwrap();
    let hop = branch
        .steps
        .iter()
        .find(|s| s.function.as_str() == "r1/nexthop")
        .unwrap();
    assert_eq!(
        hop.reason.code == ReasonCode::Resolved,
        resolved,
        "{:?}",
        hop.reason
    );
}

#[tokio::test(start_paused = true)]
async fn ordinary_and_forced_reads_agree_on_wireless_confirmation_and_router_resolution() {
    let mut e = joined_site();
    for (state, confirmed, resolved, changed) in [
        (Some(json!(["REACHABLE"])), true, true, true),
        (Some(json!(["STALE"])), true, true, false),
        (Some(json!(["FAILED"])), false, false, true),
        (Some(json!(["REACHABLE"])), true, true, true),
        (Some(json!(["INCOMPLETE"])), false, false, true),
        (None, false, true, true),
        (Some(json!("bad state")), false, true, false),
        (Some(json!(["PROBE"])), true, true, true),
    ] {
        let mut rows = json!([
            {"dev":"eth0.110","dst":"192.0.2.70","lladdr":"00:00:5e:00:53:52"},
            {"dev":"eth1","dst":"198.51.100.10","lladdr":"00:00:5e:00:53:20"},
            {"dev":"eth0.110","dst":"192.0.2.71","lladdr":"00:00:5e:00:53:54","state":["STALE"]},
            {"dev":"eth0.10","dst":"192.0.2.50","lladdr":"00:00:5e:00:53:51","state":["REACHABLE"]}
        ]);
        if let Some(state) = state {
            rows[0]["state"] = state.clone();
            rows[1]["state"] = state;
        }
        set(
            &e.t,
            &e.devices[0],
            "neighbours",
            rows.to_string().into_bytes(),
        );
        tokio::time::advance(MINUTE).await;
        let report = e.c.run_cycle().await.unwrap();
        assert!(report.extract_errors.is_empty(), "{report:?}");
        assert_eq!(report.snapshot.is_some(), changed);
        assert_eq!(!report.changed.is_empty(), changed);
        check_station(&e, confirmed, resolved);
        let before = e.t.log().len();
        let prior = latest(&e).manifest.cycle;
        e.c.request(vec!["r1".into()]);
        let forced = e.c.run_cycle().await.unwrap();
        assert_eq!(forced.due, 1);
        assert!(
            forced.failed.is_empty() && forced.extract_errors.is_empty(),
            "{forced:?}"
        );
        assert!(forced.changed.is_empty());
        let command = command(&e.devices[0], "neighbours");
        let log = e.t.log();
        assert_eq!(
            log[before..]
                .iter()
                .filter(|(id, cmd)| id == "r1" && *cmd == command)
                .count(),
            1
        );
        let snap = latest(&e);
        let evidence = snap.devices["r1"].section("neighbours").unwrap();
        assert_eq!(evidence.status, SectionStatus::Fresh);
        assert_eq!(
            e.c.store().read_blob(&evidence.blob.unwrap()).unwrap(),
            rows.to_string().as_bytes()
        );
        if !changed {
            assert!(
                forced.snapshot.is_some_and(|cycle| cycle > prior),
                "{forced:?}"
            );
        }
        check_station(&e, confirmed, resolved);
    }
}

#[tokio::test(start_paused = true)]
async fn failed_site_sections_keep_the_last_valid_rows_until_an_authoritative_empty_read() {
    let d = site("site-a");
    let mut e = env(vec![d.clone()], Limits::default());
    let sections = rsim_collect::unifi::sections("default");
    const VALID: &str = r#"{"meta":{"rc":"ok"},"data":[{"mac":"00:00:5e:00:53:11"}]}"#;
    for (body, failed) in [
        (VALID, false),
        (r#"{"meta":{"rc":"error"},"data":[]}"#, true),
        (r#"{"error":"unavailable","data":[]}"#, true),
        (r#"{"meta":{"rc":"ok"},"data":[]}"#, false),
    ] {
        for spec in &sections {
            set(&e.t, &d, spec.name, body.as_bytes().to_vec());
        }
        tokio::time::advance(MINUTE).await;
        e.c.request([d.id.clone()]);
        e.c.run_cycle().await.unwrap();
        let snap = latest(&e);
        let device = &snap.devices["site-a"];
        let expected = if failed || body == VALID {
            vec![row(&[
                "00:00:5e:00:53:11",
                "-",
                "-",
                "-",
                "-",
                "false",
                "-",
                "-",
                "-",
            ])]
        } else {
            vec![]
        };
        let all =
            e.c.store()
                .read_table(&snap, table("clients").unwrap())
                .unwrap();
        let actual: Vec<_> = all
            .iter()
            .flat_map(|(id, b)| {
                assert_eq!(id, "site-a");
                text(b, table("clients").unwrap())
            })
            .collect();
        assert_eq!(actual, expected, "{body}");
        for spec in &sections {
            let item = device.section(spec.name).unwrap();
            let bytes = e.c.store().read_blob(&item.blob.unwrap()).unwrap();
            if failed {
                assert!(
                    matches!(item.status, SectionStatus::Old { .. }),
                    "{}",
                    spec.name
                );
                assert_eq!(bytes, VALID.as_bytes(), "{}", spec.name);
            } else {
                assert_eq!(item.status, SectionStatus::Fresh, "{}", spec.name);
                assert_eq!(bytes, body.as_bytes());
            }
        }
    }
}

/// AP1 and AP2 have identical WLANs and distinct switch uplinks. A
/// current station row selects exactly one of the two, including for the
/// return traffic. A port profile read is irrelevant on these ports.
#[tokio::test(start_paused = true)]
async fn station_moves_follow_the_current_ap_through_partial_site_refreshes() {
    let mut e = joined_site();
    let controller = site("site1");
    let mut devices = site_fixture("devices");
    let switch = &mut devices["data"][0]["port_table"];
    let mut uplink = switch[2].clone();
    uplink["port_idx"] = json!(5);
    switch.as_array_mut().unwrap().push(uplink);
    let mut ap = devices["data"][1].clone();
    ap["name"] = json!("ap2");
    ap["mac"] = json!("00:00:5e:00:53:b2");
    ap["ip"] = json!("198.51.100.13");
    ap["uplink"]["uplink_remote_port"] = json!(5);
    devices["data"].as_array_mut().unwrap().push(ap);
    set(
        &e.t,
        &controller,
        "devices",
        devices.to_string().into_bytes(),
    );
    let neighbours = json!([
        {"dev":"eth0.110","dst":"192.0.2.70","lladdr":"00:00:5e:00:53:52","state":["REACHABLE"]},
        {"dev":"eth0.110","dst":"192.0.2.71","lladdr":"00:00:5e:00:53:54","state":["REACHABLE"]},
        {"dev":"eth0.10","dst":"192.0.2.50","lladdr":"00:00:5e:00:53:51","state":["REACHABLE"]},
        {"dev":"eth1","dst":"198.51.100.10","lladdr":"00:00:5e:00:53:20","state":["REACHABLE"]}
    ]);
    let mut clients = site_fixture("clients");
    clients["data"][1]["network_id"] = json!("n-default");
    let mut first = None;
    for (number, missing, guest, arp) in [
        (1, None, false, true),
        (2, Some("port_profiles"), false, true),
        (1, Some("wlans"), false, true),
        (2, Some("wlans"), false, true),
        (2, Some("wlans"), false, false),
        (2, Some("wlans"), false, true),
        (2, None, false, true),
        (2, None, true, true),
        (1, None, false, true),
    ] {
        e.t.clear_log();
        let mut current = neighbours.clone();
        if !arp {
            current.as_array_mut().unwrap().remove(0);
        }
        set(
            &e.t,
            &e.devices[0],
            "neighbours",
            current.to_string().into_bytes(),
        );
        let ap_mac = format!("00:00:5e:00:53:b{number}");
        clients["data"][1]["ap_mac"] = json!(ap_mac);
        set(
            &e.t,
            &controller,
            "clients",
            clients.to_string().into_bytes(),
        );
        for section in ["port_profiles", "wlans"] {
            let mut data = site_fixture(section);
            if missing == Some(section) {
                data = json!({"meta":{"rc":"error"},"data":[]});
            } else if guest && section == "wlans" {
                data["data"][0]["is_guest"] = json!(true);
            }
            set(&e.t, &controller, section, data.to_string().into_bytes());
        }
        tokio::time::advance(MINUTE).await;
        assert!(e.c.run_cycle().await.unwrap().snapshot.is_some());
        for path in [
            "stat/device",
            "stat/sta",
            "rest/networkconf",
            "rest/wlanconf",
            "rest/portconf",
        ] {
            assert!(e.t.log().contains(&(
                "site1".into(),
                format!("/proxy/network/api/s/default/{path}")
            )));
        }
        assert!(
            e.t.log()
                .iter()
                .any(|(device, cmd)| device == "r1" && cmd.ends_with("ip -j neigh show"))
        );
        let snap = latest(&e);
        let manifest = &snap.devices["site1"];
        for section in ["devices", "clients", "networks", "wlans", "port_profiles"] {
            let status = &manifest.section(section).unwrap().status;
            if missing == Some(section) {
                assert!(
                    matches!(status, SectionStatus::Old { .. }),
                    "{section} {status:?}"
                );
            } else {
                assert_eq!(status, &SectionStatus::Fresh, "{section}");
            }
        }
        let client_rows = rows(&e, table("clients").unwrap(), "site1");
        for (mac, ap) in [
            ("00:00:5e:00:53:52", ap_mac.as_str()),
            ("00:00:5e:00:53:54", "00:00:5e:00:53:b1"),
        ] {
            let matches: Vec<_> = client_rows.iter().filter(|row| row[0] == mac).collect();
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0][6], ap);
        }
        let twin = estate::build(e.c.store(), &snap)
            .unwrap()
            .builder
            .build()
            .unwrap();
        let hash = snap.devices["r1"]
            .section("neighbours")
            .unwrap()
            .blob
            .unwrap()
            .to_string();
        let row = |section: &str, n: u32| {
            let hash = manifest.section(section).unwrap().blob.unwrap().to_string();
            rsim_core::SourceSpan::row(format!("site1/{section}@{}", &hash[..12]), n)
        };
        let direct = query(&twin, "192.0.2.50", "198.51.100.10");
        assert!(
            direct
                .branches()
                .flat_map(|b| b.steps)
                .any(|s| s.function.as_str() == "r1/nexthop"
                    && s.reason.code == ReasonCode::Resolved)
        );
        for (ip, id, ap, client_row, neighbour_row) in [
            ("192.0.2.70", "g1-005352", number, 2, arp.then_some(0)),
            ("192.0.2.71", "g2-005354", 1, 3, Some(u64::from(arp))),
        ] {
            let owner = format!("ap{ap}");
            let other = format!("ap{}/", 3 - ap);
            let port = if ap == 1 { 3 } else { 5 };
            let attachments: Vec<_> = twin
                .attachments()
                .iter()
                .filter(|a| a.address.to_string() == ip)
                .collect();
            assert_eq!(attachments.len(), 1);
            let a = attachments[0];
            assert_eq!(a.device.as_str(), owner);
            let client = row("clients", client_row);
            let device = row("devices", if ap == 1 { 2 } else { 4 });
            assert!(a.provenance.contains(&client));
            assert!(a.provenance.contains(&device));
            assert_eq!(
                a.provenance.contains(&row("wlans", 1)),
                missing != Some("wlans")
            );
            let out = query(&twin, ip, "192.0.2.50");
            let back = query(&twin, "192.0.2.50", ip);
            if guest || missing == Some("wlans") {
                let reason = if guest {
                    "guest policy not lowered"
                } else {
                    "WLAN section unavailable"
                };
                let unresolved = format!("{owner}/unplaced/{id}");
                assert!(
                    matches!(out.verdict(),Some(Verdict::Unknown(r)) if r.detail.contains(reason)),
                    "{:?}",
                    out.verdict()
                );
                assert_eq!(out.branch_count(), 1);
                assert!(out.replies.is_empty());
                assert_eq!(
                    out.branches().next().unwrap().steps[0].function.as_str(),
                    unresolved
                );
                assert_eq!(back.branch_count(), 1);
                assert!(back.replies.is_empty());
                let b = back.branches().next().unwrap();
                let last = b.steps.last().unwrap();
                let Some(index) = neighbour_row else {
                    // Without the router row there is no observed unicast to direct.
                    // An unplaced station cannot supply a synthetic neighbour.
                    assert_eq!(last.function.as_str(), "r1/nexthop");
                    assert!(
                        matches!(back.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::IncompleteTable && r.detail.contains(ip))
                    );
                    continue;
                };
                let neighbour = collected::row_span("r1", "neighbours", &hash, index);
                assert!(a.provenance.contains(&neighbour));
                assert!(
                    matches!(back.verdict(),Some(Verdict::Unknown(r)) if r.detail.contains(reason)),
                    "{:?}",
                    back.verdict()
                );
                assert_eq!(last.function.as_str(), unresolved);
                for span in [&client, &device, &neighbour, &row("networks", 3)] {
                    assert!(last.provenance.contains(span), "{last:?}");
                }
                assert!(
                    b.steps
                        .iter()
                        .any(|s| s.function.as_str() == format!("sw1/port/{port}/out"))
                );
                assert!(
                    !b.steps
                        .iter()
                        .any(|s| s.function.as_str().starts_with(&other))
                );
                // The first switch visit resolves the LAN gateway. Only
                // after routing does the switch resolve the station.
                let routed = b
                    .steps
                    .iter()
                    .position(|s| s.function.as_str() == "r1/nexthop")
                    .unwrap();
                let gateway = b.steps[..routed]
                    .iter()
                    .find(|s| s.function.as_str() == "sw1/mac")
                    .unwrap();
                assert!(gateway.reason.detail.contains("00:00:5e:00:53:01"));
                assert!(!gateway.provenance.contains(&client));
                let lookups: Vec<_> = b.steps[routed + 1..]
                    .iter()
                    .filter(|s| s.function.as_str().ends_with("/mac"))
                    .collect();
                assert_eq!(lookups.len(), 2);
                for (mac, step) in ["sw1/mac".to_string(), format!("{owner}/mac")]
                    .iter()
                    .zip(lookups)
                {
                    assert_eq!(step.function.as_str(), mac);
                    assert!(step.provenance.contains(&client), "{mac} {ip} {missing:?}");
                    assert!(step.provenance.contains(&neighbour));
                }
                continue;
            }
            delivered(&out, "h1-005351", id);
            delivered(&back, id, "h1-005351");
            assert_eq!(
                out.branches().next().unwrap().steps[0].function.as_str(),
                format!("{owner}/host/wlan/guest")
            );
            for (answer, direction) in [
                (&out, "in"),
                (out.reply_of(0).unwrap(), "out"),
                (&back, "out"),
                (back.reply_of(0).unwrap(), "in"),
            ] {
                let paths: Vec<_> = answer
                    .branches()
                    .flat_map(|b| b.steps)
                    .map(|s| s.function.as_str())
                    .collect();
                for step in [
                    format!("{owner}/wlan/guest/{direction}"),
                    format!("sw1/port/{port}/{direction}"),
                ] {
                    assert!(paths.contains(&step.as_str()), "{paths:?}");
                }
                assert!(!paths.iter().any(|f| f.starts_with(&other)), "{paths:?}");
            }
        }
        first.get_or_insert(snap);
        let old = estate::build(e.c.store(), first.as_ref().unwrap())
            .unwrap()
            .builder
            .build()
            .unwrap();
        for (ip, id) in [("192.0.2.70", "g1-005352"), ("192.0.2.71", "g2-005354")] {
            let pinned = query(&old, ip, "192.0.2.50");
            delivered(&pinned, "h1-005351", id);
            delivered(&query(&old, "192.0.2.50", ip), id, "h1-005351");
            assert_eq!(
                pinned.branches().next().unwrap().steps[0].function.as_str(),
                "ap1/host/wlan/guest"
            );
        }
    }
}

const WITHDRAWN: &[u8] = br#"{"default":{},"blue":{}}"#;
const SELECTED: &[u8] = br#"{"default":{"192.0.2.0/24":[{"protocol":"static","selected":true,"nexthops":[{"blackhole":true,"active":true}]}]},"blue":{}}"#;
const RECOVERED: &[u8] = br#"{"blue":{"2001:db8:1::/64":[{"protocol":"static","selected":true,"nexthops":[{"blackhole":true,"active":true}]}]}}"#;

/// Older collectors used one extractor for both address families.
fn legacy_routes(store: &Store, already_withdrawn: bool) {
    let mut m = store
        .latest()
        .unwrap()
        .unwrap()
        .devices
        .remove("r1")
        .unwrap();
    let bad = br#"{"blue":{"203.0.113.8/32":[{"protocol":"local","selected":false}]}}"#;
    let mut routes = Vec::new();
    for (name, bytes) in [("routes_ipv4", SELECTED), ("routes_ipv6", bad.as_slice())] {
        let blob = store.put_blob(bytes).unwrap();
        routes.push((blob, vyos::RouteExtract.rows(bytes).unwrap()));
        let section = m.sections.iter_mut().find(|s| s.name == name).unwrap();
        let actual = if already_withdrawn && name == "routes_ipv4" {
            WITHDRAWN
        } else {
            bytes
        };
        section.blob = Some(store.put_blob(actual).unwrap());
        section.change_hash =
            Some(rsim_store::change_hash(store.keys(), section.format, actual, &[]).unwrap());
        if already_withdrawn && name == "routes_ipv6" {
            section.status = SectionStatus::Old {
                error: "timeout".into(),
            };
        }
    }
    let mut cycle = store.begin(T0 + 1_000).unwrap();
    cycle
        .add_with_bgp(
            rsim_store::DeviceUpdate {
                device: m.device,
                vendor: m.vendor,
                collected_at: T0 + 1_000,
                sections: m.sections,
                tables: BTreeMap::from([("routes".into(), routes)]),
                management_address: m.management_address,
                ssh_host_key: m.ssh_host_key,
                other_names: m.other_names,
                ha: m.ha,
            },
            m.capture_bgp,
        )
        .unwrap();
    cycle.prepare().unwrap().unwrap().publish().unwrap();
}

fn check_routes(e: &Env, withdrawn: bool, recovered: bool) {
    let store = Store::open_read(e.dir.path(), keys()).unwrap();
    let snapshot = store.latest().unwrap().unwrap();
    let manifest = &snapshot.devices["r1"];
    let v4 = manifest.section("routes_ipv4").unwrap();
    let v6 = manifest.section("routes_ipv6").unwrap();
    assert_eq!(v4.status, SectionStatus::Fresh);
    if withdrawn {
        assert_eq!(store.read_blob(&v4.blob.unwrap()).unwrap(), WITHDRAWN);
        assert_eq!(v6.status == SectionStatus::Fresh, recovered);
        // A valid but stale IPv6 row still belongs to the historical table.
        // An invalid contributor supplies no rows, even after pruning.
        let batches = store.read_table(&snapshot, &rsim_store::ROUTES).unwrap();
        let mut count = 0;
        for (_, batch) in batches {
            let column = |name| batch.column_by_name(name).unwrap().as_any();
            for i in 0..batch.num_rows() {
                let source = column("blob").downcast_ref::<StringArray>().unwrap();
                let index = column("index").downcast_ref::<UInt64Array>().unwrap();
                assert_eq!(source.value(i), v6.blob.unwrap().to_string());
                assert_eq!(index.value(i), 0);
                count += 1;
            }
        }
        assert_eq!(count, usize::from(v6.change_hash.is_some()));
    }
    let (inputs, _) = estate::inputs(&store, &snapshot).unwrap();
    let estate::Input::Vyos {
        collected: data, ..
    } = &inputs[0]
    else {
        panic!("no VyOS input")
    };
    assert!(data.unread_routes_of("default").is_empty());
    assert_eq!(data.route_vrfs, ["blue".into(), "default".into()].into());
    assert_eq!(
        data.route_vrfs_ipv6.contains("blue"),
        !withdrawn || recovered
    );
    let active = data
        .routes
        .iter()
        .filter(|r| r.selected)
        .collect::<Vec<_>>();
    if withdrawn && !recovered {
        assert!(active.is_empty(), "{active:?}");
    } else {
        let (vrf, prefix, section) = if recovered {
            ("blue", "2001:db8:1::/64", v6)
        } else {
            ("default", "192.0.2.0/24", v4)
        };
        let row = active[0];
        assert_eq!(row.vrf.as_ref(), vrf);
        assert_eq!(row.prefix.text(), prefix);
        assert_eq!(
            row.span,
            collected::row_span("r1", "routes", &section.blob.unwrap().to_string(), 0)
        );
    }
    let twin = estate::build(&store, &snapshot)
        .unwrap()
        .builder
        .build()
        .unwrap();
    let header = Header::request(
        "198.51.100.2".parse().unwrap(),
        "192.0.2.9".parse().unwrap(),
        PROTO_TCP,
    )
    .with_src_port(40000)
    .with_dst_port(443);
    let answer = Executor::new(&twin)
        .run(&Query::path(&twin, &header).with_ingress("r1", "eth0"))
        .unwrap();
    let expected = if withdrawn {
        ReasonCode::NoRoute
    } else {
        ReasonCode::NullRoute
    };
    assert!(
        matches!(answer.verdict(), Some(Verdict::Drop(reason)) if reason.code == expected),
        "{:?}",
        answer.verdict()
    );
    assert!(answer.reply_of(0).is_none());
}

fn restart(e: &mut Env) {
    let time = latest(e).manifest.time + 60_000;
    e.c = Collector::new(
        Store::open(e.dir.path(), keys()).unwrap(),
        Box::new(e.devices.clone()),
        Schedule::default(),
        Limits::default(),
        Arc::new(TokioClock::new(time)),
    )
    .unwrap()
    .with_source(Arc::new(VyosSource::new(e.t.clone())));
}

#[tokio::test(start_paused = true)]
async fn a_failed_ipv6_contributor_cannot_restore_an_ipv4_withdrawal() {
    for (legacy, already_withdrawn) in [(false, false), (true, false), (true, true)] {
        let d = vyos("r1");
        let mut e = env(vec![d.clone()], Limits::default());
        set(&e.t, &d, "config", br#"{"interfaces":{"ethernet":{"eth0":{"address":["198.51.100.1/24"]}}},"system":{"host-name":"r1"}}"#.to_vec());
        set(&e.t, &d, "addresses", b"[]".to_vec());
        set(&e.t, &d, "routes_ipv4", SELECTED.to_vec());
        set(&e.t, &d, "routes_ipv6", RECOVERED.to_vec());
        e.c.run_cycle().await.unwrap();
        if legacy {
            legacy_routes(e.c.store(), already_withdrawn);
        }
        if already_withdrawn {
            restart(&mut e);
        } else {
            check_routes(&e, false, false);
        }
        let before = latest(&e);
        let retained = before.devices["r1"].section("routes_ipv6").unwrap();
        set(&e.t, &d, "routes_ipv4", WITHDRAWN.to_vec());
        e.t.reply(
            "r1",
            &command(&d, "routes_ipv6"),
            Err(TransportError::Timeout),
        );
        tokio::time::advance(MINUTE).await;
        let report = e.c.run_cycle().await.unwrap();
        assert_eq!(
            report.extract_errors.len(),
            usize::from(legacy),
            "{report:?}"
        );
        let snapshot = latest(&e);
        let old = snapshot.devices["r1"].section("routes_ipv6").unwrap();
        assert_eq!(old.blob, retained.blob);
        assert_eq!(old.collected_at, retained.collected_at);
        assert!(matches!(old.status, SectionStatus::Old { .. }));
        assert_eq!(old.change_hash.is_none(), legacy);
        assert_eq!(
            snapshot.devices["r1"].tables["routes"].rows,
            u64::from(!legacy)
        );
        check_routes(&e, true, false);
        tokio::time::advance(MINUTE).await;
        assert_eq!(e.c.run_cycle().await.unwrap().snapshot, None);
        assert!(e.c.store().prune(u64::MAX).unwrap().snapshots > 0);
        restart(&mut e);
        e.c.run_cycle().await.unwrap();
        check_routes(&e, true, false);
        set(&e.t, &d, "routes_ipv6", RECOVERED.to_vec());
        tokio::time::advance(MINUTE).await;
        let recovered = e.c.run_cycle().await.unwrap();
        assert!(recovered.extract_errors.is_empty());
        check_routes(&e, true, true);
    }
}
