//! Exercise the inventory path of a repeating collector with synthetic sections.
//! The PostgreSQL test uses its own schema in RSIM_TEST_DATABASE_URL.

use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use rsim_collect::{BoxFuture, RawSection, SectionSpec, Timeouts};
use rsim_core::FunctionId;
use rsim_ingest::{estate, links::CableStatus};
use rsim_inventory::{Change, Group, Settings, Site};
use rsim_store::Snapshot;
use serde_json::{Value, json};

const LEFT: &str = "spine1";
const RIGHT: &str = "spine2";
const PORT: &str = "Ethernet1/1";
const OTHER: &str = "Ethernet1/2";

fn branch(section: &str) -> Value {
    let device = |name: &str| {
        json!({"id":name, "name":name, "source_kind":"DcimPhysicalDevice",
            "is_provider_port":false,"status":"active","deployment_location_id":"site"})
    };
    let end = |name: &str| {
        json!({"role":"interface","source_kind":"DcimPhysicalInterface",
            "id":format!("{name}:{PORT}"),"device_id":name,"interface_name":PORT})
    };
    match section {
        "meta" => json!({"schema_warnings":[]}),
        "locations" => json!([{"id":"site", "source_kind":"LocationFacility",
            "role":"site", "shortname":"ktw-1"}]),
        "devices" => json!([device(LEFT), device(RIGHT)]),
        "cables" => json!([{"id":"c1","source_kind":"DcimCable","name":"c1",
            "cable_type":"smf","length_cm":300,"endpoints":[end(LEFT),end(RIGHT)]}]),
        _ => json!([]),
    }
}

struct Synthetic {
    vendor: Vendor,
    conflicting_lldp: bool,
}

impl Synthetic {
    fn section(&self, device: &Device, name: &str) -> String {
        match (self.vendor, name) {
            (Vendor::Infrahub, _) => branch(name).to_string(),
            (Vendor::Vyos, _) => json!({"system":{"host-name":device.id},
                "interfaces":{"ethernet":{"eth0":{"address":["198.51.100.1/24"]}}}})
            .to_string(),
            (Vendor::Nxos, "config") => {
                let mut config = format!("hostname {}\nvlan 1,10\n", device.id);
                for port in [PORT, OTHER] {
                    config.push_str(&format!("interface {port}\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 10\n  no shutdown\n"));
                }
                config
            }
            (Vendor::Nxos, "interfaces") => {
                let ports = [PORT, OTHER].map(|p| {
                    json!({"interface":p,"admin_state":"up","state":"up",
                    "svi_admin_state":"up","svi_line_proto":"up"})
                });
                json!({"TABLE_interface":{"ROW_interface":ports}}).to_string()
            }
            (Vendor::Nxos, "version") => json!({"host_name":device.id}).to_string(),
            (Vendor::Nxos, "lldp") => {
                let rows = if self.conflicting_lldp && device.id == LEFT {
                    json!([{"l_port_id":"Eth1/1","sys_name":RIGHT,"port_id":OTHER}])
                } else if self.conflicting_lldp {
                    json!([{"l_port_id":"Eth1/2","sys_name":LEFT,"port_id":PORT}])
                } else {
                    json!([])
                };
                json!({"TABLE_nbor_detail":{"ROW_nbor_detail":rows}}).to_string()
            }
            (_, "config") => format!("hostname {}\n", device.id),
            _ => "[]".into(),
        }
    }
}

impl Source for Synthetic {
    fn vendor(&self) -> Vendor {
        self.vendor
    }

    fn sections(&self, device: &Device) -> Vec<SectionSpec> {
        let sections = match self.vendor {
            Vendor::Infrahub => return rsim_collect::infrahub::sections("main"),
            Vendor::Nxos => rsim_collect::nxos::sections(false),
            Vendor::Vyos => rsim_collect::vyos::sections(),
            Vendor::Iosxe => rsim_collect::iosxe::sections(),
            Vendor::Iosxr => rsim_collect::iosxr::sections(),
            Vendor::Unifi => {
                assert_eq!(device.site.as_deref(), Some("branch"));
                rsim_collect::unifi::sections("branch")
            }
            Vendor::Velocloud => {
                assert_eq!(device.site.as_deref(), Some("ent-a"));
                velocloud::sections(velocloud::DEFAULT_BASE, "ent-a")
            }
            v => panic!("unexpected vendor {v:?}"),
        };
        sections
            .into_iter()
            .filter(|s| {
                matches!(s.name, "config" | "networks" | "edges")
                    || (self.vendor == Vendor::Nxos
                        && matches!(s.name, "interfaces" | "version" | "lldp"))
            })
            .collect()
    }

    fn fetch<'a>(&'a self, device: &'a Device, _: Timeouts) -> BoxFuture<'a, Vec<RawSection>> {
        Box::pin(async move {
            self.sections(device)
                .into_iter()
                .map(|spec| RawSection {
                    result: Ok(self.section(device, spec.name).into_bytes()),
                    spec,
                })
                .collect()
        })
    }
}

fn inventory(env: &BTreeMap<String, String>) -> Vec<Change> {
    let mut records = rsim_inventory::env::import(env).unwrap();
    for device in &mut records.devices {
        if device.name != LEFT {
            device.site = Some("ktw-1".into());
        }
    }
    let mut changes = vec![
        Change::PutSite(Site::manual("ktw-1")),
        Change::PutSite(Site::manual("fra-1")),
        Change::PutCredential(
            rsim_inventory::Credential::env("sot", CredentialSource::Env, "SOT"),
            None,
        ),
        Change::PutGroup(Group {
            name: "sot".into(),
            vendor: "infrahub".into(),
            description: None,
            settings: Settings {
                credential: Some("sot".into()),
                ..Settings::default()
            },
        }),
        Change::PutDevice(rsim_inventory::Device {
            name: "ih".into(),
            group: "sot".into(),
            address: "https://192.0.2.30".into(),
            site: None,
            location: None,
            console_site: None,
            other_names: Vec::new(),
            settings: Settings::default(),
        }),
    ];
    changes.extend(rsim_inventory::import_changes(records));
    changes
}

fn check_cable(store: &Store, snap: &Snapshot, status: Option<CableStatus>) {
    let e = estate::build(store, snap).unwrap();
    let local = (LEFT.to_string(), PORT.to_string());
    let remote = |port: &str| (RIGHT.to_string(), port.to_string());
    let observed = status == Some(CableStatus::Differ);
    let far = if observed { OTHER } else { PORT };
    let row = e
        .cable_guard
        .iter()
        .find(|r| r.device == LEFT && r.port == PORT);
    assert_eq!(
        row.map(|r| r.status),
        status,
        "{:?} {:?}",
        e.cable_guard,
        e.notes
    );
    if let Some(row) = row {
        assert_eq!(row.cabled, [remote(PORT)]);
        assert_eq!(row.cables, ["c1"]);
        assert!(row.cable_spans.iter().any(|s| s.file.contains("cables")));
        if observed {
            assert_eq!(row.observed, [remote(OTHER)]);
            assert!(row.observed_spans.iter().any(|s| s.file.contains("lldp")));
        } else {
            assert!(row.observed.is_empty() && row.observed_spans.is_empty());
        }
        assert_eq!(
            e.links.get(&local),
            Some(&vec![remote(far)]),
            "{:?} {:?}",
            e.cable_guard,
            e.notes
        );
        assert_eq!(e.links[&remote(far)], [local]);
    } else {
        assert!(!e.links.contains_key(&local));
        assert!(!e.links.contains_key(&remote(PORT)));
    }
    let t = e.builder.build().unwrap();
    let from = t
        .function(&FunctionId::new(format!("{LEFT}/port/{PORT}/out")))
        .unwrap();
    for port in [PORT, OTHER] {
        let target = FunctionId::new(format!("{RIGHT}/port/{port}/in"));
        assert_eq!(
            from.successors().contains(&target),
            status.is_some() && port == far,
            "{:?}",
            from.successors()
        );
    }
}

struct CycleClock(AtomicU64);

impl Clock for CycleClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[tokio::test]
async fn geographic_sites_publish_without_fetch_and_select_only_compatible_cables() {
    let Some(db) = rsim_inventory::test_database("collect_inventory_sites").await else {
        return;
    };
    let env = parse_env(
        "NXOS_SPINE1_IP=192.0.2.1\nNXOS_SPINE2_IP=192.0.2.2\nNXOS_USER=u\nNXOS_PASS=p\n\
        VYOS_R1_IP=192.0.2.3\nVYOS_USER=u\nVYOS_PASS=p\n\
        IOSXE_XE_IP=192.0.2.4\nIOSXE_USER=u\nIOSXE_PASS=p\n\
        IOSXR_XR_IP=192.0.2.5\nIOSXR_USER=u\nIOSXR_PASS=p\n\
        UNIFI_CONTROLLER=192.0.2.8\nUNIFI_SITES=branch\nUNIFI_USER=u\nUNIFI_PASS=p\n\
        VELOCLOUD_LAB_URL=https://192.0.2.9\nVELOCLOUD_LAB_TOKEN=t\nVELOCLOUD_LAB_ENTERPRISES=ent-a\n\
        VELOCLOUD_LAB_RELEASE=6.4.0\nSOT_TOKEN=t\n",
    );
    db.apply("tester", &inventory(&env)).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let keys = || Keys::new([1; 32], [2; 32]);
    let store = Store::open(dir.path(), keys()).unwrap();
    let clock = Arc::new(CycleClock(AtomicU64::new(1_795_420_800_000)));
    let mut c = Collector::new(
        store,
        Box::new(Vec::<Device>::new()),
        Schedule {
            spread: false,
            ..Schedule::default()
        },
        Limits::default(),
        clock.clone(),
    )
    .unwrap();
    let mut revisions = BTreeMap::new();
    let mut original: Option<Snapshot> = None;
    let mut first = None;
    for (cycle, site) in [None, Some("fra-1"), Some("ktw-1"), Some("ktw-1")]
        .into_iter()
        .enumerate()
    {
        if cycle == 1 || cycle == 2 {
            let mut d = db
                .load()
                .await
                .unwrap()
                .devices
                .into_iter()
                .find(|d| d.name == LEFT)
                .unwrap();
            d.site = site.map(str::to_string);
            db.apply("tester", &[Change::PutDevice(d)]).await.unwrap();
        }
        let (inv, devices) = configure_from_inventory(
            &db,
            &LocalSettings {
                env: &env,
                key: None,
                edge_arp: &[],
            },
            &Arc::new(TrustStore::memory(PinPolicy::Strict)),
            &Arc::new(VelocloudMemory::new()),
            &mut c,
            &mut revisions,
        )
        .await
        .unwrap();
        assert_eq!(devices.len(), 8);
        for d in &devices {
            c = c.with_source(Arc::new(Synthetic {
                vendor: d.vendor,
                conflicting_lldp: cycle == 3,
            }));
        }
        if cycle == 3 {
            c.request([LEFT.into(), RIGHT.into()]);
        }
        clock.0.fetch_add(1_000, Ordering::Relaxed);
        let report = c.run_cycle().await.unwrap();
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(report.due, [8, 0, 0, 2][cycle]);
        let store = Store::open_read(dir.path(), keys()).unwrap();
        let snap = store.snapshot(report.snapshot.unwrap()).unwrap();
        assert_eq!(snap.manifest.inventory_version, Some(inv.version));
        let sites = &snap.manifest.sites;
        assert_eq!(sites.len(), 4 + usize::from(site.is_some()));
        assert_eq!(sites.get(LEFT).map(String::as_str), site);
        for name in [RIGHT, "r1", "xe", "xr"] {
            assert_eq!(sites[name], "ktw-1");
        }
        match cycle {
            0 => {
                check_cable(&store, &snap, Some(CableStatus::CableOnly));
                first = report.snapshot;
                original = Some(snap);
            }
            1 | 2 => {
                assert_eq!(snap.devices, original.as_ref().unwrap().devices);
                check_cable(
                    &store,
                    &snap,
                    (cycle == 2).then_some(CableStatus::CableOnly),
                );
            }
            _ => {
                check_cable(&store, &snap, Some(CableStatus::Differ));
                let old = store.snapshot(first.unwrap()).unwrap();
                assert!(!old.manifest.sites.contains_key(LEFT));
                check_cable(&store, &old, Some(CableStatus::CableOnly));
            }
        }
    }
}
