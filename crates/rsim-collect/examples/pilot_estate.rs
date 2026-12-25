//! Write three private sets of device replies for an isolated pilot. The only
//! transport that consumes these inputs is the collector's recorded transport.
#[cfg(target_os = "linux")]
mod inputs {
    use rsim_collect::{
        Device, PinKind, PinPolicy, TrustStore, demo,
        protected::{Approval, Policy, Rules},
    };
    use rsim_inventory::{
        device_trust::{Identity, Transport},
        security::Digest,
    };
    use rsim_store::{
        HaSetting,
        codec::{
            sha256,
            trust::{Policy as Record, Protocol, Target},
        },
    };
    use rsim_test_support::{security, triangle};
    use russh::keys::{Algorithm, PrivateKey};
    use serde::Deserialize;
    use serde_json::{Value, json};
    use std::{
        collections::BTreeMap,
        fs::{DirBuilder, OpenOptions},
        io::{IsTerminal, Read, Write},
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        path::Path,
    };

    fn directory(path: &Path) -> Option<()> {
        DirBuilder::new().mode(0o700).create(path).ok()
    }

    fn write(path: &Path, contents: &[u8]) -> Option<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(path)
            .ok()?;
        file.write_all(contents).ok()?;
        file.sync_all().ok()
    }

    fn reply(dir: &Path, file: &str, data: Value) -> Option<()> {
        write(&dir.join(file), &serde_json::to_vec(&data).ok()?)
    }

    fn recording(folder: &Path, d: &triangle::Device, cycle: usize) -> Option<()> {
        let dir = folder.join(&d.name);
        directory(&dir)?;
        let config = if d.name == "r1" {
            security::config(cycle)
        } else {
            d.config.clone()
        };
        write(&dir.join("config"), config.as_bytes())?;
        let links: Vec<_> = d
            .links
            .iter()
            .map(|(interface, mac)| {
                let mtu = if d.name == "r1" && interface == "Ethernet1/3" {
                    [1500, 1450, 1492][cycle]
                } else {
                    1500
                };
                json!({"interface":interface,"admin_state":"up","state":"up",
               "eth_hw_addr":mac,"eth_mtu":mtu})
            })
            .collect();
        reply(
            &dir,
            "interfaces",
            json!({"TABLE_interface":{"ROW_interface":links}}),
        )?;
        if cycle != 0 {
            return Some(());
        }
        let mut paths: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
        for (prefix, protocol, hop, iface) in &d.routes {
            let mut path = json!({"clientname":protocol,"ubest":"true"});
            if let Some(ip) = hop {
                path["ipnexthop"] = json!(ip);
            }
            if let Some(name) = iface {
                path["ifname"] = json!(name);
            }
            paths.entry(prefix).or_default().push(path);
        }
        let routes: Vec<_> = paths.into_iter().map(|(prefix, rows)| {
        json!({"ipprefix":prefix,"ucast-nhops":rows.len(),"TABLE_path":{"ROW_path":rows}})
    }).collect();
        let family = json!({"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":routes}});
        let vrf = json!({"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":[family]}});
        reply(&dir, "rib", json!({"TABLE_vrf":{"ROW_vrf":[vrf]}}))?;
        let arp: Vec<_> = d
            .arp
            .iter()
            .map(|(iface, ip, mac)| json!({"intf-out":iface,"ip-addr-out":ip,"mac":mac}))
            .collect();
        let neighbor = json!({"vrf-name-out":"default","TABLE_adj":{"ROW_adj":arp}});
        reply(&dir, "arp", json!({"TABLE_vrf":{"ROW_vrf":[neighbor]}}))?;
        reply(
            &dir,
            "mac",
            json!({"TABLE_mac_address":{"ROW_mac_address":[]}}),
        )?;
        reply(
            &dir,
            "vlans",
            json!({"TABLE_vlanbrief":{"ROW_vlanbrief":[]}}),
        )?;
        reply(
            &dir,
            "vrfs",
            json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default"}]}}),
        )?;
        reply(
            &dir,
            "version",
            json!({"host_name":d.name,"chassis_id":"Nexus9000","nxos_ver_str":"10.5(1)"}),
        )?;
        write(&dir.join("lldp"), d.lldp.as_bytes())?;
        write(&dir.join("empty"), b"{}")?;
        write(
            &dir.join(demo::COMMANDS),
            concat!(
                "config\tshow running-config\n",
                "interfaces\tshow interface | json\n",
                "lldp\tshow lldp neighbors detail | json\n",
                "version\tshow version | json\n",
                "vlans\tshow vlan | json\n",
                "vrfs\tshow vrf | json\n",
                "rib\tshow ip route vrf all | json\n",
                "mac\tshow mac address-table | json\n",
                "arp\tshow ip arp vrf all | json\n",
                "empty\tshow ip access-lists | json\n",
                "empty\tshow vrf interface | json\n",
            )
            .as_bytes(),
        )
    }

    fn record(root: &Path) -> Option<Value> {
        directory(root)?;
        write(
            &root.join(demo::DEVICES),
            b"r1 nxos 192.0.2.1\nr2 nxos 192.0.2.2\nr3 nxos 192.0.2.3\n",
        )?;
        let routers = triangle::devices(false);
        for n in 0..3 {
            let folder = root.join(demo::cycle_dir(n + 1));
            directory(&folder)?;
            for d in &routers {
                if n == 0 || d.name == "r1" {
                    recording(&folder, d, n)?;
                }
            }
        }
        let devices = demo::devices(root).ok()?;
        let mut targets = BTreeMap::new();
        for d in &devices {
            let pin = d.route.pin_name(0, &d.address);
            let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                .ok()?
                .public_key()
                .to_openssh()
                .ok()?;
            let ssh = TrustStore::memory(PinPolicy::Strict);
            ssh.pin(PinKind::Ssh, &pin, &key);
            let host_key = Some(ssh.ssh_host_key(d)?);
            targets.insert(
                d.id.clone(),
                Target {
                    endpoint: Approval::endpoint(d),
                    aliases: vec![],
                    ha: HaSetting::None,
                    ca: None,
                    host_key,
                    history: sha256(
                        &[b"rsim.pilot.device.v1\0".as_slice(), key.as_bytes()].concat(),
                    ),
                    pins: BTreeMap::from([((Protocol::Ssh, pin), key)]),
                },
            );
        }
        // Each reviewed transition authorizes exactly one new pin. Every
        // later record contains the prior approved set and the new device.
        let mut policy = Record {
            revision: 0,
            targets: BTreeMap::new(),
        };
        let mut previous: Option<[u8; 32]> = None;
        let mut proposals = Vec::new();
        for (device, entry) in targets {
            policy.revision += 1;
            policy.targets.insert(device.clone(), entry);
            let encoded = policy.encode().ok()?;
            let file = format!("policy-{}.cbor", policy.revision);
            write(&root.join(&file), &encoded)?;
            let digest = sha256(&encoded);
            let t = policy.targets.get(&device)?;
            let ((_, pin), key) = t.pins.first_key_value()?;
            let id = Identity::for_pin(&device, Transport::Ssh, pin, Digest(t.endpoint));
            proposals.push(json!({"file":file,"revision":policy.revision,"policy":digest,
                "device":id.device.0,"endpoint_hash":t.endpoint,"approved_pin":sha256(key.as_bytes()),
                "history":t.history,"previous_pin":null,"previous_policy":previous}));
            previous = Some(digest);
        }
        write(&root.join("policy.cbor"), &policy.encode().ok()?)?;
        let first = proposals.first()?;
        Some(json!({"policy":previous?,"revision":policy.revision,
            "device":first["device"],"endpoint_hash":first["endpoint_hash"],"proposals":proposals}))
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        parent: [u8; 32],
        policy: [u8; 32],
        inventory_version: u64,
        classifier: [u8; 32],
        extractor: [u8; 32],
    }

    fn target(root: &Path, r: Request) -> Option<Value> {
        let devices: Vec<Device> = demo::devices(root).ok()?;
        let bytes = std::fs::read(root.join("policy.cbor")).ok()?;
        let record = Record::decode(&bytes, u64::try_from(devices.len()).ok()?, r.policy).ok()?;
        let first = record.targets.get("r1")?;
        let ((_, pin), _) = first.pins.first_key_value()?;
        let id = Identity::for_pin("r1", Transport::Ssh, pin, Digest(first.endpoint));
        let policy = Policy::from_record(record, r.policy).ok()?;
        let rules = Rules {
            classifier: r.classifier,
            extractor: r.extractor,
        };
        let digest = policy
            .recorded_target(&devices, r.inventory_version, rules, r.parent)
            .ok()?;
        Some(
            json!({"policy":r.policy,"device":id.device.0,"device_endpoint":id.endpoint.0,
                "target":digest.0}),
        )
    }

    pub(super) fn run() -> Option<()> {
        let mut args = std::env::args_os().skip(1);
        let action = args.next()?.into_string().ok()?;
        let directory = std::path::PathBuf::from(args.next()?);
        if args.next().is_some() || !directory.is_absolute() || std::io::stdout().is_terminal() {
            return None;
        }
        let data = match action.as_str() {
            "record" => record(&directory)?,
            "target" => {
                let mut raw = vec![];
                std::io::stdin().take(16385).read_to_end(&mut raw).ok()?;
                if raw.len() > 16384 {
                    return None;
                }
                target(&directory, serde_json::from_slice(&raw).ok()?)?
            }
            _ => return None,
        };
        serde_json::to_writer(std::io::stdout().lock(), &data).ok()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use rsim_cli::{args, commands, tables};

        #[tokio::test]
        async fn recorded_replies_match_the_independent_estate() {
            let dir = tempfile::tempdir().unwrap();
            let data = tempfile::tempdir().unwrap();
            let input = dir.path().join("devices");
            let approvals = record(&input).unwrap();
            let digest: [u8; 32] = serde_json::from_value(approvals["policy"].clone()).unwrap();
            let make = |parent| Request {
                parent,
                policy: digest,
                inventory_version: 1,
                classifier: [4; 32],
                extractor: [5; 32],
            };
            let first = target(&input, make([3; 32])).unwrap();
            assert_eq!(first["device"], approvals["device"]);
            assert_eq!(first["device_endpoint"], approvals["endpoint_hash"]);
            assert_ne!(
                first["target"],
                target(&input, make([6; 32])).unwrap()["target"]
            );
            assert!(
                target(
                    &input,
                    Request {
                        policy: [2; 32],
                        ..make([3; 32])
                    }
                )
                .is_none()
            );

            let store = security::legacy_estate(data.path(), 0);
            let cycles = demo::seed(store, &input).await.unwrap();
            assert_eq!(cycles.len(), 3);
            let estate: Value = serde_json::from_str(include_str!(
                "../../../deploy/tests/security/fixtures/estate.json"
            ))
            .unwrap();
            for row in estate["answers"].as_array().unwrap() {
                let cycle = row["cycle"].as_u64().unwrap();
                let twin = commands::load_store_at(data.path().to_str().unwrap(), Some(cycle), &[])
                    .unwrap();
                let mtu = tables::collected_mtu(&twin).unwrap();
                assert_eq!(
                    mtu[&("r1".into(), "Ethernet1/3".into())].0,
                    row["mtu"].as_u64()
                );
                for control in ["query", "neighbor"] {
                    let mut values = estate["query"].clone();
                    values["topology"] = "store".into();
                    values["destination.ip"] = estate[control]["destination.ip"].clone();
                    let query = args::query(values.as_object().unwrap(), &[]).unwrap();
                    let path = commands::path(&query, &twin).unwrap().answer;
                    assert_eq!(path.branches.len(), 1);
                    let branch = &path.branches[0];
                    if control == "query" {
                        assert_eq!(branch.verdict.kind, row["verdict"], "cycle {cycle}");
                        let line = row["line"].as_u64().unwrap();
                        assert!(branch.steps.iter().flat_map(|s| &s.provenance).any(|s| {
                            s.file.starts_with("r1/config@")
                                && u64::from(s.first_line) == line
                                && s.first_line == s.last_line
                        }));
                    } else {
                        assert_eq!(
                            branch.verdict.kind, estate["neighbor"]["verdict"],
                            "cycle {cycle}"
                        );
                    }
                }
            }
        }
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if inputs::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    #[cfg(not(target_os = "linux"))]
    eprintln!("The pilot fixture builder requires Linux.");
    #[cfg(target_os = "linux")]
    eprintln!("Check the private fixture directory, approved policy and collection inputs.");
    std::process::ExitCode::FAILURE
}
