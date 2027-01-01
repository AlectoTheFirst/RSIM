//! Explicit permission for a bounded diagnostic on a named VeloCloud edge.
//! A permit binds one enterprise and edge serial to an SSH target. A Portal
//! URL, returned link address or API credential cannot grant that permission.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use rsim_collect::{Credentials, Ssh, velocloud::EdgeArp};
use serde_json::Value;

use super::*;

#[derive(Clone)]
pub(super) struct Permit {
    pub device: String,
    enterprise: String,
    edge: String,
    serial: String,
    address: String,
    credential: String,
    count: NonZeroU32,
}

pub(super) struct Bound {
    pub permit: Permit,
    pub device: Device,
}

pub(super) fn read(file: Option<&Path>) -> Result<Vec<Permit>, String> {
    let Some(file) = file else {
        return Ok(Vec::new());
    };
    let bytes = std::fs::read(file).map_err(|error| format!("{}: {error}", file.display()))?;
    let rows = serde_json::from_slice::<Vec<Value>>(&bytes)
        .map_err(|_| "the Edge ARP file must contain a JSON array")?;
    let mut keys = BTreeSet::new();
    let mut permits = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let invalid = |field: &str| format!("Edge ARP row {} has an invalid {field}", index + 1);
        let text = |key: &str| {
            row.get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && *s == s.trim() && !s.chars().any(char::is_control))
                .map(str::to_string)
                .ok_or_else(|| invalid(key))
        };
        if row.as_object().is_none_or(|o| o.len() != 7) {
            return Err(invalid("field list"));
        }
        let count = row["count"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .and_then(NonZeroU32::new)
            .ok_or_else(|| invalid("count"))?;
        let address = text("address")?;
        // Never allow embedded usernames, passwords, paths or query strings.
        let host = address.strip_prefix("ssh://").unwrap_or(&address);
        if !valid_host(host) {
            return Err(invalid("SSH address"));
        }
        let permit = Permit {
            device: text("device")?,
            enterprise: text("enterprise")?,
            edge: text("edge")?,
            serial: text("serial")?,
            address,
            credential: text("credential")?,
            count,
        };
        if !keys.insert((permit.device.clone(), permit.edge.clone())) {
            return Err(invalid("duplicate device and edge"));
        }
        permits.push(permit);
    }
    Ok(permits)
}

fn valid_host(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Ok(addr) = host.parse::<std::net::SocketAddr>() {
        return addr.port() != 0;
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip.parse::<std::net::Ipv6Addr>().is_ok();
    }
    let hostname = match host.split_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok_and(|n| n > 0) => name,
        Some(_) => return false,
        None => host,
    };
    !hostname.is_empty()
        && hostname.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Resolve SSH credentials only after matching the complete local scope.
/// A database reload can retire or reassign a tenant while the collector
/// is running. An old permission must never follow the replacement.
pub(super) fn bind(
    setup: &mut Setup,
    permits: &[Permit],
    secrets: &Secrets<'_>,
    inventory: Option<&Inventory>,
) -> Result<(), String> {
    for (index, p) in permits.iter().enumerate() {
        let row = index + 1;
        let Some(parent) = setup.devices.iter().find(|d| {
            d.id == p.device
                && d.vendor == Vendor::Velocloud
                && d.site.as_deref() == Some(p.enterprise.as_str())
        }) else {
            let msg = format!("Edge ARP row {row} does not match an active VeloCloud enterprise");
            if inventory.is_some() {
                eprintln!("{msg}");
                continue;
            }
            return Err(msg);
        };
        let id = format!("{}/edge/{}", p.device, p.edge);
        if setup.devices.iter().any(|d| d.id == id)
            || setup.edge_arp.iter().any(|t| t.device.id == id)
        {
            return Err(format!(
                "Edge ARP row {row} conflicts with an inventory device"
            ));
        }
        let (name, secret) = match inventory {
            Some(inv) => (
                p.credential.clone(),
                reference(inv, secrets, &p.credential, Use::Ssh),
            ),
            None => {
                let key = rsim_inventory::Credential::env(
                    "edge-arp",
                    CredentialSource::Env,
                    &p.credential,
                );
                (
                    id.clone(),
                    key.check()
                        .and_then(|_| credential_secret(secrets, &key, Use::Ssh)),
                )
            }
        };
        let secret = secret
            .map_err(|_| format!("Edge ARP row {row} requires a separate SSH key credential"))?;
        let usable = match &secret.secret {
            Secret::Key { pem, .. } => !pem.trim().is_empty(),
            Secret::Agent { socket } => socket.as_ref().is_none_or(|s| !s.as_os_str().is_empty()),
            _ => false,
        };
        if !usable
            || secret.user.trim().is_empty()
            || parent.credential == name
            || setup
                .credentials
                .get(&name)
                .is_ok_and(|other| other != secret)
        {
            return Err(format!(
                "Edge ARP row {row} requires a separate SSH key credential"
            ));
        }
        setup.credentials.insert(&name, secret);
        setup.profiles.push((
            id.clone(),
            SshProfile {
                mode: CommandMode::Shell,
                ..SshProfile::default()
            },
        ));
        setup.edge_arp.push(Bound {
            permit: p.clone(),
            device: Device {
                id,
                address: p.address.clone(),
                credential: name,
                site: None,
                route: parent.route.clone(),
                interval: parent.interval,
                vendor: Vendor::Velocloud,
                capture_bgp: CaptureBgp::Off,
            },
        });
    }
    Ok(())
}

pub(super) fn source(
    mut source: VelocloudSource,
    orchestrators: Vec<(String, Orchestrator)>,
    targets: Vec<Bound>,
    ssh: Arc<dyn Ssh>,
) -> VelocloudSource {
    for (id, o) in orchestrators {
        source = source.with_orchestrator(&id, o);
    }
    for Bound { permit, device } in targets {
        source = source.with_edge_arp(
            &permit.device,
            &permit.edge,
            EdgeArp {
                serial: permit.serial,
                target: device,
                ssh: ssh.clone(),
                count: permit.count,
            },
        );
    }
    source
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_collect::fake::FakeTransport;
    use serde_json::json;

    const ENTERPRISE: &str = "vco-lab-ent-a";
    const TARGET: &str = "vco-lab-ent-a/edge/edge-branch";
    const PORTAL: &str = "VELOCLOUD_LAB_URL=https://192.0.2.3\n\
        VELOCLOUD_LAB_ENTERPRISES=ent-a,ent-b\nVELOCLOUD_LAB_TOKEN=mock-token\n\
        VELOCLOUD_LAB_RELEASE=6.4.0\n";
    const IDENTITY: &str = "EDGE_READ_USER=read-only\nEDGE_READ_AGENT=default\n";

    fn permission() -> Value {
        json!({"device":ENTERPRISE,"enterprise":"ent-a","edge":"edge-branch",
               "serial":"S-edge-branch","address":"192.0.2.21","credential":"EDGE_READ","count":7})
    }

    fn from_file(rows: Value) -> Result<Vec<Permit>, String> {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), rows.to_string()).unwrap();
        let cli = Cli::try_parse_from([
            "rsim-collect",
            "run",
            "--edge-arp",
            file.path().to_str().unwrap(),
        ])
        .unwrap();
        let Command::Run { edge_arp, .. } = cli.command else {
            panic!()
        };
        assert_eq!(edge_arp.as_deref(), Some(file.path()));
        read(edge_arp.as_deref())
    }

    #[test]
    fn permission_requires_a_unique_scope_count_and_separate_ssh_identity() {
        let row = permission();
        assert!(from_file(json!([row, row])).is_err());
        for (field, invalid) in [
            ("count", json!(0)),
            ("count", json!(1.5)),
            ("count", json!(4_294_967_296u64)),
            ("password", json!("private-value")),
            ("address", json!("ssh://user:private-value@host")),
            ("address", json!("192.0.2.21:0")),
            ("serial", json!("")),
            ("edge", json!("edge\nbranch")),
        ] {
            let mut changed = row.clone();
            changed[field] = invalid;
            let Err(reason) = from_file(json!([changed])) else {
                panic!("accepted invalid {field}")
            };
            assert!(!reason.contains("private-value"));
        }
        let permits = from_file(json!([row])).unwrap();
        for auth in [
            "",
            "EDGE_READ_USER=reader\n",
            "EDGE_READ_AGENT=default\n",
            "EDGE_READ_USER=reader\nEDGE_READ_PASS=private-value\n",
        ] {
            let env = parse_env(&format!("{PORTAL}{auth}"));
            let mut setup = setup(&env).unwrap();
            let reason = bind(&mut setup, &permits, &Secrets::env(&env), None).unwrap_err();
            assert!(reason.contains("separate SSH key credential"));
            assert!(!reason.contains("private-value"));
            assert!(setup.edge_arp.is_empty());
        }
        let env = parse_env(&format!("{PORTAL}{IDENTITY}"));
        let mut setup = setup(&env).unwrap();
        let mut other = permits;
        other[0].enterprise = "ent-b".into();
        assert!(bind(&mut setup, &other, &Secrets::env(&env), None).is_err());
        assert!(setup.edge_arp.is_empty());
    }

    #[test]
    fn reloading_inventory_rechecks_the_ssh_reference_and_enterprise_identity() {
        let env = parse_env(&format!("{PORTAL}{IDENTITY}"));
        let records = rsim_inventory::env::import(&env).unwrap();
        let mut inv = Inventory {
            version: 1,
            credentials: records.credentials,
            devices: records.devices,
            groups: records.groups,
            ..Default::default()
        };
        let mut row = permission();
        row["credential"] = json!("arp-key");
        let permitted = from_file(json!([row])).unwrap();
        let secrets = Secrets::env(&env);
        let (mut setup, _) = setup_from_inventory(&inv, &secrets).unwrap();
        // An env prefix cannot stand in for an unknown database reference.
        assert!(bind(&mut setup, &permitted, &secrets, Some(&inv)).is_err());
        inv.credentials.push(rsim_inventory::Credential::env(
            "arp-key",
            CredentialSource::Env,
            "EDGE_READ",
        ));
        let (mut setup, _) = setup_from_inventory(&inv, &secrets).unwrap();
        bind(&mut setup, &permitted, &secrets, Some(&inv)).unwrap();
        assert_eq!(setup.edge_arp[0].device.credential, "arp-key");
        assert_eq!(setup.credentials.get("arp-key").unwrap().user, "read-only");

        // A new tenant on the same inventory device cannot inherit the permit.
        inv.devices
            .iter_mut()
            .find(|d| d.name == ENTERPRISE)
            .unwrap()
            .console_site = Some("ent-c".into());
        inv.version += 1;
        let (mut setup, _) = setup_from_inventory(&inv, &secrets).unwrap();
        bind(&mut setup, &permitted, &secrets, Some(&inv)).unwrap();
        assert!(setup.edge_arp.is_empty());
        assert!(setup.credentials.get("arp-key").is_err());
    }

    fn responses(t: &FakeTransport, d: &Device, id: u64) {
        use velocloud::{
            AGGREGATES, BGP_PEER_STATUS, EDGES, MODULES, OBJECT_GROUPS, PROFILES, ROUTE_TABLE,
            SDWAN_PEERS,
        };
        let reply = |op: &str, body: Value, value: Value| {
            t.reply(
                &d.id,
                &format!("POST {op} {body}"),
                Ok(value.to_string().into_bytes()),
            );
        };
        reply(
            AGGREGATES,
            json!({}),
            json!({"edgeCount":2,"enterprises":[{"logicalId":"ent-a","id":12},{"logicalId":"ent-b","id":13}]}),
        );
        reply(
            EDGES,
            json!({"enterpriseId":id,"with":["site","links","ha","configuration"]}),
            json!([{"id":101,"logicalId":"edge-branch","serialNumber":"S-edge-branch","softwareVersion":"6.4.0","links":[]}]),
        );
        reply(
            PROFILES,
            json!({"enterpriseId":id,"with":["modules"]}),
            json!([{"id":1,"modules":[]}]),
        );
        reply(ROUTE_TABLE, json!({"enterpriseId":id}), json!({}));
        reply(
            MODULES,
            json!({"enterpriseId":id,"edgeId":101,"modules":["WAN","controlPlane"]}),
            json!({"WAN":{"data":{"links":[]}},"controlPlane":{"data":{}}}),
        );
        reply(
            SDWAN_PEERS,
            json!({"enterpriseId":id,"edgeId":101}),
            json!([]),
        );
        for path in [BGP_PEER_STATUS, OBJECT_GROUPS] {
            reply(path, json!({"enterpriseId":id}), json!([]));
        }
        let enterprise = d.site.as_deref().unwrap();
        let path =
            format!("/api/sdwan/v2/enterprises/{enterprise}/bgpSessions?state%5Bis%5D=ESTABLISHED");
        t.reply(&d.id, &path, Ok(br#"{"data":[]}"#.to_vec()));
    }

    #[tokio::test]
    async fn only_the_opted_in_enterprise_and_matching_serial_can_issue_the_bounded_read() {
        let cli = Cli::try_parse_from(["rsim-collect", "run"]).unwrap();
        let Command::Run { edge_arp, .. } = cli.command else {
            panic!()
        };
        let default = read(edge_arp.as_deref()).unwrap();
        assert!(default.is_empty());
        let approved = from_file(json!([permission()])).unwrap();
        let mut retired = approved.clone();
        retired[0].serial = "old-serial".into();
        for (permits, allowed) in [
            (&default, false),
            (&approved, true),
            (&retired, false),
            (&approved, true),
        ] {
            let env = parse_env(&format!("{PORTAL}{IDENTITY}"));
            let mut setup = setup(&env).unwrap();
            bind(&mut setup, permits, &Secrets::env(&env), None).unwrap();
            assert_eq!(setup.devices.len(), 2);
            assert_eq!(setup.edge_arp.len(), permits.len());
            if let Some(target) = setup.edge_arp.first() {
                let d = &target.device;
                assert_eq!(d.id, TARGET);
                assert_eq!(d.route, setup.devices[0].route);
                assert_eq!(d.address, "192.0.2.21");
                let key = setup.credentials.get(&d.credential).unwrap();
                assert_eq!(key.user, "read-only");
                assert!(matches!(key.secret, Secret::Agent { socket: None }));
                assert!(
                    setup
                        .profiles
                        .iter()
                        .any(|(id, p)| id == TARGET && p.mode == CommandMode::Shell)
                );
            }
            let t = Arc::new(FakeTransport::new(Duration::ZERO));
            for (device, id) in setup.devices.iter().zip([12, 13]) {
                responses(&t, device, id);
            }
            let command = "diag ARP_DUMP --count 7";
            let arp = b"Stale Timeout: 2min | Dead Timeout: 25min | Cleanup Timeout: 240min\n\
                LAN-VLAN10\n10.10.10.20 00:00:5e:00:53:10 ALIVE 1s\n";
            t.reply(TARGET, command, Ok(arp.to_vec()));
            let vco = source(
                VelocloudSource::new(
                    t.clone(),
                    Arc::new(VelocloudMemory::new()),
                    Arc::new(TokioClock::new(1_795_420_800_000)),
                ),
                setup.orchestrators,
                setup.edge_arp,
                t.clone(),
            );
            vco.begin_cycle();
            for device in setup.devices {
                let raw = vco.fetch(&device, Duration::from_secs(30).into()).await;
                let section = raw.iter().find(|r| r.spec.name == "edge_arp").unwrap();
                if permits.is_empty() || device.id != ENTERPRISE {
                    assert!(section.absent(), "{section:?}");
                    continue;
                }
                let data =
                    serde_json::from_slice::<Value>(section.result.as_ref().unwrap()).unwrap();
                let edge = &data["edge-branch"];
                if allowed {
                    assert_eq!(edge["count"], 7);
                    assert_eq!(
                        edge["rows"][0],
                        json!({"line":3,"interface":"LAN-VLAN10","ip":"10.10.10.20","mac":"00:00:5e:00:53:10","state":"ALIVE","age":"1s"})
                    );
                } else {
                    assert_eq!(
                        edge["_capability"]["reason"],
                        "ARP_DUMP: edge serial not confirmed"
                    );
                    assert!(edge.get("rows").is_none());
                }
            }
            let commands: Vec<_> = t
                .log()
                .into_iter()
                .filter(|(id, cmd)| id == TARGET || cmd.starts_with("diag "))
                .collect();
            let expected: Vec<_> = allowed
                .then(|| (TARGET.to_string(), command.to_string()))
                .into_iter()
                .collect();
            assert_eq!(commands, expected);
        }
    }
}
