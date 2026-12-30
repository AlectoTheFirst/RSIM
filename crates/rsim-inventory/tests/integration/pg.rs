//! The SQL tests. They need `RSIM_TEST_DATABASE_URL`; with it unset they
//! print that they are skipped and pass.

use rsim_inventory::{
    Action, CaptureBgp, Change, Collection, Credential, CredentialKind, CredentialSource, Db,
    Device, EdgeDeviceBinding, Error, FabricPortBinding, GithubScenario, GithubScenarioWrite,
    GithubSecret, GithubSourceInput, GithubSync, Group, Ha, JumpHost, NewScenario, Origin, Route,
    ScenarioWrite, SecretChange, SecretInput, SecretKey, Settings, SshAlgorithms, env,
    import_changes, test_database,
};

fn credential(name: &str, key: &str) -> Credential {
    Credential::env(name, CredentialSource::Env, key)
}

fn group(name: &str) -> Group {
    Group {
        name: name.into(),
        vendor: "vyos".into(),
        description: Some("core routers".into()),
        settings: Settings {
            credential: Some("vyos".into()),
            route: Some("bastion".into()),
            capture_bgp: Some(CaptureBgp::All),
            timeout_seconds: Some(90),
            ..Settings::default()
        },
    }
}

fn device(name: &str, group: &str) -> Device {
    Device {
        name: name.into(),
        group: group.into(),
        address: "192.0.2.1".into(),
        site: Some("ams".into()),
        location: Some("rack 4".into()),
        console_site: None,
        other_names: Vec::new(),
        settings: Settings {
            ha: Some(Ha::One),
            section_timeout_seconds: Some(5),
            ..Settings::default()
        },
    }
}

fn base() -> Vec<Change> {
    vec![
        Change::PutCredential(credential("vyos", "VYOS"), None),
        Change::PutCredential(credential("jump-a", "JUMP_A"), None),
        Change::PutJumpHost(JumpHost {
            name: "a".into(),
            address: "192.0.2.20".into(),
            credential: "jump-a".into(),
            ssh_algorithms: SshAlgorithms::Legacy,
        }),
        Change::PutRoute(Route {
            name: "bastion".into(),
            proxy: Some("socks5://192.0.2.9:1080".into()),
            proxy_credential: None,
            jumps: vec!["a".into()],
        }),
        Change::PutRoute(Route {
            name: "direct".into(),
            proxy: None,
            proxy_credential: None,
            jumps: vec![],
        }),
        Change::PutGroup(group("core")),
        Change::PutDevice(device("r1", "core")),
    ]
}

#[tokio::test]
async fn long_queries_keep_insertion_order_across_connections() {
    let Some(db) = test_database("long_queries").await else {
        return;
    };
    let other = db.reopen();
    let a = format!("h{:032x}", 1);
    let b = format!("h{:032x}", 2);
    let c = format!("h{:032x}", 3);
    db.remember_query(&a, "one", 6).await.unwrap();
    other.remember_query(&b, "two", 6).await.unwrap();
    other.remember_query(&a, "one", 6).await.unwrap();
    assert!(matches!(
        db.remember_query(&a, "changed", 12).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        other.recall_query(&a).await.unwrap().as_deref(),
        Some("one")
    );
    db.remember_query(&c, "3", 6).await.unwrap();
    assert_eq!(other.recall_query(&a).await.unwrap(), None);
    assert_eq!(
        other.recall_query(&b).await.unwrap().as_deref(),
        Some("two")
    );
    assert_eq!(other.recall_query(&c).await.unwrap().as_deref(), Some("3"));
    assert_eq!(db.load().await.unwrap().version, 0);
}

#[tokio::test]
async fn the_migrations_run_once() {
    let Some(db) = test_database("the_migrations_run_once").await else {
        return;
    };
    assert!(db.migrate().await.unwrap().is_empty());
    let inv = db.load().await.unwrap();
    assert_eq!(inv.version, 0);
    assert!(inv.devices.is_empty());
}

#[tokio::test]
async fn the_other_names_of_a_device_are_stored_in_their_order() {
    let Some(db) = test_database("the_other_names_of_a_device").await else {
        return;
    };
    db.apply("tester", &base()).await.unwrap();
    assert!(db.load().await.unwrap().devices[0].other_names.is_empty());
    let named = Device {
        other_names: vec!["core-b".into(), "core-a.example.net".into()],
        ..device("r1", "core")
    };
    let v = db
        .apply("tester", &[Change::PutDevice(named.clone())])
        .await
        .unwrap();
    let inv = db.load().await.unwrap();
    assert_eq!(inv.version, v);
    assert_eq!(inv.devices, std::slice::from_ref(&named));
    let last = &db.audit(1, None).await.unwrap().records[0];
    assert_eq!(
        last.new.as_ref().unwrap()["other_names"],
        serde_json::json!(["core-b", "core-a.example.net"])
    );
    // The same names write nothing.
    assert_eq!(
        db.apply("tester", &[Change::PutDevice(named)])
            .await
            .unwrap(),
        v
    );
}

#[tokio::test]
async fn the_history_of_the_store_is_one_setting_with_its_audit() {
    let Some(db) = test_database("the_history_of_the_store").await else {
        return;
    };
    assert_eq!(db.load().await.unwrap().collection.history_days, 30);
    let put = |days| Change::PutCollection(Collection { history_days: days });
    assert_eq!(db.apply("tester", &[put(30)]).await.unwrap(), 0);
    assert_eq!(db.apply("tester", &[put(7)]).await.unwrap(), 1);
    let inv = db.load().await.unwrap();
    assert_eq!((inv.version, inv.collection.history_days), (1, 7));
    let last = &db.audit(1, None).await.unwrap().records[0];
    assert_eq!(
        (last.kind.as_str(), last.key.as_str(), last.action),
        ("collection", "collection", Action::Update)
    );
    assert_eq!(last.old.as_ref().unwrap()["history_days"], 30);
    assert_eq!(last.new.as_ref().unwrap()["history_days"], 7);
    for days in [0, 3651] {
        let e = db.apply("tester", &[put(days)]).await.unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    }
    assert_eq!(db.load().await.unwrap(), inv);
}

#[tokio::test]
async fn the_orchestrator_settings_are_stored_and_keep_their_ranges() {
    let Some(db) = test_database("the_orchestrator_settings").await else {
        return;
    };
    let mut g = group("core");
    g.settings.orchestrator_release = Some("6.4.0".into());
    g.settings.api_base = Some("/api/sdwan/v2".into());
    g.settings.concurrency = Some(16);
    g.settings.refresh_seconds = Some(0);
    let mut changes = base();
    changes[5] = Change::PutGroup(g.clone());
    db.apply("tester", &changes).await.unwrap();
    let inv = db.load().await.unwrap();
    assert_eq!(inv.groups[0].settings, g.settings);
    for (concurrency, refresh) in [(0, 0), (17, 0), (4, 86_401)] {
        let mut bad = g.clone();
        bad.settings.concurrency = Some(concurrency);
        bad.settings.refresh_seconds = Some(refresh);
        let e = db
            .apply("tester", &[Change::PutGroup(bad)])
            .await
            .unwrap_err();
        assert!(
            matches!(e, Error::Invalid(_)),
            "{concurrency} {refresh}: {e:?}"
        );
    }
    assert_eq!(db.load().await.unwrap(), inv);
}

#[tokio::test]
async fn the_interval_of_a_group_and_a_device_resolves_and_keeps_its_range() {
    let Some(db) = test_database("the_interval_resolves").await else {
        return;
    };
    let mut g = group("core");
    g.settings.interval_seconds = Some(300);
    let mut changes = base();
    changes[5] = Change::PutGroup(g);
    db.apply("tester", &changes).await.unwrap();
    let interval = |inv: &rsim_inventory::Inventory| {
        let s = &inv.resolve().unwrap()[0].settings.interval_seconds;
        (s.value, s.origin)
    };
    assert_eq!(interval(&db.load().await.unwrap()), (300, Origin::Group));
    let mut d = device("r1", "core");
    d.settings.interval_seconds = Some(86_400);
    db.apply("tester", &[Change::PutDevice(d.clone())])
        .await
        .unwrap();
    let inv = db.load().await.unwrap();
    assert_eq!(interval(&inv), (86_400, Origin::Device));
    for bad in [59, 86_401] {
        d.settings.interval_seconds = Some(bad);
        let e = db
            .apply("tester", &[Change::PutDevice(d.clone())])
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{bad}: {e:?}");
    }
    assert_eq!(db.load().await.unwrap(), inv);
}

#[tokio::test]
async fn a_write_increases_the_version_and_records_the_audit() {
    let Some(db) = test_database("a_write_increases_the_version").await else {
        return;
    };
    assert_eq!(db.apply("tester", &base()).await.unwrap(), 1);
    let inv = db.load().await.unwrap();
    assert_eq!(inv.version, 1);
    assert_eq!(inv.groups, [group("core")]);
    assert_eq!(inv.devices, [device("r1", "core")]);
    assert_eq!(inv.route("bastion").unwrap().jumps, ["a"]);
    assert!(inv.route("direct").unwrap().jumps.is_empty());
    let r = &inv.resolve().unwrap()[0];
    assert_eq!(r.settings.route.value.as_deref(), Some("bastion"));
    assert_eq!(r.settings.route.origin, Origin::Group);
    assert_eq!(r.settings.section_timeout_seconds.value, 5);
    assert_eq!(r.settings.ha.value, Ha::One);
    assert_eq!(r.settings.retries.value, 0);

    // The same records again change nothing.
    assert_eq!(db.apply("tester", &base()).await.unwrap(), 1);

    let mut d = device("r1", "core");
    d.settings.route = Some("direct".into());
    assert_eq!(
        db.apply("tester", &[Change::PutDevice(d.clone())])
            .await
            .unwrap(),
        2
    );
    let page = db.audit(100, None).await.unwrap();
    assert_eq!(page.records.len(), 8);
    let last = &page.records[0];
    assert_eq!(
        (
            last.kind.as_str(),
            last.key.as_str(),
            last.action,
            last.version
        ),
        ("device", "r1", Action::Update, 2)
    );
    assert_eq!(last.actor, "tester");
    assert_eq!(
        last.old.as_ref().unwrap()["settings"]["route"],
        serde_json::Value::Null
    );
    assert_eq!(last.new.as_ref().unwrap()["settings"]["route"], "direct");
    assert!(
        last.at.ends_with('Z') && last.at.contains('T'),
        "{}",
        last.at
    );
    assert_eq!(page.records[7].action, Action::Create);
    assert_eq!(page.records[7].version, 1);

    let first = db.audit(3, None).await.unwrap();
    assert_eq!(first.records.len(), 3);
    let next = db.audit(100, first.next_before).await.unwrap();
    assert_eq!(next.records.len(), 5);
    assert!(next.next_before.is_none());

    assert_eq!(
        db.apply("tester", &[Change::DeleteDevice("r1".into())])
            .await
            .unwrap(),
        3
    );
    let del = &db.audit(1, None).await.unwrap().records[0];
    assert_eq!(del.action, Action::Delete);
    assert!(del.new.is_none());
}

#[tokio::test]
async fn a_bad_change_writes_nothing() {
    let Some(db) = test_database("a_bad_change_writes_nothing").await else {
        return;
    };
    db.apply("tester", &base()).await.unwrap();
    let before = db.load().await.unwrap();

    let in_use = db
        .apply("tester", &[Change::DeleteGroup("core".into())])
        .await
        .unwrap_err();
    assert!(matches!(in_use, Error::Conflict(_)), "{in_use:?}");

    let missing = db
        .apply("tester", &[Change::DeleteDevice("nope".into())])
        .await
        .unwrap_err();
    assert!(matches!(missing, Error::NotFound(_)), "{missing:?}");

    let mut bad = device("r2", "core");
    bad.settings.timeout_seconds = Some(0);
    let invalid = db
        .apply(
            "tester",
            &[
                Change::PutDevice(device("r3", "core")),
                Change::PutDevice(bad),
            ],
        )
        .await
        .unwrap_err();
    assert!(matches!(invalid, Error::Invalid(_)), "{invalid:?}");

    let unknown_jump = db
        .apply(
            "tester",
            &[Change::PutRoute(Route {
                name: "x".into(),
                proxy: None,
                proxy_credential: None,
                jumps: vec!["nope".into()],
            })],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(unknown_jump, Error::Conflict(_)),
        "{unknown_jump:?}"
    );

    let bad_key = db
        .apply(
            "tester",
            &[Change::PutCredential(credential("y", "lower"), None)],
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_key, Error::Invalid(_)), "{bad_key:?}");

    assert_eq!(db.load().await.unwrap(), before);
    assert_eq!(db.audit(100, None).await.unwrap().records.len(), 7);
}

#[tokio::test]
async fn the_bindings_join_devices() {
    let Some(db) = test_database("the_bindings_join_devices").await else {
        return;
    };
    let mut changes = base();
    let mut account = device("equinix-main", "core");
    account.address = "api.equinix.com".into();
    changes.push(Change::PutDevice(account));
    changes.push(Change::PutFabricPort(FabricPortBinding {
        account: "equinix-main".into(),
        fabric_port: "port-1".into(),
        device: "r1".into(),
        port: "eth1".into(),
    }));
    changes.push(Change::PutEdgeDevice(EdgeDeviceBinding {
        account: "equinix-main".into(),
        edge_device: "ne-1".into(),
        device: "r1".into(),
    }));
    db.apply("tester", &changes).await.unwrap();
    let b = db.load().await.unwrap().bindings;
    assert_eq!(b.fabric_ports.len(), 1);
    assert_eq!(b.fabric_ports[0].port, "eth1");
    assert_eq!(b.edge_devices[0].device, "r1");

    let unknown = db
        .apply(
            "tester",
            &[Change::PutFabricPort(FabricPortBinding {
                account: "equinix-main".into(),
                fabric_port: "port-2".into(),
                device: "nope".into(),
                port: "eth1".into(),
            })],
        )
        .await
        .unwrap_err();
    assert!(matches!(unknown, Error::Conflict(_)), "{unknown:?}");

    db.apply(
        "tester",
        &[
            Change::DeleteFabricPort {
                account: "equinix-main".into(),
                fabric_port: "port-1".into(),
            },
            Change::DeleteEdgeDevice {
                account: "equinix-main".into(),
                edge_device: "ne-1".into(),
            },
        ],
    )
    .await
    .unwrap();
    assert_eq!(db.load().await.unwrap().bindings, Default::default());
}

#[tokio::test]
async fn an_env_import_round_trips() {
    let Some(db) = test_database("an_env_import_round_trips").await else {
        return;
    };
    let text = "VYOS_CORE1_IP=10.0.0.1\nVYOS_EDGE_IP=10.0.0.2\nVYOS_EDGE_VIA=\n\
                VYOS_VIA=bastion-a\nVYOS_PROXY=socks5://p:q@192.0.2.9:1080\n\
                VYOS_USER=ro\nVYOS_PASS=secret-pass\nVYOS_CAPTURE_BGP=all\n\
                JUMP_BASTION_A_IP=192.0.2.20\nJUMP_BASTION_A_USER=hop\nJUMP_BASTION_A_PASS=h\n\
                NXOS_LEAF_1_IP=192.0.2.31\nNXOS_LEAF_1_JSON=native\nNXOS_LEAF_1_CHANNELS=4\n\
                NXOS_USER=ro\nNXOS_PASS=p\nUNIFI_CONTROLLER=192.0.2.8\nUNIFI_API_KEY=k\n\
                UNIFI_TLS=none\n";
    let records = env::import(&env::parse_env(text)).unwrap();
    let version = db
        .apply("import", &import_changes(records.clone()))
        .await
        .unwrap();
    assert_eq!(version, 1);
    let inv = db.load().await.unwrap();
    let mut credentials = records.credentials.clone();
    credentials.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(inv.credentials, credentials);
    let mut devices = records.devices.clone();
    devices.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(inv.devices, devices);
    let dump = serde_json::to_string(&inv).unwrap();
    for (i, secret) in ["secret-pass", "p:q", "\"k\""].into_iter().enumerate() {
        assert!(!dump.contains(secret), "secret {i} is in the inventory");
    }
    let audit = serde_json::to_string(&db.audit(1000, None).await.unwrap()).unwrap();
    assert!(!audit.contains("secret-pass") && !audit.contains("p:q"));
    // A second import of the same file changes nothing.
    assert_eq!(
        db.apply("import", &import_changes(records)).await.unwrap(),
        1
    );
}

#[tokio::test]
async fn each_list_is_in_byte_order_of_its_key() {
    let Some(db) = test_database("each_list_is_in_byte_order").await else {
        return;
    };
    // A collation of a language puts 'ab' before 'a-c' and 'a1' before 'B1';
    // byte order puts them the other way.
    let mut changes = Vec::new();
    for n in ["ab", "a-c"] {
        changes.push(Change::PutCredential(credential(n, "VYOS"), None));
        changes.push(Change::PutJumpHost(JumpHost {
            name: n.into(),
            address: "192.0.2.20".into(),
            credential: n.into(),
            ssh_algorithms: SshAlgorithms::Modern,
        }));
        changes.push(Change::PutRoute(Route {
            name: n.into(),
            proxy: None,
            proxy_credential: None,
            jumps: vec![n.into()],
        }));
        changes.push(Change::PutGroup(Group {
            name: n.into(),
            vendor: "vyos".into(),
            description: None,
            settings: Settings::default(),
        }));
    }
    for d in ["a1", "B1"] {
        changes.push(Change::PutDevice(Device {
            name: d.into(),
            group: "ab".into(),
            address: "192.0.2.1".into(),
            site: None,
            location: None,
            console_site: None,
            other_names: Vec::new(),
            settings: Settings::default(),
        }));
        for p in ["pc", "p-c"] {
            changes.push(Change::PutFabricPort(FabricPortBinding {
                account: d.into(),
                fabric_port: p.into(),
                device: d.into(),
                port: format!("eth-{p}"),
            }));
            changes.push(Change::PutEdgeDevice(EdgeDeviceBinding {
                account: d.into(),
                edge_device: p.into(),
                device: d.into(),
            }));
        }
    }
    db.apply("tester", &changes).await.unwrap();
    let inv = db.load().await.unwrap();
    let sorted = |v: Vec<String>| {
        let mut s = v.clone();
        s.sort();
        assert_eq!(v, s);
        v
    };
    assert_eq!(
        sorted(inv.credentials.iter().map(|c| c.name.clone()).collect()),
        ["a-c", "ab"]
    );
    sorted(inv.jump_hosts.iter().map(|j| j.name.clone()).collect());
    sorted(inv.routes.iter().map(|r| r.name.clone()).collect());
    sorted(inv.groups.iter().map(|g| g.name.clone()).collect());
    let devices = sorted(inv.devices.iter().map(|d| d.name.clone()).collect());
    assert_eq!(devices, ["B1", "a1"]);
    sorted(
        inv.bindings
            .fabric_ports
            .iter()
            .map(|b| format!("{}\0{}", b.account, b.fabric_port))
            .collect(),
    );
    sorted(
        inv.bindings
            .edge_devices
            .iter()
            .map(|b| format!("{}\0{}", b.account, b.edge_device))
            .collect(),
    );
    let resolved: Vec<String> = inv.resolve().unwrap().into_iter().map(|d| d.name).collect();
    assert_eq!(resolved, devices);
}

fn managed(name: &str, kind: CredentialKind, user: Option<&str>) -> Credential {
    Credential {
        name: name.into(),
        source: CredentialSource::Managed,
        key: None,
        kind: Some(kind),
        user: user.map(Into::into),
        description: None,
        secret_revision: None,
    }
}

fn secret(v: &str) -> SecretInput {
    SecretInput {
        value: v.into(),
        passphrase: None,
    }
}

#[tokio::test]
async fn a_managed_credential_keeps_its_secret_out_of_each_read() {
    let Some(db) = test_database("a_managed_credential_keeps_its_secret").await else {
        return;
    };
    let key = SecretKey::parse(&SecretKey::generate().unwrap()).unwrap();
    let plain = "correct-horse-7319";
    let c = managed("lab", CredentialKind::Password, Some("ro"));
    let sealed = key
        .seal("lab", CredentialKind::Password, &secret(plain))
        .unwrap();

    // A new managed credential needs its secret.
    let none = db
        .apply("tester", &[Change::PutCredential(c.clone(), None)])
        .await
        .unwrap_err();
    assert!(matches!(none, Error::Invalid(_)), "{none:?}");

    assert_eq!(
        db.apply(
            "tester",
            &[Change::PutCredential(c.clone(), Some(sealed.clone()))]
        )
        .await
        .unwrap(),
        1
    );
    let inv = db.load().await.unwrap();
    assert_eq!(inv.credentials[0].secret_revision, Some(1));
    assert_eq!(inv.credentials[0].user.as_deref(), Some("ro"));

    // No read of the inventory and no audit record holds the secret or the
    // sealed bytes.
    let hex: String = sealed.bytes.iter().map(|b| format!("{b:02x}")).collect();
    let text = format!(
        "{}{}",
        serde_json::to_string(&inv).unwrap(),
        serde_json::to_string(&db.audit(100, None).await.unwrap()).unwrap()
    );
    assert!(!text.contains(plain), "{text}");
    assert!(!text.contains(&hex[2..40]), "{text}");

    // A change of the description keeps the secret and its revision.
    let mut described = inv.credentials[0].clone();
    described.description = Some("lab routers".into());
    assert_eq!(
        db.apply("tester", &[Change::PutCredential(described, None)])
            .await
            .unwrap(),
        2
    );
    let (inv, secrets) = db.load_with_secrets().await.unwrap();
    assert_eq!(inv.credentials[0].secret_revision, Some(1));
    assert_eq!(
        key.open("lab", CredentialKind::Password, &secrets["lab"])
            .unwrap(),
        secret(plain)
    );

    // A new secret alone gives one audit record and the next version.
    let before = db.audit(100, None).await.unwrap().records.len();
    let next = key
        .seal("lab", CredentialKind::Password, &secret("new-secret"))
        .unwrap();
    assert_eq!(
        db.apply(
            "tester",
            &[Change::PutCredential(
                inv.credentials[0].clone(),
                Some(next)
            )]
        )
        .await
        .unwrap(),
        3
    );
    let page = db.audit(100, None).await.unwrap();
    assert_eq!(page.records.len(), before + 1);
    assert_eq!(page.records[0].action, Action::Update);
    let (inv, secrets) = db.load_with_secrets().await.unwrap();
    assert_eq!(inv.credentials[0].secret_revision, Some(2));
    assert_eq!(
        key.open("lab", CredentialKind::Password, &secrets["lab"])
            .unwrap(),
        secret("new-secret")
    );

    // A sealed secret moved to another credential does not open.
    let other = managed("other", CredentialKind::Password, Some("ro"));
    db.apply(
        "tester",
        &[Change::PutCredential(other, Some(secrets["lab"].clone()))],
    )
    .await
    .unwrap();
    let (_, secrets) = db.load_with_secrets().await.unwrap();
    assert!(
        key.open("other", CredentialKind::Password, &secrets["other"])
            .is_err()
    );

    // A new kind needs a new secret.
    let mut api = managed("lab", CredentialKind::ApiKey, None);
    api.description = Some("lab routers".into());
    let e = db
        .apply("tester", &[Change::PutCredential(api.clone(), None)])
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");

    // An env source clears the secret.
    db.apply(
        "tester",
        &[Change::PutCredential(credential("lab", "LAB"), None)],
    )
    .await
    .unwrap();
    let (inv, secrets) = db.load_with_secrets().await.unwrap();
    assert_eq!(inv.credential("lab").unwrap(), &credential("lab", "LAB"));
    assert!(!secrets.contains_key("lab"));

    // A managed credential with a key, an env credential with a user and an
    // env credential with a secret are refused.
    let mut keyed = managed("x", CredentialKind::Password, Some("u"));
    keyed.key = Some("X".into());
    let mut env_user = credential("y", "Y");
    env_user.user = Some("u".into());
    let sealed_env = Change::PutCredential(
        credential("z", "Z"),
        Some(
            key.seal("z", CredentialKind::Password, &secret("p"))
                .unwrap(),
        ),
    );
    for change in [
        Change::PutCredential(keyed, None),
        Change::PutCredential(env_user, None),
        sealed_env,
        Change::PutCredential(managed("w", CredentialKind::ApiKey, Some("u")), None),
        Change::PutCredential(managed("v", CredentialKind::SshKey, None), None),
    ] {
        let e = db.apply("tester", &[change]).await.unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    }
}

#[tokio::test]
async fn a_collection_request_wakes_the_listener_and_is_taken_once() {
    let Some(db) = test_database("collection_requests").await else {
        return;
    };
    db.apply("tester", &base()).await.unwrap();
    let wake = std::sync::Arc::new(tokio::sync::Notify::new());
    let listener = db.listen_collect(wake.clone());
    let wait = || tokio::time::timeout(std::time::Duration::from_secs(10), wake.notified());
    wait().await.expect("the listener connects");
    let r1 = vec!["r1".to_string()];
    assert_eq!(db.request_collection("tester", &r1).await.unwrap(), r1);
    assert_eq!(db.request_collection("tester", &r1).await.unwrap(), r1);
    wait().await.expect("the notification wakes the listener");
    assert_eq!(db.take_collection_requests().await.unwrap(), r1);
    assert!(db.take_collection_requests().await.unwrap().is_empty());
    assert!(matches!(
        db.request_collection("tester", &["r9".to_string()]).await,
        Err(Error::NotFound(_))
    ));
    listener.abort();
}

/// Runs `sql` in the schema of the test database `name`.
async fn raw_sql(name: &str, sql: &str) {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let schema = format!(
        "t_{}_{}",
        name.chars()
            .map(|c| if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            })
            .collect::<String>(),
        std::process::id()
    );
    let mut config: tokio_postgres::Config = url.parse().unwrap();
    config.options(format!("-c search_path={schema}"));
    let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client.batch_execute(sql).await.unwrap();
}

fn scenario_body(name: &str, n: u64) -> serde_json::Value {
    serde_json::json!({"name": name, "n": n, "revisions": [{}], "keys": {"k": 1}})
}

fn write_of(body: serde_json::Value) -> ScenarioWrite {
    ScenarioWrite {
        body,
        description: String::new(),
        suites: vec![],
    }
}

/// Writes the scenario `name` with the counter `n` of its body plus 1.
async fn step(db: &Db, name: &str, new: &NewScenario) -> Result<u64, Error> {
    db.update_scenario(name, "tester", new, |old| {
        let n = old.map_or(0, |o| o.body["n"].as_u64().unwrap()) + 1;
        Ok::<_, Error>((Some(write_of(scenario_body(name, n))), n))
    })
    .await
}

#[tokio::test]
async fn a_workspace_scenario_is_written_renamed_and_removed_with_its_audit() {
    let Some(db) = test_database("whatif_scenarios").await else {
        return;
    };
    let ws = NewScenario::workspace();
    assert_eq!(step(&db, "a", &ws).await.unwrap(), 1);
    assert_eq!(step(&db, "a", &ws).await.unwrap(), 2);
    // A change that gives no write and a change that fails write nothing.
    let n = db
        .update_scenario("a", "tester", &ws, |old| {
            Ok::<_, Error>((None, old.unwrap().body["n"].as_u64().unwrap()))
        })
        .await
        .unwrap();
    assert_eq!(n, 2);
    let e = db
        .update_scenario("a", "tester", &ws, |_| {
            Err::<(Option<ScenarioWrite>, ()), _>(Error::Invalid("refused".into()))
        })
        .await
        .unwrap_err();
    assert_eq!(e, Error::Invalid("refused".into()));
    let a = db.get_scenario("a").await.unwrap().unwrap();
    assert_eq!(
        (a.origin.as_str(), a.body["n"].as_u64()),
        ("workspace", Some(2))
    );
    assert_eq!(a.expires_at, None);
    assert_eq!(a.updated_by, "tester");
    assert!(a.updated_at.ends_with('Z'));
    db.update_scenario("b", "ann", &ws, |_| {
        let w = ScenarioWrite {
            body: scenario_body("b", 0),
            description: "Drain wan1".into(),
            suites: vec!["edge".into()],
        };
        Ok::<_, Error>((Some(w), ()))
    })
    .await
    .unwrap();
    let names: Vec<_> = db.list_scenarios(&[]).await.unwrap();
    assert_eq!(
        names.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(names[1].suites, ["edge"]);
    assert!(db.list_scenarios(&["draft"]).await.unwrap().is_empty());

    let e = db.rename_scenario("a", "b", "tester").await.unwrap_err();
    assert!(matches!(e, Error::Conflict(_)), "{e:?}");
    let e = db.rename_scenario("x", "y", "tester").await.unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
    db.rename_scenario("a", "c", "tester").await.unwrap();
    assert_eq!(db.get_scenario("a").await.unwrap(), None);
    let c = db.get_scenario("c").await.unwrap().unwrap();
    assert_eq!(c.body["name"], "c");
    assert!(c.body.get("keys").is_none());

    assert!(db.delete_scenario("c", "tester").await.unwrap());
    assert!(!db.delete_scenario("c", "tester").await.unwrap());
    let audit = db.audit(10, None).await.unwrap().records;
    let kinds: Vec<_> = audit
        .iter()
        .map(|r| (r.kind.as_str(), r.key.as_str(), r.action))
        .collect();
    assert_eq!(
        kinds,
        [
            ("scenario", "c", Action::Delete),
            ("scenario", "c", Action::Create),
            ("scenario", "a", Action::Delete),
            ("scenario", "b", Action::Create),
            ("scenario", "a", Action::Update),
            ("scenario", "a", Action::Create),
        ]
    );
    assert_eq!(audit[4].new.as_ref().unwrap()["revisions"], 1);
}

#[tokio::test]
async fn the_writes_of_one_scenario_on_several_connections_take_turns() {
    let Some(db) = test_database("whatif_lock").await else {
        return;
    };
    let ws = NewScenario::workspace();
    step(&db, "a", &ws).await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let db = db.reopen();
        let ws = ws.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..5 {
                step(&db, "a", &ws).await.unwrap();
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let a = db.get_scenario("a").await.unwrap().unwrap();
    assert_eq!(a.body["n"], 21);
}

#[tokio::test]
async fn a_draft_lives_24_hours_after_its_last_use_and_the_prune_removes_it() {
    let Some(db) = test_database("whatif_drafts").await else {
        return;
    };
    let draft = NewScenario {
        origin: "draft".into(),
        owner_user_id: None,
        owner_session: Some("local".into()),
    };
    step(&db, "d-0123456789abcdef", &draft).await.unwrap();
    step(&db, "d-1123456789abcdef", &draft).await.unwrap();
    let d = db
        .get_scenario("d-0123456789abcdef")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.origin, "draft");
    assert_eq!(d.owner_session.as_deref(), Some("local"));
    assert!(d.expires_at.is_some());
    assert_eq!(db.list_scenarios(&["draft"]).await.unwrap().len(), 2);
    assert_eq!(db.count_drafts(1).await.unwrap(), 0);

    raw_sql(
        "whatif_drafts",
        "UPDATE scenarios SET expires_at = now() - interval '1 second'
         WHERE name = 'd-0123456789abcdef'",
    )
    .await;
    assert_eq!(db.get_scenario("d-0123456789abcdef").await.unwrap(), None);
    assert_eq!(db.list_scenarios(&["draft"]).await.unwrap().len(), 1);
    assert!(!db.delete_scenario("d-0123456789abcdef", "t").await.unwrap());
    assert_eq!(
        db.prune_expired_drafts().await.unwrap(),
        ["d-0123456789abcdef"]
    );
    assert!(db.prune_expired_drafts().await.unwrap().is_empty());
    // A draft writes no audit record.
    assert!(db.audit(10, None).await.unwrap().records.is_empty());

    let ws = NewScenario::workspace();
    step(&db, "taken", &ws).await.unwrap();
    let e = db
        .promote_draft("d-1123456789abcdef", None, "taken", "ann")
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Conflict(_)), "{e:?}");
    let e = db
        .promote_draft("d-1123456789abcdef", Some(7), "kept", "ann")
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
    db.promote_draft("d-1123456789abcdef", None, "kept", "ann")
        .await
        .unwrap();
    assert_eq!(db.get_scenario("d-1123456789abcdef").await.unwrap(), None);
    let kept = db.get_scenario("kept").await.unwrap().unwrap();
    assert_eq!(kept.origin, "workspace");
    assert_eq!((kept.expires_at, kept.owner_session), (None, None));
    assert_eq!(kept.body["name"], "kept");
    assert!(kept.body.get("keys").is_none());
}

#[tokio::test]
async fn a_workspace_suite_is_written_and_a_suite_of_a_git_source_is_refused() {
    let Some(db) = test_database("whatif_suites").await else {
        return;
    };
    let body = serde_json::json!({"rsim_suite": 1, "name": "edge", "assertions": []});
    assert!(db.put_suite("edge", &body, "ann").await.unwrap());
    assert!(!db.put_suite("edge", &body, "ann").await.unwrap());
    let s = db.get_suite("edge").await.unwrap().unwrap();
    assert_eq!(
        (s.origin.as_str(), s.body["name"].as_str()),
        ("workspace", Some("edge"))
    );
    raw_sql(
        "whatif_suites",
        "INSERT INTO suites (name, origin, body, updated_by)
         VALUES ('git', 'github_branch', '{}', 'github:ann')",
    )
    .await;
    assert_eq!(db.list_suites().await.unwrap().len(), 2);
    let e = db.put_suite("git", &body, "ann").await.unwrap_err();
    assert!(matches!(e, Error::Conflict(_)), "{e:?}");
    let e = db.delete_suite("git", "ann").await.unwrap_err();
    assert!(matches!(e, Error::Conflict(_)), "{e:?}");
    assert!(db.delete_suite("edge", "ann").await.unwrap());
    assert!(!db.delete_suite("edge", "ann").await.unwrap());
    assert_eq!(db.get_suite("edge").await.unwrap(), None);
}

#[tokio::test]
async fn a_git_source_keeps_its_sealed_secrets_and_takes_its_scenarios_with_it() {
    let Some(db) = test_database("whatif_sources").await else {
        return;
    };
    let key = SecretKey::parse(&SecretKey::generate().unwrap()).unwrap();
    let token = key
        .seal_github("infra", GithubSecret::Token, "ghp_value")
        .unwrap();
    let mut input = GithubSourceInput {
        slug: "infra".into(),
        repo: "example/network".into(),
        branch: "main".into(),
        scenarios_path: "scenarios".into(),
        suites_path: "suites".into(),
        include_prs: true,
        api_base: "https://api.github.com".into(),
        ca_pem: None,
        poll_seconds: 300,
        token: SecretChange::Set(token.clone()),
        webhook_secret: SecretChange::Keep,
    };
    assert!(db.put_github_source(&input, "admin").await.unwrap());
    let s = db.get_github_source("infra").await.unwrap().unwrap();
    assert!(s.has_token && !s.has_webhook_secret);
    let (t, w) = db.github_secrets("infra").await.unwrap();
    assert_eq!(t, Some(token.clone()));
    assert_eq!(w, None);

    input.token = SecretChange::Keep;
    input.branch = "trunk".into();
    assert!(!db.put_github_source(&input, "admin").await.unwrap());
    let (t, _) = db.github_secrets("infra").await.unwrap();
    assert_eq!(t, Some(token));
    input.token = SecretChange::Clear;
    db.put_github_source(&input, "admin").await.unwrap();
    assert!(
        !db.get_github_source("infra")
            .await
            .unwrap()
            .unwrap()
            .has_token
    );
    input.poll_seconds = 10;
    let e = db.put_github_source(&input, "admin").await.unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");

    let sync = GithubSync {
        etag: Some("\"abc\"".into()),
        sha: Some("0123abc".into()),
        error: None,
    };
    db.record_github_sync("infra", &sync).await.unwrap();
    db.record_github_sync("infra", &GithubSync::default())
        .await
        .unwrap();
    let s = db.get_github_source("infra").await.unwrap().unwrap();
    assert_eq!(s.etag.as_deref(), Some("\"abc\""));
    assert_eq!(s.last_sha.as_deref(), Some("0123abc"));
    assert!(s.last_synced_at.is_some());
    assert_eq!(db.list_github_sources().await.unwrap(), [s]);

    raw_sql(
        "whatif_sources",
        "INSERT INTO scenarios (name, origin, body, source_slug, updated_by)
         VALUES ('git', 'github_branch', '{}', 'infra', 'github:ann')",
    )
    .await;
    assert!(db.delete_github_source("infra", "admin").await.unwrap());
    assert!(!db.delete_github_source("infra", "admin").await.unwrap());
    assert_eq!(db.get_scenario("git").await.unwrap(), None);
    let e = db
        .record_github_sync("infra", &GithubSync::default())
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
}

fn source_input(slug: &str, poll_seconds: i32) -> GithubSourceInput {
    GithubSourceInput {
        slug: slug.into(),
        repo: "example/network".into(),
        branch: "main".into(),
        scenarios_path: "scenarios".into(),
        suites_path: "suites".into(),
        include_prs: true,
        api_base: "https://api.github.com".into(),
        ca_pem: None,
        poll_seconds,
        token: SecretChange::Keep,
        webhook_secret: SecretChange::Keep,
    }
}

fn synced(name: &str, origin: &str, slug: &str, sha: &str) -> GithubScenario {
    GithubScenario {
        name: name.into(),
        origin: origin.into(),
        source_slug: slug.into(),
        source_path: format!("scenarios/{name}.json"),
        source_ref: "main".into(),
        source_sha: sha.into(),
        pr_number: None,
        pr_url: None,
    }
}

fn sync_write(name: &str, error: Option<&str>) -> GithubScenarioWrite {
    GithubScenarioWrite {
        write: ScenarioWrite {
            body: serde_json::json!({"name": name}),
            description: "from git".into(),
            suites: vec!["edge".into()],
        },
        sync_error: error.map(str::to_string),
    }
}

#[tokio::test]
async fn a_sync_writes_the_scenarios_and_suites_of_its_source_only() {
    let Some(db) = test_database("whatif_sync").await else {
        return;
    };
    db.put_github_source(&source_input("infra", 300), "admin")
        .await
        .unwrap();
    db.put_github_source(&source_input("other", 0), "admin")
        .await
        .unwrap();

    let meta = synced("wan", "github_branch", "infra", "aaa");
    let seen = db
        .sync_scenario(&meta, "github:ann", |old| {
            Ok::<_, Error>((Some(sync_write("wan", None)), old.is_some()))
        })
        .await
        .unwrap();
    assert!(!seen);
    let row = db.get_scenario("wan").await.unwrap().unwrap();
    assert_eq!(row.origin, "github_branch");
    assert_eq!(row.source_slug.as_deref(), Some("infra"));
    assert_eq!(row.source_sha.as_deref(), Some("aaa"));
    assert_eq!(row.suites, ["edge"]);
    assert_eq!(GithubScenario::of(&row), meta);

    let meta = synced("wan", "github_branch", "infra", "bbb");
    let old = db
        .sync_scenario(&meta, "github:ann", |old| {
            Ok::<_, Error>((Some(sync_write("wan", Some("layer 1: conflict"))), old))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.source_sha.as_deref(), Some("aaa"));
    let row = db.get_scenario("wan").await.unwrap().unwrap();
    assert_eq!(row.source_sha.as_deref(), Some("bbb"));
    assert_eq!(row.sync_error.as_deref(), Some("layer 1: conflict"));
    assert!(db.set_scenario_sync_error("wan", None).await.unwrap());
    assert_eq!(
        db.get_scenario("wan").await.unwrap().unwrap().sync_error,
        None
    );

    // A change that gives no write writes nothing.
    let meta_new = synced("idle", "github_branch", "infra", "aaa");
    db.sync_scenario(&meta_new, "github:ann", |_| Ok::<_, Error>((None, ())))
        .await
        .unwrap();
    assert_eq!(db.get_scenario("idle").await.unwrap(), None);

    // A workspace scenario and a scenario of another source keep their rows.
    db.update_scenario("mine", "ann", &NewScenario::workspace(), |_| {
        Ok::<_, Error>((
            Some(ScenarioWrite {
                body: serde_json::json!({"name": "mine"}),
                description: String::new(),
                suites: Vec::new(),
            }),
            (),
        ))
    })
    .await
    .unwrap();
    for (meta, name) in [
        (synced("mine", "github_branch", "infra", "aaa"), "mine"),
        (synced("wan", "github_branch", "other", "aaa"), "wan"),
        (synced("wan", "github_pr", "infra", "aaa"), "wan"),
    ] {
        let e = db
            .sync_scenario(&meta, "github:ann", |_| {
                Ok::<_, Error>((Some(sync_write(name, None)), ()))
            })
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e:?}");
    }
    assert_eq!(
        db.get_scenario("mine").await.unwrap().unwrap().origin,
        "workspace"
    );
    assert!(!db.set_scenario_sync_error("mine", Some("x")).await.unwrap());

    let mut pr = synced("wan--pr-7", "github_pr", "infra", "ccc");
    pr.pr_number = Some(7);
    pr.pr_url = Some("https://github.example.com/example/network/pull/7".into());
    db.sync_scenario(&pr, "github:bob", |_| {
        Ok::<_, Error>((Some(sync_write("wan--pr-7", None)), ()))
    })
    .await
    .unwrap();
    let rows = db.github_scenarios("infra").await.unwrap();
    let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["wan", "wan--pr-7"]);
    assert_eq!(rows[1].pr_number, Some(7));

    // The removal keeps the names of `keep`, the other origin and the other
    // sources.
    let gone = db
        .delete_github_scenarios("infra", "github_pr", &[])
        .await
        .unwrap();
    assert_eq!(gone, ["wan--pr-7"]);
    let gone = db
        .delete_github_scenarios("infra", "github_branch", &["wan".into()])
        .await
        .unwrap();
    assert!(gone.is_empty());
    let gone = db
        .delete_github_scenarios("infra", "github_branch", &[])
        .await
        .unwrap();
    assert_eq!(gone, ["wan"]);
    assert!(db.get_scenario("mine").await.unwrap().is_some());

    let body = serde_json::json!({"rsim_suite": 1, "name": "edge", "assertions": []});
    db.sync_suite(
        "edge",
        &body,
        "infra",
        "suites/edge.json",
        "aaa",
        "github:ann",
    )
    .await
    .unwrap();
    db.sync_suite(
        "edge",
        &body,
        "infra",
        "suites/edge.json",
        "bbb",
        "github:ann",
    )
    .await
    .unwrap();
    let s = db.get_suite("edge").await.unwrap().unwrap();
    assert_eq!(
        (s.origin.as_str(), s.source_sha.as_deref()),
        ("github_branch", Some("bbb"))
    );
    let e = db
        .sync_suite(
            "edge",
            &body,
            "other",
            "suites/edge.json",
            "aaa",
            "github:ann",
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Conflict(_)), "{e:?}");
    db.put_suite("local", &body, "ann").await.unwrap();
    let e = db
        .sync_suite(
            "local",
            &body,
            "infra",
            "suites/local.json",
            "aaa",
            "github:ann",
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Conflict(_)), "{e:?}");
    assert_eq!(
        db.delete_github_suites("infra", &["edge".into()])
            .await
            .unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        db.delete_github_suites("infra", &[]).await.unwrap(),
        ["edge"]
    );
    assert!(db.get_suite("local").await.unwrap().is_some());

    // The source `infra` polls and has no sync yet. The source `other`
    // does not poll.
    assert_eq!(db.due_github_sources().await.unwrap(), ["infra"]);
    db.record_github_sync("infra", &GithubSync::default())
        .await
        .unwrap();
    assert!(db.due_github_sources().await.unwrap().is_empty());
    raw_sql(
        "whatif_sync",
        "UPDATE github_sources SET last_synced_at = now() - interval '301 seconds'
         WHERE slug = 'infra'",
    )
    .await;
    assert_eq!(db.due_github_sources().await.unwrap(), ["infra"]);
}

#[tokio::test]
async fn overlapping_collections_keep_the_first_actor_and_reject_missing_names_atomically() {
    let name = "collection_batch";
    let Some(db) = test_database(name).await else {
        return;
    };
    db.apply("tester", &base()).await.unwrap();
    raw_sql(
        name,
        "INSERT INTO devices (name, device_group, address)
        SELECT 'n'||lpad(i::text,5,'0'), 'core', '192.0.2.2' FROM generate_series(1,20000) i;
        CREATE TABLE batches (n int);
        CREATE FUNCTION count_batch() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN INSERT INTO batches SELECT count(*) FROM added; RETURN NULL; END $$;
        CREATE TRIGGER count_batch AFTER INSERT ON collection_requests
            REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION count_batch()",
    )
    .await;
    let devices = (1..=20_000).map(|i| format!("n{i:05}")).collect::<Vec<_>>();
    let small = &devices[..500];
    let begin = std::time::Instant::now();
    let (requested, version) = tokio::join!(db.request_collection("small", small), async {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let wait = std::time::Instant::now();
        let version = db.version().await.unwrap();
        eprintln!("500 devices competing version wait {:?}", wait.elapsed());
        version
    });
    eprintln!("500 devices request and version {:?}", begin.elapsed());
    assert_eq!(requested.unwrap(), small);
    assert!(version > 0);
    assert_eq!(db.take_collection_requests().await.unwrap(), small);
    let mut bad = devices.clone();
    bad.extend(["missing".into(), "absent".into()]);
    assert!(
        matches!(db.request_collection("test",&bad).await,Err(Error::NotFound(reason)) if reason.ends_with("missing"))
    );
    assert!(db.take_collection_requests().await.unwrap().is_empty());
    let first = vec![devices[1].clone(), devices[0].clone(), devices[1].clone()];
    assert_eq!(
        db.request_collection("first", &first).await.unwrap(),
        devices[..2]
    );
    let other = db.reopen();
    let start = std::time::Instant::now();
    let (a, b, version) = tokio::join!(
        db.request_collection("second", &devices),
        other.request_collection("third", &devices[10_000..]),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            let wait = std::time::Instant::now();
            let version = db.version().await.unwrap();
            eprintln!("competing version wait {:?}", wait.elapsed());
            version
        }
    );
    eprintln!("overlapping requests {:?}", start.elapsed());
    assert_eq!(a.unwrap(), devices);
    assert_eq!(b.unwrap(), devices[10_000..]);
    assert!(version > 0);
    raw_sql(
        name,
        "DO $$ BEGIN
        ASSERT (SELECT count(*) FROM batches) = 4;
        ASSERT (SELECT sum(n) FROM batches) = 20500;
        ASSERT (SELECT count(*) FROM collection_requests WHERE actor = 'first') = 2;
    END $$",
    )
    .await;
    assert_eq!(db.take_collection_requests().await.unwrap(), devices);
    assert!(db.take_collection_requests().await.unwrap().is_empty());
}
