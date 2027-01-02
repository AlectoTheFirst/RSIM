//! Site projections need both inventory access and permission for the device table.
use rsim_api::{
    handler::{Request, Settings, State},
    inventory::{InventoryHandle, route},
};
use rsim_inventory::{
    AuthSource, Change, Device, Group, Principal, SCOPE_INVENTORY_READ, SCOPE_TWIN_CONFIG,
    SCOPE_TWIN_SOURCES, SCOPE_TWIN_TABLES, Site, Via,
};
use std::sync::Arc;

#[test]
fn sites_respect_the_table_allowlist_and_never_serve_settings() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let Some(db) = rt.block_on(rsim_inventory::test_database("api_site_labels")) else {
        return;
    };
    let device = |name: &str, address: &str, site: Option<&str>| {
        Change::PutDevice(Device {
            name: name.into(),
            group: "routers".into(),
            address: address.into(),
            site: site.map(str::to_string),
            location: None,
            console_site: None,
            other_names: Vec::new(),
            settings: Default::default(),
        })
    };
    let changes = [
        Change::PutGroup(Group {
            name: "routers".into(),
            vendor: "vyos".into(),
            description: None,
            settings: Default::default(),
        }),
        Change::PutSite(Site {
            display_name: Some("Test lab".into()),
            country: Some("Germany".into()),
            timezone: Some("Europe/Berlin".into()),
            ..Site::manual("lab")
        }),
        device("edge", "192.0.2.1", Some("lab")),
        device("loose", "192.0.2.2", None),
    ];
    assert_eq!(rt.block_on(db.apply("tester", &changes)).unwrap(), 1);
    let state = State::new(Settings {
        listen: ([127, 0, 0, 1], 8787).into(),
        store: None,
        allow_origins: vec![],
        max_body: 65536,
        public_origins: vec![],
        trusted_proxies: vec![],
    })
    .with_inventory(InventoryHandle::new(Arc::new(db), rt.handle().clone()));
    let mut user = Principal {
        user_id: 1,
        name: "reader".into(),
        auth_source: AuthSource::Local,
        tiers: vec![],
        scopes: vec![SCOPE_TWIN_TABLES.into(), SCOPE_INVENTORY_READ.into()],
        allowed_tables: None,
        via: Via::Session,
    };
    let call = |path: &str, query: Vec<(&str, &str)>, user: Option<&Principal>| {
        route(
            &state,
            &Request {
                method: "GET".into(),
                query: query
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
                ..Request::default()
            },
            &[path],
            user,
        )
    };
    let schema = rsim_api::openapi::document();
    let assigned =
        serde_json::json!({"version":"1","total":1,"devices":[{"name":"edge","site":"lab"}]});
    for (path, query, expected) in [
        (
            "site-names",
            vec![],
            serde_json::json!({"version":"1","names":["lab"],"sites":[{"name":"lab","display_name":"Test lab","country":"Germany","source":"manual"}],"more":false}),
        ),
        ("site-members", vec![("site", "lab")], assigned.clone()),
        ("device-sites", vec![("device", "edge")], assigned.clone()),
        (
            "device-sites",
            vec![("device", "loose"), ("device", "edge")],
            assigned,
        ),
        (
            "device-sites",
            vec![("device", "loose")],
            serde_json::json!({"version":"1","total":0,"devices":[]}),
        ),
    ] {
        let verify = |who: Option<&Principal>| {
            let response = call(path, query.clone(), who).unwrap();
            assert_eq!(response.status, 200, "{path}");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&response.body).unwrap(),
                expected,
                "{path}"
            );
        };
        verify(None);
        let security = &schema["paths"][format!("/v1/inventory/{path}")]["get"]["security"];
        assert_eq!(
            security[0]["session"],
            serde_json::json!([SCOPE_INVENTORY_READ, SCOPE_TWIN_TABLES])
        );
        assert_eq!(security[1]["token"], security[0]["session"]);
        for (via, scope) in [
            (Via::Session, SCOPE_TWIN_SOURCES),
            (Via::Token(1), SCOPE_TWIN_CONFIG),
        ] {
            user.via = via;
            user.scopes = vec![
                SCOPE_INVENTORY_READ.into(),
                SCOPE_TWIN_TABLES.into(),
                scope.into(),
            ];
            user.allowed_tables = Some(vec!["devices".into()]);
            verify(Some(&user));
            user.allowed_tables = Some(vec!["interfaces".into()]);
            assert_eq!(
                call(path, query.clone(), Some(&user)).err().unwrap().status,
                403
            );
        }
        user.allowed_tables = None;
        for scope in [SCOPE_TWIN_TABLES, SCOPE_INVENTORY_READ] {
            user.scopes = vec![scope.into()];
            assert_eq!(
                call(path, query.clone(), Some(&user)).err().unwrap().status,
                403
            );
        }
    }
    for (path, query) in [
        ("site-names", vec![("offset", "50")]),
        ("device-sites", vec![("device", "d"); 65]),
        ("site-members", vec![]),
    ] {
        assert_eq!(call(path, query, None).err().unwrap().status, 422);
    }
}
