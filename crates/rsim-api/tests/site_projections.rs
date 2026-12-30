//! Site projections need both inventory access and permission for the device table.
use rsim_api::{
    handler::{Request, Settings, State},
    inventory::{InventoryHandle, route},
};
use rsim_inventory::{
    AuthSource, Principal, SCOPE_INVENTORY_READ, SCOPE_TWIN_CONFIG, SCOPE_TWIN_SOURCES,
    SCOPE_TWIN_TABLES, Via,
};
use std::sync::Arc;

#[test]
fn sites_respect_the_table_allowlist_and_never_serve_settings() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let Some(db) = rt.block_on(rsim_inventory::test_database("api_site_labels")) else {
        return;
    };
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
    for (path, query) in [
        ("site-names", vec![]),
        ("site-members", vec![("site", "lab")]),
        ("device-sites", vec![("device", "edge")]),
    ] {
        let expected = call(path, query.clone(), None).unwrap().body;
        let text = std::str::from_utf8(&expected).unwrap();
        assert!(
            !text.contains("settings") && !text.contains("credential") && !text.contains("address")
        );
        let security = &schema["paths"][format!("/v1/inventory/{path}")]["get"]["security"];
        assert_eq!(
            security[0]["session"],
            serde_json::json!([SCOPE_INVENTORY_READ, SCOPE_TWIN_TABLES])
        );
        assert_eq!(security[1]["token"], security[0]["session"]);
        for scope in [SCOPE_TWIN_SOURCES, SCOPE_TWIN_CONFIG] {
            user.scopes = vec![
                SCOPE_INVENTORY_READ.into(),
                SCOPE_TWIN_TABLES.into(),
                scope.into(),
            ];
            user.allowed_tables = Some(vec!["devices".into()]);
            assert_eq!(
                call(path, query.clone(), Some(&user)).unwrap().body,
                expected
            );
            user.allowed_tables = Some(vec!["interfaces".into()]);
            assert_eq!(
                call(path, query.clone(), Some(&user)).err().unwrap().status,
                403
            );
            user.via = Via::Token(1);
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
