//! SQL tests for users, access tiers, SSO providers, group mappings,
//! sessions and API tokens. They need `RSIM_TEST_DATABASE_URL`; with it
//! unset they print that they are skipped and pass.

use rsim_inventory::{
    Attempt, AuthSettings, AuthSource, CreateTokenInput, Db, Error, FederatedSignIn,
    FederatedSignInInput, GroupMappingInput, Principal, PutTierInput, PutUserInput, SCOPE_ADMIN,
    SCOPE_INVENTORY_WRITE, SCOPE_MCP, SCOPE_TOKENS_OWN, SCOPE_TWIN_QUERY, SCOPE_TWIN_TABLES,
    SCOPE_WHATIF_READ, SsoProtocol, SsoProviderInput, TIER_ADMIN, TIER_CHANGE_ASSESSOR,
    TIER_MCP_ACCESS, TIER_READ_ALL, TOKEN_PREFIX, Via, hash_password, new_secret, secret_hash,
    test_database,
};

fn password_hash() -> String {
    let (password, _) = new_secret("").unwrap();
    hash_password(&password).unwrap()
}

async fn with_admin(name: &str) -> Option<(Db, Principal, Vec<u8>)> {
    let db = test_database(name).await?;
    assert!(db.setup_open().await.unwrap());
    let (_, session) = new_secret("").unwrap();
    let admin = db
        .setup("admin", &password_hash(), &session, "192.0.2.1")
        .await
        .unwrap();
    Some((db, admin, session))
}

#[tokio::test]
async fn the_setup_makes_one_admin_only() {
    let Some((db, admin, session)) = with_admin("auth_setup").await else {
        return;
    };
    assert_eq!(admin.tiers, [TIER_ADMIN]);
    assert!(admin.has(SCOPE_ADMIN));
    assert!(admin.has(SCOPE_TOKENS_OWN));
    assert!(!db.setup_open().await.unwrap());
    let (_, other) = new_secret("").unwrap();
    let again = db
        .setup("other", &password_hash(), &other, "192.0.2.2")
        .await;
    assert!(matches!(again, Err(Error::Conflict(_))), "{again:?}");
    let p = db.session(&session).await.unwrap().unwrap();
    assert_eq!(p.name, "admin");
    assert_eq!(p.via, Via::Session);
    assert!(p.has(SCOPE_ADMIN));
}

#[tokio::test]
async fn parallel_setups_make_one_admin() {
    let Some(db) = test_database("auth_setup_race").await else {
        return;
    };
    let hash = password_hash();
    let mut tasks = Vec::new();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(4));
    for i in 0..4 {
        let db = db.reopen();
        let hash = hash.clone();
        let start = barrier.clone();
        tasks.push(tokio::spawn(async move {
            let (_, s) = new_secret("").unwrap();
            start.wait().await;
            db.setup(&format!("admin{i}"), &hash, &s, "192.0.2.1").await
        }));
    }
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(principal) => {
                assert_eq!(principal.tiers, [TIER_ADMIN]);
                ok += 1;
            }
            Err(error) => assert_eq!(error, Error::Conflict("a user exists".into())),
        }
    }
    assert_eq!(ok, 1);
    assert_eq!(db.users().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_session_ends_at_sign_out_and_for_a_disabled_user() {
    let Some((db, admin, session)) = with_admin("auth_sessions").await else {
        return;
    };
    db.end_session(&session, "192.0.2.1").await.unwrap();
    assert_eq!(db.session(&session).await.unwrap(), None);

    db.put_user(
        "admin",
        "viewer1",
        &PutUserInput {
            tier: Some(TIER_READ_ALL),
            manage_own_api_keys: Some(false),
            disabled: false,
            password_hash: Some(&password_hash()),
        },
    )
    .await
    .unwrap();
    let acc = db.account("viewer1").await.unwrap().unwrap();
    let (_, s) = new_secret("").unwrap();
    db.start_session(acc.user_id, "viewer1", &s, "192.0.2.3")
        .await
        .unwrap();
    let p = db.session(&s).await.unwrap().unwrap();
    assert!(p.has(SCOPE_TWIN_QUERY));
    assert!(!p.has(SCOPE_WHATIF_READ));
    assert!(!p.has(SCOPE_TOKENS_OWN));
    db.put_user(
        &admin.name,
        "viewer1",
        &PutUserInput {
            tier: Some(TIER_READ_ALL),
            manage_own_api_keys: Some(false),
            disabled: true,
            password_hash: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(db.session(&s).await.unwrap(), None);
}

#[tokio::test]
async fn a_token_works_until_revoked_and_tracks_current_tier_scopes() {
    let Some((db, admin, _)) = with_admin("auth_tokens").await else {
        return;
    };
    let (text, hash) = new_secret(TOKEN_PREFIX).unwrap();
    let info = db
        .create_token(
            &admin,
            &CreateTokenInput {
                name: "ci",
                scopes: &[SCOPE_TWIN_QUERY.into(), SCOPE_INVENTORY_WRITE.into()],
                allowed_tables: None,
                expires_days: Some(30),
                token_hash: &hash,
            },
        )
        .await
        .unwrap();
    assert!(info.expires_at.is_some());
    let p = db.api_token(&secret_hash(&text)).await.unwrap().unwrap();
    assert_eq!(p.via, Via::Token(info.id));
    assert_eq!(p.scopes, [SCOPE_TWIN_QUERY, SCOPE_INVENTORY_WRITE]);
    assert!(!p.has(SCOPE_TOKENS_OWN));

    db.put_user(
        &admin.name,
        "second",
        &PutUserInput {
            tier: Some(TIER_ADMIN),
            manage_own_api_keys: Some(false),
            disabled: false,
            password_hash: Some(&password_hash()),
        },
    )
    .await
    .unwrap();
    db.put_user(
        "second",
        "admin",
        &PutUserInput {
            tier: Some(TIER_READ_ALL),
            manage_own_api_keys: Some(false),
            disabled: false,
            password_hash: None,
        },
    )
    .await
    .unwrap();
    let p = db.api_token(&hash).await.unwrap().unwrap();
    assert_eq!(p.scopes, [SCOPE_TWIN_QUERY]);

    db.admin_revoke_token("second", info.id).await.unwrap();
    assert_eq!(db.api_token(&hash).await.unwrap(), None);
    let listed = db.tokens(admin.user_id).await.unwrap();
    assert!(listed[0].revoked);
    assert_eq!(db.api_token(&secret_hash("rsim_00")).await.unwrap(), None);
}

#[tokio::test]
async fn custom_tier_table_allowlist_and_own_tokens_opt_in() {
    let Some((db, _, _)) = with_admin("auth_custom_tier").await else {
        return;
    };
    let tier = db
        .put_tier(
            "admin",
            "fib-only",
            &PutTierInput {
                scopes: &[SCOPE_TWIN_TABLES.into()],
                allowed_tables: Some(&["fib".into(), "routes".into()]),
                default_own_tokens: false,
            },
        )
        .await
        .unwrap();
    assert!(!tier.built_in);
    assert_eq!(
        tier.allowed_tables,
        Some(vec!["fib".into(), "routes".into()])
    );

    // Built-in tiers cannot be changed or deleted.
    assert!(matches!(
        db.put_tier(
            "admin",
            TIER_READ_ALL,
            &PutTierInput {
                scopes: &[SCOPE_TWIN_QUERY.into()],
                allowed_tables: None,
                default_own_tokens: false,
            },
        )
        .await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        db.delete_tier("admin", TIER_READ_ALL).await,
        Err(Error::Conflict(_))
    ));

    db.put_user(
        "admin",
        "analyst",
        &PutUserInput {
            tier: Some("fib-only"),
            manage_own_api_keys: Some(false),
            disabled: false,
            password_hash: Some(&password_hash()),
        },
    )
    .await
    .unwrap();
    let acc = db.account("analyst").await.unwrap().unwrap();
    let p = db
        .principal_for_session(acc.user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(p.allows_table("fib"));
    assert!(!p.allows_table("bgp-sessions"));
    assert!(!p.has(SCOPE_TOKENS_OWN));

    // Cannot create token without rsim.tokens.own.
    let (_, h1) = new_secret(TOKEN_PREFIX).unwrap();
    assert!(matches!(
        db.create_token(
            &p,
            &CreateTokenInput {
                name: "x",
                scopes: &[SCOPE_TWIN_TABLES.into()],
                allowed_tables: None,
                expires_days: None,
                token_hash: &h1,
            },
        )
        .await,
        Err(Error::Invalid(_))
    ));

    // Enable manage_own_api_keys for analyst.
    db.put_user(
        "admin",
        "analyst",
        &PutUserInput {
            tier: Some("fib-only"),
            manage_own_api_keys: Some(true),
            disabled: false,
            password_hash: None,
        },
    )
    .await
    .unwrap();
    let p = db
        .principal_for_session(acc.user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(p.has(SCOPE_TOKENS_OWN));

    // Cannot create token with table outside tier allowlist.
    assert!(matches!(
        db.create_token(
            &p,
            &CreateTokenInput {
                name: "bad-table",
                scopes: &[SCOPE_TWIN_TABLES.into()],
                allowed_tables: Some(&["bgp-sessions".into()]),
                expires_days: None,
                token_hash: &h1,
            },
        )
        .await,
        Err(Error::Invalid(_))
    ));

    // Can create token narrowed to fib.
    let (_, h2) = new_secret(TOKEN_PREFIX).unwrap();
    db.create_token(
        &p,
        &CreateTokenInput {
            name: "fib-token",
            scopes: &[SCOPE_TWIN_TABLES.into()],
            allowed_tables: Some(&["fib".into()]),
            expires_days: None,
            token_hash: &h2,
        },
    )
    .await
    .unwrap();
    let tp = db.api_token(&h2).await.unwrap().unwrap();
    assert!(tp.allows_table("fib"));
    assert!(!tp.allows_table("routes"));

    // Custom tier in use cannot be deleted.
    assert!(matches!(
        db.delete_tier("admin", "fib-only").await,
        Err(Error::Conflict(_))
    ));
}

#[tokio::test]
async fn federated_sign_in_is_deny_by_default_and_unions_groups() {
    let Some((db, _, _)) = with_admin("auth_federated").await else {
        return;
    };
    db.put_sso_provider(
        "admin",
        "corp",
        &SsoProviderInput {
            display_name: "Corp OIDC".into(),
            protocol: SsoProtocol::Oidc,
            enabled: true,
            issuer_url: Some("https://idp.example.com".into()),
            client_id: Some("rsim-client".into()),
            sealed: None,
            clear_secret: false,
            oidc_scopes: None,
            group_claim: None,
            username_claim: None,
            ca_file: None,
            sp_entity_id: None,
            idp_entity_id: None,
            idp_sso_url: None,
            idp_certificates: vec![],
            group_attribute: None,
            username_attribute: None,
            want_assertions_signed: None,
        },
    )
    .await
    .unwrap();
    db.put_tier(
        "admin",
        "fib-reader",
        &PutTierInput {
            scopes: &[SCOPE_TWIN_TABLES.into()],
            allowed_tables: Some(&["fib".into()]),
            default_own_tokens: false,
        },
    )
    .await
    .unwrap();
    let m1 = db
        .create_group_mapping(
            "admin",
            &GroupMappingInput {
                provider: "corp",
                external_group: "net-fib",
                tier: "fib-reader",
                manage_own_api_keys: true,
                enabled: true,
            },
        )
        .await
        .unwrap();
    db.create_group_mapping(
        "admin",
        &GroupMappingInput {
            provider: "corp",
            external_group: "net-mcp",
            tier: TIER_MCP_ACCESS,
            manage_own_api_keys: false,
            enabled: true,
        },
    )
    .await
    .unwrap();

    // Unmapped group is refused.
    let (_, s0) = new_secret("").unwrap();
    let refused = db
        .federated_sign_in(&FederatedSignInInput {
            provider_slug: "corp",
            external_subject: "sub-1",
            preferred_name: "Alice@Example.com",
            groups: &["other-group".into()],
            session_hash: &s0,
            client_addr: "192.0.2.10",
        })
        .await
        .unwrap();
    assert_eq!(refused, FederatedSignIn::GroupNotAllowed);

    // Mapped groups union tiers and preserve table restriction.
    let (_, s1) = new_secret("").unwrap();
    let FederatedSignIn::Allowed(p) = db
        .federated_sign_in(&FederatedSignInInput {
            provider_slug: "corp",
            external_subject: "sub-1",
            preferred_name: "Alice@Example.com",
            groups: &["net-fib".into(), "net-mcp".into()],
            session_hash: &s1,
            client_addr: "192.0.2.10",
        })
        .await
        .unwrap()
    else {
        panic!("expected allowed federated sign-in");
    };
    assert_eq!(p.auth_source, AuthSource::Oidc);
    assert_eq!(p.tiers, ["fib-reader", TIER_MCP_ACCESS]);
    assert!(p.has(SCOPE_TWIN_TABLES));
    assert!(p.has(SCOPE_MCP));
    assert!(p.has(SCOPE_TOKENS_OWN));
    assert_eq!(p.allowed_tables, Some(vec!["fib".into()]));

    // Federated API tokens require expiry bounded by sso_token_max_days.
    db.put_auth_settings(
        "admin",
        &AuthSettings {
            local_enabled: true,
            sso_token_max_days: 30,
        },
    )
    .await
    .unwrap();
    let (_, th) = new_secret(TOKEN_PREFIX).unwrap();
    assert!(matches!(
        db.create_token(
            &p,
            &CreateTokenInput {
                name: "no-exp",
                scopes: &[SCOPE_MCP.into()],
                allowed_tables: None,
                expires_days: None,
                token_hash: &th,
            },
        )
        .await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        db.create_token(
            &p,
            &CreateTokenInput {
                name: "too-long",
                scopes: &[SCOPE_MCP.into()],
                allowed_tables: None,
                expires_days: Some(31),
                token_hash: &th,
            },
        )
        .await,
        Err(Error::Invalid(_))
    ));
    db.create_token(
        &p,
        &CreateTokenInput {
            name: "ok",
            scopes: &[SCOPE_MCP.into(), SCOPE_TWIN_TABLES.into()],
            allowed_tables: None,
            expires_days: Some(30),
            token_hash: &th,
        },
    )
    .await
    .unwrap();
    assert!(db.api_token(&th).await.unwrap().is_some());

    // Disabling a mapping immediately updates the active session.
    db.put_group_mapping(
        "admin",
        m1.id,
        &GroupMappingInput {
            provider: "corp",
            external_group: "net-fib",
            tier: "fib-reader",
            manage_own_api_keys: true,
            enabled: false,
        },
    )
    .await
    .unwrap();
    let refreshed = db.session(&s1).await.unwrap().unwrap();
    assert_eq!(refreshed.tiers, [TIER_MCP_ACCESS]);
    assert!(!refreshed.has(SCOPE_TWIN_TABLES));
    assert!(!refreshed.has(SCOPE_TOKENS_OWN));
}

#[tokio::test]
async fn the_last_local_admin_stays() {
    let Some((db, _, _)) = with_admin("auth_last_admin").await else {
        return;
    };
    for r in [
        db.put_user(
            "admin",
            "admin",
            &PutUserInput {
                tier: Some(TIER_CHANGE_ASSESSOR),
                manage_own_api_keys: None,
                disabled: false,
                password_hash: None,
            },
        )
        .await
        .map(|_| ()),
        db.put_user(
            "admin",
            "admin",
            &PutUserInput {
                tier: Some(TIER_ADMIN),
                manage_own_api_keys: None,
                disabled: true,
                password_hash: None,
            },
        )
        .await
        .map(|_| ()),
        db.delete_user("admin", "admin").await,
    ] {
        assert!(matches!(r, Err(Error::Conflict(_))), "{r:?}");
    }
}

#[tokio::test]
async fn the_name_limit_and_the_client_limit_hold_each_alone() {
    let Some((db, _, _)) = with_admin("auth_limit").await else {
        return;
    };
    let go = |a: Attempt| matches!(a, Attempt::Go(_));
    for i in 0..5 {
        assert!(
            go(db.begin_sign_in("admin", "192.0.2.50").await.unwrap()),
            "{i}"
        );
    }
    let a = db.begin_sign_in("admin", "192.0.2.50").await.unwrap();
    assert!(
        matches!(a, Attempt::Wait(w) if (1..=900).contains(&w)),
        "{a:?}"
    );
    assert!(go(db.begin_sign_in("admin", "192.0.2.51").await.unwrap()));
    for i in 0..44 {
        let a = db
            .begin_sign_in("admin", &format!("198.51.100.{}", i / 5))
            .await
            .unwrap();
        assert!(go(a), "{i}");
    }
    let a = db.begin_sign_in("admin", "198.51.100.200").await.unwrap();
    assert!(
        matches!(a, Attempt::Wait(w) if (1..=900).contains(&w)),
        "{a:?}"
    );
    assert!(go(db
        .begin_sign_in("other", "198.51.100.200")
        .await
        .unwrap()));
    for i in 0..5 {
        let a = db
            .begin_sign_in(&format!("user{i}"), "203.0.113.5")
            .await
            .unwrap();
        assert!(go(a), "{i}");
    }
    let a = db.begin_sign_in("fresh", "203.0.113.5").await.unwrap();
    assert!(matches!(a, Attempt::Wait(_)), "{a:?}");
    assert!(go(db.begin_sign_in("fresh", "203.0.113.6").await.unwrap()));
}

#[tokio::test]
async fn parallel_attempts_do_not_pass_the_limit() {
    let Some((db, _, _)) = with_admin("auth_limit_race").await else {
        return;
    };
    let mut tasks = Vec::new();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(16));
    for _ in 0..16 {
        let db = db.reopen();
        let start = barrier.clone();
        tasks.push(tokio::spawn(async move {
            start.wait().await;
            db.begin_sign_in("admin", "198.51.100.9").await.unwrap()
        }));
    }
    let mut accepted = std::collections::BTreeSet::new();
    let mut waits = 0;
    for t in tasks {
        match t.await.unwrap() {
            Attempt::Go(id) => assert!(accepted.insert(id)),
            Attempt::Wait(seconds) => {
                assert!((1..=900).contains(&seconds));
                waits += 1;
            }
        }
    }
    assert_eq!((accepted.len(), waits), (5, 11));
}

#[tokio::test]
async fn a_success_removes_its_attempt() {
    let Some((db, _, _)) = with_admin("auth_limit_success").await else {
        return;
    };
    for _ in 0..10 {
        let Attempt::Go(id) = db.begin_sign_in("admin", "198.51.100.1").await.unwrap() else {
            panic!("a forgotten attempt counts");
        };
        db.forget_attempt(id).await.unwrap();
    }
    assert_eq!(
        db.sign_in_wait("admin", "198.51.100.1").await.unwrap(),
        None
    );
}
