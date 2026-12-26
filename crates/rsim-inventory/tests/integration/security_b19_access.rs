//! Changes visible to existing browsers and previously issued API tokens.

use rsim_inventory::{
    CreateTokenInput, FederatedSignIn, FederatedSignInInput, GroupMappingInput, PutUserInput,
    SCOPE_MCP, SCOPE_TWIN_QUERY, SsoProtocol, SsoProviderInput, TIER_MCP_ACCESS, TIER_READ_ALL,
    TOKEN_PREFIX, hash_password, new_secret, test_database,
};
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn verified_loss_precedes_refusal_and_new_access_cannot_revive_old_secrets() {
    let Some(db) = test_database("b19_refused").await else {
        return;
    };
    db.setup(
        "admin",
        &hash_password(&new_secret("").unwrap().0).unwrap(),
        &new_secret("").unwrap().1,
        "192.0.2.1",
    )
    .await
    .unwrap();
    db.put_sso_provider(
        "admin",
        "corp",
        &SsoProviderInput {
            display_name: "Identity".into(),
            protocol: SsoProtocol::Oidc,
            enabled: true,
            issuer_url: Some("https://idp.example.org/".into()),
            client_id: Some("reader".into()),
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
    db.create_group_mapping(
        "admin",
        &GroupMappingInput {
            provider: "corp",
            external_group: "ops",
            tier: TIER_MCP_ACCESS,
            manage_own_api_keys: true,
            enabled: true,
        },
    )
    .await
    .unwrap();
    let record = db.sso_provider("corp").await.unwrap().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (_, session) = new_secret("").unwrap();
    let input = FederatedSignInInput {
        provider_slug: "corp",
        external_subject: "A1",
        preferred_name: "admin",
        groups: &["ops".into()],
        session_hash: &session,
        client_addr: "192.0.2.2",
    };
    let FederatedSignIn::Allowed(user) = db
        .verified_sign_in(&input, &record, now - 10, now + 300)
        .await
        .unwrap()
    else {
        panic!("no access")
    };
    assert_ne!(user.name, "admin");
    let (_, token) = new_secret(TOKEN_PREFIX).unwrap();
    let ticket = CreateTokenInput {
        name: "primary",
        scopes: &[SCOPE_MCP.into()],
        allowed_tables: None,
        expires_days: Some(1),
        token_hash: &token,
    };
    db.create_session_token(&user, &ticket, &session)
        .await
        .unwrap();
    let removal = FederatedSignInInput {
        groups: &[],
        ..input.clone()
    };
    let mut stale_provider = record.clone();
    stale_provider.provider.issuer_url = Some("https://idp.example.org".into());
    for (provider, issued, expiry) in [
        (&stale_provider, now - 5, now + 300),
        (&record, now - 400, now + 300),
        (&record, now - 3, now - 1),
    ] {
        assert_eq!(
            db.verified_sign_in(&removal, provider, issued, expiry)
                .await
                .unwrap(),
            FederatedSignIn::ProviderDisabled
        );
    }
    assert!(db.session(&session).await.unwrap().is_some());
    assert!(db.api_token(&token).await.unwrap().is_some());
    assert_eq!(
        db.verified_sign_in(&removal, &record, now - 3, now + 300)
            .await
            .unwrap(),
        FederatedSignIn::GroupNotAllowed
    );
    assert!(db.session(&session).await.unwrap().is_none());
    assert!(db.api_token(&token).await.unwrap().is_none());
    assert!(
        db.create_session_token(&user, &ticket, &session)
            .await
            .is_err()
    );
    let (_, next) = new_secret("").unwrap();
    let fresh = FederatedSignInInput {
        session_hash: &next,
        ..input
    };
    assert_eq!(
        db.verified_sign_in(&fresh, &record, now - 4, now + 300)
            .await
            .unwrap(),
        FederatedSignIn::GroupNotAllowed
    );
    assert!(matches!(
        db.verified_sign_in(&fresh, &record, now - 1, now + 300)
            .await
            .unwrap(),
        FederatedSignIn::Allowed(_)
    ));
    assert!(db.session(&next).await.unwrap().is_some());
    assert!(db.session(&session).await.unwrap().is_none());
    assert!(db.api_token(&token).await.unwrap().is_none());
}

#[tokio::test]
async fn credentials_stay_revoked_after_reactivation() {
    let Some(db) = test_database("b19_disable").await else {
        return;
    };
    let phc = hash_password(&new_secret("").unwrap().0).unwrap();
    db.setup("admin", &phc, &new_secret("").unwrap().1, "192.0.2.1")
        .await
        .unwrap();
    let mut row = PutUserInput {
        tier: Some(TIER_READ_ALL),
        manage_own_api_keys: Some(true),
        password_hash: Some(&phc),
        disabled: false,
    };
    db.put_user("admin", "reader", &row).await.unwrap();
    let (_, session) = new_secret("").unwrap();
    let id = db.account("reader").await.unwrap().unwrap().user_id;
    db.start_session(id, "reader", &session, "192.0.2.2")
        .await
        .unwrap();
    let user = db.session(&session).await.unwrap().unwrap();
    let (_, token) = new_secret(TOKEN_PREFIX).unwrap();
    let mut input = CreateTokenInput {
        name: "reading",
        scopes: &[SCOPE_TWIN_QUERY.into()],
        allowed_tables: None,
        expires_days: Some(91),
        token_hash: &token,
    };
    assert!(
        db.create_session_token(&user, &input, &session)
            .await
            .is_err()
    );
    input.expires_days = None;
    assert!(
        db.create_session_token(&user, &input, &session)
            .await
            .unwrap()
            .expires_at
            .is_some()
    );
    assert!(db.api_token(&token).await.unwrap().is_some());
    row.password_hash = None;
    for disabled in [true, false] {
        row.disabled = disabled;
        db.put_user("admin", "reader", &row).await.unwrap();
        assert!(db.api_token(&token).await.unwrap().is_none());
        assert!(db.session(&session).await.unwrap().is_none());
    }
}
