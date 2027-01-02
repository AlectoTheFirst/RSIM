//! The SQL tests of the scope `rsim.twin.config`. They need
//! `RSIM_TEST_DATABASE_URL`; with it unset they print that they are skipped
//! and pass.

use rsim_inventory::{
    CreateTokenInput, Db, Error, MIGRATIONS, Principal, PutTierInput, PutUserInput, SCOPE_ADMIN,
    SCOPE_TWIN_CONFIG, SCOPE_TWIN_QUERY, SCOPE_TWIN_SOURCES, SCOPES, TIER_ADMIN,
    TIER_CHANGE_ASSESSOR, TIER_SRE, TIER_SUPERUSER, TOKEN_PREFIX, hash_password, new_secret,
    test_database,
};

fn password_hash() -> String {
    let (password, _) = new_secret("").unwrap();
    hash_password(&password).unwrap()
}

async fn with_admin(name: &str) -> Option<(Db, Principal)> {
    let db = test_database(name).await?;
    let (_, session) = new_secret("").unwrap();
    let admin = db
        .setup("admin", &password_hash(), &session, "192.0.2.1")
        .await
        .unwrap();
    Some((db, admin))
}

async fn tier(db: &Db, name: &str, scopes: &[&str]) -> Vec<String> {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    db.put_tier(
        "admin",
        name,
        &PutTierInput {
            scopes: &scopes,
            allowed_tables: None,
            default_own_tokens: true,
        },
    )
    .await
    .unwrap()
    .scopes
}

async fn user(db: &Db, name: &str, tier: &str) -> Principal {
    db.put_user(
        "admin",
        name,
        &PutUserInput {
            tier: Some(tier),
            manage_own_api_keys: Some(true),
            disabled: false,
            password_hash: Some(&password_hash()),
        },
    )
    .await
    .unwrap();
    let account = db.account(name).await.unwrap().unwrap();
    db.principal_for_session(account.user_id)
        .await
        .unwrap()
        .unwrap()
}

async fn token(db: &Db, user: &Principal, name: &str, scopes: &[&str]) -> Result<Vec<u8>, Error> {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    let (_, hash) = new_secret(TOKEN_PREFIX).unwrap();
    db.create_token(
        user,
        &CreateTokenInput {
            name,
            scopes: &scopes,
            allowed_tables: None,
            expires_days: None,
            token_hash: &hash,
        },
    )
    .await?;
    Ok(hash)
}

#[tokio::test]
async fn a_tier_gives_the_scope_config_only_when_its_scopes_hold_it() {
    let Some((db, _)) = with_admin("scope_config_tier").await else {
        return;
    };
    let stored = tier(
        &db,
        "config-reader",
        &[SCOPE_TWIN_CONFIG, SCOPE_TWIN_SOURCES],
    )
    .await;
    assert_eq!(stored, [SCOPE_TWIN_SOURCES, SCOPE_TWIN_CONFIG]);
    tier(&db, "source-reader", &[SCOPE_TWIN_SOURCES]).await;

    let with = user(&db, "with", "config-reader").await;
    let without = user(&db, "without", "source-reader").await;
    assert!(with.has(SCOPE_TWIN_CONFIG));
    assert!(without.has(SCOPE_TWIN_SOURCES));
    assert!(!without.has(SCOPE_TWIN_CONFIG));

    tier(&db, "config-reader", &[SCOPE_TWIN_SOURCES]).await;
    let with = db
        .principal_for_session(with.user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!with.has(SCOPE_TWIN_CONFIG));
}

#[tokio::test]
async fn a_token_gives_the_scope_config_only_when_its_scopes_hold_it() {
    let Some((db, admin)) = with_admin("scope_config_token").await else {
        return;
    };
    let hash = token(&db, &admin, "sources", &[SCOPE_TWIN_SOURCES])
        .await
        .unwrap();
    let p = db.api_token(&hash).await.unwrap().unwrap();
    assert_eq!(p.scopes, [SCOPE_TWIN_SOURCES]);

    let hash = token(
        &db,
        &admin,
        "config",
        &[SCOPE_TWIN_SOURCES, SCOPE_TWIN_CONFIG],
    )
    .await
    .unwrap();
    let p = db.api_token(&hash).await.unwrap().unwrap();
    assert_eq!(p.scopes, [SCOPE_TWIN_SOURCES, SCOPE_TWIN_CONFIG]);

    let assessor = user(&db, "assessor", TIER_CHANGE_ASSESSOR).await;
    assert!(!assessor.has(SCOPE_TWIN_CONFIG));
    let narrow = token(&db, &assessor, "sources", &[SCOPE_TWIN_SOURCES])
        .await
        .unwrap();
    let p = db.api_token(&narrow).await.unwrap().unwrap();
    assert_eq!(p.user_id, assessor.user_id);
    assert_eq!(p.scopes, [SCOPE_TWIN_SOURCES]);
    let refused = token(&db, &assessor, "config", &[SCOPE_TWIN_CONFIG]).await;
    assert_eq!(
        refused.unwrap_err(),
        Error::Invalid("the user does not have the scope rsim.twin.config".into())
    );
}

#[tokio::test]
async fn the_migration_gives_the_scope_config_to_the_tiers_admin_superuser_and_sre() {
    let Ok(url) = std::env::var(rsim_inventory::TEST_URL_VAR) else {
        eprintln!(
            "skipped scope_config_migration: {} is not set",
            rsim_inventory::TEST_URL_VAR
        );
        return;
    };
    let schema = format!("t_scope_config_migration_{}", std::process::id());
    let mut config: tokio_postgres::Config = url.parse().unwrap();
    let (admin, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    admin
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}"
        ))
        .await
        .unwrap();
    config.options(format!("-c search_path={schema}"));
    let (old, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    old.batch_execute(
        "CREATE TABLE schema_migrations (
             version integer PRIMARY KEY,
             name text NOT NULL,
             applied_at timestamptz NOT NULL DEFAULT now()
         )",
    )
    .await
    .unwrap();
    for (version, name, sql) in MIGRATIONS.iter().filter(|m| m.0 < 15) {
        old.batch_execute(sql).await.unwrap();
        old.execute(
            "INSERT INTO schema_migrations (version, name) VALUES ($1, $2)",
            &[&(*version as i32), name],
        )
        .await
        .unwrap();
    }
    old.batch_execute(
        "INSERT INTO access_tiers (name, scopes) VALUES
             ('ops', ARRAY['rsim.twin.query', 'rsim.twin.sources']);
         INSERT INTO users (name, password_hash, tier_id) VALUES
             ('root', '$argon2id$stored', (SELECT id FROM access_tiers WHERE name = 'admin'));
         INSERT INTO api_tokens (token_hash, user_id, name, scopes) VALUES
             (decode(repeat('ab', 32), 'hex'), (SELECT id FROM users WHERE name = 'root'), 'old',
              ARRAY['rsim.twin.sources', 'rsim.admin'])",
    )
    .await
    .unwrap();

    let db = Db::with_config(config, None).unwrap();
    assert!(db.migrate().await.unwrap().contains(&15));
    let tiers = db.tiers().await.unwrap();
    let holders: Vec<&str> = tiers
        .iter()
        .filter(|t| t.scopes.iter().any(|s| s == SCOPE_TWIN_CONFIG))
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(holders, [TIER_ADMIN, TIER_SUPERUSER, TIER_SRE]);
    for t in &tiers {
        let ordered: Vec<&str> = SCOPES
            .iter()
            .copied()
            .filter(|s| t.scopes.iter().any(|x| x == s))
            .collect();
        assert_eq!(t.scopes, ordered, "{}", t.name);
    }
    let ops = tiers.iter().find(|t| t.name == "ops").unwrap();
    assert_eq!(ops.scopes, [SCOPE_TWIN_QUERY, SCOPE_TWIN_SOURCES]);
    let p = db.api_token(&[0xab; 32]).await.unwrap().unwrap();
    assert_eq!(p.scopes, [SCOPE_TWIN_SOURCES, SCOPE_ADMIN]);
}
