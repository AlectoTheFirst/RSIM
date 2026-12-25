//! A fresh database. Only the provisioner can approve a target for the import login.
use super::*;
use rsim_inventory::{
    backup::VerifiedDump,
    recovery::import::{Plan, Restored},
    security::State,
};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio_postgres::Client;

pub(super) struct Database {
    pub admin: Client,
    pub authority: Db,
    importer: Db,
    pub name: String,
    _secrets: Vec<NamedTempFile>,
}

impl Database {
    pub async fn new(stage: &replacement::Replacement) -> Self {
        let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
        assert_eq!(url, "postgres://rsim@127.0.0.1:55432/rsim_test");
        let ca = fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
        let mut config: tokio_postgres::Config = url.parse().unwrap();
        config.dbname("postgres");
        let setup = site::connect(config.clone(), &ca).await;
        let name = format!(
            "rsim_import_{}_{}",
            std::process::id(),
            stage.target.operation[0]
        );
        setup
            .batch_execute(&format!(
                "CREATE DATABASE {name} TEMPLATE rsim_verification"
            ))
            .await
            .unwrap();
        setup
            .batch_execute(&format!(
                "REVOKE ALL ON DATABASE {name} FROM PUBLIC;
            ALTER ROLE rsim_grant_admin NOLOGIN;
            ALTER ROLE rsim_api NOLOGIN;
            ALTER ROLE rsim_collector NOLOGIN;
            ALTER ROLE rsim_rotation NOLOGIN;
            ALTER ROLE rsim_dump NOLOGIN;
            ALTER ROLE rsim_backup NOLOGIN;
            ALTER ROLE rsim_git NOLOGIN;
            ALTER ROLE rsim_webhook NOLOGIN;
            ALTER ROLE rsim_audit NOLOGIN;
            GRANT CONNECT ON DATABASE {name} TO rsim_authority,rsim_grant_admin,rsim_api,
            rsim_collector,rsim_rotation,rsim_git,rsim_webhook,rsim_backup,rsim_audit,rsim_prune,
            rsim_dump,rsim_restore,rsim_verifier,rsim_converter,rsim_migrator;
            GRANT TEMPORARY ON DATABASE {name} TO rsim_owner"
            ))
            .await
            .unwrap();
        config.dbname(&name);
        let admin = site::connect(config.clone(), &ca).await;
        let mut files = vec![];
        let mut services = vec![];
        for role in ["rsim_restore", "rsim_authority"] {
            let secret = rsim_inventory::new_secret("").unwrap().0;
            assert!(secret.bytes().all(|c| c.is_ascii_hexdigit()));
            admin
                .batch_execute(&format!("ALTER ROLE {role} LOGIN PASSWORD '{secret}'"))
                .await
                .unwrap();
            let mut file = NamedTempFile::new().unwrap();
            file.write_all(secret.as_bytes()).unwrap();
            config.user(role);
            services.push(
                Db::with_password_file(
                    config.clone(),
                    Some(&ca),
                    file.path().canonicalize().unwrap(),
                )
                .unwrap(),
            );
            files.push(file);
        }
        let [importer, authority]: [Db; 2] = services.try_into().ok().unwrap();
        let t = &stage.target;
        let count = admin
            .execute(
                "INSERT INTO restore_targets (
            installation_id,operation_id,primary_id,writer_id,recovery_epoch,writer_epoch,
            set_sequence,marker,dump_digest,prior_graph,successor_graph,registry_revision,
            registry_digest,index_digest,owner_key,expires_at)
            SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,to_timestamp($16::bigint)
            WHERE NOT EXISTS (SELECT FROM installation)",
                &[
                    &&t.site[..],
                    &&t.operation[..],
                    &&t.primary[..],
                    &&t.writer[..],
                    &(t.recovery_epoch as i64),
                    &(t.writer_epoch as i64),
                    &(t.sequence as i64),
                    &&t.marker[..],
                    &&t.dump[..],
                    &&t.parent[..],
                    &&t.successor[..],
                    &stage.registry_revision,
                    &&stage.registry_digest[..],
                    &&stage.index_digest[..],
                    &&t.owner[..],
                    &(t.expires_at as i64),
                ],
            )
            .await
            .unwrap();
        assert_eq!(count, 1);
        Self {
            admin,
            authority,
            importer,
            name,
            _secrets: files,
        }
    }

    pub async fn issue(&self, role: &str) -> (Db, NamedTempFile) {
        assert!(matches!(
            role,
            "rsim_api" | "rsim_collector" | "rsim_audit" | "rsim_backup" | "rsim_rotation"
        ));
        let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
        let ca = fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
        let mut config: tokio_postgres::Config = url.parse().unwrap();
        config.dbname(&self.name).user(role);
        let secret = rsim_inventory::new_secret("").unwrap().0;
        assert!(secret.bytes().all(|c| c.is_ascii_hexdigit()));
        self.admin
            .batch_execute(&format!("ALTER ROLE {role} LOGIN PASSWORD '{secret}'"))
            .await
            .unwrap();
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(secret.as_bytes()).unwrap();
        let db =
            Db::with_password_file(config, Some(&ca), file.path().canonicalize().unwrap()).unwrap();
        (db, file)
    }

    pub fn transfer(&self, plan: &Plan, dump: &VerifiedDump<'_>) -> Restored {
        let (mut output, input) = UnixStream::pair().unwrap();
        output
            .set_write_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        input.set_nonblocking(true).unwrap();
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let stream = tokio::net::UnixStream::from_std(input).unwrap();
                    plan.receive(
                        &self.importer,
                        Path::new("/usr/lib/postgresql/17/bin/pg_restore"),
                        stream,
                    )
                    .await
                })
            });
            let transferred = dump.stream(&mut output);
            drop(output);
            let restored = worker.join().unwrap().unwrap();
            transferred.unwrap();
            restored
        })
    }

    pub async fn verify(&self, restored: &Restored, stage: &replacement::Replacement) {
        let head = restored.head();
        let t = &stage.target;
        assert_eq!(head.state, State::Recovery);
        assert_eq!(head.publication.revision, t.counter);
        assert_eq!(head.publication.digest.0, t.successor);
        assert_eq!(head.primary.0, t.primary);
        assert_eq!(head.writer.0, t.writer);
        assert!(restored.inventory(&self.authority).await.is_err());
        let sealed=self.admin.query_one("SELECT NOT EXISTS(SELECT FROM service_leases)
            AND NOT EXISTS(SELECT FROM service_grants WHERE NOT revoked)
            AND NOT EXISTS(SELECT FROM service_jobs WHERE state IN ('queued','claimed','retry','in_flight'))
            AND EXISTS(SELECT FROM service_jobs WHERE state='quarantined' AND purpose='collect')
            AND EXISTS(SELECT FROM restore_targets WHERE imported_at IS NOT NULL)
            AND EXISTS(SELECT FROM backup_sets WHERE state='quarantined')",&[]).await.unwrap();
        assert!(sealed.get::<_, bool>(0));
        eprintln!(
            "pilot: restored a fresh database, all prior grants and leases inactive, queued collection quarantined"
        );
    }
}
