//! Opt-in on the disposable role cluster only. The installation fixture is
//! constructed from the same real signed roots that the API reopens.
use super::*;
use rsim_inventory::{
    CA_FILE_VAR, Db, TEST_URL_VAR, audit,
    authority::{Journal, Namespace},
    custody::{
        ApprovalPolicy, Custodian, FileProvider, Inventory, KeyRef, Mount, OfflineDevice, Purpose,
        Status,
    },
    security::{InstallationId, InstanceId, primary::decode_primary},
};
use rsim_store::{
    codec::{Generation, Scope, WrappedGeneration},
    immutable, parts,
};
use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Command, Stdio};
use tempfile::{NamedTempFile, TempDir};
use tokio_postgres::{Client, Config};

struct Pinned<A> {
    reader: Arc<A>,
    scope: ReaderScope,
}

impl<A: Access> Access for Pinned<A> {
    fn check(&self) -> immutable::Result<()> {
        self.reader.check()
    }

    fn generation(&self, scope: Scope, id: Digest) -> immutable::Result<Generation<'_>> {
        self.reader.generation(scope, id)
    }

    fn validate(&self, entry: &WrappedGeneration) -> immutable::Result<()> {
        self.reader.validate(entry)
    }

    fn naming_key(&self) -> immutable::Result<&Digest> {
        self.reader.naming_key()
    }

    fn table_reader(&self) -> immutable::Result<(&parts::Request, &parts::Decoder)> {
        self.reader.table_reader()
    }
}

impl<A: Access + Send + Sync + 'static> Reader for Pinned<A> {
    fn scope(&self) -> ReaderScope {
        self.scope
    }
}

async fn cluster() -> (Client, Db, NamedTempFile) {
    let mut config: Config = std::env::var(TEST_URL_VAR).unwrap().parse().unwrap();
    assert_eq!(config.get_dbname(), Some("rsim_test"));
    assert_eq!(config.get_user(), Some("rsim"));
    config.dbname("rsim_verification");
    let ca = std::fs::read_to_string(std::env::var(CA_FILE_VAR).unwrap()).unwrap();
    let (admin, tls) = rsim_inventory::verified_connection(config.clone(), Some(&ca)).unwrap();
    let (client, conn) = admin.connect(tls).await.unwrap();
    tokio::spawn(conn);
    let allowed: bool = client
        .query_one(
            "SELECT current_database()='rsim_verification' AND session_user='rsim'
        AND NOT EXISTS (SELECT FROM installation)
        AND has_function_privilege('rsim_authority',
            'retire_verifier(installation,bytea,bytea,bytea,bytea,bytea,bytea)','EXECUTE')
        AND NOT has_function_privilege('rsim_api',
            'retire_verifier(installation,bytea,bytea,bytea,bytea,bytea,bytea)','EXECUTE')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(allowed);
    let data = std::path::PathBuf::from(std::env::var_os("RSIM_TEST_PGDATA").unwrap());
    let actual: String = client
        .query_one("SHOW data_directory", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        data.canonicalize().unwrap(),
        std::path::Path::new(&actual).canonicalize().unwrap()
    );
    let (secret, _) = rsim_inventory::new_secret("").unwrap();
    assert!(secret.bytes().all(|c| c.is_ascii_hexdigit()));
    // psql sends the verifier to the disposable cluster. A detached session
    // makes both password prompts read from the private pipe.
    let mut child = Command::new("/usr/bin/setsid")
        .env_clear()
        .args([
            "--wait",
            "/usr/lib/postgresql/17/bin/psql",
            "-X",
            "-w",
            "-h",
        ])
        .arg(data.parent().unwrap())
        .args([
            "-p",
            "55432",
            "-U",
            "rsim",
            "-d",
            "rsim_verification",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "SET password_encryption = 'scram-sha-256'",
            "-c",
            r"\password rsim_authority",
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut input = child.stdin.take().unwrap();
        writeln!(input, "{secret}").unwrap();
        writeln!(input, "{secret}").unwrap();
    }
    assert!(child.wait().unwrap().success());
    client
        .batch_execute("ALTER ROLE rsim_authority LOGIN")
        .await
        .expect("issue synthetic authority login");
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(secret.as_bytes()).unwrap();
    config.user("rsim_authority");
    let authority =
        Db::with_password_file(config, Some(&ca), file.path().canonicalize().unwrap()).unwrap();
    (client, authority, file)
}

async fn seed(client: &mut Client, owner: Digest, c: &Controls, graphs: &[immutable::StagedGraph]) {
    let tx = client.transaction().await.unwrap();
    tx.execute("INSERT INTO installation VALUES
        ($1,$2,decode(repeat('03',16),'hex'),2,2,'recovery',true,1,
         sha256('fixture authority'::bytea),$3,$4,1,1,(SELECT max(version) FROM schema_migrations),1)",
        &[&&c.installation[..],&&c.primary[..],&(c.publication_counter as i64),&&c.publication_digest[..]])
        .await.unwrap();
    tx.execute(
        "INSERT INTO installation_policy SELECT installation_id,$1 FROM installation",
        &[&&owner[..]],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO registry_versions SELECT installation_id,1,sha256($1),$1 FROM installation",
        &[&graphs[0].registry_bytes()],
    )
    .await
    .unwrap();
    for graph in graphs {
        let d = graph.descriptor().record();
        let s = d.snapshot;
        tx.execute(
            "INSERT INTO publications
            SELECT installation_id,$1,$2,sha256($3),$3,1,$4,$5,$6,$7,$8,$9,$10 FROM installation",
            &[
                &(d.counter as i64),
                &d.parent.as_ref().map(|p| &p[..]),
                &graph.descriptor_bytes(),
                &&d.index.digest[..],
                &s.map(|r| r.cycle as i64),
                &s.map(|r| r.time_ms as i64),
                &(d.inventory_version as i64),
                &(d.writer_epoch as i64),
                &s.is_some_and(|r| r.checkpoint),
                &s.map(|r| r.inventory_version as i64),
            ],
        )
        .await
        .unwrap();
    }
    tx.batch_execute(
        "INSERT INTO audit_cursors (installation_id,stream,capacity,reserved,last_confirmed)
        SELECT installation_id,s,1,1,clock_timestamp() FROM installation
            CROSS JOIN unnest(ARRAY['activity','denial']) AS s;
        UPDATE auth_settings SET local_enabled=false WHERE id=1;",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

fn private_dir() -> TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn mount(dir: &TempDir) -> Mount {
    let path = dir.path().to_owned();
    let meta = path.metadata().unwrap();
    Mount {
        mount_id: statx(CWD, &path, AtFlags::empty(), StatxFlags::MNT_ID)
            .unwrap()
            .stx_mnt_id,
        path,
        device: meta.dev(),
        inode: meta.ino(),
        owner: meta.uid(),
    }
}

fn provider(dir: &TempDir, material: KeyRef) -> FileProvider {
    let signer = Ed25519KeyPair::generate().unwrap();
    let archive = Custodian {
        id: InstanceId([77; 16]),
        verification_key: key(&signer),
    };
    let recovery = KeyRef {
        recipient: InstanceId([78; 16]),
        id: [79; 32],
        purpose: Purpose::Recovery,
        ..material
    };
    let offline = private_dir();
    let (_, recipient) = OfflineDevice::<
        fn() -> std::result::Result<u64, rsim_inventory::custody::Error>,
    >::provision(
        &mount(&offline), recovery, &ApprovalPolicy::Owner(archive)
    )
    .unwrap();
    let pin = mount(dir)
        .provision(material, recipient, archive, |record| {
            Ok(signer
                .sign(&record.receipt_message())
                .as_ref()
                .try_into()
                .unwrap())
        })
        .unwrap();
    let mut inventory = Inventory::new(material.installation);
    inventory.register(pin, Status::Active).unwrap();
    FileProvider::open(mount(dir), inventory).unwrap()
}

pub(super) async fn run() {
    let (dir, trust, digests, reader) = crate::twins::estate::restored();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    let owner = Ed25519KeyPair::generate().unwrap();
    let mut monitor = Observer::new();
    let c = controls(3, digests[3], monitor.verification_key());
    let approval = Ed25519KeyPair::generate().unwrap();
    let plan = Plan::verify(&signed(&c, &approval).unwrap(), key(&approval)).unwrap();
    let graphs = digests
        .iter()
        .enumerate()
        .map(|(i, digest)| {
            store
                .verify(&trust, reader.as_ref(), i as u64, *digest)
                .unwrap()
        })
        .collect::<Vec<_>>();
    let (mut client, db, _login) = cluster().await;
    seed(&mut client, key(&owner), &c, &graphs).await;
    drop(graphs);
    let primary = decode_primary(
        &client
            .query("SELECT * FROM installation", &[])
            .await
            .unwrap(),
        InstallationId(c.installation),
        InstanceId(c.primary),
        rsim_inventory::schema_version(),
    )
    .unwrap();
    let witness = KeyRef {
        installation: primary.installation,
        recipient: primary.primary,
        purpose: Purpose::AuthoritySignature,
        id: [15; 32],
        version: 1,
    };
    let audit_key = KeyRef {
        recipient: InstanceId([17; 16]),
        purpose: Purpose::Audit,
        id: [16; 32],
        ..witness
    };
    let authority_dir = private_dir();
    let keys = private_dir();
    let log_dir = private_dir();
    let audit_keys = private_dir();
    let mut journal = Journal::create(
        mount(&authority_dir),
        provider(&keys, witness),
        witness,
        Namespace::Recovery(c.isolation),
        primary,
    )
    .unwrap();
    let log_provider = provider(&audit_keys, audit_key);
    let config = audit::JournalConfig {
        mount: mount(&log_dir),
        database_device: 0,
        key: audit_key,
        epoch: primary.recovery_epoch,
        namespace: audit::Namespace::Drill(c.isolation),
        capacity: 20,
    };
    let mut audit = audit::Journal::create(config.clone(), &log_provider).unwrap();
    let wrapped = audit.wrapped_key().to_vec();
    let reader = Arc::new(Pinned {
        reader,
        scope: ReaderScope { trust, ..scope(&c) },
    });
    let evidence = {
        let mut control = Recovery::new(&db, &mut journal, &mut audit, key(&owner))
            .await
            .unwrap();
        let signed_reset = owner.sign(&control.approval_message(plan.target()));
        let credentials = control
            .reset(plan.target(), signed_reset.as_ref().try_into().unwrap())
            .await
            .unwrap();
        let token = credentials.verifier.expose();
        let saved = control.verify(token, plan.target()).await.unwrap();
        let emergency_expiry = || async {
            client.query_one("SELECT (extract(epoch FROM expires_at)*1000000)::bigint FROM recovery_identity WHERE NOT consumed",
                &[]).await.unwrap().get::<_,i64>(0)
        };
        let before = emergency_expiry().await;
        let result = verify(
            &mut control,
            token,
            &plan,
            store.clone(),
            reader.clone(),
            &mut monitor,
        )
        .await
        .unwrap();
        assert_eq!(result.allowed, 6);
        assert_eq!(result.denied, 2);
        assert_eq!(result.egress, 0);
        assert_ne!(result.revocation, [0; 32]);
        assert_ne!(result.monitor, [0; 32]);
        assert_ne!(result.answers, plan.digest());
        assert_eq!(saved.check(plan.target()), Err(Fault::Forbidden));
        assert_eq!(emergency_expiry().await, before);
        assert!(control.checkpoint() == result.checkpoint);
        // Two reset records, one saved permit, six decision/response pairs,
        // wrong target, fresh retirement decision, intent, completion and denial.
        assert_eq!(result.checkpoint.position, 20);
        assert!(matches!(
            control.verify(token, plan.target()).await,
            Err(Fault::Audit)
        ));
        result
    };
    drop(audit);
    let reopened =
        audit::Journal::open(config, &log_provider, wrapped, evidence.checkpoint).unwrap();
    assert!(reopened.checkpoint() == evidence.checkpoint);
    assert_eq!(reopened.pending().count(), 0);
    let unchanged: bool = client.query_one("SELECT (SELECT count(*) FROM service_leases)=0
        AND (SELECT count(*) FROM audit_cursors WHERE capacity=reserved)=2
        AND (SELECT count(*) FROM recovery_control WHERE expires_at<clock_timestamp() AND NOT confirmed)=1
        AND (SELECT authorization_revision FROM installation)=3", &[]).await.unwrap().get(0);
    assert!(unchanged);
    client
        .batch_execute("ALTER ROLE rsim_authority NOLOGIN PASSWORD NULL")
        .await
        .unwrap();
}
