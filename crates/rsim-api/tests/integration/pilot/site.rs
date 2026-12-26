//! Genuine file custody, an empty schema and the same installation packet as
//! the standalone roles. The disposable cluster owns its SQL role names.
use super::*;
use rsim_inventory::{
    authority::Namespace,
    custody::{FileProvider, Inventory, KeyRef, Mount, Pin, Purpose, Status},
    installation::{RegisteredKey, Standalone},
    publication::InitialGraph,
    runtime::{self, Config, Roots},
    security::InstallationId,
};
use rsim_store::immutable::Trust;
use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use tempfile::{NamedTempFile, TempDir};
use tokio_postgres::Client;

pub(super) const SITE: InstallationId = InstallationId([1; 16]);
const PRIMARY: InstanceId = InstanceId([2; 16]);
const WRITER: InstanceId = InstanceId([3; 16]);

pub(super) struct Site {
    pub admin: Client,
    pub authority: Db,
    pub api: Db,
    pub collector: Db,
    pub rotation: Db,
    pub backup: Db,
    pub backup_keys: [Pin; 2],
    pub backup_mount: Mount,
    pub passfile: NamedTempFile,
    pub offline: archive::Offline,
    pub registrar: Pin,
    pub replacement: Pin,
    pub registry: Mount,
    pub checkpoints: Mount,
    pub next_writer: Mount,
    pub next_reader: Mount,
    pub read: Config,
    pub write: Config,
    pub roots: [Pin; 5],
    journal: Mount,
    signing: Mount,
    witness: Pin,
    name: String,
    credentials: std::collections::BTreeMap<&'static str, NamedTempFile>,
    pub _state: TempDir,
}

pub(super) fn mount(base: &Path, name: &str) -> Mount {
    let path = base.join(name);
    rsim_test_support::security::installation::private_mount(&path).unwrap();
    let meta = path.metadata().unwrap();
    let info = statx(CWD, &path, AtFlags::empty(), StatxFlags::MNT_ID).unwrap();
    Mount {
        path,
        mount_id: info.stx_mnt_id,
        device: meta.dev(),
        inode: meta.ino(),
        owner: meta.uid(),
    }
}

pub(super) fn provider(dir: &Mount, pins: &[Pin]) -> FileProvider {
    let mut inventory = Inventory::new(SITE);
    for pin in pins {
        inventory.register(*pin, Status::Active).unwrap();
    }
    FileProvider::open(dir.clone(), inventory).unwrap()
}

pub(super) fn key(purpose: Purpose, recipient: InstanceId) -> KeyRef {
    KeyRef {
        installation: SITE,
        recipient,
        purpose,
        id: [purpose as u8; 32],
        version: 1,
    }
}

pub(super) async fn connect(config: tokio_postgres::Config, ca: &str) -> Client {
    let (config, tls) = rsim_inventory::verified_connection(config, Some(ca)).unwrap();
    let (client, connection) = config.connect(tls).await.unwrap();
    tokio::spawn(connection);
    client
}

pub(super) async fn dump_passfile(admin: &Client, name: &str) -> NamedTempFile {
    let mut passfile = NamedTempFile::new().unwrap();
    let secret = rsim_inventory::new_secret("").unwrap().0;
    assert!(secret.bytes().all(|c| c.is_ascii_hexdigit()));
    admin
        .batch_execute(&format!("ALTER ROLE rsim_dump LOGIN PASSWORD '{secret}'"))
        .await
        .unwrap();
    writeln!(passfile, "127.0.0.1:55432:{name}:rsim_dump:{secret}").unwrap();
    passfile
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o400))
        .unwrap();
    passfile
}

impl Site {
    pub fn into_offline(self) -> archive::Offline {
        self.offline
    }

    pub fn reopen(&self) -> Journal {
        Journal::open(
            self.journal.clone(),
            provider(&self.signing, &[self.witness]),
            self.witness.key,
            Namespace::Live,
        )
        .unwrap()
    }

    /// A concurrent database clone can block a pending release connection.
    pub async fn wait_unpinned(&self) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let free = self
                    .admin
                    .query_one(
                        "SELECT NOT EXISTS(SELECT FROM graph_pins WHERE kind<>'backup')",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get::<_, bool>(0);
                if free {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }

    /// Take an actual database copy at the accepted point. Verify the copy
    /// positively before advancing the journal and trying the same copy again.
    pub async fn previous(&self, log: &Journal) -> Db {
        self.wait_unpinned().await;
        let name = format!("{}_prior", self.name);
        self.admin
            .batch_execute(&format!("CREATE DATABASE {name} TEMPLATE {}", self.name))
            .await
            .unwrap();
        self.admin
            .batch_execute(&format!(
                "REVOKE ALL ON DATABASE {name} FROM PUBLIC;
            GRANT CONNECT ON DATABASE {name} TO rsim_api"
            ))
            .await
            .unwrap();
        let ca = fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
        let mut endpoint: tokio_postgres::Config = std::env::var(rsim_inventory::TEST_URL_VAR)
            .unwrap()
            .parse()
            .unwrap();
        endpoint.dbname(&name).user("rsim_api");
        let copy = Db::with_password_file(
            endpoint,
            Some(&ca),
            self.credentials["rsim_api"].path().canonicalize().unwrap(),
        )
        .unwrap();
        rsim_inventory::witness::verify_authority(&copy, log, WRITER, InstanceId([91; 16]))
            .await
            .unwrap();
        copy
    }

    pub async fn install(owner: [u8; 32]) -> (Self, Journal, installation::Secret) {
        let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
        assert_eq!(url, "postgres://rsim@127.0.0.1:55432/rsim_test");
        let ca = fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
        let mut config: tokio_postgres::Config = url.parse().unwrap();
        config.dbname("postgres");
        let setup = connect(config.clone(), &ca).await;
        let name = format!("rsim_cycles_{}", std::process::id());
        setup
            .batch_execute(&format!(
                "CREATE DATABASE {name} TEMPLATE rsim_verification"
            ))
            .await
            .unwrap();
        setup.batch_execute(&format!("REVOKE ALL ON DATABASE {name} FROM PUBLIC;
            GRANT CONNECT ON DATABASE {name} TO rsim_grant_admin, rsim_authority, rsim_collector, rsim_api, rsim_rotation, rsim_backup, rsim_dump")).await.unwrap();
        config.dbname(&name);
        let admin = connect(config.clone(), &ca).await;
        let present = admin
            .query_one("SELECT count(*) FROM installation", &[])
            .await
            .unwrap()
            .get::<_, i64>(0);
        assert_eq!(present, 0);
        let mut credentials = std::collections::BTreeMap::new();
        let mut roles = Vec::new();
        for role in [
            "rsim_grant_admin",
            "rsim_authority",
            "rsim_api",
            "rsim_collector",
            "rsim_rotation",
            "rsim_backup",
        ] {
            let password = rsim_inventory::new_secret("").unwrap().0;
            assert!(password.bytes().all(|c| c.is_ascii_hexdigit()));
            admin
                .batch_execute(&format!("ALTER ROLE {role} LOGIN PASSWORD '{password}'"))
                .await
                .unwrap();
            let mut file = NamedTempFile::new().unwrap();
            file.write_all(password.as_bytes()).unwrap();
            config.user(role);
            roles.push(
                Db::with_password_file(
                    config.clone(),
                    Some(&ca),
                    file.path().canonicalize().unwrap(),
                )
                .unwrap(),
            );
            credentials.insert(role, file);
        }
        let passfile = dump_passfile(&admin, &name).await;
        let [installer, authority, api, collector, rotation, backup]: [Db; 6] =
            roles.try_into().ok().unwrap();
        let state = tempfile::tempdir().unwrap();
        let folder = |name| mount(state.path(), name);
        let store = folder("store");
        let keys = folder("writer");
        let reader = folder("reader");
        let signer = folder("registrar");
        let next_reader = folder("next-reader");
        let next_writer = folder("next-writer");
        let private_publisher = folder("publisher");
        let current = folder("current-kek");
        let next = folder("next-kek");
        let signing = folder("journal-key");
        let journal = folder("journal");
        let audit = folder("audit");
        let mut offline = archive::Offline::new(owner);
        let mut entries = Vec::new();
        let mut deposit = |dir: &Mount, k: KeyRef| {
            let (pin, receipt) = offline.deposit(dir, k);
            entries.push(RegisteredKey::new(&provider(dir, &[pin]), k, receipt).unwrap());
            pin
        };
        let project = |from: &Mount, to: &Mount| {
            for file in from.path.read_dir().unwrap() {
                let file = file.unwrap();
                assert!(file.file_type().unwrap().is_file());
                let path = to.path.join(file.file_name());
                assert!(!path.exists());
                rsim_test_support::security::copy_artifact(&file.path(), &path).unwrap();
            }
        };
        let [registry, index, naming] = [
            Purpose::RegistryBootstrap,
            Purpose::IndexBootstrap,
            Purpose::ContentNaming,
        ]
        .map(|p| deposit(&keys, key(p, WRITER)));
        for view in [&reader, &next_reader, &next_writer] {
            project(&keys, view);
        }
        let data = deposit(&current, key(Purpose::Store, WRITER));
        let replacement = deposit(
            &next,
            KeyRef {
                version: 2,
                ..data.key
            },
        );
        let publisher = deposit(
            &private_publisher,
            key(Purpose::PublicationSignature, WRITER),
        );
        for view in [&keys, &reader] {
            project(&current, view);
        }
        for view in [&next_reader, &next_writer, &signer] {
            project(&next, view);
        }
        for view in [&keys, &next_writer] {
            project(&private_publisher, view);
        }
        let roots = [data, registry, index, naming, publisher];
        let registrar = deposit(&signer, key(Purpose::RegistrySignature, WRITER));
        let witness = deposit(&signing, key(Purpose::AuthoritySignature, PRIMARY));
        deposit(&audit, key(Purpose::Audit, InstanceId([6; 16])));
        let backup_mount = folder("backup");
        let backup_keys = [Purpose::Backup, Purpose::SetSignature]
            .map(|p| deposit(&backup_mount, key(p, InstanceId([7; 16]))));
        let writing = provider(&keys, &roots);
        let registrar_keys = provider(&signer, &[registrar]);
        let graph = InitialGraph {
            trust: Trust {
                installation: SITE.0,
                publication_key: writing.verification_key(publisher.key).unwrap(),
                registry_key: registrar_keys.verification_key(registrar.key).unwrap(),
                max_objects: 4096,
                max_bytes: 64 << 20,
            },
            writer_epoch: 1,
            recovery_epoch: 1,
            inventory_version: 0,
            publication_signer: publisher.key,
            registry_signer: registrar.key,
            registry_bootstrap: [81; 32],
            index_bootstrap: [82; 32],
        };
        let profile = Standalone {
            primary: PRIMARY,
            writer: WRITER,
            owner_public: owner,
            activity_capacity: 1024,
            denial_capacity: 512,
            root: &store,
            graph: &graph,
            keys: &entries,
        };
        let (staged, manifest) = runtime::stage(
            &profile,
            &writing,
            &writing,
            &registrar_keys,
            Roots {
                store: data,
                registry,
                index,
                naming,
            },
        )
        .unwrap();
        let log = Journal::create(
            journal.clone(),
            provider(&signing, &[witness]),
            witness.key,
            Namespace::Live,
            staged.initial(),
        )
        .unwrap();
        let packet = staged.packet();
        packet.commit(&installer, &log).await.unwrap();
        let write = manifest
            .config(keys.clone(), store.path.clone(), Some(publisher))
            .unwrap();
        let read = manifest.config(reader, store.path, None).unwrap();
        let site = Site {
            admin,
            authority,
            api,
            collector,
            rotation,
            backup,
            backup_keys,
            backup_mount,
            passfile,
            offline,
            registrar,
            replacement,
            registry: signer,
            checkpoints: folder("checkpoints"),
            next_reader,
            next_writer,
            read,
            write,
            roots,
            journal,
            signing,
            witness,
            name,
            credentials,
            _state: state,
        };
        (site, log, staged.into_credential())
    }
}
