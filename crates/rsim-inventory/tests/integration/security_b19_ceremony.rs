//! Exercise the real authority transaction and private exchange using two
//! independent test authenticators and a disposable copy of the role fixture.
use super::{
    security_b03_e01::device,
    security_b09_e01::{key, provision, service},
    tls_client,
};
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
use rsim_inventory::{
    Db,
    authority::{Journal, Namespace},
    custody::Purpose,
    installation::{self, Source, channel},
    security::{InstallationId, InstanceId, primary::decode_primary},
};
use rsim_store::codec::{
    cbor::{Decoder, Encoder},
    sha256,
};
use serde_json::{Value, json};
use tokio_postgres::Config;
const ORIGIN: &str = "https://rsim.example.org";
const SITE: InstallationId = InstallationId([1; 16]);
const PRIMARY: InstanceId = InstanceId([2; 16]);

struct Device {
    key: EcdsaKeyPair,
    id: Vec<u8>,
    counter: u32,
}
fn cbor(v: ciborium::Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(&v, &mut bytes).unwrap();
    bytes
}
impl Device {
    fn new(index: u8) -> Self {
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &SystemRandom::new()).unwrap();
        Self {
            key: EcdsaKeyPair::from_pkcs8(alg, doc.as_ref()).unwrap(),
            id: vec![index; 32],
            counter: 0,
        }
    }
    fn header(&self, flags: u8) -> Vec<u8> {
        [
            &sha256(b"rsim.example.org")[..],
            &[flags],
            &self.counter.to_be_bytes(),
        ]
        .concat()
    }
    fn assertion(&mut self, challenge: &Value) -> Value {
        self.counter += 1;
        let header = self.header(5);
        let client = serde_json::to_vec(
            &json!({"origin":ORIGIN,"type":"webauthn.get","challenge":challenge}),
        )
        .unwrap();
        let sig = self
            .key
            .sign(
                &SystemRandom::new(),
                &[header.as_slice(), &sha256(&client)].concat(),
            )
            .unwrap();
        json!({"credential":URL.encode(&self.id),"client_data":URL.encode(client),
            "authenticator_data":URL.encode(header),"signature":URL.encode(sig.as_ref())})
    }
    fn register(&mut self, challenge: &Value) -> (Value, [u8; 32]) {
        use ciborium::Value::{Bytes, Map};
        let public = self.key.public_key().as_ref();
        let code = cbor(Map(vec![
            (1.into(), 2.into()),
            (3.into(), (-7).into()),
            ((-1).into(), 1.into()),
            ((-2).into(), Bytes(public[1..33].to_vec())),
            ((-3).into(), Bytes(public[33..].to_vec())),
        ]));
        let auth = [
            self.header(0x45),
            vec![0; 16],
            vec![0, 32],
            self.id.clone(),
            code,
        ]
        .concat();
        let id = URL.encode(&self.id);
        let binding = sha256(&[public, &sha256(id.as_bytes())].concat());
        let client = serde_json::to_vec(
            &json!({"origin":ORIGIN,"type":"webauthn.create","challenge":challenge}),
        )
        .unwrap();
        let challenge = URL.decode(challenge.as_str().unwrap()).unwrap();
        let nonce =
            sha256(&[b"rsim.register.v1\0".as_slice(), &challenge, &sha256(&auth)].concat());
        let confirm = self.assertion(&json!(URL.encode(nonce)));
        let object = cbor(Map(vec![
            ("fmt".into(), "none".into()),
            ("attStmt".into(), Map(vec![])),
            ("authData".into(), Bytes(auth)),
        ]));
        (
            json!({"client_data":URL.encode(client),"attestation":URL.encode(object),"confirm":confirm}),
            binding,
        )
    }
}

struct Browser<'a> {
    db: &'a Db,
    journal: Journal,
    owner: Ed25519KeyPair,
    password: String,
    session: String,
}
pub(super) async fn access_call(
    db: &Db,
    journal: &mut Journal,
    session: &str,
    request: &Value,
    expected: u64,
) -> Value {
    let mut wire = Encoder(Vec::new());
    wire.record(70, 8);
    wire.bytes(&[71; 32]);
    wire.uint(20);
    wire.bytes(ORIGIN.as_bytes());
    wire.bytes(&serde_json::to_vec(request).unwrap());
    wire.bytes(session.as_bytes());
    wire.bytes(&[27; 32]);
    let reply = channel::exchange(db, journal, &wire.0).await.unwrap();
    let mut d = Decoder::new(&reply).unwrap();
    d.record(71, 5).unwrap();
    assert_eq!(d.fixed::<32>().unwrap(), [27; 32]);
    assert_eq!(d.uint().unwrap(), expected);
    let bytes = d.bytes(15000).unwrap();
    d.finish().unwrap();
    if expected != 200 {
        assert!(bytes.is_empty());
        return Value::Null;
    }
    serde_json::from_slice(bytes).unwrap()
}

impl Browser<'_> {
    async fn call(&mut self, request: &Value, expected: u64) -> Value {
        access_call(self.db, &mut self.journal, &self.session, request, expected).await
    }
    async fn provider(&mut self, request: Value, expected: u64) -> Value {
        let mut wire = Encoder(Vec::new());
        wire.record(70, 8);
        wire.bytes(&[71; 32]);
        wire.uint(21);
        wire.bytes(ORIGIN.as_bytes());
        wire.bytes(&serde_json::to_vec(&request).unwrap());
        wire.bytes(&[]);
        wire.bytes(&[27; 32]);
        let reply = channel::exchange(self.db, &mut self.journal, &wire.0)
            .await
            .unwrap();
        let mut d = Decoder::new(&reply).unwrap();
        d.record(71, 5).unwrap();
        assert_eq!(d.fixed::<32>().unwrap(), [27; 32]);
        assert_eq!(d.uint().unwrap(), expected);
        let bytes = d.bytes(15000).unwrap();
        d.finish().unwrap();
        if expected != 200 {
            assert!(bytes.is_empty());
            return Value::Null;
        }
        serde_json::from_slice(bytes).unwrap()
    }
    async fn perform(
        &mut self,
        intent: Value,
        current: Option<&mut Device>,
        new: Option<&mut Device>,
    ) -> Value {
        let login = intent["operation"] == "login";
        if login {
            self.session.clear();
        }
        let mut request = json!({"intent":intent,"password":self.password});
        let begun = self.call(&request, 200).await;
        let mut answer = json!({"attempt":begun["attempt"]});
        let challenge = &begun["challenge"];
        let mut binding = [0; 32];
        if let Some(key) = current {
            answer["assertion"] = key.assertion(challenge);
        }
        if let Some(key) = new {
            let (reg, key_hash) = key.register(challenge);
            binding = key_hash;
            answer["registration"] = reg;
        }
        if begun["approval"] == true {
            let bytes = URL.decode(challenge.as_str().unwrap()).unwrap();
            let message = [b"rsim.offline.approve.v1\0".as_slice(), &bytes, &binding].concat();
            answer["owner_signature"] = json!(URL.encode(self.owner.sign(&message).as_ref()));
        }
        request["response"] = answer;
        let result = self.call(&request, 200).await;
        if login {
            self.session = result["session"].as_str().unwrap().to_string();
        }
        result
    }
}

#[tokio::test]
#[ignore = "uses the isolated PostgreSQL 17 runtime fixture"]
async fn two_device_activation_and_bound_approval() {
    let url = std::env::var(rsim_inventory::TEST_URL_VAR).unwrap();
    let mut cfg: Config = url.parse().unwrap();
    assert_eq!(cfg.get_dbname(), Some("rsim_test"));
    let ca = std::fs::read_to_string(std::env::var(rsim_inventory::CA_FILE_VAR).unwrap()).unwrap();
    cfg.dbname("postgres");
    let setup = tls_client(cfg.clone(), &ca).await;
    let database = format!("rsim_access_{}", std::process::id());
    setup
        .batch_execute(&format!(
            "CREATE DATABASE {database} TEMPLATE rsim_verification"
        ))
        .await
        .unwrap();
    setup.batch_execute(&format!("REVOKE ALL ON DATABASE {database} FROM PUBLIC;
        GRANT CONNECT ON DATABASE {database} TO rsim_authority,rsim_grant_admin,rsim_api,rsim_collector,
        rsim_rotation,rsim_git,rsim_webhook,rsim_backup,rsim_audit,rsim_prune,rsim_restore,
        rsim_verifier,rsim_converter,rsim_migrator")).await.unwrap();
    cfg.dbname(&database);
    let admin = tls_client(cfg.clone(), &ca).await;
    let (migrator, _m) = service(&admin, cfg.clone(), &ca, "rsim_migrator").await;
    migrator.migrate_installation().await.unwrap();
    let (db, _f) = service(&admin, cfg, &ca, "rsim_authority").await;
    let owner = Ed25519KeyPair::generate().unwrap();
    let secret = rsim_inventory::new_secret("").unwrap().0;
    let proof = sha256(
        &[
            b"rsim.identity.credential.v2\0".as_slice(),
            &SITE.0,
            secret.as_bytes(),
        ]
        .concat(),
    );
    admin.batch_execute("BEGIN;
        INSERT INTO installation VALUES (decode(repeat('01',16),'hex'),decode(repeat('02',16),'hex'),
           decode(repeat('03',16),'hex'),1,1,'enrolling',false,0,sha256('auth'::bytea),0,
           sha256('descriptor'::bytea),0,0,(SELECT max(version) FROM schema_migrations),1);
        INSERT INTO registry_versions SELECT installation_id,0,sha256('registry'::bytea),
            'registry'::bytea FROM installation;
        INSERT INTO publications SELECT installation_id,0,NULL,publication_digest,'descriptor'::bytea,
            0,sha256('index'::bytea),NULL,NULL,0,writer_epoch,false FROM installation;
        INSERT INTO audit_cursors (installation_id,stream,capacity,last_confirmed)
          SELECT installation_id,s,100,clock_timestamp() FROM installation,unnest(ARRAY['activity','denial']) s;
        COMMIT;").await.unwrap();
    admin.execute("INSERT INTO installation_policy(installation_id,owner_key) SELECT installation_id,$1 FROM installation",
        &[&owner.public_key().as_ref()]).await.unwrap();
    admin.execute("INSERT INTO enrollment SELECT installation_id,$1,now(),now()+interval '15 minutes' FROM installation",
        &[&&proof[..]]).await.unwrap();
    let head = decode_primary(
        &admin
            .query("SELECT * FROM installation", &[])
            .await
            .unwrap(),
        SITE,
        PRIMARY,
        rsim_inventory::schema_version(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let log = tempfile::tempdir().unwrap();
    let witness = key(Purpose::AuthoritySignature, 10, PRIMARY);
    let load = provision(&dir, &[witness]);
    let mut journal =
        Journal::create(device(&log), load(), witness, Namespace::Live, head).unwrap();
    let source = Source::peer("192.0.2.1".parse().unwrap());
    let password = rsim_inventory::new_secret("").unwrap().0;
    installation::enroll(&db, &mut journal, source, &secret, "admin", &password)
        .await
        .unwrap();
    let mut b = Browser {
        db: &db,
        journal,
        owner,
        password,
        session: String::new(),
    };
    let login = json!({"operation":"login","account":"admin"});
    let register = json!({"operation":"register"});
    let mut first = Device::new(1);
    let mut second = Device::new(2);
    b.perform(login.clone(), None, None).await;
    let ticket=b.perform(json!({"operation":"issue","name":"read","scopes":["rsim.twin.query"],"tables":[],"days":3}),None,None).await;
    assert!(ticket["token"].as_str().unwrap().starts_with("rsim_"));
    b.perform(
        json!({"operation":"revoke","handle":ticket["handle"]}),
        None,
        None,
    )
    .await;
    b.perform(register.clone(), None, Some(&mut first)).await;
    b.perform(login.clone(), None, None).await;
    b.perform(register, Some(&mut first), Some(&mut second))
        .await;
    b.perform(login.clone(), None, None).await;
    b.perform(json!({"operation":"enterprise"}), Some(&mut first), None)
        .await;
    assert!(
        installation::sign_in(&db, &mut b.journal, source, "admin", &b.password)
            .await
            .is_err()
    );
    b.session.clear();
    let mut req = json!({"intent":login,"password":b.password});
    let start = b.call(&req, 200).await;
    assert_eq!(start["user_verification"], true);
    req["response"] = json!({"attempt":start["attempt"]});
    b.call(&req, 403).await;
    req["response"]["assertion"] = second.assertion(&start["challenge"]);
    b.call(&req, 401).await;
    b.perform(login, Some(&mut second), None).await;
    let verifier = rsim_inventory::secret_hash(&b.session);
    let account: String = admin
        .query_one(
            "SELECT account FROM active_access($1,$2,clock_timestamp())",
            &[&&SITE.0[..], &verifier],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(account, "admin");
    assert_eq!(admin.query_one("SELECT count(*) FROM access_verifiers WHERE kind='session' AND login_factor IS NOT NULL",&[])
        .await.unwrap().get::<_,i64>(0),1);

    let jwk = first.key.public_key().as_ref();
    let signing =
        json!({"kty":"EC","crv":"P-256","x":URL.encode(&jwk[1..33]),"y":URL.encode(&jwk[33..])})
            .to_string();
    let idp = Ed25519KeyPair::generate().unwrap();
    b.perform(
        json!({"operation":"provider","provider":{
        "slug":"staff","issuer":"https://idp.example.org","audience":"rsim","enabled":true,
        "login_url":"https://idp.example.org/start","token_url":"https://idp.example.org/exchange",
        "protocol":"oidc","verification_keys":[signing],"group_attribute":"groups",
        "removal_key":idp.public_key().as_ref(),"propagation_seconds":15}}),
        Some(&mut second),
        None,
    )
    .await;
    b.perform(
        json!({"operation":"mapping","provider":"staff","group":"readers","enabled":true,
        "tier":"read-all","own_tokens":true}),
        Some(&mut second),
        None,
    )
    .await;
    let policy = b
        .provider(json!({"kind":"provider","slug":"staff"}), 200)
        .await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut verified = json!({"kind":"verified","assertion":{"provider":"staff","revision":policy["revision"],
        "issued":now-12,"expires":now+300,"event":"one","groups":["readers"],"subject":"operator"}});
    let admitted = b.provider(verified.clone(), 200).await;
    let session = rsim_inventory::secret_hash(admitted["session"].as_str().unwrap());
    let tok = rsim_inventory::new_secret("rsim_").unwrap().1;
    let subject: Vec<u8> = admin
        .query_one(
            "SELECT actor FROM active_access($1,$2,clock_timestamp())",
            &[&&SITE.0[..], &session],
        )
        .await
        .unwrap()
        .get(0);
    admin.execute("INSERT INTO access_verifiers (installation_id,subject_id,revision,verifier,kind,
        issued_at,expires_at,last_used_at,issued_scopes,allowed_tables,handle)
        SELECT installation_id,subject_id,revision,$2,'token',now(),now()+interval '1 day',now(),
          ARRAY['rsim.twin.query'],'{}',decode(repeat('5a',16),'hex') FROM identity_versions WHERE subject_id=$1",
        &[&subject,&tok]).await.unwrap();
    admin.execute("INSERT INTO service_jobs SELECT installation_id,decode(repeat('52',16),'hex'),$1,
        decode(repeat('5a',16),'hex'),'export','rsim_api',recovery_epoch,authorization_revision,
        sha256('target'::bytea),sha256('receipt'::bytea),now()+interval '1 minute','in_flight',NULL FROM installation",
        &[&subject]).await.unwrap();
    let payload = serde_json::to_vec(
        &json!({"provider":"staff","revision":policy["revision"],"issuer":"https://idp.example.org",
        "audience":"rsim","subject":"operator","event":"notification","issued":now-4}),
    )
    .unwrap();
    let mut message =
        json!({"kind":"removal","payload":URL.encode(&payload),"signature":URL.encode([0;64])});
    b.provider(message.clone(), 403).await;
    let count = || async {
        admin
            .query_one(
                "SELECT count(*) FROM access_verifiers WHERE subject_id=$1",
                &[&subject],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    assert_eq!(count().await, 2);
    message["signature"] = json!(
        URL.encode(
            idp.sign(&[b"rsim.federation.removal.v1\0".as_slice(), &payload].concat())
                .as_ref()
        )
    );
    assert_eq!(b.provider(message.clone(), 200).await["removed"], true);
    assert_eq!(count().await, 0);
    assert_eq!(
        admin
            .query_one(
                "SELECT quarantine_reason FROM service_jobs WHERE subject_id=$1",
                &[&subject]
            )
            .await
            .unwrap()
            .get::<_, i32>(0),
        2
    );
    b.provider(message, 403).await;
    verified["assertion"]["issued"] = json!(now - 3);
    verified["assertion"]["event"] = json!("two");
    b.provider(verified.clone(), 200).await;
    assert_eq!(count().await, 1);
    verified["assertion"]["groups"] = json!([]);
    verified["assertion"]["event"] = json!("three");
    verified["assertion"]["issued"] = json!(now - 2);
    assert_eq!(b.provider(verified, 200).await["removed"], true);
    assert_eq!(count().await, 0);
}
