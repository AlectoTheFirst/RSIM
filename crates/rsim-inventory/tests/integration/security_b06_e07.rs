//! Exercise the guarded pin write as the collector in the disposable cluster.
use tokio_postgres::{Client, Error, error::SqlState};

const BOUNDED: &str = "BEGIN; SET LOCAL lock_timeout='500ms';
    SET LOCAL statement_timeout='1500ms'; SET LOCAL transaction_timeout='2s';
    SET LOCAL synchronous_commit=on";
const PIN: &str = "SELECT public.pin_publication($1::text::public.installation,
    $2,$3,$4,$5,$6,$7,$8,sha256('descriptor'::bytea),'publish')";

#[derive(Clone, Copy)]
struct Context {
    lease: [u8; 16],
    holder: [u8; 16],
    boot: [u8; 16],
    key: [u8; 32],
    version: i64,
    recipient: [u8; 16],
}

fn context(n: u8) -> Context {
    Context {
        lease: [n; 16],
        holder: [3; 16],
        boot: [41; 16],
        key: [n; 32],
        version: 1,
        recipient: [3; 16],
    }
}

async fn primary(client: &Client) -> String {
    client
        .query_one(
            "SELECT i::text FROM public.verify_authority($1) i",
            &[&&[1u8; 16][..]],
        )
        .await
        .unwrap()
        .get(0)
}

async fn provision(admin: &Client, authority: &Client, expected: &str, n: u8) {
    let c = context(n);
    admin
        .execute(
            "INSERT INTO users (name, password_hash, tier_id)
         SELECT $1,'$argon2id$fixture',id FROM access_tiers WHERE name='admin'",
            &[&format!("guard-{n}")],
        )
        .await
        .unwrap();
    admin
        .execute(
            "INSERT INTO identity_versions (installation_id,subject_id,user_id,revision,enabled)
         SELECT installation_id,$1,id,1,true FROM installation,users WHERE users.name=$2",
            &[&&c.lease[..], &format!("guard-{n}")],
        )
        .await
        .unwrap();
    admin
        .execute(
            "INSERT INTO key_versions SELECT installation_id,$1,1,1,$2,'active',sha256($1)
         FROM installation",
            &[&&c.key[..], &&c.recipient[..]],
        )
        .await
        .unwrap();
    admin
        .execute(
            "INSERT INTO service_grants SELECT installation_id,'rsim_collector',$1,$2,$3,1,$4,1,
           clock_timestamp()+interval '10 minutes',false FROM installation",
            &[&&c.holder[..], &&c.lease[..], &&[42u8; 16][..], &&c.key[..]],
        )
        .await
        .unwrap();
    authority.query_one(
        "SELECT public.acquire_lease($1::text::public.installation,$2,'rsim_collector',$3,$4,1,$5,1,
         clock_timestamp(),clock_timestamp()+interval '55 seconds')",
        &[&expected,&&c.lease[..],&&c.holder[..],&&c.boot[..],&&c.key[..]]).await.unwrap();
}

async fn pin(client: &Client, expected: &str, c: Context, commit: bool) -> Result<Vec<u8>, Error> {
    client.batch_execute(BOUNDED).await.unwrap();
    let result = client
        .query_one(
            PIN,
            &[
                &expected,
                &&c.lease[..],
                &&c.holder[..],
                &&c.boot[..],
                &&c.key[..],
                &c.version,
                &&c.recipient[..],
                &&c.lease[..],
            ],
        )
        .await;
    client
        .batch_execute(if result.is_ok() && commit {
            "COMMIT"
        } else {
            "ROLLBACK"
        })
        .await
        .unwrap();
    result.map(|row| row.get(0))
}

fn denied(result: Result<Vec<u8>, Error>) {
    let error = result.unwrap_err();
    assert_eq!(
        error.code(),
        Some(&SqlState::INSUFFICIENT_PRIVILEGE),
        "{error:?}"
    );
}

pub async fn mutation_guard(admin: &Client, authority: Client, collector: Client, api: Client) {
    let expected = primary(&collector).await;
    for n in 31..=40 {
        provision(admin, &authority, &expected, n).await;
        assert_eq!(
            pin(&collector, &expected, context(n), false).await.unwrap(),
            b"descriptor"
        );
    }
    let c = context(31);
    denied(pin(&api, &expected, c, true).await);
    for invalid in [
        Context {
            lease: [91; 16],
            ..c
        },
        Context {
            holder: [92; 16],
            ..c
        },
        Context {
            boot: [93; 16],
            ..c
        },
        Context { key: [94; 32], ..c },
        Context { version: 2, ..c },
        Context {
            recipient: [95; 16],
            ..c
        },
    ] {
        denied(pin(&collector, &expected, invalid, true).await);
    }
    for query in [
        "SELECT public.insert_graph_pin(NULL,NULL,NULL,NULL,NULL,'publish')",
        "SELECT public.guard_mutation(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,true)",
    ] {
        let error = collector.batch_execute(query).await.unwrap_err();
        assert_eq!(error.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    }
    assert_eq!(
        pin(&collector, &expected, c, true).await.unwrap(),
        b"descriptor"
    );

    for (n, change) in [
        (
            32,
            "UPDATE identity_versions SET enabled=false WHERE subject_id=$1",
        ),
        (
            33,
            "UPDATE identity_versions SET revision=revision+1 WHERE subject_id=$1",
        ),
        (
            34,
            "UPDATE identity_versions SET validated_at=clock_timestamp()-interval '2 minutes',
             valid_until=clock_timestamp()-interval '1 minute' WHERE subject_id=$1",
        ),
        (
            35,
            "UPDATE service_grants SET expires_at=clock_timestamp()-interval '1 second' WHERE owner_id=$1",
        ),
        (
            36,
            "UPDATE service_grants SET audience=decode(repeat('ff',16),'hex') WHERE owner_id=$1",
        ),
        (
            37,
            "UPDATE service_leases SET checked_at=clock_timestamp()-interval '30 seconds',
             expires_at=clock_timestamp()-interval '1 second' WHERE lease_id=$1",
        ),
        (
            38,
            "UPDATE key_versions SET status='revoked' WHERE key_id=$1",
        ),
    ] {
        let test = context(n);
        let id = if n == 38 {
            &test.key[..]
        } else {
            &test.lease[..]
        };
        assert_eq!(admin.execute(change, &[&id]).await.unwrap(), 1);
        denied(pin(&collector, &expected, test, true).await);
    }

    // Hold the authority row until the collector is waiting, then commit a denial.
    let pid: i32 = collector
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    admin
        .batch_execute("BEGIN; SELECT installation_id FROM installation FOR UPDATE")
        .await
        .unwrap();
    let revoke = async {
        loop {
            let waiting: bool = admin
                .query_one("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", &[&pid])
                .await
                .unwrap()
                .get(0);
            if waiting {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            admin
                .execute(
                    "UPDATE service_grants SET revoked=true WHERE owner_id=$1",
                    &[&&context(39).lease[..]]
                )
                .await
                .unwrap(),
            1
        );
        admin.batch_execute("COMMIT").await.unwrap();
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(pin(&collector, &expected, context(39), true), revoke)
    })
    .await
    .expect("collector must reach the installation lock");
    denied(result);

    admin
        .batch_execute("UPDATE installation SET policy_version=policy_version+1")
        .await
        .unwrap();
    denied(pin(&collector, &expected, context(40), true).await);
    let current = primary(&collector).await;
    assert_ne!(expected, current);
    denied(pin(&collector, &current, context(40), true).await);
    let count: i64 = admin
        .query_one(
            "SELECT count(*) FROM graph_pins WHERE service='rsim_collector'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1);
    println!("E07 guarded commit 1, stale commits 0, lock wait denial 1");
}

pub async fn backup_grant(admin: &Client, authority: Client, backup: Client) {
    // The backup service must be able to hold a graph without a store opener.
    let expected = primary(&backup).await;
    admin
        .batch_execute(
            "
      INSERT INTO key_versions SELECT installation_id,sha256('backup'::bytea),1,10,
          decode(repeat('66',16),'hex'),'active',sha256('escrow'::bytea) FROM installation;
      INSERT INTO service_grants SELECT installation_id,'rsim_backup',decode(repeat('66',16),'hex'),
          subject_id,decode(repeat('67',16),'hex'),10,sha256('backup'::bytea),1,
          clock_timestamp()+interval '10 minutes',false FROM identity_versions
          WHERE subject_id=decode(repeat('08',16),'hex');
    ",
        )
        .await
        .unwrap();
    let lease = &[68u8; 16][..];
    let instance = &[0x66u8; 16][..];
    let boot = &[70u8; 16][..];
    authority.query_one("SELECT public.acquire_lease($1::text::public.installation,$2,'rsim_backup',
        $3,$4,10,sha256('backup'::bytea),1,clock_timestamp(),clock_timestamp()+interval '55 seconds')",
        &[&expected, &lease, &instance, &boot]).await.unwrap();
    backup.batch_execute(BOUNDED).await.unwrap();
    let pin = &[71u8; 16][..];
    let descriptor: Vec<u8> = backup
        .query_one(
            "SELECT public.pin_publication($1::text::public.installation,
        $2,$3,$4,sha256('backup'::bytea),1,$3,$5,sha256('descriptor'::bytea),'backup')",
            &[&expected, &lease, &instance, &boot, &pin],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(descriptor, b"descriptor");
    backup.batch_execute("COMMIT").await.unwrap();
    super::security_b13_e12::cut(admin, &backup, lease, instance, boot, pin).await;
    drop(backup);
    assert!(
        admin
            .query_one(
                "SELECT 1 FROM graph_pins WHERE pin_id=$1 AND kind='backup'",
                &[&pin]
            )
            .await
            .is_ok()
    );
}
