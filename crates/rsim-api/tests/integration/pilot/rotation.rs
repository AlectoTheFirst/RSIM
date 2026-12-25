//! Hand the single writer to maintenance and back. The two jobs use
//! different SQL identities and the same logical publishing identity.
use super::*;
use rsim_inventory::{
    custody::{Pin, Provider},
    lease::{Request, acquire_lease},
    publication::Operation,
    rotation::Transfer,
    runtime::Rotation,
    security::LEASE_LIMIT,
};

fn operation(n: u8) -> Operation {
    Operation {
        id: OperationId([n; 16]),
        decision: [n + 1; 16],
        outcome: [n + 2; 16],
    }
}

async fn handover(
    site: &Site,
    log: &mut Journal,
    owner: &Owner,
    n: u8,
    next: Pin,
    service: &'static str,
) {
    let before = log.head();
    let source = site.roots[0];
    let db = if service == "rsim_collector" {
        &site.collector
    } else {
        &site.rotation
    };
    // The test supervisor retires the previous holder before handing
    // over. Wait for the durable drop of all its ordinary graph pins.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let free = site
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
    let dest = if next == source {
        site.write.mount.clone().into()
    } else {
        site.next_writer.clone()
    };
    let recipient = site::provider(&dest, &[next]);
    recipient.validate(next.key).unwrap();
    let evidence = sha256(
        &[
            b"rsim.fixture.handover.v1\0".as_slice(),
            &initial_record(before),
            &dest.inode.to_be_bytes(),
            &next.fingerprint.0,
            service.as_bytes(),
        ]
        .concat(),
    );
    let transfer = Transfer {
        destination: next.key,
        approver: SECOND,
        evidence: Digest(evidence),
        operation: operation(n),
    };
    let target = transfer.target(before, source.key, service).unwrap();
    owner
        .approve(
            site,
            log,
            n + 3,
            json!({"kind":"transfer","approver":SECOND.0,
        "transfer":transfer.operation.id.0,"decision":transfer.operation.decision,
        "outcome":transfer.operation.outcome,"target":target.0}),
            true,
        )
        .await;
    let request = Request {
        service,
        instance: source.key.recipient,
        boot: InstanceId([n; 16]),
        key: source.key,
        max_age: LEASE_LIMIT,
    };
    let issued = || Arc::new(site::provider(&site.write.mount.clone().into(), &[source]));
    let guard = || Arc::new(Supervisor(n, Mutex::default()));
    let lease = acquire_lease(&site.authority, log, issued(), guard(), request)
        .await
        .unwrap();
    transfer
        .commit(db, &site.authority, log, &lease)
        .await
        .unwrap();
    assert!(lease.check().is_err());
    assert_eq!(log.head().writer_epoch, before.writer_epoch + 1);
    assert!(log.head().publication == before.publication);
    assert!(
        acquire_lease(&site.authority, log, issued(), guard(), request)
            .await
            .is_err()
    );
}

pub(super) async fn exercise(site: &mut Site, log: &mut Journal, owner: &Owner) {
    let mut n = 60;
    for (service, pins) in [
        ("rsim_rotation", site.roots.as_slice()),
        ("rsim_rotation", &[site.registrar, site.replacement]),
        ("rsim_collector", &[site.replacement][..]),
        ("rsim_api", &[site.replacement][..]),
    ] {
        for pin in pins {
            let k = pin.key;
            owner
                .approve(
                    site,
                    log,
                    n,
                    json!({"kind":"grant","service":service,"instance":k.recipient.0,
                "purpose":k.purpose as u8,"key":k.id,"version":k.version}),
                    false,
                )
                .await;
            n += 1;
        }
    }
    let old = log.head();
    handover(site, log, owner, 70, site.roots[0], "rsim_collector").await;
    let job = Rotation {
        registry: site.registry.clone().into(),
        registrar: site.registrar.into(),
        destination: site.replacement.into(),
        checkpoints: site.checkpoints.clone().into(),
        operation: operation(75),
    };
    let manifest = runtime(&site.write)
        .rotate(
            &site.rotation,
            &site.authority,
            log,
            Arc::new(Supervisor(74, Mutex::default())),
            InstanceId([74; 16]),
            job,
        )
        .await
        .unwrap();
    assert_eq!(manifest.generation, site.read.manifest.generation);
    assert_eq!(manifest.store.version, 2);
    assert_eq!(log.head().registry_revision, old.registry_revision + 1);
    assert_eq!(
        log.head().publication.revision,
        old.publication.revision + 1
    );
    let same = site
        .admin
        .query_one(
            "SELECT a.cycle=b.cycle AND a.cycle=1 AND a.writer_epoch>b.writer_epoch
         FROM publications a JOIN publications b ON a.parent_digest=b.digest
         WHERE a.digest=$1 AND b.digest=$2",
            &[
                &&log.head().publication.digest.0[..],
                &&old.publication.digest.0[..],
            ],
        )
        .await
        .unwrap()
        .get::<_, bool>(0);
    assert!(same);
    handover(site, log, owner, 80, site.replacement, "rsim_rotation").await;
    assert!(
        runtime(&site.read)
            .open(
                &site.api,
                &site.authority,
                log,
                Arc::new(Supervisor(84, Mutex::default())),
                InstanceId([84; 16]),
                PinKind::Read
            )
            .await
            .is_err()
    );
    site.read = manifest
        .config(site.next_reader.clone(), site.read.root.clone(), None)
        .unwrap();
    site.write = manifest
        .config(
            site.next_writer.clone(),
            site.write.root.clone(),
            Some(site.roots[4]),
        )
        .unwrap();
    let active = open(site, log, 85, PinKind::Publish).await;
    assert_eq!(
        active.graph.descriptor().record().snapshot.unwrap().cycle,
        1
    );
    eprintln!(
        "pilot: rotation advanced the registry without collection, denied old keys, returned one publisher"
    );
}
