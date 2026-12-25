//! Use a separate custodian decision for the four graph keys. No dump key
//! or live provider is available during preparation.
use super::archive::{Backup, Offline};
use super::*;
use rsim_inventory::{
    custody::{Custodian, KeyRef, Mount, Purpose, provision::Archived},
    recovery::import::{
        graph_keys::{Prepared, Rewrap},
        handoff::Evidence,
    },
    runtime::MountConfig,
};
use tempfile::TempDir;

pub(super) fn prepare(
    backup: &Backup,
    offline: &mut Offline,
    graph: &Path,
    root: &Mount,
    output: &Mount,
    private: &TempDir,
    owner: &Ed25519KeyPair,
) -> Prepared {
    let source = backup.source;
    let roots = source.roots();
    let writer = InstanceId([143; 16]);
    let scratch = site::mount(private.path(), "prepare-scratch");
    let keys = [roots.store, roots.registry, roots.index].map(|original| {
        let key = KeyRef {
            recipient: writer,
            version: original.key.version + 1,
            ..original.key
        };
        let (pin, _) = offline.deposit(output, key);
        serde_json::to_value(&offline.deposits[&(pin.key.purpose as u8, pin.key.version)]).unwrap()
    });
    let profile = json!({
        "graph":graph,"graph_digest":sha256(&fs::read(graph).unwrap()),
        "root":MountConfig::from(root.clone()),"custody":MountConfig::from(offline.custody.clone()),
        "scratch":MountConfig::from(scratch),"operation":vec![140u8;16],
        "primary":vec![142u8;16],"parent":backup.parent,"counter":backup.counter,
        "set":backup.trust.digest,"sequence":backup.trust.sequence,
        "signing_key":backup.trust.signing_key,"archive_key":backup.trust.archive_key,
        "owner":public(owner),"custodians":[{"id":offline.owner.id.0,"key":public(owner)}],
        "nonce":sha256(rsim_inventory::new_secret("").unwrap().0.as_bytes()),
        "expires_at":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+300,"keys":keys
    });
    let profile: Rewrap = serde_json::from_value(profile).unwrap();
    let proof = |signatures: Vec<Vec<u8>>| -> Evidence {
        serde_json::from_value(json!({"set":backup.receipt.set.as_slice(),
            "escrow":backup.receipt.escrow.as_slice(),"signatures":signatures}))
        .unwrap()
    };
    let naming = KeyRef {
        recipient: writer,
        version: roots.naming.key.version + 1,
        ..roots.naming.key
    };
    let challenge = profile.message(output, naming, &proof(vec![])).unwrap();
    let signature = owner.sign(&challenge).as_ref().to_vec();
    let next = KeyRef {
        recipient: InstanceId([144; 16]),
        ..naming
    };
    assert_ne!(
        profile.message(output, next, &proof(vec![])).ok(),
        Some(challenge.clone())
    );
    let archive = Custodian {
        id: InstanceId([12; 16]),
        verification_key: public(&offline.archive),
    };
    let prepared = profile
        .prepare(
            output.clone(),
            naming,
            proof(vec![signature]),
            |record| {
                let message = record.retain(&offline.escrow, record.slot, offline.recovery)?;
                Ok(offline.archive.sign(&message).as_ref().try_into().unwrap())
            },
            archive,
            || Ok(decoder()),
            || true,
        )
        .unwrap();
    let value = serde_json::to_value(prepared).unwrap();
    let proof: Archived = serde_json::from_value(value["graph"]["records"][3].clone()).unwrap();
    proof
        .verified(
            site::SITE,
            Purpose::ContentNaming,
            offline.recovery,
            archive.verification_key,
        )
        .unwrap();
    assert!(
        offline
            .deposits
            .insert((naming.purpose as u8, naming.version), proof)
            .is_none()
    );
    eprintln!(
        "pilot: new provider confirmed the escrow, reopened the wrapped keys and prepared the replacement registry"
    );
    serde_json::from_value(value).unwrap()
}
