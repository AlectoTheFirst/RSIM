use super::*;
use crate::translation::{Device, Section};
use rsim_contract::scenario::{BaseHash, LayerIn};

fn id(n: u8) -> Id {
    Id([n; 32])
}

fn base(n: u8) -> (String, Mappings) {
    let time_ms = u64::from(n) * 1000;
    (
        snapshot_name(time_ms),
        Mappings {
            cycle: n.into(),
            time_ms,
            devices: BTreeMap::from([(
                "r".into(),
                Device {
                    old: id(41),
                    new: id(42),
                    sections: BTreeMap::from([(
                        "config".into(),
                        Section {
                            old: id(n),
                            new: id(n + 10),
                            old_change: None,
                            new_change: None,
                        },
                    )]),
                },
            )]),
            removed: BTreeSet::new(),
            sites: BTreeMap::new(),
            inventory_version: None,
            schemas: BTreeMap::new(),
        },
    )
}

fn scenario() -> File {
    let mut f = File::create("sc", &snapshot_name(1000), "user").unwrap();
    f.add_layer(
        "user",
        &LayerIn {
            title: Some("route".into()),
            enabled: Some(true),
            edits: vec![EditIn::ReplaceSection {
                device: "r".into(),
                section: "config".into(),
                base_hash: id(1).to_string(),
                text: "example".into(),
            }],
        },
    )
    .unwrap();
    f.remember(Some("old-request"), &id(8).to_string());
    f.rebase(
        "user",
        &snapshot_name(2000),
        &[BaseHash {
            layer: 1,
            edit: 1,
            base_hash: id(2).to_string(),
        }],
    )
    .unwrap();
    f
}
#[test]
fn every_revision_gets_its_own_hash_and_unproven_descendants_stay_out() {
    let f = scenario();
    let partial = Bases(BTreeMap::from([base(1)]));
    assert!(
        partial
            .scenario(&f, "s", None, &mut Archive::new())
            .is_err()
    );
    let prefix = partial
        .scenario(&f, "s", Some(2), &mut Archive::new())
        .unwrap();
    assert_eq!(prefix.revisions.len(), 2);
    assert_eq!(prefix.pool.len(), 1);
    let bases = Bases(BTreeMap::from([base(1), base(2)]));
    let mut archive = Archive::new();
    let next = bases.scenario(&f, "s", None, &mut archive).unwrap();
    assert!(next.keys.is_empty());
    assert_eq!(archive.receipts["s/old-request"].revision, 1);
    assert_eq!(next.revisions.len(), 3);
    for (n, revision) in next.revisions.iter().enumerate().skip(1) {
        let key = &revision.layers[0].key;
        assert_ne!(key, &f.revisions[n].layers[0].key);
        let EditIn::ReplaceSection { base_hash, .. } = &next.pool[key].edits[0] else {
            panic!("wrong edit")
        };
        assert_eq!(base_hash, &id(n as u8 + 10).to_string());
        assert_eq!(key, &layer_key(&next.pool[key]).unwrap());
    }
    assert_eq!(
        bases
            .section(&snapshot_name(1000), "r/config@010101010101")
            .unwrap(),
        "r/config@0b0b0b0b0b0b"
    );
    assert!(
        bases
            .section(&snapshot_name(2000), "r/config@010101010101")
            .is_err()
    );
}

#[test]
fn owner_receipts_and_explicit_git_update_are_required() {
    let bases = Bases(BTreeMap::from([base(1), base(2)]));
    let content = Content::Scenario { file: scenario() };
    let digest = identity(&content).unwrap();
    let mut review = Review {
        owners: BTreeMap::from([(
            "user".into(),
            Owner {
                subject: [4; 16],
                proof: id(5),
                identity_revision: 2,
            },
        )]),
        resources: vec![Resource {
            object: [3; 16],
            digest,
            owner: None,
            disposition: Disposition::Retain { approval: id(9) },
            content,
        }],
        invalidation: Invalidation {
            sessions: id(6),
            tokens: id(7),
            transient_links: id(8),
            retired_clients: id(9),
        },
        git: vec![],
        receipts: vec![],
    };
    assert!(review.translate(&bases, 10).is_err());
    review.resources[0].owner = Some("user".into());
    review.receipts.push(HistoricalRequest {
        request: id(3),
        disposition: RequestState::Uncertain,
        evidence: id(4),
    });
    assert!(review.translate(&bases, 10).is_err());
    review.receipts[0].disposition = RequestState::Reconciled;
    let (objects, archive) = review.translate(&bases, 10).unwrap();
    assert_eq!(archive.requests.len(), 1);
    let translations = |value| identity(&BTreeMap::from([(object_id(&[3; 16]), value)])).unwrap();
    review.git.push(GitPin {
        source: id(17),
        commit: "ab".repeat(20),
        approved_commit: "ab".repeat(20),
        original: translations(digest),
        translated: translations(identity(&objects[0].document).unwrap()),
        review: id(11),
        replacement: id(12),
        resync_required: true,
        resources: vec![[3; 16]],
    });
    assert!(review.translate(&bases, 10).is_err());
    review.git[0].approved_commit = "cd".repeat(20);
    assert_eq!(review.translate(&bases, 10).unwrap().1.git.len(), 1);
    review.git[0].resync_required = false;
    assert!(review.translate(&bases, 10).is_err());
    review.git.clear();
    let mut f = scenario();
    f.name = "d-1234567890abcdef".into();
    let r = &mut review.resources[0];
    r.content = Content::Draft {
        file: f,
        expires: 9,
    };
    r.digest = identity(&r.content).unwrap();
    assert!(review.translate(&bases, 10).is_err());
    review.resources[0].owner = None;
    review.resources[0].disposition = Disposition::Exclude {
        quarantine: id(7),
        descendants: id(8),
    };
    let (retained, a) = review.translate(&bases, 10).unwrap();
    assert!(retained.is_empty());
    assert_eq!(a.excluded.len(), 1);
}
