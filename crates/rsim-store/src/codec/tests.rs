use super::*;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};

const SITE: Installation = [1; 16];

fn material<const N: usize>() -> [u8; N] {
    use aws_lc_rs::rand::{SystemRandom, generate};
    generate(&SystemRandom::new()).unwrap().expose()
}

fn data(key: &[u8; 32]) -> Generation<'_> {
    Generation::new(SITE, [2; 32], Scope::Generation, key).unwrap()
}

fn reference(id: u8, purpose: Purpose) -> Reference {
    Reference {
        purpose,
        object: [id; 32],
        length: 109,
        digest: [8; 32],
        wrap_version: 1,
        wrap_digest: [9; 32],
    }
}

#[test]
fn suite_one_payload_and_wrap_match_fixed_headers_and_aead() {
    let key = material();
    let data = data(&key);
    let dek = material();
    let payload_nonce = material();
    let wrap_nonce = material();
    let sealed = data.vector(dek, payload_nonce, wrap_nonce);
    let mut payload = Vec::from(&b"RSB2\x01\x01"[..]);
    payload.extend_from_slice(&[1; 16]);
    payload.extend_from_slice(&[4; 32]);
    payload.extend_from_slice(&7u64.to_be_bytes());
    payload.extend_from_slice(&payload_nonce);
    assert_eq!(payload.len(), 86);
    let encrypted = XChaCha20Poly1305::new(&dek.into())
        .encrypt(
            &payload_nonce.into(),
            Payload {
                msg: b"fixture",
                aad: &payload,
            },
        )
        .unwrap();
    payload.extend_from_slice(&encrypted);
    assert_eq!(sealed.payload, payload);
    let mut wrap = Vec::from(&b"RSW2\x01\x01"[..]);
    wrap.extend_from_slice(&[1; 16]);
    wrap.extend_from_slice(&[4; 32]);
    wrap.extend_from_slice(&[2; 32]);
    wrap.extend_from_slice(&1u64.to_be_bytes());
    wrap.extend_from_slice(&sha256(&payload));
    wrap.extend_from_slice(&wrap_nonce);
    assert_eq!(wrap.len(), 150);
    let encrypted = XChaCha20Poly1305::new(&key.into())
        .encrypt(
            &wrap_nonce.into(),
            Payload {
                msg: &dek,
                aad: &wrap,
            },
        )
        .unwrap();
    wrap.extend_from_slice(&encrypted);
    assert_eq!(sealed.wrap, wrap);
    assert_eq!(wrap.len(), 198);
    assert_eq!(sealed.reference.generation_id(&wrap), Ok([2; 32]));
    assert_eq!(
        &data.open(&sealed.reference, &payload, &wrap, 7).unwrap()[..],
        b"fixture"
    );
}

#[test]
fn changed_context_missing_wrap_and_mutated_bytes_fail_before_use() {
    let key = material();
    let data = data(&key);
    let sealed = data.seal(Purpose::RawSection, b"fixture").unwrap();
    let r = sealed.reference;
    let payload = &sealed.payload;
    let wrap = &sealed.wrap;
    assert!(matches!(
        data.open(&r, payload, wrap, 6),
        Err(Error::Oversize)
    ));
    assert!(matches!(
        data.open(&r, payload, &[], 7),
        Err(Error::Invalid)
    ));
    for len in 0..payload.len() {
        assert!(data.open(&r, &payload[..len], wrap, 7).is_err());
    }
    for len in 0..wrap.len() {
        assert!(data.open(&r, payload, &wrap[..len], 7).is_err());
    }
    for offset in [0, 4, 5, 6, 22, 54, 62, 86, 108] {
        let mut bad = payload.clone();
        bad[offset] ^= 1;
        assert!(data.open(&r, &bad, wrap, 7).is_err());
    }
    for offset in [0, 4, 5, 6, 22, 54, 86, 94, 126, 150, 197] {
        let mut bad = wrap.clone();
        bad[offset] ^= 1;
        let modified = Reference {
            wrap_digest: sha256(&bad),
            ..r
        };
        assert!(data.open(&modified, payload, &bad, 7).is_err());
    }
    for other in [
        Reference {
            purpose: Purpose::TablePart,
            ..r
        },
        Reference {
            wrap_version: 2,
            ..r
        },
        Reference {
            length: u64::MAX,
            ..r
        },
        Reference {
            object: [9; 32],
            ..r
        },
    ] {
        assert!(data.open(&other, payload, wrap, 7).is_err());
    }
    let other = Generation::new([2; 16], [2; 32], Scope::Generation, &key).unwrap();
    assert!(matches!(
        other.open(&r, payload, wrap, 7),
        Err(Error::Context)
    ));
    let mut wrong_key = key;
    wrong_key[0] ^= 1;
    let wrong = Generation::new(SITE, [2; 32], Scope::Generation, &wrong_key).unwrap();
    assert!(matches!(
        wrong.open(&r, payload, wrap, 7),
        Err(Error::Integrity)
    ));
    assert!(matches!(
        data.seal(Purpose::IndexPage, b"index"),
        Err(Error::Context)
    ));
    assert!(matches!(
        data.seal(Purpose::RawSection, &vec![0; MAX_PLAINTEXT + 1]),
        Err(Error::Oversize)
    ));
}

#[test]
fn fresh_ids_and_rewrap_keep_the_payload_immutable() {
    let key = material();
    let data = data(&key);
    let a = data.seal(Purpose::RawSection, b"same").unwrap();
    let b = data.seal(Purpose::RawSection, b"same").unwrap();
    assert_ne!(a.reference.object, b.reference.object);
    assert_ne!(a.payload, b.payload);
    assert!(data.open(&a.reference, &a.payload, &b.wrap, 4).is_err());
    let next_key = material();
    let next = Generation::new(SITE, [6; 32], Scope::Generation, &next_key).unwrap();
    let (updated, wrap) = data
        .rewrap(&a.reference, &a.payload, &a.wrap, &next)
        .unwrap();
    assert_eq!(updated.wrap_version, 2);
    assert_eq!(updated.object, a.reference.object);
    assert_eq!(updated.digest, a.reference.digest);
    assert_eq!(
        &next.open(&updated, &a.payload, &wrap, 4).unwrap()[..],
        b"same"
    );
    assert!(next.open(&updated, &a.payload, &a.wrap, 4).is_err());
    assert!(data.open(&updated, &a.payload, &wrap, 4).is_err());
}

#[test]
fn canonical_reference_vector_rejects_nonminimal_unknown_or_trailing_data() {
    let r = reference(4, Purpose::RawSection);
    let mut expected = vec![0x88, 1, 2, 1, 0x58, 0x20];
    expected.extend_from_slice(&[4; 32]);
    expected.extend_from_slice(&[0x18, 109, 0x58, 0x20]);
    expected.extend_from_slice(&[8; 32]);
    expected.extend_from_slice(&[1, 0x58, 0x20]);
    expected.extend_from_slice(&[9; 32]);
    assert_eq!(r.encode().unwrap(), expected);
    assert!(Reference::decode(&expected).unwrap() == r);
    for len in 0..expected.len() {
        assert!(Reference::decode(&expected[..len]).is_err());
    }
    for (offset, byte) in [
        (0, 0x9f),
        (0, 0xa8),
        (1, 3),
        (2, 1),
        (3, 11),
        (3, 0xf9),
        (3, 0xc0),
        (4, 0x5f),
    ] {
        let mut invalid = expected.clone();
        invalid[offset] = byte;
        assert!(Reference::decode(&invalid).is_err());
    }
    let mut nonminimal = expected.clone();
    nonminimal.insert(2, 0x18);
    assert!(matches!(
        Reference::decode(&nonminimal),
        Err(Error::Invalid)
    ));
    expected.push(0);
    assert!(Reference::decode(&expected).is_err());
}

fn sign(key: &Ed25519KeyPair) -> impl FnOnce(&[u8]) -> Result<[u8; 64]> + '_ {
    |message| Ok(key.sign(message).as_ref().try_into().unwrap())
}

fn public(key: &Ed25519KeyPair) -> [u8; 32] {
    key.public_key().as_ref().try_into().unwrap()
}

#[test]
fn signed_empty_publication_authenticates_the_registry_and_index_before_first_cycle() {
    let publisher = Ed25519KeyPair::generate().unwrap();
    let registrar = Ed25519KeyPair::generate().unwrap();
    let registry = material();
    let index = material();
    let registry_key = Generation::new(SITE, [5; 32], Scope::RegistryBootstrap, &registry).unwrap();
    let index_key = Generation::new(SITE, [7; 32], Scope::IndexBootstrap, &index).unwrap();
    let registry_body = RegistryPage {
        generations: vec![],
        children: vec![],
    }
    .encode()
    .unwrap();
    let index_body = IndexPage {
        level: 0,
        entries: vec![],
    }
    .encode()
    .unwrap();
    let registry = registry_key
        .seal(Purpose::RegistryPage, &registry_body)
        .unwrap();
    let index = index_key.seal(Purpose::IndexPage, &index_body).unwrap();
    let signed_registry = Registry {
        installation: SITE,
        revision: 0,
        root: registry.reference,
    }
    .sign(sign(&registrar))
    .unwrap();
    let descriptor = Descriptor {
        installation: SITE,
        recovery_epoch: 1,
        writer_epoch: 1,
        counter: 0,
        parent: None,
        snapshot: None,
        inventory_version: 0,
        registry_revision: 0,
        registry_digest: sha256(&signed_registry),
        index: index.reference,
    };
    let wire = descriptor.sign(sign(&publisher)).unwrap();
    let parent = Descriptor::verify(&wire, &public(&publisher), SITE, 0, sha256(&wire)).unwrap();
    assert!(*parent.record() == descriptor);
    assert!(Descriptor::verify(&wire, &public(&registrar), SITE, 0, sha256(&wire)).is_err());
    assert!(Descriptor::verify(&wire, &public(&publisher), SITE, 1, sha256(&wire)).is_err());
    assert!(
        parent
            .verify_registry(&signed_registry, &public(&publisher))
            .is_err()
    );
    let trusted = parent
        .verify_registry(&signed_registry, &public(&registrar))
        .unwrap();
    let opened = registry_key
        .open(
            &trusted.record().root,
            &registry.payload,
            &registry.wrap,
            100,
        )
        .unwrap();
    assert!(
        RegistryPage::decode(&opened, 0)
            .unwrap()
            .generations
            .is_empty()
    );
    let opened = index_key
        .open(&parent.record().index, &index.payload, &index.wrap, 100)
        .unwrap();
    assert!(IndexPage::decode(&opened, 0).unwrap().entries.is_empty());
    let mut tampered = wire.clone();
    tampered[7] ^= 1;
    assert!(matches!(
        Descriptor::verify(&tampered, &public(&publisher), SITE, 0, sha256(&tampered)),
        Err(Error::Signature)
    ));
    let first = Descriptor {
        counter: 1,
        parent: Some(parent.digest()),
        snapshot: Some(Snapshot {
            cycle: 0,
            time_ms: 1730000000000,
            inventory_version: 0,
            checkpoint: true,
        }),
        ..descriptor
    };
    first.check_parent(&parent).unwrap();
    assert!(
        Descriptor {
            counter: 2,
            ..first
        }
        .check_parent(&parent)
        .is_err()
    );
    assert!(
        Descriptor {
            parent: Some([9; 32]),
            ..first
        }
        .check_parent(&parent)
        .is_err()
    );
    let wire = first.sign(sign(&publisher)).unwrap();
    let previous = Descriptor::verify(&wire, &public(&publisher), SITE, 1, sha256(&wire)).unwrap();
    let rotated = Descriptor {
        counter: 2,
        parent: Some(previous.digest()),
        registry_revision: 1,
        registry_digest: [8; 32],
        ..first
    };
    rotated.check_parent(&previous).unwrap();
    assert!(
        Descriptor {
            snapshot: None,
            ..rotated
        }
        .check_parent(&previous)
        .is_err()
    );
}

#[test]
fn ordered_capture_rejects_spliced_missing_duplicate_or_reordered_parts() {
    let naming = [3; 32];
    let mut capture = Capture {
        length: 14,
        digest: sha256(b"abcdefg1234567"),
        logical_name: crate::Hash(*blake3::keyed_hash(&naming, b"abcdefg1234567").as_bytes()),
        parts: vec![
            CapturePart {
                first_byte: 0,
                reference: reference(1, Purpose::RawSection),
            },
            CapturePart {
                first_byte: 7,
                reference: reference(2, Purpose::RawSection),
            },
        ],
    };
    let wire = capture.encode().unwrap();
    assert!(Capture::decode(&wire, 0).is_err());
    let opened = Capture::decode(&wire, 4096).unwrap();
    opened
        .verify(&naming, [&b"abcdefg"[..], &b"1234567"[..]])
        .unwrap();
    assert!(
        opened
            .verify(&naming, [&b"1234567"[..], &b"abcdefg"[..]])
            .is_err()
    );
    assert!(opened.verify(&naming, [&b"abcdefg"[..]]).is_err());
    capture.parts.swap(0, 1);
    assert!(capture.encode().is_err());
    capture.parts.swap(0, 1);
    capture.parts[1].first_byte = 8;
    assert!(capture.encode().is_err());
    capture.parts[1].first_byte = 7;
    capture.parts[1].reference = capture.parts[0].reference;
    assert!(capture.encode().is_err());
}

#[test]
fn index_and_registry_reject_duplicate_ids_cycles_and_conflicting_references() {
    let item = reference(1, Purpose::DeviceManifest);
    let mut page = IndexPage {
        level: 0,
        entries: vec![
            IndexEntry {
                name: [1; 32],
                reference: item,
            },
            IndexEntry {
                name: [2; 32],
                reference: item,
            },
        ],
    };
    let wire = page.encode().unwrap();
    assert_eq!(IndexPage::decode(&wire, 4096).unwrap().entries.len(), 2);
    assert!(IndexPage::decode(&wire, 0).is_err());
    page.entries.swap(0, 1);
    assert!(page.encode().is_err());
    page.entries.swap(0, 1);
    page.entries[1].reference.digest = [7; 32];
    assert!(page.encode().is_err());
    let root = reference(2, Purpose::IndexPage);
    let mut walk = Walk::new(2);
    assert!(walk.visit(&root, |w| w.visit(&root, |_| Ok(()))).is_err());
    walk.visit(&root, |w| w.visit(&item, |_| Ok(()))).unwrap();
    assert!(matches!(
        walk.visit(&page.entries[1].reference, |_| Ok(())),
        Err(Error::Integrity)
    ));
    assert!(matches!(
        walk.visit(&reference(3, Purpose::Checkpoint), |_| Ok(())),
        Err(Error::Oversize)
    ));
    let generation = || WrappedGeneration {
        generation: [3; 32],
        key_id: [4; 32],
        key_version: 1,
        recipient: [5; 16],
        envelope: vec![6; 190],
    };
    let mut registry = RegistryPage {
        generations: vec![generation()],
        children: vec![],
    };
    let wire = registry.encode().unwrap();
    assert_eq!(
        RegistryPage::decode(&wire, 4096).unwrap().generations.len(),
        1
    );
    assert!(RegistryPage::decode(&wire, 1).is_err());
    registry.generations.push(generation());
    assert!(registry.encode().is_err());
}

#[test]
fn authenticated_table_ranges_preserve_zero_rows_offsets_and_schema() {
    let mut page = TablePage {
        table: crate::ROUTES.name.into(),
        cycle: 2,
        schema: crate::ROUTES.version,
        rows: 0,
        parts: Vec::new(),
    };
    let empty = page.encode().unwrap();
    assert!(TablePage::decode(&empty, 512).unwrap().parts.is_empty());
    page.rows = 6;
    for id in 1..=3u8 {
        page.parts.push(TablePart {
            first_row: u64::from(id - 1) * 2,
            rows: 2,
            reference: reference(id, Purpose::TablePart),
        });
    }
    let bytes = page.encode().unwrap();
    let mut decoded = TablePage::decode(&bytes, 4096).unwrap();
    let range = crate::TableRef {
        cycle: 2,
        version: page.schema,
        first_row: 1,
        rows: 3,
    };
    let matching = decoded.select(&page.table, &range).unwrap();
    assert_eq!(matching.len(), 2);
    assert_eq!(matching[1].first_row, 2);
    assert!(decoded.select("links", &range).is_err());
    assert!(
        decoded
            .select(
                &page.table,
                &crate::TableRef {
                    first_row: u64::MAX,
                    ..range
                }
            )
            .is_err()
    );
    decoded.parts[2].first_row = 3;
    assert!(decoded.encode().is_err());
    decoded.parts[2].first_row = 5;
    assert!(decoded.encode().is_err());
    decoded.parts[2].first_row = 4;
    decoded.schema = u32::MAX;
    assert!(decoded.encode().is_err());
}

#[test]
fn section_evidence_preserves_partial_observations_and_absence() {
    let mut section = crate::SectionEntry {
        name: "routes".into(),
        command: "show routes".into(),
        class: crate::Class::Observation,
        format: crate::Format::Text,
        change_hash: None,
        blob: Some(crate::Hash([1; 32])),
        status: crate::SectionStatus::Fresh,
        collected_at: Some(100),
    };
    let mut evidence = SectionEvidence {
        classifier: [2; 32],
        extractor: [3; 32],
        capture: Some(Capture {
            length: 7,
            digest: sha256(b"fixture"),
            logical_name: crate::Hash([1; 32]),
            parts: vec![CapturePart {
                first_byte: 0,
                reference: data(&material())
                    .seal(Purpose::RawSection, b"fixture")
                    .unwrap()
                    .reference,
            }],
        }),
    };
    let wire = evidence.encode(&section).unwrap();
    assert!(
        SectionEvidence::decode(&wire, &section, 1024)
            .unwrap()
            .capture
            .is_some()
    );
    assert!(section.partial());
    section.status = crate::SectionStatus::Absent {
        reason: "unavailable".into(),
    };
    section.blob = None;
    assert!(SectionEvidence::decode(&wire, &section, 1024).is_err());
    evidence.capture = None;
    let absent = evidence.encode(&section).unwrap();
    assert!(
        SectionEvidence::decode(&absent, &section, 0)
            .unwrap()
            .capture
            .is_none()
    );
}

#[test]
fn incremental_graph_requires_the_exact_parent_cycle() {
    let mut snapshot = crate::SnapshotManifest {
        cycle: 2,
        time: 2000,
        parent: Some(1),
        checkpoint: false,
        schemas: Default::default(),
        devices: Default::default(),
        removed: Default::default(),
        inventory_version: Some(1),
        sites: Default::default(),
    };
    let mut graph = SnapshotGraph {
        devices: reference(1, Purpose::IndexPage),
        tables: reference(2, Purpose::IndexPage),
        parent: Some(reference(3, Purpose::SnapshotManifest)),
    };
    let bytes = graph.encode(&snapshot).unwrap();
    assert!(SnapshotGraph::decode(&bytes, &snapshot).is_ok());
    snapshot.parent = Some(0);
    assert!(SnapshotGraph::decode(&bytes, &snapshot).is_err());
    snapshot.checkpoint = true;
    snapshot.parent = None;
    assert!(SnapshotGraph::decode(&bytes, &snapshot).is_err());
    graph.parent = None;
    assert!(graph.encode(&snapshot).is_ok());
}
