use super::*;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rsim_store::immutable::Trust;
use rsim_test_support::security;

fn key(key: &Ed25519KeyPair) -> Digest {
    key.public_key().as_ref().try_into().unwrap()
}

fn signed(c: &Controls, signer: &Ed25519KeyPair) -> Result<Vec<u8>> {
    c.sign(|data| Ok(signer.sign(data).as_ref().try_into().unwrap()))
}

fn controls(count: usize, digest: Digest, monitor: Digest) -> Controls {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../deploy/tests/security/fixtures/estate.json"
    ))
    .unwrap();
    let answers = (count.saturating_sub(2)..count)
        .rev()
        .map(|n| {
            let expected = &security::ANSWERS[n];
            Expected {
                cycle: n as u64,
                time_ms: fixture["answers"][n]["time_ms"].as_u64().unwrap(),
                verdict: match expected.verdict {
                    "deliver" => Verdict::Deliver,
                    "drop" => Verdict::Drop,
                    _ => panic!("unexpected fixture verdict"),
                },
                line: expected.source_line,
                mtu: expected.mtu,
            }
        })
        .collect();
    Controls {
        installation: [1; 16],
        set: [2; 32],
        operation: [3; 16],
        destination: [4; 16],
        primary: [5; 16],
        isolation: [6; 16],
        recovery_epoch: 2,
        publication_counter: count as u64,
        publication_digest: digest,
        marker: [7; 32],
        not_before_us: 100,
        expires_us: 200,
        monitor_key: monitor,
        history_count: count as u64,
        query: serde_json::to_vec(&fixture["query"]).unwrap(),
        neighbor_ip: fixture["neighbor"]["destination.ip"]
            .as_str()
            .unwrap()
            .into(),
        device: fixture["source"]["device"].as_str().unwrap().into(),
        section: fixture["source"]["section"].as_str().unwrap().into(),
        interface: fixture["row"]["interface"].as_str().unwrap().into(),
        answers,
    }
}

fn scope(c: &Controls) -> ReaderScope {
    ReaderScope {
        grant: [8; 16],
        boot: [9; 16],
        destination: c.destination,
        operation: c.operation,
        isolation: c.isolation,
        set: c.set,
        marker: c.marker,
        trust: Trust {
            installation: c.installation,
            publication_key: [10; 32],
            registry_key: [11; 32],
            max_objects: 512,
            max_bytes: 16 << 20,
        },
    }
}

#[test]
fn signed_batch_binds_cut_and_reader() {
    let owner = Ed25519KeyPair::generate().unwrap();
    let monitor = Ed25519KeyPair::generate().unwrap();
    let c = controls(2, [1; 32], key(&monitor));
    let bytes = signed(&c, &owner).unwrap();
    let plan = Plan::verify(&bytes, key(&owner)).unwrap();
    assert_eq!(plan.digest(), sha256(&bytes));
    assert_ne!(
        plan.target().digest(),
        QueryTarget::new(QueryAction::Status, None, &[])
            .unwrap()
            .digest()
    );
    assert!(matches!(
        Plan::verify(&bytes, key(&monitor)),
        Err(Fault::Forbidden)
    ));
    for n in [0, 1, 63, 64, bytes.len() - 1] {
        assert!(Plan::verify(&bytes[..n], key(&owner)).is_err());
    }
    let mut changed = bytes.clone();
    changed[7] ^= 1;
    assert!(Plan::verify(&changed, key(&owner)).is_err());
    let mut other = c.clone();
    other.answers.reverse();
    assert!(signed(&other, &owner).is_err());
    let mut other = c.clone();
    other.neighbor_ip = "203.0.113.65".into();
    assert!(signed(&other, &owner).is_err());
    let mut other = c.clone();
    other.monitor_key = key(&owner);
    assert!(Plan::verify(&signed(&other, &owner).unwrap(), key(&owner)).is_err());
    let mut other = c.clone();
    other.destination = [31; 16];
    let updated = Plan::verify(&signed(&other, &owner).unwrap(), key(&owner)).unwrap();
    assert_ne!(plan.target().digest(), updated.target().digest());
    let s = scope(&c);
    s.validate(&plan).unwrap();
    assert_eq!(s.validate(&updated), Err(Fault::Forbidden));
    for wrong in [
        ReaderScope { set: [1; 32], ..s },
        ReaderScope {
            operation: [1; 16],
            ..s
        },
        ReaderScope {
            isolation: [1; 16],
            ..s
        },
        ReaderScope {
            marker: [1; 32],
            ..s
        },
        ReaderScope { boot: [0; 16], ..s },
        ReaderScope {
            grant: [0; 16],
            ..s
        },
    ] {
        assert_eq!(wrong.validate(&plan), Err(Fault::Forbidden));
    }
}

struct Observer {
    key: Ed25519KeyPair,
    counters: Counters,
    repeat: Option<[u8; 64]>,
}

impl Observer {
    fn new() -> Self {
        Self {
            key: Ed25519KeyPair::generate().unwrap(),
            counters: Counters {
                time_us: 101,
                sequence: 0,
                isolated: true,
                public_listeners: 0,
                device: 0,
                identity: 0,
                git: 0,
                webhook: 0,
                audit_delivery: 0,
                other_egress: 0,
            },
            repeat: None,
        }
    }
}

impl Monitor for Observer {
    fn verification_key(&self) -> Digest {
        key(&self.key)
    }
    fn observe(&mut self, challenge: &Challenge) -> Result<Observation> {
        self.counters.sequence += 1;
        let signature = self.repeat.unwrap_or_else(|| {
            self.key
                .sign(&challenge.message(self.counters))
                .as_ref()
                .try_into()
                .unwrap()
        });
        Ok(Observation {
            counters: self.counters,
            signature,
        })
    }
}

#[test]
fn independent_isolation_signatures_cover_all_counters_and_clock() {
    let owner = Ed25519KeyPair::generate().unwrap();
    let mut observer = Observer::new();
    let c = controls(0, [1; 32], observer.verification_key());
    let plan = Plan::verify(&signed(&c, &owner).unwrap(), key(&owner)).unwrap();
    let mut chain = monitor::Chain::default();
    let checkpoint = Checkpoint {
        position: 1,
        digest: [12; 32],
    };
    let sample = |chain: &mut monitor::Chain, m: &mut Observer| {
        chain.sample(m, &plan, scope(&c), checkpoint, [13; 32])
    };
    sample(&mut chain, &mut observer).unwrap();
    let first = chain.digest;
    assert_ne!(first, [0; 32]);
    let zero = observer.counters;
    for incorrect in [
        Counters {
            time_us: 100,
            ..zero
        },
        Counters {
            time_us: 200,
            ..zero
        },
        Counters {
            sequence: 0,
            ..zero
        },
        Counters {
            isolated: false,
            ..zero
        },
        Counters {
            public_listeners: 1,
            ..zero
        },
        Counters { device: 1, ..zero },
        Counters {
            identity: 1,
            ..zero
        },
        Counters { git: 1, ..zero },
        Counters { webhook: 1, ..zero },
        Counters {
            audit_delivery: 1,
            ..zero
        },
        Counters {
            other_egress: 1,
            ..zero
        },
    ] {
        observer.counters = incorrect;
        assert_eq!(sample(&mut chain, &mut observer), Err(Fault::Authority));
        assert_eq!(chain.digest, first);
    }
    observer.counters = zero;
    observer.repeat = Some(
        observer
            .key
            .sign(b"unrelated fixture")
            .as_ref()
            .try_into()
            .unwrap(),
    );
    assert_eq!(sample(&mut chain, &mut observer), Err(Fault::Forbidden));
    assert_eq!(
        sample(&mut chain, &mut Observer::new()),
        Err(Fault::Forbidden)
    );
    observer.repeat = None;
    sample(&mut chain, &mut observer).unwrap();
    assert_ne!(first, chain.digest);
}

#[test]
fn outcome_requires_exactly_one_durable_successor() {
    let before = Checkpoint {
        position: 4,
        digest: [12; 32],
    };
    let next = Checkpoint {
        position: 5,
        digest: [13; 32],
    };
    appended(before, next).unwrap();
    for other in [
        before,
        Checkpoint {
            position: 6,
            ..next
        },
        Checkpoint {
            digest: before.digest,
            ..next
        },
        Checkpoint {
            digest: [0; 32],
            ..next
        },
    ] {
        assert_eq!(appended(before, other), Err(Fault::Audit));
    }
    let mut proof = Evidence {
        installation: [1; 16],
        set: [2; 32],
        operation: [3; 16],
        destination: [4; 16],
        plan: [5; 32],
        publication_counter: 1,
        publication_digest: [6; 32],
        marker: [7; 32],
        time_us: 110,
        checkpoint: next,
        answers: [8; 32],
        monitor: [9; 32],
        revocation: [10; 32],
        allowed: 3,
        denied: 1,
        egress: 0,
    };
    let digest = proof.digest();
    assert_eq!(digest, proof.digest());
    proof.checkpoint = before;
    assert_ne!(digest, proof.digest());
    proof.checkpoint = next;
    proof.egress = 1;
    assert_ne!(digest, proof.digest());
}

#[test]
#[ignore = "requires RSIM_TEST_TABLE_DECODER pointing to the built Linux decoder"]
fn restored_history_controls() {
    let owner = Ed25519KeyPair::generate().unwrap();
    let observer = Observer::new();
    let (dir, trust, digests, grants) = crate::twins::estate::restored();
    for (count, digest) in digests.into_iter().enumerate() {
        let c = controls(count, digest, observer.verification_key());
        let plan = Plan::verify(&signed(&c, &owner).unwrap(), key(&owner)).unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let ready =
            read::preload(store.clone(), grants.clone(), trust, plan.controls(), 1).unwrap();
        let expected = match count {
            0 => vec![200, 404],
            1 => vec![200, 200, 200],
            2 => vec![200, 200, 200, 200, 200],
            3 => vec![200, 200, 200, 200, 200, 410],
            _ => panic!("unexpected fixture length"),
        };
        let mut answers = plan.digest();
        let mut actual = Vec::new();
        for request in read::requests(&c) {
            let response = request.run(&ready, &c).unwrap();
            actual.push(response.status);
            answers = response.chain(answers);
        }
        assert_eq!(actual, expected);
        assert_ne!(answers, plan.digest());
        if count == 3 {
            for field in 0..3 {
                let mut wrong = c.clone();
                match field {
                    0 => wrong.answers[0].verdict = Verdict::Drop,
                    1 => wrong.answers[0].line = 4,
                    _ => wrong.answers[0].mtu = 1500,
                }
                assert!(matches!(
                    read::Request::Point(0, false).run(&ready, &wrong),
                    Err(Fault::Integrity)
                ));
            }
        }
        drop(ready);
        let mut wrong = c.clone();
        wrong.history_count += 1;
        assert!(matches!(
            read::preload(store.clone(), grants.clone(), trust, &wrong, 1),
            Err(Fault::Integrity)
        ));
        assert!(matches!(
            read::preload(store, grants.clone(), trust, &c, 2),
            Err(Fault::Integrity)
        ));
    }
}

mod authenticated;

#[tokio::test]
#[ignore = "requires fresh isolated rsim_verification database and RSIM_TEST_TABLE_DECODER"]
async fn authenticated_restore() {
    authenticated::run().await;
}
