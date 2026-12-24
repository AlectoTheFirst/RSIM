use super::*;

#[test]
fn pilot_rejects_early_data_and_other_protocols() {
    let identity = rcgen::generate_simple_self_signed(vec!["pilot.example".to_owned()]).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![identity.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
    )
    .unwrap();
    tls.alpn_protocols.push(b"http/1.1".to_vec());
    validate(&tls).unwrap();
    tls.max_early_data_size = 1;
    assert!(validate(&tls).is_err());
    tls.max_early_data_size = 0;
    tls.alpn_protocols.push(b"h2".to_vec());
    assert!(validate(&tls).is_err());
}

#[test]
fn socket_stops_on_suspend_deadline_or_closed_supervisor() {
    let (sender, selection) = watch::channel(None);
    let mut gate = Gate {
        deadline: boottime().unwrap() + super::super::REQUEST_LIMIT,
        selection: &selection,
        active: OnceLock::new(),
        reply: OnceLock::new(),
        releasing: Notify::new(),
    };
    (&gate).check().unwrap();
    let later = gate.deadline;
    gate.deadline = Duration::ZERO;
    assert!((&gate).check().is_err());
    gate.deadline = later;
    drop(sender);
    assert!((&gate).check().is_err());
}
