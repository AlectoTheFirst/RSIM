//! End-to-end OIDC and SAML 2.0 sign-in tests against the API handler and
//! Postgres inventory database.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rsim_api::auth::Prefix;
use rsim_api::handler::{Request, Response, Settings, State, handle};
use rsim_api::inventory::InventoryHandle;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

const PORT: u16 = 8788;
const HOST: &str = "127.0.0.1:8788";
const ORIGIN: &str = "http://127.0.0.1:8788";
const PASSWORD: &str = "a long test password";

fn settings() -> Settings {
    Settings {
        listen: ([127, 0, 0, 1], PORT).into(),
        store: None,
        allow_origins: vec![],
        max_body: 256 * 1024,
        public_origins: vec![],
        trusted_proxies: vec![Prefix::parse("10.42.0.0/16").unwrap()],
    }
}

fn with_db(name: &str) -> Option<(State, tokio::runtime::Runtime)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let db = rt.block_on(rsim_inventory::test_database(name))?;
    let key = rsim_inventory::SecretKey::parse(&"cd".repeat(32)).unwrap();
    let s = State::new(settings()).with_inventory(
        InventoryHandle::new(Arc::new(db), rt.handle().clone()).with_secret_key(key),
    );
    Some((s, rt))
}

fn req(method: &str, path: &str) -> Request {
    let mut headers = BTreeMap::from([("host".to_string(), HOST.to_string())]);
    if !matches!(method, "GET" | "HEAD") {
        headers.insert("origin".into(), ORIGIN.into());
    }
    Request {
        method: method.into(),
        path: path.into(),
        query: Vec::new(),
        headers,
        body: Vec::new(),
        peer: Some([127, 0, 0, 1].into()),
    }
}

fn with_body(mut r: Request, v: Value) -> Request {
    r.headers
        .insert("content-type".into(), "application/json".into());
    r.body = v.to_string().into_bytes();
    r
}

fn cookie(mut r: Request, c: &str) -> Request {
    r.headers.insert("cookie".into(), c.into());
    r
}

fn json(r: &Response) -> Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|e| panic!("{e}: {:?}", String::from_utf8_lossy(&r.body)))
}

fn set_cookie_named(r: &Response, name: &str) -> Option<String> {
    r.headers.iter().find_map(|(k, v)| {
        if !k.eq_ignore_ascii_case("set-cookie") {
            return None;
        }
        let pair = v.split(';').next()?.trim();
        let (cname, cval) = pair.split_once('=')?;
        (cname == name && !cval.is_empty()).then(|| pair.to_string())
    })
}

fn setup_admin(s: &State) -> String {
    let r = handle(
        s,
        &with_body(
            req("POST", "/v1/auth/setup"),
            json!({"name": "admin", "password": PASSWORD}),
        ),
    );
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    set_cookie_named(&r, "rsim_session").unwrap()
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn format_utc_iso8601(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    let h = rem / 3600;
    let min = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

// ---------------------------------------------------------------------------
// Mock OIDC IdP
// ---------------------------------------------------------------------------

struct MockOidcState {
    issuer: String,
    expected_client_id: String,
    expected_client_secret: String,
    keypair: EcdsaKeyPair,
    jwk: Value,
    /// Pending authorization codes -> (nonce, code_challenge, subject, username, groups, groups_in_userinfo)
    codes: Mutex<BTreeMap<String, MockGrant>>,
    access_tokens: Mutex<BTreeMap<String, Value>>,
}

#[derive(Clone)]
struct MockGrant {
    nonce: String,
    code_challenge: String,
    subject: String,
    username: String,
    groups: Vec<String>,
    groups_in_userinfo: bool,
}

impl MockOidcState {
    fn sign_jwt(&self, claims: &Value) -> String {
        let header = json!({"alg": "ES256", "kid": "mock-k1", "typ": "JWT"});
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let rng = SystemRandom::new();
        let sig = self.keypair.sign(&rng, signing_input.as_bytes()).unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

async fn start_mock_oidc(client_id: &str, client_secret: &str) -> (String, Arc<MockOidcState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    let jwk = json!({
        "kty": "EC",
        "kid": "mock-k1",
        "use": "sig",
        "alg": "ES256",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]),
    });

    let idp = Arc::new(MockOidcState {
        issuer: issuer.clone(),
        expected_client_id: client_id.into(),
        expected_client_secret: client_secret.into(),
        keypair: kp,
        jwk,
        codes: Mutex::new(BTreeMap::new()),
        access_tokens: Mutex::new(BTreeMap::new()),
    });

    let idp_bg = Arc::clone(&idp);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = Arc::clone(&idp_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move { Ok::<_, Infallible>(serve_mock_oidc(st, req).await) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    (issuer, idp)
}

async fn serve_mock_oidc(
    idp: Arc<MockOidcState>,
    req: hyper::Request<Incoming>,
) -> hyper::Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    let auth_header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes().to_vec())
        .unwrap_or_default();

    let json_reply = |status: u16, val: Value| {
        hyper::Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(val.to_string())))
            .unwrap()
    };

    match path.as_str() {
        "/.well-known/openid-configuration" => json_reply(
            200,
            json!({
                "issuer": idp.issuer,
                "authorization_endpoint": format!("{}/authorize", idp.issuer),
                "token_endpoint": format!("{}/token", idp.issuer),
                "jwks_uri": format!("{}/jwks", idp.issuer),
                "userinfo_endpoint": format!("{}/userinfo", idp.issuer),
            }),
        ),
        "/jwks" => json_reply(200, json!({"keys": [idp.jwk]})),
        "/token" => {
            let form: BTreeMap<String, String> = url::form_urlencoded::parse(&body_bytes)
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            if form.get("client_id").map(String::as_str) != Some(&idp.expected_client_id)
                || form.get("client_secret").map(String::as_str)
                    != Some(&idp.expected_client_secret)
            {
                return json_reply(401, json!({"error": "invalid_client"}));
            }
            let Some(code) = form.get("code") else {
                return json_reply(400, json!({"error": "invalid_request"}));
            };
            let grant = idp.codes.lock().unwrap().remove(code);
            let Some(grant) = grant else {
                return json_reply(400, json!({"error": "invalid_grant"}));
            };
            let Some(verifier) = form.get("code_verifier") else {
                return json_reply(400, json!({"error": "missing_verifier"}));
            };
            let computed = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref());
            if computed != grant.code_challenge {
                return json_reply(400, json!({"error": "invalid_pkce"}));
            }
            let now = now_unix_secs();
            let mut claims = json!({
                "iss": idp.issuer,
                "aud": idp.expected_client_id,
                "sub": grant.subject,
                "preferred_username": grant.username,
                "nonce": grant.nonce,
                "iat": now,
                "exp": now + 300,
            });
            let access_token = format!("at-{}", code);
            if grant.groups_in_userinfo {
                idp.access_tokens.lock().unwrap().insert(
                    access_token.clone(),
                    json!({
                        "sub": grant.subject,
                        "preferred_username": grant.username,
                        "groups": grant.groups,
                    }),
                );
            } else {
                claims["groups"] = json!(grant.groups);
            }
            let id_token = idp.sign_jwt(&claims);
            json_reply(
                200,
                json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "id_token": id_token,
                }),
            )
        }
        "/userinfo" => {
            let token = auth_header
                .as_deref()
                .and_then(|h| h.strip_prefix("Bearer "))
                .unwrap_or("");
            if let Some(info) = idp.access_tokens.lock().unwrap().get(token).cloned() {
                json_reply(200, info)
            } else {
                json_reply(401, json!({"error": "invalid_token"}))
            }
        }
        _ => json_reply(404, json!({"error": "not_found"})),
    }
}

#[test]
fn oidc_end_to_end_login_deny_by_default_and_additive_tiers() {
    let Some((s, rt)) = with_db("api_sso_oidc") else {
        eprintln!("skipped: RSIM_TEST_DATABASE_URL is not set");
        return;
    };
    let admin = setup_admin(&s);
    let (issuer, idp) = rt.block_on(start_mock_oidc("rsim-web", "super-secret-oidc"));

    // Create OIDC provider with sealed client_secret.
    let r = handle(
        &s,
        &cookie(
            with_body(
                req("PUT", "/v1/admin/sso/providers/corp-oidc"),
                json!({
                    "display_name": "Corporate OIDC",
                    "protocol": "oidc",
                    "enabled": true,
                    "issuer_url": issuer,
                    "client_id": "rsim-web",
                    "client_secret": "super-secret-oidc"
                }),
            ),
            &admin,
        ),
    );
    assert_eq!(r.status, 200, "{:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(json(&r)["has_secret"], true);

    // Map netops -> sre and mcp-users -> mcp-access (with manage_own_api_keys).
    for (group, tier, own) in [("netops", "sre", false), ("mcp-users", "mcp-access", true)] {
        let r = handle(
            &s,
            &cookie(
                with_body(
                    req("POST", "/v1/admin/groups"),
                    json!({
                        "provider": "corp-oidc",
                        "external_group": group,
                        "tier": tier,
                        "manage_own_api_keys": own,
                        "enabled": true
                    }),
                ),
                &admin,
            ),
        );
        assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    }

    // Helper to initiate login and return (state, nonce, code_challenge, sso_cookie).
    let start_login = || -> (String, String, String, String) {
        let r = handle(&s, &req("GET", "/v1/auth/sso/corp-oidc/login"));
        assert_eq!(r.status, 302);
        let loc = r.header("location").unwrap();
        let u = Url::parse(loc).unwrap();
        let qp: BTreeMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(qp.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(
            qp.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert_eq!(
            qp.get("redirect_uri").map(String::as_str),
            Some("http://127.0.0.1:8788/v1/auth/sso/corp-oidc/callback")
        );
        let c = set_cookie_named(&r, "rsim_sso").unwrap();
        (
            qp["state"].clone(),
            qp["nonce"].clone(),
            qp["code_challenge"].clone(),
            c,
        )
    };

    // 1. Unmapped group is denied by default.
    let (st1, nonce1, chal1, c1) = start_login();
    idp.codes.lock().unwrap().insert(
        "code-deny".into(),
        MockGrant {
            nonce: nonce1,
            code_challenge: chal1,
            subject: "sub-guest".into(),
            username: "guest".into(),
            groups: vec!["visitors".into()],
            groups_in_userinfo: false,
        },
    );
    let mut cb1 = cookie(req("GET", "/v1/auth/sso/corp-oidc/callback"), &c1);
    cb1.query = vec![("code".into(), "code-deny".into()), ("state".into(), st1)];
    let r = handle(&s, &cb1);
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location"), Some("/?sso_error=group_not_allowed"));
    assert!(set_cookie_named(&r, "rsim_session").is_none());

    // 2. Replaying consumed state fails with invalid_state.
    let r_replay = handle(&s, &cb1);
    assert_eq!(r_replay.status, 302);
    assert_eq!(
        r_replay.header("location"),
        Some("/?sso_error=invalid_state")
    );

    // 3. Multi-group sign-in produces union of sre + mcp-access + rsim.tokens.own.
    let (st2, nonce2, chal2, c2) = start_login();
    idp.codes.lock().unwrap().insert(
        "code-ok".into(),
        MockGrant {
            nonce: nonce2,
            code_challenge: chal2,
            subject: "sub-alice".into(),
            username: "alice".into(),
            groups: vec!["netops".into(), "mcp-users".into()],
            groups_in_userinfo: false,
        },
    );
    let mut cb2 = cookie(req("GET", "/v1/auth/sso/corp-oidc/callback"), &c2);
    cb2.query = vec![("code".into(), "code-ok".into()), ("state".into(), st2)];
    let r = handle(&s, &cb2);
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location"), Some("/"));
    let alice_session = set_cookie_named(&r, "rsim_session").unwrap();

    let me = handle(&s, &cookie(req("GET", "/v1/auth/me"), &alice_session));
    assert_eq!(me.status, 200);
    let me_json = json(&me);
    assert_eq!(me_json["name"], "alice");
    assert_eq!(me_json["auth_source"], "oidc");
    assert_eq!(me_json["tiers"], json!(["mcp-access", "sre"]));
    let scopes: Vec<&str> = me_json["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(scopes.contains(&"rsim.mcp"));
    assert!(scopes.contains(&"rsim.tokens.own"));
    assert!(scopes.contains(&"rsim.whatif.read"));
    assert!(!scopes.contains(&"rsim.whatif.write"));
    assert!(!scopes.contains(&"rsim.admin"));

    // Federated token without expiry is rejected; within 90 days succeeds.
    let no_exp = handle(
        &s,
        &cookie(
            with_body(
                req("POST", "/v1/auth/tokens"),
                json!({"name": "no-exp", "scopes": ["rsim.mcp"]}),
            ),
            &alice_session,
        ),
    );
    assert_eq!(no_exp.status, 422);
    let ok_tok = handle(
        &s,
        &cookie(
            with_body(
                req("POST", "/v1/auth/tokens"),
                json!({"name": "mcp-key", "scopes": ["rsim.mcp"], "expires_days": 30}),
            ),
            &alice_session,
        ),
    );
    assert_eq!(ok_tok.status, 201);

    // 4. Groups resolved via /userinfo fallback when absent from id_token.
    let (st3, nonce3, chal3, c3) = start_login();
    idp.codes.lock().unwrap().insert(
        "code-ui".into(),
        MockGrant {
            nonce: nonce3,
            code_challenge: chal3,
            subject: "sub-bob".into(),
            username: "bob".into(),
            groups: vec!["netops".into()],
            groups_in_userinfo: true,
        },
    );
    let mut cb3 = cookie(req("GET", "/v1/auth/sso/corp-oidc/callback"), &c3);
    cb3.query = vec![("code".into(), "code-ui".into()), ("state".into(), st3)];
    let r = handle(&s, &cb3);
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location"), Some("/"));
    let bob_session = set_cookie_named(&r, "rsim_session").unwrap();
    let bob_me = json(&handle(
        &s,
        &cookie(req("GET", "/v1/auth/me"), &bob_session),
    ));
    assert_eq!(bob_me["name"], "bob");
    assert_eq!(bob_me["tiers"], json!(["sre"]));
}

// ---------------------------------------------------------------------------
// SAML 2.0 end-to-end test
// ---------------------------------------------------------------------------

fn unpack_deflate_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let header = data[i];
        assert_eq!(header & 0x06, 0x00, "expected stored DEFLATE block");
        let len = u16::from_le_bytes([data[i + 1], data[i + 2]]) as usize;
        let nlen = u16::from_le_bytes([data[i + 3], data[i + 4]]);
        assert_eq!(!len as u16, nlen);
        out.extend_from_slice(&data[i + 5..i + 5 + len]);
        i += 5 + len;
        if header & 0x01 != 0 {
            break;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_signed_saml_response(
    kp: &EcdsaKeyPair,
    assertion_id: &str,
    in_response_to: &str,
    acs_url: &str,
    sp_entity_id: &str,
    idp_entity_id: &str,
    subject: &str,
    groups: &[&str],
) -> String {
    let now = now_unix_secs();
    let issue_instant = format_utc_iso8601(now);
    let not_before = format_utc_iso8601(now - 60);
    let not_on_or_after = format_utc_iso8601(now + 300);

    let group_values: String = groups
        .iter()
        .map(|g| format!("<saml:AttributeValue>{g}</saml:AttributeValue>"))
        .collect();

    // Canonical form of the assertion without <ds:Signature> (attributes sorted alphabetically).
    let canonical_assertion = format!(
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{assertion_id}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
         <saml:Issuer>{idp_entity_id}</saml:Issuer>\
         <saml:Subject>\
         <saml:NameID>{subject}</saml:NameID>\
         <saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
         <saml:SubjectConfirmationData InResponseTo=\"{in_response_to}\" NotOnOrAfter=\"{not_on_or_after}\" Recipient=\"{acs_url}\"></saml:SubjectConfirmationData>\
         </saml:SubjectConfirmation>\
         </saml:Subject>\
         <saml:Conditions NotBefore=\"{not_before}\" NotOnOrAfter=\"{not_on_or_after}\">\
         <saml:AudienceRestriction><saml:Audience>{sp_entity_id}</saml:Audience></saml:AudienceRestriction>\
         </saml:Conditions>\
         <saml:AttributeStatement>\
         <saml:Attribute Name=\"groups\">{group_values}</saml:Attribute>\
         </saml:AttributeStatement>\
         </saml:Assertion>"
    );

    let dig_b64 = BASE64_STD.encode(digest(&SHA256, canonical_assertion.as_bytes()).as_ref());
    let canonical_signed_info = format!(
        "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
         <ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>\
         <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></ds:SignatureMethod>\
         <ds:Reference URI=\"#{assertion_id}\">\
         <ds:Transforms>\
         <ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>\
         <ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>\
         </ds:Transforms>\
         <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
         <ds:DigestValue>{dig_b64}</ds:DigestValue>\
         </ds:Reference>\
         </ds:SignedInfo>"
    );
    let rng = SystemRandom::new();
    let sig = kp.sign(&rng, canonical_signed_info.as_bytes()).unwrap();
    let sig_b64 = BASE64_STD.encode(sig.as_ref());
    let sig_block = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{canonical_signed_info}\
         <ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"
    );

    let insert_at = canonical_assertion.find('>').unwrap() + 1;
    let signed_assertion = format!(
        "{}{sig_block}{}",
        &canonical_assertion[..insert_at],
        &canonical_assertion[insert_at..]
    );

    format!(
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" \
         ID=\"_resp_{assertion_id}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" \
         InResponseTo=\"{in_response_to}\" Destination=\"{acs_url}\">\
         <saml:Issuer>{idp_entity_id}</saml:Issuer>\
         <samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\
         {signed_assertion}\
         </samlp:Response>"
    )
}

#[test]
fn saml_end_to_end_metadata_login_acs_replay_and_deny() {
    let Some((s, _rt)) = with_db("api_sso_saml") else {
        eprintln!("skipped: RSIM_TEST_DATABASE_URL is not set");
        return;
    };
    let admin = setup_admin(&s);

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["idp.example.net".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let idp_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        BASE64_STD.encode(cert.der().as_ref())
    );
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &key.serialize_der()).unwrap();

    let sp_entity = "https://rsim.example.net/sp";
    let idp_entity = "https://idp.example.net/saml";
    let acs_url = "http://127.0.0.1:8788/v1/auth/sso/corp-saml/acs";

    let r = handle(
        &s,
        &cookie(
            with_body(
                req("PUT", "/v1/admin/sso/providers/corp-saml"),
                json!({
                    "display_name": "Corporate SAML",
                    "protocol": "saml",
                    "enabled": true,
                    "sp_entity_id": sp_entity,
                    "idp_entity_id": idp_entity,
                    "idp_sso_url": "https://idp.example.net/sso",
                    "idp_certificates": [idp_pem],
                    "group_attribute": "groups",
                    "want_assertions_signed": true
                }),
            ),
            &admin,
        ),
    );
    assert_eq!(r.status, 200, "{:?}", String::from_utf8_lossy(&r.body));

    let r = handle(
        &s,
        &cookie(
            with_body(
                req("POST", "/v1/admin/groups"),
                json!({
                    "provider": "corp-saml",
                    "external_group": "assessors",
                    "tier": "change-assessor",
                    "manage_own_api_keys": false,
                    "enabled": true
                }),
            ),
            &admin,
        ),
    );
    assert_eq!(r.status, 201);

    // 1. SP metadata endpoint returns valid SAML metadata XML.
    let meta = handle(&s, &req("GET", "/v1/auth/sso/corp-saml/metadata"));
    assert_eq!(meta.status, 200);
    assert!(
        meta.header("content-type")
            .unwrap()
            .starts_with("application/samlmetadata+xml")
    );
    let meta_xml = String::from_utf8(meta.body).unwrap();
    assert!(meta_xml.contains(sp_entity));
    assert!(meta_xml.contains(acs_url));
    assert!(meta_xml.contains("WantAssertionsSigned=\"true\""));

    let start_saml_login = || -> (String, String) {
        let r = handle(&s, &req("GET", "/v1/auth/sso/corp-saml/login"));
        assert_eq!(r.status, 302);
        let loc = Url::parse(r.header("location").unwrap()).unwrap();
        let saml_req = loc
            .query_pairs()
            .find(|(k, _)| k == "SAMLRequest")
            .unwrap()
            .1
            .into_owned();
        let raw = BASE64_STD.decode(saml_req.as_bytes()).unwrap();
        let xml = String::from_utf8(unpack_deflate_stored(&raw)).unwrap();
        let id_start = xml.find("ID=\"").unwrap() + 4;
        let id_end = xml[id_start..].find('"').unwrap() + id_start;
        let req_id = xml[id_start..id_end].to_string();
        let c = set_cookie_named(&r, "rsim_sso").unwrap();
        (req_id, c)
    };

    let post_acs = |xml: &str, sso_cookie: &str| -> Response {
        let mut r = req("POST", "/v1/auth/sso/corp-saml/acs");
        // Simulate real browser cross-origin POST from the IdP.
        r.headers
            .insert("origin".into(), "https://idp.example.net".into());
        r.headers.insert(
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        );
        r.headers.insert("cookie".into(), sso_cookie.into());
        let b64 = BASE64_STD.encode(xml.as_bytes());
        r.body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &b64)
            .finish()
            .into_bytes();
        handle(&s, &r)
    };

    // 2. Valid signed SAML response signs the user in and does not reflect IdP Origin.
    let (req_id1, c1) = start_saml_login();
    let resp_xml1 = build_signed_saml_response(
        &kp,
        "_assert_fixed_1",
        &req_id1,
        acs_url,
        sp_entity,
        idp_entity,
        "carol@example.net",
        &["assessors"],
    );
    let r = post_acs(&resp_xml1, &c1);
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location"), Some("/"));
    assert!(r.header("access-control-allow-origin").is_none());
    let carol_session = set_cookie_named(&r, "rsim_session").unwrap();

    let me = json(&handle(
        &s,
        &cookie(req("GET", "/v1/auth/me"), &carol_session),
    ));
    assert_eq!(me["name"], "carol@example.net");
    assert_eq!(me["auth_source"], "saml");
    assert_eq!(me["tiers"], json!(["change-assessor"]));

    // 3. Reusing the same assertion ID on a fresh login request is rejected as replay.
    let (req_id2, c2) = start_saml_login();
    let replay_xml = build_signed_saml_response(
        &kp,
        "_assert_fixed_1",
        &req_id2,
        acs_url,
        sp_entity,
        idp_entity,
        "carol@example.net",
        &["assessors"],
    );
    let r_replay = post_acs(&replay_xml, &c2);
    assert_eq!(r_replay.status, 302);
    assert_eq!(
        r_replay.header("location"),
        Some("/?sso_error=invalid_state")
    );

    // 4. Unmapped group is denied by default.
    let (req_id3, c3) = start_saml_login();
    let deny_xml = build_signed_saml_response(
        &kp,
        "_assert_deny_1",
        &req_id3,
        acs_url,
        sp_entity,
        idp_entity,
        "dave@example.net",
        &["guests"],
    );
    let r_deny = post_acs(&deny_xml, &c3);
    assert_eq!(r_deny.status, 302);
    assert_eq!(
        r_deny.header("location"),
        Some("/?sso_error=group_not_allowed")
    );

    // 5. Tampered assertion fails signature verification.
    let (req_id4, c4) = start_saml_login();
    let bad_xml = build_signed_saml_response(
        &kp,
        "_assert_tamper_1",
        &req_id4,
        acs_url,
        sp_entity,
        idp_entity,
        "eve@example.net",
        &["guests"],
    )
    .replace("guests", "assessors");
    let r_bad = post_acs(&bad_xml, &c4);
    assert_eq!(r_bad.status, 302);
    assert_eq!(r_bad.header("location"), Some("/?sso_error=auth_failed"));
}
