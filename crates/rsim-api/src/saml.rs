//! SP-initiated SAML 2.0 authentication: SP metadata, HTTP-Redirect
//! AuthnRequest, HTTP-POST Assertion Consumer Service, pure-Rust XML DOM,
//! Exclusive XML Canonicalization (`xml-exc-c14n#`), X.509 SPKI extraction
//! and XML-DSig verification over `aws-lc-rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, SHA384, SHA512, digest};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rsim_inventory::SsoProviderRecord;
use url::Url;

use crate::auth::https;
use crate::handler::{Request, Response, State};
use crate::inventory::from_error;
use crate::problem::Problem;
use crate::sso::{
    PENDING_TTL, complete_federated_sign_in, ct_eq, eq_const_time, parse_form_urlencoded,
    prune_pending, public_origin, random_base64url, random_hex, read_sso_cookie, redirect_error,
    set_sso_cookie,
};

const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";

const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BINDING_HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const C14N_EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const C14N_EXC_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
const C14N_INCL: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const DIGEST_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const DIGEST_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

const SIG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SIG_RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const SIG_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const SIG_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const SIG_ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

const MAX_XML_BYTES: usize = 512 * 1024;
const MAX_XML_DEPTH: usize = 64;
const CLOCK_SKEW_SECS: i64 = 60;

pub(crate) struct PendingSaml {
    pub(crate) slug: String,
    pub(crate) acs_url: String,
    pub(crate) sp_entity_id: String,
    pub(crate) cookie_token: String,
    pub(crate) created_at: Instant,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sp_entity_id_for(state: &State, req: &Request, record: &SsoProviderRecord) -> String {
    record
        .provider
        .sp_entity_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "{}/v1/auth/sso/{}/metadata",
                public_origin(state, req),
                record.provider.slug
            )
        })
}

fn acs_url_for(state: &State, req: &Request, record: &SsoProviderRecord) -> String {
    format!(
        "{}/v1/auth/sso/{}/acs",
        public_origin(state, req),
        record.provider.slug
    )
}

/// Handles `GET /v1/auth/sso/{slug}/metadata` for a SAML 2.0 provider.
pub(crate) fn metadata(state: &State, req: &Request, record: &SsoProviderRecord) -> Response {
    let entity_id = escape_attr(&sp_entity_id_for(state, req, record));
    let acs_url = escape_attr(&acs_url_for(state, req, record));
    let want_signed = if record.provider.want_assertions_signed {
        "true"
    } else {
        "false"
    };
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <md:EntityDescriptor xmlns:md=\"{NS_MD}\" entityID=\"{entity_id}\">\n\
         \x20\x20<md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"{want_signed}\" protocolSupportEnumeration=\"{NS_SAMLP}\">\n\
         \x20\x20\x20\x20<md:AssertionConsumerService Binding=\"{BINDING_HTTP_POST}\" Location=\"{acs_url}\" index=\"0\" isDefault=\"true\"/>\n\
         \x20\x20</md:SPSSODescriptor>\n\
         </md:EntityDescriptor>\n"
    );
    Response {
        status: 200,
        headers: vec![
            (
                "content-type".into(),
                "application/samlmetadata+xml; charset=utf-8".into(),
            ),
            ("cache-control".into(), "no-store".into()),
        ],
        body: xml.into_bytes(),
    }
}

/// Handles `GET /v1/auth/sso/{slug}/login` for a SAML 2.0 provider.
pub(crate) fn login(
    state: &State,
    req: &Request,
    record: &SsoProviderRecord,
) -> Result<Response, Problem> {
    let Some(idp_sso_url) = record
        .provider
        .idp_sso_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(redirect_error("auth_failed"));
    };
    let request_id = format!("_{}", random_hex(16)?);
    let cookie_token = random_base64url(24)?;
    let sp_entity_id = sp_entity_id_for(state, req, record);
    let acs_url = acs_url_for(state, req, record);
    let issue_instant = format_utc_iso8601(now_unix_secs());

    let authn_xml = format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
         ID=\"{}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" \
         Destination=\"{}\" ProtocolBinding=\"{BINDING_HTTP_POST}\" \
         AssertionConsumerServiceURL=\"{}\">\
         <saml:Issuer>{}</saml:Issuer>\
         </samlp:AuthnRequest>",
        escape_attr(&request_id),
        escape_attr(idp_sso_url),
        escape_attr(&acs_url),
        escape_text(&sp_entity_id),
    );
    let deflated = deflate_raw_stored(authn_xml.as_bytes());
    let encoded = BASE64_STD.encode(&deflated);

    let mut target = match Url::parse(idp_sso_url) {
        Ok(u) => u,
        Err(_) => return Ok(redirect_error("auth_failed")),
    };
    target
        .query_pairs_mut()
        .append_pair("SAMLRequest", &encoded);

    {
        let mut pending = state
            .sso
            .saml_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        prune_pending(&mut pending, |p| p.created_at);
        pending.insert(
            request_id,
            PendingSaml {
                slug: record.provider.slug.clone(),
                acs_url,
                sp_entity_id,
                cookie_token: cookie_token.clone(),
                created_at: Instant::now(),
            },
        );
    }

    Ok(Response {
        status: 302,
        headers: vec![
            ("location".into(), target.into()),
            ("cache-control".into(), "no-store".into()),
            set_sso_cookie(state, req, &cookie_token, PENDING_TTL.as_secs(), true),
        ],
        body: Vec::new(),
    })
}

/// Handles `POST /v1/auth/sso/{slug}/acs` for a SAML 2.0 provider.
pub(crate) fn acs(
    state: &State,
    req: &Request,
    record: &SsoProviderRecord,
) -> Result<Response, Problem> {
    let inv = match &state.inventory {
        Some(inv) => inv,
        None => return Ok(redirect_error("auth_failed")),
    };
    let form = parse_form_urlencoded(&req.body);
    let Some(saml_b64) = form.get("SAMLResponse") else {
        return Ok(redirect_error("auth_failed"));
    };
    let clean_b64: String = saml_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if clean_b64.is_empty() || clean_b64.len() > MAX_XML_BYTES * 2 {
        return Ok(redirect_error("auth_failed"));
    }
    let Ok(xml_bytes) = BASE64_STD.decode(clean_b64.as_bytes()) else {
        return Ok(redirect_error("auth_failed"));
    };
    if xml_bytes.len() > MAX_XML_BYTES {
        return Ok(redirect_error("auth_failed"));
    }
    let Ok(xml_text) = std::str::from_utf8(&xml_bytes) else {
        return Ok(redirect_error("auth_failed"));
    };

    let Ok(root) = parse_xml(xml_text) else {
        return Ok(redirect_error("auth_failed"));
    };
    if root.ns_uri != NS_SAMLP || root.local != "Response" {
        return Ok(redirect_error("auth_failed"));
    }
    let Some(in_response_to) = root
        .attr("InResponseTo")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(redirect_error("invalid_state"));
    };
    let pending = {
        let mut map = state
            .sso
            .saml_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        prune_pending(&mut map, |p| p.created_at);
        map.remove(in_response_to)
    };
    let Some(pending) = pending else {
        return Ok(redirect_error("invalid_state"));
    };
    if pending.slug != record.provider.slug || pending.created_at.elapsed() > PENDING_TTL {
        return Ok(redirect_error("invalid_state"));
    }
    // Over HTTPS the browser sends the SameSite=None; Secure cookie on cross-site POST.
    // If present on HTTP, still verify it matches.
    let cookie = read_sso_cookie(state, req);
    if https(state, req) {
        let Some(c) = cookie else {
            return Ok(redirect_error("invalid_state"));
        };
        if !eq_const_time(c, &pending.cookie_token) {
            return Ok(redirect_error("invalid_state"));
        }
    } else if let Some(c) = cookie
        && !eq_const_time(c, &pending.cookie_token)
    {
        return Ok(redirect_error("invalid_state"));
    }

    let Some(expected_idp_entity) = record
        .provider
        .idp_entity_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(redirect_error("auth_failed"));
    };

    let keys = parse_provider_keys(&record.provider.idp_certificates);
    if keys.is_empty() {
        return Ok(redirect_error("auth_failed"));
    }

    let now = now_unix_secs();
    let validated = match validate_saml_response(
        &root,
        in_response_to,
        &pending.acs_url,
        &pending.sp_entity_id,
        expected_idp_entity,
        record.provider.want_assertions_signed,
        &keys,
        &record.provider.group_attribute,
        &record.provider.username_attribute,
        now,
    ) {
        Ok(v) => v,
        Err(_) => return Ok(redirect_error("auth_failed")),
    };

    let ttl_secs = validated.ttl_secs.clamp(60, 86_400);
    let fresh = inv
        .run(
            inv.db()
                .record_saml_assertion(record.id, &validated.assertion_id, ttl_secs),
        )
        .map_err(from_error)?;
    if !fresh {
        return Ok(redirect_error("invalid_state"));
    }

    complete_federated_sign_in(
        state,
        req,
        record,
        &validated.subject,
        &validated.preferred_name,
        &validated.groups,
    )
}

#[derive(Debug)]
struct ValidatedSaml {
    assertion_id: String,
    ttl_secs: i64,
    subject: String,
    preferred_name: String,
    groups: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn validate_saml_response(
    root: &XmlElem,
    expected_in_response_to: &str,
    expected_acs_url: &str,
    expected_sp_entity_id: &str,
    expected_idp_entity_id: &str,
    want_assertions_signed: bool,
    keys: &[CertPublicKey],
    group_attribute: &str,
    username_attribute: &str,
    now: i64,
) -> Result<ValidatedSaml, String> {
    check_unique_ids(root)?;

    if let Some(dest) = root.attr("Destination")
        && dest.trim() != expected_acs_url
    {
        return Err("Response Destination mismatch".into());
    }

    if let Some(resp_issuer) = root.child(NS_SAML, "Issuer")
        && resp_issuer.text_content().trim() != expected_idp_entity_id
    {
        return Err("Response Issuer mismatch".into());
    }

    let status = root
        .child(NS_SAMLP, "Status")
        .ok_or_else(|| "missing Status".to_string())?;
    let status_code = status
        .child(NS_SAMLP, "StatusCode")
        .ok_or_else(|| "missing StatusCode".to_string())?;
    if status_code.attr("Value") != Some(STATUS_SUCCESS) {
        return Err("SAML StatusCode is not Success".into());
    }

    let assertions: Vec<&XmlElem> = root.children(NS_SAML, "Assertion").collect();
    if assertions.len() != 1 {
        return Err("SAML Response must contain exactly one Assertion".into());
    }
    let assertion = assertions[0];

    let resp_has_sig = root.children(NS_DS, "Signature").next().is_some();
    let assertion_has_sig = assertion.children(NS_DS, "Signature").next().is_some();

    let resp_sig_ok = if resp_has_sig {
        verify_element_signature(root, keys)?;
        true
    } else {
        false
    };
    let assertion_sig_ok = if assertion_has_sig {
        verify_element_signature(assertion, keys)?;
        true
    } else {
        false
    };

    if want_assertions_signed {
        if !assertion_sig_ok {
            return Err("Assertion is not signed".into());
        }
    } else if !assertion_sig_ok && !resp_sig_ok {
        return Err("neither Response nor Assertion is signed".into());
    }

    let assertion_id = assertion
        .attr("ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Assertion missing ID".to_string())?
        .to_string();

    let issuer = assertion
        .child(NS_SAML, "Issuer")
        .ok_or_else(|| "Assertion missing Issuer".to_string())?;
    if issuer.text_content().trim() != expected_idp_entity_id {
        return Err("Assertion Issuer mismatch".into());
    }

    let subject_elem = assertion
        .child(NS_SAML, "Subject")
        .ok_or_else(|| "Assertion missing Subject".to_string())?;
    let name_id = subject_elem
        .child(NS_SAML, "NameID")
        .map(|n| n.text_content().trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Assertion missing NameID".to_string())?;

    let mut bearer_ok = false;
    let mut ttl_secs: i64 = 600;
    for sc in subject_elem.children(NS_SAML, "SubjectConfirmation") {
        if sc.attr("Method") != Some(CM_BEARER) {
            continue;
        }
        let Some(scd) = sc.child(NS_SAML, "SubjectConfirmationData") else {
            continue;
        };
        if scd.attr("InResponseTo") != Some(expected_in_response_to) {
            return Err("SubjectConfirmationData InResponseTo mismatch".into());
        }
        if scd.attr("Recipient") != Some(expected_acs_url) {
            return Err("SubjectConfirmationData Recipient mismatch".into());
        }
        let Some(not_on_or_after) = scd.attr("NotOnOrAfter") else {
            return Err("SubjectConfirmationData missing NotOnOrAfter".into());
        };
        let exp = parse_iso8601_utc(not_on_or_after)?;
        if now - CLOCK_SKEW_SECS >= exp {
            return Err("SubjectConfirmationData expired".into());
        }
        ttl_secs = ttl_secs.max(exp - now + CLOCK_SKEW_SECS);
        bearer_ok = true;
    }
    if !bearer_ok {
        return Err("missing valid bearer SubjectConfirmation".into());
    }

    let conditions = assertion
        .child(NS_SAML, "Conditions")
        .ok_or_else(|| "Assertion missing Conditions".to_string())?;
    if let Some(nb) = conditions.attr("NotBefore") {
        let nb_ts = parse_iso8601_utc(nb)?;
        if now + CLOCK_SKEW_SECS < nb_ts {
            return Err("Assertion not yet valid".into());
        }
    }
    if let Some(noa) = conditions.attr("NotOnOrAfter") {
        let noa_ts = parse_iso8601_utc(noa)?;
        if now - CLOCK_SKEW_SECS >= noa_ts {
            return Err("Assertion Conditions expired".into());
        }
        ttl_secs = ttl_secs.max(noa_ts - now + CLOCK_SKEW_SECS);
    }

    let mut audience_ok = false;
    for ar in conditions.children(NS_SAML, "AudienceRestriction") {
        for aud in ar.children(NS_SAML, "Audience") {
            if aud.text_content().trim() == expected_sp_entity_id {
                audience_ok = true;
            }
        }
    }
    if !audience_ok {
        return Err("AudienceRestriction does not match SP entity ID".into());
    }

    let mut groups = Vec::new();
    let mut username: Option<String> = None;
    let uname_attr = username_attribute.trim();
    for stmt in assertion.children(NS_SAML, "AttributeStatement") {
        for attr in stmt.children(NS_SAML, "Attribute") {
            let name = attr.attr("Name").unwrap_or("");
            let friendly = attr.attr("FriendlyName").unwrap_or("");
            if name == group_attribute || friendly == group_attribute {
                for val in attr.children(NS_SAML, "AttributeValue") {
                    let t = val.text_content().trim().to_string();
                    if !t.is_empty() {
                        groups.push(t);
                    }
                }
            }
            if !uname_attr.is_empty()
                && username.is_none()
                && (name == uname_attr || friendly == uname_attr)
                && let Some(val) = attr.children(NS_SAML, "AttributeValue").next()
            {
                let t = val.text_content().trim().to_string();
                if !t.is_empty() {
                    username = Some(t);
                }
            }
        }
    }

    Ok(ValidatedSaml {
        assertion_id,
        ttl_secs,
        preferred_name: username.unwrap_or_else(|| name_id.clone()),
        subject: name_id,
        groups,
    })
}

/// Ensures every `ID` attribute in the XML document is unique to prevent
/// XML Signature Wrapping (XSW) attacks.
fn check_unique_ids(root: &XmlElem) -> Result<(), String> {
    fn walk(elem: &XmlElem, seen: &mut BTreeSet<String>) -> Result<(), String> {
        if let Some(id) = elem.attr("ID")
            && !seen.insert(id.to_string())
        {
            return Err("duplicate XML ID attribute".into());
        }
        for child in &elem.children {
            if let XmlNode::Elem(e) = child {
                walk(e, seen)?;
            }
        }
        Ok(())
    }
    let mut seen = BTreeSet::new();
    walk(root, &mut seen)
}

/// Verifies an enveloped XML-DSig `<ds:Signature>` directly under `target`.
fn verify_element_signature(target: &XmlElem, keys: &[CertPublicKey]) -> Result<(), String> {
    let target_id = target
        .attr("ID")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "signed element has no ID".to_string())?;
    let sigs: Vec<&XmlElem> = target.children(NS_DS, "Signature").collect();
    if sigs.len() != 1 {
        return Err("expected exactly one Signature element".into());
    }
    let sig = sigs[0];
    let signed_info = sig
        .child(NS_DS, "SignedInfo")
        .ok_or_else(|| "Signature missing SignedInfo".to_string())?;
    let sig_value_elem = sig
        .child(NS_DS, "SignatureValue")
        .ok_or_else(|| "Signature missing SignatureValue".to_string())?;

    let c14n_method = signed_info
        .child(NS_DS, "CanonicalizationMethod")
        .ok_or_else(|| "SignedInfo missing CanonicalizationMethod".to_string())?;
    let c14n_alg = c14n_method.attr("Algorithm").unwrap_or("");
    if !matches!(c14n_alg, C14N_EXC | C14N_EXC_COMMENTS | C14N_INCL) {
        return Err(format!("unsupported CanonicalizationMethod {c14n_alg}"));
    }
    let si_prefixes = extract_prefix_list(c14n_method);

    let sig_method = signed_info
        .child(NS_DS, "SignatureMethod")
        .ok_or_else(|| "SignedInfo missing SignatureMethod".to_string())?;
    let sig_alg = sig_method.attr("Algorithm").unwrap_or("");

    let refs: Vec<&XmlElem> = signed_info.children(NS_DS, "Reference").collect();
    if refs.len() != 1 {
        return Err("SignedInfo must contain exactly one Reference".into());
    }
    let reference = refs[0];
    let expected_uri = format!("#{target_id}");
    if reference.attr("URI") != Some(expected_uri.as_str()) {
        return Err("Reference URI does not match target element ID".into());
    }

    let transforms_elem = reference
        .child(NS_DS, "Transforms")
        .ok_or_else(|| "Reference missing Transforms".to_string())?;
    let mut saw_enveloped = false;
    let mut ref_prefixes = Vec::new();
    for tr in transforms_elem.children(NS_DS, "Transform") {
        let alg = tr.attr("Algorithm").unwrap_or("");
        match alg {
            TRANSFORM_ENVELOPED => saw_enveloped = true,
            C14N_EXC | C14N_EXC_COMMENTS | C14N_INCL => {
                ref_prefixes.extend(extract_prefix_list(tr));
            }
            _ => return Err(format!("unsupported Transform algorithm {alg}")),
        }
    }
    if !saw_enveloped {
        return Err("Reference missing enveloped-signature transform".into());
    }

    let digest_alg = reference
        .child(NS_DS, "DigestMethod")
        .and_then(|d| d.attr("Algorithm"))
        .unwrap_or("");
    let digest_val_b64: String = reference
        .child(NS_DS, "DigestValue")
        .ok_or_else(|| "Reference missing DigestValue".to_string())?
        .text_content()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let expected_digest = BASE64_STD
        .decode(digest_val_b64.as_bytes())
        .map_err(|_| "invalid DigestValue base64".to_string())?;

    let canonical_target = c14n_exclusive(target, &ref_prefixes, Some(sig.node_id));
    let computed_digest = match digest_alg {
        DIGEST_SHA256 => digest(&SHA256, canonical_target.as_bytes()),
        DIGEST_SHA384 => digest(&SHA384, canonical_target.as_bytes()),
        DIGEST_SHA512 => digest(&SHA512, canonical_target.as_bytes()),
        _ => return Err(format!("unsupported DigestMethod {digest_alg}")),
    };
    if !ct_eq(computed_digest.as_ref(), &expected_digest) {
        return Err("Reference digest mismatch".into());
    }

    let canonical_signed_info = c14n_exclusive(signed_info, &si_prefixes, None);
    let sig_b64: String = sig_value_elem
        .text_content()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let sig_bytes = BASE64_STD
        .decode(sig_b64.as_bytes())
        .map_err(|_| "invalid SignatureValue base64".to_string())?;

    let verified = keys
        .iter()
        .any(|k| verify_xmldsig_with_key(k, sig_alg, canonical_signed_info.as_bytes(), &sig_bytes));
    if !verified {
        return Err("XML-DSig signature verification failed".into());
    }
    Ok(())
}

fn extract_prefix_list(parent: &XmlElem) -> Vec<String> {
    let mut out = Vec::new();
    for child in parent.children(NS_EXC_C14N, "InclusiveNamespaces") {
        if let Some(list) = child.attr("PrefixList") {
            for p in list.split_whitespace() {
                if p == "#default" {
                    out.push(String::new());
                } else {
                    out.push(p.to_string());
                }
            }
        }
    }
    out
}

fn verify_xmldsig_with_key(
    key: &CertPublicKey,
    sig_alg: &str,
    message: &[u8],
    sig_bytes: &[u8],
) -> bool {
    match (key, sig_alg) {
        (CertPublicKey::Rsa(der), SIG_RSA_SHA256) => {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, der)
                .verify(message, sig_bytes)
                .is_ok()
        }
        (CertPublicKey::Rsa(der), SIG_RSA_SHA384) => {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA384, der)
                .verify(message, sig_bytes)
                .is_ok()
        }
        (CertPublicKey::Rsa(der), SIG_RSA_SHA512) => {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA512, der)
                .verify(message, sig_bytes)
                .is_ok()
        }
        (CertPublicKey::EcP256(point), SIG_ECDSA_SHA256) => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, sig_bytes)
                .is_ok()
        }
        (CertPublicKey::EcP384(point), SIG_ECDSA_SHA384) => {
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
                .verify(message, sig_bytes)
                .is_ok()
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// X.509 DER SubjectPublicKeyInfo extraction (RSA, ECDSA P-256, ECDSA P-384)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum CertPublicKey {
    Rsa(Vec<u8>),
    EcP256(Vec<u8>),
    EcP384(Vec<u8>),
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

fn parse_provider_keys(certs: &[String]) -> Vec<CertPublicKey> {
    let mut keys = Vec::new();
    for pem in certs {
        if let Ok(der) = pem_or_b64_to_der(pem)
            && let Ok(k) = extract_x509_public_key(&der)
        {
            keys.push(k);
        }
    }
    keys
}

fn pem_or_b64_to_der(text: &str) -> Result<Vec<u8>, String> {
    let mut b64 = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("-----BEGIN ") || t.starts_with("-----END ") {
            continue;
        }
        b64.push_str(t);
    }
    BASE64_STD
        .decode(b64.as_bytes())
        .map_err(|_| "invalid certificate base64".to_string())
}

fn der_read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".into());
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, offset) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let n = usize::from(first_len & 0x7f);
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err("invalid DER length".into());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + n)
    };
    let end = offset
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err("DER value truncated".into());
    }
    Ok((tag, &input[offset..end], &input[end..]))
}

fn extract_x509_public_key(der: &[u8]) -> Result<CertPublicKey, String> {
    let (cert_tag, cert_val, _) = der_read_tlv(der)?;
    if cert_tag != 0x30 {
        return Err("certificate is not a SEQUENCE".into());
    }
    let (tbs_tag, mut tbs, _) = der_read_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return Err("TBSCertificate is not a SEQUENCE".into());
    }
    // Optional [0] EXPLICIT version.
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = der_read_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        let (_, _, rest) = der_read_tlv(tbs)?;
        tbs = rest;
    }
    let (spki_tag, spki, _) = der_read_tlv(tbs)?;
    if spki_tag != 0x30 {
        return Err("SubjectPublicKeyInfo is not a SEQUENCE".into());
    }
    let (alg_tag, alg_seq, rest) = der_read_tlv(spki)?;
    if alg_tag != 0x30 {
        return Err("AlgorithmIdentifier is not a SEQUENCE".into());
    }
    let (oid_tag, alg_oid, alg_rest) = der_read_tlv(alg_seq)?;
    if oid_tag != 0x06 {
        return Err("AlgorithmIdentifier missing OID".into());
    }
    let (bs_tag, bs_val, _) = der_read_tlv(rest)?;
    if bs_tag != 0x03 || bs_val.is_empty() || bs_val[0] != 0x00 {
        return Err("subjectPublicKey is not a valid BIT STRING".into());
    }
    let key_bytes = bs_val[1..].to_vec();

    if alg_oid == OID_RSA {
        Ok(CertPublicKey::Rsa(key_bytes))
    } else if alg_oid == OID_EC_PUBLIC_KEY {
        let (param_tag, curve_oid, _) = der_read_tlv(alg_rest)?;
        if param_tag != 0x06 {
            return Err("EC public key missing curve OID".into());
        }
        if curve_oid == OID_PRIME256V1 {
            Ok(CertPublicKey::EcP256(key_bytes))
        } else if curve_oid == OID_SECP384R1 {
            Ok(CertPublicKey::EcP384(key_bytes))
        } else {
            Err("unsupported EC curve in certificate".into())
        }
    } else {
        Err("unsupported public key algorithm in certificate".into())
    }
}

// ---------------------------------------------------------------------------
// Strict XXE-free pure-Rust XML DOM & Exclusive C14N (`xml-exc-c14n#`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct XmlAttr {
    raw_name: String,
    prefix: String,
    local: String,
    ns_uri: String,
    value: String,
}

#[derive(Clone, Debug)]
enum XmlNode {
    Elem(XmlElem),
    Text(String),
}

#[derive(Clone, Debug)]
struct XmlElem {
    node_id: usize,
    raw_name: String,
    prefix: String,
    local: String,
    ns_uri: String,
    ns_scope: BTreeMap<String, String>,
    attrs: Vec<XmlAttr>,
    children: Vec<XmlNode>,
}

impl XmlElem {
    fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.ns_uri.is_empty() && a.local == local)
            .map(|a| a.value.as_str())
    }

    fn children<'a, 'b>(
        &'a self,
        ns: &'b str,
        local: &'b str,
    ) -> impl Iterator<Item = &'a XmlElem> + use<'a, 'b> {
        self.children.iter().filter_map(move |n| match n {
            XmlNode::Elem(e) if e.ns_uri == ns && e.local == local => Some(e),
            _ => None,
        })
    }

    fn child(&self, ns: &str, local: &str) -> Option<&XmlElem> {
        self.children(ns, local).next()
    }

    fn text_content(&self) -> String {
        let mut out = String::new();
        for c in &self.children {
            match c {
                XmlNode::Text(t) => out.push_str(t),
                XmlNode::Elem(e) => out.push_str(&e.text_content()),
            }
        }
        out
    }
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn normalize_line_endings(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    out
}

struct XmlParser<'a> {
    src: &'a str,
    pos: usize,
    next_id: usize,
}

impl<'a> XmlParser<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.rest().chars().next() {
            if matches!(c, ' ' | '\t' | '\n' | '\r') {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn skip_misc(&mut self) -> Result<(), String> {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<?") {
                let end = self
                    .rest()
                    .find("?>")
                    .ok_or_else(|| "unterminated processing instruction".to_string())?;
                self.pos += end + 2;
            } else if self.rest().starts_with("<!--") {
                let end = self
                    .rest()
                    .find("-->")
                    .ok_or_else(|| "unterminated XML comment".to_string())?;
                self.pos += end + 3;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn read_name(&mut self) -> Result<&'a str, String> {
        let start = self.pos;
        for (idx, c) in self.rest().char_indices() {
            let ok = if idx == 0 {
                c.is_alphabetic() || c == '_' || c == ':'
            } else {
                c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')
            };
            if !ok {
                break;
            }
            self.pos = start + idx + c.len_utf8();
        }
        if self.pos == start {
            return Err("expected XML name".into());
        }
        Ok(&self.src[start..self.pos])
    }

    fn read_attr_value(&mut self) -> Result<String, String> {
        let quote = self
            .rest()
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')
            .ok_or_else(|| "expected quote for XML attribute value".to_string())?;
        self.pos += 1;
        let start = self.pos;
        let end = self
            .rest()
            .find(quote)
            .ok_or_else(|| "unterminated XML attribute value".to_string())?;
        let raw = &self.src[start..start + end];
        self.pos = start + end + 1;
        decode_xml_entities(raw)
    }

    fn parse_element(
        &mut self,
        parent_ns: &BTreeMap<String, String>,
        depth: usize,
    ) -> Result<XmlElem, String> {
        if depth > MAX_XML_DEPTH {
            return Err("XML nesting depth exceeded".into());
        }
        if !self.rest().starts_with('<') {
            return Err("expected '<'".into());
        }
        self.pos += 1;
        let raw_name = self.read_name()?.to_string();

        let mut raw_attrs: Vec<(String, String)> = Vec::new();
        let mut seen_attr_names: BTreeSet<String> = BTreeSet::new();
        let self_closing = loop {
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.pos += 2;
                break true;
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                break false;
            }
            let attr_name = self.read_name()?.to_string();
            if !seen_attr_names.insert(attr_name.clone()) {
                return Err("duplicate XML attribute".into());
            }
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err("expected '=' after attribute name".into());
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.read_attr_value()?;
            raw_attrs.push((attr_name, val));
        };

        let mut ns_scope = parent_ns.clone();
        let mut non_ns_attrs = Vec::new();
        for (name, val) in raw_attrs {
            if name == "xmlns" {
                ns_scope.insert(String::new(), val);
            } else if let Some(prefix) = name.strip_prefix("xmlns:") {
                if prefix.is_empty() || prefix == "xml" || prefix == "xmlns" {
                    return Err("invalid xmlns prefix".into());
                }
                ns_scope.insert(prefix.to_string(), val);
            } else {
                non_ns_attrs.push((name, val));
            }
        }

        let (prefix_str, local_str) = split_qname(&raw_name);
        let prefix = prefix_str.to_string();
        let local = local_str.to_string();
        let ns_uri = if prefix.is_empty() {
            ns_scope.get("").cloned().unwrap_or_default()
        } else {
            ns_scope
                .get(&prefix)
                .cloned()
                .ok_or_else(|| format!("unbound namespace prefix {prefix}"))?
        };

        let mut attrs = Vec::with_capacity(non_ns_attrs.len());
        for (name, value) in non_ns_attrs {
            let (ap, al) = split_qname(&name);
            let a_ns = if ap.is_empty() {
                String::new()
            } else {
                ns_scope
                    .get(ap)
                    .cloned()
                    .ok_or_else(|| format!("unbound attribute namespace prefix {ap}"))?
            };
            attrs.push(XmlAttr {
                raw_name: name.clone(),
                prefix: ap.to_string(),
                local: al.to_string(),
                ns_uri: a_ns,
                value,
            });
        }

        let node_id = self.next_id;
        self.next_id += 1;
        let mut children = Vec::new();
        if !self_closing {
            loop {
                if self.rest().is_empty() {
                    return Err(format!("unclosed XML element {raw_name}"));
                }
                if self.rest().starts_with("</") {
                    self.pos += 2;
                    let close = self.read_name()?;
                    if close != raw_name {
                        return Err(format!(
                            "mismatched closing tag </{close}> for <{raw_name}>"
                        ));
                    }
                    self.skip_ws();
                    if !self.rest().starts_with('>') {
                        return Err("expected '>' in closing tag".into());
                    }
                    self.pos += 1;
                    break;
                }
                if self.rest().starts_with("<!--") {
                    let end = self
                        .rest()
                        .find("-->")
                        .ok_or_else(|| "unterminated XML comment".to_string())?;
                    self.pos += end + 3;
                } else if self.rest().starts_with("<?") {
                    let end = self
                        .rest()
                        .find("?>")
                        .ok_or_else(|| "unterminated processing instruction".to_string())?;
                    self.pos += end + 2;
                } else if self.rest().starts_with("<![CDATA[") {
                    self.pos += 9;
                    let end = self
                        .rest()
                        .find("]]>")
                        .ok_or_else(|| "unterminated CDATA section".to_string())?;
                    let cdata = &self.src[self.pos..self.pos + end];
                    children.push(XmlNode::Text(cdata.to_string()));
                    self.pos += end + 3;
                } else if self.rest().starts_with('<') {
                    let child = self.parse_element(&ns_scope, depth + 1)?;
                    children.push(XmlNode::Elem(child));
                } else {
                    let next_lt = self.rest().find('<').unwrap_or(self.rest().len());
                    let raw = &self.src[self.pos..self.pos + next_lt];
                    self.pos += next_lt;
                    children.push(XmlNode::Text(decode_xml_entities(raw)?));
                }
            }
        }

        Ok(XmlElem {
            node_id,
            raw_name,
            prefix,
            local,
            ns_uri,
            ns_scope,
            attrs,
            children,
        })
    }
}

fn split_qname(name: &str) -> (&str, &str) {
    match name.split_once(':') {
        Some((p, l)) => (p, l),
        None => ("", name),
    }
}

fn decode_xml_entities(raw: &str) -> Result<String, String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        rest = &rest[idx + 1..];
        let Some(semi) = rest.find(';') else {
            return Err("unterminated XML entity".into());
        };
        let ent = &rest[..semi];
        rest = &rest[semi + 1..];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            s => {
                if let Some(hex) = s.strip_prefix("#x").or_else(|| s.strip_prefix("#X")) {
                    let code = u32::from_str_radix(hex, 16)
                        .map_err(|_| "invalid hex character reference".to_string())?;
                    let ch = char::from_u32(code).ok_or_else(|| {
                        "invalid Unicode scalar in character reference".to_string()
                    })?;
                    out.push(ch);
                } else if let Some(dec) = s.strip_prefix('#') {
                    let code: u32 = dec
                        .parse()
                        .map_err(|_| "invalid decimal character reference".to_string())?;
                    let ch = char::from_u32(code).ok_or_else(|| {
                        "invalid Unicode scalar in character reference".to_string()
                    })?;
                    out.push(ch);
                } else {
                    return Err(format!("unsupported XML entity &{s};"));
                }
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_xml(input: &str) -> Result<XmlElem, String> {
    if input.len() > MAX_XML_BYTES {
        return Err("XML document exceeds size limit".into());
    }
    let bytes = input.as_bytes();
    if contains_ascii_ci(bytes, b"<!doctype") || contains_ascii_ci(bytes, b"<!entity") {
        return Err("DOCTYPE and ENTITY declarations are forbidden".into());
    }
    let normalized = normalize_line_endings(input);
    let src = normalized.strip_prefix('\u{feff}').unwrap_or(&normalized);
    let mut parser = XmlParser {
        src,
        pos: 0,
        next_id: 1,
    };
    parser.skip_misc()?;
    let mut root_ns = BTreeMap::new();
    root_ns.insert("xml".into(), NS_XML.into());
    let root = parser.parse_element(&root_ns, 0)?;
    parser.skip_misc()?;
    if !parser.rest().is_empty() {
        return Err("trailing data after XML root element".into());
    }
    Ok(root)
}

/// Exclusive XML Canonicalization 1.0 (`http://www.w3.org/2001/10/xml-exc-c14n#`).
fn c14n_exclusive(
    elem: &XmlElem,
    inclusive_prefixes: &[String],
    skip_node_id: Option<usize>,
) -> String {
    fn write_elem(
        elem: &XmlElem,
        inclusive_prefixes: &[String],
        skip_node_id: Option<usize>,
        rendered_ns: &BTreeMap<String, String>,
        out: &mut String,
    ) {
        out.push('<');
        out.push_str(&elem.raw_name);

        let mut utilized: BTreeSet<&str> = BTreeSet::new();
        utilized.insert(elem.prefix.as_str());
        for a in &elem.attrs {
            if !a.prefix.is_empty() {
                utilized.insert(a.prefix.as_str());
            }
        }
        for p in inclusive_prefixes {
            if elem.ns_scope.contains_key(p.as_str()) {
                utilized.insert(p.as_str());
            }
        }

        let mut next_rendered = rendered_ns.clone();
        let mut ns_decls: Vec<(&str, &str)> = Vec::new();
        for prefix in utilized {
            if prefix == "xml" {
                continue;
            }
            let cur_uri = elem.ns_scope.get(prefix).map(String::as_str).unwrap_or("");
            let prev_uri = rendered_ns.get(prefix).map(String::as_str).unwrap_or("");
            if cur_uri != prev_uri && (prefix.is_empty() || !cur_uri.is_empty()) {
                ns_decls.push((prefix, cur_uri));
                next_rendered.insert(prefix.to_string(), cur_uri.to_string());
            }
        }
        ns_decls.sort_by(|a, b| a.0.cmp(b.0));
        for (prefix, uri) in ns_decls {
            if prefix.is_empty() {
                out.push_str(" xmlns=\"");
                out.push_str(&escape_attr(uri));
                out.push('"');
            } else {
                out.push_str(" xmlns:");
                out.push_str(prefix);
                out.push_str("=\"");
                out.push_str(&escape_attr(uri));
                out.push('"');
            }
        }

        let mut attrs: Vec<&XmlAttr> = elem.attrs.iter().collect();
        attrs.sort_by(|a, b| {
            a.ns_uri
                .as_str()
                .cmp(b.ns_uri.as_str())
                .then_with(|| a.local.as_str().cmp(b.local.as_str()))
        });
        for a in attrs {
            out.push(' ');
            out.push_str(&a.raw_name);
            out.push_str("=\"");
            out.push_str(&escape_attr(&a.value));
            out.push('"');
        }
        out.push('>');

        for child in &elem.children {
            match child {
                XmlNode::Text(t) => out.push_str(&escape_text(t)),
                XmlNode::Elem(c) => {
                    if skip_node_id == Some(c.node_id) {
                        continue;
                    }
                    write_elem(c, inclusive_prefixes, skip_node_id, &next_rendered, out);
                }
            }
        }

        out.push_str("</");
        out.push_str(&elem.raw_name);
        out.push('>');
    }

    let mut out = String::new();
    let rendered = BTreeMap::new();
    write_elem(elem, inclusive_prefixes, skip_node_id, &rendered, &mut out);
    out
}

fn escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
    out
}

fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// RFC 1951 raw DEFLATE stored blocks (HTTP-Redirect AuthnRequest encoding)
// ---------------------------------------------------------------------------

fn deflate_raw_stored(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return vec![0x01, 0x00, 0x00, 0xff, 0xff];
    }
    let chunks: Vec<&[u8]> = data.chunks(65_535).collect();
    let mut out = Vec::with_capacity(data.len() + chunks.len() * 5);
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = idx + 1 == chunks.len();
        out.push(if is_final { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        let nlen = !len;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

// ---------------------------------------------------------------------------
// ISO 8601 / RFC 3339 UTC timestamp formatting and parsing
// ---------------------------------------------------------------------------

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil date to days since 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Howard Hinnant's days since 1970-01-01 to `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y, m as u32, d as u32)
}

pub(crate) fn format_utc_iso8601(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let (y, m, d) = civil_from_days(days);
    let h = rem / 3600;
    let min = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

fn parse_iso8601_utc(input: &str) -> Result<i64, String> {
    let s = input.trim();
    if s.len() < 20 {
        return Err("ISO 8601 timestamp too short".into());
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err("invalid ISO 8601 timestamp format".into());
    }
    let year: i64 = s[0..4].parse().map_err(|_| "invalid year".to_string())?;
    let month: u32 = s[5..7].parse().map_err(|_| "invalid month".to_string())?;
    let day: u32 = s[8..10].parse().map_err(|_| "invalid day".to_string())?;
    let hour: u32 = s[11..13].parse().map_err(|_| "invalid hour".to_string())?;
    let minute: u32 = s[14..16]
        .parse()
        .map_err(|_| "invalid minute".to_string())?;
    let second: u32 = s[17..19]
        .parse()
        .map_err(|_| "invalid second".to_string())?;

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err("ISO 8601 timestamp component out of range".into());
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return Err("invalid fractional seconds".into());
        }
        rest = &after_dot[digits..];
    }

    let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if let Some((sign, off)) = rest
        .strip_prefix('+')
        .map(|o| (1i64, o))
        .or_else(|| rest.strip_prefix('-').map(|o| (-1i64, o)))
        && off.len() == 5
    {
        if off.as_bytes()[2] != b':' {
            return Err("invalid timezone offset".into());
        }
        let oh: i64 = off[0..2]
            .parse()
            .map_err(|_| "invalid timezone hour".to_string())?;
        let om: i64 = off[3..5]
            .parse()
            .map_err(|_| "invalid timezone minute".to_string())?;
        if oh > 23 || om > 59 {
            return Err("timezone offset out of range".into());
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return Err("missing or invalid timezone suffix".into());
    };

    let days = days_from_civil(year, month, day);
    let secs =
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59))
            - tz_offset_secs;
    Ok(secs)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

    use super::*;

    fn test_idp_cert_and_key() -> (String, EcdsaKeyPair) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["idp.example.net".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            BASE64_STD.encode(cert.der().as_ref())
        );
        let pkcs8 = key.serialize_der();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8).unwrap();
        (pem, kp)
    }

    fn sign_xml_element(xml_without_sig: &str, target_id: &str, kp: &EcdsaKeyPair) -> String {
        let elem = parse_xml(xml_without_sig).unwrap();
        let canonical_target = c14n_exclusive(&elem, &[], None);
        let dig = digest(&SHA256, canonical_target.as_bytes());
        let dig_b64 = BASE64_STD.encode(dig.as_ref());

        let signed_info_xml = format!(
            "<ds:SignedInfo xmlns:ds=\"{NS_DS}\">\
             <ds:CanonicalizationMethod Algorithm=\"{C14N_EXC}\"/>\
             <ds:SignatureMethod Algorithm=\"{SIG_ECDSA_SHA256}\"/>\
             <ds:Reference URI=\"#{target_id}\">\
             <ds:Transforms>\
             <ds:Transform Algorithm=\"{TRANSFORM_ENVELOPED}\"/>\
             <ds:Transform Algorithm=\"{C14N_EXC}\"/>\
             </ds:Transforms>\
             <ds:DigestMethod Algorithm=\"{DIGEST_SHA256}\"/>\
             <ds:DigestValue>{dig_b64}</ds:DigestValue>\
             </ds:Reference>\
             </ds:SignedInfo>"
        );
        let si_elem = parse_xml(&signed_info_xml).unwrap();
        let canonical_si = c14n_exclusive(&si_elem, &[], None);
        let rng = SystemRandom::new();
        let sig = kp.sign(&rng, canonical_si.as_bytes()).unwrap();
        let sig_b64 = BASE64_STD.encode(sig.as_ref());

        let sig_block = format!(
            "<ds:Signature xmlns:ds=\"{NS_DS}\">{signed_info_xml}\
             <ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"
        );
        // Insert right after the opening tag of the target element.
        let insert_at = xml_without_sig.find('>').unwrap() + 1;
        format!(
            "{}{sig_block}{}",
            &xml_without_sig[..insert_at],
            &xml_without_sig[insert_at..]
        )
    }

    fn build_assertion_xml(
        assertion_id: &str,
        in_response_to: &str,
        not_on_or_after: &str,
    ) -> String {
        format!(
            "<saml:Assertion xmlns:saml=\"{NS_SAML}\" ID=\"{assertion_id}\" Version=\"2.0\" IssueInstant=\"2026-12-04T20:00:00Z\">\
             <saml:Issuer>https://idp.example.net</saml:Issuer>\
             <saml:Subject>\
             <saml:NameID>alice@example.net</saml:NameID>\
             <saml:SubjectConfirmation Method=\"{CM_BEARER}\">\
             <saml:SubjectConfirmationData InResponseTo=\"{in_response_to}\" Recipient=\"https://rsim.example.net/v1/auth/sso/corp/acs\" NotOnOrAfter=\"{not_on_or_after}\"/>\
             </saml:SubjectConfirmation>\
             </saml:Subject>\
             <saml:Conditions NotBefore=\"2026-12-04T19:55:00Z\" NotOnOrAfter=\"{not_on_or_after}\">\
             <saml:AudienceRestriction><saml:Audience>https://rsim.example.net</saml:Audience></saml:AudienceRestriction>\
             </saml:Conditions>\
             <saml:AttributeStatement>\
             <saml:Attribute Name=\"groups\">\
             <saml:AttributeValue>netops</saml:AttributeValue>\
             <saml:AttributeValue>mcp-users</saml:AttributeValue>\
             </saml:Attribute>\
             <saml:Attribute Name=\"username\">\
             <saml:AttributeValue>alice</saml:AttributeValue>\
             </saml:Attribute>\
             </saml:AttributeStatement>\
             </saml:Assertion>"
        )
    }

    #[test]
    fn iso8601_round_trip_and_offsets() {
        let ts = parse_iso8601_utc("2026-12-04T20:30:45Z").unwrap();
        assert_eq!(format_utc_iso8601(ts), "2026-12-04T20:30:45Z");
        assert_eq!(
            parse_iso8601_utc("2026-12-04T22:30:45.123+02:00").unwrap(),
            ts
        );
        assert_eq!(parse_iso8601_utc("1970-01-01T00:00:00Z").unwrap(), 0);
        assert!(parse_iso8601_utc("2026-02-29T00:00:00Z").is_err());
        assert!(parse_iso8601_utc("2024-02-29T00:00:00Z").is_ok());
    }

    #[test]
    fn xml_parser_rejects_xxe_doctype_and_entity() {
        assert!(parse_xml("<!DOCTYPE foo [<!ENTITY xxe \"bar\">]><a/>").is_err());
        assert!(parse_xml("<!doctype html><a/>").is_err());
    }

    #[test]
    fn independently_signed_assertion_binds_recipient_audience_and_time() {
        // Canonicalized with libxml2 (xmllint --exc-c14n), signed offline
        // with Python cryptography. No private key or runtime issuer needed.
        let keys=[CertPublicKey::EcP256(BASE64_STD.decode("BODVGGRw3QSVV1ddNScKVZfgsxodO6oIp2nDfaiG53QYAl1wBgzAzD+plUlqEqJe2q71A89kzxKYCAtYolTmJmU=").unwrap())];
        let response = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    ID="_response" Version="2.0" IssueInstant="2026-12-04T20:00:00Z" InResponseTo="_login">
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    Version="2.0" ID="_example" IssueInstant="2026-12-04T20:00:00Z">
  <saml:Issuer>https://idp.example.net</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>
      <ds:Reference URI="#_example">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>RQW+DFoWzItKt3vOs1NvqN/vPrPzAbr7RW8FKCrSjHk=</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>kw7N9aWPaL2dTnKAV60lK5WhjzotV4PPU1Sma9N8JFvKncefvdVDxuhRL5gHcjzseFSMZ7nQY/7w9UgQ2KRIlQ==</ds:SignatureValue>
  </ds:Signature>
  <saml:Subject>
    <saml:NameID>reader@example.net</saml:NameID>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData Recipient="https://rsim.example.net/acs"
          NotOnOrAfter="2026-12-04T20:15:00Z" InResponseTo="_login"/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  <saml:Conditions NotBefore="2026-12-04T20:00:00Z" NotOnOrAfter="2026-12-04T20:10:00Z">
    <saml:AudienceRestriction><saml:Audience>urn:rsim:test</saml:Audience></saml:AudienceRestriction>
  </saml:Conditions>
  <saml:AttributeStatement>
    <saml:Attribute Name="groups"><saml:AttributeValue>readers</saml:AttributeValue></saml:Attribute>
    <saml:Attribute Name="username"><saml:AttributeValue>reader</saml:AttributeValue></saml:Attribute>
  </saml:AttributeStatement>
</saml:Assertion>
</samlp:Response>"##;
        let root = parse_xml(response).unwrap();
        let validate = |recipient, audience, time| {
            validate_saml_response(
                &root,
                "_login",
                recipient,
                audience,
                "https://idp.example.net",
                true,
                &keys,
                "groups",
                "username",
                parse_iso8601_utc(time).unwrap(),
            )
        };
        let acs = "https://rsim.example.net/acs";
        let audience = "urn:rsim:test";
        let now = "2026-12-04T20:01:00Z";
        let id = validate(acs, audience, now).unwrap();
        assert_eq!(id.assertion_id, "_example");
        assert_eq!(id.subject, "reader@example.net");
        assert_eq!(id.preferred_name, "reader");
        assert_eq!(id.groups, ["readers"]);
        for (recipient, sp, time, cause) in [
            (
                "https://rsim.example.net/other",
                audience,
                now,
                "SubjectConfirmationData Recipient mismatch",
            ),
            (
                acs,
                "urn:rsim:other",
                now,
                "AudienceRestriction does not match SP entity ID",
            ),
            (
                acs,
                audience,
                "2026-12-04T19:58:59Z",
                "Assertion not yet valid",
            ),
            (
                acs,
                audience,
                "2026-12-04T20:11:00Z",
                "Assertion Conditions expired",
            ),
            (
                acs,
                audience,
                "2026-12-04T20:16:00Z",
                "SubjectConfirmationData expired",
            ),
        ] {
            assert_eq!(
                validate(recipient, sp, time).unwrap_err(),
                cause,
                "{time} {recipient} {sp}"
            );
        }
    }

    #[test]
    fn validates_signed_assertion_and_rejects_tampering_and_xsw() {
        let (pem, kp) = test_idp_cert_and_key();
        let keys = parse_provider_keys(&[pem]);
        assert_eq!(keys.len(), 1);

        let now = parse_iso8601_utc("2026-12-04T20:01:00Z").unwrap();
        let unsigned_assertion = build_assertion_xml("_assert1", "_req123", "2026-12-04T20:10:00Z");
        let signed_assertion = sign_xml_element(&unsigned_assertion, "_assert1", &kp);
        let response_xml = format!(
            "<samlp:Response xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
             ID=\"_resp1\" Version=\"2.0\" IssueInstant=\"2026-12-04T20:00:00Z\" \
             InResponseTo=\"_req123\" Destination=\"https://rsim.example.net/v1/auth/sso/corp/acs\">\
             <saml:Issuer>https://idp.example.net</saml:Issuer>\
             <samlp:Status><samlp:StatusCode Value=\"{STATUS_SUCCESS}\"/></samlp:Status>\
             {signed_assertion}\
             </samlp:Response>"
        );

        let root = parse_xml(&response_xml).unwrap();
        let out = validate_saml_response(
            &root,
            "_req123",
            "https://rsim.example.net/v1/auth/sso/corp/acs",
            "https://rsim.example.net",
            "https://idp.example.net",
            true,
            &keys,
            "groups",
            "username",
            now,
        )
        .unwrap();
        assert_eq!(out.assertion_id, "_assert1");
        assert_eq!(out.subject, "alice@example.net");
        assert_eq!(out.preferred_name, "alice");
        assert_eq!(out.groups, ["netops", "mcp-users"]);

        // Tampered group fails digest/signature verification.
        let tampered = response_xml.replace("netops", "admins");
        let tampered_root = parse_xml(&tampered).unwrap();
        assert!(
            validate_saml_response(
                &tampered_root,
                "_req123",
                "https://rsim.example.net/v1/auth/sso/corp/acs",
                "https://rsim.example.net",
                "https://idp.example.net",
                true,
                &keys,
                "groups",
                "username",
                now,
            )
            .is_err()
        );

        // Expired assertion fails.
        let late = parse_iso8601_utc("2026-12-04T20:15:00Z").unwrap();
        assert!(
            validate_saml_response(
                &root,
                "_req123",
                "https://rsim.example.net/v1/auth/sso/corp/acs",
                "https://rsim.example.net",
                "https://idp.example.net",
                true,
                &keys,
                "groups",
                "username",
                late,
            )
            .is_err()
        );

        // XSW attack: duplicate ID in extensions rejected.
        let xsw = response_xml.replace(
            "<samlp:Status>",
            "<samlp:Extensions><saml:Assertion ID=\"_assert1\"/></samlp:Extensions><samlp:Status>",
        );
        let xsw_root = parse_xml(&xsw).unwrap();
        assert!(
            validate_saml_response(
                &xsw_root,
                "_req123",
                "https://rsim.example.net/v1/auth/sso/corp/acs",
                "https://rsim.example.net",
                "https://idp.example.net",
                true,
                &keys,
                "groups",
                "username",
                now,
            )
            .is_err()
        );
    }

    #[test]
    fn validates_response_signed_when_want_assertions_signed_is_false() {
        let (pem, kp) = test_idp_cert_and_key();
        let keys = parse_provider_keys(&[pem]);
        let now = parse_iso8601_utc("2026-12-04T20:01:00Z").unwrap();
        let unsigned_assertion = build_assertion_xml("_assert2", "_req456", "2026-12-04T20:10:00Z");
        let unsigned_resp = format!(
            "<samlp:Response xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
             ID=\"_resp2\" Version=\"2.0\" IssueInstant=\"2026-12-04T20:00:00Z\" \
             InResponseTo=\"_req456\" Destination=\"https://rsim.example.net/v1/auth/sso/corp/acs\">\
             <saml:Issuer>https://idp.example.net</saml:Issuer>\
             <samlp:Status><samlp:StatusCode Value=\"{STATUS_SUCCESS}\"/></samlp:Status>\
             {unsigned_assertion}\
             </samlp:Response>"
        );
        let signed_resp = sign_xml_element(&unsigned_resp, "_resp2", &kp);
        let root = parse_xml(&signed_resp).unwrap();

        // Rejected when want_assertions_signed = true.
        assert!(
            validate_saml_response(
                &root,
                "_req456",
                "https://rsim.example.net/v1/auth/sso/corp/acs",
                "https://rsim.example.net",
                "https://idp.example.net",
                true,
                &keys,
                "groups",
                "username",
                now,
            )
            .is_err()
        );

        // Accepted when want_assertions_signed = false.
        let out = validate_saml_response(
            &root,
            "_req456",
            "https://rsim.example.net/v1/auth/sso/corp/acs",
            "https://rsim.example.net",
            "https://idp.example.net",
            false,
            &keys,
            "groups",
            "username",
            now,
        )
        .unwrap();
        assert_eq!(out.subject, "alice@example.net");
    }
}
