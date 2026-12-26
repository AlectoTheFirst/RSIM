//! Single-use owner approval at an offline console. The independently supplied
//! expected action and authority pin are never read from the browser packet.
#[cfg(target_os = "linux")]
mod approval {
    use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
    use rsim_inventory::pilot::credential;
    use serde::Deserialize;
    use serde_json::Value;
    use std::{
        path::Path,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Policy {
        authority: [u8; 32],
        installation: String,
        origin: String,
        subject: String,
        intent: Value,
        new_key: Option<String>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Packet {
        review: String,
        new_key: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Review {
        installation: String,
        origin: String,
        subject: String,
        owner: String,
        intent: Value,
        started: u64,
        challenge: String,
    }
    fn check(policy: Policy, packet: Packet, now: u64) -> Option<(Review, [u8; 32])> {
        let signed = URL.decode(packet.review).ok()?;
        let (body, sig) = signed.split_at(signed.len().checked_sub(64)?);
        if body.len() > 12288 {
            return None;
        }
        UnparsedPublicKey::new(&ED25519, policy.authority)
            .verify(&[b"rsim.access.review.v1\0".as_slice(), body].concat(), sig)
            .ok()?;
        let review: Review = serde_json::from_slice(body).ok()?;
        if review.installation != policy.installation
            || review.origin != policy.origin
            || review.subject != policy.subject
            || review.intent != policy.intent
            || now.checked_sub(review.started)? >= 298
            || review.intent["operation"]
                .as_str()
                .is_none_or(|v| matches!(v, "login" | "issue" | "revoke" | "unmask"))
        {
            return None;
        }
        let key: [u8; 32] = URL.decode(&packet.new_key).ok()?.try_into().ok()?;
        if review.intent["operation"] == "register" {
            if key == [0; 32] || policy.new_key.as_ref() != Some(&packet.new_key) {
                return None;
            }
        } else if key != [0; 32] || policy.new_key.is_some() {
            return None;
        }
        Some((review, key))
    }

    pub fn approve() -> Option<String> {
        if std::env::args_os().len() != 1 {
            return None;
        }
        let read = |path: &str| credential(Path::new(path)).ok();
        let policy = serde_json::from_slice(&read("/run/rsim/owner/expected.json")?).ok()?;
        let packet = serde_json::from_slice(&read("/run/rsim/transfer/review.json")?).ok()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let (review, key) = check(policy, packet, now)?;
        let challenge: [u8; 32] = URL.decode(review.challenge).ok()?.try_into().ok()?;
        let pair =
            Ed25519KeyPair::from_seed_unchecked(&read("/run/rsim/owner/approval.seed")?).ok()?;
        if pair
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            != review.owner
        {
            return None;
        }
        let message = [b"rsim.offline.approve.v1\0".as_slice(), &challenge, &key].concat();
        Some(URL.encode(pair.sign(&message)))
    }
}
fn main() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("approval unavailable")));
    #[cfg(target_os = "linux")]
    if let Some(signature) = approval::approve() {
        println!("{signature}");
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("approval unavailable");
    std::process::ExitCode::FAILURE
}
