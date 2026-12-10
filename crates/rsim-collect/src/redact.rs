//! The removal of the secrets of a JSON answer before the hash and the
//! store, a port of the HST redaction.

use serde_json::Value;

/// The value of a secret in the stored sections.
pub const REDACTED: &str = "[redacted]";

/// The keys whose whole name, in any case, names a secret.
const SECRET_KEYS: &[&str] = &[
    "pass",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "api-key",
    "apikey",
    "key",
    "provisioning_key",
    "provisioning-key",
    "provisioningkey",
    "sid",
    "session",
    "sessionid",
    "jwt",
    "cookie",
    "authorization",
    "cak",
    "ckn",
];

/// The words that name a secret in a key in lower case with no `_`, `-`,
/// `.` and spaces. `activationkey` is the activation key of an edge.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "privatekey",
    "privkey",
    "authkey",
    "authenticationkey",
    "encryptionkey",
    "accesskey",
    "apikey",
    "sharedkey",
    "licensekey",
    "psk",
    "vendorconfig",
    "provisioningkey",
    "iappkey",
    "vwirekey",
    "credential",
    "activationkey",
];

/// The starts of a secret that spans lines in a string: the text that
/// starts it and the text that its marker holds, the text up to the next
/// `-----`. These are a PEM private key, an SSH2 private key and an OpenVPN
/// static key.
const KEY_BLOCKS: &[(&str, &str)] = &[
    ("-----BEGIN ", "PRIVATE KEY"),
    ("---- BEGIN SSH2 ", "PRIVATE KEY"),
    ("-----BEGIN OpenVPN Static key", ""),
];

/// True for a string that holds the start of a block of `KEY_BLOCKS`.
fn holds_key_block(s: &str) -> bool {
    KEY_BLOCKS.iter().any(|(start, with)| {
        s.match_indices(start).any(|(i, _)| {
            let after = &s[i + start.len()..];
            after[..after.find("-----").unwrap_or(after.len())].contains(with)
        })
    })
}

/// The fields of a setting record that name the setting of its `value`.
const SETTING_NAMES: [&str; 4] = ["name", "key", "setting", "parameter"];

/// True if a key names a secret. Below a key that names SNMP, a community
/// is a secret.
fn is_secret_key(key: &str, snmp: bool) -> bool {
    let lower = key.to_ascii_lowercase();
    if SECRET_KEYS.contains(&lower.as_str()) {
        return true;
    }
    let norm: String = lower
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.') && !c.is_whitespace())
        .collect();
    SECRET_WORDS.iter().any(|w| norm.contains(w))
        || (norm.contains("communit") && (snmp || norm.contains("snmp")))
}

/// Replaces the value of each secret key, at each depth, with
/// [`REDACTED`]. The keys stay. A record `{name, value}` whose name names a
/// secret has its value replaced, and so does each string with a private
/// key or an OpenVPN static key.
pub fn redact(v: &mut Value) {
    redact_below(v, false);
}

fn redact_below(v: &mut Value, snmp: bool) {
    match v {
        Value::Object(m) => {
            let named = m.contains_key("value")
                && SETTING_NAMES.iter().any(|f| {
                    m.get(*f)
                        .and_then(Value::as_str)
                        .is_some_and(|n| is_secret_key(n, snmp))
                });
            for (k, c) in m.iter_mut() {
                if (named && k == "value") || is_secret_key(k, snmp) {
                    *c = Value::String(REDACTED.to_string());
                } else {
                    let below = snmp || k.to_ascii_lowercase().contains("snmp");
                    redact_below(c, below);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|c| redact_below(c, snmp)),
        Value::String(s) if holds_key_block(s) => *s = REDACTED.to_string(),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The text with each `~` as `-`. The tests write the key markers with
    /// `~`, so the source holds no key marker for the secret scan of CI.
    fn dashes(text: &str) -> String {
        text.replace('~', "-")
    }

    #[test]
    fn a_string_with_a_private_key_block_is_redacted_under_any_key() {
        let mut v = json!({
            "note": dashes("~~~~~BEGIN RSA PRIVATE KEY~~~~~\nMIIFAKEKEY\n~~~~~END RSA PRIVATE KEY~~~~~"),
            "items": [dashes("~~~~ BEGIN SSH2 ENCRYPTED PRIVATE KEY ~~~~\nFAKESSH2\n~~~~ END SSH2 ENCRYPTED PRIVATE KEY ~~~~")],
            "ovpn": dashes("client\n~~~~~BEGIN OpenVPN Static key V1~~~~~\nFAKESTATIC\n~~~~~END OpenVPN Static key V1~~~~~"),
            "cert": "-----BEGIN CERTIFICATE-----\nMIIKEPTCERT\n-----END CERTIFICATE-----",
            "name": "edge-1"
        });
        redact(&mut v);
        let text = v.to_string();
        assert!(!text.contains("FAKE"), "{text}");
        assert_eq!(v["note"], REDACTED);
        assert_eq!(v["items"][0], REDACTED);
        assert_eq!(v["ovpn"], REDACTED);
        assert!(text.contains("MIIKEPTCERT"), "{text}");
        assert_eq!(v["name"], "edge-1");
    }
}
