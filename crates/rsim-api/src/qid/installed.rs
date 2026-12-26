//! Installed query links contain 24 random bytes. The encrypted material
//! contains neither a snapshot selector nor the representation of the answer.
use rsim_contract::registry::policy::{Call, Resource, requirements};
use rsim_inventory::{
    installation::{QueryPermit, ReferenceKey},
    security::Fault,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Fault>;

/// Normalize once for both the lookup and the execution. A form changes the
/// presentation only. The query mode, layers and full typed fields survive.
fn canonical(call: &Call) -> Result<Map<String, Value>> {
    let mut args = call.arguments.clone();
    if args.remove("topology").is_some_and(|s| s != "store") || args.contains_key("reference") {
        return Err(Fault::Forbidden);
    }
    let mode = match call.operation.as_str() {
        "runSetQuery" => "set",
        "runPathQuery" => "path",
        "createQuery" => {
            if rsim_cli::args::mode(&args).map_err(|_| Fault::Forbidden)? {
                "set"
            } else {
                "path"
            }
        }
        _ => return Err(Fault::Forbidden),
    };
    if args.remove("mode").is_some_and(|v| v != mode) {
        return Err(Fault::Forbidden);
    }
    args.remove("form");
    args.retain(|_, v| !v.is_null());
    args.insert("mode".into(), mode.into());
    Ok(args)
}

pub(crate) struct Link {
    pub reference: Option<String>,
    plain: Option<Zeroizing<Vec<u8>>>,
}

impl Link {
    /// Recover arguments only after the current principal has permission
    /// for the requested operation. Check saved layers again before access.
    pub async fn prepare(
        call: &mut Call,
        permit: &QueryPermit,
        key: &ReferenceKey,
    ) -> Result<Self> {
        let grant = permit.target().requirements().ok_or(Fault::Forbidden)?;
        let mut link = Self {
            reference: None,
            plain: None,
        };
        match grant.policy.resource {
            Resource::Query => {
                let mut normalized = canonical(call)?;
                let encoded =
                    Zeroizing::new(serde_json::to_vec(&normalized).map_err(|_| Fault::Integrity)?);
                if encoded.len() > 1_048_576 {
                    return Err(Fault::Oversize);
                }
                let mode = normalized.remove("mode").ok_or(Fault::Integrity)?;
                call.operation = if mode == "set" {
                    "runSetQuery"
                } else {
                    "runPathQuery"
                }
                .into();
                if let Some(form) = call.arguments.remove("form") {
                    normalized.insert("form".into(), form);
                }
                call.arguments = normalized;
                link.plain = Some(encoded);
            }
            Resource::Reference => {
                // Inline step arguments are part of the command and tool
                // contracts. Inline or hashed URL identifiers are not.
                if call.operation == "getStep"
                    && !call.arguments.contains_key("reference")
                    && call.arguments.contains_key("destination.ip")
                {
                    return Ok(link);
                }
                let reference = call
                    .arguments
                    .remove("reference")
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default();
                let encoded = permit.recall(key, &reference).await?;
                let mut saved: Map<String, Value> =
                    serde_json::from_slice(&encoded).map_err(|_| Fault::Integrity)?;
                let set = rsim_cli::args::mode(&saved).map_err(|_| Fault::Integrity)?;
                let operation = if set { "runSetQuery" } else { "runPathQuery" };
                let required =
                    requirements(operation, &saved, grant.mcp).ok_or(Fault::Integrity)?;
                if !permit.identity().permits(&required) {
                    return Err(Fault::Forbidden);
                }
                let allowed: &[&str] = match call.operation.as_str() {
                    "getStep" => &["branch", "step", "reply_of", "source_lines"],
                    "getQuery" => &["form"],
                    "runQueryClaim" => &["claim", "min"],
                    "getPathDrawing" | "diffQuery" => &[],
                    _ => return Err(Fault::Forbidden),
                };
                if call
                    .arguments
                    .keys()
                    .any(|k| !allowed.contains(&k.as_str()))
                {
                    return Err(Fault::Forbidden);
                }
                if call.operation != "getStep"
                    && call.operation != "diffQuery"
                    && call.operation != "getPathDrawing"
                {
                    saved.remove("mode");
                }
                if call.operation == "runQueryClaim" {
                    if set {
                        return Err(Fault::Forbidden);
                    }
                    for name in ["down", "scenario", "revision"] {
                        if let Some(v) = saved.remove(name) {
                            call.arguments.insert(name.into(), v);
                        }
                    }
                    call.arguments.insert("query".into(), Value::Object(saved));
                    call.operation = "runClaim".into();
                } else {
                    if call.operation == "getQuery" {
                        call.operation = operation.into();
                    }
                    saved.append(&mut call.arguments);
                    call.arguments = saved;
                }
                link.reference = Some(reference);
            }
            _ => (),
        }
        Ok(link)
    }

    /// Failed engine calls never allocate an entry. Reuse an existing
    /// reference without moving its creation time or insertion order.
    pub async fn finish(&mut self, permit: &QueryPermit, key: &ReferenceKey) -> Result<()> {
        if let Some(plain) = self.plain.take() {
            self.reference = Some(permit.remember(key, &plain).await?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn normalization_reuses_arguments_across_twin_and_form() {
        let mut a: Call = serde_json::from_value(
            json!({"operation":"createQuery","snapshot":"x","arguments":{
            "topology":"store","destination.ip":"192.0.2.3","mode":"path","form":"full"}}),
        )
        .unwrap();
        let first = canonical(&a).unwrap();
        a.snapshot = Some("y".to_string());
        a.operation = "runPathQuery".to_string();
        a.arguments.remove("form");
        a.arguments.remove("mode");
        assert_eq!(first, canonical(&a).unwrap());
        a.arguments.insert("down".into(), json!(["router:7"]));
        assert_ne!(first, canonical(&a).unwrap());
        a.arguments.insert("topology".into(), json!("folder"));
        assert!(canonical(&a).is_err());
    }
}
