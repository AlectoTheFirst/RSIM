//! Installed inventory operations. Credential plaintext enters a public-key
//! envelope here. Neither the reader nor the API owns a credential opener.
use super::{InventoryOut, vendors};
use rsim_contract::registry::policy::{Call, Change};
use rsim_inventory::{
    self as inv, Action, AuditRecord, Credential, CredentialSource, IgnoredDevice,
    installation::{Catalogue, QueryPermit, WorkspaceKey},
    scoped::{Recipients, Use},
    security::Fault,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Fault>;

fn value(v: impl serde::Serialize) -> Result<Value> {
    serde_json::to_value(v).map_err(|_| Fault::Integrity)
}
fn decode<T: DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|_| Fault::Forbidden)
}
fn address(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "/@?#\\".contains(c))
}
fn check_settings(s: &inv::Settings, inv: &inv::Inventory) -> bool {
    s.tls_trust != Some(inv::TlsTrust::None)
        && s.credential
            .as_deref()
            .is_none_or(|n| inv.credential(n).is_some())
        && s.route.as_deref().is_none_or(|n| inv.route(n).is_some())
        && s.tls_ca_file
            .as_ref()
            .is_none_or(|s| s.strip_prefix("/run/rsim/ca/").is_some_and(inv::valid_name))
}
fn validate(state: &Catalogue) -> Result<()> {
    let c = &state.inventory;
    if c.collection.check().is_err()
        || c.resolve().is_err()
        || c.credentials.iter().any(|v| {
            v.check().is_err()
                || v.source != CredentialSource::Managed
                || state
                    .envelopes
                    .get(&v.name)
                    .is_none_or(|e| Some(e.revision) != v.secret_revision || e.usage != Use::Device)
        })
        || c.groups.iter().any(|g| {
            !inv::COLLECTOR_VENDORS.iter().any(|(v, _)| *v == g.vendor)
                || !check_settings(&g.settings, c)
        })
        || c.devices.iter().any(|d| {
            !address(&d.address)
                || !check_settings(&d.settings, c)
                || d.site
                    .as_ref()
                    .is_some_and(|s| !state.sites.iter().any(|site| site.name == *s))
        })
        || c.jump_hosts
            .iter()
            .any(|j| !address(&j.address) || c.credential(&j.credential).is_none())
        || c.routes.iter().any(|r| {
            r.jumps.len() > 8
                || r.jumps.iter().any(|n| c.jump_host(n).is_none())
                || r.proxy_credential
                    .as_deref()
                    .is_some_and(|n| c.credential(n).is_none())
                || r.proxy
                    .as_deref()
                    .is_some_and(|url| !url.strip_prefix("https://").is_some_and(address))
        })
        || c.bindings
            .edge_devices
            .iter()
            .any(|b| !c.devices.iter().any(|d| d.name == b.device))
        || c.bindings
            .fabric_ports
            .iter()
            .any(|b| !c.devices.iter().any(|d| d.name == b.device))
    {
        return Err(Fault::Forbidden);
    }
    Ok(())
}

pub(crate) async fn execute(
    permit: &QueryPermit,
    key: &WorkspaceKey,
    recipients: &Recipients,
    mut call: Call,
) -> Result<Value> {
    let op = call.operation.as_str();
    if op == "getSecretKey" {
        return Ok(json!({"present":recipients.for_use(Use::Device).is_ok()}));
    }
    if op == "listVendors" {
        return value(vendors());
    }
    let mut frame = permit.inventory(key).await?;
    if matches!(
        op,
        "collectDevice" | "collectGroup" | "replacePin" | "importSites"
    ) {
        let request_id = crate::github::installed::request_id(&call)?;
        let inventory = &frame.contents.inventory;
        let version = inventory.version;
        let name = call
            .arguments
            .get("name")
            .and_then(Value::as_str)
            .ok_or(Fault::Forbidden)?;
        if call.arguments.get("version").and_then(Value::as_u64) != Some(version)
            || !(if op == "collectGroup" {
                inventory.group(name).is_some()
            } else {
                inventory.devices.iter().any(|d| d.name == name)
            })
        {
            return Err(Fault::Forbidden);
        }
        if op == "replacePin" {
            for p in ["device", "approver"] {
                let Some(s) = call.arguments.get(p).and_then(Value::as_str) else {
                    return Err(Fault::Forbidden);
                };
                crate::github::installed::opaque::<16>(s)?;
            }
            for key in [
                "previous",
                "previous_policy",
                "fingerprint",
                "endpoint",
                "policy",
                "history",
                "staged",
                "target",
            ] {
                let value = call
                    .arguments
                    .get(key)
                    .and_then(Value::as_str)
                    .ok_or(Fault::Forbidden)?;
                crate::github::installed::opaque::<32>(value)?;
            }
        }
        let job = permit
            .enqueue(
                key,
                request_id,
                version.try_into().map_err(|_| Fault::Forbidden)?,
                None,
                &call,
            )
            .await?;
        let request = key.dispatch_digest(permit.lease().tuple(), job, version as i64, &call)?;
        return Ok(
            json!({"job":job.iter().map(|b|format!("{b:02x}")).collect::<String>(),
                "request":request.iter().map(|b|format!("{b:02x}")).collect::<String>(),"queued":true}),
        );
    }
    let state = &mut frame.contents;
    let c = &mut state.inventory;
    let version = c.version;
    let args = &mut call.arguments;
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if !name.is_empty() && (name.len() > 255 || name.chars().any(char::is_control)) {
        return Err(Fault::Forbidden);
    }
    match op {
        "getInventory" => {
            return value(InventoryOut::new(
                c.clone(),
                state.sites.clone(),
                BTreeMap::new(),
            ));
        }
        "getDevice" => {
            return value(
                c.resolve()
                    .map_err(|_| Fault::Integrity)?
                    .into_iter()
                    .find(|d| d.name == name)
                    .ok_or(Fault::PrivateMiss)?,
            );
        }
        "getGroup" => return value(c.group(&name).ok_or(Fault::PrivateMiss)?),
        "inventoryDevices" => {
            return Ok(
                json!({"version":version,"devices":c.resolve().map_err(|_|Fault::Integrity)?}),
            );
        }
        "listCredentials" => return Ok(json!({"version":version,"credentials":c.credentials})),
        "listGroups" => return Ok(json!({"version":version,"groups":c.groups})),
        "listRoutes" => return Ok(json!({"version":version,"routes":c.routes})),
        "listJumpHosts" => return Ok(json!({"version":version,"jump_hosts":c.jump_hosts})),
        "listSites" => return Ok(json!({"version":version,"sites":state.sites})),
        "listBindings" => return Ok(json!({"version":version,"bindings":c.bindings})),
        "getCollection" => return Ok(json!({"version":version,"collection":c.collection})),
        "listIgnoredDevices" => return Ok(json!({"version":version,"devices":state.ignored})),
        "listAudit" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .clamp(1, 1000) as usize;
            let before = args
                .get("before")
                .and_then(Value::as_i64)
                .unwrap_or(i64::MAX);
            let mut rows = state
                .history
                .iter()
                .rev()
                .filter(|x| x.id < before)
                .take(limit + 1)
                .collect::<Vec<_>>();
            let more = rows.len() > limit;
            rows.truncate(limit);
            let next = rows.last().filter(|_| more).map(|r| r.id);
            return Ok(json!({"records":rows,"next_before":next}));
        }
        _ => (),
    }
    let rules = permit.target().requirements().ok_or(Fault::Forbidden)?;
    if rules.policy.change != Change::Write
        || args.get("version").and_then(Value::as_u64) != Some(version)
    {
        return Err(Fault::Forbidden);
    }
    let next = version.checked_add(1).ok_or(Fault::Integrity)?;
    let owner = permit
        .subject()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let removing = op.starts_with("delete") || op == "stopIgnoringDevice";
    let mut action = if removing {
        Action::Delete
    } else {
        Action::Update
    };
    let mut dependency = None;
    let data = args.remove("value").unwrap_or(Value::Null);
    macro_rules! edit {
        ($items:expr,$ty:ty,$valid:expr) => {{
            if !$valid {
                return Err(Fault::Forbidden);
            }
            let list = &mut $items;
            let found = list.iter().position(|v| v.name == name);
            if removing {
                list.remove(found.ok_or(Fault::PrivateMiss)?);
            } else {
                let mut item: $ty = decode(data)?;
                if !item.name.is_empty() && item.name != name {
                    return Err(Fault::Forbidden);
                }
                item.name = name.clone();
                match found {
                    Some(i) => list[i] = item,
                    None => {
                        list.push(item);
                        action = Action::Create;
                    }
                }
                list.sort_by(|a, b| a.name.cmp(&b.name));
            }
        }};
    }
    macro_rules! binding {
        ($items:expr,$ty:ty,$field:ident) => {{
            let account = args
                .get("account")
                .and_then(Value::as_str)
                .ok_or(Fault::Forbidden)?;
            if name.is_empty() || account.is_empty() {
                return Err(Fault::Forbidden);
            }
            let list = &mut $items;
            let found = list
                .iter()
                .position(|v| v.account == account && v.$field == name);
            if removing {
                list.remove(found.ok_or(Fault::PrivateMiss)?);
            } else {
                let mut item: $ty = decode(data)?;
                item.account = account.to_string();
                item.$field = name.clone();
                match found {
                    Some(i) => list[i] = item,
                    None => {
                        list.push(item);
                        action = Action::Create;
                    }
                }
                list.sort_by(|a, b| (&a.account, &a.$field).cmp(&(&b.account, &b.$field)));
            }
        }};
    }
    match op {
        "putDevice" | "deleteDevice" => {
            state.site_sources.remove(&name);
            edit!(c.devices, inv::Device, inv::valid_device_name(&name))
        }
        "putGroup" | "deleteGroup" => edit!(c.groups, inv::Group, inv::valid_name(&name)),
        "putRoute" | "deleteRoute" => edit!(c.routes, inv::Route, inv::valid_name(&name)),
        "putSite" | "deleteSite" => edit!(state.sites, inv::Site, inv::valid_name(&name)),
        "putJumpHost" | "deleteJumpHost" => {
            edit!(c.jump_hosts, inv::JumpHost, inv::valid_name(&name))
        }
        "putCollection" => c.collection = decode(data)?,
        "putEdgeDeviceBinding" | "deleteEdgeDeviceBinding" => {
            binding!(c.bindings.edge_devices, inv::EdgeDeviceBinding, edge_device)
        }
        "putFabricPortBinding" | "deleteFabricPortBinding" => {
            binding!(c.bindings.fabric_ports, inv::FabricPortBinding, fabric_port)
        }
        "ignoreDevice" | "stopIgnoringDevice" => {
            if !inv::valid_device_name(&name) {
                return Err(Fault::Forbidden);
            }
            state.ignored.retain(|d| d.name != name);
            if !removing {
                state.ignored.push(IgnoredDevice {
                    name: name.clone(),
                    actor: owner.clone(),
                    at: frame.observed.clone(),
                });
            }
        }
        "putCredential" | "deleteCredential" => {
            if !inv::valid_name(&name) {
                return Err(Fault::Forbidden);
            }
            let index = c.credentials.iter().position(|r| r.name == name);
            if removing {
                c.credentials.remove(index.ok_or(Fault::PrivateMiss)?);
                state.envelopes.remove(&name);
            } else {
                let mut record: Credential = decode(data)?;
                if !record.name.is_empty() && record.name != name
                    || record.source != CredentialSource::Managed
                {
                    return Err(Fault::Forbidden);
                }
                record.name = name.clone();
                record.secret_revision = Some(next);
                record.check().map_err(|_| Fault::Forbidden)?;
                let secret: inv::SecretInput =
                    decode(args.remove("secret").ok_or(Fault::Forbidden)?)?;
                secret
                    .check(record.kind.ok_or(Fault::Forbidden)?)
                    .map_err(|_| Fault::Forbidden)?;
                let value =
                    Zeroizing::new(serde_json::to_vec(&secret).map_err(|_| Fault::Forbidden)?);
                let object = key.device_object(&permit.lease().tuple().installation.0, &name);
                let sealed = recipients.for_use(Use::Device)?.seal(
                    permit.lease(),
                    Use::Device,
                    object,
                    next,
                    &value,
                )?;
                dependency = Some(name.as_str());
                state.envelopes.insert(name.clone(), sealed);
                match index {
                    Some(i) => c.credentials[i] = record,
                    None => {
                        action = Action::Create;
                        c.credentials.push(record);
                    }
                }
                c.credentials.sort_by(|a, b| a.name.cmp(&b.name));
            }
        }
        _ => return Err(Fault::Forbidden),
    }
    validate(state)?;
    state.history.push(AuditRecord {
        id: next as i64,
        actor: owner,
        at: frame.observed.clone(),
        version: next,
        kind: op.to_owned(),
        key: name.clone(),
        action,
        old: None,
        new: None,
    });
    permit.write_inventory(key, frame, dependency).await?;
    Ok(json!({"version":next}))
}
