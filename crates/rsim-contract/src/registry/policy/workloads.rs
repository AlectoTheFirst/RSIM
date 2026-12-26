//! Installed service profiles. This is the role allowlist consumed by
//! signed admission. Job scopes are checked again against the subject in
//! PostgreSQL, including delegated credentials and upstream expiry.
use super::{Audit, COLLECT, EDIT, PINS, Proof, Quota, Resource, WHATIF, WRITE};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Workload {
    pub name: &'static str,
    pub zones: &'static [&'static str],
    pub login: Option<&'static str>,
    pub proof: Proof,
    pub resource: Resource,
    pub audit: Audit,
    pub quota: Quota,
}
macro_rules! workload {
    ($name:literal,$zones:expr,$login:expr,$proof:ident,$resource:ident,$audit:ident,$quota:ident) => {
        Workload {
            name: $name,
            zones: $zones,
            login: $login,
            proof: Proof::$proof,
            resource: Resource::$resource,
            audit: Audit::$audit,
            quota: Quota::$quota,
        }
    };
}
const LIVE: &[&str] = &["live"];
const ISOLATED: &[&str] = &["recovery"];
const CONVERSION: &[&str] = &["conversion"];
const ALL: &[&str] = &["live", "recovery", "conversion"];
#[rustfmt::skip]
pub const WORKLOADS:&[Workload]=&[
    workload!("postgres",ALL,None,Witness,Admin,Control,Activity),
    workload!("migrator",ALL,Some("migrator"),Witness,Admin,Control,Activity),
    workload!("stage",LIVE,None,Witness,Admin,Control,Activity),
    workload!("api",LIVE,Some("api"),Grant,Twin,Access,Activity),
    workload!("collector",LIVE,Some("collector"),Grant,Inventory,Control,Activity),
    workload!("audit",LIVE,Some("audit"),Grant,Admin,Delivery,Transfer),
    workload!("backup",LIVE,Some("backup"),Grant,Admin,Delivery,Transfer),
    workload!("rotation",LIVE,Some("rotation"),Witness,Admin,Control,Activity),
    workload!("prune",LIVE,Some("prune"),Witness,Admin,Control,Activity),
    workload!("grant-admin",LIVE,Some("grant_admin"),Witness,Admin,Control,Activity),
    workload!("demo-seed",LIVE,Some("collector"),Witness,Inventory,Control,Activity),
    workload!("git",LIVE,Some("git"),Grant,Integration,Delivery,Transfer),
    workload!("webhook",LIVE,Some("webhook"),Grant,Integration,Delivery,Transfer),
    workload!("key-release",ISOLATED,None,Witness,Admin,Control,Activity),
    workload!("restore",ISOLATED,Some("restore"),Witness,Admin,Control,Activity),
    workload!("verify-api",ISOLATED,Some("api"),Witness,Twin,Access,Activity),
    workload!("verifier",ISOLATED,None,Witness,Twin,Access,Activity),
    workload!("converter",CONVERSION,Some("converter"),Witness,Admin,Control,Activity),
];
pub fn workload(zone: &str, name: &str) -> Option<&'static Workload> {
    WORKLOADS
        .iter()
        .find(|p| p.name == name && p.zones.contains(&zone))
}
pub fn job(name: &str) -> Option<(&'static Workload, &'static [&'static str])> {
    let (role, scopes): (&str, &'static [&'static str]) = match name {
        "collect" | "schedule" => ("collector", &[COLLECT]),
        "replace_pin" => ("collector", &[EDIT, PINS]),
        "site_import" => ("collector", &[EDIT, COLLECT]),
        "git_poll" | "webhook" => ("git", &[WHATIF, WRITE]),
        "draft_cleanup" => ("api", &[]),
        _ => return None,
    };
    Some((workload("live", role)?, scopes))
}
#[cfg(test)]
mod coverage {
    use super::*;
    use crate::registry::policy::{self, Change};
    #[test]
    fn deployed_operations_are_accounted_for() {
        let doc = policy::installed_schema();
        let body=doc["paths"]["/v1/operations"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]["operation"]["enum"].as_array().unwrap();
        for name in policy::installed_operations() {
            let rule = policy::operation(name).unwrap_or_else(|| panic!("{name}"));
            assert!(policy::audit_code(name).is_some(), "{name}");
            let external = matches!(
                name,
                "signOut" | "setUp" | "getSetup" | "githubWebhook" | "mcpMessage"
            );
            if rule.change == Change::Identity && !external {
                assert!(policy::access_intent(name).is_some(), "{name}")
            } else if !external {
                assert!(body.iter().any(|v| v == name), "{name}")
            }
        }
        let mut roles = std::collections::BTreeSet::new();
        for work in WORKLOADS {
            assert!(roles.insert(work.name));
        }
        for role in ["api", "collector", "git", "webhook", "audit"] {
            assert!(workload("live", role).is_some());
            assert!(workload("recovery", role).is_none());
        }
        assert!(job("notification").is_none());
        assert!(job("unknown").is_none());
    }
}
