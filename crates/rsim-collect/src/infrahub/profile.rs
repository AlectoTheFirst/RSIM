//! The profiles that map the kinds and the fields of an Infrahub schema to
//! the roles of rsim.
//!
//! The profile `infrahub-demo` follows the schema of `opsmill/infrahub-demo`
//! (`schemas/base/dcim.yml`, `schemas/extensions/location/location.yml`,
//! `schemas/extensions/dcim/patch_panel.yml`,
//! `schemas/extensions/console/console.yaml` and
//! `schemas/extensions/topology/topology_provider_connect.yml`). The kinds of
//! the profile `infrahub-library` are not verified against a published
//! schema.

use std::collections::BTreeMap;

use serde_json::Value;

use super::schema::Index;

/// The name of the setting that selects the built-in profile that matches
/// the schema.
pub const AUTO: &str = "auto";
pub const DEMO: &str = "infrahub-demo";
pub const LIBRARY: &str = "infrahub-library";

/// The roles of a location kind.
pub const LOCATION_ROLES: [&str; 6] = ["region", "country", "metro", "site", "room", "rack"];

/// How the schema holds a cable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cabling {
    /// A cable node with a relationship to its endpoints.
    Cable { kind: String },
    /// A relationship of an endpoint to its peer endpoint.
    Direct { relationship: String },
}

/// A mapping of an Infrahub schema to the roles of rsim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub location_generic: String,
    /// The role of each location kind, a word of [`LOCATION_ROLES`].
    pub location_roles: BTreeMap<String, String>,
    pub device_generic: String,
    pub interface_generic: String,
    pub endpoint_generic: String,
    pub cabling: Cabling,
    pub lag_kind: Option<String>,
    pub patch_panel_kind: Option<String>,
    pub front_panel_port_kind: Option<String>,
    pub rear_panel_port_kind: Option<String>,
    pub console_kind: Option<String>,
    pub provider_connect_kind: Option<String>,
    /// The candidates of each field, in order: an attribute, a
    /// relationship, or relationships of cardinality one and a last
    /// attribute or relationship, joined by `.`. The first candidate that
    /// the kind has wins.
    pub fields: BTreeMap<String, Vec<String>>,
    /// The kinds that `auto` needs for this profile.
    pub detect: Vec<String>,
}

/// The candidates of each field of the built-in profiles.
pub const FIELDS: &[(&str, &[&str])] = &[
    ("name", &["name"]),
    ("shortname", &["shortname"]),
    ("parent", &["parent"]),
    ("timezone", &["timezone"]),
    ("index", &["index"]),
    ("row_index", &["row_index"]),
    ("rows", &["rows"]),
    ("racks_per_row", &["racks_per_row"]),
    ("rack_pitch_cm", &["rack_pitch_cm"]),
    ("row_pitch_cm", &["row_pitch_cm"]),
    ("rack_type", &["rack_type"]),
    ("rack_height_u", &["height"]),
    ("serial", &["serial", "serial_number"]),
    ("status", &["status"]),
    ("role", &["role"]),
    ("rack_unit", &["position", "rack_unit"]),
    ("u_height", &["device_type.height", "u_height", "height"]),
    ("rack_face", &["rack_face", "face"]),
    ("rack_ref", &["rack"]),
    ("hosting_device_ref", &["hosting_device", "host"]),
    ("deployment_name", &["deployment.name"]),
    ("deployment_location_ref", &["deployment.location"]),
    (
        "management_ip",
        &[
            "primary_address.address",
            "primary_ip4.address",
            "management_ip",
        ],
    ),
    ("provider_external_id", &["external_id", "cloud_id"]),
    ("device_type", &["device_type.name"]),
    ("full_depth", &["device_type.full_depth"]),
    ("platform", &["platform.name"]),
    ("mac_address", &["mac_address"]),
    ("interface_type", &["interface_type"]),
    ("device_ref", &["device"]),
    ("lag_ref", &["lag"]),
    ("lag_id", &["lag_id"]),
    ("lacp_mode", &["lacp_mode"]),
    ("panel_id", &["panel_id"]),
    ("panel_type", &["panel_type"]),
    ("panel_height_u", &["height", "u_height"]),
    ("port_id", &["port_id"]),
    ("connector", &["connector"]),
    ("panel_ref", &["panel"]),
    ("rear_port_ref", &["rear_port"]),
    ("cable_id", &["cable_id", "label"]),
    ("cable_type", &["type", "cable_type"]),
    ("color", &["color"]),
    ("length_cm", &["length_cm", "length"]),
    ("cable_endpoints", &["endpoints"]),
];

fn fields() -> BTreeMap<String, Vec<String>> {
    FIELDS
        .iter()
        .map(|(k, v)| (k.to_string(), v.iter().map(|c| c.to_string()).collect()))
        .collect()
}

fn s(v: &str) -> String {
    v.to_string()
}

fn roles(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, r)| (s(k), s(r))).collect()
}

/// The profile of the schema of `opsmill/infrahub-demo`.
pub fn demo() -> Profile {
    Profile {
        name: s(DEMO),
        location_generic: s("LocationGeneric"),
        location_roles: roles(&[
            ("LocationRegion", "region"),
            ("LocationCountry", "country"),
            ("LocationMetro", "metro"),
            ("LocationFacility", "site"),
            ("LocationSuite", "room"),
            ("LocationRack", "rack"),
        ]),
        device_generic: s("DcimDevice"),
        interface_generic: s("DcimInterface"),
        endpoint_generic: s("DcimEndpoint"),
        cabling: Cabling::Cable {
            kind: s("DcimCable"),
        },
        lag_kind: Some(s("DcimLAGInterface")),
        patch_panel_kind: Some(s("DcimPatchPanel")),
        front_panel_port_kind: Some(s("DcimFrontPatchPanelPort")),
        rear_panel_port_kind: Some(s("DcimRearPatchPanelPort")),
        console_kind: Some(s("DcimConsoleInterface")),
        provider_connect_kind: Some(s("TopologyProviderConnect")),
        fields: fields(),
        detect: vec![s("LocationFacility"), s("DcimCable")],
    }
}

/// The profile of a schema with 4 location levels, the device node
/// `InfraDevice` and the peer relationship `connected_endpoint`. The kinds
/// are not verified against a published schema.
pub fn library() -> Profile {
    Profile {
        name: s(LIBRARY),
        location_generic: s("LocationGeneric"),
        location_roles: roles(&[
            ("LocationCountry", "country"),
            ("LocationSite", "site"),
            ("LocationRoom", "room"),
            ("LocationRack", "rack"),
        ]),
        device_generic: s("InfraDevice"),
        interface_generic: s("InfraInterface"),
        endpoint_generic: s("InfraEndpoint"),
        cabling: Cabling::Direct {
            relationship: s("connected_endpoint"),
        },
        lag_kind: None,
        patch_panel_kind: None,
        front_panel_port_kind: None,
        rear_panel_port_kind: None,
        console_kind: None,
        provider_connect_kind: None,
        fields: fields(),
        detect: vec![s("LocationSite"), s("InfraDevice")],
    }
}

/// The built-in profiles.
pub fn builtin() -> [Profile; 2] {
    [demo(), library()]
}

impl Profile {
    /// The candidates of a field.
    pub fn candidates(&self, field: &str) -> &[String] {
        self.fields.get(field).map_or(&[], Vec::as_slice)
    }

    /// The roles that the schema lacks, each as `<role> <kind>: <reason>`.
    /// An empty list is a match.
    pub fn missing(&self, index: &Index) -> Vec<String> {
        let mut out = Vec::new();
        let mut kinds = vec![
            ("location_generic", &self.location_generic),
            ("device_generic", &self.device_generic),
            ("interface_generic", &self.interface_generic),
            ("endpoint_generic", &self.endpoint_generic),
        ];
        if let Cabling::Cable { kind } = &self.cabling {
            kinds.push(("cable_kind", kind));
        }
        for (role, kind) in kinds {
            if !index.has(kind) {
                out.push(format!("{role} {kind}: no such kind"));
            }
        }
        match &self.cabling {
            Cabling::Cable { kind } => {
                if let Some(k) = index.get(kind) {
                    let endpoints = self.candidates("cable_endpoints");
                    if !endpoints.iter().any(|e| k.relationships.contains_key(e)) {
                        out.push(format!(
                            "cable_kind {kind}: no relationship {}",
                            endpoints.join(" or ")
                        ));
                    }
                }
            }
            Cabling::Direct { relationship } => {
                if let Some(k) = index.get(&self.endpoint_generic)
                    && !k.relationships.contains_key(relationship)
                {
                    out.push(format!(
                        "direct_peer_relationship {}: no relationship {relationship}",
                        self.endpoint_generic
                    ));
                }
            }
        }
        let site = self
            .location_roles
            .iter()
            .any(|(k, r)| r == "site" && index.has(k));
        if !site {
            out.push("location_roles site: no location kind of the role site".into());
        }
        out
    }

    /// True if the schema has each kind of [`Profile::detect`] and each
    /// role of the profile.
    fn matches(&self, index: &Index) -> bool {
        self.detect.iter().all(|k| index.has(k)) && self.missing(index).is_empty()
    }
}

/// The error of a profile that does not match the schema.
fn drift(profile: &str, branch: &str, missing: &[String]) -> String {
    format!(
        "schema drift: the branch {branch} does not match the profile {profile}: {}",
        missing.join("; ")
    )
}

/// The profile of the setting `schema_profile` for the schema of a branch:
/// `auto`, the name of a built-in profile, or a JSON profile. `auto` takes
/// the one built-in profile that matches; no match, more than one match and
/// a profile with a missing role are schema-drift errors.
pub fn select(setting: &str, index: &Index, branch: &str) -> Result<Profile, String> {
    let setting = setting.trim();
    let profile = match setting {
        AUTO => {
            let all = builtin();
            let matched: Vec<&Profile> = all.iter().filter(|p| p.matches(index)).collect();
            return match matched.as_slice() {
                [one] => Ok((*one).clone()),
                [] => Err(format!(
                    "schema drift: no built-in profile matches the branch {branch}: {}",
                    all.iter()
                        .map(|p| {
                            let mut m: Vec<String> = p
                                .detect
                                .iter()
                                .filter(|k| !index.has(k))
                                .map(|k| format!("{k}: no such kind"))
                                .collect();
                            m.extend(p.missing(index));
                            m.dedup();
                            format!("{} needs {}", p.name, m.join(", "))
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                )),
                many => Err(format!(
                    "schema drift: the profiles {} all match the branch {branch}; set schema_profile",
                    many.iter()
                        .map(|p| p.name.as_str())
                        .collect::<Vec<_>>()
                        .join(" and ")
                )),
            };
        }
        DEMO => demo(),
        LIBRARY => library(),
        t if t.starts_with('{') => custom(t)?,
        t => {
            return Err(format!(
                "schema_profile {t} is not auto, {DEMO}, {LIBRARY} or a JSON profile"
            ));
        }
    };
    let missing = profile.missing(index);
    if missing.is_empty() {
        Ok(profile)
    } else {
        Err(drift(&profile.name, branch, &missing))
    }
}

fn text(v: &Value, key: &str) -> Result<String, String> {
    v.as_str()
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("the profile key {key} is not a text"))
}

fn texts(v: &Value, key: &str) -> Result<Vec<String>, String> {
    v.as_array()
        .ok_or_else(|| format!("the profile key {key} is not a list"))?
        .iter()
        .map(|x| text(x, key))
        .collect()
}

/// A JSON profile: the keys of [`Profile`] that change the profile `base`
/// (`infrahub-demo` with no `base`), with `cable_kind` or
/// `direct_peer_relationship` for the cabling, `null` for a kind that the
/// schema does not have, and `fields` for the candidates of each named
/// field. An unknown key is an error.
pub fn custom(json: &str) -> Result<Profile, String> {
    let v: Value =
        serde_json::from_str(json).map_err(|e| format!("the JSON profile is not JSON: {e}"))?;
    let m = v.as_object().ok_or("the JSON profile is not an object")?;
    let mut p = match m.get("base").map(|b| text(b, "base")).transpose()? {
        None => demo(),
        Some(b) if b == DEMO => demo(),
        Some(b) if b == LIBRARY => library(),
        Some(b) => return Err(format!("the profile base {b} is not {DEMO} or {LIBRARY}")),
    };
    p.name = "custom".into();
    p.detect = Vec::new();
    for (key, val) in m {
        let opt = |val: &Value| -> Result<Option<String>, String> {
            if val.is_null() {
                Ok(None)
            } else {
                text(val, key).map(Some)
            }
        };
        match key.as_str() {
            "base" => {}
            "name" => p.name = text(val, key)?,
            "location_generic" => p.location_generic = text(val, key)?,
            "device_generic" => p.device_generic = text(val, key)?,
            "interface_generic" => p.interface_generic = text(val, key)?,
            "endpoint_generic" => p.endpoint_generic = text(val, key)?,
            "cable_kind" => {
                p.cabling = Cabling::Cable {
                    kind: text(val, key)?,
                }
            }
            "direct_peer_relationship" => {
                p.cabling = Cabling::Direct {
                    relationship: text(val, key)?,
                }
            }
            "lag_kind" => p.lag_kind = opt(val)?,
            "patch_panel_kind" => p.patch_panel_kind = opt(val)?,
            "front_panel_port_kind" => p.front_panel_port_kind = opt(val)?,
            "rear_panel_port_kind" => p.rear_panel_port_kind = opt(val)?,
            "console_kind" => p.console_kind = opt(val)?,
            "provider_connect_kind" => p.provider_connect_kind = opt(val)?,
            "location_roles" => {
                let roles = val
                    .as_object()
                    .ok_or("the profile key location_roles is not an object")?;
                p.location_roles.clear();
                for (k, r) in roles {
                    let r = text(r, key)?;
                    if !LOCATION_ROLES.contains(&r.as_str()) {
                        return Err(format!(
                            "the location role {r} of {k} is not a role of rsim"
                        ));
                    }
                    p.location_roles.insert(k.clone(), r);
                }
            }
            "fields" => {
                let fs = val
                    .as_object()
                    .ok_or("the profile key fields is not an object")?;
                for (k, c) in fs {
                    if !p.fields.contains_key(k) {
                        return Err(format!("the profile field {k} is not a field of rsim"));
                    }
                    p.fields.insert(k.clone(), texts(c, k)?);
                }
            }
            other => return Err(format!("the profile key {other} is not known")),
        }
    }
    Ok(p)
}
