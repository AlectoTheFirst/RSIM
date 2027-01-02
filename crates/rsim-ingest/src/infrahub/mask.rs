//! The mask of the secrets in an Infrahub section.

use crate::mask::{JsonMask, no_value_records, secret_key as common};

/// The mask of an Infrahub section.
pub const MASK: JsonMask = JsonMask {
    key: secret_key,
    subtrees: &[],
    value_records: no_value_records,
};

/// The keys of the 5 sections.
pub const KEPT: &[&str] = &[
    "branch",
    "cable_id",
    "cable_type",
    "cables",
    "capabilities",
    "color",
    "connector",
    "deployment_location_id",
    "deployment_name",
    "device_id",
    "device_type",
    "endpoints",
    "external_id",
    "facility_filter",
    "front_ports",
    "full_depth",
    "height_u",
    "hosting_device_id",
    "id",
    "index",
    "interface_name",
    "interface_type",
    "interfaces",
    "is_provider_port",
    "lacp_mode",
    "lag_id",
    "lag_name",
    "lags",
    "length_cm",
    "locations",
    "mac_address",
    "member_names",
    "name",
    "panel_id",
    "panel_type",
    "parent_id",
    "patch_panels",
    "platform",
    "port_id",
    "position_u",
    "primary_address",
    "profile",
    "provider_handoffs",
    "query_version",
    "rack_face",
    "rack_geometry",
    "rack_id",
    "rack_pitch_cm",
    "rack_type",
    "racks_per_row",
    "rear_port_id",
    "rear_ports",
    "role",
    "row_index",
    "row_pitch_cm",
    "rows",
    "schema_hash",
    "schema_warnings",
    "serial",
    "shortname",
    "source_kind",
    "status",
    "timezone",
];

/// True for an Infrahub key whose value is masked: a key of the common
/// rule of `crate::mask`, or a key that is not in [`KEPT`].
pub fn secret_key(key: &str, snmp: bool) -> bool {
    common(key, snmp) || !KEPT.contains(&key)
}

#[cfg(test)]
mod tests {
    use crate::mask::check;
    use rsim_store::Format;
    use serde_json::json;

    #[test]
    fn a_key_outside_the_sections_is_masked() {
        let v = json!([{
            "id": "d-leaf1",
            "source_kind": "DcimPhysicalDevice",
            "name": "leaf1",
            "serial": "FDO0001",
            "primary_address": "192.0.2.11/32",
            "api_token": "FAKETOKEN",
            "comment": "FAKECOMMENT",
            "custom": {"owner": "FAKEOWNER", "name": "FAKENAME"},
            "interfaces": [{"id": "if-1", "name": "Ethernet1/1", "password": "FAKEPASSWORD"}],
        }]);
        let lines = check::masked(
            "infrahub",
            Format::Json,
            v.to_string().as_bytes(),
            &[],
            &["leaf1", "FDO0001", "192.0.2.11/32", "Ethernet1/1"],
        );
        let masked = lines.join("\n");
        assert!(!masked.contains("owner"));
        let expected = json!([{
            "id":"d-leaf1","source_kind":"DcimPhysicalDevice","name":"leaf1","serial":"FDO0001",
            "primary_address":"192.0.2.11/32","api_token":"<secret>","comment":"<secret>",
            "custom":{"<secret>":"<secret>"},"interfaces":[{"id":"if-1","name":"Ethernet1/1","password":"<secret>"}]
        }]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&masked).unwrap(),
            expected
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("\"<secret>\": \"<secret>\""))
                .count(),
            2
        );
    }

    #[test]
    fn each_section_has_a_mask() {
        for v in [
            json!({"branch": "main", "schema_hash": "abc", "profile": "infrahub-demo",
                "capabilities": {"locations": true, "patch_panels": true, "cables": true,
                    "rack_geometry": true, "provider_handoffs": false},
                "schema_warnings": ["the kind DcimOther has no role"], "query_version": 1,
                "facility_filter": null}),
            json!([{"id": "s-1", "source_kind": "LocationFacility", "role": "site",
                "name": "KTW-1", "shortname": "ktw-1", "parent_id": "m-1", "timezone": null,
                "index": null, "row_index": null, "rows": null, "racks_per_row": null,
                "rack_pitch_cm": null, "row_pitch_cm": null, "rack_type": null,
                "height_u": null}]),
            json!([{"id": "d-1", "source_kind": "DcimPhysicalDevice", "is_provider_port": false,
                "name": "leaf1", "serial": "FDO0001", "status": "active", "role": "leaf",
                "position_u": 40, "rack_face": "front", "rack_id": "rk-1",
                "hosting_device_id": null, "deployment_name": null,
                "deployment_location_id": null, "external_id": null,
                "device_type": {"name": "N9K", "height_u": 1, "full_depth": true},
                "platform": "nxos", "primary_address": "192.0.2.11/32",
                "interfaces": [{"id": "if-1", "source_kind": "DcimPhysicalInterface",
                    "name": "Ethernet1/1", "status": "active", "role": "uplink",
                    "mac_address": "00:00:5e:00:53:01", "interface_type": "10gbase-x-sfpp",
                    "lag_name": "port-channel1"}],
                "lags": [{"id": "lag-1", "name": "port-channel1", "lag_id": 1,
                    "lacp_mode": "active", "member_names": ["Ethernet1/1"]}]}]),
            json!([{"id": "pp-1", "source_kind": "DcimPatchPanel", "panel_id": "rk-1:PP1",
                "name": "PP1", "panel_type": "lc-24", "position_u": 42, "height_u": 1,
                "rack_face": "front", "rack_id": "rk-1",
                "rear_ports": [{"id": "rp-1", "name": "R1", "port_id": "rk-1:PP1:R1",
                    "connector": "lc"}],
                "front_ports": [{"id": "fp-1", "name": "F1", "port_id": "rk-1:PP1:F1",
                    "connector": "lc", "rear_port_id": "rp-1"}]}]),
            json!([{"id": "c-1", "source_kind": "DcimCable", "name": "c-1", "cable_id": "C0001",
                "cable_type": "smf", "color": "yellow", "length_cm": 300,
                "endpoints": [
                    {"role": "interface", "source_kind": "DcimPhysicalInterface", "id": "if-1",
                        "device_id": "d-1", "interface_name": "Ethernet1/1"},
                    {"role": "panel_front", "source_kind": "DcimFrontPatchPanelPort",
                        "id": "fp-1", "panel_id": "pp-1", "port_id": "rk-1:PP1:F1"}]}]),
        ] {
            let lines = check::masked("infrahub", Format::Json, v.to_string().as_bytes(), &[], &[]);
            let expected = rsim_store::canonical(Format::Json, v.to_string().as_bytes()).unwrap();
            assert_eq!(
                lines,
                String::from_utf8(expected)
                    .unwrap()
                    .lines()
                    .collect::<Vec<_>>()
            );
            assert!(!lines.join("\n").contains(crate::mask::MASKED), "{lines:?}");
        }
    }
}
