//! The mask of the secrets in a Proxmox VE section.

use crate::mask::{JsonMask, key_like, no_value_records, secret_key as common};

/// The mask of a Proxmox VE section.
pub const MASK: JsonMask = JsonMask {
    key: secret_key,
    subtrees: &[],
    value_records: no_value_records,
};

/// The keys of a guest config that the collector removes and that can hold
/// a secret or a text of the owner, in lower case.
pub const CONFIG_KEYS: &[&str] = &[
    "args",
    "cicustom",
    "cipassword",
    "description",
    "hookscript",
    "meta",
    "smbios1",
    "sshkeys",
    "vmgenid",
];

/// True for a Proxmox VE key whose value is a secret: a key of the common
/// rule of `crate::mask`, a key that ends with `key` or `keys` and is not a
/// public key, or a key of [`CONFIG_KEYS`].
pub fn secret_key(key: &str, snmp: bool) -> bool {
    common(key, snmp) || key_like(key) || CONFIG_KEYS.contains(&key.to_lowercase().as_str())
}

#[cfg(test)]
mod tests {
    use crate::mask::check;
    use rsim_store::Format;
    use serde_json::json;

    #[test]
    fn a_masked_guest_config_shows_no_secret() {
        let v = json!({"101": {"type": "qemu", "node": "pve1", "config": {
            "name": "vm1",
            "net0": "virtio=00:00:5E:00:53:01,bridge=vmbr0",
            "cipassword": "FAKEHASH",
            "sshkeys": "FAKEKEY",
            "description": "FAKEDESCRIPTION",
            "args": "-FAKEARGS",
            "hookscript": "local:snippets/FAKEHOOK",
            "smbios1": "uuid=FAKEUUID",
        }}});
        let got = check::masked(
            "pve",
            Format::Json,
            v.to_string().as_bytes(),
            &[],
            &["vm1", "bridge=vmbr0"],
        );
        let mut expected = v.clone();
        for field in [
            "cipassword",
            "sshkeys",
            "description",
            "args",
            "hookscript",
            "smbios1",
        ] {
            expected["101"]["config"][field] = json!("<secret>");
        }
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&got.join("\n")).unwrap(),
            expected
        );
    }

    #[test]
    fn each_section_has_a_mask() {
        let keys = [
            "args",
            "cicustom",
            "cipassword",
            "description",
            "hookscript",
            "meta",
            "smbios1",
            "sshkeys",
            "vmgenid",
        ];
        for (i,v) in [
            json!({"version": "9.2.21", "release": "9.2"}),
            json!([{"type": "node", "id": "node/pve1", "name": "pve1", "ip": "192.0.2.21"}]),
            json!([{"type": "qemu", "id": "qemu/101", "vmid": 101, "node": "pve1"}]),
            json!({"pve1": [{"iface": "vmbr0", "type": "bridge", "cidr": "192.0.2.20/24"}]}),
            json!({"101": [{"name": "ens18", "hardware-address": "00:00:5e:00:53:01"}]}),
            json!({"cluster": {"options": {"enable": 1, "digest": "0"}}, "nodes": {}, "guests": {}}),
            json!({"zones": [], "controllers": [], "vnets": [], "subnets": {}}),
            json!({"101": {"gap": "HTTP 500: QEMU guest agent is not running"}}),
        ].into_iter().enumerate() {
            let key = keys[i];
            let mut item = json!({"payload":v,"section":i, key: format!("FAKE{i}")});
            let got = check::masked("pve", Format::Json, item.to_string().as_bytes(), &[], &[]);
            item[key] = json!("<secret>");
            assert_eq!(got, serde_json::to_string_pretty(&item).unwrap().lines().collect::<Vec<_>>(), "{key}");
        }
        assert!(super::secret_key("vmgenid", false));
    }
}
