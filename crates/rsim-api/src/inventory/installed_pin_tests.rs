use super::{inv, json, ssh_id};
use inv::device_trust::Identity;
use rsim_collect::{Algorithms, Jump, Proxy, Route};

#[test]
fn routed_directory_matches_collector_without_opening_device_credentials() {
    let proxy = "http://[2001:db8::1]:8080";
    let jump = "ssh://192.0.2.2";
    let inventory = inv::Inventory {
        routes: vec![
            serde_json::from_value(json!({"name":"route","proxy":proxy,"jumps":["relay"]}))
                .unwrap(),
        ],
        jump_hosts: vec![
            serde_json::from_value(json!({"name":"relay","address":jump,"credential":"ref"}))
                .unwrap(),
        ],
        groups: vec![
            serde_json::from_value(
                json!({"name":"fixture","vendor":"vyos","settings":{"route":"route"}}),
            )
            .unwrap(),
        ],
        devices: vec![
            serde_json::from_value(
                json!({"name":"node","group":"fixture","address":"ssh://192.0.2.3:2222"}),
            )
            .unwrap(),
        ],
        ..inv::Inventory::default()
    };
    let route = Route {
        proxy: Some(Proxy::parse(proxy).unwrap()),
        jumps: vec![Jump {
            address: jump.into(),
            credential: "ref".into(),
            algorithms: Algorithms::Modern,
        }],
    };
    let mut resolved = inventory.resolve().unwrap();
    let node = resolved.first_mut().unwrap();
    let expected = Identity::pin_id("node", &route.pin_name(1, "192.0.2.3:2222")).0;
    assert_eq!(ssh_id(&inventory, node).unwrap(), expected);
    node.name = "different".into();
    assert_ne!(ssh_id(&inventory, node).unwrap(), expected);
    node.name = "node".into();
    node.settings.route.value = None;
    assert_ne!(ssh_id(&inventory, node).unwrap(), expected);
    node.settings.route.value = Some("missing".into());
    assert!(ssh_id(&inventory, node).is_err());
}
