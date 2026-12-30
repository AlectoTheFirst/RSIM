//! Device presentation and the original public imports for client code.
use crate::json::{
    AttachmentJson, DeviceJson, DevicesOut, EdgeInterfaceJson, EndpointJson, FromEngine,
    FunctionJson, SpanJson, VERSION, snake,
};
pub use crate::model::*;
pub use crate::service::{
    StepRef, explain, explain_set, path, path_brief, path_output, run, run_set, set, set_brief,
    set_output,
};
use std::collections::BTreeMap;

pub fn devices(topology: &str, twin: &Loaded) -> DevicesOut {
    let mut by_device: BTreeMap<String, Vec<FunctionJson>> = BTreeMap::new();
    for f in twin.functions() {
        if let Some(d) = f.device() {
            by_device
                .entry(d.to_string())
                .or_default()
                .push(FunctionJson {
                    function: f.id().to_string(),
                    kind: snake(&f.kind()),
                });
        }
    }
    // A failed read of a controller can leave it without any functions.
    // Keep its collection record visible alongside the forwarding devices.
    for name in twin.facts.keys() {
        if !by_device.contains_key(name)
            && twin
                .collection(name)
                .is_some_and(|c| !c.failed_sections.is_empty())
        {
            by_device.insert(name.clone(), Vec::new());
        }
    }
    DevicesOut {
        rsim_json: VERSION,
        kind: "devices".into(),
        topology: topology.to_string(),
        twin: twin.identity.clone(),
        devices: by_device
            .into_iter()
            .map(|(device, functions)| DeviceJson {
                collection: twin.collection(&device),
                device,
                functions,
            })
            .collect(),
        endpoints: twin
            .endpoints()
            .map(|e| EndpointJson {
                endpoint: e.id.to_string(),
                addresses: e.addresses.iter().map(|a| a.to_string()).collect(),
            })
            .collect(),
        attachments: twin
            .attachments()
            .iter()
            .map(|a| AttachmentJson {
                address: a.address.to_string(),
                device: a.device.to_string(),
                interface: a.interface.to_string(),
                kind: snake(&a.kind),
                host: a.host.clone(),
                provenance: a.provenance.iter().map(SpanJson::new).collect(),
            })
            .collect(),
        edge_interfaces: twin
            .edge_interfaces()
            .iter()
            .map(|e| EdgeInterfaceJson {
                device: e.device.to_string(),
                interface: e.interface.to_string(),
                networks: e.networks.iter().map(|n| n.to_string()).collect(),
                provenance: e.provenance.iter().map(SpanJson::new).collect(),
            })
            .collect(),
    }
}
