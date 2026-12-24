use super::{DATA, Writer};
use rsim_cli::{commands::Loaded, tables};
use rsim_store::{
    Cell::{Bool, Null, Str, U64},
    LINKS, NEIGHBOURS, ROUTES, Row, TableRef,
    codec::{IndexEntry, Observation, Purpose, Reference, Snapshot},
    immutable::{Access, table_key},
    parts,
};
use rsim_test_support::triangle::Device;

fn rows(table: &str, switch: &Device, cycle: u64) -> Vec<Row> {
    let optional = |v: &Option<String>| v.clone().map_or(Null, Str);
    match table {
        "links" => switch
            .links
            .iter()
            .map(|(interface, mac)| {
                let mtu = if switch.name == "r1" && interface == "Ethernet1/3" {
                    [1500, 1450, 1492][cycle as usize]
                } else {
                    1500
                };
                vec![
                    Str(interface.clone()),
                    Str(mac.clone()),
                    U64(mtu),
                    Bool(true),
                    Null,
                    Null,
                    Null,
                ]
            })
            .collect(),
        "routes" => switch
            .routes
            .iter()
            .map(|(prefix, protocol, hop, interface)| {
                vec![
                    Str("default".into()),
                    Str(prefix.clone()),
                    Str(protocol.clone()),
                    Bool(true),
                    Null,
                    Null,
                    optional(hop),
                    optional(interface),
                    Null,
                    Null,
                ]
            })
            .collect(),
        "neighbours" => switch
            .arp
            .iter()
            .map(|(interface, ip, mac)| {
                vec![
                    Str(interface.clone()),
                    Str(ip.clone()),
                    Str(mac.clone()),
                    Str("REACHABLE".into()),
                ]
            })
            .collect(),
        _ => unreachable!(),
    }
}

pub(super) fn stage(
    writer: &Writer<'_>,
    snapshot: Snapshot,
    switches: &[Device],
    devices: &mut [Observation],
) -> Reference {
    let (request, decoder) = writer.grants.table_reader().unwrap();
    let mut stage = writer.store.table_stage(writer.grants, DATA);
    let mut pages = Vec::new();
    for schema in [&LINKS, &NEIGHBOURS, &ROUTES] {
        let name = schema.name;
        let cycle = snapshot.cycle;
        let version = schema.version;
        let mut output =
            parts::Writer::new(request, decoder, &mut stage, schema, cycle, version, 8).unwrap();
        let mut first_row = 0;
        for (switch, device) in switches.iter().zip(devices.iter_mut()) {
            let raw = serde_json::json!({"device":switch.name,"table":name,"cycle":cycle});
            writer.section(device, name, &serde_json::to_vec(&raw).unwrap());
            let blob = device.manifest.section(name).unwrap().blob.unwrap();
            let rows = rows(name, switch, cycle);
            for (index, cells) in rows.iter().enumerate() {
                output
                    .push(parts::InputRow {
                        device: &switch.name,
                        blob,
                        index: index as u64,
                        cells,
                    })
                    .unwrap();
            }
            device.manifest.tables.insert(
                name.into(),
                TableRef {
                    cycle,
                    version,
                    first_row,
                    rows: rows.len() as u64,
                },
            );
            first_row += rows.len() as u64;
        }
        let staged = output.finish().unwrap();
        pages.push(IndexEntry {
            name: table_key(name, cycle),
            reference: writer.seal(Purpose::TablePart, &staged.page().encode().unwrap()),
        });
    }
    writer.index(pages)
}

pub(super) fn check(twin: &Loaded, expected: u64) {
    let mtus = tables::collected_mtu(twin).unwrap();
    assert_eq!(mtus[&("r1".into(), "Ethernet1/3".into())].0, Some(expected));
    let def = tables::def("interfaces").unwrap();
    let column = |name: &str| def.columns.iter().position(|c| c.name == name).unwrap();
    let frame = tables::frame(twin, def).unwrap();
    let row = (0..frame.len())
        .find(|&r| {
            frame.text(r, column("device")) == Some("r1")
                && frame.text(r, column("interface")) == Some("Ethernet1/3")
        })
        .unwrap();
    assert_eq!(frame.integer(row, column("mtu")), Some(expected));
    assert!(tables::parts(twin, "interfaces").unwrap().is_empty());
}
