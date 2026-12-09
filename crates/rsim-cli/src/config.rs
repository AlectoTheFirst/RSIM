//! The config sections of a device of a store twin and the text of a config
//! section. The lines are the lines of the canonical form of the section,
//! with the line numbers of the source spans and with the secrets in clear.
//! The text is the text of the snapshot of the twin, also for a scenario
//! twin.

use rsim_contract::source::{
    ConfigSectionJson, ConfigSectionsOut, ConfigTextJson, ConfigTextOut, MAX_CONFIG_LINES,
    SectionFormat, SourceLineJson,
};
use rsim_store::{DeviceManifest, Format, SectionEntry};

use crate::commands::Loaded;
use crate::error::{ErrorCode, QueryError};
use crate::json::VERSION;
use crate::sources::SourceStore;

/// The sections of a UniFi site that the lowering reads.
const UNIFI: &[&str] = &["clients", "devices", "networks", "port_profiles", "wlans"];

/// The config sections of a vendor: the section `config` of NX-OS, IOS-XE,
/// IOS-XR and VyOS, and the sections that the lowering reads of UniFi,
/// VeloCloud, Equinix and Proxmox VE. In name order.
fn names(vendor: &str) -> Vec<&'static str> {
    let list: &[&str] = match vendor {
        "nxos" | "iosxe" | "iosxr" | "vyos" => &["config"],
        "unifi" => UNIFI,
        "velocloud" => rsim_ingest::velocloud::SECTIONS,
        "equinix" => rsim_ingest::equinix::SECTIONS,
        "pve" => rsim_ingest::pve::SECTIONS,
        _ => &[],
    };
    let mut v = list.to_vec();
    v.sort_unstable();
    v
}

fn none(detail: String) -> QueryError {
    QueryError::new(ErrorCode::NoSourceText, detail)
}

/// The store of the twin and the manifest of the store device of `device`,
/// which is a device of the store or a device of the twin.
fn manifest<'a>(
    twin: &'a Loaded,
    device: &str,
) -> Result<(&'a SourceStore, &'a DeviceManifest), QueryError> {
    let Some(src) = &twin.source else {
        return Err(none(format!(
            "the twin {} has no source text",
            twin.identity.id
        )));
    };
    let devices = &src.snapshot.devices;
    devices
        .get(device)
        .or_else(|| devices.get(&twin.facts.get(device)?.store_device))
        .map(|m| (src, m))
        .ok_or_else(|| {
            none(format!(
                "{device} is not a device of the snapshot of the twin {}",
                twin.identity.id
            ))
        })
}

fn format_of(f: Format) -> SectionFormat {
    match f {
        Format::Text => SectionFormat::Text,
        Format::Json => SectionFormat::Json,
    }
}

/// The file name of a section in the form of a source span and the
/// canonical text of the section, or `None` for a section with no blob.
fn read(
    src: &SourceStore,
    m: &DeviceManifest,
    entry: &SectionEntry,
) -> Result<Option<(String, String)>, QueryError> {
    let Some(blob) = entry.blob else {
        return Ok(None);
    };
    let name = blob.to_string();
    let file = format!("{}/{}@{}", m.device, entry.name, &name[..12]);
    let store =
        |e: rsim_store::StoreError| QueryError::new(ErrorCode::Store, format!("{file}: {e}"));
    let bytes = src.store.read_blob(&blob).map_err(store)?;
    let canon = rsim_store::canonical(entry.format, &bytes).map_err(store)?;
    Ok(Some((file, String::from_utf8_lossy(&canon).into_owned())))
}

fn count(text: &str) -> u32 {
    u32::try_from(text.lines().count()).unwrap_or(u32::MAX)
}

/// The config sections of a device that the snapshot holds, in name order,
/// each with its line count.
pub fn sections(
    topology: &str,
    twin: &Loaded,
    device: &str,
) -> Result<ConfigSectionsOut, QueryError> {
    let (src, m) = manifest(twin, device)?;
    let mut sections = Vec::new();
    for name in names(&m.vendor) {
        let Some(entry) = m.section(name) else {
            continue;
        };
        let Some((file, text)) = read(src, m, entry)? else {
            continue;
        };
        sections.push(ConfigSectionJson {
            section: name.to_string(),
            file,
            format: format_of(entry.format),
            lines: count(&text),
        });
    }
    Ok(ConfigSectionsOut {
        rsim_json: VERSION,
        kind: "config_sections".into(),
        topology: topology.to_string(),
        twin: twin.identity.clone(),
        device: device.to_string(),
        sections,
    })
}

/// The lines `first` to `last` of a config section of a device: at most
/// `MAX_CONFIG_LINES` lines from `first`. `next_line` is the line after the
/// last given line, if the section has it.
pub fn text(
    topology: &str,
    twin: &Loaded,
    device: &str,
    section: &str,
    first: u32,
    last: u32,
) -> Result<ConfigTextOut, QueryError> {
    if first == 0 || first > last {
        return Err(QueryError::new(
            ErrorCode::InvalidQuery,
            format!("lines {first}-{last} is not a range a-b with 1 <= a <= b"),
        ));
    }
    let (src, m) = manifest(twin, device)?;
    let not_here = || none(format!("{section} is not a config section of {device}"));
    let entry = names(&m.vendor)
        .into_iter()
        .find(|n| *n == section)
        .and_then(|n| m.section(n))
        .ok_or_else(not_here)?;
    let (file, text) = read(src, m, entry)?.ok_or_else(not_here)?;
    let total = count(&text);
    let end = last
        .min(first.saturating_add(MAX_CONFIG_LINES - 1))
        .min(total);
    let lines: Vec<SourceLineJson> = (first..=end)
        .zip(text.lines().skip((first - 1) as usize))
        .map(|(number, l)| SourceLineJson {
            number,
            text: l.to_string(),
        })
        .collect();
    Ok(ConfigTextOut {
        rsim_json: VERSION,
        kind: "config_text".into(),
        topology: topology.to_string(),
        twin: twin.identity.clone(),
        config: ConfigTextJson {
            device: device.to_string(),
            section: section.to_string(),
            file,
            format: format_of(entry.format),
            total_lines: total,
            first_line: first,
            last_line: last,
            lines,
            next_line: (first <= end && end < total).then_some(end.saturating_add(1)),
        },
    })
}
