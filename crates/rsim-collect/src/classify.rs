use std::collections::{BTreeMap, BTreeSet};

use rsim_store::{
    Class, DeviceManifest, Hash, Keys, Row, SectionEntry, SectionStatus, change_hash_kept,
};

use crate::{Capture, Device};

/// The result of the classify and hash stage for one device.
#[derive(Clone, Debug)]
pub struct Classified {
    pub device: Device,
    pub collected_at: u64,
    /// The sections of the new device manifest.
    pub sections: Vec<SectionEntry>,
    /// The raw bytes to store, by section index. The entry of each of these
    /// sections names the blob of the bytes.
    pub blobs: Vec<(usize, Vec<u8>)>,
    /// The new rows of each table: the section index and the rows of that
    /// section. A table that is not in the map keeps its rows.
    pub tables: BTreeMap<String, Vec<(usize, Vec<Row>)>>,
    /// The classes of the sections with a new change hash. A section that
    /// differs only in its volatile parts is stored, but its class is not
    /// changed.
    pub changed: BTreeSet<Class>,
    /// True if each section failed.
    pub failed: bool,
    /// The sections that an extract could not change into rows, with the
    /// error. Such a section is a failed read.
    pub extract_errors: Vec<(String, String)>,
}

/// Compares a capture with the previous manifest of the device.
///
/// - A section with the change hash of the previous manifest keeps its
///   entry, unless the collection is forced.
/// - A volatile section with a previous entry keeps it, unless the
///   collection is forced.
/// - Each extract of a section with a new entry reads the new bytes. If an
///   extract fails, the read of the section failed.
/// - A failed read keeps the previous blob and marks it old. An absent
///   section stays absent when the transport fails.
/// - An optional section that the device does not have is absent. A change
///   to or from absent changes the class of the section.
/// - If a section of a table has a new blob or loses its blob, all sections
///   of that table give their rows again. A section with a retained blob
///   gives the rows of that blob, which `old_bytes` reads. An extract
///   failure excludes just that contributor. If the reader has no bytes
///   for the blob the table keeps its rows and the error is reported.
pub fn classify(
    keys: &Keys,
    capture: &Capture,
    prev: Option<&DeviceManifest>,
    forced: bool,
    old_bytes: &dyn Fn(&Hash) -> Option<Vec<u8>>,
) -> Classified {
    let mut blobs = Vec::new();
    let mut out = classify_with_reader(
        keys,
        capture,
        prev,
        forced,
        &|h| Ok::<_, std::convert::Infallible>(old_bytes(h)),
        &mut |i, bytes| {
            blobs.push((i, bytes.to_owned()));
            Ok(())
        },
    )
    .unwrap_or_else(|never| match never {});
    out.blobs = blobs;
    out
}

/// A failed controller read can carry an empty data array with HTTP 200.
/// Check every endpoint before either hashing the body or deriving rows.
fn validate_unifi_section(section: &str, bytes: &[u8]) -> Result<(), String> {
    let invalid = || format!("invalid UniFi response for {section}");
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let rows = rsim_store::transport::unifi_rows(&value).ok_or_else(invalid)?;
    if rows.iter().all(serde_json::Value::is_object) {
        Ok(())
    } else {
        Err(invalid())
    }
}

pub(crate) fn classify_with_reader<E>(
    keys: &Keys,
    capture: &Capture,
    prev: Option<&DeviceManifest>,
    forced: bool,
    old_bytes: &impl Fn(&Hash) -> Result<Option<Vec<u8>>, E>,
    put: &mut impl FnMut(usize, &[u8]) -> Result<(), E>,
) -> Result<Classified, E> {
    classify_sections(keys, capture, prev, forced, old_bytes, put, |bytes| {
        Ok(std::borrow::Cow::Borrowed(bytes))
    })
}

/// Consume resident sections in order or restore just the section being
/// classified. Keep section metadata for the shared-table pass.
pub(crate) fn classify_owned<E>(
    keys: &Keys,
    mut capture: Capture,
    prev: Option<&DeviceManifest>,
    forced: bool,
    old_bytes: &impl Fn(&Hash) -> Result<Option<Vec<u8>>, E>,
    put: &mut impl FnMut(usize, &[u8]) -> Result<(), E>,
    mut restore: impl FnMut(Vec<u8>) -> Result<Vec<u8>, E>,
) -> Result<Classified, E> {
    let mut bodies = capture
        .sections
        .iter_mut()
        .filter_map(|s| s.result.as_mut().ok())
        .map(std::mem::take)
        .collect::<Vec<_>>()
        .into_iter();
    classify_sections(keys, &capture, prev, forced, old_bytes, put, |_| {
        let bytes = bodies.next().expect("one body per successful section");
        restore(bytes).map(std::borrow::Cow::Owned)
    })
}

fn classify_sections<'a, E>(
    keys: &Keys,
    capture: &'a Capture,
    prev: Option<&DeviceManifest>,
    forced: bool,
    old_bytes: &impl Fn(&Hash) -> Result<Option<Vec<u8>>, E>,
    put: &mut impl FnMut(usize, &[u8]) -> Result<(), E>,
    mut load: impl FnMut(&'a [u8]) -> Result<std::borrow::Cow<'a, [u8]>, E>,
) -> Result<Classified, E> {
    let prev = prev.filter(|m| capture.device.owns(m));
    let mut out = Classified {
        device: capture.device.clone(),
        collected_at: capture.collected_at,
        sections: Vec::new(),
        blobs: Vec::new(),
        tables: BTreeMap::new(),
        changed: BTreeSet::new(),
        failed: capture.failed(),
        extract_errors: Vec::new(),
    };
    // The rows of the new bytes of each section and table.
    let mut new_rows: BTreeMap<(usize, &str), Vec<Row>> = BTreeMap::new();
    let mut refresh = Vec::new();
    // The store cannot inherit unscoped tables when we first persist a
    // selector. Rebuild only this device's contributors from their scoped
    // blobs, including unchanged sections proven by the legacy commands.
    if capture.device.console_site().is_some() && prev.is_some_and(|m| m.console_site.is_none()) {
        refresh.extend(0..capture.sections.len());
    }
    for (i, raw) in capture.sections.iter().enumerate() {
        let spec = &raw.spec;
        let old = prev.and_then(|m| m.section(spec.name));
        if raw.absent() {
            let reason = raw.result.as_ref().err().map(|e| e.to_string());
            let entry = match old {
                Some(o) if matches!(o.status, SectionStatus::Absent { .. }) => o.clone(),
                _ => {
                    out.changed.insert(spec.class);
                    SectionEntry {
                        name: spec.name.to_string(),
                        command: spec.command.clone(),
                        class: spec.class,
                        format: spec.format,
                        change_hash: None,
                        blob: None,
                        status: SectionStatus::Absent {
                            reason: reason.unwrap_or_default(),
                        },
                        collected_at: Some(capture.collected_at),
                    }
                }
            };
            out.sections.push(entry);
            continue;
        }
        let body = match &raw.result {
            Ok(bytes) => Ok(load(bytes)?),
            Err(error) => Err(error),
        };
        // NX-OS clears the keep list for malformed routing and MAC tables. A retained
        // hash can belong to the same malformed bytes.
        let old = old.filter(|entry| {
            !(capture.device.vendor == crate::Vendor::Nxos
                && matches!(spec.name, "rib" | "rib_ipv6" | "mac_table")
                && spec.keep.is_empty()
                && entry.change_hash.is_some()
                && body
                    .as_ref()
                    .is_ok_and(|b| entry.blob == Some(keys.hash(b))))
        });
        let keeps = |o: &SectionEntry, hash: Hash| {
            !matches!(
                spec.name,
                rsim_store::transport::WIREGUARD | rsim_store::transport::WIREGUARD_STATS
            ) && o.blob.is_some()
                && !forced
                && (o.change_hash == Some(hash)
                    || (spec.class == Class::Volatile && o.change_hash.is_some()))
        };
        // An incomplete extract has a blob for ingestion but no reusable hash.
        let mut partial = false;
        let read = body
            .as_ref()
            .map_err(|e| e.to_string())
            .and_then(|b| {
                if capture.device.vendor == crate::Vendor::Unifi {
                    validate_unifi_section(spec.name, b)?;
                }
                #[cfg(feature = "vyos")]
                if capture.device.vendor == crate::Vendor::Vyos && spec.name == "neighbours" {
                    return crate::vyos::neighbour_hash(keys, b).map(|h| (b, h, true));
                }
                #[cfg(feature = "velocloud")]
                if capture.device.vendor == crate::Vendor::Velocloud && spec.name == "edge_modules"
                {
                    return crate::velocloud::module_hash(keys, b).map(|h| (b, h, true));
                }
                let h = change_hash_kept(keys, spec.format, b, spec.volatile, spec.keep)
                    .map_err(|e| format!("the reply is not valid: {e}"))?;
                #[cfg(feature = "ssh")]
                let h = crate::ospf::instance_hash(keys, spec, b, h)?;
                #[cfg(feature = "ssh")]
                let h = crate::bgp::summary_hash(keys, capture.device.vendor, spec.name, b, h);
                // Recheck affected captures even if the device returns the same bytes.
                #[cfg(feature = "vyos")]
                let versioned = capture.device.vendor == crate::Vendor::Vyos
                    && crate::vyos::needs_refresh(spec.name, b);
                #[cfg(not(feature = "vyos"))]
                let versioned = false;
                let version = if versioned {
                    Some("vyos:validated-extract-v2")
                } else if capture.device.vendor == crate::Vendor::Nxos && spec.name == "interfaces"
                {
                    Some("nxos:links-v2")
                } else {
                    None
                };
                let h = version.map_or(h, |v| keys.hash(format!("{v}:{h}").as_bytes()));
                Ok((b, h, version.is_some()))
            })
            .and_then(|(b, h, versioned)| {
                if old.is_some_and(|o| keeps(o, h)) {
                    return Ok((b, h, None));
                }
                let blob = keys.hash(b);
                if let Some(o) = old.filter(|o| o.blob == Some(blob) && o.change_hash.is_some()) {
                    if !versioned || o.change_hash == Some(h) {
                        return Ok((b, h, Some(blob)));
                    }
                    refresh.push(i);
                }
                let mut errors = Vec::new();
                for extract in spec.extracts {
                    let table = extract.table().name;
                    match extract.rows(b) {
                        Ok(rows) => {
                            new_rows.insert((i, table), rows);
                        }
                        Err(e) => {
                            let detail = format!("{table}: {e}");
                            if let Some(rows) = extract.partial_rows(b) {
                                partial = true;
                                out.extract_errors.push((spec.name.to_string(), detail));
                                new_rows.insert((i, table), rows);
                            } else {
                                errors.push(detail);
                            }
                        }
                    }
                }
                if errors.is_empty() {
                    if partial && !forced && old.and_then(|o| o.blob) == Some(blob) {
                        return Ok((b, h, None));
                    }
                    return Ok((b, h, Some(blob)));
                }
                let error = format!("the reply is not valid: {}", errors.join("; "));
                out.extract_errors
                    .extend(errors.into_iter().map(|e| (spec.name.to_string(), e)));
                Err(error)
            });
        #[cfg(feature = "ssh")]
        let kept = matches!(&read, Ok((_, _, None)));
        let entry = match read {
            Err(error) => match old {
                Some(o) if o.blob.is_some() => SectionEntry {
                    status: SectionStatus::Old { error },
                    ..o.clone()
                },
                Some(o)
                    if raw.result.is_err() && matches!(o.status, SectionStatus::Absent { .. }) =>
                {
                    o.clone()
                }
                _ => SectionEntry {
                    name: spec.name.to_string(),
                    command: spec.command.clone(),
                    class: spec.class,
                    format: spec.format,
                    change_hash: None,
                    blob: None,
                    status: SectionStatus::Missing { error },
                    collected_at: None,
                },
            },
            Ok((bytes, hash, blob)) => match blob {
                None => {
                    let o = old.expect("a kept section has a previous entry");
                    if o.status == SectionStatus::Fresh {
                        o.clone()
                    } else {
                        SectionEntry {
                            status: SectionStatus::Fresh,
                            collected_at: Some(capture.collected_at),
                            ..o.clone()
                        }
                    }
                }
                Some(blob) => {
                    if old.and_then(|o| o.blob) != Some(blob) {
                        put(i, bytes)?;
                        // A streaming sink releases the payload immediately.
                        // Table membership depends on the section, not the sink.
                        refresh.push(i);
                    } else if !partial && old.is_some_and(|o| o.change_hash.is_none()) {
                        // The last extract omitted rows, even though its bytes match.
                        refresh.push(i);
                    }
                    if old.and_then(|o| o.change_hash) != Some(hash) {
                        out.changed.insert(spec.class);
                    }
                    SectionEntry {
                        name: spec.name.to_string(),
                        command: spec.command.clone(),
                        class: spec.class,
                        format: spec.format,
                        change_hash: (!partial).then_some(hash),
                        blob: Some(blob),
                        status: SectionStatus::Fresh,
                        collected_at: Some(capture.collected_at),
                    }
                }
            },
        };
        // A peer may need this report's age to compare two copies.
        // The owned scheduler path defers only a locally suppressed
        // external observation, never a table contributor. The ordinary
        // classifier still returns exactly its own blob writes.
        #[cfg(feature = "ssh")]
        if kept
            && crate::ospf::peers::external(spec.name)
            && entry.status == SectionStatus::Fresh
            && let Ok(std::borrow::Cow::Owned(bytes)) = body
            && entry.blob != Some(keys.hash(&bytes))
        {
            debug_assert!(spec.extracts.is_empty());
            out.blobs.push((i, bytes));
        }
        // A legacy table can already contain a withdrawn route if a
        // retained section failed extraction. Recheck it on the first
        // full collection even when no contributor supplied new bytes.
        #[cfg(feature = "vyos")]
        if forced
            && capture.device.vendor == crate::Vendor::Vyos
            && matches!(spec.name, "routes_ipv4" | "routes_ipv6")
            && matches!(entry.status, SectionStatus::Old { .. })
            && entry.change_hash.is_some()
            && let Some(blob) = &entry.blob
            && let Some(bytes) = old_bytes(blob)?
            && crate::vyos::needs_refresh(spec.name, &bytes)
        {
            refresh.push(i);
        }
        out.sections.push(entry);
    }

    // Rebuild every part of a shared table when its blobs or their
    // interpretation change.
    let lost_blob = capture.sections.iter().enumerate().filter(|(i, raw)| {
        out.sections[*i].blob.is_none()
            && prev
                .and_then(|m| m.section(raw.spec.name))
                .is_some_and(|o| o.blob.is_some())
    });
    let changed_tables: BTreeSet<&str> = refresh
        .into_iter()
        .chain(lost_blob.map(|(i, _)| i))
        .flat_map(|i| capture.sections[i].spec.extracts)
        .map(|e| e.table().name)
        .collect();
    for t in &changed_tables {
        out.tables.insert(t.to_string(), Vec::new());
    }
    let mut unavailable_tables = BTreeSet::new();
    for (i, raw) in capture.sections.iter().enumerate() {
        for extract in raw.spec.extracts {
            let table = extract.table().name;
            if !changed_tables.contains(table) {
                continue;
            }
            let entry = &mut out.sections[i];
            if entry.status == SectionStatus::Fresh
                && let Some(rows) = new_rows.remove(&(i, table))
            {
                out.tables
                    .get_mut(table)
                    .expect("each changed table has an entry")
                    .push((i, rows));
                continue;
            }
            let Some(blob) = &entry.blob else {
                continue;
            };
            let Some(bytes) = old_bytes(blob)? else {
                unavailable_tables.insert(table);
                out.extract_errors.push((
                    raw.spec.name.to_string(),
                    format!("{table}: the retained blob {blob} is unavailable"),
                ));
                continue;
            };
            match extract
                .rows(&bytes)
                .or_else(|e| extract.partial_rows(&bytes).ok_or(e))
            {
                Ok(rows) => out
                    .tables
                    .entry(table.to_string())
                    .or_default()
                    .push((i, rows)),
                Err(e) => {
                    // This blob cannot supply rows under the current rules.
                    // Preserve its time and bytes, and retry even if the
                    // next capture has the same change hash.
                    entry.change_hash = None;
                    if entry.status == SectionStatus::Fresh {
                        entry.status = SectionStatus::Old {
                            error: format!("the retained reply is not valid: {table}: {e}"),
                        };
                    }
                    out.extract_errors
                        .push((raw.spec.name.to_string(), format!("{table}: {e}")));
                }
            }
        }
    }
    // The pipeline propagates a storage error before publication.
    for t in unavailable_tables {
        out.tables.remove(t);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Extract, RawSection, SectionSpec, Vendor};
    use rsim_store::Format;

    fn capture(bytes: &[u8]) -> Capture {
        Capture {
            device: Device {
                id: "r1".into(),
                vendor: Vendor::Vyos,
                address: "192.0.2.1".into(),
                credential: "lab".into(),
                site: None,
                capture_bgp: Default::default(),
                route: Default::default(),
                interval: crate::DEFAULT_INTERVAL,
            },
            collected_at: 5,
            sections: vec![RawSection {
                spec: SectionSpec {
                    name: "counters",
                    command: "show counters".into(),
                    class: Class::Volatile,
                    format: Format::Text,
                    volatile: &[],
                    extracts: &[],
                    keep: &[],
                    optional: false,
                },
                result: Ok(bytes.to_vec()),
            }],
        }
    }

    fn manifest(c: &Classified) -> DeviceManifest {
        DeviceManifest {
            device: "r1".into(),
            vendor: "vyos".into(),
            collected_at: 1,
            sections: c.sections.clone(),
            tables: BTreeMap::new(),
            management_address: None,
            console_site: None,
            ssh_host_key: None,
            other_names: Vec::new(),
            ha: rsim_store::HaSetting::None,
            capture_bgp: Some(c.device.capture_bgp),
        }
    }

    #[cfg(feature = "vyos")]
    #[test]
    fn neighbour_changes_follow_both_router_resolution_and_station_confirmation() {
        use serde_json::json;
        let keys = Keys::new([1; 32], [2; 32]);
        let spec = crate::vyos::sections()
            .into_iter()
            .find(|s| s.name == "neighbours")
            .unwrap();
        let cases = [
            (Some(json!(["REACHABLE"])), (true, true)),
            (Some(json!(["STALE"])), (true, true)),
            (Some(json!(["DELAY"])), (true, true)),
            (Some(json!(["PROBE"])), (true, true)),
            (Some(json!(["PERMANENT"])), (true, true)),
            (Some(json!(["FAILED"])), (false, false)),
            (Some(json!(["INCOMPLETE"])), (false, false)),
            (Some(json!(["STALE", "FAILED"])), (false, false)),
            (None, (true, false)),
            (Some(json!("FAILED")), (true, false)),
            (Some(json!([{}])), (true, false)),
            (Some(json!(["REACHABLE", "PROBE"])), (true, false)),
            (Some(json!(["NOARP"])), (true, false)),
        ]
        .map(|(state, usage)| {
            let mut rows = json!([{"dev":"eth0","dst":"192.0.2.10","lladdr":"00:00:5e:00:53:10"}]);
            if let Some(state) = state {
                rows[0]["state"] = state;
            }
            let mut input = capture(&serde_json::to_vec(&rows).unwrap());
            input.sections[0].spec = spec.clone();
            (input, usage)
        });
        for (before, from) in &cases {
            let first = classify(&keys, before, None, false, &|_| None);
            let mut prev = manifest(&first);
            for (after, to) in &cases {
                let ordinary = classify(&keys, after, Some(&prev), false, &|_| None);
                let forced = classify(&keys, after, Some(&prev), true, &|_| None);
                assert_eq!(ordinary.changed, forced.changed);
                assert_eq!(
                    ordinary.sections[0].change_hash,
                    forced.sections[0].change_hash
                );
                if from == to {
                    assert!(ordinary.tables.is_empty() && ordinary.changed.is_empty());
                    assert_eq!(ordinary.sections, prev.sections);
                } else {
                    assert_eq!(ordinary.changed, BTreeSet::from([Class::Observation]));
                    assert_eq!(ordinary.tables, forced.tables);
                    assert_eq!(ordinary.sections, forced.sections);
                    assert_ne!(ordinary.sections[0].blob, prev.sections[0].blob);
                }
            }
            let bytes = before.sections[0].result.as_ref().unwrap();
            prev.sections[0].change_hash =
                Some(rsim_store::change_hash(&keys, spec.format, bytes, &["/*/state"]).unwrap());
            let upgrade = classify(&keys, before, Some(&prev), false, &|_| None);
            assert_eq!(upgrade.tables, first.tables);
            assert_eq!(upgrade.sections, first.sections);
            assert!(upgrade.blobs.is_empty());
        }
    }

    #[cfg(feature = "vyos")]
    #[test]
    fn a_retained_route_blob_with_a_non_string_gateway_refreshes_once() {
        let keys = Keys::new([1; 32], [2; 32]);
        let none = |_: &Hash| None;
        let bytes = br#"{"default":{"2001:db8::9/128":[{"selected":true,
            "nexthops":[{"interfaceName":"eth1","ip":true}]}]}}"#;
        let mut c = capture(bytes);
        let spec = crate::vyos::sections()
            .into_iter()
            .find(|s| s.name == "routes_ipv6")
            .unwrap();
        let original = |bytes: &[u8]| {
            change_hash_kept(&keys, spec.format, bytes, spec.volatile, spec.keep).unwrap()
        };
        c.sections[0].spec = spec.clone();
        let mut old = manifest(&classify(&keys, &c, None, false, &none));
        old.sections[0].change_hash = Some(original(bytes));

        let refreshed = classify(&keys, &c, Some(&old), false, &none);
        assert_eq!(refreshed.changed, BTreeSet::from([Class::Observation]));
        assert_eq!(refreshed.sections[0].blob, old.sections[0].blob);
        assert!(refreshed.blobs.is_empty());
        assert_eq!(
            refreshed.tables["routes"][0].1[0][6],
            rsim_store::Cell::Str("invalid gateway type".into())
        );
        let current = manifest(&refreshed);
        let same = classify(&keys, &c, Some(&current), false, &none);
        assert_eq!(same.sections, current.sections);
        assert!(same.changed.is_empty() && same.tables.is_empty() && same.blobs.is_empty());

        let valid = br#"{"default":{"2001:db8::9/128":[{"selected":true,
            "nexthops":[{"interfaceName":"eth1","ip":"2001:db8::1"}]}]}}"#;
        c.sections[0].result = Ok(valid.to_vec());
        let healthy = classify(&keys, &c, None, false, &none);
        assert_eq!(healthy.sections[0].change_hash, Some(original(valid)));
    }

    #[test]
    fn a_volatile_section_is_stored_first_and_then_only_when_forced() {
        let keys = Keys::new([1; 32], [2; 32]);
        let none = |_: &Hash| None;
        // With no previous entry, the section is stored.
        let first = classify(&keys, &capture(b"rx 1\n"), None, false, &none);
        assert_eq!(first.blobs.len(), 1);
        assert_eq!(first.changed, BTreeSet::from([Class::Volatile]));
        let prev = manifest(&first);
        // A new value is not stored, and the entry stays.
        let later = classify(&keys, &capture(b"rx 9\n"), Some(&prev), false, &none);
        assert!(later.blobs.is_empty());
        assert!(later.changed.is_empty());
        assert_eq!(later.sections, prev.sections);
        // A forced collection stores the new value.
        let forced = classify(&keys, &capture(b"rx 9\n"), Some(&prev), true, &none);
        assert_eq!(forced.blobs.len(), 1);
        assert_eq!(forced.changed, BTreeSet::from([Class::Volatile]));
        assert_eq!(forced.sections[0].blob, Some(keys.hash(b"rx 9\n")));
        assert_eq!(forced.sections[0].collected_at, Some(5));
    }

    /// One row for each line `<interface> <mbps>`. Any other line is an
    /// error.
    struct Speeds;

    impl Extract for Speeds {
        fn table(&self) -> &'static rsim_store::TableSchema {
            &rsim_store::LINK_SPEEDS
        }
        fn rows(&self, bytes: &[u8]) -> Result<Vec<Row>, String> {
            String::from_utf8_lossy(bytes)
                .lines()
                .map(|l| match l.split_once(' ') {
                    Some((i, m)) => Ok(vec![
                        rsim_store::Cell::Str(i.into()),
                        rsim_store::Cell::U64(m.parse().map_err(|_| format!("bad line {l}"))?),
                        rsim_store::Cell::Null,
                    ]),
                    None => Err(format!("bad line {l}")),
                })
                .collect()
        }
    }

    const SPEEDS: &[&dyn Extract] = &[&Speeds];

    fn observed(
        name: &'static str,
        optional: bool,
        extracts: &'static [&'static dyn Extract],
        result: Result<&[u8], crate::TransportError>,
    ) -> RawSection {
        RawSection {
            spec: SectionSpec {
                name,
                command: format!("show {name}"),
                class: Class::Observation,
                format: Format::Text,
                volatile: &[],
                extracts,
                keep: &[],
                optional,
            },
            result: result.map(<[u8]>::to_vec),
        }
    }

    fn sections(sections: Vec<RawSection>) -> Capture {
        Capture {
            sections,
            ..capture(b"")
        }
    }

    /// The bytes of each blob that a list of results stored.
    fn blobs(keys: &Keys, results: &[&Classified]) -> BTreeMap<Hash, Vec<u8>> {
        results
            .iter()
            .flat_map(|c| c.blobs.iter())
            .map(|(_, b)| (keys.hash(b), b.clone()))
            .collect()
    }

    fn table_rows(c: &Classified) -> Vec<(String, Vec<String>)> {
        c.tables["link_speeds"]
            .iter()
            .map(|(i, rows)| {
                (
                    c.sections[*i].name.clone(),
                    rows.iter()
                        .map(|r| match &r[0] {
                            rsim_store::Cell::Str(s) => s.clone(),
                            _ => String::new(),
                        })
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn streaming_blobs_rebuilds_every_table_and_keeps_source_order() {
        let keys = Keys::new([1; 32], [2; 32]);
        let input = sections(vec![
            observed("a", false, SPEEDS, Ok(b"eth0 1")),
            observed("b", false, SPEEDS, Ok(b"eth1 2")),
        ]);
        let mut writes = Vec::new();
        let streamed = classify_with_reader(
            &keys,
            &input,
            None,
            false,
            &|_| Ok::<_, ()>(None),
            &mut |i, bytes| {
                writes.push((i, keys.hash(bytes)));
                Ok(())
            },
        )
        .unwrap();
        assert!(streamed.blobs.is_empty());
        assert_eq!(
            writes,
            [(0, keys.hash(b"eth0 1")), (1, keys.hash(b"eth1 2"))]
        );
        assert_eq!(
            table_rows(&streamed),
            [
                ("a".into(), vec!["eth0".into()]),
                ("b".into(), vec!["eth1".into()])
            ]
        );
        let reference = classify(&keys, &input, None, false, &|_| None);
        assert_eq!(streamed.tables, reference.tables);
        assert_eq!(streamed.sections, reference.sections);
        let same = classify_with_reader(
            &keys,
            &input,
            Some(&manifest(&streamed)),
            false,
            &|_| Ok::<_, ()>(None),
            &mut |_, _| panic!("unchanged input has no blob write"),
        )
        .unwrap();
        assert!(same.tables.is_empty());
    }

    #[test]
    fn an_extract_error_is_a_failed_read_of_its_section() {
        let keys = Keys::new([1; 32], [2; 32]);
        let first = classify(
            &keys,
            &sections(vec![
                observed("a", false, SPEEDS, Ok(b"eth0 1")),
                observed("b", false, SPEEDS, Ok(b"eth1 2")),
            ]),
            None,
            false,
            &|_| None,
        );
        assert!(first.extract_errors.is_empty());
        let m1 = manifest(&first);
        // Section a changes, and section b gives bytes that its extract
        // cannot read.
        let bad = sections(vec![
            observed("a", false, SPEEDS, Ok(b"eth0 5\neth2 5")),
            observed("b", false, SPEEDS, Ok(b"not a speed")),
        ]);
        let stored = blobs(&keys, &[&first]);
        let old = |h: &Hash| stored.get(h).cloned();
        let second = classify(&keys, &bad, Some(&m1), false, &old);
        assert_eq!(second.extract_errors.len(), 1, "{second:?}");
        assert_eq!(second.extract_errors[0].0, "b");
        assert!(matches!(
            second.sections[1].status,
            SectionStatus::Old { .. }
        ));
        assert_eq!(second.sections[1].blob, m1.sections[1].blob);
        assert_eq!(second.sections[1].change_hash, m1.sections[1].change_hash);
        assert_eq!(second.blobs.len(), 1);
        assert_eq!(second.sections[0].status, SectionStatus::Fresh);
        // The table has the new rows of a and the rows of the old blob of b.
        assert_eq!(
            table_rows(&second),
            vec![
                ("a".into(), vec!["eth0".into(), "eth2".into()]),
                ("b".into(), vec!["eth1".into()]),
            ]
        );
        // The same bytes in the next cycle are read again and fail again.
        let m2 = manifest(&second);
        let stored = blobs(&keys, &[&first, &second]);
        let old = |h: &Hash| stored.get(h).cloned();
        let third = classify(&keys, &bad, Some(&m2), false, &old);
        assert_eq!(third.extract_errors.len(), 1, "{third:?}");
        assert!(matches!(
            third.sections[1].status,
            SectionStatus::Old { .. }
        ));
        assert_eq!(third.sections[1].blob, m1.sections[1].blob);
        assert!(third.blobs.is_empty());
        assert!(third.changed.is_empty());
    }

    #[test]
    fn a_section_that_becomes_absent_gives_its_table_again() {
        let keys = Keys::new([1; 32], [2; 32]);
        let first = classify(
            &keys,
            &sections(vec![observed("arp", true, SPEEDS, Ok(b"eth0 1"))]),
            None,
            false,
            &|_| None,
        );
        assert_eq!(table_rows(&first).len(), 1);
        let gone = sections(vec![observed(
            "arp",
            true,
            SPEEDS,
            Err(crate::TransportError::NotFound("404".into())),
        )]);
        let second = classify(&keys, &gone, Some(&manifest(&first)), false, &|_| None);
        assert!(matches!(
            second.sections[0].status,
            SectionStatus::Absent { .. }
        ));
        assert_eq!(second.tables.get("link_speeds"), Some(&Vec::new()));
    }

    #[test]
    fn a_failed_read_keeps_an_absent_section_absent() {
        let keys = Keys::new([1; 32], [2; 32]);
        let none = |_: &Hash| None;
        let read = |r: Result<&[u8], crate::TransportError>| {
            sections(vec![
                observed("zones", true, &[], r),
                observed("config", false, &[], Ok(b"x")),
            ])
        };
        let absent = || Err(crate::TransportError::NotFound("404".into()));
        let failed = || Err(crate::TransportError::Timeout);
        let first = classify(&keys, &read(absent()), None, false, &none);
        assert!(first.changed.contains(&Class::Observation));
        let m1 = manifest(&first);
        let second = classify(&keys, &read(failed()), Some(&m1), false, &none);
        assert_eq!(second.sections[0], m1.sections[0]);
        let m2 = manifest(&second);
        let third = classify(&keys, &read(absent()), Some(&m2), false, &none);
        assert!(third.changed.is_empty(), "{third:?}");
        assert_eq!(third.sections[0], m1.sections[0]);
        // A section that is read after the failure is a change.
        let present = classify(&keys, &read(Ok(b"zone a")), Some(&m2), false, &none);
        assert!(present.changed.contains(&Class::Observation));
        // A failed first read and then an absent section is a change.
        let unread = classify(&keys, &read(failed()), None, false, &none);
        assert!(matches!(
            unread.sections[0].status,
            SectionStatus::Missing { .. }
        ));
        let later = classify(
            &keys,
            &read(absent()),
            Some(&manifest(&unread)),
            false,
            &none,
        );
        assert!(later.changed.contains(&Class::Observation));
    }

    #[test]
    fn a_rejected_retained_contributor_is_retried_even_if_its_bytes_match() {
        let keys = Keys::new([1; 32], [2; 32]);
        let mut input = sections(vec![
            observed("a", false, SPEEDS, Ok(b"eth0 1")),
            observed("b", false, SPEEDS, Ok(b"eth1 2")),
        ]);
        input.sections[1].spec.class = Class::Volatile;
        let first = classify(&keys, &input, None, false, &|_| None);
        input.sections[0].result = Ok(Vec::new());
        let reduced = classify(&keys, &input, Some(&manifest(&first)), false, &|_| {
            Some(b"malformed".to_vec())
        });
        assert_eq!(table_rows(&reduced), [("a".into(), vec![])]);
        assert!(matches!(
            reduced.sections[1].status,
            SectionStatus::Old { .. }
        ));
        assert_eq!(reduced.sections[1].change_hash, None);
        let stored = blobs(&keys, &[&first, &reduced]);
        let recovered = classify(&keys, &input, Some(&manifest(&reduced)), false, &|h| {
            stored.get(h).cloned()
        });
        assert_eq!(recovered.sections[1], first.sections[1]);
        assert_eq!(
            table_rows(&recovered),
            [("a".into(), vec![]), ("b".into(), vec!["eth1".into()])]
        );
        assert!(recovered.extract_errors.is_empty());
    }

    #[test]
    fn a_rebuilt_table_uses_the_retained_blob_even_after_a_successful_volatile_read() {
        let keys = Keys::new([1; 32], [2; 32]);
        let mut input = sections(vec![
            observed("a", false, SPEEDS, Ok(b"eth0 1")),
            observed("b", false, SPEEDS, Ok(b"eth1 2")),
        ]);
        input.sections[1].spec.class = Class::Volatile;
        let first = classify(&keys, &input, None, false, &|_| None);
        let prev = manifest(&first);
        let stored = blobs(&keys, &[&first]);
        input.sections[0].result = Ok(b"eth0 3".to_vec());
        input.sections[1].result = Ok(b"eth2 4".to_vec());
        let next = classify(&keys, &input, Some(&prev), false, &|h| {
            stored.get(h).cloned()
        });
        assert_eq!(next.sections[1], prev.sections[1]);
        assert_eq!(table_rows(&next)[1].1, ["eth1"]);
        let missing = classify(&keys, &input, Some(&prev), false, &|_| None);
        assert!(missing.tables.is_empty());
        assert_eq!(missing.extract_errors[0].0, "b");
    }
}
