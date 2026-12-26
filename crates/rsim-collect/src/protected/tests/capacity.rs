//! Explicit synthetic job. Output contains measurements and cardinalities only.
use super::*;
use rsim_store::{MAC_TABLE, codec::WRAP_LENGTH, parts};
use std::time::Instant;

struct Endpoints;
impl Extract for Endpoints {
    fn table(&self) -> &'static rsim_store::TableSchema {
        &MAC_TABLE
    }
    fn rows(&self, bytes: &[u8]) -> std::result::Result<Vec<rsim_store::Row>, String> {
        use rsim_store::Cell::*;
        Ok(std::str::from_utf8(bytes)
            .map_err(|_| "invalid synthetic MAC".to_owned())?
            .lines()
            .map(|mac| {
                vec![
                    U64(20),
                    Str(mac.into()),
                    Str("port1".into()),
                    Str("dynamic".into()),
                ]
            })
            .collect())
    }
}
fn mac(router: usize, port: usize, changed: bool) -> String {
    format!(
        "02:00:{:02x}:{:02x}:{:02x}:{:02x}",
        router >> 8,
        router & 255,
        port,
        usize::from(changed)
    )
}

struct ReadMeter<S> {
    source: S,
    bytes: Cell<u64>,
    opens: Cell<u64>,
}
impl<S: parts::Source> parts::Source for ReadMeter<S> {
    fn check(&self) -> parts::Result<()> {
        self.source.check()
    }
    fn generation(&self, id: Digest) -> parts::Result<Generation<'_>> {
        self.opens.set(self.opens.get() + 1);
        self.source.generation(id)
    }
    fn read(&self, r: &Reference, p: &mut [u8], w: &mut [u8; WRAP_LENGTH]) -> parts::Result<()> {
        self.source.read(r, p, w)?;
        self.bytes
            .set(self.bytes.get() + (p.len() + w.len()) as u64);
        Ok(())
    }
}
fn measure(f: &Fixture, parent: &StagedGraph, step: u64) -> (Option<StagedGraph>, u64) {
    let start = Instant::now();
    let time_ms = 1000 * step;
    let mut cycle = Assembly::new(
        &f.store,
        parent,
        f,
        &f.policy,
        Config {
            generation: DATA,
            index: INDEX,
            writer_epoch: 1,
            recovery_epoch: 1,
            inventory_version: 1,
            time_ms,
            history_days: rsim_inventory::DEFAULT_HISTORY_DAYS,
            max_capture_bytes: 1 << 20,
            rows_per_part: 1024,
            rules: Rules {
                classifier: [1; 32],
                extractor: [2; 32],
            },
        },
    )
    .unwrap();
    for (i, d) in f.devices.iter().enumerate() {
        let changed = step == 3 && i == 0;
        let capture = (step != 3 || changed).then(|| {
            let bytes = (0..5)
                .map(|p| mac(i, p, changed))
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes();
            (
                Capture {
                    device: d.clone(),
                    collected_at: time_ms,
                    sections: vec![RawSection {
                        spec: SectionSpec {
                            name: "macs",
                            command: "show mac table".into(),
                            class: Class::Observation,
                            format: Format::Text,
                            volatile: &[],
                            keep: &[],
                            optional: false,
                            extracts: &[&Endpoints],
                        },
                        result: Ok(bytes),
                    }],
                },
                false,
            )
        });
        cycle.apply(d, capture).unwrap();
    }
    let result = cycle.finish(signer(&f.publication)).unwrap();
    (result, start.elapsed().as_micros() as u64)
}

fn files(path: &std::path::Path) -> (u64, u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let mut counts = (0, 0, 0);
    for entry in std::fs::read_dir(path).unwrap() {
        let e = entry.unwrap();
        let stat = e.metadata().unwrap();
        if stat.is_dir() {
            let (n, used, allocated) = files(&e.path());
            counts.0 += n;
            counts.1 += used;
            counts.2 += allocated;
        } else {
            assert!(stat.is_file());
            counts.0 += 1;
            counts.1 += stat.len();
            counts.2 += stat.blocks() * 512;
        }
    }
    counts
}

#[test]
#[ignore = "explicit capacity job with an installed decoder"]
fn protected_router_estate() {
    let routers = 10_000;
    let mut f = Fixture::new();
    f.devices = (0..routers)
        .map(|i| {
            let mut d = f.devices[0].clone();
            d.id = format!("r{i:05}");
            d.address = format!("10.200.{}.{}:443", i / 250, i % 250 + 1);
            d
        })
        .collect();
    f.policy = Policy::new(
        1,
        f.devices
            .iter()
            .map(|d| {
                (
                    d.id.clone(),
                    Approval {
                        endpoint: Approval::endpoint(d),
                        aliases: vec![format!("{}.example", d.id)],
                        ha: HaSetting::None,
                        ca: Some([10; 32]),
                        pins: BTreeMap::from([(
                            (PinKind::Tls, d.address.clone()),
                            "ab".repeat(32),
                        )]),
                        host_key: None,
                        history: [8; 32],
                    },
                )
            })
            .collect(),
    )
    .unwrap();
    let pool = Budget::new(640 << 20, 64 << 20, 1).unwrap();
    let binary = std::env::var_os("RSIM_TEST_TABLE_DECODER").unwrap();
    f.decoder = Some((
        pool.request(512 << 20).unwrap(),
        Decoder::installed(binary.into()).unwrap(),
    ));
    let start = f.empty();
    let mut trust = *start.trust();
    trust.max_objects = 262144;
    trust.max_bytes = 1 << 30;
    let genesis = f
        .store
        .verify(&trust, &f, 0, start.descriptor().digest())
        .unwrap();
    let (full, full_us) = measure(&f, &genesis, 1);
    let full = full.unwrap();
    let (unchanged, unchanged_us) = measure(&f, &full, 2);
    assert!(unchanged.is_none());
    let (updated, incremental_us) = measure(&f, &full, 3);
    let updated = updated.unwrap();
    let start = Instant::now();
    let cold = Store::open(f._root.path()).unwrap();
    let graph = cold
        .verify(&trust, &f, 2, updated.descriptor().digest())
        .unwrap();
    let observations = cold.observations(&graph, &f, 1).unwrap();
    assert_eq!(observations.len(), routers);
    let first = cold.table_page(&graph, &f, 0, MAC_TABLE.name).unwrap();
    assert_eq!(first.rows, 50_000);
    assert_eq!(first.parts.len(), 50_000usize.div_ceil(1024));
    let next = cold.table_page(&graph, &f, 1, MAC_TABLE.name).unwrap();
    assert_eq!(next.rows, 5);
    let cold_us = start.elapsed().as_micros() as u64;
    let (request, decoder) = f.table_reader().unwrap();
    let reader = ReadMeter {
        source: cold.table_source(&graph, &f),
        bytes: Cell::new(0),
        opens: Cell::new(0),
    };
    let mut samples = Vec::new();
    for i in [0, 1, 204, 205, 4095, 4096, 8191, 9999]
        .into_iter()
        .cycle()
        .take(24)
    {
        let range = &observations[&f.devices[i].id].manifest.tables[MAC_TABLE.name];
        assert_eq!(range.rows, 5);
        assert_eq!(range.cycle, u64::from(i == 0));
        let page = if i == 0 { &next } else { &first };
        let start = Instant::now();
        let data = request
            .read(decoder, &reader, page, &MAC_TABLE, range)
            .unwrap();
        let micros = start.elapsed().as_micros() as u64;
        let mut row = 0;
        for batch in data {
            let values = batch
                .column_by_name("mac")
                .unwrap()
                .as_any()
                .downcast_ref::<arrow_array::StringArray>()
                .unwrap();
            for j in 0..batch.num_rows() {
                assert_eq!(values.value(j), mac(i, row, i == 0));
                row += 1;
            }
        }
        assert_eq!(row, 5);
        let opens = reader.opens.replace(0);
        assert_eq!(
            opens,
            page.select(MAC_TABLE.name, range).unwrap().len() as u64
        );
        samples
            .push(serde_json::json!({"us":micros,"bytes":reader.bytes.replace(0),"parts":opens}));
    }
    assert_eq!(pool.used(), 0);
    let (objects, bytes, allocated) = files(f._root.path());
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let peak_kib = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u64>()
        .unwrap();
    println!(
        "RSIM_STORE_SAMPLE {}",
        serde_json::json!({"version":1,"routers":routers,"endpoints":50_000,"files":objects,
 "store_bytes":bytes,"allocated_bytes":allocated,"peak_process_bytes":peak_kib*1024,"table_budget_bytes":640<<20,
 "request_limit_bytes":512<<20,"full_us":full_us,"unchanged_us":unchanged_us,"incremental_us":incremental_us,
 "cold_open_us":cold_us,"full_parts":first.parts.len(),"changed_parts":next.parts.len(),"sparse":samples})
    );
}
