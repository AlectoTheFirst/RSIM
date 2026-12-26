use arrow_array::{Array, StringArray, UInt64Array};
use rsim_store::{
    ADDRESSES, Cell, Hash, ROUTES, TableRef,
    codec::{
        Generation, ObjectId, Purpose, Reference, Scope, Sealed, TablePage, TablePart, WRAP_LENGTH,
    },
    parts::{Budget, Decoder, Error, InputRow, Request, Result, Source, Stage, StagedPage, Writer},
};
use std::cell::{Cell as Flag, OnceCell, RefCell};
use std::collections::BTreeMap;

const MIB: usize = 1024 * 1024;

#[derive(Default)]
struct Fixture {
    key: OnceCell<[u8; 32]>,
    objects: BTreeMap<ObjectId, (Vec<u8>, Vec<u8>)>,
    reads: RefCell<Vec<ObjectId>>,
    revoked: Flag<bool>,
    revoke_after_read: bool,
    fail_write: bool,
}

impl Fixture {
    fn generation_key(&self) -> Generation<'_> {
        use aws_lc_rs::rand::{SystemRandom, generate};
        let key = self
            .key
            .get_or_init(|| generate(&SystemRandom::new()).unwrap().expose());
        Generation::new([1; 16], [2; 32], Scope::Generation, key).unwrap()
    }
}

impl Stage for Fixture {
    fn check(&self) -> Result<()> {
        Source::check(self)
    }
    fn generation(&self) -> Result<Generation<'_>> {
        Ok(self.generation_key())
    }
    fn stage(&mut self, part: &Sealed) -> Result<()> {
        if self.fail_write {
            return Err(Error::Storage);
        }
        assert!(part.payload.starts_with(b"RSB2"));
        assert!(part.wrap.starts_with(b"RSW2"));
        assert!(
            self.objects
                .insert(
                    part.reference.object,
                    (part.payload.clone(), part.wrap.clone())
                )
                .is_none()
        );
        Ok(())
    }
}

impl Source for Fixture {
    fn check(&self) -> Result<()> {
        if self.revoked.get() {
            return Err(Error::Authority);
        }
        Ok(())
    }
    fn generation(&self, id: [u8; 32]) -> Result<Generation<'_>> {
        assert_eq!(id, [2; 32]);
        Ok(self.generation_key())
    }
    fn read(&self, r: &Reference, payload: &mut [u8], wrap: &mut [u8; WRAP_LENGTH]) -> Result<()> {
        self.reads.borrow_mut().push(r.object);
        let (body, key) = self.objects.get(&r.object).ok_or(Error::Storage)?;
        payload.copy_from_slice(body);
        wrap.copy_from_slice(key);
        if self.revoke_after_read {
            self.revoked.set(true);
        }
        Ok(())
    }
}

fn setup() -> (Budget, Request, Decoder) {
    let budget = Budget::new(640 * MIB, 64 * MIB, 1).unwrap();
    let request = budget.request(512 * MIB).unwrap();
    let worker = Decoder::installed(env!("CARGO_BIN_EXE_rsim-table-decoder").into()).unwrap();
    (budget, request, worker)
}

fn stage(
    request: &Request,
    decoder: &Decoder,
    fixture: &mut Fixture,
    count: u64,
    schema: u32,
) -> Result<StagedPage> {
    let mut writer = Writer::new(request, decoder, fixture, &ROUTES, 3, schema, 2)?;
    for index in 0..count {
        let mut cells = vec![
            Cell::Str("default".into()),
            Cell::Str(format!("192.0.2.{index}/32")),
            Cell::Str("static".into()),
            Cell::Bool(true),
            Cell::U64(1),
            Cell::Null,
            Cell::Null,
            Cell::Null,
        ];
        if schema >= 2 {
            cells.push(Cell::Str("forward".into()));
        }
        if schema >= 3 {
            cells.push(Cell::Bool(true));
        }
        writer.push(InputRow {
            device: "edge",
            blob: Hash([4; 32]),
            index,
            cells: &cells,
        })?;
    }
    writer.finish()
}

fn range(first_row: u64, rows: u64, version: u32) -> TableRef {
    TableRef {
        cycle: 3,
        first_row,
        rows,
        version,
    }
}

#[test]
fn selective_reads_span_parts_upgrade_before_slicing_and_keep_the_final_charge() {
    let (budget, request, decoder) = setup();
    let mut fixture = Fixture::default();
    let staged = stage(&request, &decoder, &mut fixture, 6, 1).unwrap();
    let page = staged.page();
    assert_eq!(page.parts.len(), 3);
    let all = request
        .read(&decoder, &fixture, page, &ROUTES, &range(0, 6, 1))
        .unwrap();
    assert_eq!(all.len(), 3);
    let expected = arrow_select::concat::concat_batches(&ROUTES.arrow_schema(), &all).unwrap();
    drop(all);
    fixture.reads.borrow_mut().clear();
    let before = budget.used();
    let sparse = request
        .read(&decoder, &fixture, page, &ROUTES, &range(1, 3, 1))
        .unwrap();
    assert_eq!(sparse.len(), 2);
    assert_eq!(
        *fixture.reads.borrow(),
        [
            page.parts[0].reference.object,
            page.parts[1].reference.object
        ]
    );
    let actual = arrow_select::concat::concat_batches(&ROUTES.arrow_schema(), &sparse).unwrap();
    assert_eq!(actual, expected.slice(1, 3));
    for field in ["kind", "active"] {
        assert_eq!(actual.column_by_name(field).unwrap().null_count(), 3);
    }
    assert_eq!(
        actual
            .column_by_name("prefix")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap()
            .value(0),
        "192.0.2.1/32"
    );
    assert_eq!(
        actual
            .column_by_name("index")
            .unwrap()
            .as_any()
            .downcast_ref::<UInt64Array>()
            .unwrap()
            .values()
            .as_ref(),
        &[1, 2, 3]
    );
    let retained = sparse[1].slice(0, 1);
    drop(sparse);
    assert!(budget.used() > before);
    drop(retained);
    assert_eq!(budget.used(), before);
    drop(staged);
    assert_eq!(budget.used(), 0);
}

#[test]
fn empty_and_current_tables_keep_the_schema_and_read_only_requested_files() {
    let (_budget, request, decoder) = setup();
    let mut fixture = Fixture::default();
    let empty = stage(&request, &decoder, &mut fixture, 0, 3).unwrap();
    assert_eq!(empty.page().schema, 3);
    assert!(
        request
            .read(&decoder, &fixture, empty.page(), &ROUTES, &range(0, 0, 3))
            .unwrap()
            .is_empty()
    );
    assert!(fixture.reads.borrow().is_empty());
    let latest = stage(&request, &decoder, &mut fixture, 3, 3).unwrap();
    let tail = request
        .read(&decoder, &fixture, latest.page(), &ROUTES, &range(2, 1, 3))
        .unwrap();
    assert_eq!(tail[0].column_by_name("active").unwrap().null_count(), 0);
    assert_eq!(
        *fixture.reads.borrow(),
        [latest.page().parts[1].reference.object]
    );
}

#[test]
fn refused_buffers_and_authority_loss_leave_no_partial_results_or_leaked_capacity() {
    let (budget, request, decoder) = setup();
    let mut fixture = Fixture::default();
    let staged = stage(&request, &decoder, &mut fixture, 1, 3).unwrap();
    let page = staged.page();
    let before = budget.used();
    let small = budget.request(2 * MIB).unwrap();
    assert!(matches!(
        small.read(&decoder, &fixture, page, &ROUTES, &range(0, 1, 3)),
        Err(Error::Capacity)
    ));
    assert!(fixture.reads.borrow().is_empty());
    fixture.revoke_after_read = true;
    assert!(matches!(
        request.read(&decoder, &fixture, page, &ROUTES, &range(0, 1, 3)),
        Err(Error::Authority)
    ));
    fixture.revoked.set(false);
    fixture.revoke_after_read = false;
    let id = page.parts[0].reference.object;
    fixture.objects.get_mut(&id).unwrap().0[86] ^= 1;
    assert!(matches!(
        request.read(&decoder, &fixture, page, &ROUTES, &range(0, 1, 3)),
        Err(Error::Integrity)
    ));
    fixture.objects.get_mut(&id).unwrap().0[86] ^= 1;
    fixture.fail_write = true;
    assert!(matches!(
        stage(&request, &decoder, &mut fixture, 1, 3),
        Err(Error::Storage)
    ));
    let old = request
        .read(&decoder, &fixture, page, &ROUTES, &range(0, 1, 3))
        .unwrap();
    assert_eq!(old[0].num_rows(), 1);
    drop(old);
    assert_eq!(budget.used(), before);
}

#[test]
fn an_oversized_row_poisoning_a_write_cannot_return_a_page() {
    let (budget, request, decoder) = setup();
    let mut fixture = Fixture::default();
    let mut writer = Writer::new(&request, &decoder, &mut fixture, &ROUTES, 1, 1, 2).unwrap();
    let cells = vec![
        Cell::Str("a".repeat(48 * MIB)),
        Cell::Str("192.0.2.0/24".into()),
        Cell::Str("static".into()),
        Cell::Bool(true),
        Cell::U64(1),
        Cell::Null,
        Cell::Null,
        Cell::Null,
    ];
    assert!(matches!(
        writer.push(InputRow {
            device: "edge",
            blob: Hash([4; 32]),
            index: 0,
            cells: &cells
        }),
        Err(Error::Oversize)
    ));
    assert!(writer.finish().is_err());
    assert!(fixture.objects.is_empty());
    assert_eq!(budget.used(), 0);
}

// Generate a dense printable column with little repetition in a Snappy block.
fn dense_value() -> String {
    let mut state = 17u32;
    (0..9 * MIB)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            char::from(32 + (state >> 26) as u8)
        })
        .collect()
}

#[test]
fn complete_file_size_triggers_a_split_and_distinct_scoped_objects() {
    let (budget, request, decoder) = setup();
    let mut fixture = Fixture::default();
    let mut writer = Writer::new(&request, &decoder, &mut fixture, &ADDRESSES, 3, 1, 2).unwrap();
    let cells = vec![Cell::Str(dense_value()), Cell::Str("192.0.2.0/24".into())];
    for index in 0..2 {
        writer
            .push(InputRow {
                device: "edge",
                blob: Hash([4; 32]),
                index,
                cells: &cells,
            })
            .unwrap();
    }
    let staged = writer.finish().unwrap();
    assert_eq!(staged.page().parts.len(), 2);
    assert_eq!(fixture.objects.len(), 2);
    for (i, part) in staged.page().parts.iter().enumerate() {
        assert_eq!((part.first_row, part.rows), (i as u64, 1));
        assert!(part.reference.plaintext_length().unwrap() <= 16 * MIB);
    }
    let tail = request
        .read(
            &decoder,
            &fixture,
            staged.page(),
            &ADDRESSES,
            &range(1, 1, 1),
        )
        .unwrap();
    assert_eq!(fixture.reads.borrow().len(), 1);
    let value = tail[0]
        .column_by_name("interface")
        .unwrap()
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap()
        .value(0);
    assert!(matches!(&cells[0], Cell::Str(expected) if value == expected));
    drop(tail);
    drop(staged);
    assert_eq!(budget.used(), 0);
}

fn dictionary_fixture(
    fixture: &mut Fixture,
    distinct: usize,
    width: usize,
    repeats: usize,
) -> TablePage {
    use parquet::{arrow::ArrowWriter, basic::Compression, file::properties::WriterProperties};
    use std::sync::Arc;
    let labels: Vec<_> = (0..distinct).map(|i| format!("edge{i:0width$}")).collect();
    let batch = arrow_array::RecordBatch::try_new(
        ADDRESSES.arrow_schema(),
        vec![
            Arc::new(StringArray::from(vec!["edge"; distinct])),
            Arc::new(StringArray::from(vec!["04".repeat(32); distinct])),
            Arc::new(UInt64Array::from_iter_values(0..distinct as u64)),
            Arc::new(StringArray::from(labels)),
            Arc::new(StringArray::from(vec!["192.0.2.0/24"; distinct])),
        ],
    )
    .unwrap();
    let props = WriterProperties::builder()
        .set_dictionary_enabled(true)
        .set_compression(Compression::SNAPPY)
        .build();
    let mut file = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut file, batch.schema(), Some(props)).unwrap();
    for _ in 0..repeats {
        writer.write(&batch).unwrap();
    }
    let meta = writer.close().unwrap();
    assert!(
        meta.row_group(0)
            .column(3)
            .dictionary_page_offset()
            .is_some()
    );
    assert!(file.len() < MIB);
    let part = fixture
        .generation_key()
        .seal(Purpose::TablePart, &file)
        .unwrap();
    fixture.stage(&part).unwrap();
    let rows = (distinct * repeats) as u64;
    TablePage {
        table: ADDRESSES.name.into(),
        cycle: 3,
        schema: 1,
        rows,
        parts: vec![TablePart {
            first_row: 0,
            rows,
            reference: part.reference,
        }],
    }
}

#[test]
fn dictionary_expansion_is_bounded_even_for_a_one_row_read() {
    let (budget, request, decoder) = setup();
    let mut fixture = Fixture::default();
    let valid = dictionary_fixture(&mut fixture, 2048, 256, 8);
    let tail = request
        .read(
            &decoder,
            &fixture,
            &valid,
            &ADDRESSES,
            &range(valid.rows - 1, 1, 1),
        )
        .unwrap();
    let value = tail[0]
        .column_by_name("interface")
        .unwrap()
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap()
        .value(0);
    assert!(value.ends_with("2047"));
    drop(tail);
    let oversized = dictionary_fixture(&mut fixture, 64, 4096, 256);
    assert!(matches!(
        request.read(&decoder, &fixture, &oversized, &ADDRESSES, &range(1, 1, 1)),
        Err(Error::Oversize)
    ));
    assert_eq!(budget.used(), 0);
}

#[test]
fn shared_device_ranges_and_incremental_reads_match_the_legacy_fixture() {
    use rsim_store::{DeviceUpdate, LINK_SPEEDS, Store};
    let (budget, request, decoder) = setup();
    let mut fixture = Fixture::default();
    let directory = tempfile::tempdir().unwrap();
    let legacy = Store::open(directory.path(), super::keys()).unwrap();
    let first = super::update(&legacy, "a", "{}", Some(&[("a0", 10)]));
    let second = super::update(&legacy, "b", "{}", Some(&[("b0", 20), ("b1", 30)]));
    let initial = super::commit(&legacy, 1, vec![first.clone(), second.clone()]).unwrap();
    let stage_devices = |storage: &mut Fixture, cycle: u64, devices: &[DeviceUpdate]| {
        let mut writer =
            Writer::new(&request, &decoder, storage, &LINK_SPEEDS, cycle, 1, 2).unwrap();
        for update in devices {
            for (blob, rows) in &update.tables[LINK_SPEEDS.name] {
                for (i, cells) in rows.iter().enumerate() {
                    writer
                        .push(InputRow {
                            device: &update.device,
                            blob: *blob,
                            index: i as u64,
                            cells,
                        })
                        .unwrap();
                }
            }
        }
        writer.finish().unwrap()
    };
    let original = stage_devices(&mut fixture, initial.manifest.cycle, &[first, second]);
    let changed = super::update(&legacy, "a", "{}", Some(&[("a0", 40)]));
    let next = super::commit(&legacy, 2, vec![changed.clone()]).unwrap();
    let incremental = stage_devices(&mut fixture, next.manifest.cycle, &[changed]);
    for snapshot in [&initial, &next] {
        for sparse in [false, true] {
            fixture.reads.borrow_mut().clear();
            let expected = legacy
                .read_table_of(snapshot, &LINK_SPEEDS, |id| !sparse || id == "a")
                .unwrap();
            for (id, batch) in expected {
                let r = &snapshot.devices[&id].tables[LINK_SPEEDS.name];
                let page = if r.cycle == initial.manifest.cycle {
                    original.page()
                } else {
                    incremental.page()
                };
                let actual = request
                    .read(&decoder, &fixture, page, &LINK_SPEEDS, r)
                    .unwrap();
                assert_eq!(
                    arrow_select::concat::concat_batches(&LINK_SPEEDS.arrow_schema(), &actual)
                        .unwrap(),
                    batch
                );
            }
            if sparse {
                assert_eq!(fixture.reads.borrow().len(), 1);
            }
        }
    }
    drop(original);
    drop(incremental);
    assert_eq!(budget.used(), 0);
}
