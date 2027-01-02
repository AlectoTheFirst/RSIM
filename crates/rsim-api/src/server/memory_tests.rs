//! Exercise HTTP reservations without exposing request data in telemetry.
use super::*;

#[derive(Clone, Copy, Debug, Default)]
struct Sample {
    reservation: Duration,
    model: Duration,
    pages: usize,
    checkpoints: usize,
    cancel_at: usize,
    old: bool,
}

thread_local! {
    static SAMPLE: std::cell::Cell<Sample> = std::cell::Cell::new(Sample::default());
    static PHASES: std::cell::RefCell<Option<Vec<&'static str>>> = const { std::cell::RefCell::new(None) };
    static WAITING: std::cell::Cell<Option<tokio::sync::oneshot::Sender<()>>> = const { std::cell::Cell::new(None) };
}

pub(super) fn baseline() -> bool {
    SAMPLE.get().old
}

pub(super) fn reserved(wait: Duration, pages: usize) {
    let mut sample = SAMPLE.get();
    sample.reservation += wait;
    sample.pages = pages;
    SAMPLE.set(sample);
}

pub(crate) fn resolved(elapsed: Duration) {
    let mut sample = SAMPLE.get();
    sample.model += elapsed;
    SAMPLE.set(sample);
}

pub(super) async fn observe_page_wait<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        let polled = future.as_mut().poll(cx);
        if polled.is_pending()
            && let Some(sender) = WAITING.take()
        {
            sender.send(()).unwrap();
        }
        polled
    })
    .await
}

pub(crate) fn boundary(phase: &'static str) {
    PHASES.with_borrow_mut(|phases| {
        if let Some(trace) = phases {
            trace.push(phase)
        }
    });
    let mut sample = SAMPLE.get();
    sample.checkpoints += 1;
    if sample.checkpoints == sample.cancel_at {
        CANCEL.with_borrow(|token| token.as_ref().unwrap().stop());
    }
    SAMPLE.set(sample);
}

fn limits() -> Arc<Limits> {
    Arc::new(Limits::new(MAX_PARALLEL, MAX_READS, Duration::from_secs(3)))
}

fn state() -> Arc<State> {
    Arc::new(State::new(handler::Settings {
        listen: ([127, 0, 0, 1], 8787).into(),
        store: None,
        allow_origins: vec![],
        max_body: 64 * 1024,
        public_origins: vec![],
        trusted_proxies: vec![],
    }))
}

fn request(path: &str) -> Request {
    let (path, params) = path.split_once('?').unwrap_or((path, ""));
    Request {
        method: "GET".into(),
        path: path.into(),
        query: query_pairs(Some(params)),
        headers: [("host".into(), "127.0.0.1:8787".into())].into(),
        ..Default::default()
    }
}

fn query() -> String {
    let mut post = request("/v1/twins/builtin.leaf-spine/queries");
    post.method = "POST".into();
    post.body = serde_json::to_vec(&serde_json::json!({
        "source.ip":"10.1.0.10","destination.ip":"10.2.0.10",
        "network.transport":"tcp","source.port":40000,"destination.port":22,"reply":true
    }))
    .unwrap();
    let response = handler::handle(&state(), &post);
    assert_eq!(response.status, 303);
    response.header("location").unwrap().into()
}

struct Measured {
    body: Bytes,
    status: u16,
    sample: Sample,
    phases: Vec<&'static str>,
    queue: Duration,
    lease: Duration,
    elapsed: Duration,
    capacity: usize,
}

async fn run(
    limits: Arc<Limits>,
    state: Arc<State>,
    req: Request,
    cancel_at: usize,
    old: bool,
) -> Measured {
    let start = Instant::now();
    let pool = work_pool(&req, state.models().cold_store());
    let permit = limits.admit(pool).await.unwrap();
    let queue = start.elapsed();
    let reserve = Instant::now();
    let early = if old {
        !req.path.starts_with("/v1/twins")
    } else {
        !defer_reservation(&req)
    };
    let held = if early {
        limits.reserve(pool).await.unwrap()
    } else {
        None
    };
    let wait = reserve.elapsed();
    let (response, charge, sample, lease, phases) = tokio::task::spawn_blocking(move || {
        PHASES.set(Some(Vec::new()));
        SAMPLE.set(Sample {
            cancel_at,
            old,
            ..Sample::default()
        });
        if let Some(p) = held.as_ref() {
            reserved(wait, p.num_permits());
        }
        let _ = rsim_cli::lifecycle::take_lease_wait();
        ENCODING.set(Some(Encoding {
            limits,
            kind: pool,
            pages: held,
        }));
        CANCEL.set(Some(Arc::new(Cancellation::default())));
        let response = handler::handle(&state, &req);
        let charge = ENCODING.take().unwrap().pages;
        CANCEL.take();
        drop(permit);
        (
            response,
            charge,
            SAMPLE.take(),
            rsim_cli::lifecycle::take_lease_wait(),
            PHASES.take().unwrap(),
        )
    })
    .await
    .unwrap();
    let capacity = response.body.capacity();
    let status = response.status;
    let body = charged(response, charge)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    Measured {
        body,
        status,
        sample,
        phases,
        queue,
        lease,
        elapsed: start.elapsed(),
        capacity,
    }
}

#[tokio::test]
async fn metadata_reserves_only_the_encoded_pages_and_keeps_them_until_the_last_slice() {
    let limits = limits();
    let state = state();
    for path in [
        "/v1",
        "/v1/claims",
        "/v1/tables",
        "/v1/twins",
        "/v1/twins/builtin.leaf-spine",
    ] {
        let req = request(path);
        let expected = handler::handle(&state, &req);
        let pages = expected.body.len().div_ceil(PAGE);
        let hold = limits
            .read_pages
            .clone()
            .acquire_many_owned((READ_PAGES - pages) as u32)
            .await
            .unwrap();
        let reply = run(limits.clone(), state.clone(), req, 0, false).await;
        assert_eq!(reply.status, 200, "{path}");
        assert_eq!(reply.body, expected.body);
        assert_eq!(reply.sample.pages, pages);
        assert_eq!(reply.capacity.div_ceil(PAGE), pages);
        let last = reply.body.slice(reply.body.len() - 1..);
        drop(reply);
        assert_eq!(limits.read_pages.available_permits(), 0);
        drop(last);
        assert_eq!(limits.read_pages.available_permits(), pages);
        drop(hold);
    }
}

#[tokio::test]
async fn cancelling_a_page_wait_releases_the_worker_and_never_uses_partial_pages() {
    let limits = limits();
    let hold = limits
        .query_pages
        .clone()
        .acquire_many_owned((QUERY_PAGES - 1) as u32)
        .await
        .unwrap();
    let token = Arc::new(Cancellation::default());
    let (started, wait) = tokio::sync::oneshot::channel();
    let pending = tokio::task::spawn_blocking({
        let limits = limits.clone();
        let token = token.clone();
        move || {
            CANCEL.set(Some(token));
            ENCODING.set(Some(Encoding {
                limits,
                kind: Pool::Queries,
                pages: None,
            }));
            WAITING.set(Some(started));
            let reply = begin_encoding().unwrap_err();
            assert!(ENCODING.take().unwrap().pages.is_none());
            CANCEL.take();
            reply
        }
    });
    tokio::time::timeout(Duration::from_secs(2), wait)
        .await
        .unwrap()
        .unwrap();
    token.stop();
    let reply = tokio::time::timeout(Duration::from_secs(1), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.status, 503);
    assert_eq!(limits.query_pages.available_permits(), 1);
    let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["code"], "time_limit");
    assert_eq!(body["detail"], "request cancelled");
    let permit = limits.reserve_bytes(Pool::Queries, PAGE).await.unwrap();
    assert_eq!(permit.as_ref().unwrap().num_permits(), 1);
    drop((hold, permit));
    assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES);
    assert_eq!(
        limits
            .reserve_bytes(Pool::Queries, MAX_RESPONSE_BYTES + 1)
            .await
            .unwrap_err()
            .status,
        503
    );
}

#[tokio::test]
async fn cancellation_at_each_read_boundary_prevents_delivery_without_stranding_permits() {
    let state = state();
    let limits = limits();
    let path = query();
    for form in ["full", "full&compact=true"] {
        let req = request(&format!("{path}?form={form}&against=builtin.leaf-spine"));
        let normal = run(limits.clone(), state.clone(), req.clone(), 0, false).await;
        assert_eq!(normal.status, 200);
        let (view, comparison) = if form == "full" {
            ("full", "full comparison")
        } else {
            ("compact", "compact comparison")
        };
        let expected = [
            "resolve", "resolved", "compared", "layered", "execute", "executed", "drawing", view,
            comparison, "encode",
        ];
        assert_eq!(normal.phases, expected);
        // Charged bodies keep their permits through the last Bytes slice.
        let expected_body = normal.body.to_vec();
        drop(normal);
        for at in 1..=expected.len() {
            let cancelled = run(limits.clone(), state.clone(), req.clone(), at, false).await;
            assert_eq!(cancelled.status, 503);
            assert_eq!(cancelled.sample.checkpoints, at);
            assert_eq!(cancelled.phases, expected[..at]);
            assert_eq!(cancelled.sample.pages, 0);
            assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES);
            assert_eq!(limits.queries.available_permits(), MAX_PARALLEL);
        }
        let retry = run(limits.clone(), state.clone(), req, 0, false).await;
        assert_eq!(retry.status, 200);
        assert_eq!(retry.phases, expected);
        assert_eq!(retry.body, expected_body);
        drop(retry);
        assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES);
        assert_eq!(limits.queries.available_permits(), MAX_PARALLEL);
    }
}

#[tokio::test]
async fn small_receipts_and_writes_take_one_permit_of_the_required_size() {
    let limits = limits();
    let worker = limits.clone();
    tokio::task::spawn_blocking(move || {
        for lookup in [true, false] {
            ENCODING.set(Some(Encoding {
                limits: worker.clone(),
                kind: Pool::Queries,
                pages: None,
            }));
            begin_layer_response(lookup).unwrap();
            let charge = ENCODING.take().unwrap().pages.unwrap();
            assert_eq!(
                charge.num_permits(),
                if lookup { 1 } else { MAX_RESPONSE_BYTES / PAGE }
            );
        }
    })
    .await
    .unwrap();
    assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_widths() {
    let path = query();
    let first = std::env::var_os("RSIM_TRIAL_REVERSE").is_none();
    for width in [1usize, 4, 8, 12, 16] {
        for old in [first, !first] {
            let state = state();
            let limits = limits();
            let requests = [
                request("/v1"),
                request("/v1/twins/builtin.leaf-spine"),
                request(&format!("{path}?form=full")),
                request(&format!("{path}?form=full&compact=true")),
            ];
            let reference = super::memory_tests::state();
            let expected = requests
                .iter()
                .map(|req| handler::handle(&reference, req).body)
                .collect::<Vec<_>>();
            for wave in 0..4 {
                let mut pending = Vec::new();
                for i in 0..width {
                    let k = (i + wave) % 4;
                    pending.push((
                        k,
                        tokio::spawn(run(
                            limits.clone(),
                            state.clone(),
                            requests[k].clone(),
                            0,
                            old,
                        )),
                    ));
                }
                let mut rows = Vec::new();
                for (k, result) in pending {
                    let reply = result.await.unwrap();
                    assert_eq!(reply.status, 200);
                    assert_eq!(reply.body, expected[k]);
                    rows.push((k, reply));
                }
                rows.sort_by_key(|(_, r)| r.elapsed);
                let p50 = width.div_ceil(2) - 1;
                let p95 = (width * 95).div_ceil(100) - 1;
                let p99 = (width * 99).div_ceil(100) - 1;
                let drain = Instant::now();
                tokio::time::sleep(Duration::from_millis(5)).await;
                let occupancy = READ_PAGES + QUERY_PAGES
                    - limits.query_pages.available_permits()
                    - limits.read_pages.available_permits();
                let total =
                    |f: fn(&Measured) -> usize| rows.iter().map(|(_, r)| f(r)).sum::<usize>();
                println!(
                    "width={width} old={old} wave={wave} ok={} p50_us={} p95_us={} p99_us={} queue_us={} model_us={} lease_us={} reserve_us={} work_us={} capacity={} reserved_pages={} drain_pages={} drain_us={}",
                    rows.len(),
                    rows[p50].1.elapsed.as_micros(),
                    rows[p95].1.elapsed.as_micros(),
                    rows[p99].1.elapsed.as_micros(),
                    total(|r| r.queue.as_micros() as usize),
                    total(|r| r.sample.model.as_micros() as usize),
                    total(|r| r.lease.as_micros() as usize),
                    total(|r| r.sample.reservation.as_micros() as usize),
                    total(|r| r
                        .elapsed
                        .saturating_sub(r.queue + r.sample.reservation + r.sample.model)
                        .as_micros() as usize),
                    total(|r| r.capacity),
                    total(|r| r.sample.pages),
                    occupancy,
                    drain.elapsed().as_micros()
                );
                drop(rows);
                assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES);
                assert_eq!(limits.read_pages.available_permits(), READ_PAGES);
            }
        }
    }
}

#[tokio::test]
async fn large_then_small_replies_both_finish_while_the_first_body_drains() {
    let limits = limits();
    let mut held = limits
        .query_pages
        .clone()
        .acquire_many_owned(QUERY_PAGES as u32)
        .await
        .unwrap();
    let large = limits.reserve(Pool::Queries);
    let small = limits.reserve_bytes(Pool::Queries, 75);
    tokio::pin!(large, small);
    // Poll in order. Neither request can acquire any pages yet.
    tokio::select! {
        biased;
        _ = &mut large => panic!("large reservation bypassed the limit"),
        _ = &mut small => panic!("small reservation bypassed the limit"),
        _ = std::future::ready(()) => (),
    }
    drop(held.split(MAX_RESPONSE_BYTES / PAGE));
    let large = large.await.unwrap();
    let first = charged(
        Response {
            status: 200,
            headers: vec![],
            body: vec![1; PAGE + 1],
        },
        large,
    )
    .into_body()
    .collect()
    .await
    .unwrap()
    .to_bytes();
    let small = small.await.unwrap().unwrap();
    assert_eq!(small.num_permits(), 1);
    assert_eq!(
        limits.query_pages.available_permits(),
        MAX_RESPONSE_BYTES / PAGE - 3
    );
    drop((held, first, small));
    assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_write_waits_before_publication_and_parallel_receipts_share_the_revision() {
    use rsim_cli::scenarios::Scenarios;
    use rsim_test_support::fixture_store;
    use serde_json::json;
    let (root, _) = fixture_store::temporary();
    let data = root.path().join("triangle");
    fixture_store::write_triangle(&data);
    let scenarios = Scenarios::memory();
    let state = Arc::new(
        State::new(handler::Settings {
            store: Some(data.display().to_string()),
            ..state().settings.clone()
        })
        .with_scenarios(scenarios.clone()),
    );
    let mut create = request("/v1/scenarios");
    create.method = "POST".into();
    create.body = serde_json::to_vec(&json!({"name":"save"})).unwrap();
    let limits = limits();
    let created = run(limits.clone(), state.clone(), create, 0, false).await;
    assert_eq!(created.status, 201);
    drop(created);
    let layer = json!({"edits":[{"kind":"state","text":"link-down r1:Ethernet1/1"}]});
    let mut add = request("/v1/scenarios/save/layers");
    add.method = "POST".into();
    add.body = serde_json::to_vec(&layer).unwrap();
    add.headers
        .insert("idempotency-key".into(), "save-once".into());
    let blocked = Arc::new(Limits::new(1, 1, Duration::from_millis(10)));
    let hold = blocked
        .query_pages
        .clone()
        .acquire_many_owned(QUERY_PAGES as u32)
        .await
        .unwrap();
    let failed = run(blocked.clone(), state.clone(), add.clone(), 0, false).await;
    assert_eq!(failed.status, 503);
    assert_eq!(scenarios.file("save").unwrap().revisions.len(), 1);
    drop(hold);
    let response = run(limits.clone(), state.clone(), add.clone(), 0, false).await;
    assert_eq!(response.status, 201);
    assert_eq!(response.sample.pages, MAX_RESPONSE_BYTES / PAGE);
    drop(response);
    add.body = serde_json::to_vec(&json!({"receipt_for":layer})).unwrap();
    let hold = limits
        .query_pages
        .clone()
        .acquire_many_owned((QUERY_PAGES - MAX_PARALLEL) as u32)
        .await
        .unwrap();
    for width in [1, 4, 8, 12, 16] {
        let start = Instant::now();
        let pending = (0..width)
            .map(|_| tokio::spawn(run(limits.clone(), state.clone(), add.clone(), 0, false)))
            .collect::<Vec<_>>();
        let mut receipts = Vec::new();
        for reply in pending {
            let r = reply.await.unwrap();
            assert_eq!(r.status, 201);
            assert_eq!(r.sample.pages, 1);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["revision"],
                "r2"
            );
            receipts.push(r.body);
        }
        assert!(receipts.iter().all(|body| body == &receipts[0]));
        assert_eq!(limits.query_pages.available_permits(), MAX_PARALLEL - width);
        println!(
            "receipt_width={width} status_201={width} pages={width} bytes={} batch_us={}",
            receipts[0].len(),
            start.elapsed().as_micros()
        );
    }
    assert_eq!(scenarios.file("save").unwrap().revisions.len(), 2);
    drop(hold);
    assert_eq!(limits.query_pages.available_permits(), QUERY_PAGES);
}

thread_local! {
    static TRIAL: std::cell::Cell<Option<&'static str>> = const {std::cell::Cell::new(None)};
}

pub(crate) fn compare_encoding(v: &impl serde::Serialize) {
    let Some(kind) = TRIAL.take() else { return };
    let encode = |limit| {
        let mut buffer = rsim_cli::service::Buffer::new(limit);
        serde_json::to_writer(&mut buffer, v).unwrap();
        buffer.into_bytes()
    };
    let (mut single, mut double) = (Vec::new(), Vec::new());
    let (mut bytes, mut previous) = (0, 0);
    for _ in 0..7 {
        let start = Instant::now();
        let original = encode(MAX_RESPONSE_BYTES);
        single.push(start.elapsed().as_nanos());
        let start = Instant::now();
        let mut size = handler::JsonSize::default();
        serde_json::to_writer(&mut size, v).unwrap();
        let measured = encode(size.bytes);
        double.push(start.elapsed().as_nanos());
        assert_eq!(measured, original);
        assert_eq!(measured.len(), size.bytes);
        assert!(measured.capacity() <= size.bytes);
        (bytes, previous) = (size.bytes, original.capacity());
    }
    single.sort_unstable();
    double.sort_unstable();
    println!(
        "kind={kind} bytes={bytes} previous_capacity={previous} single_ns={} counted_ns={}",
        single[3], double[3]
    );
}

#[test]
fn one_frozen_result_has_identical_bytes_with_a_counting_pass() {
    let path = query();
    let state = state();
    for (kind, path) in [
        ("catalog", "/v1".into()),
        ("twin", "/v1/twins/builtin.leaf-spine".into()),
        ("full", format!("{path}?form=full")),
        ("compact", format!("{path}?form=full&compact=true")),
    ] {
        TRIAL.set(Some(kind));
        assert_eq!(handler::handle(&state, &request(&path)).status, 200);
        assert!(TRIAL.take().is_none());
    }
}

#[tokio::test]
async fn abandoned_work_stops_in_the_worker_before_returning_its_permit() {
    use rsim_cli::work;
    let limits = limits();
    let permit = limits.admit(Pool::Queries).await.unwrap().unwrap();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = count.clone();
    let cancelled = Arc::new(Cancellation::default());
    let signal = cancelled.clone();
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let worker = tokio::task::spawn_blocking(move || {
        let _owned = permit;
        work::Stop::when(move || signal.stopped.load(Ordering::Acquire)).run(|| {
            work::tick();
            started.send(()).unwrap();
            gate.recv().unwrap();
            for _ in 0..1024 {
                work::tick();
                observed.fetch_add(1, Ordering::Relaxed);
            }
        })
    });
    let owner = Running {
        abort: worker.abort_handle(),
        cancelled,
    };
    ready.await.unwrap();
    drop(owner);
    assert_eq!(limits.queries.available_permits(), MAX_PARALLEL - 1);
    release.send(()).unwrap();
    let _: work::Cancelled = worker.await.unwrap().unwrap_err();
    assert!(count.load(Ordering::Relaxed) < 128);
    assert_eq!(limits.queries.available_permits(), MAX_PARALLEL);
    assert!(limits.admit(Pool::Queries).await.unwrap().is_some());
}
