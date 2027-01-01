//! Warm, closed-loop readers. Per-request latency ends when the engine
//! returns or the FIB page is serialized. Wall throughput also includes
//! checking every answer. A pending edit never repins a live reader.

use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rsim_core::work::Stop;

use super::model::{Event, Model};
use super::requests::{Response, Work, controls};
use super::{capped, number};

pub static ACTIVE: AtomicBool = AtomicBool::new(false);

pub struct Config {
    sites: usize,
    count: usize,
    readers: usize,
    reload: bool,
    timeout: Duration,
    heap: bool,
}

struct Sample {
    request: usize,
    reader: usize,
    start: Instant,
    finish: Instant,
    checked: Instant,
    status: &'static str,
}

impl Config {
    pub fn new(sites: usize, heap: bool) -> Self {
        let readers = number("RSIM_COMBINED_READERS", 1);
        assert!(matches!(readers, 1 | 8 | 32));
        let reload = number("RSIM_COMBINED_RELOAD", 0);
        assert!(reload <= 1);
        let count = if heap {
            readers
        } else {
            let count = number("RSIM_COMBINED_SAMPLES", 1000);
            assert!((1000..=1_000_000).contains(&count));
            count
        };
        let ms = number("RSIM_COMBINED_TIMEOUT_MS", 30_000);
        assert!(ms > 0);
        println!(
            "readers={readers} reload={reload} requests_per_class={count} deadline_ms={ms} arrival=closed_loop"
        );
        Self {
            sites,
            count,
            readers,
            reload: reload == 1,
            timeout: Duration::from_millis(ms as u64),
            heap,
        }
    }

    fn sample(
        &self,
        model: &Model,
        work: Work,
        reference: &Response,
        reader: usize,
        request: usize,
    ) -> Sample {
        let start = Instant::now();
        let timeout = self.timeout;
        let stop = Stop::when(move || start.elapsed() >= timeout);
        let answer = stop.run(|| work.execute(model));
        let finish = Instant::now();
        let status = match answer {
            Ok(Ok(response)) => {
                reference.compare(&response);
                if finish.duration_since(start) >= timeout {
                    "timeout"
                } else {
                    "ok"
                }
            }
            Ok(Err(reason)) => {
                eprintln!("request={request} error={reason:?}");
                "error"
            }
            Err(_) => "timeout",
        };
        Sample {
            request,
            reader,
            start,
            finish,
            checked: Instant::now(),
            status,
        }
    }

    pub fn wave(&self, model: &Model, work: Work, reference: &Response) -> usize {
        // Separate reference arenas avoid serializing all comparison work
        // on a shared decision-diagram lock.
        let baselines: Vec<_> = (0..self.readers)
            .map(|_| {
                let answer = work.verify(model);
                reference.compare(&answer);
                answer
            })
            .collect();
        let ready = Barrier::new(self.readers + 1);
        let before = capped::reset_peak();
        ACTIVE.store(true, Ordering::Relaxed);
        let (mut samples, edit) = thread::scope(|scope| {
            let mut workers = Vec::new();
            for (reader, expected) in baselines.iter().enumerate() {
                let ready = &ready;
                workers.push(scope.spawn(move || {
                    ready.wait();
                    (reader..self.count)
                        .step_by(self.readers)
                        .map(|request| self.sample(model, work, expected, reader, request))
                        .collect::<Vec<_>>()
                }));
            }
            ready.wait();
            let edit = self.reload.then(|| {
                let start = Instant::now();
                let new = Model::build(self.sites, Event::Withdraw, Some(model));
                (start, Instant::now(), new)
            });
            let mut rows = Vec::with_capacity(self.count);
            for worker in workers {
                rows.extend(worker.join().expect("reader failed"));
            }
            (rows, edit)
        });
        ACTIVE.store(false, Ordering::Relaxed);
        let peak = capped::PEAK.load(Ordering::Relaxed);
        let pinned = capped::LIVE.load(Ordering::Relaxed);
        samples.sort_unstable_by_key(|s| s.request);
        assert_eq!(samples.len(), self.count);
        let start = samples.iter().map(|s| s.start).min().unwrap();
        let end = samples.iter().map(|s| s.checked).max().unwrap();
        if let Some((began, finished, changed)) = edit {
            controls(&changed, self.sites);
            let overlap = samples
                .iter()
                .filter(|s| s.start < finished && s.finish > began)
                .count();
            if !self.heap {
                println!(
                    "work={work:?} edit=withdraw ns={} overlap={overlap}",
                    finished.duration_since(began).as_nanos()
                );
            } else {
                println!("work={work:?} edit=withdraw overlap={overlap}");
            }
            if overlap == 0 {
                eprintln!("work={work:?} no request overlapped the edit");
            }
        }
        reference.compare(&work.verify(model));
        let mut complete = Vec::new();
        let mut timeouts = 0;
        let mut errors = 0;
        for (i, sample) in samples.iter().enumerate() {
            assert_eq!(i, sample.request);
            let elapsed = sample.finish.duration_since(sample.start).as_nanos();
            match sample.status {
                "ok" => complete.push(elapsed),
                "error" => errors += 1,
                "timeout" => timeouts += 1,
                _ => unreachable!(),
            }
            if !self.heap {
                println!(
                    "work={work:?} request={i} worker={} offset_ns={} ns={elapsed} check_ns={} status={}",
                    sample.reader,
                    sample.start.duration_since(start).as_nanos(),
                    sample.checked.duration_since(sample.finish).as_nanos(),
                    sample.status
                );
            }
        }
        let n = complete.len();
        let report = format!(
            "work={work:?} attempted={} completed={n} errors={errors} timeouts={timeouts}",
            self.count
        );
        if self.heap {
            let after = capped::LIVE.load(Ordering::Relaxed);
            println!(
                "{report} initial_bytes={before} peak_bytes={peak} pinned_bytes={pinned} after_bytes={after}"
            );
        } else {
            let wall = end.duration_since(start);
            let rate = n as f64 / wall.as_secs_f64();
            if n < 1000 {
                println!(
                    "{report} wall_ns={} completed_per_second={rate:.3} percentiles=insufficient_samples",
                    wall.as_nanos()
                );
            } else {
                complete.sort_unstable();
                let quantile = |p: usize| complete[(p * n).div_ceil(100) - 1];
                println!(
                    "{report} wall_ns={} completed_per_second={rate:.3} p50_ns={} p95_ns={} p99_ns={} worst_ns={}",
                    wall.as_nanos(),
                    quantile(50),
                    quantile(95),
                    quantile(99),
                    complete[n - 1]
                );
            }
        }
        timeouts + errors
    }
}
