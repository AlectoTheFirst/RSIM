//! Last-good data, current authority and complete empty responses across
//! scheduled HTTPS reads. Every case uses a real source and an isolated store.
use std::{sync::Arc, time::Duration};

use rsim_collect::{Collector, Device, Limits, Schedule, Source, TokioClock};
use rsim_store::{SectionEntry, SectionStatus, Store};
use serde_json::Value;

pub(super) struct Refresh {
    collector: Collector,
    id: String,
    _dir: tempfile::TempDir,
}

impl Refresh {
    pub(super) fn new(mut device: Device, source: Arc<dyn Source>) -> Self {
        device.interval = Duration::from_secs(60);
        let id = device.id.clone();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), crate::keys::keys()).unwrap();
        let collector = Collector::new(
            store,
            Box::new(vec![device]),
            Schedule {
                spread: false,
                ..Schedule::default()
            },
            Limits::default(),
            Arc::new(TokioClock::new(1_796_025_600_000)),
        )
        .unwrap()
        .with_source(source);
        Self {
            collector,
            id,
            _dir: dir,
        }
    }

    pub(super) async fn cycle(&mut self) {
        tokio::time::advance(Duration::from_secs(65)).await;
        let result = self.collector.run_cycle().await.unwrap();
        assert!(result.snapshot.is_some(), "{result:?}");
    }

    fn entry(&self, section: &str) -> SectionEntry {
        let snap = self.collector.store().latest().unwrap().unwrap();
        snap.devices[&self.id].section(section).unwrap().clone()
    }

    pub(super) fn current(&self, section: &str) -> (SectionEntry, Value) {
        let entry = self.entry(section);
        assert_eq!(entry.status, SectionStatus::Fresh, "{section}");
        let bytes = self
            .collector
            .store()
            .read_blob(&entry.blob.unwrap())
            .unwrap();
        (entry, serde_json::from_slice(&bytes).unwrap())
    }

    pub(super) fn retained(&self, good: &SectionEntry) {
        let entry = self.entry(&good.name);
        assert!(
            matches!(entry.status, SectionStatus::Old { .. }),
            "{entry:?}"
        );
        assert_eq!(
            (entry.blob, entry.collected_at),
            (good.blob, good.collected_at)
        );
    }
}
