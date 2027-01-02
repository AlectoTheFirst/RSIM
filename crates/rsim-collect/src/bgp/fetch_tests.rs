//! Measure the raw replies still held when the VyOS fetch builds the
//! combined route section. The counts exclude the transport's fixture.

use std::cell::Cell;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::{DEFAULT_VRF, ROUTES};
use crate::fake::FakeTransport;
use crate::vyos::{BGP_SESSIONS_COMMAND, VyosSource, bgp_route_command};
use crate::{
    BoxFuture, CaptureBgp, DEFAULT_INTERVAL, Device, RawSection, Source, Ssh, TransportError,
    Vendor,
};

// Each fetch runs on the current thread of its test.
thread_local! {
    static RETAINED: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

pub(super) fn observe(answers: &[RawSection]) {
    let bodies = answers.iter().filter_map(|s| s.result.as_ref().ok());
    let (n, bytes) = bodies.fold((0, 0), |(n, bytes), body| (n + 1, bytes + body.len()));
    let (peak, size) = RETAINED.get().unwrap_or_default();
    RETAINED.set(Some((peak.max(n), size.max(bytes))));
}

struct Serial(FakeTransport);

impl Ssh for Serial {
    fn run<'a>(
        &'a self,
        device: &'a Device,
        command: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        self.0.run(device, command)
    }

    fn serial(&self, _: &Device) -> bool {
        true
    }
}

async fn fetch(ssh: Arc<Serial>, peers: &[Ipv4Addr]) -> Vec<u8> {
    let device = Device {
        id: "r1".into(),
        vendor: Vendor::Vyos,
        address: "203.0.113.1".into(),
        credential: "lab".into(),
        site: None,
        capture_bgp: CaptureBgp::All,
        route: Default::default(),
        interval: DEFAULT_INTERVAL,
    };
    let mut summary = json!({"ipv4Unicast": {"peers": {}}});
    for p in peers {
        summary["ipv4Unicast"]["peers"][p.to_string()] = json!({});
    }
    ssh.0
        .reply_else(TransportError::Command("unsupported".into()));
    ssh.0.reply(
        "r1",
        BGP_SESSIONS_COMMAND,
        Ok(serde_json::to_vec(&summary).unwrap()),
    );
    RETAINED.set(None);
    let bytes = VyosSource::new(ssh)
        .fetch(&device, Duration::from_secs(20).into())
        .await
        .into_iter()
        .find(|s| s.spec.name == ROUTES)
        .unwrap()
        .result
        .unwrap();
    let (bodies, raw) = RETAINED.take().expect("the fetch combined route replies");
    eprintln!(
        "peers={} retained_bodies={bodies} raw_bytes={raw} combined_bytes={}",
        peers.len(),
        bytes.len()
    );
    assert_eq!(bodies, 1);
    bytes
}

#[tokio::test(start_paused = true)]
async fn route_replies_at_combination() {
    let addresses: Vec<_> = (1..=254)
        .map(|i| Ipv4Addr::new(192, 0, 2, i))
        .chain([
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 2),
        ])
        .collect();
    for n in [1, 16, 64, 256] {
        let peers = &addresses[..n];
        for size in [512, 16 * 1024] {
            let ssh = Arc::new(Serial(FakeTransport::default()));
            let content = |peer: Ipv4Addr, d: usize| {
                let key = format!("{peer}:{d}:");
                format!("{key}{}", "x".repeat(size - 2 - key.len()))
            };
            for &peer in peers {
                for d in 0..3 {
                    let command = bgp_route_command(DEFAULT_VRF, peer, d);
                    ssh.0.reply(
                        "r1",
                        &command,
                        Ok(serde_json::to_vec(&content(peer, d)).unwrap()),
                    );
                }
            }
            let bytes = fetch(ssh.clone(), peers).await;
            assert_eq!(ssh.0.max_calls(), 1);
            let section: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(section[DEFAULT_VRF].as_object().unwrap().len(), n);
            for p in peers {
                let tables = &section[DEFAULT_VRF][p.to_string()];
                for (i, d) in ["received-routes", "routes", "advertised-routes"]
                    .into_iter()
                    .enumerate()
                {
                    assert_eq!(tables[d]["answer"].as_str().unwrap().len(), size - 2);
                    assert_eq!(tables[d]["answer"], content(*p, i), "{p} {d}");
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn numeric_dispatch_lexical_output_and_serial_stop() {
    let ssh = Arc::new(Serial(FakeTransport::default()));
    let low = Ipv4Addr::new(192, 0, 2, 2);
    let high = Ipv4Addr::new(192, 0, 2, 10);
    let mut commands = Vec::new();
    for (d, value) in [1, 2, 3].into_iter().enumerate() {
        let command = bgp_route_command(DEFAULT_VRF, low, d);
        ssh.0
            .reply("r1", &command, Ok(value.to_string().into_bytes()));
        commands.push(command);
    }
    let fail = bgp_route_command(DEFAULT_VRF, high, 0);
    ssh.0
        .reply("r1", &fail, Err(TransportError::Connect("offline".into())));
    commands.push(fail);

    let bytes = fetch(ssh.clone(), &[high, low]).await;
    let sent: Vec<_> = ssh
        .0
        .log()
        .into_iter()
        .map(|(_, c)| c)
        .filter(|c| c.contains("ipv4 unicast neighbors "))
        .collect();
    assert_eq!(sent, commands);
    let unsent = "connect: not sent: the connect failed: offline";
    let expected = json!({"default": {
        "192.0.2.10": {
            "advertised-routes": {"failed": unsent},
            "received-routes": {"failed": "connect: offline"},
            "routes": {"failed": unsent}
        },
        "192.0.2.2": {
            "advertised-routes": {"answer": 3},
            "received-routes": {"answer": 1},
            "routes": {"answer": 2}
        }
    }});
    assert_eq!(bytes, serde_json::to_vec(&expected).unwrap());
}
