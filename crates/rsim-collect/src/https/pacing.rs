//! A slow executor must not turn a queue of paced requests into a burst.
use super::{ApiServer, Server};
use std::sync::Arc;
use tokio::time::{Duration, Instant, advance};

#[tokio::test(start_paused = true)]
async fn late_wake_keeps_the_interval_between_request_starts() {
    let server = Arc::new(Server::new(Some(ApiServer { concurrency: 4 })));
    server.ready().await;
    let next = || {
        let server = server.clone();
        tokio::spawn(async move {
            server.ready().await;
            Instant::now()
        })
    };
    let a = next();
    let b = next();
    tokio::task::yield_now().await;
    advance(Duration::from_millis(600)).await;
    let mut starts = [a.await.unwrap(), b.await.unwrap()];
    starts.sort();
    assert_eq!(starts[1] - starts[0], Duration::from_millis(250));
}
