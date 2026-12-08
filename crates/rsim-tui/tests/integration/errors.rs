//! The 401 and the 429 of the API on a transport with a fixed list of
//! responses.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsim_tui::app::{self, App, Options};
use rsim_tui::client::{Api, ApiError, Reply, Transport};
use rsim_tui::theme::{Depth, Scheme, Theme};
use serde_json::Value;

/// The responses in order: the status, the seconds of `Retry-After` and
/// the body.
struct Script {
    replies: Mutex<VecDeque<(u16, Option<u64>, String)>>,
    calls: AtomicUsize,
}

impl Script {
    fn new(replies: &[(u16, Option<u64>, &str)]) -> Arc<Script> {
        Arc::new(Script {
            replies: Mutex::new(
                replies
                    .iter()
                    .map(|(s, r, b)| (*s, *r, b.to_string()))
                    .collect(),
            ),
            calls: AtomicUsize::new(0),
        })
    }
}

impl Transport for Script {
    fn get(&self, _: &str, _: &[(String, String)]) -> Result<Reply, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let (status, retry_after, body) = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .ok_or("no response left")?;
        Ok(Reply {
            status,
            content_type: None,
            retry_after,
            body: Box::new(std::io::Cursor::new(body.into_bytes())),
        })
    }
}

const SLOW: &str = r#"{"type":"about:blank","title":"Too many requests","status":429,"detail":"wait","code":"rate_limited","rsim_json":2}"#;
const SIGN_IN: &str = r#"{"type":"about:blank","title":"Sign-in needed","status":401,"detail":"no token","code":"unauthorized","rsim_json":2}"#;

static WAITED: AtomicU64 = AtomicU64::new(0);

fn record(d: Duration) {
    WAITED.fetch_add(d.as_secs(), Ordering::SeqCst);
}

fn never(_: Duration) {}

#[test]
fn a_429_waits_for_retry_after_and_sends_the_request_again() {
    let s = Script::new(&[
        (429, Some(2), SLOW),
        (429, None, SLOW),
        (200, None, "{\"a\":1}"),
    ]);
    let api = Api::new(s.clone()).with_wait(record);
    let v: Value = api.json("/v1/twins", &[]).unwrap();
    assert_eq!(v["a"], 1);
    assert_eq!(s.calls.load(Ordering::SeqCst), 3);
    assert_eq!(WAITED.load(Ordering::SeqCst), 3);
}

#[test]
fn a_429_after_3_waits_gives_the_problem() {
    let s = Script::new(&[(429, Some(1), SLOW); 4]);
    let api = Api::new(s.clone()).with_wait(never);
    let r = api.json::<Value>("/v1/twins", &[]);
    assert!(
        matches!(&r, Err(ApiError::Problem { status: 429, code, .. }) if code == "rate_limited"),
        "{r:?}"
    );
    assert_eq!(s.calls.load(Ordering::SeqCst), 4);
}

#[test]
fn a_401_gives_the_problem_title() {
    let api = Api::new(Script::new(&[(401, None, SIGN_IN)]));
    let r = api.json::<Value>("/v1/twins", &[]);
    assert_eq!(
        r.unwrap_err(),
        ApiError::Unauthorized {
            title: "Sign-in needed".into()
        }
    );
}

#[test]
fn a_401_stops_the_app_with_the_problem_title() {
    let api = Api::new(Script::new(&[(401, None, SIGN_IN), (401, None, SIGN_IN)]));
    let mut a = App::new(Options {
        theme: Theme::new(Scheme::Mono, Depth::Indexed),
        motion: false,
        instance: "https://rsim.example.net".into(),
        twin: None,
    });
    for job in a.start() {
        let done = app::run(&api, job);
        assert!(a.done(done).is_empty());
    }
    assert!(a.quit);
    assert_eq!(a.fatal.as_deref(), Some("Sign-in needed"));
}

#[test]
fn a_body_that_is_not_a_problem_gives_the_status() {
    let api = Api::new(Script::new(&[(502, None, "bad gateway")]));
    let r = api.json::<Value>("/v1/twins", &[]);
    assert_eq!(r.unwrap_err().to_string(), "HTTP status 502");
}
