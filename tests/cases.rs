//! Run independent cases to completion and report every failing case together.

use std::panic::{AssertUnwindSafe, catch_unwind};

type Case<'a> = (&'a str, &'a dyn Fn());

#[track_caller]
pub fn run(cases: &[Case<'_>]) {
    assert!(!cases.is_empty(), "empty case list");
    let mut failures = Vec::new();
    // Fixtures shared by cases are immutable. Some contain lazy caches
    // whose trait objects do not implement RefUnwindSafe.
    for &(name, check) in cases {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(check)) {
            let detail = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("non-string panic");
            failures.push(format!("{name}: {detail}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

macro_rules! check {
    ($($case:path),+ $(,)?) => {
        $crate::cases::run(&[$((stringify!($case), &$case)),+])
    };
}
pub(crate) use check;
