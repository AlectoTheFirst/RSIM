//! Shared helpers for the integration tests of the workspace. Never a normal
//! dependency of a product crate.

pub mod delta;
pub mod fixture_store;
pub mod spans;
pub mod triangle;

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;

#[test]
fn independent_cases_report_both_failures_in_order() {
    fn first() {
        panic!("missing forward branch");
    }
    fn second() {
        panic!("wrong reply owner");
    }
    let failure =
        std::panic::catch_unwind(|| cases::check!(first, second)).expect_err("both cases failed");
    assert_eq!(
        failure.downcast_ref::<String>().unwrap(),
        "first: missing forward branch\nsecond: wrong reply owner"
    );
}
