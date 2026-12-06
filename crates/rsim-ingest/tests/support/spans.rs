//! The check that each function of a twin has a source span.

use rsim_engine::Twin;

/// Panics with the ids of the functions of `t` that have no source span.
pub fn assert_spans(t: &Twin) {
    let empty: Vec<String> = t
        .functions()
        .filter(|f| f.provenance().is_empty())
        .map(|f| f.id().to_string())
        .collect();
    assert!(empty.is_empty(), "functions with no source span: {empty:?}");
}
