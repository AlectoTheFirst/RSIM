//! The check that each function of a twin has a source span, and that the
//! spans of one file share one `Arc`.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsim_engine::Twin;

/// Panics with the ids of the functions of `t` that have no source span.
pub fn assert_spans(t: &Twin) {
    assert!(t.function_count() > 0, "source scan has no functions");
    let empty: Vec<String> = t
        .functions()
        .filter(|f| f.provenance().is_empty())
        .map(|f| f.id().to_string())
        .collect();
    assert!(empty.is_empty(), "functions with no source span: {empty:?}");
}

/// Panics with each file of the spans of the functions of `t` that has 2 or
/// more `Arc`s.
#[allow(dead_code)]
pub fn assert_shared_files(t: &Twin, expected: &str) {
    let mut first: BTreeMap<String, Arc<str>> = BTreeMap::new();
    let mut uses = 0;
    let mut twice: Vec<String> = Vec::new();
    for f in t.functions() {
        for s in f.provenance() {
            uses += usize::from(s.file.as_ref() == expected);
            let held = first
                .entry(s.file.to_string())
                .or_insert_with(|| s.file.clone());
            if !Arc::ptr_eq(held, &s.file) {
                twice.push(s.file.to_string());
            }
        }
    }
    twice.sort();
    twice.dedup();
    assert!(first.len() > 1, "{first:?}");
    assert!(
        uses >= 2,
        "{expected} occurs {uses} times, expected multiple uses"
    );
    assert!(twice.is_empty(), "files with 2 or more Arcs: {twice:?}");
}
