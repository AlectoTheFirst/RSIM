//! Encode one response at a time, keeping a single page live.

use rsim_contract::table::{Selection, TableOut};

#[derive(Debug)]
pub struct Export {
    pub matches: usize,
    pub first_rows: usize,
    pub first_bytes: usize,
    pub rows: usize,
    pub bytes: usize,
    pub pages: usize,
}

pub fn export(mut show: impl FnMut(&Selection) -> TableOut) -> Export {
    let mut selection = Selection::default();
    let mut result = Export {
        matches: 0,
        first_rows: 0,
        first_bytes: 0,
        rows: 0,
        bytes: 0,
        pages: 0,
    };
    loop {
        let page = show(&selection);
        let rows = page.rows.len();
        let bytes = serde_json::to_vec(&page).unwrap().len();
        if result.pages == 0 {
            result.matches = page.total;
            result.first_rows = rows;
            result.first_bytes = bytes;
        }
        assert_eq!(page.total, result.matches);
        result.pages += 1;
        result.rows += rows;
        result.bytes += bytes;
        let Some(next) = page.next_cursor else { break };
        assert!(rows > 0 && result.rows < result.matches);
        assert_ne!(selection.cursor.as_ref(), Some(&next));
        selection.cursor = Some(next);
    }
    assert_eq!(result.rows, result.matches);
    result
}

pub fn cost(bytes: isize, returned: usize) -> String {
    if returned == 0 {
        "no rows".into()
    } else {
        format!("{:.1} B per returned row", bytes as f64 / returned as f64)
    }
}
