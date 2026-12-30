//! One bounded LRU per immutable twin. A plan stores row numbers, never
//! values or permissions. Its caller authorizes the table on every read.
//! A weak token identifies a comparison twin without keeping it loaded.
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};

use super::{
    Change, DiffCounts, Frame, Page, Selection, TableDef, bounds, longest, page_of, plan,
    projection, show,
};

const MAX_PLANS: usize = 8;
const PLAN_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct Pager {
    identity: Arc<()>,
    plans: Mutex<VecDeque<Entry>>,
    #[cfg(test)]
    pub(super) evictions: std::sync::atomic::AtomicUsize,
}

struct Key {
    table: &'static str,
    selection: Box<[u8]>,
    before: Option<Weak<()>>,
}

impl Key {
    fn same(&self, other: &Self) -> bool {
        self.table == other.table
            && self.selection == other.selection
            && match (&self.before, &other.before) {
                (None, None) => true,
                (Some(a), Some(b)) => Weak::ptr_eq(a, b),
                _ => false,
            }
    }

    fn diff(def: &TableDef, before: &Pager) -> Self {
        Self {
            table: def.name,
            selection: Box::default(),
            before: Some(Arc::downgrade(&before.identity)),
        }
    }
}

#[derive(Clone)]
enum Data {
    Rows(Arc<[u32]>),
    Changes(Arc<[Change]>, DiffCounts),
}

struct Entry {
    key: Key,
    data: Data,
}

impl Entry {
    fn bytes(&self) -> usize {
        let data = match &self.data {
            Data::Rows(rows) => size_of_val(rows.as_ref()),
            Data::Changes(rows, _) => size_of_val(rows.as_ref()),
        };
        size_of::<Self>() + 2 * size_of::<usize>() + self.key.selection.len() + data
    }
}

impl Pager {
    fn get(&self, key: &Key) -> Option<Data> {
        let mut plans = self.plans.lock().unwrap_or_else(|e| e.into_inner());
        plans.retain(|p| p.key.before.as_ref().is_none_or(|b| b.strong_count() > 0));
        let index = plans.iter().position(|p| p.key.same(key))?;
        let entry = plans.remove(index)?;
        let data = entry.data.clone();
        plans.push_back(entry);
        Some(data)
    }

    fn put(&self, key: Key, data: Data) {
        let entry = Entry { key, data };
        let needed = entry.bytes();
        if needed > PLAN_BYTES {
            return;
        }
        let mut plans = self.plans.lock().unwrap_or_else(|e| e.into_inner());
        plans.retain(|p| !p.key.same(&entry.key));
        while plans.len() >= MAX_PLANS
            || needed + plans.iter().map(Entry::bytes).sum::<usize>() > PLAN_BYTES
        {
            plans.pop_front();
            #[cfg(test)]
            self.evictions
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        plans.push_back(entry);
    }

    #[cfg(test)]
    pub(super) fn bytes(&self) -> usize {
        self.plans.lock().unwrap().iter().map(Entry::bytes).sum()
    }

    pub(super) fn changes(
        &self,
        def: &TableDef,
        before: &Pager,
    ) -> Option<(Arc<[Change]>, DiffCounts)> {
        let Data::Changes(changes, counts) = self.get(&Key::diff(def, before))? else {
            return None;
        };
        Some((changes, counts))
    }

    pub(super) fn save_changes(
        &self,
        def: &TableDef,
        before: &Pager,
        changes: Vec<Change>,
        counts: DiffCounts,
    ) {
        if size_of_val(changes.as_slice()) <= PLAN_BYTES {
            self.put(
                Key::diff(def, before),
                Data::Changes(changes.into(), counts),
            );
        }
    }

    /// The frame belongs to this pager's twin. Sort ranks break ties by
    /// stable key-order row number. Offset cursors remain valid on eviction.
    pub(crate) fn page(
        &self,
        def: &TableDef,
        frame: &Frame,
        sel: &Selection,
        lpm: Option<(&str, &str)>,
    ) -> Result<Page, String> {
        // Natural order needs no plan. For very large unsorted views keep
        // the bounded range scan instead of gathering an uncacheable array.
        if lpm.is_none()
            && sel.sort.is_none()
            && ((sel.filters.is_empty() && sel.typed.is_empty())
                || frame.len() > PLAN_BYTES / size_of::<u32>())
        {
            return show(def, frame, sel);
        }
        let key = Key {
            table: def.name,
            selection: serde_json::to_vec(&(
                &sel.filters,
                &sel.typed,
                &sel.sort,
                &sel.columns,
                lpm,
            ))
            .map_err(|e| e.to_string())?
            .into_boxed_slice(),
            before: None,
        };
        if let Some(Data::Rows(rows)) = self.get(&key) {
            let (start, end) = bounds(sel, rows.len())?;
            return Ok(page_of(
                frame,
                projection(def, sel)?,
                &rows[start..end],
                rows.len(),
                end,
            ));
        }
        let mut plan = plan(def, frame, sel)?;
        let mut rows = match lpm {
            Some((column, address)) => longest(def, frame, &mut plan, column, address)?,
            None => plan.rows(frame),
        };
        let proj = projection(def, sel)?;
        let total = rows.len();
        let (start, end) = bounds(sel, total)?;
        let save = (start > 0 || end < total)
            && key.selection.len() + size_of_val(rows.as_slice()) <= PLAN_BYTES;
        plan.order(frame, &mut rows, if save { total } else { end });
        let page = page_of(frame, proj, &rows[start..end], total, end);
        if save {
            self.put(key, Data::Rows(rows.into()));
        }
        Ok(page)
    }
}
