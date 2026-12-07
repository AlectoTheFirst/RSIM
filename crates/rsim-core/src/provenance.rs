//! Provenance: the source spans from which a function instance came.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

/// The end of the file of a row span.
pub const ROW_MARK: &str = "#row";

thread_local! {
    /// The file names of the spans of the outermost call of
    /// [`share_span_files`] on this thread. `None` outside such a call.
    static FILES: RefCell<Option<BTreeSet<Arc<str>>>> = const { RefCell::new(None) };
}

/// Runs `f` with one `Arc` for each file name of the spans that
/// [`SourceSpan::new`], [`SourceSpan::line`] and [`SourceSpan::row`] make on
/// this thread during `f`. A call inside another call uses the file names of
/// the outer call. The outer call frees the file names when it returns.
pub fn share_span_files<R>(f: impl FnOnce() -> R) -> R {
    /// True for the outermost call, which frees the file names on drop.
    struct Call(bool);
    impl Drop for Call {
        fn drop(&mut self) {
            if self.0 {
                FILES.with(|s| *s.borrow_mut() = None);
            }
        }
    }
    let _call = Call(FILES.with(|s| {
        let mut s = s.borrow_mut();
        let outer = s.is_none();
        if outer {
            *s = Some(BTreeSet::new());
        }
        outer
    }));
    f()
}

/// The shared `Arc` of a file name inside [`share_span_files`], else a new
/// one.
fn file_arc(file: &str) -> Arc<str> {
    FILES.with(|s| match s.borrow_mut().as_mut() {
        Some(files) => match files.get(file) {
            Some(a) => a.clone(),
            None => {
                let a: Arc<str> = Arc::from(file);
                files.insert(a.clone());
                a
            }
        },
        None => Arc::from(file),
    })
}

/// Whether a file of a span names the rows of a table, not the lines of a
/// text.
pub fn is_row_file(file: &str) -> bool {
    file.ends_with(ROW_MARK)
}

/// A file and an inclusive line range. In a row span, the file ends with
/// [`ROW_MARK`] and the lines are the row numbers of a table, from 1.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceSpan {
    pub file: Arc<str>,
    pub first_line: u32,
    pub last_line: u32,
}

impl SourceSpan {
    pub fn new(file: impl AsRef<str>, first_line: u32, last_line: u32) -> Self {
        Self::with_file(file_arc(file.as_ref()), first_line, last_line)
    }

    /// The span of the lines `first_line` to `last_line` of the file
    /// `file`, with that `Arc`.
    pub fn with_file(file: Arc<str>, first_line: u32, last_line: u32) -> Self {
        assert!(
            first_line <= last_line,
            "a source span must not run backwards"
        );
        Self {
            file,
            first_line,
            last_line,
        }
    }

    pub fn line(file: impl AsRef<str>, line: u32) -> Self {
        Self::new(file, line, line)
    }

    /// The span of the row `row`, from 1, of a table read from `file`.
    pub fn row(file: impl AsRef<str>, row: u32) -> Self {
        Self::line(format!("{}{ROW_MARK}", file.as_ref()), row)
    }

    /// Whether the span names the rows of a table.
    pub fn is_row(&self) -> bool {
        is_row_file(&self.file)
    }
}

impl fmt::Debug for SourceSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first_line == self.last_line {
            write!(f, "{}:{}", self.file, self.first_line)
        } else {
            write!(f, "{}:{}-{}", self.file, self.first_line, self.last_line)
        }
    }
}

impl fmt::Display for SourceSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_spans_of_one_file_share_one_arc_inside_a_shared_call() {
        let (a, b, c, row) = share_span_files(|| {
            let a = SourceSpan::new("r1/config", 1, 2);
            let b = SourceSpan::line(String::from("r1/config"), 7);
            let c = share_span_files(|| SourceSpan::new("r1/config", 3, 3));
            let row = (
                SourceSpan::row("r1/routes", 1),
                SourceSpan::row("r1/routes", 2),
            );
            (a, b, c, row)
        });
        assert!(Arc::ptr_eq(&a.file, &b.file));
        assert!(Arc::ptr_eq(&a.file, &c.file));
        assert!(Arc::ptr_eq(&row.0.file, &row.1.file));
        assert_eq!(&*row.0.file, "r1/routes#row");
        // The outer call freed its file names.
        let d = SourceSpan::new("r1/config", 1, 2);
        let e = SourceSpan::new("r1/config", 1, 2);
        assert!(!Arc::ptr_eq(&d.file, &a.file));
        assert!(!Arc::ptr_eq(&d.file, &e.file));
        assert_eq!(d, a);
    }

    #[test]
    fn a_panic_in_a_shared_call_frees_its_file_names() {
        let r = std::panic::catch_unwind(|| {
            share_span_files(|| {
                let _ = SourceSpan::new("r1/config", 1, 1);
                panic!("stop");
            })
        });
        assert!(r.is_err());
        FILES.with(|s| assert!(s.borrow().is_none()));
    }
}
