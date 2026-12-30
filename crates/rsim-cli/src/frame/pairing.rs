//! Stable matching within one equal-key run of a table difference.

use std::{collections::HashMap, hash::Hash, ops::Range};

/// Prepend in reverse order so each lookup consumes the earliest unmatched
/// row of that value. Neither output depends on dictionary iteration order.
pub(super) fn unmatched<T: Hash + Eq>(
    before: Range<usize>,
    after: Range<usize>,
    value: impl Fn(usize, usize) -> T,
) -> (Vec<u32>, Vec<u32>) {
    let mut heads: HashMap<T, Option<usize>> = HashMap::new();
    let mut next = vec![None; after.len()];
    let mut used = vec![false; after.len()];
    for row in after.clone().rev() {
        let head = heads.entry(value(1, row)).or_default();
        next[row - after.start] = head.replace(row - after.start);
    }
    let mut removed = Vec::new();
    for row in before {
        if let Some(head) = heads.get_mut(&value(0, row))
            && let Some(i) = *head
        {
            used[i] = true;
            *head = next[i];
        } else {
            removed.push(row as u32);
        }
    }
    let added = after
        .zip(used)
        .filter_map(|(i, used)| (!used).then_some(i as u32))
        .collect();
    (removed, added)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_occurrences_match_the_ordered_scan_even_with_repeated_and_removed_values() {
        let groups: Vec<Vec<usize>> = (0..=5)
            .flat_map(|len| {
                (0..3_usize.pow(len)).map(move |mut n| {
                    (0..len)
                        .map(|_| {
                            let v = n % 3;
                            n /= 3;
                            v
                        })
                        .collect()
                })
            })
            .collect();
        for a in &groups {
            for b in &groups {
                let mut used = vec![false; b.len()];
                let mut removed = vec![];
                for (i, x) in a.iter().enumerate() {
                    if let Some(j) = (0..b.len()).find(|&j| !used[j] && b[j] == *x) {
                        used[j] = true;
                    } else {
                        removed.push((7 + i) as u32);
                    }
                }
                let added = (0..b.len())
                    .filter(|&j| !used[j])
                    .map(|j| (4 + j) as u32)
                    .collect();
                let actual = unmatched(7..7 + a.len(), 4..4 + b.len(), |side, i| {
                    if side == 0 { a[i - 7] } else { b[i - 4] }
                });
                assert_eq!(actual, (removed, added), "{a:?} {b:?}");
            }
        }
    }
}
