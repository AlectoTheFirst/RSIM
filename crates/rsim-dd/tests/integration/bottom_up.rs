//! The node constructor: a set of prefixes built from the leaves up is the
//! same edge as the union of the literal cubes of its prefixes.

use proptest::prelude::*;
use rsim_dd::{Dd, DdError, Edge};

/// The number of bits of a value.
const W: u32 = 12;
/// The levels of the value bits are 2 apart, with other levels between and
/// above them.
fn lvl(i: u32) -> u32 {
    3 + 2 * i
}
const LEVELS: u32 = 3 + 2 * W + 2;

/// A prefix: the value of its first `len` bits, and `len`.
type P = (u32, u32);

fn bit(v: u32, i: u32) -> bool {
    v >> (W - 1 - i) & 1 == 1
}

fn top_down(dd: &mut Dd, ps: &[P]) -> Edge {
    let mut acc = Edge::FALSE;
    for &(v, len) in ps {
        let lits: Vec<(u32, bool)> = (0..len).map(|i| (lvl(i), bit(v, i))).collect();
        let c = dd.literals(&lits).unwrap();
        acc = dd.or(acc, c).unwrap();
    }
    acc
}

/// The union of the prefixes in `ps` below `depth`, built with
/// [`Dd::mk_node`] only. `ps` holds the prefixes that agree with the path.
fn bottom_up(dd: &mut Dd, ps: &[P], depth: u32) -> Edge {
    if ps.is_empty() {
        return Edge::FALSE;
    }
    if ps.iter().any(|&(_, len)| len == depth) {
        return Edge::TRUE;
    }
    let (one, zero): (Vec<P>, Vec<P>) = ps.iter().partition(|&&(v, _)| bit(v, depth));
    let lo = bottom_up(dd, &zero, depth + 1);
    let hi = bottom_up(dd, &one, depth + 1);
    dd.mk_node(lvl(depth), lo, hi).unwrap()
}

fn prefixes() -> impl Strategy<Value = Vec<P>> {
    proptest::collection::vec((0u32..1 << W, 0u32..=W), 0..24).prop_map(|ps| {
        ps.into_iter()
            .map(|(v, len)| {
                let mask = if len == 0 { 0 } else { !0u32 << (W - len) };
                (v & mask & ((1 << W) - 1), len)
            })
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn a_bottom_up_build_gives_the_edge_of_the_top_down_build(ps in prefixes()) {
        let mut dd = Dd::new(LEVELS);
        let want = top_down(&mut dd, &ps);
        let got = bottom_up(&mut dd, &ps, 0);
        prop_assert_eq!(got, want);
        dd.validate().unwrap();
    }

    #[test]
    fn a_bottom_up_build_with_a_complement_child_gives_the_edge_of_ite(
        a in prefixes(),
        b in prefixes(),
    ) {
        let mut dd = Dd::new(LEVELS);
        let lo = top_down(&mut dd, &a).not();
        let hi = top_down(&mut dd, &b);
        let got = dd.mk_node(1, lo, hi).unwrap();
        let v = dd.var(1).unwrap();
        prop_assert_eq!(got, dd.ite(v, hi, lo).unwrap());
        dd.validate().unwrap();
    }
}

fn a_node_with_equal_children_is_the_child() {
    let mut dd = Dd::new(LEVELS);
    let x = dd.var(5).unwrap();
    assert_eq!(dd.mk_node(2, x, x).unwrap(), x);
}

#[test]
fn a_node_above_its_level_or_outside_the_arena_is_refused() {
    crate::cases::check!(
        a_node_above_its_level_or_outside_the_arena_is_refused_case,
        a_node_with_equal_children_is_the_child,
    );
}

fn a_node_above_its_level_or_outside_the_arena_is_refused_case() {
    let mut dd = Dd::new(LEVELS);
    let x = dd.var(5).unwrap();
    assert!(matches!(
        dd.mk_node(5, Edge::FALSE, x),
        Err(DdError::InvariantBroken(_))
    ));
    assert!(matches!(
        dd.mk_node(7, Edge::FALSE, x),
        Err(DdError::InvariantBroken(_))
    ));
    assert!(matches!(
        dd.mk_node(LEVELS, Edge::FALSE, Edge::TRUE),
        Err(DdError::LevelOutOfRange { .. })
    ));
}
