//! The set algebra, random operation sequences with the validator, the
//! operation caches, and the arenas.

use crate::common;

use std::sync::Arc;
use std::thread;

use common::*;
use proptest::prelude::*;
use rsim_dd::{Dd, DdError, Edge};

const N: u32 = 24;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn set_algebra_holds(fa in formula(N, 5), fb in formula(N, 5), s in swaps(N)) {
        let mut dd = Dd::new(N);
        let a = build(&mut dd, &fa).unwrap();
        let b = build(&mut dd, &fb).unwrap();
        prop_assert_eq!(a.not().not(), a);
        prop_assert_eq!(dd.and(a, a.not()).unwrap(), Edge::FALSE);
        prop_assert_eq!(dd.or(a, a.not()).unwrap(), Edge::TRUE);
        let or = dd.or(a, b).unwrap();
        let and_not = dd.and(a.not(), b.not()).unwrap();
        prop_assert_eq!(or.not(), and_not);
        let and = dd.and(a, b).unwrap();
        let or_not = dd.or(a.not(), b.not()).unwrap();
        prop_assert_eq!(and.not(), or_not);
        prop_assert_eq!(dd.diff(a, b).unwrap(), dd.and(a, b.not()).unwrap());
        prop_assert_eq!(dd.and(a, b).unwrap(), dd.and(b, a).unwrap());
        prop_assert_eq!(dd.xor(a, b).unwrap(), dd.xor(b.not(), a.not()).unwrap());
        let pairs: Vec<(u32, u32)> = s.iter().flat_map(|&(x, y)| [(x, y), (y, x)]).collect();
        let m = dd.map(&pairs).unwrap();
        let r = dd.rename(a, m).unwrap();
        prop_assert_eq!(dd.rename(r, m).unwrap(), a);
        dd.validate().unwrap();
    }
}

/// One step of an operation sequence on a pool of functions.
#[derive(Clone, Debug)]
enum Step {
    Var(u32),
    Not(usize),
    And(usize, usize),
    Or(usize, usize),
    Xor(usize, usize),
    Diff(usize, usize),
    Ite(usize, usize, usize),
    Exists(usize, Vec<u32>),
    AndExists(usize, usize, Vec<u32>),
    Rename(usize, Vec<(u32, u32)>),
}

fn step() -> impl Strategy<Value = Step> {
    let i = || 0usize..64;
    prop_oneof![
        3 => (0..N).prop_map(Step::Var),
        1 => i().prop_map(Step::Not),
        3 => (i(), i()).prop_map(|(a, b)| Step::And(a, b)),
        3 => (i(), i()).prop_map(|(a, b)| Step::Or(a, b)),
        2 => (i(), i()).prop_map(|(a, b)| Step::Xor(a, b)),
        2 => (i(), i()).prop_map(|(a, b)| Step::Diff(a, b)),
        1 => (i(), i(), i()).prop_map(|(a, b, c)| Step::Ite(a, b, c)),
        1 => (i(), levels(N, 4)).prop_map(|(a, l)| Step::Exists(a, l)),
        1 => (i(), i(), levels(N, 4)).prop_map(|(a, b, l)| Step::AndExists(a, b, l)),
        1 => (i(), swaps(N)).prop_map(|(a, s)| Step::Rename(a, s)),
    ]
}

/// Interpret pool references at the size the pool had when the step ran.
fn truth(steps: &[Step], index: usize, bits: u32) -> bool {
    if index < 2 {
        return index == 0;
    }
    let value = |i: &usize, assignment| truth(steps, i % index, assignment);
    let quantified = |levels: &[u32], a: &usize, b: Option<&usize>| {
        (0..1u32 << levels.len()).any(|assignment| {
            let mut probe = bits;
            for (position, &level) in levels.iter().enumerate() {
                probe = (probe & !(1 << level)) | (((assignment >> position) & 1) << level);
            }
            value(a, probe) && b.is_none_or(|i| value(i, probe))
        })
    };
    match &steps[index - 2] {
        Step::Var(level) => bits & (1 << level) != 0,
        Step::Not(a) => !value(a, bits),
        Step::And(a, b) => value(a, bits) && value(b, bits),
        Step::Or(a, b) => value(a, bits) || value(b, bits),
        Step::Xor(a, b) => value(a, bits) != value(b, bits),
        Step::Diff(a, b) => value(a, bits) && !value(b, bits),
        Step::Ite(a, b, c) => value(if value(a, bits) { b } else { c }, bits),
        Step::Exists(a, levels) => quantified(levels, a, None),
        Step::AndExists(a, b, levels) => quantified(levels, a, Some(b)),
        Step::Rename(a, swaps) => {
            let mut permuted = bits;
            for &(i, j) in swaps {
                if ((bits >> i) ^ (bits >> j)) & 1 != 0 {
                    permuted ^= (1 << i) | (1 << j);
                }
            }
            value(a, permuted)
        }
    }
}

/// Runs the steps. Each step adds its result to the pool. An index picks a
/// pool entry modulo the pool size.
fn run(dd: &mut Dd, pool: &mut Vec<Edge>, steps: &[Step]) -> Result<(), DdError> {
    for s in steps {
        let p = |i: &usize| pool[i % pool.len()];
        let r = match s {
            Step::Var(l) => dd.var(*l)?,
            Step::Not(a) => p(a).not(),
            Step::And(a, b) => dd.and(p(a), p(b))?,
            Step::Or(a, b) => dd.or(p(a), p(b))?,
            Step::Xor(a, b) => dd.xor(p(a), p(b))?,
            Step::Diff(a, b) => dd.diff(p(a), p(b))?,
            Step::Ite(a, b, c) => dd.ite(p(a), p(b), p(c))?,
            Step::Exists(a, l) => {
                let c = dd.cube(l)?;
                dd.exists(p(a), c)?
            }
            Step::AndExists(a, b, l) => {
                let c = dd.cube(l)?;
                dd.and_exists(p(a), p(b), c)?
            }
            Step::Rename(a, s) => {
                let pairs: Vec<(u32, u32)> =
                    s.iter().flat_map(|&(x, y)| [(x, y), (y, x)]).collect();
                let m = dd.map(&pairs)?;
                dd.rename(p(a), m)?
            }
        };
        pool.push(r);
        dd.validate()?;
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn operation_sequences_keep_the_arena_valid(steps in prop::collection::vec(step(), 1..60)) {
        let mut dd = Dd::new(N);
        let mut pool = vec![Edge::TRUE, Edge::FALSE];
        run(&mut dd, &mut pool, &steps).unwrap();
    }

    #[test]
    fn the_caches_do_not_change_a_result(steps in prop::collection::vec(step(), 1..60)) {
        let mut on = Dd::new(N);
        let mut off = Dd::new(N);
        off.set_caches(false);
        let mut p_on = vec![Edge::TRUE, Edge::FALSE];
        let mut p_off = p_on.clone();
        run(&mut on, &mut p_on, &steps).unwrap();
        run(&mut off, &mut p_off, &steps).unwrap();
        prop_assert_eq!(&p_on, &p_off);
        prop_assert_eq!(on.local_nodes(), off.local_nodes());
        for bits in [0, u32::MAX, 0x555555, 0xaaaaaa, 0xd79132, 0x1254ed] {
            for (i, (&a, &b)) in p_on.iter().zip(&p_off).enumerate() {
                let assignment = |level| (bits >> level) & 1 != 0;
                let expected = truth(&steps, i, bits);
                prop_assert_eq!(on.eval(a, assignment).unwrap(), expected, "on step {} bits {}", i, bits);
                prop_assert_eq!(off.eval(b, assignment).unwrap(), expected, "off step {} bits {}", i, bits);
            }
        }
    }

    #[test]
    fn a_scratch_arena_on_a_frozen_arena_stays_valid(
        twin in prop::collection::vec(step(), 1..30),
        query in prop::collection::vec(step(), 1..40),
    ) {
        let mut root = Dd::new(N);
        let mut pool = vec![Edge::TRUE, Edge::FALSE];
        run(&mut root, &mut pool, &twin).unwrap();
        let frozen = root.freeze().unwrap();
        frozen.validate().unwrap();
        let mut scratch = Dd::scratch(Arc::clone(&frozen), None);
        let mut q = pool.clone();
        run(&mut scratch, &mut q, &query).unwrap();
        // The functions of the twin need no new node in the scratch arena.
        let mut again = Dd::scratch(Arc::clone(&frozen), None);
        let mut p2 = vec![Edge::TRUE, Edge::FALSE];
        run(&mut again, &mut p2, &twin).unwrap();
        prop_assert_eq!(&p2, &pool);
        prop_assert_eq!(again.local_nodes(), 0);
    }

    #[test]
    fn a_sweep_keeps_each_root_and_changes_no_result(
        twin in prop::collection::vec(step(), 1..20),
        query in prop::collection::vec(step(), 1..60),
        keep in prop::collection::vec(any::<bool>(), 60),
    ) {
        let mut root = Dd::new(N);
        let mut pool = vec![Edge::TRUE, Edge::FALSE];
        run(&mut root, &mut pool, &twin).unwrap();
        let frozen = root.freeze().unwrap();
        let mut plain = Dd::scratch(Arc::clone(&frozen), None);
        let mut swept = Dd::scratch(Arc::clone(&frozen), None);
        let (mut p_plain, mut p_swept) = (pool.clone(), pool);
        for (k, s) in query.iter().enumerate() {
            run(&mut plain, &mut p_plain, std::slice::from_ref(s)).unwrap();
            run(&mut swept, &mut p_swept, std::slice::from_ref(s)).unwrap();
            if !keep[k] && p_plain.len() > 2 {
                p_plain.pop();
                p_swept.pop();
            }
            swept.collect(&p_swept).unwrap();
            swept.validate().unwrap();
            let nodes = plain.local_nodes();
            for (&expected, &actual) in p_plain.iter().zip(&p_swept) {
                prop_assert_eq!(plain.import(&swept, actual).unwrap(), expected, "root after step {}", k);
            }
            prop_assert_eq!(plain.local_nodes(), nodes);
        }
        prop_assert!(swept.live_nodes() <= plain.live_nodes());
        prop_assert!(swept.local_nodes() >= plain.local_nodes());
        for (i, (a, b)) in p_plain.iter().zip(&p_swept).enumerate() {
            prop_assert_eq!(plain.sat_count(*a).unwrap(), swept.sat_count(*b).unwrap());
            prop_assert_eq!(plain.size(*a).unwrap(), swept.size(*b).unwrap());
            for (c, d) in p_plain.iter().zip(&p_swept).skip(i) {
                prop_assert_eq!(a == c, b == d);
            }
        }
    }
}

#[test]
fn a_sweep_frees_the_nodes_that_no_root_reaches_and_reuses_their_slots() {
    let frozen = Dd::new(N).freeze().unwrap();
    let mut dd = Dd::scratch(frozen, None);
    let keep = dd.var(0).unwrap();
    sample(&mut dd);
    let made = dd.local_nodes();
    let live = dd.live_nodes();
    assert!(dd.collect(&[keep]).unwrap() > 0);
    assert_eq!(dd.live_nodes(), 1);
    assert_eq!(dd.local_nodes(), made);
    assert_eq!(dd.var(0).unwrap(), keep);
    // The function comes back in the free slots with the same members.
    let again = sample(&mut dd);
    assert_eq!(dd.live_nodes(), live);
    assert_eq!(dd.sat_count(again).unwrap(), 1u128 << (N - 8));
    check_sample(&dd, again);
    dd.validate().unwrap();
}

fn an_edge_to_a_swept_node_gives_an_error_with_no_reuse() {
    let frozen = Dd::new(N).freeze().unwrap();
    let mut dd = Dd::scratch(frozen, None);
    dd.set_reuse(false);
    let keep = dd.var(1).unwrap();
    let gone = dd.var(2).unwrap();
    dd.collect(&[keep]).unwrap();
    assert!(dd.and(keep, gone).is_err());
    assert!(dd.and(keep, keep).is_ok());
    let v = dd.var(3).unwrap();
    assert_ne!(v, gone);
    dd.validate().unwrap();
}

#[test]
fn a_root_arena_does_not_sweep() {
    let mut dd = Dd::new(N);
    let v = dd.var(0).unwrap();
    assert!(dd.collect(&[v]).is_err());
}

fn check_sample(dd: &Dd, edge: Edge) {
    for parity in [0, 1] {
        assert!(dd.eval(edge, |l| l % 3 == parity).unwrap());
        for pair in (0..N).step_by(3) {
            assert!(!dd.eval(edge, |l| (l % 3 == parity) ^ (l == pair)).unwrap());
        }
    }
}

fn sample(dd: &mut Dd) -> Edge {
    let mut acc = Edge::TRUE;
    for l in (0..N).step_by(3) {
        let v = dd.var(l).unwrap();
        let w = dd.var(l + 1).unwrap();
        let x = dd.xor(v, w).unwrap();
        acc = dd.and(acc, x).unwrap();
    }
    acc
}

#[test]
fn shared_imports_survive_growth_release_and_sweeping_at_each_boundary() {
    for boundary in [128, 1024, 4096] {
        for n in [boundary - 1, boundary, boundary + 1] {
            let mut base = Dd::new(n + 2);
            let shared = base.var(n + 1).unwrap();
            let base = base.freeze().unwrap();
            let mut src = Dd::scratch(Arc::clone(&base), None);
            src.set_shadow(false);
            let lits: Vec<_> = (0..n).map(|i| (i, i % 2 == 0)).collect();
            let root = src.literals(&lits).unwrap();
            for reuse in [false, true] {
                let mut dst = Dd::scratch(Arc::clone(&base), None);
                dst.set_shadow(false);
                dst.set_reuse(reuse);
                let expected = dst.import(&src, root).unwrap();
                assert_eq!(dst.import(&src, !root).unwrap(), !expected);
                assert_eq!(dst.import(&src, shared).unwrap(), shared);
                assert_eq!(dst.live_nodes(), n as usize);
                let gone = dst.var(n).unwrap();
                assert_eq!(dst.literals(&lits).unwrap(), expected);
                assert_eq!(dst.collect(&[shared, expected]).unwrap(), 1);
                assert_eq!(dst.import(&src, root).unwrap(), expected);
                dst.release_tables();
                assert_eq!(dst.import(&src, !root).unwrap(), !expected);
                assert_ne!(dst.var(n).unwrap(), gone);
                assert!(dst.eval(gone, |_| true).is_err());
                assert_eq!(dst.live_nodes(), n as usize + 1);
                dst.validate().unwrap();
            }
        }
    }
}

#[test]
fn a_released_arena_gives_the_same_edges_and_makes_no_duplicate_node() {
    let frozen = Dd::new(N).freeze().unwrap();
    let mut dd = Dd::scratch(frozen, None);
    let f = sample(&mut dd);
    let nodes = dd.local_nodes();
    dd.release_tables();
    assert_eq!((dd.cache_entries(), dd.unique_entries()), (0, 0));
    assert_eq!(sample(&mut dd), f);
    assert_eq!(dd.local_nodes(), nodes);
    dd.validate().unwrap();
    let g = dd.var(N - 1).unwrap();
    let h = dd.and(f, g).unwrap();
    dd.release_tables();
    assert_eq!(dd.and(g, f).unwrap(), h);
    dd.validate().unwrap();
}

fn a_scratch_arena_stops_at_its_node_budget() {
    let frozen = Dd::new(N).freeze().unwrap();
    let mut dd = Dd::scratch(frozen, Some(5));
    let mut err = None;
    for l in 0..N {
        if let Err(e) = dd.var(l) {
            err = Some(e);
            break;
        }
    }
    assert_eq!(err, Some(DdError::NodeBudget { budget: 5 }));
    assert_eq!(dd.local_nodes(), 5);
    dd.validate().unwrap();
    // The arena still works for functions that need no new node.
    let v = dd.var(0).unwrap();
    assert_eq!(dd.and(v, v.not()).unwrap(), Edge::FALSE);
}

#[test]
fn a_read_only_arena_creates_no_node() {
    let mut root = Dd::new(N);
    let v = root.var(0).unwrap();
    let frozen = root.freeze().unwrap();
    let mut ro = Dd::read_only(frozen);
    assert_eq!(ro.var(0).unwrap(), v);
    assert_eq!(ro.var(1), Err(DdError::ArenaFrozen));
}

#[test]
fn errors_name_their_kind() {
    let mut dd = Dd::new(4);
    assert_eq!(
        dd.var(4),
        Err(DdError::LevelOutOfRange {
            level: 4,
            levels: 4
        })
    );
    assert!(matches!(
        dd.map(&[(0, 1)]),
        Err(DdError::InvariantBroken(_))
    ));
    let mut other = Dd::new(4);
    let mut far = Edge::TRUE;
    for l in 0..4 {
        let v = other.var(l).unwrap();
        far = other.and(far, v).unwrap();
    }
    assert!(matches!(dd.and(far, far), Err(DdError::InvariantBroken(_))));
    assert!(dd.eval(far, |_| true).is_err());
    assert!(dd.branch(far).is_err());
    assert!(dd.top(far).is_err());
    assert!(dd.pick_one(far).is_err());
    assert!(dd.size(far).is_err());
    assert!(dd.sat_count(far).is_err());
    let v = dd.var(0).unwrap();
    assert!(matches!(
        dd.exists(v, v.not()),
        Err(DdError::InvariantBroken(_))
    ));
}

#[test]
fn threads_share_a_frozen_arena_and_get_the_same_results() {
    let mut root = Dd::new(N);
    let base = sample(&mut root);
    let frozen = root.freeze().unwrap();
    let results: Vec<(Edge, usize)> = thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let frozen = Arc::clone(&frozen);
                s.spawn(move || {
                    let mut dd = Dd::scratch(frozen, Some(100_000));
                    let extra = sample(&mut dd);
                    assert_eq!(extra, base);
                    let v = dd.var(N - 1).unwrap();
                    let r = dd.or(base, v).unwrap();
                    check_sample(&dd, extra);
                    assert!(dd.eval(r, |l| l == N - 1).unwrap());
                    assert!(dd.eval(r, |l| l % 3 == 0).unwrap());
                    assert!(!dd.eval(r, |_| false).unwrap());
                    (r, dd.local_nodes())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(results.windows(2).all(|w| w[0] == w[1]));
    check_sample(&Dd::read_only(frozen), base);
}

#[test]
fn sat_count_and_pick_one_on_a_known_set() {
    let mut dd = Dd::new(8);
    // Levels 0 to 3 are 1010: 16 assignments of the other 4 levels.
    let mut f = Edge::TRUE;
    for (l, v) in [(0, true), (1, false), (2, true), (3, false)] {
        let x = dd.var(l).unwrap();
        f = dd.and(f, if v { x } else { x.not() }).unwrap();
    }
    assert_eq!(dd.sat_count(f).unwrap(), 16);
    assert_eq!(
        dd.pick_one(f).unwrap().unwrap(),
        vec![(0, true), (1, false), (2, true), (3, false)]
    );
    assert_eq!(dd.pick_one(Edge::FALSE), Ok(None));
    assert_eq!(dd.sat_count(Edge::TRUE).unwrap(), 256);
    assert_eq!(dd.size(f), Ok(5));
    assert!(Dd::new(128).sat_count(Edge::TRUE).is_err());
}

/// A packet is a chain of 1 literal on each level. The operations recurse
/// once for each level, on a thread with the default stack.
#[test]
fn a_chain_on_all_3256_levels_runs_on_a_default_thread() {
    const LEVELS: u32 = 3256;
    let r = thread::spawn(|| {
        let mut dd = Dd::new(LEVELS);
        // The plain BDD of the shadow check recurses, so it is off here.
        dd.set_shadow(false);
        let mut a = Edge::TRUE;
        let mut b = Edge::TRUE;
        for l in (0..LEVELS).rev() {
            let v = dd.var(l).unwrap();
            a = dd.and(if l % 3 == 0 { v.not() } else { v }, a).unwrap();
            b = dd.and(if l % 5 == 0 { v.not() } else { v }, b).unwrap();
        }
        let x = dd.xor(a, b).unwrap();
        let o = dd.or(a, b).unwrap();
        let all: Vec<u32> = (0..LEVELS).step_by(2).collect();
        let cube = dd.cube(&all).unwrap();
        let e = dd.exists(o, cube).unwrap();
        let ae = dd.and_exists(a, o, cube).unwrap();
        // Reverse the order of the levels: the rename is not monotone.
        let pairs: Vec<(u32, u32)> = (0..LEVELS).map(|l| (l, LEVELS - 1 - l)).collect();
        let m = dd.map(&pairs).unwrap();
        let r = dd.rename(a, m).unwrap();
        for modulus in [3, 5] {
            let witness = |l: u32| !l.is_multiple_of(modulus);
            assert!(dd.eval(x, witness).unwrap());
            assert!(dd.eval(e, |l| l % 2 == 1 && witness(l)).unwrap());
            assert_eq!(dd.eval(ae, witness).unwrap(), modulus == 3);
            assert!(!dd.eval(e, |l| l != 1 && witness(l)).unwrap());
        }
        assert!(!dd.eval(x, |_| false).unwrap());
        assert!(dd.eval(r, |l| !(LEVELS - 1 - l).is_multiple_of(3)).unwrap());
        assert!(
            !dd.eval(r, |l| l == 1
                || !(LEVELS - 1 - l).is_multiple_of(3) && l != 2)
                .unwrap()
        );
        let back = dd.rename(r, m).unwrap();
        assert_eq!(back, a);
        dd.validate().unwrap();
        (x, e, ae, dd.size(a).unwrap())
    })
    .join()
    .unwrap();
    // 1 node for each level and the terminal.
    assert_eq!(r.3, LEVELS as usize + 1);
}

/// The truth table over the levels below `M`.
const M: u32 = 12;

fn table(dd: &Dd, f: Edge) -> Vec<bool> {
    (0..1usize << M)
        .map(|i| dd.eval(f, |l| i >> l & 1 == 1).unwrap())
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn an_import_gives_the_same_function(
        twin in prop::collection::vec(step(), 1..20),
        f in formula(M, 5),
    ) {
        let mut root = Dd::new(N);
        let mut pool = vec![Edge::TRUE, Edge::FALSE];
        run(&mut root, &mut pool, &twin).unwrap();
        let frozen = root.freeze().unwrap();
        let mut a = Dd::scratch(Arc::clone(&frozen), None);
        let e = build(&mut a, &f).unwrap();
        let want = table(&a, e);

        // A scratch arena on the same frozen arena.
        let mut b = Dd::scratch(Arc::clone(&frozen), None);
        let eb = b.import(&a, e).unwrap();
        prop_assert_eq!(table(&b, eb), want.clone());
        b.validate().unwrap();
        // The same function built in the target arena has the same edge.
        let again = build(&mut b, &f).unwrap();
        prop_assert_eq!(again, eb);

        // A root arena with no frozen base.
        let mut c = Dd::new(N);
        let ec = c.import(&a, e).unwrap();
        prop_assert_eq!(table(&c, ec), want);
        c.validate().unwrap();
    }

    #[test]
    fn literals_give_their_conjunction(lits in prop::collection::vec((0..M, any::<bool>()), 0..8)) {
        let mut dd = Dd::new(N);
        let e = dd.literals(&lits).unwrap();
        let got = table(&dd, e);
        for (i, g) in got.into_iter().enumerate() {
            let want = lits.iter().all(|&(l, v)| (i >> l & 1 == 1) == v);
            prop_assert_eq!(g, want);
        }
    }
}

#[test]
fn an_import_needs_the_same_number_of_levels() {
    let mut a = Dd::new(4);
    let e = a.var(2).unwrap();
    let mut b = Dd::new(5);
    assert!(matches!(b.import(&a, e), Err(DdError::InvariantBroken(_))));
}

#[test]
fn a_swap_of_2_far_blocks_makes_few_nodes() {
    // 2 blocks of 128 bits with 4 levels each, 1024 levels apart. The swap
    // moves level 0 of each bit of one block to level 1 of the same bit of
    // the other block, and level 1 to level 0.
    const BITS: u32 = 128;
    let (a, b) = (100, 100 + 2 * 4 * BITS);
    let lvl = |block: u32, i: u32, bank: u32| block + 4 * i + bank;
    let value = |i: u32, bank: u32| (i * 7 + bank * 3) % 5 < 2;
    let mut dd = Dd::new(b + 4 * BITS);
    let mut lits = Vec::new();
    let mut want = Vec::new();
    let mut pairs = Vec::new();
    for i in 0..BITS {
        for bank in 0..2 {
            let (x, y) = (lvl(a, i, bank), lvl(b, i, 1 - bank));
            lits.push((x, value(i, bank)));
            lits.push((y, !value(i + 1, bank)));
            want.push((y, value(i, bank)));
            want.push((x, !value(i + 1, bank)));
            pairs.extend([(x, y), (y, x)]);
        }
    }
    let f = dd.literals(&lits).unwrap();
    let want = dd.literals(&want).unwrap();
    let m = dd.map(&pairs).unwrap();
    let before = dd.local_nodes();
    let r = dd.rename(f, m).unwrap();
    assert_eq!(r, want);
    let made = dd.local_nodes() - before;
    assert!(made <= 4 * 4 * BITS as usize, "the swap made {made} nodes");
    dd.validate().unwrap();
}

#[test]
fn an_arena_with_start_room_gives_the_same_edges_as_an_arena_with_none() {
    let frozen = Dd::new(N).freeze().unwrap();
    let mut plain = Dd::scratch(Arc::clone(&frozen), None);
    let mut roomy = Dd::scratch(frozen, None);
    roomy.reserve_tables(4096, 4096);
    let capacity = roomy.node_capacity();
    assert!(capacity >= 4096);
    let a = sample(&mut plain);
    let b = sample(&mut roomy);
    assert_eq!(a, b);
    check_sample(&plain, a);
    check_sample(&roomy, b);
    assert_eq!(roomy.node_capacity(), capacity);
    assert_eq!(plain.local_nodes(), roomy.local_nodes());
    assert_eq!(plain.unique_entries(), roomy.unique_entries());
    roomy.reserve_tables(plain.local_nodes() * 8, 0);
    let g = roomy.var(N - 1).unwrap();
    let h = plain.var(N - 1).unwrap();
    assert_eq!(g, h);
    roomy.validate().unwrap();
}

#[test]
fn the_node_budget_counts_the_nodes_made_also_after_a_sweep() {
    crate::cases::check!(
        the_node_budget_counts_the_nodes_made_also_after_a_sweep_case,
        a_scratch_arena_stops_at_its_node_budget,
    );
}

fn the_node_budget_counts_the_nodes_made_also_after_a_sweep_case() {
    let frozen = Dd::new(N).freeze().unwrap();
    let mut dd = Dd::scratch(frozen, Some(4));
    let keep = dd.var(0).unwrap();
    for l in 1..4 {
        dd.var(l).unwrap();
    }
    assert!(matches!(dd.var(4), Err(DdError::NodeBudget { budget: 4 })));
    dd.collect(&[keep]).unwrap();
    assert_eq!(dd.live_nodes(), 1);
    assert_eq!(dd.local_nodes(), 4);
    assert!(matches!(dd.var(4), Err(DdError::NodeBudget { budget: 4 })));
    assert_eq!(dd.var(0).unwrap(), keep);
    dd.validate().unwrap();
}

#[test]
fn a_swept_handle_stays_invalid_after_slot_reuse() {
    crate::cases::check!(
        a_swept_handle_stays_invalid_after_slot_reuse_case,
        an_edge_to_a_swept_node_gives_an_error_with_no_reuse,
    );
}

fn a_swept_handle_stays_invalid_after_slot_reuse_case() {
    for tail in [true, false] {
        let base = Dd::new(3).freeze().unwrap();
        let mut dd = Dd::scratch(Arc::clone(&base), None);
        let gone = dd.var(0).unwrap();
        let keep = if tail { Edge::TRUE } else { dd.var(2).unwrap() };
        dd.collect(&[keep]).unwrap();
        let live = dd.var(1).unwrap();
        assert_ne!(gone, live);
        let mut copy = Dd::scratch(base, None);
        for stale in [gone, !gone] {
            assert!(dd.eval(stale, |l| l == 1).is_err());
            assert!(dd.and(Edge::FALSE, stale).is_err());
            assert!(dd.collect(&[stale]).is_err());
            assert!(copy.import(&dd, stale).is_err());
        }
        assert!(dd.eval(live, |l| l == 1).unwrap());
        assert!(dd.eval(keep, |_| true).unwrap());
        dd.validate().unwrap();
    }
}

#[test]
fn scratch_edges_and_maps_require_their_own_arena() {
    let mut root = Dd::new(3);
    let common = root.var(2).unwrap();
    let base = root.freeze().unwrap();
    for caches in [true, false] {
        let mut a = Dd::scratch(Arc::clone(&base), None);
        let mut b = Dd::scratch(Arc::clone(&base), None);
        b.set_caches(caches);
        let x = a.var(0).unwrap();
        let y = b.var(1).unwrap();
        let identity = a.map(&[]).unwrap();
        let swap = b.map(&[(0, 1), (1, 0)]).unwrap();
        let join = b.and(y, common).unwrap();
        let moved = b.rename(y, swap).unwrap();
        assert!(b.and(x, common).is_err());
        assert!(b.rename(y, identity).is_err());
        assert!(b.rename(x, swap).is_err());
        assert!(b.branch(!x).is_err());
        assert!(b.collect(&[x]).is_err());
        b.collect(&[join, moved]).unwrap();
        assert_eq!(b.branch(join).unwrap(), Some((1, Edge::FALSE, common)));
        assert_eq!(b.import(&a, x).unwrap(), moved);
        let mut other = Dd::new(3);
        assert!(other.import(&b, x).is_err());
        let copied = other.import(&b, !join).unwrap();
        assert!(!other.eval(copied, |_| true).unwrap());
        assert!(other.eval(copied, |l| l == 2).unwrap());
        assert!(other.top(common).is_err());
    }
}

#[test]
fn public_arithmetic_boundaries() {
    let mut dd = Dd::new(2);
    dd.reserve(usize::MAX);
    let x = dd.var(1).unwrap();
    let y = dd.var(0).unwrap();
    assert_eq!(dd.first_split_level(x, u32::MAX, 1).unwrap(), None);
    assert_eq!(dd.first_split_level(y, u32::MAX, 1).unwrap(), Some(1));
    assert_eq!(dd.first_split_level(x, 0, 0).unwrap(), None);
    assert_eq!(dd.first_split_level(x, 1, 2).unwrap(), None);
    let mut wide = Dd::new(127);
    let last = wide.var(126).unwrap();
    assert_eq!(wide.sat_count(Edge::TRUE).unwrap(), 1u128 << 127);
    for f in [last, !last] {
        assert_eq!(wide.sat_count(f).unwrap(), 1u128 << 126);
    }
}

#[test]
fn failed_difference_preserves_operands_and_budget() {
    let mut dd = Dd::scratch(Dd::new(2).freeze().unwrap(), Some(2));
    let x = dd.var(0).unwrap();
    let y = dd.var(1).unwrap();
    assert_eq!(dd.diff(x, y), Err(DdError::NodeBudget { budget: 2 }));
    assert_eq!((dd.node_slots(), dd.local_nodes()), (2, 2));
    assert!(dd.eval(x, |l| l == 0).unwrap());
    assert!(!dd.eval(y, |l| l == 0).unwrap());
    dd.validate().unwrap();
}
