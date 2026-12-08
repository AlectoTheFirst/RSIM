//! The OxiDD oracle: the same operations in OxiDD on the full header width,
//! compared by set.

use crate::common;

use std::collections::HashMap;
use std::sync::Arc;

use common::*;
use oxidd::bdd::BDDFunction;
use oxidd::util::AllocResult;
use oxidd::{BooleanFunction, BooleanFunctionQuant, FunctionSubst, Manager, ManagerRef};
use proptest::prelude::*;
use rsim_dd::{Dd, Edge};

/// The header bits of the bit table.
const BITS: u32 = 814;
/// Each bit has 4 levels: the original request, the current header, the
/// work level and the inner level.
const LEVELS: u32 = BITS * 4;

/// A field constraint: the bits from `start` have the value `value` in one
/// of the 4 levels of each bit, as a prefix of `len` bits.
fn prefix(start: u32, len: u32, value: u32, bank: u32) -> F {
    let mut f = F::Const(true);
    for i in 0..len {
        let v = F::Var((start + i) * 4 + bank);
        let lit = if value >> i & 1 == 1 {
            v
        } else {
            F::Not(Box::new(v))
        };
        f = F::And(Box::new(f), Box::new(lit));
    }
    f
}

/// The first header bits of the 2 fields that the formulas use: the
/// destination address near the top of the order and the encapsulation
/// near the end.
const FIELDS: [u32; 2] = [28, BITS - 64];

/// The levels of the 2 fields: 32 bits each, with their 4 levels.
fn pool() -> Vec<u32> {
    FIELDS
        .iter()
        .flat_map(|&start| start * 4..(start + 32) * 4)
        .collect()
}

fn leaf() -> BoxedStrategy<F> {
    prop_oneof![
        1 => prop::sample::select(pool()).prop_map(F::Var),
        4 => (prop::sample::select(FIELDS.to_vec()), 1u32..=32, any::<u32>(), 0u32..4)
            .prop_map(|(s, l, v, b)| prefix(s, l, v, b)),
    ]
    .boxed()
}

struct Oxi {
    vars: Vec<BDDFunction>,
    t: BDDFunction,
}

impl Oxi {
    fn new() -> Oxi {
        let mref = oxidd::bdd::new_manager(1 << 20, 1 << 18, 1);
        let vars: Vec<BDDFunction> = mref
            .with_manager_exclusive(|m| {
                AllocResult::from_iter(m.add_vars(LEVELS).map(|i| BDDFunction::var(m, i)))
            })
            .unwrap();
        let t = vars[0].or(&vars[0].not().unwrap()).unwrap();
        Oxi { vars, t }
    }

    fn cube(&self, ls: &[u32]) -> BDDFunction {
        ls.iter().fold(self.t.clone(), |acc, &l| {
            acc.and(&self.vars[l as usize]).unwrap()
        })
    }

    fn build(&self, f: &F) -> BDDFunction {
        match f {
            F::Const(true) => self.t.clone(),
            F::Const(false) => self.t.not().unwrap(),
            F::Var(l) => self.vars[*l as usize].clone(),
            F::Not(a) => self.build(a).not().unwrap(),
            F::And(a, b) => self.build(a).and(&self.build(b)).unwrap(),
            F::Or(a, b) => self.build(a).or(&self.build(b)).unwrap(),
            F::Xor(a, b) => self.build(a).xor(&self.build(b)).unwrap(),
            F::Diff(a, b) => self.build(a).and(&self.build(b).not().unwrap()).unwrap(),
            F::Ite(c, a, b) => self.build(c).ite(&self.build(a), &self.build(b)).unwrap(),
            F::Exists(a, ls) => self.build(a).exists(&self.cube(ls)).unwrap(),
            F::AndExists(a, b, ls) => self
                .build(a)
                .and(&self.build(b))
                .unwrap()
                .exists(&self.cube(ls))
                .unwrap(),
            F::Rename(a, swaps) => {
                let mut vars = Vec::new();
                let mut repl = Vec::new();
                for &(x, y) in swaps {
                    vars.extend([x, y]);
                    repl.extend([self.vars[y as usize].clone(), self.vars[x as usize].clone()]);
                }
                let subst = oxidd::Subst::new(vars, repl);
                self.build(a).substitute(&subst).unwrap()
            }
        }
    }

    /// The OxiDD function of an edge of the arena.
    fn translate(&self, dd: &Dd, e: Edge, memo: &mut HashMap<Edge, BDDFunction>) -> BDDFunction {
        if e == Edge::TRUE {
            return self.t.clone();
        }
        if e == Edge::FALSE {
            return self.t.not().unwrap();
        }
        if let Some(r) = memo.get(&e) {
            return r.clone();
        }
        let Some((l, lo, hi)) = dd.branch(e).unwrap() else {
            unreachable!("a node that is not constant has a level")
        };
        let lo = self.translate(dd, lo, memo);
        let hi = self.translate(dd, hi, memo);
        let r = self.vars[l as usize].ite(&hi, &lo).unwrap();
        memo.insert(e, r.clone());
        r
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn the_engine_and_oxidd_give_the_same_sets(f in formula_with(leaf(), pool(), 5)) {
        let oxi = Oxi::new();
        let mut dd = Dd::new(LEVELS);
        let e = build(&mut dd, &f).unwrap();
        let got = oxi.translate(&dd, e, &mut HashMap::new());
        let want = oxi.build(&f);
        prop_assert!(got == want, "the engine and OxiDD differ for {:?}", f);
        dd.validate().unwrap();
    }

    #[test]
    fn a_swap_of_the_2_fields_gives_the_same_sets_as_oxidd(f in formula_with(leaf(), pool(), 5)) {
        same_as_oxidd(&F::Rename(Box::new(f), field_swap()));
    }
}

/// The swaps of the reverse direction of a flow relation on the 2 fields:
/// the first field of the original level with the second field of the
/// current level, and the first field of the current level with the second
/// field of the original level.
fn field_swap() -> Vec<(u32, u32)> {
    let [a, b] = FIELDS;
    (0..32)
        .flat_map(|i| {
            [
                ((a + i) * 4, (b + i) * 4 + 1),
                ((a + i) * 4 + 1, (b + i) * 4),
            ]
        })
        .collect()
}

fn same_as_oxidd(f: &F) {
    let oxi = Oxi::new();
    let mut dd = Dd::new(LEVELS);
    let e = build(&mut dd, f).unwrap();
    let got = oxi.translate(&dd, e, &mut HashMap::new());
    assert!(got == oxi.build(f), "the engine and OxiDD differ for {f:?}");
    dd.validate().unwrap();
}

/// The union of `n` pairs of a value of the first field and a value of the
/// second field, each pair with its own value of the second field.
fn pairs_of_values(n: u32) -> F {
    let [a, b] = FIELDS;
    (0..n).fold(F::Const(false), |acc, k| {
        let pair = F::And(
            Box::new(prefix(a, 8, k, 0)),
            Box::new(F::And(
                Box::new(prefix(a, 8, k ^ 0x5a, 1)),
                Box::new(prefix(b, 8, (k * 37 + 11) % 256, 0)),
            )),
        );
        F::Or(Box::new(acc), Box::new(pair))
    })
}

#[test]
fn a_swap_of_the_2_fields_with_few_and_with_many_paths_gives_the_same_sets_as_oxidd() {
    for n in [1, 8, 100] {
        let f = pairs_of_values(n);
        same_as_oxidd(&F::Rename(Box::new(f.clone()), field_swap()));
        same_as_oxidd(&F::Rename(Box::new(F::Not(Box::new(f))), field_swap()));
    }
}

/// The formula built with a sweep after each operation. `keep` holds the
/// results that a later operation of the formula reads.
fn build_sweeping(dd: &mut Dd, f: &F, keep: &mut Vec<Edge>) -> Edge {
    let r = match f {
        F::Const(true) => Edge::TRUE,
        F::Const(false) => Edge::FALSE,
        F::Var(l) => dd.var(*l).unwrap(),
        F::Not(a) => build_sweeping(dd, a, keep).not(),
        F::And(a, b) => {
            let [a, b] = operands(dd, [&**a, &**b], keep);
            dd.and(a, b).unwrap()
        }
        F::Or(a, b) => {
            let [a, b] = operands(dd, [&**a, &**b], keep);
            dd.or(a, b).unwrap()
        }
        F::Xor(a, b) => {
            let [a, b] = operands(dd, [&**a, &**b], keep);
            dd.xor(a, b).unwrap()
        }
        F::Diff(a, b) => {
            let [a, b] = operands(dd, [&**a, &**b], keep);
            dd.diff(a, b).unwrap()
        }
        F::Ite(c, a, b) => {
            let [c, a, b] = operands(dd, [&**c, &**a, &**b], keep);
            dd.ite(c, a, b).unwrap()
        }
        F::Exists(a, ls) => {
            let [a] = operands(dd, [&**a], keep);
            let cube = dd.cube(ls).unwrap();
            dd.exists(a, cube).unwrap()
        }
        F::AndExists(a, b, ls) => {
            let [a, b] = operands(dd, [&**a, &**b], keep);
            let cube = dd.cube(ls).unwrap();
            dd.and_exists(a, b, cube).unwrap()
        }
        F::Rename(a, swaps) => {
            let [a] = operands(dd, [&**a], keep);
            let pairs: Vec<(u32, u32)> =
                swaps.iter().flat_map(|&(x, y)| [(x, y), (y, x)]).collect();
            let m = dd.map(&pairs).unwrap();
            dd.rename(a, m).unwrap()
        }
    };
    keep.push(r);
    dd.collect(&keep[..]).unwrap();
    keep.pop();
    r
}

/// The operands of an operation, each built with [`build_sweeping`] and
/// kept while the next one is built.
fn operands<const N: usize>(dd: &mut Dd, fs: [&F; N], keep: &mut Vec<Edge>) -> [Edge; N] {
    let mark = keep.len();
    for g in fs {
        let e = build_sweeping(dd, g, keep);
        keep.push(e);
    }
    let mut out = [Edge::FALSE; N];
    out.copy_from_slice(&keep[mark..]);
    keep.truncate(mark);
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn a_scratch_arena_with_sweeps_released_tables_and_imports_gives_the_same_sets_as_oxidd(
        base in formula_with(leaf(), pool(), 4),
        f in formula_with(leaf(), pool(), 5),
        reuse in any::<bool>(),
    ) {
        let oxi = Oxi::new();
        let mut root = Dd::new(LEVELS);
        let g = build(&mut root, &base).unwrap();
        let frozen = root.freeze().unwrap();
        let mut dd = Dd::scratch(Arc::clone(&frozen), None);
        dd.set_reuse(reuse);
        let e = build_sweeping(&mut dd, &f, &mut Vec::new());
        let r = dd.and(e, g).unwrap();
        dd.collect(&[e, r]).unwrap();
        dd.validate().unwrap();
        let want_e = oxi.build(&f);
        let want = oxi.build(&F::And(Box::new(f.clone()), Box::new(base.clone())));
        prop_assert!(oxi.translate(&dd, e, &mut HashMap::new()) == want_e, "{:?}", f);
        prop_assert!(oxi.translate(&dd, r, &mut HashMap::new()) == want, "{:?} {:?}", f, base);

        // The unique table that the next operation builds again gives each
        // kept function its edge.
        dd.release_tables();
        prop_assert_eq!(dd.and(e, g).unwrap(), r);
        prop_assert_eq!(dd.and(g, e).unwrap(), r);
        dd.validate().unwrap();

        let mut other = Dd::scratch(Arc::clone(&frozen), None);
        let i = other.import(&dd, r).unwrap();
        prop_assert!(oxi.translate(&other, i, &mut HashMap::new()) == want, "{:?} {:?}", f, base);
        other.validate().unwrap();
        let mut fresh = Dd::new(LEVELS);
        let j = fresh.import(&dd, r).unwrap();
        prop_assert!(oxi.translate(&fresh, j, &mut HashMap::new()) == want, "{:?} {:?}", f, base);
        fresh.validate().unwrap();
        prop_assert_eq!(dd.import(&fresh, j).unwrap(), r);
        prop_assert_eq!(dd.import(&other, i).unwrap(), r);
        let k = fresh.import(&dd, g).unwrap();
        prop_assert_eq!(dd.import(&fresh, k).unwrap(), g);
    }
}
