use rsim_dd::{Dd, DdError, Edge};

#[test]
fn shared_translation_matches_each_step_and_stops_at_the_same_limit() {
    let mut base = Dd::new(32);
    let common = base.var(31).unwrap();
    let base = base.freeze().unwrap();
    let mut src = Dd::scratch(base.clone(), None);
    let leaf = src.var(29).unwrap();
    let tail = src.and(leaf, common).unwrap();
    let root = src.mk_node(1, leaf, tail).unwrap();
    let other = src.mk_node(0, tail, Edge::FALSE).unwrap();
    let disjoint = src.var(17).unwrap();
    let roots = [common, root, root, other, root.not(), tail, disjoint, leaf];
    for budget in 0..=8 {
        let mut a = Dd::scratch(base.clone(), Some(budget));
        let mut b = Dd::scratch(base.clone(), Some(budget));
        let mut serial = Vec::new();
        let mut grouped = Vec::new();
        {
            let mut import = b.importer(&src);
            for &root in &roots {
                let p = a.import(&src, root);
                let q = import(root);
                match (p, q) {
                    (Ok(p), Ok(q)) => {
                        serial.push(p);
                        grouped.push(q);
                    }
                    (Err(x), Err(y)) => {
                        assert_eq!(x, DdError::NodeBudget { budget });
                        assert_eq!(x, y);
                        break;
                    }
                    _ => panic!("different limit {budget}"),
                }
            }
        }
        assert_eq!(a.local_nodes(), b.local_nodes());
        assert_eq!(serial.len() == roots.len(), budget >= 5);
        for ((p, q), root) in serial.into_iter().zip(grouped).zip(roots) {
            assert_eq!(b.import(&a, p).unwrap(), q);
            for bits in 0..32u32 {
                let assignment = |level| {
                    [0, 1, 17, 29, 31]
                        .iter()
                        .position(|&i| i == level)
                        .is_some_and(|i| (bits >> i) & 1 == 1)
                };
                let expected = src.eval(root, assignment).unwrap();
                assert_eq!(a.eval(p, assignment).unwrap(), expected);
                assert_eq!(b.eval(q, assignment).unwrap(), expected);
            }
        }
    }
    let mut dst = Dd::scratch(base.clone(), None);
    let mut other = Dd::scratch(base, None);
    let foreign = other.var(1).unwrap();
    {
        let mut copy = dst.importer(&src);
        let x = copy(root).unwrap();
        assert_eq!(copy(root.not()).unwrap(), x.not());
        assert!(matches!(copy(foreign), Err(DdError::InvariantBroken(_))));
    }
    src.collect(&[]).unwrap();
    assert!(matches!(
        dst.importer(&src)(root),
        Err(DdError::InvariantBroken(_))
    ));
}
