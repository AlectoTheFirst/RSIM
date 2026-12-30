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
        let serial = roots
            .iter()
            .map(|&r| a.import(&src, r))
            .collect::<Result<Vec<_>, _>>();
        let grouped = roots
            .into_iter()
            .map(b.importer(&src))
            .collect::<Result<Vec<_>, _>>();
        assert_eq!(a.local_nodes(), b.local_nodes());
        match (serial, grouped) {
            (Err(x), Err(y)) => assert_eq!(x, y),
            (Ok(x), Ok(y)) => {
                for (p, q) in x.into_iter().zip(y) {
                    assert_eq!(b.import(&a, p).unwrap(), q);
                }
            }
            _ => panic!("different limit {budget}"),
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
