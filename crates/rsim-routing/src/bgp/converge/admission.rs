//! Admit complete prefix groups without expanding open EVPN exports.
use super::*;

pub(super) const UNEXAMINED: &str = "prefix group admission";
pub(super) type Member<'a> = (usize, Option<(PecTarget, PecSpans<'a>)>);

// Charge one visit per key and the logical queue storage of the whole
// group before classification or reuse. A failed admission spends nothing
// so a smaller, later group can still fit. The public result needs a slot
// for every group, including those for which no solver was started.
pub(super) fn admit_group(keys: usize, budget: &mut WorkBudget<false>) -> bool {
    let Some(left) = budget.visits.checked_sub(keys) else {
        return false;
    };
    let Some(bytes) = keys
        .checked_mul(size_of::<RouteKey>())
        .and_then(|n| n.checked_add(size_of::<Member<'_>>() + size_of::<Vec<Member<'_>>>()))
    else {
        return false;
    };
    if budget.charge(1, bytes).is_err() {
        return false;
    }
    budget.visits = left;
    true
}

type Plan<'a> = (Net<'a>, Vec<BTreeSet<RouteKey>>, Vec<bool>);

/// The complete result owns its sorted keys, group and part membership and
/// affected keys. Account for those separately from search scratch and the
/// rows needed to explain a rejected group.
pub(super) fn result_bytes(
    keys: usize,
    groups: usize,
    rejected: usize,
) -> Result<usize, InputError> {
    let key_bytes = 4 * size_of::<RouteKey>() + size_of::<u32>();
    let group_bytes = size_of::<OnceLock<Slot>>() + size_of::<PartResult>() + size_of::<Table>();
    let row_bytes = size_of::<(RouteAt, RouteState)>() + size_of::<String>() + UNEXAMINED.len();
    keys.checked_mul(key_bytes)
        .and_then(|n| n.checked_add(groups.checked_mul(group_bytes)?))
        .and_then(|n| n.checked_add(rejected.checked_mul(row_bytes)?))
        .filter(|&n| n <= 2 * DOMAIN_BYTES)
        .ok_or(InputError::ResultLimit)
}

pub(super) fn plan_groups<'a>(
    input: &'a BgpInput,
    igp: &'a dyn IgpView,
    jobs: &mut WorkBudget<false>,
) -> Result<Plan<'a>, InputError> {
    let (mut net, exports) = Net::sparse(input, igp)?;
    let mut groups = sparse_groups(&net, &exports);
    check_table_size::<OnceLock<Slot>>(groups.len())?;
    let mut trial = jobs.clone();
    let mut total = 0usize;
    let mut admitted = Vec::with_capacity(groups.len());
    for keys in &groups {
        let count = exports.count(keys)?;
        total = total.checked_add(count).ok_or(InputError::IndexLimit)?;
        admitted.push(admit_group(count, &mut trial));
    }
    result_bytes(total, groups.len(), 0)?;
    let mut rejected = 0usize;
    for (keys, &allowed) in groups.iter().zip(&admitted) {
        if allowed {
            continue;
        }
        // Every origin is explicit. Generated keys only propagate them.
        let reached = net.reached(keys);
        for key in exports.expand(keys) {
            let count = net
                .holders(&key)
                .into_iter()
                .filter(|&i| reached[i])
                .count();
            rejected = rejected.checked_add(count).ok_or(InputError::IndexLimit)?;
            result_bytes(total, groups.len(), rejected)?;
        }
    }
    net.reserve_keys(total)?;
    for keys in &mut groups {
        let begin = net.key_list.len() + keys.len();
        net.key_list.extend(exports.expand(keys));
        keys.extend(net.key_list[begin..].iter().copied());
    }
    net.key_list.sort_unstable();
    debug_assert_eq!(net.key_list.len(), total);
    *jobs = trial;
    Ok((net, groups, admitted))
}
