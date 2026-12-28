//! First-round next-hop resolution for a snapshot.
use super::*;

impl RoundBudget {
    /// Try the recursive next-hop calculation with one local host per
    /// eligible class. Only an accepted retry spends the pass allowance.
    /// The callback sees the reduced calculation and the omitted host
    /// prefixes. Its return value must be used only to start a full solve.
    pub fn underlay<T>(
        &mut self,
        input: &BgpInput,
        igp: &dyn IgpView,
        options: &ComputeOptions,
        retry: impl FnOnce(&BgpResult, &BTreeSet<Prefix>) -> Option<T>,
    ) -> Option<T> {
        if input.processes.iter().all(|p| p.mac_ips.len() < 2) {
            return None;
        }
        let mut charge = self.0.clone();
        let (deferred, witnesses) = plan(input, igp, &mut charge)?;
        let mut probe = input.clone();
        for p in &mut probe.processes {
            p.mac_ips.retain(|m| !deferred.contains(&m.key.prefix));
        }
        probe.observed.retain(|o| !deferred.contains(&o.key.prefix));
        let result = Self(self.0.clone())
            .compute(&probe, igp, options, None)
            .ok()?;
        // Only unicast rows enter the installed table. A leaf may already
        // select its own MAC while a remote import awaits the tunnel.
        // Reject any unicast winner, including a re-advertised import.
        let mut pending = BTreeSet::new();
        for (at, row) in result.routes.iter_by_table() {
            let key = result.routes.key(at).ok()?;
            if !key.family.is_evpn() && witnesses.contains(&key.prefix) {
                if !matches!(&*row, RouteState::Unknown(u) if matches!(u.reason,
                    Reason::ConvergenceNotDetermined | Reason::NextHopNotResolved))
                {
                    return None;
                }
                pending.insert(key.prefix);
            }
        }
        if pending != witnesses {
            return None;
        }
        let next = retry(&result, &deferred)?;
        self.0 = charge;
        Some(next)
    }
}

fn plan(
    input: &BgpInput,
    igp: &dyn IgpView,
    charge: &mut WorkBudget<false>,
) -> Option<(BTreeSet<Prefix>, BTreeSet<Prefix>)> {
    let net = Net::new(input, igp).ok()?;
    let mut budget = ClassBudget::default();
    let (lists, checks) = class_matchers(&net, &mut budget)?;
    let fixed = prefix_free_spans(&net);
    let mut classes = BTreeMap::new();
    let mut deferred = BTreeSet::new();
    let mut witnesses = BTreeSet::new();
    for keys in key_groups(&net) {
        // Count every original group in order, even a deferred one.
        if !admit_group(keys.len(), charge) {
            return None;
        }
        if !keys.iter().any(|k| k.family == Family::EvpnMacIp) {
            continue;
        }
        let Some((target, sig, spans)) = pec_signature(&net, &keys, &lists, checks, &mut budget)
        else {
            continue;
        };
        // Observations select among paths, but originate none. Their
        // peers and next hops must match in the signature.
        // The witness preserves the process, RD and route-target indexes.
        if sig.host.is_none()
            || !sig.networks.is_empty()
            || !sig.igp_routes.is_empty()
            || !sig.seeds.is_empty()
        {
            continue;
        }
        if let Some((prefix, from)) = classes.get(&sig) {
            if span_map(from, &spans, &fixed, true).is_some() {
                deferred.insert(target.prefix);
                witnesses.insert(*prefix);
            }
        } else {
            classes.insert(sig, (target.prefix, spans));
        }
    }
    (!deferred.is_empty()).then_some((deferred, witnesses))
}
