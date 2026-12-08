//! The rounds of the routing calculation over the protocols. Each round
//! computes the state from the state of the round before: OSPF, then BGP
//! over the route table of the round before, then the route table, then the
//! redistributions and the leaks. The run ends at the first round that
//! changes nothing, at a repeated state, or at `max_rounds`.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};

/// The default bound on the rounds of a cross-protocol calculation.
pub const MAX_ROUNDS: usize = 64;

/// The result of the rounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rounds<S> {
    /// The state that the round `rounds` computes again.
    Converged { state: S, rounds: usize },
    /// The states of the cycle: the state of round `first` is the state of
    /// round `first + states.len()`.
    Cycle { first: usize, states: Vec<S> },
    /// The bound `rounds` was reached with no fixed point and no repeated
    /// state. `last` is the last computed state and `prev` is the state before
    /// it.
    NotSettled { rounds: usize, last: S, prev: S },
}

/// The hash of a state: 2 SipHash values of the state with the seeds 0 and
/// 1, as 128 bits.
fn hash_of<S: Hash>(state: &S) -> u128 {
    let half = |seed: u8| {
        let mut h = DefaultHasher::new();
        seed.hash(&mut h);
        state.hash(&mut h);
        h.finish()
    };
    (u128::from(half(0)) << 64) | u128::from(half(1))
}

/// The rounds from `start`, for at most `max_rounds` steps. `step` computes
/// the state of the next round from the state of the round before.
///
/// The run holds the hash of each state and the last 2 states. A state is
/// compared with the held states, so a fixed point and a cycle of 2 rounds
/// are found by exact comparison. A state whose hash is the hash of an older
/// state that the run no longer holds starts a check: the run holds each
/// state from the state before it, and steps on until a held state repeats.
/// A cycle is reported only on an exact repeat of a held state.
/// The first round of the cycle is the older state of the same hash, and the
/// cycle ends the run as if it was found at the first repeat, also when the
/// check steps past `max_rounds`.
pub fn run<S: Clone + Eq + Hash>(
    start: S,
    max_rounds: usize,
    mut step: impl FnMut(&S) -> S,
) -> Rounds<S> {
    let mut hashes: Vec<u128> = vec![hash_of(&start)];
    // The held states with their rounds, in order.
    let mut held: VecDeque<(usize, S)> = VecDeque::from([(0, start)]);
    // The older rounds of the same hash of each state that starts a check.
    let mut hits: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    // The rounds of the open check: its first held round and its last round.
    let mut check: Option<(usize, usize)> = None;
    loop {
        let (cur_round, cur) = held.back().expect("a held state");
        let n = cur_round + 1;
        if n > max_rounds && check.is_none_or(|(_, until)| n > until) {
            break;
        }
        let next = step(cur);
        let h = hash_of(&next);
        if n <= max_rounds && next == *cur {
            return Rounds::Converged {
                state: next,
                rounds: n,
            };
        }
        let repeat = held
            .iter()
            .find(|(r, s)| hashes[*r] == h && *s == next)
            .map(|(r, _)| *r);
        if let Some(a) = repeat {
            let len = n - a;
            // The first round of the cycle: with an open check, the older
            // round of the same hash as the first state of the check, else
            // the held round of the repeat.
            let first = hits
                .iter()
                .next()
                .and_then(|(&b, older)| {
                    let j = b.checked_sub(len)?;
                    (j <= a && older.contains(&j)).then_some(j)
                })
                .unwrap_or(a);
            if first + len <= max_rounds {
                let cycle: Vec<&S> = held
                    .iter()
                    .filter(|(r, _)| *r >= a)
                    .map(|(_, s)| s)
                    .collect();
                let shift = (a - first) % len;
                let states = (0..len)
                    .map(|k| cycle[(k + len - shift) % len].clone())
                    .collect();
                return Rounds::Cycle { first, states };
            }
        }
        let low = held.front().map_or(0, |(r, _)| *r);
        if n <= max_rounds && repeat.is_none() {
            let older: Vec<usize> = (0..low).filter(|&i| hashes[i] == h).collect();
            if let Some(&oldest) = older.first() {
                let until = n + (n - oldest);
                check = Some(match check {
                    Some((from, u)) => (from, u.max(until)),
                    None => (n - 1, until),
                });
                hits.insert(n, older);
            }
        }
        hashes.push(h);
        held.push_back((n, next));
        if check.is_some_and(|(_, until)| n >= until) {
            check = None;
            hits.clear();
        }
        let keep_from = match check {
            Some((from, _)) => from,
            None => n.saturating_sub(1),
        }
        .min(max_rounds.saturating_sub(1));
        while held.front().is_some_and(|(r, _)| *r < keep_from) {
            held.pop_front();
        }
    }
    // The states of the rounds `max_rounds` and `max_rounds - 1`.
    let at = |round: usize| {
        held.iter()
            .find(|(r, _)| *r == round)
            .map(|(_, s)| s.clone())
            .expect("the run holds the last 2 rounds within the bound")
    };
    let last = at(max_rounds);
    let prev = at(max_rounds.saturating_sub(1));
    Rounds::NotSettled {
        rounds: max_rounds,
        last,
        prev,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_counter_that_stops_at_3_converges_and_a_flip_is_a_cycle_of_2() {
        assert_eq!(
            run(0u32, MAX_ROUNDS, |s| (*s + 1).min(3)),
            Rounds::Converged {
                state: 3,
                rounds: 4
            }
        );
        assert_eq!(
            run(false, MAX_ROUNDS, |s| !s),
            Rounds::Cycle {
                first: 0,
                states: vec![false, true]
            }
        );
        assert_eq!(
            run(0u32, MAX_ROUNDS, |s| if *s < 2 { s + 1 } else { 1 }),
            Rounds::Cycle {
                first: 1,
                states: vec![1, 2]
            }
        );
    }

    #[test]
    fn reaching_max_rounds_returns_not_settled_with_last_and_prev() {
        assert_eq!(
            run(0u32, 3, |s| s + 1),
            Rounds::NotSettled {
                rounds: 3,
                last: 3,
                prev: 2,
            }
        );
        assert_eq!(
            run(5u32, 0, |s| s + 1),
            Rounds::NotSettled {
                rounds: 0,
                last: 5,
                prev: 5,
            }
        );
    }

    #[test]
    fn hash_collisions_do_not_cause_false_cycles() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct SameHash(u32);
        impl Hash for SameHash {
            fn hash<H: Hasher>(&self, state: &mut H) {
                0u64.hash(state);
            }
        }
        assert_eq!(
            run(SameHash(0), 10, |s| SameHash((s.0 + 1).min(4))),
            Rounds::Converged {
                state: SameHash(4),
                rounds: 5,
            }
        );
        assert_eq!(
            run(SameHash(0), 10, |s| SameHash(if s.0 < 2 {
                s.0 + 1
            } else {
                1
            })),
            Rounds::Cycle {
                first: 1,
                states: vec![SameHash(1), SameHash(2)],
            }
        );
        // The states 0 and 5 have the same hash.
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct Mod5(u32);
        impl Hash for Mod5 {
            fn hash<H: Hasher>(&self, state: &mut H) {
                (self.0 % 5).hash(state);
            }
        }
        assert_eq!(
            run(Mod5(0), 20, |s| Mod5((s.0 + 1).min(9))),
            Rounds::Converged {
                state: Mod5(9),
                rounds: 10,
            }
        );
        assert_eq!(
            run(Mod5(0), 20, |s| Mod5(if s.0 < 7 { s.0 + 1 } else { 6 })),
            Rounds::Cycle {
                first: 6,
                states: vec![Mod5(6), Mod5(7)],
            }
        );
        assert_eq!(
            run(SameHash(0), 4, |s| SameHash(s.0 + 1)),
            Rounds::NotSettled {
                rounds: 4,
                last: SameHash(4),
                prev: SameHash(3),
            }
        );
    }

    /// The rounds of `step` from `start` with each state held, as a model
    /// of the run.
    fn model(start: u32, max: usize, step: impl Fn(u32) -> u32) -> Rounds<u32> {
        let mut states = vec![start];
        for r in 0..max {
            let next = step(states[r]);
            if next == states[r] {
                return Rounds::Converged {
                    state: next,
                    rounds: r + 1,
                };
            }
            if let Some(first) = states.iter().position(|s| *s == next) {
                return Rounds::Cycle {
                    first,
                    states: states.split_off(first),
                };
            }
            states.push(next);
        }
        let last = states.pop().expect("a state");
        let prev = states.pop().unwrap_or(last);
        Rounds::NotSettled {
            rounds: max,
            last,
            prev,
        }
    }

    #[test]
    fn a_run_that_holds_hashes_gives_the_result_of_a_run_that_holds_each_state() {
        // A pre-period of `pre` rounds, then a cycle of `len` states.
        for pre in 0..6u32 {
            for len in 1..8u32 {
                let step = move |s: u32| if s + 1 < pre + len { s + 1 } else { pre };
                for max in 0..20 {
                    assert_eq!(
                        run(0, max, |s| step(*s)),
                        model(0, max, step),
                        "pre {pre}, len {len}, max {max}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_cycle_that_repeats_at_the_bound_is_a_cycle_and_its_check_steps_past_the_bound() {
        let mut calls = 0;
        let r = run(0u32, 6, |s| {
            calls += 1;
            if *s < 5 { s + 1 } else { 2 }
        });
        assert_eq!(
            r,
            Rounds::Cycle {
                first: 2,
                states: vec![2, 3, 4, 5],
            }
        );
        // The state of round 6 has the hash of round 2. The check holds the
        // states from round 5, and round 9 repeats round 5.
        assert_eq!(calls, 9);
    }
}
