//! The rounds of the routing calculation over the protocols. Each round
//! computes the state from the state of the round before: OSPF, then BGP
//! over the route table of the round before, then the route table, then the
//! redistributions and the leaks. The run ends at the first round that
//! changes nothing, at a repeated state, or at `max_rounds`.

use std::collections::hash_map::DefaultHasher;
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
/// Hold the start and the last two states. A hash hit before the two
/// recent states triggers deterministic replay of the discarded prefix.
/// Only equality with that earlier state proves the first round and the
/// period. No replay steps past the logical bound. Calls to `step` during
/// replay must give the same result for the same state.
///
/// A genuine repeat needs at most one replay. A collision can cost one
/// replay per round, but never retains more states than a verified cycle
/// requires. The ordinary run retains one hash per round.
pub fn run<S: Clone + Eq + Hash>(
    start: S,
    max_rounds: usize,
    mut step: impl FnMut(&S) -> S,
) -> Rounds<S> {
    let mut hashes = vec![hash_of(&start)];
    let mut previous = None;
    let mut current = None;
    for n in 1..=max_rounds {
        rsim_core::work::tick();
        let cur = current.as_ref().unwrap_or(&start);
        let next = step(cur);
        if &next == cur {
            return Rounds::Converged {
                state: next,
                rounds: n,
            };
        }
        if n >= 2 && previous.as_ref().unwrap_or(&start) == &next {
            return Rounds::Cycle {
                first: n - 2,
                states: vec![next, current.expect("second or later round")],
            };
        }
        let hash = hash_of(&next);
        let older = &hashes[..n.saturating_sub(2)];
        if older.contains(&hash) {
            let mut replay = None;
            for (first, &old_hash) in older.iter().enumerate() {
                if first > 0 {
                    replay = Some(step(replay.as_ref().unwrap_or(&start)));
                }
                if old_hash != hash || replay.as_ref().unwrap_or(&start) != &next {
                    continue;
                }
                let mut states = Vec::with_capacity(n - first);
                states.push(next);
                for i in first + 1..older.len() {
                    states.push(step(&states[i - first - 1]));
                }
                states.push(previous.expect("an older round exists"));
                states.push(current.expect("an older round exists"));
                return Rounds::Cycle { first, states };
            }
        }
        hashes.push(hash);
        previous = current;
        current = Some(next);
    }
    Rounds::NotSettled {
        rounds: max_rounds,
        last: current.unwrap_or_else(|| start.clone()),
        prev: previous.unwrap_or(start),
    }
}

/// Run a transition that consumes observations or a pass-wide budget exactly
/// once per logical round. Retain the bounded history so a cycle witness never
/// calls the transition again. Hash collisions still require exact equality.
pub fn run_recorded<S: Eq + Hash>(start: S, mut step: impl FnMut(&S) -> S) -> Rounds<S> {
    let mut hashes = vec![hash_of(&start)];
    let mut states = vec![start];
    for rounds in 1..=MAX_ROUNDS {
        rsim_core::work::tick();
        let current = &states[rounds - 1];
        let next = step(current);
        if next == *current {
            return Rounds::Converged {
                state: next,
                rounds,
            };
        }
        let hash = hash_of(&next);
        if let Some(first) = hashes
            .iter()
            .zip(&states)
            .position(|(&h, state)| h == hash && *state == next)
        {
            return Rounds::Cycle {
                first,
                states: states.split_off(first),
            };
        }
        hashes.push(hash);
        states.push(next);
    }
    Rounds::NotSettled {
        rounds: MAX_ROUNDS,
        last: states.pop().expect("final round"),
        prev: states.pop().expect("initial state"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn colliding_replays_never_sample_a_future_round() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct Metric(usize);
        impl Hash for Metric {
            fn hash<H: Hasher>(&self, state: &mut H) {
                0u8.hash(state);
            }
        }
        let mut calls = 0;
        let result = run(Metric(0), MAX_ROUNDS, |s| {
            assert!(s.0 < MAX_ROUNDS);
            calls += 1;
            Metric(s.0 + 1)
        });
        assert_eq!(
            result,
            Rounds::NotSettled {
                rounds: MAX_ROUNDS,
                last: Metric(MAX_ROUNDS),
                prev: Metric(MAX_ROUNDS - 1)
            }
        );
        assert!(calls <= MAX_ROUNDS + (MAX_ROUNDS - 3) * (MAX_ROUNDS - 2) / 2);
    }

    #[test]
    fn late_exact_repeat_does_not_confirm_a_collision_before_the_bound() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct State(u32);
        impl Hash for State {
            fn hash<H: Hasher>(&self, state: &mut H) {
                0u8.hash(state);
            }
        }
        for max in [3, 5, 4, 6, 7] {
            let step = |s: u32| if s < 4 { s + 1 } else { 2 };
            let actual = run(State(0), max, |s| State(step(s.0)));
            let expected = match model(0, max, step) {
                Rounds::NotSettled { rounds, last, prev } => Rounds::NotSettled {
                    rounds,
                    last: State(last),
                    prev: State(prev),
                },
                Rounds::Cycle { first, states } => Rounds::Cycle {
                    first,
                    states: states.into_iter().map(State).collect(),
                },
                Rounds::Converged { .. } => unreachable!(),
            };
            assert_eq!(actual, expected, "max {max}");
        }
    }

    #[test]
    fn a_run_that_holds_hashes_gives_the_result_of_a_run_that_holds_each_state() {
        crate::cases::check!(
            a_run_that_holds_hashes_gives_the_result_of_a_run_that_holds_each_state_case,
            a_counter_that_stops_at_3_converges_and_a_flip_is_a_cycle_of_2,
            reaching_max_rounds_returns_not_settled_with_last_and_prev,
        );
    }

    fn a_run_that_holds_hashes_gives_the_result_of_a_run_that_holds_each_state_case() {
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
    fn recorded_rounds_never_replay_observations_or_charge_the_budget_twice() {
        for transient in 0..=3 {
            for period in [1, 2, 3, 4, 64, 65] {
                let expected = |s: u32| {
                    if s + 1 == transient + period {
                        transient
                    } else {
                        s + 1
                    }
                };
                let mut observations = 0..(transient + period).min(MAX_ROUNDS as u32);
                let actual = run_recorded(0, |s| {
                    assert_eq!(observations.next(), Some(*s));
                    expected(*s)
                });
                assert_eq!(actual, model(0, MAX_ROUNDS, expected));
                assert!(observations.next().is_none());
            }
        }
    }

    #[test]
    fn a_cycle_at_the_bound_is_verified_by_replaying_earlier_rounds() {
        let mut calls = Vec::new();
        let r = run(0u32, 6, |s| {
            calls.push(*s);
            if *s < 5 { s + 1 } else { 2 }
        });
        assert_eq!(
            r,
            Rounds::Cycle {
                first: 2,
                states: vec![2, 3, 4, 5],
            }
        );
        assert_eq!(&calls[..6], &[0, 1, 2, 3, 4, 5]);
        assert!(calls.len() <= 9, "{calls:?}");
        assert!(calls[6..].iter().all(|&state| state <= 2), "{calls:?}");
    }
}
