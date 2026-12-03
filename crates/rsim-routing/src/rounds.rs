//! The rounds of the routing calculation over the protocols. Each round
//! computes the state from the state of the round before: OSPF, then BGP
//! over the route table of the round before, then the route table, then the
//! redistributions and the leaks. The run ends at the first round that
//! changes nothing, at a repeated state, or at `max_rounds`.

use std::collections::BTreeMap;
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

fn hash_of<S: Hash>(state: &S) -> u64 {
    let mut h = DefaultHasher::new();
    state.hash(&mut h);
    h.finish()
}

/// The rounds from `start`, for at most `max_rounds` steps. `step` computes
/// the state of the next round from the state of the round before.
pub fn run<S: Clone + Eq + Hash>(
    start: S,
    max_rounds: usize,
    mut step: impl FnMut(&S) -> S,
) -> Rounds<S> {
    let mut by_hash: BTreeMap<u64, Vec<usize>> = BTreeMap::from([(hash_of(&start), vec![0])]);
    let mut states = vec![start];
    for r in 0..max_rounds {
        let next = step(&states[r]);
        if next == states[r] {
            return Rounds::Converged {
                state: next,
                rounds: r + 1,
            };
        }
        let h = hash_of(&next);
        if let Some(bucket) = by_hash.get(&h)
            && let Some(&first) = bucket.iter().find(|&&i| states[i] == next)
        {
            return Rounds::Cycle {
                first,
                states: states.split_off(first),
            };
        }
        let pos = states.len();
        by_hash.entry(h).or_default().push(pos);
        states.push(next);
    }
    let last = states.pop().expect("at least start");
    let prev = states.pop().unwrap_or_else(|| last.clone());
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
    }
}
