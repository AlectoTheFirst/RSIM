//! Delay in virtual time. A function never sleeps.

use std::collections::BTreeSet;

use crate::id::FunctionId;

/// A delay component with no data.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DelayGap {
    /// The processing delay of a function.
    Processing(FunctionId),
    /// The delay of the link after an egress function.
    Link(FunctionId),
    /// The load-dependent queueing delay of the link after an egress
    /// function, where the link has no load data.
    Queueing(FunctionId),
}

/// A virtual-time duration in nanoseconds. If a component has no data, the
/// value is a lower bound and the missing components are listed. There are
/// no invented defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Delay {
    known_ns: u64,
    overflow: bool,
    missing: BTreeSet<DelayGap>,
}

impl Delay {
    pub fn zero() -> Self {
        Self::default()
    }

    pub fn known(ns: u64) -> Self {
        Delay {
            known_ns: ns,
            overflow: false,
            missing: BTreeSet::new(),
        }
    }

    pub fn unknown(gap: DelayGap) -> Self {
        Delay {
            known_ns: 0,
            overflow: false,
            missing: [gap].into_iter().collect(),
        }
    }

    /// A known value if `ns` is `Some`, else a gap.
    pub fn from_option(ns: Option<u64>, gap: DelayGap) -> Self {
        match ns {
            Some(ns) => Delay::known(ns),
            None => Delay::unknown(gap),
        }
    }

    pub fn add(&self, other: &Delay) -> Delay {
        let mut sum = self.clone();
        sum.accumulate(other);
        sum
    }

    fn accumulate(&mut self, other: &Delay) {
        self.overflow |= other.overflow || self.known_ns.checked_add(other.known_ns).is_none();
        self.known_ns = self.known_ns.saturating_add(other.known_ns);
        self.missing.extend(other.missing.iter().cloned());
    }

    pub fn known_ns(&self) -> u64 {
        self.known_ns
    }

    pub fn overflowed(&self) -> bool {
        self.overflow
    }

    /// The sum either exceeds the counter or lacks a component.
    pub fn is_lower_bound(&self) -> bool {
        self.overflow || !self.missing.is_empty()
    }

    pub fn missing(&self) -> &BTreeSet<DelayGap> {
        &self.missing
    }
}

impl<'a> std::iter::Sum<&'a Delay> for Delay {
    fn sum<I: Iterator<Item = &'a Delay>>(steps: I) -> Self {
        let mut total = Self::zero();
        for step in steps {
            total.accumulate(step);
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_exact_maximum_and_a_larger_sum_have_different_bounds() {
        let max = Delay::known(u64::MAX - 1).add(&Delay::known(1));
        assert!(!max.is_lower_bound());
        let overflow = max.add(&Delay::known(1));
        assert!(overflow.overflowed() && overflow.is_lower_bound());
        assert_eq!(overflow.known_ns(), u64::MAX);
        assert!(overflow.add(&Delay::zero()).overflowed());
    }

    #[test]
    fn path_and_round_trip_sums_preserve_bounds_and_ordered_distinct_gaps() {
        assert_eq!(std::iter::empty::<&Delay>().sum::<Delay>(), Delay::zero());
        let outward: Delay = [Delay::known(u64::MAX - 1), Delay::known(1)].iter().sum();
        assert_eq!(outward, Delay::known(u64::MAX));
        let round_trip: Delay = [&outward, &Delay::known(1)].into_iter().sum();
        assert!(round_trip.overflowed());
        assert_eq!(round_trip.known_ns(), u64::MAX);
        assert!(round_trip.missing().is_empty());
        assert_eq!(
            [&Delay::zero(), &round_trip].into_iter().sum::<Delay>(),
            round_trip
        );

        let gaps: Vec<_> = (0..1024)
            .map(|i| DelayGap::Processing(FunctionId::new(format!("f{i:04}"))))
            .collect();
        let steps: Vec<_> = gaps.iter().rev().cloned().map(Delay::unknown).collect();
        let forward: Delay = steps.iter().step_by(2).sum();
        let reply: Delay = steps.iter().skip(1).chain(&steps[..1]).sum();
        let total = forward.add(&reply);
        assert_eq!(total, steps.iter().sum::<Delay>());
        assert_eq!(
            total.missing().iter().collect::<Vec<_>>(),
            gaps.iter().collect::<Vec<_>>()
        );
        assert_eq!(total.known_ns(), 0);
        assert!(total.is_lower_bound());
        assert!(!total.overflowed());
    }
}
