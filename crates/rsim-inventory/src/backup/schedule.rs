//! Schedule by cut time. Copy completion never refreshes recovery health.
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Age {
    Current,
    Alert,
    Breach,
    Unverified,
}

pub struct Schedule {
    pub due: bool,
    pub verification_overdue: bool,
    pub age: Age,
}

impl Schedule {
    /// Durations are measured from the trusted cut clock. A site with no
    /// eligible cut must be treated as unprotected, even during bootstrap.
    pub fn from_ages(
        last_cut: Option<Duration>,
        oldest_unverified: Option<Duration>,
        eligible: Option<Duration>,
    ) -> Self {
        Self {
            due: last_cut.is_none_or(|d| d >= Duration::from_secs(3600)),
            verification_overdue: oldest_unverified
                .is_some_and(|d| d > Duration::from_secs(45 * 60)),
            age: match eligible {
                None => Age::Unverified,
                Some(t) if t > Duration::from_secs(120 * 60) => Age::Breach,
                Some(t) if t >= Duration::from_secs(105 * 60) => Age::Alert,
                Some(_) => Age::Current,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copying_a_new_set_never_resets_the_verified_cut_age() {
        let now = Some(Duration::ZERO);
        let after = |minutes: u64| Some(Duration::from_secs(60 * minutes));
        let s = Schedule::from_ages(now, after(46), after(105));
        assert!(s.verification_overdue && !s.due);
        assert_eq!(s.age, Age::Alert);
        assert_eq!(Schedule::from_ages(now, None, after(120)).age, Age::Alert);
        assert_eq!(Schedule::from_ages(now, None, after(121)).age, Age::Breach);
        assert_eq!(Schedule::from_ages(now, None, None).age, Age::Unverified);
        assert!(Schedule::from_ages(after(60), None, now).due);
    }
}
