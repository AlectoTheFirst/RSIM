//! Offline conversion. Only independently attested history can enter a new store.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod cutover;
pub mod journal;
pub mod legacy;
pub mod references;
#[cfg(test)]
mod tests;
pub mod translation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Admission,
    Source,
    Provenance,
    Rules,
    Budget,
    Integrity,
    Journal,
    Destination,
    Ownership,
    Cutover,
}
type Result<T> = std::result::Result<T, Failure>;

fn require(value: bool, fault: Failure) -> Result<()> {
    value.then_some(()).ok_or(fault)
}
