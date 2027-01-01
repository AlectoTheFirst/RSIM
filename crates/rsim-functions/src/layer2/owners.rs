//! A bridge domain shares one immutable owner table. An attachment can
//! have additional evidence for one of its own addresses.
use std::collections::BTreeMap;
use std::sync::Arc;

use rsim_core::{Mac, Prefix, SourceSpan, TriePrefixTable};

use super::HostMac;

pub trait HostOwners {
    type Entry: AsRef<[HostMac]>;

    fn table(&self) -> &TriePrefixTable<Self::Entry>;

    /// The selected attachment can identify a sender of a shared address.
    fn source(&self, _prefix: Prefix) -> Option<Mac> {
        None
    }

    fn evidence<'a>(&'a self, _prefix: Prefix, owner: &'a HostMac) -> &'a [SourceSpan] {
        &owner.spans
    }
}

impl<H: AsRef<[HostMac]>> HostOwners for TriePrefixTable<H> {
    type Entry = H;

    fn table(&self) -> &TriePrefixTable<H> {
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SharedHosts {
    pub domain: Arc<TriePrefixTable<Vec<HostMac>>>,
    /// Addresses with conflicting MACs on the domain and a known local NIC.
    pub sources: BTreeMap<Prefix, Mac>,
    /// Complete replacement proofs for this port only. A proof cannot
    /// add or remove a MAC or change its address.
    pub evidence: BTreeMap<(Prefix, Mac), Vec<SourceSpan>>,
}

impl HostOwners for SharedHosts {
    type Entry = Vec<HostMac>;

    fn table(&self) -> &TriePrefixTable<Vec<HostMac>> {
        &self.domain
    }

    fn source(&self, prefix: Prefix) -> Option<Mac> {
        self.sources.get(&prefix).copied()
    }

    fn evidence<'a>(&'a self, prefix: Prefix, owner: &'a HostMac) -> &'a [SourceSpan] {
        self.evidence
            .get(&(prefix, owner.mac))
            .map_or(&owner.spans, Vec::as_slice)
    }
}
