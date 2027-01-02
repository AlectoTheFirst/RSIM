//! Parts that all function types share.

use rsim_core::{
    Branch, Context, Delay, DelayGap, DeviceId, FlowState, FunctionId, Outcome, PacketSet, Reason,
    ReasonCode, SourceSpan,
};

use crate::profile::VendorProfile;

/// The identity, the device, the provenance and the delay data of one
/// function instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub id: FunctionId,
    pub device: DeviceId,
    pub provenance: Vec<SourceSpan>,
    /// The processing delay in nanoseconds, from the vendor profile or a
    /// measurement. `None` if there is no data.
    pub processing_delay_ns: Option<u64>,
    /// The name of the vendor profile from which defaults came.
    pub profile: String,
}

impl Meta {
    /// An alternative or flood group that cannot fit in the remaining
    /// branch budget. The executor supplies the configured limit.
    pub(crate) fn over_limit(
        &self,
        packets: PacketSet,
        ctx: &Context,
        state: &FlowState,
    ) -> Branch {
        self.unknown(
            packets,
            ReasonCode::StepBudget,
            "branch limit reached",
            ctx,
            state,
        )
    }

    /// The remaining individual outcomes of a bounded application can also
    /// exceed the limit. Keep the same completed subsets as the executor.
    pub(crate) fn bounded(
        &self,
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        room: usize,
        mut out: Vec<Branch>,
    ) -> Option<Vec<Branch>> {
        if out.len() > room {
            let (mut kept, rest) = Branch::completed(input, out, room);
            if !rest.is_empty() {
                kept.push(self.over_limit(rest, ctx, state));
            }
            out = kept;
        }
        if matches!(out.as_slice(), [b] if b.reason.code == ReasonCode::StepBudget) {
            None
        } else {
            Some(out)
        }
    }

    pub fn new(
        id: impl Into<FunctionId>,
        device: impl Into<DeviceId>,
        profile: &VendorProfile,
    ) -> Self {
        Meta {
            id: id.into(),
            device: device.into(),
            provenance: Vec::new(),
            processing_delay_ns: profile.processing_delay_ns,
            profile: profile.name.clone(),
        }
    }

    pub fn with_span(mut self, s: SourceSpan) -> Self {
        self.provenance.push(s);
        self
    }

    pub fn delay(&self) -> Delay {
        Delay::from_option(
            self.processing_delay_ns,
            DelayGap::Processing(self.id.clone()),
        )
    }

    /// A branch with this function's delay.
    pub fn branch(
        &self,
        packets: PacketSet,
        outcome: Outcome,
        reason: Reason,
        ctx: Context,
        state: &FlowState,
    ) -> Branch {
        Branch::new(packets, outcome, reason, ctx, state.clone(), self.delay())
    }

    pub fn forward(
        &self,
        packets: PacketSet,
        next: &FunctionId,
        code: ReasonCode,
        detail: impl Into<String>,
        ctx: Context,
        state: &FlowState,
    ) -> Branch {
        self.branch(
            packets,
            Outcome::Forward(next.clone()),
            Reason::new(code, detail),
            ctx,
            state,
        )
    }

    pub fn drop(
        &self,
        packets: PacketSet,
        code: ReasonCode,
        detail: impl Into<String>,
        ctx: &Context,
        state: &FlowState,
    ) -> Branch {
        self.branch(
            packets,
            Outcome::Drop,
            Reason::new(code, detail),
            ctx.clone(),
            state,
        )
    }

    pub fn unknown(
        &self,
        packets: PacketSet,
        code: ReasonCode,
        detail: impl Into<String>,
        ctx: &Context,
        state: &FlowState,
    ) -> Branch {
        self.branch(
            packets,
            Outcome::Unknown,
            Reason::new(code, detail),
            ctx.clone(),
            state,
        )
    }
}

/// Pushes a branch only if its packet set is not empty.
pub fn push_nonempty(out: &mut Vec<Branch>, b: Branch) {
    if !b.packets.is_empty() {
        out.push(b);
    }
}

/// A value that a function builds from its other fields on its first use.
/// The equality ignores it, and a clone builds it again.
pub struct Derived<T>(std::sync::OnceLock<T>);

impl<T> Derived<T> {
    #[cfg(test)]
    pub(crate) fn get(&self) -> Option<&T> {
        self.0.get()
    }

    pub fn get_or_init(&self, f: impl FnOnce() -> T) -> &T {
        self.0.get_or_init(f)
    }
}

impl<T> Default for Derived<T> {
    fn default() -> Self {
        Derived(std::sync::OnceLock::new())
    }
}

impl<T> Clone for Derived<T> {
    fn clone(&self) -> Self {
        Derived::default()
    }
}

impl<T> PartialEq for Derived<T> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<T> std::fmt::Debug for Derived<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Derived")
    }
}
