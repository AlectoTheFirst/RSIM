//! Core types of the rsim network digital twin.

pub mod addr;
pub mod bits;
pub mod branch;
pub mod context;
pub mod delay;
pub mod describe;
pub mod field;
pub mod flow_state;
pub mod function;
pub mod header;
pub mod id;
pub mod mtu;
pub mod outcome;
pub mod packet_set;
mod partition;
pub mod predicate;
pub mod prefix_table;
pub mod provenance;
pub mod set;
pub mod spec;
pub mod sweep;
pub mod trace;
pub mod work;

pub use addr::{Mac, Prefix};
pub use branch::{Alternative, AlternativeKind, Branch, FloodCopy, RateCondition};
pub use context::{Attr, Context, ContextAttr, NeighbourTarget, NextHop, SessionMatch};
pub use delay::{Delay, DelayGap};
pub use describe::{EncapDesc, HEADER_FIELDS, HeaderDesc, Member, Values};
pub use field::{FieldValue, Tri};
pub use flow_state::{FlowState, Session, SessionPhase, TransportId};
pub use function::{Dependency, FunctionKind, NetFunction, same};
pub use header::{
    DefaultValue, Encap, Fragment, Header, HeaderField, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP,
    PROTO_UDP, UNSTATED_DEFAULTS, Unstated, UnstatedDefault,
};
pub use id::{
    ApplicationId, BridgeDomainId, DeviceId, EndpointId, FunctionId, InterfaceId, ObjectId, PortId,
    VrfId, ZoneId,
};
pub use mtu::{MtuBound, MtuCondition, MtuGap, PathMtu, VLAN_TAG_BYTES};
pub use outcome::{
    AclDecision, Destination, ExitPoint, Outcome, Reason, ReasonCode, Verdict, VerdictKind,
};
pub use packet_set::{
    AddrField, Decapsulated, Encapsulated, GroupPart, GroupPartition, MacPartition, PacketPair,
    PacketSet, PrefixPartition, Pushed, Rewrite, SessionDirection, SessionSplit, Split, Uniform,
    ValueGroup, ValuePartition, VlanTag,
};
pub use predicate::{
    AddrCond, FlagsCond, FragmentCond, MacCond, Match, MatchClass, MatchFields, OpenField,
    PortCond, RangeCond, RulePredicate, ValueCond,
};
pub use prefix_table::{PrefixTable, TriePrefixTable, WalkNode};
pub use provenance::{SourceSpan, share_span_files};
pub use rsim_dd::DdError;
pub use set::{SetArena, SetBase};
pub use spec::SetSpec;
pub use sweep::HoldsSets;
pub use trace::{QosView, RibGuardFlag, TraceStep};

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
