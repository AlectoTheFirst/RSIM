//! The twin build, the executor, verdict aggregation and the
//! return path of rsim.

pub mod answer;
pub mod exec;
pub mod twin;

pub use answer::{
    Answer, BranchIndex, BranchView, End, ExecEdge, ExecNode, Ingress, IngressBasis, Mode, Part,
    Reply, ReplyIndex, ReplyResult, ReturnTarget, Run, RunBody, RunBranches, Summary,
};
pub use exec::{
    ExecError, ExecOptions, Executor, Query, ReplyStats, Sweep, check_contract, check_partition,
    check_shape, check_structure,
};
pub use twin::{
    AttachmentKind, AttachmentRecord, BuildError, Candidate, EdgeInterface, Endpoint, Functions,
    LinkAssignment, PATH_RUN_ROOM, SET_RUN_ROOM, Twin, TwinBuilder, ingress_of,
};
