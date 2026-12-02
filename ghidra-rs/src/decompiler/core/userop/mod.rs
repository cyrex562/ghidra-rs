//! User-defined p-code ops (`userop.hh/.cc`).
//!
//! | C++ | Rust |
//! |---|---|
//! | `UserPcodeOp` and its subclasses | [`UserPcodeOp`] with a [`UserOpKind`] |
//! | `UserOpManage` | [`UserOpManage`] |
//! | the segment-op use in `EmulatePcodeOp::executeSegmentOp` | [`SegmentExecutor`], a [`SegmentOps`](super::emulate::SegmentOps) |
//!
//! Design decisions are in `docs/decompiler-shapes.md`, D15a.

mod ids;
mod manage;
mod ops;

#[cfg(test)]
mod tests;

pub use ids::{ATTRIB_INPUTOP, ATTRIB_OUTPUTOP};
pub use manage::{SegmentExecutor, UserOpManage};
pub use ops::{
    userop_flags, DatatypeUserOp, JumpAssistOp, SegmentOp, SiteOutput, UserOpEnv, UserOpKind, UserOpSite,
    UserOpType, UserPcodeOp, BUILTIN_MEMCPY, BUILTIN_STRINGDATA, BUILTIN_STRNCPY, BUILTIN_VOLATILE_READ,
    BUILTIN_VOLATILE_WRITE, BUILTIN_WCSNCPY,
};
