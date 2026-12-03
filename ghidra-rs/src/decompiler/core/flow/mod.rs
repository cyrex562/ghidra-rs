//! Control-flow generation for one function (`flow.hh`, `flow.cc`, and the `Funcdata` methods of
//! `funcdata_op.cc` that drive it).
//!
//! Flow is generated in two phases. [`FlowInfo::generate_ops`] produces the raw p-code ops of every
//! machine instruction reachable from the entry point (following branches, treating `CALL` and
//! `CALLIND` as fall-through, trimming flow at `RETURN`), recording the call sites as
//! [`FuncCallSpecs`](crate::decompiler::core::fspec::FuncCallSpecs), and
//! [`FlowInfo::generate_blocks`] sorts the ops into basic blocks joined by control-flow edges.
//! [`Funcdata::follow_flow`] runs both. Instructions come from
//! [`Architecture::instruction_pcode`](crate::decompiler::core::arch::Architecture::instruction_pcode);
//! call fixups, call-mechanism payloads and injected user ops are expanded through the
//! architecture's injection library.
//!
//! See `docs/decompiler-shapes.md` (D15b, D24a, I1) for the shape decisions, what is not here and why.
//!
//! | module | C++ |
//! |---|---|
//! | `info` | `FlowInfo`: state, op generation, the control-flow walk |
//! | `calls` | `setupCallSpecs`, `setupCallindSpecs`, `queryCall`, `truncateIndirectJump`, `checkContainedCall` |
//! | `inject` | `doInjection`, `injectUserOp`, `injectSubFunction`, `injectPcode` |
//! | `inline` | `inlineSubFunction`, `Funcdata::inlineFlow`, `inlineClone`, `inlineEZClone`, `testHardInlineRestrictions`, `checkEZModel`, `forwardRecursion`, `xrefInlinedBranch` |
//! | `blocks` | `generateBlocks` and its helpers |
//! | `funcdata_flow` | `Funcdata::followFlow`, `truncatedFlow`, `overrideFlow`, `PcodeEmitFd::dump` |

mod blocks;
mod calls;
mod funcdata_flow;
mod info;
mod inject;
mod inline;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod jump_tests;

use crate::decompiler::core::action::Action;
use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::FuncId;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::fspec::FuncProto;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};

pub use calls::RecoveryMode;
pub use info::FlowInfo;

/// The option bits of a [`FlowInfo`] (the anonymous enum of `FlowInfo`).
pub mod flow_flags {
    /// Ignore/truncate flow into addresses out of the specified range.
    pub const IGNORE_OUTOFBOUNDS: u32 = 1;
    /// Treat unimplemented instructions as a NOP (no operation).
    pub const IGNORE_UNIMPLEMENTED: u32 = 2;
    /// Fail on flow into addresses out of the specified range.
    pub const ERROR_OUTOFBOUNDS: u32 = 4;
    /// Fail on flow into unimplemented instructions.
    pub const ERROR_UNIMPLEMENTED: u32 = 8;
    /// Fail on flow into previously traversed data at a different cut.
    pub const ERROR_REINTERPRETED: u32 = 0x10;
    /// Fail if too many instructions are encountered.
    pub const ERROR_TOOMANYINSTRUCTIONS: u32 = 0x20;
    /// Fail if an instruction cannot be decoded.
    pub const ERROR_BADDATA: u32 = 0x40;
    /// Unimplemented instructions were encountered.
    pub const UNIMPLEMENTED_PRESENT: u32 = 0x80;
    /// Flow into inaccessible data was encountered.
    pub const BADDATA_PRESENT: u32 = 0x100;
    /// Flow out of the specified range was encountered.
    pub const OUTOFBOUNDS_PRESENT: u32 = 0x200;
    /// Reinterpreted data was encountered.
    pub const REINTERPRETED_PRESENT: u32 = 0x400;
    /// The maximum instruction threshold was reached.
    pub const TOOMANYINSTRUCTIONS_PRESENT: u32 = 0x800;
    /// A `CALL` was converted to a `BRANCH` and some code may be unreachable.
    pub const POSSIBLE_UNREACHABLE: u32 = 0x1000;
    /// Flow is being generated to in-line a function.
    pub const FLOW_FORINLINE: u32 = 0x2000;
    /// Jump-table recovery should record the table structure.
    pub const RECORD_JUMPLOADS: u32 = 0x4000;
}

/// The architecture-wide settings of flow following (`Architecture::flowoptions`,
/// `max_instructions`, `max_baddata`), which the Rust `Architecture` does not carry.
///
/// The default is the C++ `Architecture` constructor's: fail on too many instructions, at most
/// 100000 instructions and 4 bad instructions per function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowOptions {
    /// [`flow_flags`] bits applied to every flow.
    pub flags: u32,
    /// Maximum number of instructions in one function.
    pub max_instructions: u32,
    /// Maximum number of bad instructions in one function.
    pub max_baddata: u32,
}

impl Default for FlowOptions {
    fn default() -> FlowOptions {
        FlowOptions { flags: flow_flags::ERROR_TOOMANYINSTRUCTIONS, max_instructions: 100_000, max_baddata: 4 }
    }
}

/// What flow reads of another function of the program that a call site targets
/// (the `Funcdata` that `Scope::queryFunction` returns).
#[derive(Clone, Debug)]
pub struct FlowCallee {
    /// The function's identity in the arena that owns it.
    pub id: FuncId,
    /// Its entry address.
    pub address: Address,
    /// The name to show at call sites, possibly empty.
    pub display_name: String,
    /// Its prototype (flow reads `isInline`, `isNoReturn` and copies the flow effects).
    pub proto: FuncProto,
}

/// The other functions of the program, as flow sees them (the owner of the `Funcdata` arena
/// implements this; it may build a callee on demand, as `FunctionSymbol::getFunction` does).
pub trait FlowFunctions {
    /// The function that starts at `addr` (`Scope::queryFunction(addr)->getFunction()`).
    ///
    /// # Errors
    /// The callee cannot be built.
    fn query_function(&self, env: &mut FuncEnvMut<'_, '_>, addr: &Address) -> CoreResult<Option<FlowCallee>>;

    /// The function that the external reference at `addr` stands for
    /// (`Scope::queryExternalRefFunction(addr)->getFunction()`), as `ActionDeindirect` asks it of
    /// the target of an indirect call that loads a persistent external address. A program with no
    /// external references (the default) has none.
    ///
    /// # Errors
    /// The callee cannot be built.
    fn query_external_ref_function(&self, _env: &mut FuncEnvMut<'_, '_>, _addr: &Address) -> CoreResult<Option<FlowCallee>> {
        Ok(None)
    }

    /// The prototype that the data-type layer's [`ProtoId`](crate::decompiler::core::types::ProtoId)
    /// names, the prototype of a function-pointer data-type (`TypeCode::getPrototype`). `TypeCode`
    /// holds only the opaque id and a comparison summary, so whoever owns the prototypes answers;
    /// a program with no function-pointer prototypes (the default) has none.
    fn query_pointer_prototype(&self, _id: crate::decompiler::core::types::ProtoId) -> Option<FuncProto> {
        None
    }
}

/// A program that knows no function but the one being followed.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFunctions;

impl FlowFunctions for NoFunctions {
    fn query_function(&self, _env: &mut FuncEnvMut<'_, '_>, _addr: &Address) -> CoreResult<Option<FlowCallee>> {
        Ok(None)
    }
}

/// Everything a [`FlowInfo`] method works on besides its own state: the function being followed,
/// the environment and the other functions of the program.
pub struct FlowCx<'x, 'e, 'a> {
    /// The function being flow-followed.
    pub fd: &'x mut Funcdata,
    /// The architecture, symbol table and data-types.
    pub env: &'x mut FuncEnvMut<'e, 'a>,
    /// The other functions of the program.
    pub funcs: &'x dyn FlowFunctions,
    /// The `jumptable` root of the action database, derived by the caller, which simplifies the
    /// partial functions that jump-table recovery makes. With none, no jump table is recovered
    /// (C++ with `jumptablerecovery_dont`).
    pub jump_root: Option<&'x mut Action>,
}
