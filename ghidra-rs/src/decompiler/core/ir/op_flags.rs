//! Boolean attributes of a p-code op (`PcodeOp::flags` / `PcodeOp::addlflags`) and the static
//! per-op-code subset that `TypeOp::opflags` contributes (`PcodeOp::setOpcode`).
//!
//! The values are those of `op.hh`, so a flag word dumped from the C++ decompiler reads the same.

/// `PcodeOp::flags` bits (the first anonymous enum of `PcodeOp`).
pub mod op_flags {
    /// This instruction starts a basic block (`startbasic`).
    pub const STARTBASIC: u32 = 1;
    /// This instruction is a branch (`branch`).
    pub const BRANCH: u32 = 2;
    /// This instruction calls a subroutine (`call`).
    pub const CALL: u32 = 4;
    /// This instruction returns to caller (`returns`).
    pub const RETURNS: u32 = 0x8;
    /// This op cannot be collapsed further (`nocollapse`).
    pub const NOCOLLAPSE: u32 = 0x10;
    /// This operation is dead (`dead`).
    pub const DEAD: u32 = 0x20;
    /// Special placeholder op (`MULTIEQUAL` or `INDIRECT`) or `COPY` between different copies of
    /// the same variable (`marker`).
    pub const MARKER: u32 = 0x40;
    /// Boolean operation (`booloutput`).
    pub const BOOLOUTPUT: u32 = 0x80;
    /// Set if the condition must be false to take the branch (`boolean_flip`).
    pub const BOOLEAN_FLIP: u32 = 0x100;
    /// Set if fall-through happens on a true condition (`fallthru_true`).
    pub const FALLTHRU_TRUE: u32 = 0x200;
    /// Op is the source of (one or more) `INDIRECT`s (`indirect_source`).
    pub const INDIRECT_SOURCE: u32 = 0x400;
    /// The first parameter to this op is a code reference (`coderef`).
    pub const CODEREF: u32 = 0x800;
    /// This op is the first in its instruction (`startmark`).
    pub const STARTMARK: u32 = 0x1000;
    /// Used by many algorithms that need to detect loops or avoid repeats (`mark`).
    pub const MARK: u32 = 0x2000;
    /// Order of input parameters does not matter (`commutative`).
    pub const COMMUTATIVE: u32 = 0x4000;
    /// Evaluate as a unary expression (`unary`).
    pub const UNARY: u32 = 0x8000;
    /// Evaluate as a binary expression (`binary`).
    pub const BINARY: u32 = 0x10000;
    /// Cannot be evaluated without special processing (`special`).
    pub const SPECIAL: u32 = 0x20000;
    /// Evaluate as a ternary operator (or higher) (`ternary`).
    pub const TERNARY: u32 = 0x40000;
    /// Special form of `COPY` holding global values to (past) the end of the function
    /// (`return_copy`).
    pub const RETURN_COPY: u32 = 0x80000;
    /// Op should not be directly printed as source (`nonprinting`).
    pub const NONPRINTING: u32 = 0x100000;
    /// Instruction causes the processor or process to halt (`halt`).
    pub const HALT: u32 = 0x200000;
    /// Placeholder for bad instruction data (`badinstruction`).
    pub const BADINSTRUCTION: u32 = 0x400000;
    /// Placeholder for an unimplemented instruction (`unimplemented`).
    pub const UNIMPLEMENTED: u32 = 0x800000;
    /// Placeholder for a previous call that does not exit (`noreturn`).
    pub const NORETURN: u32 = 0x1000000;
    /// Ops at this address were not generated (`missing`).
    pub const MISSING: u32 = 0x2000000;
    /// Loads or stores from a dynamic pointer into a spacebase (`spacebase_ptr`).
    pub const SPACEBASE_PTR: u32 = 0x4000000;
    /// Output varnode is created by an indirect effect (`indirect_creation`).
    pub const INDIRECT_CREATION: u32 = 0x8000000;
    /// Output has been determined to be a 1-bit boolean value (`calculated_bool`).
    pub const CALCULATED_BOOL: u32 = 0x10000000;
    /// Op has a call specification associated with it (`has_callspec`).
    pub const HAS_CALLSPEC: u32 = 0x20000000;
    /// Op consumes or produces a pointer (`ptrflow`).
    pub const PTRFLOW: u32 = 0x40000000;
    /// `INDIRECT` is caused by a `STORE` (`indirect_store`).
    pub const INDIRECT_STORE: u32 = 0x80000000;

    /// The flags `PcodeOp::setOpcode` clears before applying the new op-code's flags.
    pub const OPCODE_DERIVED: u32 = BRANCH
        | CALL
        | CODEREF
        | COMMUTATIVE
        | RETURNS
        | NOCOLLAPSE
        | MARKER
        | BOOLOUTPUT
        | UNARY
        | BINARY
        | TERNARY
        | SPECIAL
        | HAS_CALLSPEC
        | RETURN_COPY;
    /// The evaluation-type mask (`getEvalType`).
    pub const EVAL_TYPE: u32 = UNARY | BINARY | SPECIAL | TERNARY;
    /// The halt-type mask (`getHaltType`).
    pub const HALT_TYPE: u32 = HALT | BADINSTRUCTION | UNIMPLEMENTED | NORETURN | MISSING;
}

/// `PcodeOp::addlflags` bits (the second anonymous enum of `PcodeOp`).
pub mod op_addl_flags {
    /// Does some special form of data-type propagation (`special_prop`).
    pub const SPECIAL_PROP: u32 = 1;
    /// Op is marked for special printing (`special_print`).
    pub const SPECIAL_PRINT: u32 = 2;
    /// This op has been modified by the current action (`modified`).
    pub const MODIFIED: u32 = 4;
    /// A warning has been generated for this op (`warning`).
    pub const WARNING: u32 = 8;
    /// Treat this as incidental for parameter-recovery algorithms (`incidental_copy`).
    pub const INCIDENTAL_COPY: u32 = 0x10;
    /// Have we checked for constant-pool transforms (`is_cpool_transformed`).
    pub const IS_CPOOL_TRANSFORMED: u32 = 0x20;
    /// Stop data-type propagation into the output from descendants (`stop_type_propagation`).
    pub const STOP_TYPE_PROPAGATION: u32 = 0x40;
    /// The output varnode (of a call) should not be removed if unread (`hold_output`).
    pub const HOLD_OUTPUT: u32 = 0x80;
    /// Output of this op is the root of a `CONCAT` tree (`concat_root`).
    pub const CONCAT_ROOT: u32 = 0x100;
    /// Do not collapse this `INDIRECT` (via `RuleIndirectCollapse`) (`no_indirect_collapse`).
    pub const NO_INDIRECT_COLLAPSE: u32 = 0x200;
    /// If a `STORE` collapses to a stack varnode, force it to be unmapped (`store_unmapped`).
    pub const STORE_UNMAPPED: u32 = 0x400;
    /// A copy has propagated into an input of this op (`immed_copy`).
    pub const IMMED_COPY: u32 = 0x800;
    /// If alias information for this `STORE` has been changed (`store_aliasupdate`).
    pub const STORE_ALIASUPDATE: u32 = 0x1000;
}

use crate::decompiler::opcodes::op_code::OpCode;
use op_flags as f;

/// The static attribute word of an op-code: `TypeOp::opflags` as set by each `TypeOp*` constructor
/// in `typeop.cc`, which `PcodeOp::setOpcode` ORs into the op's flags (`TypeOp::getFlags`).
///
/// This is a pure function of the op-code, so it lives with the flags it produces. D6b's `TypeOp`
/// table must return exactly these values from its `get_flags`.
pub fn opcode_flags(opc: OpCode) -> u32 {
    use OpCode::*;
    match opc {
        CpuiCopy => f::UNARY | f::NOCOLLAPSE,
        CpuiLoad | CpuiStore => f::SPECIAL | f::NOCOLLAPSE,
        CpuiBranch | CpuiCbranch => f::SPECIAL | f::BRANCH | f::CODEREF | f::NOCOLLAPSE,
        CpuiBranchind => f::SPECIAL | f::BRANCH | f::NOCOLLAPSE,
        CpuiCall => f::SPECIAL | f::CALL | f::HAS_CALLSPEC | f::CODEREF | f::NOCOLLAPSE,
        CpuiCallind => f::SPECIAL | f::CALL | f::HAS_CALLSPEC | f::NOCOLLAPSE,
        CpuiCallother => f::SPECIAL | f::CALL | f::NOCOLLAPSE,
        CpuiReturn => f::SPECIAL | f::RETURNS | f::NOCOLLAPSE | f::RETURN_COPY,
        CpuiIntEqual | CpuiIntNotequal | CpuiFloatEqual | CpuiFloatNotequal => {
            f::BINARY | f::BOOLOUTPUT | f::COMMUTATIVE
        }
        CpuiIntSless | CpuiIntSlessequal | CpuiIntLess | CpuiIntLessequal | CpuiIntSborrow
        | CpuiFloatLess | CpuiFloatLessequal => f::BINARY | f::BOOLOUTPUT,
        CpuiIntZext | CpuiIntSext | CpuiInt2comp | CpuiIntNegate | CpuiFloatNeg | CpuiFloatAbs
        | CpuiFloatSqrt | CpuiFloatInt2float | CpuiFloatFloat2float | CpuiFloatTrunc
        | CpuiFloatCeil | CpuiFloatFloor | CpuiFloatRound | CpuiPopcount | CpuiLzcount => f::UNARY,
        CpuiIntAdd | CpuiIntXor | CpuiIntAnd | CpuiIntOr | CpuiIntMult | CpuiFloatAdd
        | CpuiFloatMult => f::BINARY | f::COMMUTATIVE,
        CpuiIntSub | CpuiIntLeft | CpuiIntRight | CpuiIntSright | CpuiIntDiv | CpuiIntSdiv
        | CpuiIntRem | CpuiIntSrem | CpuiFloatDiv | CpuiFloatSub | CpuiPiece | CpuiSubpiece => {
            f::BINARY
        }
        CpuiIntCarry | CpuiIntScarry | CpuiBoolXor | CpuiBoolAnd | CpuiBoolOr => {
            f::BINARY | f::COMMUTATIVE | f::BOOLOUTPUT
        }
        CpuiBoolNegate | CpuiFloatNan => f::UNARY | f::BOOLOUTPUT,
        CpuiMultiequal | CpuiIndirect => f::SPECIAL | f::MARKER | f::NOCOLLAPSE,
        CpuiCast => f::UNARY | f::SPECIAL | f::NOCOLLAPSE,
        CpuiPtradd => f::TERNARY | f::NOCOLLAPSE,
        CpuiPtrsub => f::BINARY | f::NOCOLLAPSE,
        CpuiSegmentop | CpuiCpoolref => f::SPECIAL | f::NOCOLLAPSE,
        CpuiNew => f::SPECIAL | f::CALL | f::NOCOLLAPSE,
        CpuiInsert | CpuiZpull | CpuiSpull => f::TERNARY,
        DoNotUseMeIAmEnumElementZero | CpuiUnused1 | CpuiMax => 0,
    }
}
