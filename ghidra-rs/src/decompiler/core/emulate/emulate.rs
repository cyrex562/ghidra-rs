//! The abstract emulator (`Emulate` of `emulate.hh/.cc`).
//!
//! # Shape
//!
//! `Emulate` is an abstract class whose `executeCurrentOp` is a template method over a fixed set
//! of virtual hooks. Its implementers are a closed, statically known set (the p-code-op emulator
//! family of `emulateutil`, the snippet emulator, and whatever D24 builds), none of them used
//! behind a pointer to the base. So it becomes a trait with the hooks required and
//! [`Emulate::execute_current_op`] provided, used by generic code, never as `dyn`.
//!
//! Errors: C++ throws `LowlevelError` for everything except load-image reads, which throw
//! `DataUnavailError`; `EmulateFunction::emulatePath` catches that one to re-throw with an
//! address. [`EmulateError`] keeps the two apart.

use thiserror::Error;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::op_behavior::{EvaluationError, OpBehavior};
use crate::decompiler::opcodes::op_code::OpCode;

/// A failure during emulation.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum EmulateError {
    /// The load image could not supply bytes (`DataUnavailError`).
    #[error(transparent)]
    DataUnavail(#[from] DataUnavailError),
    /// Any other emulation failure (`LowlevelError`).
    #[error("{0}")]
    LowLevel(String),
}

impl EmulateError {
    /// A [`EmulateError::LowLevel`] from any message.
    pub fn low(msg: impl Into<String>) -> EmulateError {
        EmulateError::LowLevel(msg.into())
    }
}

impl From<CoreError> for EmulateError {
    fn from(e: CoreError) -> Self {
        EmulateError::LowLevel(e.to_string())
    }
}

impl From<EvaluationError> for EmulateError {
    fn from(e: EvaluationError) -> Self {
        EmulateError::LowLevel(e.0)
    }
}

/// Result alias of the emulators.
pub type EmulateResult<T> = Result<T, EmulateError>;

/// A p-code emulator (`Emulate`).
///
/// An implementer supplies the per-operation hooks and the state; [`execute_current_op`]
/// (`executeCurrentOp`) dispatches on the behavior of the current op.
///
/// [`execute_current_op`]: Emulate::execute_current_op
pub trait Emulate {
    /// Execute a unary arithmetic/logical operation (`executeUnary`).
    fn execute_unary(&mut self) -> EmulateResult<()>;
    /// Execute a binary arithmetic/logical operation (`executeBinary`).
    fn execute_binary(&mut self) -> EmulateResult<()>;
    /// Standard behavior for a p-code `LOAD` (`executeLoad`).
    fn execute_load(&mut self) -> EmulateResult<()>;
    /// Standard behavior for a p-code `STORE` (`executeStore`).
    fn execute_store(&mut self) -> EmulateResult<()>;
    /// Standard behavior for a `BRANCH`; also used to take a `CBRANCH` (`executeBranch`).
    fn execute_branch(&mut self) -> EmulateResult<()>;
    /// Evaluate the condition of a `CBRANCH`: `true` if the branch is taken (`executeCbranch`).
    fn execute_cbranch(&mut self) -> EmulateResult<bool>;
    /// Standard behavior for a `BRANCHIND` (`executeBranchind`).
    fn execute_branchind(&mut self) -> EmulateResult<()>;
    /// Standard behavior for a p-code `CALL` (`executeCall`).
    fn execute_call(&mut self) -> EmulateResult<()>;
    /// Standard behavior for a `CALLIND` (`executeCallind`).
    fn execute_callind(&mut self) -> EmulateResult<()>;
    /// Standard behavior for a user-defined p-code op (`executeCallother`).
    fn execute_callother(&mut self) -> EmulateResult<()>;
    /// Standard behavior for a `MULTIEQUAL` (`executeMultiequal`).
    fn execute_multiequal(&mut self) -> EmulateResult<()>;
    /// Standard behavior for an `INDIRECT` (`executeIndirect`).
    fn execute_indirect(&mut self) -> EmulateResult<()>;
    /// Behavior for a `SEGMENTOP` (`executeSegmentOp`).
    fn execute_segment_op(&mut self) -> EmulateResult<()>;
    /// Standard behavior for a `CPOOLREF` (`executeCpoolRef`).
    fn execute_cpool_ref(&mut self) -> EmulateResult<()>;
    /// Standard behavior for a (low-level) `NEW` (`executeNew`).
    fn execute_new(&mut self) -> EmulateResult<()>;
    /// Standard p-code fall-thru semantics (`fallthruOp`).
    fn fallthru_op(&mut self) -> EmulateResult<()>;

    /// The behavior of the next op to execute (`currentBehave`); `None` for a no-op. Behaviors
    /// are cheap to clone (see [`OpBehavior`]).
    fn current_behavior(&self) -> Option<OpBehavior>;
    /// Is the emulator halted (`getHalt`)?
    fn halted(&self) -> bool;
    /// Set the halt state (`setHalt`).
    fn set_halt(&mut self, val: bool);
    /// Set the address of the next instruction to emulate (`setExecuteAddress`).
    fn set_execute_address(&mut self, addr: &Address) -> EmulateResult<()>;
    /// The address of the current instruction being executed (`getExecuteAddress`).
    fn execute_address(&self) -> Address;

    /// Do a single p-code op step (`executeCurrentOp`).
    fn execute_current_op(&mut self) -> EmulateResult<()> {
        let Some(behave) = self.current_behavior() else {
            return self.fallthru_op(); // Presumably a NO-OP
        };
        if behave.is_special() {
            match behave.opcode() {
                OpCode::CpuiLoad => {
                    self.execute_load()?;
                    self.fallthru_op()
                }
                OpCode::CpuiStore => {
                    self.execute_store()?;
                    self.fallthru_op()
                }
                OpCode::CpuiBranch => self.execute_branch(),
                OpCode::CpuiCbranch => {
                    if self.execute_cbranch()? {
                        self.execute_branch()
                    } else {
                        self.fallthru_op()
                    }
                }
                OpCode::CpuiBranchind => self.execute_branchind(),
                OpCode::CpuiCall => self.execute_call(),
                OpCode::CpuiCallind => self.execute_callind(),
                OpCode::CpuiCallother => self.execute_callother(),
                OpCode::CpuiReturn => self.execute_branchind(),
                OpCode::CpuiMultiequal => {
                    self.execute_multiequal()?;
                    self.fallthru_op()
                }
                OpCode::CpuiIndirect => {
                    self.execute_indirect()?;
                    self.fallthru_op()
                }
                OpCode::CpuiSegmentop => {
                    self.execute_segment_op()?;
                    self.fallthru_op()
                }
                OpCode::CpuiCpoolref => {
                    self.execute_cpool_ref()?;
                    self.fallthru_op()
                }
                OpCode::CpuiNew => {
                    self.execute_new()?;
                    self.fallthru_op()
                }
                _ => Err(EmulateError::low("Bad special op")),
            }
        } else if behave.is_unary() {
            self.execute_unary()?;
            self.fallthru_op()
        } else {
            self.execute_binary()?;
            self.fallthru_op() // All binary ops are fallthrus
        }
    }
}
