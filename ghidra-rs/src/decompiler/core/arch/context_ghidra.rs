//! Context information obtained from the program (`ghidra_context.hh/.cc`).

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::global_context::{tracked_value_in, TrackedSet};
use crate::decompiler::core::space_manager::AddrSpaceManager;

use super::program::DecompilerProgram;

/// The context database of an [`Architecture`](super::Architecture) built on a Ghidra program
/// (`ContextGhidra`).
///
/// Only the *tracked register* part of the database exists: the low-level (disassembly) context
/// is needed only by the SLEIGH disassembly engine, which the program provides. C++ implements
/// the full `ContextDatabase` interface and throws "should not be called for GHIDRA" from every
/// other method. Rust does not implement the [`ContextDatabase`](crate::decompiler::core::ContextDatabase)
/// trait for it: most of the trait's methods cannot report an error, and `tracked_set` returns a
/// borrow into a cache that a `&self` method cannot keep, so a trait implementation could only
/// lie. The two methods that exist are inherent.
#[derive(Clone, Copy)]
pub struct ContextGhidra<'a> {
    program: &'a dyn DecompilerProgram,
}

impl<'a> ContextGhidra<'a> {
    /// A context reading from `program`.
    pub fn new(program: &'a dyn DecompilerProgram) -> Self {
        ContextGhidra { program }
    }

    /// The tracked registers and their values at `addr` (`getTrackedSet`). Not cached: the
    /// program answers from its own context store.
    pub fn tracked_set(&self, addr: &Address) -> TrackedSet {
        self.program.tracked_registers(addr)
    }

    /// The value of the tracked register `mem` at the code address `point`
    /// (`ContextDatabase::getTrackedValue`); 0 if it is not tracked there.
    pub fn tracked_value(&self, mgr: &AddrSpaceManager, mem: &VarnodeData, point: &Address) -> u64 {
        tracked_value_in(&self.tracked_set(point), mgr, mem)
    }
}
