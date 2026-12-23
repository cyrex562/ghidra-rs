//! The evaluator `PowerPCAddressAnalyzer.flowConstants` builds: its `ConstantPropagationContextEvaluator`
//! subclass overrides `evaluateContext`, `evaluateReference`, `evaluateDestination` and `unknownValue`.
//!
//! * `evaluateContext` gives the target of every call the `r2` (and, for 32-bit PIC code, `r30`) value the
//!   flow started with when the target has none: an ELFv1 function descriptor sets `r2` only on the functions
//!   that have one, and the functions they call without one (static functions) inherit it this way. Setting the
//!   context on a function reports it as defined again so the analysis re-runs over it with `r2` known.
//! * `unknownValue` answers `xer_so` as 0 and a read of an unset `r2` as the starting `r2`.
//! * `evaluateReference` refuses references a PowerPC instruction cannot hold: `li` of a scalar, `lis` (the upper
//!   half of an address) and a load or store whose displacement is the address.
//! * `evaluateDestination` records the `bcctr` jumps nothing has resolved yet.
//!
//! # Not ported
//!
//! `recoverSwitches` (the `Switch Table Recovery` option, on by default: it evaluates each recorded `bcctr` again
//! assuming index values) is not ported, and the option is not offered. Measured against stock Ghidra 12.2
//! (slice 24 round 12, task R) on `switches.c` built for PowerPC 32 (-O0, -O2, and -O2 -fPIC), PowerPC 64 LE and BE
//! (`bctr` through an `lwzx`/`lwax` jump table): the pass runs for every table (the first flow records the `bctr`
//! and no reference exists yet), but its `SwitchEvaluator` never reaches a computed jump target with the assumed
//! index (traced with a copy of the analyzer that prints the targets), so it lays down no reference, `AddressTable`
//! or `switch_<addr>` / `case_N` label. The analysis with `Switch Table Recovery` off is identical to the one with it
//! on (the jump references and the `bctr` bodies compared on those builds); the jump table references come from
//! `DecompilerSwitchAnalyzer`, which is ported. The PEF calling convention reset of `r2` (`isPEFCallingConvention`)
//! needs the Preferred Executable Format loader, which is not ported.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::ConstantPropagationContextEvaluator;
use crate::program::model::address::{Address, AddressSet};
use crate::program::model::lang::{ProcessorContextView, RegisterRef};
use crate::program::model::listing::{Instruction, OperandValue, ProgramContext};
use crate::program::model::mem::Memory;
use crate::program::model::pcode::Varnode;
use crate::program::model::symbol::{Reference, RefType, SourceType};
use crate::program::util::varnode_context::VarnodeContext;

/// The analyzer's per-flow state the evaluator works on.
#[derive(Debug, Clone)]
pub(super) struct PpcState {
    r2: Option<RegisterRef>,
    r30: Option<RegisterRef>,
    xer_so: Option<RegisterRef>,
    /// `propagateR2value`.
    propagate_r2: bool,
    /// `propagateR30value`.
    propagate_r30: bool,
    /// `markupDualInstructionOption`.
    mark_dual: bool,
    /// `startingR2Value`: the value of `r2` at the start of the flow.
    starting_r2: Option<i128>,
    /// `symEval.encounteredBranch()`.
    encountered_branch: Arc<AtomicBool>,
}

impl PpcState {
    /// The registers of `program` and the flow's options.
    pub(super) fn new(
        program: &crate::program::database::program_db::ProgramDB,
        encountered_branch: Arc<AtomicBool>,
        propagate_r2: bool,
        propagate_r30: bool,
        mark_dual: bool,
        starting_r2: Option<i128>,
    ) -> Self {
        let context = program.get_program_context_store();
        let context = context.read().unwrap_or_else(|p| p.into_inner());
        PpcState {
            r2: context.get_register("r2"),
            r30: context.get_register("r30"),
            xer_so: context.get_register("xer_so"),
            propagate_r2,
            propagate_r30,
            mark_dual,
            starting_r2,
            encountered_branch,
        }
    }
}

impl ConstantPropagationContextEvaluator<'_> {
    /// `setRegisterIfNotSet`: the context value of `value`'s register at `addr`, unless it has a non-zero one, and the
    /// function there is reported as defined (and its code as defined) so it is analyzed again with the value.
    fn ppc_set_register_if_not_set(&self, register: &RegisterRef, addr: &Address, value: Option<i128>) {
        let Some(value) = value.filter(|v| *v != 0) else { return };
        let program_context = self.program.get_program_context_store();
        {
            let mut program_context = program_context.write().unwrap_or_else(|p| p.into_inner());
            if program_context.get_value(register, addr, false).is_some_and(|old| old != 0) {
                return;
            }
            if program_context.set_value(register, addr, addr, Some(value)).is_err() {
                return;
            }
        }
        let is_function = self.program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function_at(addr).is_some();
        if is_function {
            let set = AddressSet::from_address(addr.clone());
            self.program.function_defined(&set); // kick function for re-analysis
            self.program.code_defined(&set); // kick off code value propagation for the function
        }
    }

    /// `PowerPCAddressAnalyzer`'s `evaluateContext`.
    pub(super) fn ppc_evaluate_context(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        let Some(ppc) = self.ppc.clone() else { return false };
        if ppc.mark_dual {
            self.ppc_markup_dual_instructions(context, instr);
        }
        if (ppc.propagate_r2 || ppc.propagate_r30) && instr.get_flow_type().is_call() {
            let from = instr.get_min_address();
            for reference in self.program.references_from(&from) {
                let dest = Reference::to_address(&reference);
                if let (true, Some(r2)) = (ppc.propagate_r2, ppc.r2.as_ref()) {
                    let unset = self
                        .program
                        .get_program_context_store()
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .get_value(r2, &dest, false)
                        .is_none();
                    if unset {
                        self.ppc_set_register_if_not_set(r2, &dest, ppc.starting_r2);
                    }
                }
                if let (true, Some(r30)) = (ppc.propagate_r30, ppc.r30.as_ref()) {
                    let value = context.get_register_value(r30).and_then(|v| v.unsigned_value()).map(|v| v as i128);
                    self.ppc_set_register_if_not_set(r30, &dest, value);
                }
            }
        }
        false
    }

    /// `markupDualInstructions`: an `addi`/`subi` whose result register computed to a memory address gets a data
    /// reference on its third operand.
    fn ppc_markup_dual_instructions(&self, context: &VarnodeContext, instr: &dyn Instruction) {
        let mnemonic = instr.get_mnemonic_string();
        if mnemonic != "subi" && mnemonic != "addi" {
            return;
        }
        let Some(reg) = Instruction::get_register(instr, 0) else { return };
        let Some(val) = context.get_value(&reg, false) else { return };
        let lval = val as i64;
        let from = instr.get_min_address();
        let Ok(ref_addr) = from.space().checked_address(lval) else { return };
        let in_memory = {
            let memory = self.program.get_memory();
            let memory = memory.read().unwrap_or_else(|p| p.into_inner());
            memory.contains(&ref_addr)
        };
        if (lval > 4096 || lval < 0) && in_memory {
            let references = self.program.get_reference_store();
            let mut references = references.write().unwrap_or_else(|p| p.into_inner());
            if references.references_from_operand(&from, 2).is_empty() {
                let _ = references.add_memory_reference(from, ref_addr, RefType::Data, SourceType::Analysis, 2);
            }
        }
    }

    /// `PowerPCAddressAnalyzer`'s `evaluateReference`; `None` when the base evaluator is to decide.
    pub(super) fn ppc_evaluate_reference(
        &mut self,
        instr: &dyn Instruction,
        pcodeop: i32,
        address: &Address,
        size: i32,
        ref_type: RefType,
    ) -> Option<bool> {
        let in_memory = {
            let memory = self.program.get_memory();
            let memory = memory.read().unwrap_or_else(|p| p.into_inner());
            memory.contains(address)
        };
        if ref_type.is_jump() && ref_type.is_computed() && in_memory && address.offset() != 0 {
            self.base_evaluate_reference(instr, pcodeop, address, size, ref_type);
            // for branching instructions, if we have a good target, mark it; if this isn't straight code (thunk
            // computation), let someone else lay down the reference
            let encountered = self.ppc.as_ref().is_some_and(|ppc| ppc.encountered_branch.load(Ordering::Relaxed));
            return Some(!encountered);
        }
        // don't markup li from a scalar, addresses don't fit in an instruction.
        let mnemonic = instr.get_mnemonic_string();
        if mnemonic == "li" && instr.get_scalar(1).is_some() {
            return Some(false);
        }
        // lis is only the upper half of the instruction, don't mark it as a reference.
        if mnemonic == "lis" {
            return Some(false);
        }
        // don't use short constant on load/store as address
        if mnemonic.starts_with("ld") || mnemonic.starts_with("lw") || mnemonic.starts_with("lb") || mnemonic.starts_with("st") {
            for object in instr.get_op_objects(1) {
                if let OperandValue::Scalar(scalar) = object {
                    if scalar.get_unsigned_value() == address.offset() as u64 {
                        return Some(false);
                    }
                }
            }
        }
        None
    }

    /// `PowerPCAddressAnalyzer`'s `evaluateDestination`: a `bcctr` jump nothing has resolved is recorded.
    pub(super) fn ppc_evaluate_destination(&mut self, instruction: &dyn Instruction) {
        if !instruction.get_flow_type().is_jump() {
            return;
        }
        let mnemonic = instruction.get_mnemonic_string();
        if mnemonic == "bcctr" || mnemonic == "bcctrl" || mnemonic == "bctr" {
            // record the destination that is unknown
            let from = instruction.get_min_address();
            if !self.ppc_already_recovered(&from) {
                self.dest_set.add_range(&from, &from);
            }
        }
    }

    /// `checkAlreadyRecovered`: more than one reference from the address, or one that is not a data reference.
    fn ppc_already_recovered(&self, addr: &Address) -> bool {
        let refs = self.program.references_from(addr);
        refs.len() > 1 || (refs.len() == 1 && !Reference::reference_type(&refs[0]).is_data())
    }

    /// `PowerPCAddressAnalyzer`'s `unknownValue`: `xer_so` is 0; an unset `r2` is the flow's starting `r2`.
    pub(super) fn ppc_unknown_value(&mut self, context: &mut VarnodeContext, node: &Varnode) -> Option<i64> {
        let ppc = self.ppc.as_ref()?;
        if !node.is_register() {
            return None;
        }
        if let Some(xer_so) = ppc.xer_so.as_ref() {
            if context.get_register_varnode(xer_so).contains(node.get_address()) {
                return Some(0);
            }
        }
        if let (true, Some(r2), Some(starting)) = (ppc.propagate_r2, ppc.r2.as_ref(), ppc.starting_r2) {
            if context.get_register_varnode(r2).contains(node.get_address()) {
                return Some(starting as i64);
            }
        }
        None
    }
}
