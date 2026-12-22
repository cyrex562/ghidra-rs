//! The evaluator `SparcAnalyzer.flowConstants` builds: its `ConstantPropagationContextEvaluator` subclass overrides
//! `evaluateContext` (and `evaluateDestination`, which is the base behavior).
//!
//! A SPARC call whose delay slot instruction sets the `o7` link register from something that is not a constant (a
//! `restore` that pops the register window) does not return to its caller's next instruction: the callee returns to
//! the caller's caller, so the call "shares" the callee's return. The override removes the call's fall-through and
//! clears the code that was followed from it (unless something refers to that code).

use super::ConstantPropagationContextEvaluator;
use crate::app::plugin::core::clear::clear_flow_and_repair_cmd::ClearFlowAndRepairCmd;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::{Language, RegisterRef};
use crate::program::model::listing::{Instruction, ProgramContext};
use crate::program::util::varnode_context::VarnodeContext;

/// The `o7` register and the analyzer's `Call/Return o7 check` option.
#[derive(Debug, Clone)]
pub(super) struct SparcState {
    /// `program.getRegister("o7")`.
    link_register: Option<RegisterRef>,
    /// `SparcAnalyzer.o7CallReturnAnalysis`.
    o7_call_return_analysis: bool,
}

impl SparcState {
    pub(super) fn new(program: &ProgramDB, o7_call_return_analysis: bool) -> Self {
        let context = program.get_program_context_store();
        let link_register = context.read().unwrap_or_else(|p| p.into_inner()).get_register("o7");
        SparcState { link_register, o7_call_return_analysis }
    }
}

impl ConstantPropagationContextEvaluator<'_> {
    /// `SparcAnalyzer`'s `evaluateContext`. Never stops the flow (always false).
    pub(super) fn sparc_evaluate_context(&self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        let Some(sparc) = &self.sparc else { return false };
        let ftype = instr.get_flow_type();
        // Check for a call with a restore in the delay slot; then it is a non-returning call (share the called
        // function return)
        if !sparc.o7_call_return_analysis || !ftype.is_call() {
            return false;
        }
        let Some(fall_addr) = instr.get_fall_through() else { return false };
        let (pcode, fall_exists, fall_has_references) = {
            let memory = self.program.get_memory();
            let memory = memory.read().unwrap_or_else(|p| p.into_inner());
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            let language = self.program.get_language().clone();
            let factory = SleighLanguage::get_address_factory(&language);
            let delay_instr = listing
                .instruction_after(&instr.get_max_address())
                .and_then(|id| listing.to_instruction(id, &*memory, None, factory));
            let Some(delay_instr) = delay_instr else { return false };
            let fall_exists = listing.instruction_at(&fall_addr).is_some();
            let references = self.program.get_reference_store();
            let has_references =
                !references.read().unwrap_or_else(|p| p.into_inner()).references_to(&fall_addr).is_empty();
            (delay_instr.get_pcode(), fall_exists, has_references)
        };
        let Some(link) = &sparc.link_register else { return false };
        let link_varnode = context.get_register_varnode(link);
        for op in pcode {
            let Some(output) = op.get_output() else { continue };
            if *output != link_varnode {
                continue;
            }
            if op.get_input(0).is_some_and(|input| input.is_constant()) {
                continue; // this is just assigning the return value after the call
            }
            self.set_fall_through_none(&instr.get_min_address());
            if !fall_exists || fall_has_references {
                return false;
            }
            ClearFlowAndRepairCmd::new(fall_addr, false, false, true).apply(&self.program, self.monitor);
            break;
        }
        false
    }

    /// `instr.setFallThrough(null)`.
    fn set_fall_through_none(&self, address: &crate::program::model::address::Address) {
        let listing = self.program.get_listing_store();
        let mut listing = listing.write().unwrap_or_else(|p| p.into_inner());
        let memory = self.program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        if let Some(id) = listing.instruction_at(address) {
            listing.set_fall_through(id, None, &*memory);
        }
    }
}
