//! The evaluator `ArmAnalyzer.flowConstants` builds: its `ConstantPropagationContextEvaluator`
//! subclass overrides `evaluateContext`, `evaluateReference`, `evaluateDestination` and
//! `evaluateReturn`, and the analyzer's `flowArmThumb` / `doArmThumbDisassembly` helpers that decide
//! the instruction-set mode (`TMode`) of every address a flow reaches.
//!
//! # Differences from Java
//!
//! * Java's anonymous subclass reads `symEval.encounteredBranch()` from the propagator that is
//!   running it; here the propagator shares that flag through
//!   [`SymbolicPropogator::encountered_branch_handle`](crate::program::util::symbolic_propogator::SymbolicPropogator::encountered_branch_handle).
//! * `doArmThumbDisassembly` ends by telling the analysis manager what was disassembled
//!   (`codeDefined`); the program's listing records the new code itself, so disassembling is all
//!   that is done here, as for the base evaluator.
//! * The instruction passed to the evaluator is a snapshot of the instruction as the propagator
//!   read it, so the flow override that `evaluateContext` tests after setting one is read back
//!   from the listing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::ConstantPropagationContextEvaluator;
use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::cmd::function::create_function_cmd::{fixup_function_body_containing, FunctionCmdError};
use crate::app::plugin::core::analysis::constant_propagation_analyzer::ConstantPropagationAnalyzer;
use crate::program::model::address::Address;
use crate::program::model::lang::{Language, OperandType, ProcessorContextView, RegisterRef};
use crate::program::model::listing::{FlowOverride, Instruction, ProgramContext};
use crate::program::model::mem::Memory;
use crate::program::model::pcode::{OpCode, Varnode};
use crate::program::model::symbol::{Reference, RefType, SourceType};
use crate::program::util::varnode_context::VarnodeContext;

/// What `ArmAnalyzer.canAnalyze` looks up in the program, and the propagator's branch flag.
#[derive(Debug, Clone)]
pub(super) struct ArmState {
    /// The Thumb-mode context register `TMode`.
    tmode: Option<RegisterRef>,
    /// The `ISAModeSwitch` register (`tbRegister`): the branch-and-exchange mode bit.
    tb: Option<RegisterRef>,
    /// The link register.
    lr: Option<RegisterRef>,
    /// `symEval.encounteredBranch()`.
    encountered_branch: Arc<AtomicBool>,
}

impl ArmState {
    /// The registers of `program` and the propagator's branch flag.
    pub(super) fn new(
        program: &crate::program::database::program_db::ProgramDB,
        encountered_branch: Arc<AtomicBool>,
    ) -> Self {
        let context = program.get_program_context_store();
        let context = context.read().unwrap_or_else(|p| p.into_inner());
        ArmState {
            tmode: context.get_register("TMode"),
            tb: context.get_register("ISAModeSwitch"),
            lr: context.get_register("lr"),
            encountered_branch,
        }
    }

    pub(super) fn encountered_branch(&self) -> bool {
        self.encountered_branch.load(Ordering::Relaxed)
    }
}

impl ConstantPropagationContextEvaluator<'_> {
    /// `ArmAnalyzer`'s `evaluateContext`: a computed jump to the link register is a return, and a
    /// computed jump made with the link register set to the next instruction is a call.
    ///
    /// Returns true when evaluation should stop (the function body fix-up was cancelled).
    pub(super) fn arm_evaluate_context(&self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        let Some(arm) = &self.arm else { return false };
        let ftype = instr.get_flow_type();
        if !(ftype.is_computed() && ftype.is_jump()) {
            return false;
        }
        let from = instr.get_min_address();
        let language = self.program.get_language();
        if let (Some(pc), Some(lr)) = (language.get_program_counter(), arm.lr.as_ref()) {
            if let Some(pc_val) = context.get_register_varnode_value(&pc) {
                if is_link_register(context, &pc_val, lr) && !ftype.is_terminal() {
                    // need to set the return override
                    self.set_flow_override(&from, FlowOverride::Return);
                    // get rid of any references that might have been put on from bad flows
                    let references = self.program.get_reference_store();
                    references.write().unwrap_or_else(|p| p.into_inner()).remove_all_references_from(&from);
                }
            }
        }
        // if LR is a constant and is set right after this, this is a call
        let Some(lr) = arm.lr.as_ref() else { return false };
        let Some(lr_val) = context.get_register_varnode_value(lr) else { return false };
        if !context.is_constant(Some(&lr_val)) {
            return false;
        }
        let target = lr_val.get_address().offset();
        let Ok(next) = instr.get_max_address().add_no_wrap(1) else { return false };
        if target != next.offset() || instr.get_flow_type().is_call() {
            return false;
        }
        // if there is a read reference there as well, then this is really a branch, not a call
        if self.has_data_reference_to(&next) {
            return false;
        }
        // if flow already over-ridden don't override again
        if self.flow_override_at(&from) != FlowOverride::None {
            return false;
        }
        self.set_flow_override(&from, FlowOverride::Call);
        // need to trigger disassembly below! if not already
        self.do_arm_thumb_disassembly(instr, context, &next, Some(instr.get_flow_type()), false);
        // need to trigger re-function creation!
        matches!(
            fixup_function_body_containing(&self.program, Some(&from), self.monitor),
            Err(FunctionCmdError::Cancelled(_))
        )
    }

    /// `ArmAnalyzer`'s `evaluateReference`; `None` when the base evaluator is to decide.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn arm_evaluate_reference(
        &mut self,
        context: &mut VarnodeContext,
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
            if instr.get_mnemonic_string().starts_with("tb") {
                return Some(false);
            }
            self.do_arm_thumb_disassembly(instr, context, address, Some(instr.get_flow_type()), true);
            self.base_evaluate_reference(instr, pcodeop, address, size, ref_type);
            let encountered = self.arm.as_ref().is_some_and(ArmState::encountered_branch);
            return Some(!encountered);
        }
        if ref_type.is_data() && in_memory {
            if ref_type.is_read() || ref_type.is_write() {
                let num_operands = instr.get_num_operands();
                // if two operands, then all read/write refs go on the 2nd operand
                ConstantPropagationAnalyzer::create_data_at(&self.program, address, size);
                if num_operands <= 2 {
                    let references = self.program.get_reference_store();
                    let _ = references.write().unwrap_or_else(|p| p.into_inner()).add_memory_reference(
                        instr.get_min_address(),
                        address.clone(),
                        ref_type,
                        SourceType::Analysis,
                        num_operands - 1,
                    );
                    return Some(false);
                }
                return Some(true);
            } else if pcodeop == OpCode::Store as i32 && instr.get_min_address().add_no_wrap(8).ok().as_ref() == Some(address) {
                // Most likely a store of the PC to the stack; ARM PC is curInst+8
                return Some(false);
            }
        } else if ref_type.is_call() && ref_type.is_computed() && !address.is_external_address() {
            // must disassemble right now, because TB flag could get set back at end of blx
            self.do_arm_thumb_disassembly(instr, context, address, Some(instr.get_flow_type()), true);
        }
        None
    }

    /// `ArmAnalyzer`'s `evaluateDestination`: a jump with no reference (or only a data
    /// reference), or any jump after the propagator met a branch, is a potential switch.
    pub(super) fn arm_evaluate_destination(&mut self, instruction: &dyn Instruction) {
        if !instruction.get_flow_type().is_jump() {
            return;
        }
        let from = instruction.get_min_address();
        let refs = self.program.references_from(&from);
        let encountered = self.arm.as_ref().is_some_and(ArmState::encountered_branch);
        if refs.is_empty() || (refs.len() == 1 && Reference::reference_type(&refs[0]).is_data()) || encountered {
            self.dest_set.add_range(&from, &from);
        }
    }

    /// `ArmAnalyzer`'s `evaluateReturn`: a return whose target is a constant is really a branch
    /// (unless the flow is already overridden).
    pub(super) fn arm_evaluate_return(
        &self,
        ret_vn: &Varnode,
        context: &mut VarnodeContext,
        instruction: &dyn Instruction,
    ) {
        let from = instruction.get_min_address();
        // if flow already overridden, don't override again
        if self.flow_override_at(&from) != FlowOverride::None {
            return;
        }
        if context.is_constant(Some(ret_vn)) {
            let offset = ret_vn.get_offset();
            if offset > 3 && offset != -1 {
                // need to override the return flow to a branch
                self.set_flow_override(&from, FlowOverride::Branch);
            }
        }
    }

    /// `flowArmThumb`: marks the address a flow reaches (low bit clear) with its instruction-set
    /// mode and, if asked, the reference to it from the instruction; `None` when instructions
    /// are already there.
    fn flow_arm_thumb(
        &self,
        instruction: &dyn Instruction,
        context: &VarnodeContext,
        target: &Address,
        flow_type: Option<RefType>,
        add_reference: bool,
    ) -> Option<Address> {
        let arm = self.arm.as_ref()?;
        let bx_offset = target.offset();
        let thumb_mode = bx_offset & 0x1;
        let from = instruction.get_min_address();
        let addr = from.space().address(bx_offset & 0xffff_fffe);

        if let Some(flow_type) = flow_type {
            let op_index = (0..instruction.get_num_operands()).find(|&i| {
                let op_type = instruction.get_operand_type(i) as u32;
                // markup the program counter for any flow
                op_type & OperandType::REGISTER != 0 || op_type & OperandType::DYNAMIC != 0
            });
            if add_reference {
                let references = self.program.get_reference_store();
                let mut references = references.write().unwrap_or_else(|p| p.into_inner());
                // reference already there, assume thumb bit propagated
                let found = references.references_from(&from).iter().any(|r| Reference::to_address(r) == addr);
                if !found {
                    let _ = references.add_memory_reference(
                        from.clone(),
                        addr.clone(),
                        flow_type,
                        SourceType::Analysis,
                        op_index.unwrap_or(RefType::MNEMONIC),
                    );
                }
            }
        }

        let tmode = arm.tmode.as_ref()?;
        let undefined = {
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            listing.is_undefined(&addr, &addr)
        };
        if !undefined {
            // instruction already there
            return None;
        }
        let mut in_thumb_mode = context.get_register_value(tmode).and_then(|v| v.unsigned_value()).is_some_and(|v| v == 1);
        // if the TB register is set, that trumps any mode we are tracking
        let tb_value = arm.tb.as_ref().and_then(|tb| context.get_register_value(tb)).and_then(|v| v.unsigned_value());
        match tb_value {
            Some(tb) => in_thumb_mode = tb == 1,
            None => {
                // blx instruction on a direct address in ARM mode always goes to thumb mode
                if instruction.get_mnemonic_string() == "blx" || thumb_mode != 0 {
                    in_thumb_mode = true;
                }
            }
        }
        let program_context = self.program.get_program_context_store();
        let _ = program_context.write().unwrap_or_else(|p| p.into_inner()).set_value(
            tmode,
            &addr,
            &addr,
            Some(i128::from(in_thumb_mode)),
        );
        Some(addr)
    }

    /// `doArmThumbDisassembly`: `flowArmThumb`, then disassembles at the target when it is in
    /// initialized, executable memory.
    fn do_arm_thumb_disassembly(
        &self,
        instruction: &dyn Instruction,
        context: &VarnodeContext,
        target: &Address,
        flow_type: Option<RefType>,
        add_reference: bool,
    ) {
        let Some(target) = self.flow_arm_thumb(instruction, context, target, flow_type, add_reference) else { return };
        // this is here so the reference gets created, but not - disassembled if it is in a bad
        // part of memory. something computed it into the memory
        let disassemble = {
            let memory = self.program.get_memory();
            let memory = memory.read().unwrap_or_else(|p| p.into_inner());
            memory.get_block_handle(&target).is_some_and(|block| {
                let block = block.read().unwrap_or_else(|p| p.into_inner());
                block.is_execute() && block.is_initialized()
            }) && !self.program.is_external_block_address(&target)
        };
        if disassemble {
            DisassembleCommand::new(target, None, true).apply(&self.program, self.monitor);
        }
    }

    /// Whether there are any data references to `address`.
    fn has_data_reference_to(&self, address: &Address) -> bool {
        let references = self.program.get_reference_store();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        references.references_to(address).iter().any(|r| Reference::reference_type(r).is_data())
    }

    /// The flow override of the instruction at `address`.
    pub(super) fn flow_override_at(&self, address: &Address) -> FlowOverride {
        let listing = self.program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        listing.instruction_at(address).map_or(FlowOverride::None, |id| listing.record(id).flow_override())
    }

    /// `instr.setFlowOverride(flow)`.
    pub(super) fn set_flow_override(&self, address: &Address, flow: FlowOverride) {
        let listing = self.program.get_listing_store();
        let mut listing = listing.write().unwrap_or_else(|p| p.into_inner());
        let memory = self.program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        if let Some(id) = listing.instruction_at(address) {
            listing.set_flow_override(id, flow, &*memory);
        }
    }
}

/// `isLinkRegister`: the value is the link register's own value (or what the link register held
/// on entry).
fn is_link_register(context: &VarnodeContext, pc_val: &Varnode, lr: &RegisterRef) -> bool {
    (pc_val.is_register() && pc_val.get_address() == lr.address())
        || (context.is_symbol(Some(pc_val)) && pc_val.get_address().space().name() == lr.name() && pc_val.get_offset() == 0)
}
