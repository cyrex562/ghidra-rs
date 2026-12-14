//! The evaluator `MipsAddressAnalyzer.flowConstants` builds: its `ConstantPropagationContextEvaluator`
//! subclass overrides `evaluateContextBefore`, `evaluateContext`, `evaluateReference` and
//! `unknownValue`.
//!
//! * `unknownValue` assumes that `t9` holds the function's own entry address when a PIC function's
//!   prologue (`addu gp,gp,t9`) reads it unset: the entry gets that `t9` as context, the function is
//!   reported as code defined (so the analysis re-runs over it with `t9` known) and the current flow
//!   stops (`mustStopNow`).
//! * `evaluateContext` turns a `ra` constant that is the address after the instruction into a call,
//!   and records the `gp` value at each call or terminal instruction: a `_gp_N` label, a data
//!   reference from the instruction that set `gp`, and the value assumed to be `gp` on entry to the
//!   functions that follow.
//! * `evaluateReference` disassembles the target of a computed jump or call (`mipsExtDisassembly`,
//!   with `ISA_MODE` flowing as `flowISA` decides), and gives a computed call through `t9` the `t9`
//!   context of its target.
//!
//! # Not ported
//!
//! The `Mark dual instruction references` option (off by default) and `Attempt to recover switch
//! tables` (off by default; the decompiler's switch recovery covers jump tables) are not offered, so
//! the option set is the two the analyzer's behavior depends on.

use std::sync::{Arc, Mutex};

use super::ConstantPropagationContextEvaluator;
use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::cmd::function::create_function_cmd::{fixup_function_body_containing, FunctionCmdError};
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::lang::{ProcessorContextView, RegisterRef};
use crate::program::model::listing::{FlowOverride, Instruction, ProgramContext};
use crate::program::model::mem::Memory;
use crate::program::model::pcode::Varnode;
use crate::program::model::symbol::{RefType, SourceType};
use crate::program::util::varnode_context::VarnodeContext;

/// `MAX_UNIQUE_GP_SYMBOLS`.
const MAX_UNIQUE_GP_SYMBOLS: i32 = 50;

/// The analyzer's per-run state the evaluator works on.
#[derive(Debug, Clone)]
pub(super) struct MipsState {
    t9: Option<RegisterRef>,
    gp: Option<RegisterRef>,
    ra: Option<RegisterRef>,
    isamode: Option<RegisterRef>,
    ismbit: Option<RegisterRef>,
    /// `assumeT9EntryAddress`.
    assume_t9_entry: bool,
    /// `discoverGlobalGPSetting`.
    discover_global_gp: bool,
    /// The entry point of the function being flowed, `func`.
    function_entry: Option<Address>,
    /// `gp_assumption_value`, shared by every flow of the analyzer.
    gp_assumption: Arc<Mutex<Option<Address>>>,
    /// `localGPAssumptionValue`.
    local_gp_assumption: Option<Address>,
    /// `mustStopNow`.
    must_stop_now: bool,
    /// `coveredSet`: the bodies of the functions whose `t9` was assumed.
    covered: AddressSet,
}

impl MipsState {
    /// The registers of `program`, with the flow's function entry and the analyzer's `gp` assumption.
    pub(super) fn new(
        program: &crate::program::database::program_db::ProgramDB,
        function_entry: Option<Address>,
        gp_assumption: Arc<Mutex<Option<Address>>>,
        assume_t9_entry: bool,
        discover_global_gp: bool,
    ) -> Self {
        let context = program.get_program_context_store();
        let context = context.read().unwrap_or_else(|p| p.into_inner());
        let local_gp_assumption = gp_assumption.lock().unwrap_or_else(|p| p.into_inner()).clone();
        MipsState {
            t9: context.get_register("t9"),
            gp: context.get_register("gp"),
            ra: context.get_register("ra"),
            isamode: context.get_register("ISA_MODE"),
            ismbit: context.get_register("ISAModeSwitch"),
            assume_t9_entry,
            discover_global_gp,
            function_entry,
            gp_assumption,
            local_gp_assumption,
            must_stop_now: false,
            covered: AddressSet::new(),
        }
    }

    pub(super) fn must_stop_now(&self) -> bool {
        self.must_stop_now
    }

    /// `coveredSet`, to add to the flow's result.
    pub(super) fn covered(&self) -> &AddressSet {
        &self.covered
    }
}

impl ConstantPropagationContextEvaluator<'_> {
    /// `evaluateContext`.
    ///
    /// Returns true when evaluation should stop.
    pub(super) fn mips_evaluate_context(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        let Some(mips) = self.mips.clone() else { return false };

        // a constant `ra` that is the address after this instruction makes it a call
        if let Some(ra) = mips.ra.as_ref() {
            if let Some(ra_val) = context.get_register_varnode_value(ra) {
                if context.is_constant(Some(&ra_val)) {
                    let target = ra_val.get_address().offset();
                    let addr = instr.get_max_address();
                    if target == addr.offset().wrapping_add(1) && !instr.get_flow_type().is_call() {
                        let from = instr.get_min_address();
                        self.set_flow_override(&from, FlowOverride::Call);
                        if let Ok(after) = addr.add_no_wrap(1) {
                            self.mips_ext_disassembly(instr, context, &after);
                        }
                        if matches!(
                            fixup_function_body_containing(&self.program, Some(&from), self.monitor),
                            Err(FunctionCmdError::Cancelled(_))
                        ) {
                            return true;
                        }
                    }
                }
            }
        }

        let flow_type = instr.get_flow_type();
        if mips.discover_global_gp && (flow_type.is_call() || flow_type.is_terminal()) {
            self.mips_record_gp(context, instr);
        }
        self.mips.as_ref().is_some_and(MipsState::must_stop_now)
    }

    /// The `gp` part of `evaluateContext`: a `gp` known at a call or return is the program's global
    /// pointer when only one value is ever seen.
    fn mips_record_gp(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) {
        let Some(mips) = self.mips.as_ref() else { return };
        let Some(gp) = mips.gp.clone() else { return };
        let Some(value) = context.get_register_value(&gp).and_then(|v| v.unsigned_value()) else { return };
        let unsigned_value = value as u64 as i64;
        let from = instr.get_min_address();
        if mips.local_gp_assumption.as_ref().is_some_and(|a| a.offset() as i64 == unsigned_value) {
            return;
        }
        let gp_ref_addr = from.space().address(unsigned_value & 0xffff_ffff);
        self.set_gp_symbol(&gp_ref_addr);

        // the instruction that set gp, else this one
        let Some(last_set) = context.get_last_set_location(&gp, Some(value)) else { return };
        let last_set_instr = {
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            listing.instruction_containing(&last_set).map(|id| listing.record(id).address().clone())
        }
        .unwrap_or_else(|| from.clone());

        // the data reference from the instruction that set gp to the value it set
        let in_memory = {
            let memory = self.program.get_memory();
            let memory = memory.read().unwrap_or_else(|p| p.into_inner());
            memory.contains(&gp_ref_addr)
        };
        if in_memory {
            let references = self.program.get_reference_store();
            let mut references = references.write().unwrap_or_else(|p| p.into_inner());
            let _ = references.add_memory_reference(
                last_set_instr,
                gp_ref_addr.clone(),
                RefType::Data,
                SourceType::Analysis,
                RefType::MNEMONIC,
            );
        }

        let Some(mips) = self.mips.as_mut() else { return };
        let mut global = mips.gp_assumption.lock().unwrap_or_else(|p| p.into_inner());
        if mips.local_gp_assumption.as_ref().is_some_and(|local| *local != gp_ref_addr) {
            mips.local_gp_assumption = None;
            *global = None;
        } else {
            mips.local_gp_assumption = Some(gp_ref_addr.clone());
            *global = Some(gp_ref_addr);
        }
    }

    /// `setGPSymbol`: the label `_gp_N` at `to_addr`, using the first free `N`.
    fn set_gp_symbol(&self, to_addr: &Address) {
        use crate::program::model::listing::Program;
        let Some(mut table) = Program::get_symbol_table(&*self.program) else { return };
        for index in 1..MAX_UNIQUE_GP_SYMBOLS {
            let name = format!("_gp_{index}");
            let existing = table.get_symbols_by_name(&name).ok().and_then(|symbols| symbols.into_iter().next());
            if let Some(existing) = existing {
                if existing.get_address() == *to_addr {
                    return;
                }
                continue; // can't use this one, look for the next free gp_<x> symbol
            }
            let _ = table.create_label(to_addr, &name, SourceType::Analysis);
            return;
        }
    }

    /// `evaluateReference`; `Some(false)` when the reference is refused, `None` when the base
    /// evaluator is to decide.
    pub(super) fn mips_evaluate_reference(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn Instruction,
        address: &Address,
        ref_type: RefType,
    ) -> Option<bool> {
        if *address == crate::program::model::address::SpecialAddress::no_address() {
            return Some(false);
        }
        if instr.get_mnemonic_string().ends_with("lui") {
            return Some(false);
        }

        let mut addr = address.clone();
        if (ref_type.is_jump() || ref_type.is_call()) && ref_type.is_computed() {
            if let Some(target) = self.mips_ext_disassembly(instr, context, address) {
                addr = target;
            }
        }

        if ref_type.is_call() && !addr.is_external_address() && instr.get_flow_type().is_computed() {
            let (t9, assume) = {
                let mips = self.mips.as_ref()?;
                (mips.t9.clone(), mips.assume_t9_entry)
            };
            let reg = Instruction::get_register(instr, 0);
            if let (Some(reg), Some(t9)) = (reg, t9) {
                if reg.name() == t9.name() && assume {
                    if let Some(val) = context.get_value(&t9, false) {
                        let _ = crate::program::model::lang::ProcessorContext::clear_register(context, &t9);
                        let from = instr.get_min_address();
                        {
                            let references = self.program.get_reference_store();
                            let mut references = references.write().unwrap_or_else(|p| p.into_inner());
                            let _ = references.add_memory_reference(
                                from,
                                addr.clone(),
                                instr.get_flow_type(),
                                SourceType::Analysis,
                                0,
                            );
                        }
                        let program_context = self.program.get_program_context_store();
                        let unset = program_context
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .get_value(&t9, &addr, false)
                            .is_none();
                        if unset {
                            let _ = program_context.write().unwrap_or_else(|p| p.into_inner()).set_value(
                                &t9,
                                &addr,
                                &addr,
                                Some(val),
                            );
                            let mut target_set = AddressSet::new();
                            target_set.add_range(&addr, &addr);
                            self.program.code_defined(&target_set);
                        }
                    }
                }
            }
        }
        None
    }

    /// `unknownValue`: `t9` read unset in a function is assumed to be the function's entry.
    pub(super) fn mips_unknown_value(&mut self, context: &mut VarnodeContext, node: &Varnode) -> Option<i64> {
        let mips = self.mips.as_ref()?;
        let t9 = mips.t9.clone()?;
        if !(mips.assume_t9_entry && node.is_register() && context.get_register_varnode(&t9).contains(node.get_address())) {
            return None;
        }
        if let Some(entry) = mips.function_entry.clone() {
            let program_context = self.program.get_program_context_store();
            let unset = program_context
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get_value(&t9, &entry, false)
                .is_none();
            if !unset {
                return None;
            }
            let _ = program_context.write().unwrap_or_else(|p| p.into_inner()).set_value(
                &t9,
                &entry,
                &entry,
                Some(i128::from(entry.offset())),
            );
            let body = {
                let functions = self.program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                functions.function_containing(&entry).map(|f| f.body().clone())
            };
            let mips = self.mips.as_mut()?;
            if let Some(body) = body {
                mips.covered.add_set(&body);
            }
            self.program.code_defined(&mips.covered);
        }
        self.mips.as_mut()?.must_stop_now = true;
        None
    }

    /// `mipsExtDisassembly`: the target address, disassembled when it is in initialized executable
    /// memory; `None` for an external target or one that already has code.
    fn mips_ext_disassembly(&self, instr: &dyn Instruction, context: &VarnodeContext, target: &Address) -> Option<Address> {
        if target.is_external_address() {
            return None;
        }
        let addr = self.mips_flow_isa(instr, context, target)?;
        let executable = {
            let memory = self.program.get_memory();
            let memory = memory.read().unwrap_or_else(|p| p.into_inner());
            memory.get_block_handle(&addr).is_some_and(|block| {
                let block = block.read().unwrap_or_else(|p| p.into_inner());
                block.is_execute() && block.is_initialized()
            }) && !self.program.is_external_block_address(&addr)
        };
        if executable {
            DisassembleCommand::new(addr.clone(), None, true).apply(&self.program, self.monitor);
        }
        Some(addr)
    }

    /// `flowISA`: the target with its low bit cleared, whose `ISA_MODE` is set from the flow when
    /// nothing has been disassembled there; `None` when there is code (or undefined data is not
    /// there) or the language has no `ISA_MODE`.
    fn mips_flow_isa(&self, instr: &dyn Instruction, context: &VarnodeContext, target: &Address) -> Option<Address> {
        let mips = self.mips.as_ref()?;
        let addr = instr.get_min_address().space().address(target.offset() & 0xffff_fffe);
        let isamode = mips.isamode.as_ref()?;
        let undefined = {
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            listing.is_undefined(&addr, &addr)
        };
        if !undefined {
            return None;
        }
        let mut in_m16_mode = context.get_register_value(isamode).and_then(|v| v.unsigned_value()).is_some_and(|v| v == 1);
        if let Some(tb) = mips.ismbit.as_ref().and_then(|tb| context.get_register_value(tb)).and_then(|v| v.unsigned_value()) {
            in_m16_mode = tb == 1;
        }
        let program_context = self.program.get_program_context_store();
        let _ = program_context.write().unwrap_or_else(|p| p.into_inner()).set_value(
            isamode,
            &addr,
            &addr,
            Some(i128::from(in_m16_mode)),
        );
        Some(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_most_fifty_gp_symbols_are_numbered() {
        assert_eq!(MAX_UNIQUE_GP_SYMBOLS, 50);
    }
}
