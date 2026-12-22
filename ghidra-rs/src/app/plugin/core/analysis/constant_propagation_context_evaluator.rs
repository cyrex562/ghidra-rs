//! Port of `ghidra.app.plugin.core.analysis.ConstantPropagationContextEvaluator`, and of the one
//! subclass of it that the x86 analyzer declares inline (`X86Analyzer.flowConstants`).
//!
//! The evaluator is what [`SymbolicPropogator`](crate::program::util::symbolic_propogator::SymbolicPropogator)
//! asks while it flows constants through a subroutine: which computed values deserve a reference,
//! which references to lay down, whether to disassemble where a flow lands, and which computed
//! jumps are left unresolved.
//!
//! # Rust shape
//!
//! Java's class is open for subclassing (`PowerPCAddressAnalyzer`, `X86Analyzer`, ...). The x86
//! subclass overrides `evaluateContext` and `evaluateReference` and calls `super`; here the one
//! ported subclass is a [`ProcessorChecks`] value the evaluator holds, and the overriding methods
//! run the subclass's check and then the base behavior. Another processor's subclass adds a
//! variant.
//!
//! # Differences from Java
//!
//! * `setMinStoreLoadOffset` stored into the *maximum speculative* offset in the development
//!   snapshot `orig_src` (a copy/paste slip); the 12.2 release, which stock analysis comes from,
//!   stores into the store/load minimum. [`set_min_store_load_offset`](ConstantPropagationContextEvaluator::set_min_store_load_offset)
//!   follows the release.
//! * The data type a reference carries cannot be taken apart here (the data type trait has no
//!   pointer target or typedef base accessor), and the propagator ports a function with no
//!   signature, so references arrive with no data type. What is ported of `createPointedToData`
//!   is therefore the path with no known pointed-to type: undefined data of the access size at
//!   the target. Not ported: `createFunctionApplySignature` (a pointer to a
//!   `FunctionDefinition`), the string/structure/float data created when
//!   `createDataFromPointers` is on, and `getRestrictedStringLen`/`getMaxStringLength`, which only
//!   serve that path. The `createDataFromPointers` option is kept and settable.
//! * Java's `evaluateReference` reaches the program through the instruction; this evaluator holds
//!   the program it was made for.
//!
//! The ARM subclass (`ArmAnalyzer.flowConstants`) is [`ProcessorChecks::Arm`]; its overrides live
//! in the `arm` module.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSpaceType};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::undefined::get_undefined_data_type;
use crate::program::model::lang::ProcessorContextView;
use crate::program::model::listing::Instruction;
use crate::program::model::mem::Memory;
use crate::program::model::pcode::{OpCode, Varnode};
use crate::program::model::symbol::{RefType, SourceType};
use crate::program::util::context_evaluator::ContextEvaluator;
use crate::program::util::varnode_context::VarnodeContext;
use crate::util::task::TaskMonitor;

/// The processor-specific checks a subclass of `ConstantPropagationContextEvaluator` adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessorChecks {
    /// The base evaluator, as `ConstantPropagationAnalyzer.flowConstants` builds it.
    #[default]
    Generic,
    /// The evaluator `X86Analyzer.flowConstants` builds: `LEA` operands that computed to a
    /// memory address get a data reference, and flows to addresses outside memory are refused
    /// unless external.
    X86,
    /// The evaluator `ArmAnalyzer.flowConstants` builds (see [`ConstantPropagationContextEvaluator::with_arm`]).
    Arm,
    /// The evaluator `MipsAddressAnalyzer.flowConstants` builds (see [`ConstantPropagationContextEvaluator::with_mips`]).
    Mips,
    /// The evaluator `LoongsonAnalyzer.flowConstants` builds (see [`ConstantPropagationContextEvaluator::with_loongarch`]).
    Loongarch,
    /// The evaluator `PowerPCAddressAnalyzer.flowConstants` builds (see [`ConstantPropagationContextEvaluator::with_ppc`]).
    PowerPc,
    /// The evaluator `SparcAnalyzer.flowConstants` builds (see [`ConstantPropagationContextEvaluator::with_sparc`]).
    Sparc,
}

/// The evaluator [`SymbolicPropogator`](crate::program::util::symbolic_propogator::SymbolicPropogator)
/// is given when finding constant references for a generic processor.
///
/// Rejects values that are problematic as references (the low and high ends of the address space
/// and the all-ones masks), trusts values read from writable memory only when told to, disassembles
/// where a flow lands in executable memory, and records the computed jumps whose destination is
/// unknown.
///
/// Port of `ConstantPropagationContextEvaluator`.
pub struct ConstantPropagationContextEvaluator<'m> {
    program: Arc<ProgramDB>,
    monitor: &'m dyn TaskMonitor,
    dest_set: AddressSet,
    trust_memory_write: bool,
    create_data_from_pointers: bool,
    min_store_load_offset: i64,
    /// From the beginning of memory.
    min_speculative_offset: i64,
    /// From the end of memory.
    max_speculative_offset: i64,
    checks: ProcessorChecks,
    /// The `ARM` analyzer's registers and propagator flag, for [`ProcessorChecks::Arm`].
    arm: Option<arm::ArmState>,
    /// The `MIPS` analyzer's registers and assumptions, for [`ProcessorChecks::Mips`].
    mips: Option<mips::MipsState>,
    /// The flow start `LoongsonAnalyzer.evaluateReturn` asks the analysis manager to re-analyze, for [`ProcessorChecks::Loongarch`].
    loongarch_flow_start: Option<Address>,
    /// The `PowerPC` analyzer's registers and options, for [`ProcessorChecks::PowerPc`].
    ppc: Option<ppc::PpcState>,
    /// The `Sparc` analyzer's `o7` register and option, for [`ProcessorChecks::Sparc`].
    sparc: Option<sparc::SparcState>,
}

impl<'m> ConstantPropagationContextEvaluator<'m> {
    /// `ConstantPropagationContextEvaluator(TaskMonitor)`: no trust in writable memory, the
    /// default offsets (store/load minimum 4, speculative minimum 1024 from the start and 256 from
    /// the end).
    pub fn new(program: Arc<ProgramDB>, monitor: &'m dyn TaskMonitor) -> Self {
        ConstantPropagationContextEvaluator {
            program,
            monitor,
            dest_set: AddressSet::new(),
            trust_memory_write: false,
            create_data_from_pointers: false,
            min_store_load_offset: 4,
            min_speculative_offset: 1024,
            max_speculative_offset: 256,
            checks: ProcessorChecks::Generic,
            arm: None,
            mips: None,
            loongarch_flow_start: None,
            ppc: None,
            sparc: None,
        }
    }

    /// `ConstantPropagationContextEvaluator(TaskMonitor, boolean)`.
    pub fn with_trust(program: Arc<ProgramDB>, monitor: &'m dyn TaskMonitor, trust_memory_write: bool) -> Self {
        let mut evaluator = Self::new(program, monitor);
        evaluator.trust_memory_write = trust_memory_write;
        evaluator
    }

    /// `ConstantPropagationContextEvaluator(TaskMonitor, boolean, long, long, long)`.
    pub fn with_offsets(
        program: Arc<ProgramDB>,
        monitor: &'m dyn TaskMonitor,
        trust_write_mem_option: bool,
        min_store_load_ref_address: i64,
        min_speculative_ref_address: i64,
        max_speculative_ref_address: i64,
    ) -> Self {
        let mut evaluator = Self::with_trust(program, monitor, trust_write_mem_option);
        evaluator.min_store_load_offset = min_store_load_ref_address;
        evaluator.min_speculative_offset = min_speculative_ref_address;
        evaluator.max_speculative_offset = max_speculative_ref_address;
        evaluator
    }

    /// The processor-specific checks to add (see [`ProcessorChecks`]).
    pub fn with_checks(mut self, checks: ProcessorChecks) -> Self {
        self.checks = checks;
        self
    }

    /// The evaluator `ArmAnalyzer.flowConstants` builds: the ARM overrides of `evaluateContext`,
    /// `evaluateReference`, `evaluateDestination` and `evaluateReturn`. `encountered_branch` is
    /// the running propagator's
    /// [`encountered_branch_handle`](crate::program::util::symbolic_propogator::SymbolicPropogator::encountered_branch_handle).
    pub fn with_arm(mut self, encountered_branch: Arc<AtomicBool>) -> Self {
        self.arm = Some(arm::ArmState::new(&self.program, encountered_branch));
        self.checks = ProcessorChecks::Arm;
        self
    }

    /// The evaluator `MipsAddressAnalyzer.flowConstants` builds: the MIPS overrides of
    /// `evaluateContextBefore`, `evaluateContext`, `evaluateReference` and `unknownValue`.
    /// `function_entry` is the entry of the function being flowed, `gp_assumption` the analyzer's
    /// shared `gp_assumption_value`.
    pub fn with_mips(
        mut self,
        function_entry: Option<Address>,
        gp_assumption: Arc<std::sync::Mutex<Option<Address>>>,
        assume_t9_entry: bool,
        discover_global_gp: bool,
    ) -> Self {
        self.mips = Some(mips::MipsState::new(
            &self.program,
            function_entry,
            gp_assumption,
            assume_t9_entry,
            discover_global_gp,
        ));
        self.checks = ProcessorChecks::Mips;
        self
    }

    /// The evaluator `LoongsonAnalyzer.flowConstants` builds: the base evaluator whose `evaluateReturn` turns a return
    /// to a constant address into a call-return flow override and has the analysis re-run from `flow_start`.
    pub fn with_loongarch(mut self, flow_start: Address) -> Self {
        self.loongarch_flow_start = Some(flow_start);
        self.checks = ProcessorChecks::Loongarch;
        self
    }

    /// The evaluator `PowerPCAddressAnalyzer.flowConstants` builds: the PowerPC overrides of `evaluateContext`,
    /// `evaluateReference`, `evaluateDestination` and `unknownValue`. `starting_r2` is the value of `r2` at the start of
    /// the flow (`startingR2Value`).
    pub fn with_ppc(
        mut self,
        encountered_branch: Arc<AtomicBool>,
        propagate_r2: bool,
        propagate_r30: bool,
        mark_dual: bool,
        starting_r2: Option<i128>,
    ) -> Self {
        self.ppc = Some(ppc::PpcState::new(&self.program, encountered_branch, propagate_r2, propagate_r30, mark_dual, starting_r2));
        self.checks = ProcessorChecks::PowerPc;
        self
    }

    /// The evaluator `SparcAnalyzer.flowConstants` builds: its `evaluateContext` makes a call whose delay slot
    /// sets the `o7` link register from a non-constant (a `restore`) share the callee's return.
    /// `o7_call_return_analysis` is the analyzer's `Call/Return o7 check` option.
    pub fn with_sparc(mut self, o7_call_return_analysis: bool) -> Self {
        self.sparc = Some(sparc::SparcState::new(&self.program, o7_call_return_analysis));
        self.checks = ProcessorChecks::Sparc;
        self
    }

    /// The bodies of the functions whose `t9` the MIPS evaluator assumed (`coveredSet`); empty for
    /// any other evaluator.
    pub fn mips_covered_set(&self) -> AddressSet {
        self.mips.as_ref().map(|m| m.covered().clone()).unwrap_or_default()
    }

    /// `setTrustWritableMemory`: trust reads from memory that is marked writable.
    pub fn set_trust_writable_memory(mut self, trust_writeable_mem_option: bool) -> Self {
        self.trust_memory_write = trust_writeable_mem_option;
        self
    }

    /// `setMinSpeculativeOffset`: the minimum speculative memory offset for references.
    pub fn set_min_speculative_offset(mut self, min_speculative_ref_address: i64) -> Self {
        self.min_speculative_offset = min_speculative_ref_address;
        self
    }

    /// `setMaxSpeculativeOffset`: the maximum speculative memory offset for references.
    pub fn set_max_speculative_offset(mut self, max_speculative_ref_address: i64) -> Self {
        self.max_speculative_offset = max_speculative_ref_address;
        self
    }

    /// `setMinStoreLoadOffset`: the minimum offset from the start or end of memory for computed
    /// store/load references (the release; see the module docs).
    pub fn set_min_store_load_offset(mut self, min_store_load_ref_address: i64) -> Self {
        self.min_store_load_offset = min_store_load_ref_address;
        self
    }

    /// `setCreateComplexDataFromPointers`.
    pub fn set_create_complex_data_from_pointers(mut self, do_create_data: bool) -> Self {
        self.create_data_from_pointers = do_create_data;
        self
    }

    /// `getDestinationSet`: the computed jumps whose flow is unknown, useful if follow-on switch
    /// analysis is to be done.
    pub fn get_destination_set(&self) -> &AddressSet {
        &self.dest_set
    }

    /// The minimum store/load offset in effect.
    pub fn min_store_load_offset(&self) -> i64 {
        self.min_store_load_offset
    }

    /// The minimum speculative offset in effect.
    pub fn min_speculative_offset(&self) -> i64 {
        self.min_speculative_offset
    }

    /// The maximum speculative offset in effect.
    pub fn max_speculative_offset(&self) -> i64 {
        self.max_speculative_offset
    }

    /// Whether `address` is in an executable memory block (`memory.getExecuteSet().contains`).
    fn is_executable(&self, address: &Address) -> bool {
        let memory = self.program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        memory.get_block_handle(address).is_some_and(|block| block.read().unwrap_or_else(|p| p.into_inner()).is_execute())
    }

    /// `createPointedToData`: data was found to be referenced, so record the access.
    ///
    /// Only the path with no known pointed-to type is ported (see the module docs).
    fn create_pointed_to_data(&self, address: &Address, size: i32) {
        // don't do in external memory
        if self.program.is_external_block_address(address) || address.is_external_address() {
            return;
        }
        // don't create if not in real memory
        let in_memory = {
            let memory = self.program.get_memory();
            let memory = memory.read().unwrap_or_else(|p| p.into_inner());
            memory.contains(address)
        };
        if !in_memory {
            return;
        }
        self.create_data(address, size);
    }

    /// `createData` with no known data type: undefined data of the access size at `address`,
    /// replacing undefined data that conflicts. Returns the length of the data created, or 0.
    fn create_data(&self, address: &Address, size: i32) -> i32 {
        let listing = self.program.get_listing_store();
        let mut listing = listing.write().unwrap_or_else(|p| p.into_inner());

        // defined data (that isn't an undefined) don't do anything
        if listing.instruction_containing(address).is_some() {
            return 0;
        }
        if let Some(data) = listing.defined_data_containing(address) {
            if data.address() != address || !is_undefined_type(&**data.data_type()) {
                return 0;
            }
        }

        // a default undefined data type of the right size for the access
        if !(1..=8).contains(&size) {
            return 0;
        }
        let data_type = get_undefined_data_type(size);
        let Ok(end) = address.add_no_wrap(i64::from(size) - 1) else { return 0 };

        // CLEAR_ALL_UNDEFINED_CONFLICT_DATA: undefined data in the way goes, anything else stops
        if listing.instructions_in(address, &end).next().is_some() {
            return 0;
        }
        let mut conflicts: Vec<(Address, Address)> = Vec::new();
        let first = listing.defined_data_containing(address).into_iter();
        for data in first.chain(listing.defined_data_in(address, &end)) {
            if !is_undefined_type(&**data.data_type()) {
                return 0;
            }
            conflicts.push((data.address().clone(), data.max_address()));
        }
        for (start, max) in conflicts {
            listing.clear_code_units(&start, &max);
        }

        // create data at the location so that we record the access size; the data is undefined,
        // and SHOULD be overwritten if something else knows better about the location.
        let memory = self.program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        match listing.create_data(&*memory, address.clone(), data_type, -1) {
            Ok(data) => data.length() as i32,
            Err(_) => 0,
        }
    }

    /// The base `evaluateConstant`: references below the speculative minimum or near the end of
    /// the address space are suspect, as are the all-ones values that are a sign-extended `-1`.
    fn base_evaluate_constant(&self, constant: &Address) -> Option<Address> {
        // Constant references below minSpeculative or near the end of the address space are
        // suspect, even if memory exists for those locations.
        let space = constant.space();
        let max_addr_offset = space.max_address().offset();
        let word_offset = constant.offset();

        let below_minimum = word_offset >= 0 && word_offset < self.min_speculative_offset;
        let near_end = max_addr_offset.wrapping_sub(word_offset).wrapping_abs() < self.max_speculative_offset;
        if (below_minimum || near_end) && space.space_type() != AddressSpaceType::External {
            return None;
        }

        // could just be integer -1 extended into address
        if word_offset == 0xffff_ffff || word_offset == 0xffff || word_offset == -1 {
            return None;
        }

        Some(constant.clone())
    }

    /// The base `evaluateReference`.
    #[allow(clippy::too_many_arguments)]
    fn base_evaluate_reference(
        &mut self,
        instr: &dyn Instruction,
        pcodeop: i32,
        address: &Address,
        size: i32,
        ref_type: RefType,
    ) -> bool {
        // special check for parameters, evaluating the call, an uncomputed call wouldn't get here
        // normally; really there should be another callback when adding parameters
        if ref_type.is_call() && !ref_type.is_computed() && pcodeop == OpCode::Unimplemented as i32 {
            return true;
        }

        // unless this is a direct address copy, don't trust computed accesses below
        // minStoreLoadOffset. External spaces can have low addresses... so don't check them
        let space = address.space();
        if space.space_type() == AddressSpaceType::External {
            return true;
        }

        let max_addr_offset = space.max_address().addressable_word_offset();
        let word_offset = address.addressable_word_offset();
        let is_known_reference = !address.is_constant_address();

        if pcodeop != OpCode::Copy as i32
            && ((word_offset >= 0 && word_offset < self.min_store_load_offset)
                || max_addr_offset.wrapping_sub(word_offset).wrapping_abs() < self.min_store_load_offset)
        {
            if !is_known_reference {
                return false;
            }
            // for simple pcode, assume it is a good location
            if instr.get_pcode().len() > 1 {
                return false;
            }
        }

        // if data reference, handle data
        if ref_type.is_data() {
            self.create_pointed_to_data(address, size);
        }

        // if flowing to an address, disassemble it; only disassemble in executable memory
        if ref_type.is_flow()
            && !ref_type.is_indirect()
            && !self.program.is_external_block_address(address)
            && self.is_executable(address)
        {
            let undefined = {
                let listing = self.program.get_listing_store();
                let listing = listing.read().unwrap_or_else(|p| p.into_inner());
                listing.is_undefined(address, address)
            };
            if undefined {
                DisassembleCommand::new(address.clone(), None, true).apply(&self.program, self.monitor);
            }
        }

        true
    }

    /// `X86Analyzer`'s `evaluateContext`: a `LEA` whose register result computed to a memory
    /// address gets a data reference on its second operand.
    fn x86_evaluate_context(&self, context: &VarnodeContext, instr: &dyn Instruction) {
        if instr.get_mnemonic_string() != "LEA" {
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
            if references.references_from_operand(&from, 1).is_empty() {
                let _ = references.add_memory_reference(from, ref_addr, RefType::Data, SourceType::Analysis, 1);
            }
        }
    }
}

/// `Undefined.isUndefined(dt)`: the default type, an undefined type, or an array of undefined
/// elements (`isUndefinedArray`, the shape the ELF loader gives a sized `.bss` object symbol).
fn is_undefined_type(data_type: &dyn DataType) -> bool {
    if data_type.is_default_data_type() || data_type.is_undefined_type() {
        return true;
    }
    data_type.as_array().is_some_and(|array| {
        let element = array.get_data_type();
        element.is_undefined_type() || element.is_default_data_type()
    })
}

impl ContextEvaluator for ConstantPropagationContextEvaluator<'_> {
    fn evaluate_context_before(&mut self, _context: &mut VarnodeContext, _instr: &dyn Instruction) -> bool {
        self.mips.as_ref().is_some_and(mips::MipsState::must_stop_now)
    }

    fn evaluate_context(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        match self.checks {
            ProcessorChecks::X86 => self.x86_evaluate_context(context, instr),
            ProcessorChecks::Arm => return self.arm_evaluate_context(context, instr),
            ProcessorChecks::Mips => return self.mips_evaluate_context(context, instr),
            ProcessorChecks::PowerPc => return self.ppc_evaluate_context(context, instr),
            ProcessorChecks::Sparc => return self.sparc_evaluate_context(context, instr),
            ProcessorChecks::Generic | ProcessorChecks::Loongarch => {}
        }
        false
    }

    fn evaluate_reference(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn Instruction,
        pcodeop: i32,
        address: &Address,
        size: i32,
        _data_type: Option<&dyn DataType>,
        ref_type: RefType,
    ) -> bool {
        if self.checks == ProcessorChecks::Arm {
            if let Some(decided) = self.arm_evaluate_reference(context, instr, pcodeop, address, size, ref_type) {
                return decided;
            }
        }
        if self.checks == ProcessorChecks::Mips {
            if let Some(decided) = self.mips_evaluate_reference(context, instr, address, ref_type) {
                return decided;
            }
        }
        if self.checks == ProcessorChecks::PowerPc {
            if let Some(decided) = self.ppc_evaluate_reference(instr, pcodeop, address, size, ref_type) {
                return decided;
            }
        }
        if self.checks == ProcessorChecks::X86 {
            // don't allow flow references to locations not in memory if the location is not external.
            let in_memory = {
                let memory = self.program.get_memory();
                let memory = memory.read().unwrap_or_else(|p| p.into_inner());
                memory.contains(address)
            };
            if ref_type.is_flow() && !in_memory && !address.is_external_address() {
                return false;
            }
        }
        self.base_evaluate_reference(instr, pcodeop, address, size, ref_type)
    }

    fn evaluate_constant(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _pcodeop: i32,
        constant: &Address,
        _size: i32,
        _data_type: Option<&dyn DataType>,
        _ref_type: RefType,
    ) -> Option<Address> {
        self.base_evaluate_constant(constant)
    }

    /// Adds instructions to the destination set for unknown computed branches: a jump with no
    /// reference (or only a data reference) is a potential switch.
    fn evaluate_destination(&mut self, _context: &mut VarnodeContext, instruction: &dyn Instruction) -> bool {
        if self.checks == ProcessorChecks::Arm {
            self.arm_evaluate_destination(instruction);
            return false;
        }
        if self.checks == ProcessorChecks::PowerPc {
            self.ppc_evaluate_destination(instruction);
            return false;
        }
        if !instruction.get_flow_type().is_jump() {
            return false;
        }
        let from = instruction.get_min_address();
        let refs = self.program.references_from(&from);
        if refs.is_empty() || (refs.len() == 1 && crate::program::model::symbol::Reference::reference_type(&refs[0]).is_data()) {
            self.dest_set.add_range(&from, &from);
        }
        false
    }

    fn evaluate_return(&mut self, ret_vn: &Varnode, context: &mut VarnodeContext, instruction: &dyn Instruction) -> bool {
        if self.checks == ProcessorChecks::Arm {
            self.arm_evaluate_return(ret_vn, context, instruction);
        }
        if self.checks == ProcessorChecks::Loongarch {
            self.loongarch_evaluate_return(ret_vn, context, instruction);
        }
        false
    }

    fn unknown_value(&mut self, context: &mut VarnodeContext, _instruction: &dyn Instruction, node: &Varnode) -> Option<i64> {
        if self.checks == ProcessorChecks::Mips {
            return self.mips_unknown_value(context, node);
        }
        if self.checks == ProcessorChecks::PowerPc {
            return self.ppc_unknown_value(context, node);
        }
        None
    }

    /// Inherited from `ContextEvaluatorAdapter`: follow every branch.
    fn follow_false_conditional_branches(&self) -> bool {
        true
    }

    fn evaluate_symbolic_reference(&mut self, _context: &mut VarnodeContext, _instr: &dyn Instruction, _address: &Address) -> bool {
        false
    }

    /// Trust access to writable memory based on the initialized option.
    fn allow_access(&mut self, _context: &mut VarnodeContext, _addr: &Address) -> bool {
        self.trust_memory_write
    }
}

mod arm;
mod loongarch;
mod mips;
mod ppc;
mod sparc;

#[cfg(test)]
mod tests;
