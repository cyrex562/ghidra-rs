//! Port of `ghidra.app.plugin.core.analysis.OperandReferenceAnalyzer` ("Reference"): looks at
//! what references from new instructions point at, for code, strings and pointers.
//!
//! For each reference from the new code (and from data) that targets memory, it
//!
//! * leaves flow references alone, except to turn a jump into an external block into a call-return,
//!   to have `FunctionAnalyzer` see computed calls to places with no function, and to convert a
//!   function that is only a computed jump into a thunk;
//! * lets an [`AddressTable`] there take the reference (and, for `Create Address Tables`, makes the
//!   table of pointers);
//! * otherwise, for a reference that is not a read or write and whose target is a valid subroutine
//!   by [`PseudoDisassembler`], disassembles there and bookmarks "Found Code" (this is how code
//!   whose address is only taken, like `main` handed to `__libc_start_main`, is found);
//! * otherwise makes an ASCII or Unicode string, or a pointer, of what is there.
//!
//! # Divergences
//!
//! * An analyzer here is not handed the manager, so the disassembly of the found code
//!   (`mgr.schedule(cmd, REFERENCE_ANALYSIS.after().after())`) travels on the program as a
//!   [`DeferredAnalysis`] with that priority, and the manager queues it when the analyzer returns.
//!   The one-time `FunctionAnalyzer` run on computed calls still runs at the end of `added`, once
//!   the references have all been looked at (the code it creates is reported to the manager
//!   through the program's change journal as any code is).
//! * `getDefaultEnablement` and `canAnalyze` store option defaults in the analyzer from `&self`;
//!   those fields are atomic.
//!
//! # Not ported
//!
//! * Switch tables (`Switch Table References`, off by default): [`AddressTable::createSwitchTable`]
//!   builds mnemonic references and labels, and the negative-table search adds an offset reference
//!   (`addOffsetMemReference`), which the program's reference store cannot hold. With the option on,
//!   address tables are still found and made but no switch is built, so there is no "new code found,
//!   analyze again" case.
//! * A relocation table: a [`ProgramDB`] has none, so `Relocation Table Guide` never rejects.
//! * `createFunctions`, which Java left empty ("don't ever create functions from pointed to code").
//!
//! [`AddressTable`]: crate::app::plugin::core::disassembler::address_table::AddressTable
//! [`AddressTable::createSwitchTable`]: crate::app::plugin::core::disassembler::address_table::AddressTable

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;

use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::cmd::function::create_function_cmd::{function_at, function_containing, CreateFunctionCmd};
use crate::app::cmd::function::create_thunk_function_cmd::is_thunk;
use crate::app::plugin::core::analysis::scalar_operand_analyzer::{memory_of, with_instruction};
use crate::app::plugin::core::disassembler::address_table::{
    is_undefined_data_type, is_valid_relocation_address, AddressTable, BILLION_CASES, MINIMUM_SAFE_ADDRESS,
};
use crate::app::plugin::core::disassembler::entry_point_analyzer::execute_set;
use crate::app::plugin::core::function::function_analyzer::FunctionAnalyzer;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer::Analyzer;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::pseudo_disassembler::{
    get_normalized_disassembly_address, get_target_context_register_value_for_disassembly, PseudoDisassembler,
};
use crate::framework::options::Options;
use crate::program::database::code::listing_store::DefinedData;
use crate::program::database::program_db::{DeferredAnalysis, ProgramDB};
use crate::program::database::references::reference_store::ReferenceRecord;
use crate::program::disassemble::disassembler::Disassembler;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::{Instr, ProgramHandles};
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::string_data_type::StringDataType;
use crate::program::model::data::unicode_data_type::UnicodeDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::lang::language::Language as _;
use crate::program::model::listing::bookmark_type;
use crate::program::model::listing::flow_override::FlowOverride;
use crate::program::model::listing::Program;
use crate::program::model::mem::{Memory, MemoryBlock};
use crate::program::model::pcode::{OpCode, Varnode};
use crate::program::model::symbol::{RefType, Reference, SourceType, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `PeLoader.PE_NAME` (`PeLoader` is not ported).
const PE_NAME: &str = "Portable Executable (PE)";

/// The analyzer. Port of `OperandReferenceAnalyzer`.
pub struct OperandReferenceAnalyzer {
    base: AbstractAnalyzerBase,
    ascii_enabled: bool,
    unicode_enabled: bool,
    align_strings_enabled: bool,
    min_string_length: i32,
    pointer_enabled: AtomicBool,
    relocation_guide_enabled: bool,
    subroutines_enabled: bool,
    address_tables_enabled: AtomicBool,
    minimum_address_table_size: AtomicI32,
    switch_table_enabled: bool,
    switch_table_alignment: i32,
    respect_execute_flags: bool,
}

impl OperandReferenceAnalyzer {
    /// `OperandReferenceAnalyzer.NAME`.
    pub const NAME: &'static str = "Reference";
    /// `OperandReferenceAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Analyzes data referenced by instructions.";

    /// `OPTION_NAME_ASCII`.
    pub const OPTION_NAME_ASCII: &'static str = "Ascii String References";
    /// `OPTION_NAME_UNICODE`.
    pub const OPTION_NAME_UNICODE: &'static str = "Unicode String References";
    /// `OPTION_NAME_ALIGN_STRINGS`.
    pub const OPTION_NAME_ALIGN_STRINGS: &'static str = "Align End of Strings";
    /// `OPTION_NAME_MIN_STRING_LENGTH`.
    pub const OPTION_NAME_MIN_STRING_LENGTH: &'static str = "Minimum String Length";
    /// `OPTION_NAME_POINTER`.
    pub const OPTION_NAME_POINTER: &'static str = "References to Pointers";
    /// `OPTION_NAME_RELOCATION_GUIDE`.
    pub const OPTION_NAME_RELOCATION_GUIDE: &'static str = "Relocation Table Guide";
    /// `OPTION_NAME_SUBROUTINE`.
    pub const OPTION_NAME_SUBROUTINE: &'static str = "Subroutine References";
    /// `OPTION_NAME_ADDRESS_TABLE`.
    pub const OPTION_NAME_ADDRESS_TABLE: &'static str = "Create Address Tables";
    /// `OPTION_NAME_SWITCH`.
    pub const OPTION_NAME_SWITCH: &'static str = "Switch Table References";
    /// `OPTION_NAME_SWITCH_ALIGNMENT`.
    pub const OPTION_NAME_SWITCH_ALIGNMENT: &'static str = "Address Table Alignment";
    /// `OPTION_NAME_MINIMUM_TABLE_SIZE`.
    pub const OPTION_NAME_MINIMUM_TABLE_SIZE: &'static str = "Address Table Minimum Size";
    /// `OPTION_NAME_RESPECT_EXECUTE_FLAG`.
    pub const OPTION_NAME_RESPECT_EXECUTE_FLAG: &'static str = "Respect Execute Flag";

    const MINIMUM_POTENTIAL_TABLE_SIZE: usize = 3;
    const NOTIFICATION_INTERVAL: i64 = 256;

    /// `OperandReferenceAnalyzer()`: an instruction analyzer at `REFERENCE_ANALYSIS`.
    pub fn new() -> Self {
        Self::with_type(Self::NAME, Self::DESCRIPTION, AnalyzerType::InstructionAnalyzer)
    }

    /// `OperandReferenceAnalyzer(String, String, AnalyzerType)`.
    pub fn with_type(name: &str, description: &str, analyzer_type: AnalyzerType) -> Self {
        let mut base = AbstractAnalyzerBase::new(name, description, analyzer_type);
        base.set_priority(AnalysisPriority::reference_analysis());
        OperandReferenceAnalyzer {
            base,
            ascii_enabled: true,
            unicode_enabled: true,
            align_strings_enabled: false,
            min_string_length: 5,
            pointer_enabled: AtomicBool::new(true),
            relocation_guide_enabled: true,
            subroutines_enabled: true,
            address_tables_enabled: AtomicBool::new(true),
            minimum_address_table_size: AtomicI32::new(-1),
            switch_table_enabled: false,
            switch_table_alignment: 1,
            respect_execute_flags: true,
        }
    }

    /// The `References to Pointers` setting (off for segmented and ARM programs).
    pub fn pointer_enabled(&self) -> bool {
        self.pointer_enabled.load(Ordering::Relaxed)
    }

    /// The `Create Address Tables` setting (only PE programs by default).
    pub fn address_tables_enabled(&self) -> bool {
        self.address_tables_enabled.load(Ordering::Relaxed)
    }

    /// The `Address Table Minimum Size` setting (-1 until calculated).
    pub fn minimum_address_table_size(&self) -> i32 {
        self.minimum_address_table_size.load(Ordering::Relaxed)
    }

    fn calculate_minimum_address_table_size(&self, program: &dyn Program) {
        let Some(db) = program.as_program_db() else { return };
        let size = AddressTable::get_threshold_run_of_valid_pointers(db, BILLION_CASES).max(2);
        self.minimum_address_table_size.store(size, Ordering::Relaxed);
    }
}

impl Default for OperandReferenceAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// A code unit a reference leaves from.
struct Unit {
    min: Address,
    max: Address,
    /// The instruction, or `None` for data (defined or undefined).
    instruction: Option<Instr>,
}

/// One analysis pass over a set; the state `added` keeps in locals in Java.
struct Run<'a> {
    analyzer: &'a OperandReferenceAnalyzer,
    program: &'a ProgramDB,
    handles: ProgramHandles,
    monitor: &'a dyn TaskMonitor,
    processor_alignment: i32,
    pointer_enabled: bool,
    address_tables_enabled: bool,
    minimum_address_table_size: usize,
    /// Computed calls that no function answers: `FunctionAnalyzer` is to see them.
    function_analysis_set: AddressSet,
}

impl Run<'_> {
    fn memory(&self) -> Arc<dyn Memory> {
        memory_of(self.program)
    }

    /// `listing.getCodeUnitContaining(addr)`.
    fn code_unit_containing(&self, addr: &Address) -> Option<Unit> {
        let view = self.handles.lock();
        if let Some(instr) = view.instruction_containing(addr) {
            return Some(Unit { min: instr.min.clone(), max: instr.max.clone(), instruction: Some(instr) });
        }
        if let Some(data) = view.data_containing(addr) {
            return Some(Unit { min: data.address().clone(), max: data.max_address(), instruction: None });
        }
        view.memory_contains(addr).then(|| Unit { min: addr.clone(), max: addr.clone(), instruction: None })
    }

    fn defined_data_containing(&self, addr: &Address) -> Option<DefinedData> {
        self.handles.lock().data_containing(addr).cloned()
    }

    fn instruction_containing(&self, addr: &Address) -> Option<Instr> {
        self.handles.lock().instruction_containing(addr)
    }

    fn references_from(&self, from: &Address) -> Vec<ReferenceRecord> {
        self.handles.lock().references_from(from)
    }

    fn analyze(&mut self, set: &dyn AddressSetView, log_pdis_respect: bool) -> Result<(), CancelledException> {
        let analyzer = self.analyzer;
        let memory = self.memory();
        let program = self.program;
        self.monitor.initialize(set.num_addresses() as i64);

        let mut execute = execute_set(program);
        let execute_set = if analyzer.respect_execute_flags && !execute.is_empty() { Some(std::mem::take(&mut execute)) } else { None };
        let mut ignore_new_pointers = AddressSet::new();

        // the addresses with references from them in the set, in order
        let sources: Vec<Address> = {
            let view = self.handles.lock();
            let mut sources = Vec::new();
            for range in set.address_ranges() {
                sources.extend(view.references.source_addresses(range.min_address(), range.max_address()).cloned());
            }
            sources
        };
        let mut pdis = PseudoDisassembler::new(program);
        pdis.set_respect_execute_flag(log_pdis_respect);

        let mut dis_targets = AddressSet::new();
        let mut found_code_bookmark_locations = AddressSet::new();
        let mut done_sub_test = AddressSet::new();
        // set of targets already checked.  Don't do them again.
        let mut checked_targets = AddressSet::new();
        let mut count = Self::NOTIFICATION_INTERVAL_START;

        for addr in sources {
            self.monitor.check_cancelled()?;
            count += 1;
            if count > OperandReferenceAnalyzer::NOTIFICATION_INTERVAL {
                self.monitor.set_message(&format!("Analyze OpRefs : {addr}"));
                count = 0;
            }
            if ignore_new_pointers.contains(&addr) {
                continue;
            }
            let Some(cu) = self.code_unit_containing(&addr) else { continue };

            // check out any memory references for code references or valid strings
            let mem_refs = if cu.instruction.is_some() {
                self.references_from(&cu.min)
            } else {
                // `DataDB.getReferencesFrom()`: the references from every address of the data, so
                // from each pointer component of a structure or array, not from its first byte alone
                let view = self.handles.lock();
                let froms: Vec<Address> = view.references.source_addresses(&cu.min, &cu.max).cloned().collect();
                froms.iter().flat_map(|from| view.references_from(from)).collect()
            };
            // ignore any references coming out of here, they are all about to be processed
            ignore_new_pointers.add_range(&cu.min, &cu.max);
            for reference in &mem_refs {
                if self.monitor.is_cancelled() {
                    break;
                }
                let target = reference.to_address();
                let mem_ref_type = reference.reference_type();
                let instr = cu.instruction.as_ref();

                if mem_ref_type.is_flow() && !mem_ref_type.is_indirect() && instr.is_some() {
                    let instr = instr.expect("checked");
                    if mem_ref_type.is_call() && mem_ref_type.is_computed() && function_at(program, &target).is_none() {
                        // better make sure function analyzer sees this...
                        self.function_analysis_set.add_range(&reference.from_address(), &reference.from_address());
                    }
                    if mem_ref_type.is_jump() {
                        self.check_for_external_jump(reference)?;
                    }
                    // if is a computed jump reference, this could be a thunk
                    if mem_ref_type.is_computed() && mem_refs.len() <= 2 {
                        if mem_ref_type.is_call() && instr.flow_type != RefType::ComputedCallTerminator {
                            continue;
                        }
                        if let Some(func) = function_containing(program, &reference.from_address()) {
                            // this could be a thunk, force a re-analysis: a single instruction with
                            // a computed jump on it. New information from the thunked function
                            // (noreturn, callfixup, etc...) may affect callers to the function.
                            if !func.is_thunk() && is_thunk(program, func.entry()) {
                                let mut create = CreateFunctionCmd::with_entry(
                                    None,
                                    func.entry().clone(),
                                    None,
                                    SourceType::Analysis,
                                    false,
                                    true,
                                );
                                if create.apply(program, self.monitor) {
                                    // take off set, so can check again
                                    checked_targets.delete_range(&target, &target);
                                }
                            }
                        }
                    }
                    continue;
                }

                // check for already looked at targets here, so if more pointers to a location
                // are found (say jumps/calls to a location other than a data read/write) the
                // location will be checked
                if checked_targets.contains(&target) {
                    continue;
                }
                checked_targets.add_range(&target, &target);

                // if memory doesn't contain the target address
                if !reference.is_memory_reference() {
                    continue;
                }
                if !memory.contains(&target) {
                    continue;
                }
                if ignore_new_pointers.contains(&target) {
                    continue;
                }

                // check if something is defined there; if it is a string, let it go through.
                let mut stuff_defined = false;
                let mut is_undefined_stuff = false;
                if let Some(data) = self.defined_data_containing(&target) {
                    let data_type = data.data_type();
                    stuff_defined = true;
                    if !(data_type.get_name() == "string" || data.is_pointer()) {
                        if is_undefined_data_type(data_type.as_ref()) {
                            is_undefined_stuff = true;
                        } else {
                            continue;
                        }
                    }
                } else if let Some(target_instr) = self.instruction_containing(&target) {
                    done_sub_test.add_range(&target_instr.min, &target_instr.max);
                    // if this is a computed instruction, keep analyzing it
                    match instr {
                        Some(instr) if instr.flow_type.is_computed() => {}
                        _ => {
                            if self.should_be_valid_function(&target_instr) {
                                // it is already disassembled, but not a function yet.
                                dis_targets.add_range(&target, &target);
                            }
                            continue;
                        }
                    }
                }

                // check if it could be code
                if let Some(instr) = instr {
                    if let Some(table) = self.get_address_table(instr, &target) {
                        if table.get_number_address_entries() >= self.minimum_address_table_size {
                            self.create_flow_table(instr, &table);
                            continue;
                        }
                    }
                }

                if analyzer.subroutines_enabled && !is_undefined_stuff && !done_sub_test.contains(&target) {
                    let ref_type = reference.reference_type();
                    // only check references that aren't marked as read/write
                    if !(ref_type.is_read() || ref_type.is_write() || self.has_data_access_references(&target)) {
                        // assume someone else will handle this correctly.  We clearly can't here
                        if let Some(instr) = instr {
                            if instr.flow_type.is_jump() || instr.flow_type.is_call() {
                                continue;
                            }
                        }

                        // if not an instruction, and value not used for a calculation
                        if instr.is_none() || !self.is_used_for_calculation(instr.expect("checked"), &target) {
                            let from_address = reference.from_address();
                            // only check in code marked executable if there is any
                            if execute_set.as_ref().is_none_or(|set| set.contains(&target))
                                || self.is_function_pointer(&from_address)
                            {
                                done_sub_test.add_range(&target, &target);
                                let symbol_is_addr_table = {
                                    let symbols = program.get_symbol_table();
                                    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
                                    symbols
                                        .get_symbol_for_reference(reference)
                                        .ok()
                                        .flatten()
                                        .is_some_and(|s| s.get_name().starts_with("AddrTable"))
                                };

                                // only allow code to fall into other code when subroutine on a data item
                                if pdis.is_valid_subroutine_allow_existing(&target, instr.is_none()) {
                                    // if this came from code, mark it as found code
                                    if instr.is_some() {
                                        found_code_bookmark_locations.add_range(&target, &target);
                                    }
                                    // THIS IS a HACK.  Don't check address table locations.
                                    //   something else already is doing this.  Too much bad code is
                                    //   being found
                                    if !symbol_is_addr_table {
                                        dis_targets.add_range(&target, &target);
                                    }
                                }
                            }
                        }
                    }
                }
                if stuff_defined && !is_undefined_stuff {
                    continue;
                }

                if analyzer.ascii_enabled && self.check_for_ascii(&target) {
                    continue;
                }

                if analyzer.unicode_enabled && self.check_for_unicode(&target) {
                    continue;
                }

                if self.pointer_enabled && !dis_targets.contains(&target) && self.check_for_pointer(&target, true) {
                    let pointed = {
                        let view = self.handles.lock();
                        view.data_at(&target).filter(|d| d.is_pointer()).and_then(|d| view.pointer_value(d))
                    };
                    if let Some(ptr_addr) = pointed {
                        ignore_new_pointers.add_range(&ptr_addr, &ptr_addr);
                    }
                    continue;
                }
            }
        }

        // don't create functions where there is data
        let mut throw_out_set = AddressSet::new();
        let mut done_dis_set = AddressSet::new();
        for addr in dis_targets.addresses(true) {
            if self.defined_data_containing(&addr).is_some() {
                throw_out_set.add_range(&addr, &addr);
                continue;
            }
            if self.instruction_containing(&addr).is_some() {
                done_dis_set.add_range(&addr, &addr);
            }
        }
        let dis_targets = dis_targets.subtract(&throw_out_set);

        if !dis_targets.is_empty() {
            let do_dis_targets = dis_targets.subtract(&done_dis_set);
            if !do_dis_targets.is_empty() {
                self.disassemble_addresses(&do_dis_targets);
            }

            let found = found_code_bookmark_locations.subtract(&throw_out_set);
            let bookmarks = program.get_bookmark_store();
            let mut bookmarks = bookmarks.write().unwrap_or_else(|p| p.into_inner());
            for target in found.addresses(true) {
                bookmarks.set_bookmark(
                    &target,
                    bookmark_type::ANALYSIS,
                    "Found Code",
                    "Found code from operand reference",
                );
            }
        }
        Ok(())
    }

    const NOTIFICATION_INTERVAL_START: i64 = OperandReferenceAnalyzer::NOTIFICATION_INTERVAL;

    /// `createDisassemblyCommandsForAddress` and its `mgr.schedule(cmd, REFERENCE_ANALYSIS.after().after())`:
    /// the code starts that are aligned and still undefined become one deferred disassembly at the
    /// priority after the reference analysis, so every analyzer queued before it (the function
    /// creation, the shared return scans) sees the program as it was before that code existed, as in
    /// Java. Each start has its own context register value, taken when the command runs.
    fn disassemble_addresses(&self, locations: &AddressSet) {
        let program = self.program;
        let align = i64::from(program.get_language().get_instruction_alignment().max(1));
        let mut starts = AddressSet::new();
        for addr in locations.addresses(true) {
            // check the normalized address where disassembly will actually occur
            let target_addr = get_normalized_disassembly_address(program, addr.clone());
            if target_addr.offset() % align != 0 {
                continue; // not aligned
            }
            let undefined = {
                let view = self.handles.lock();
                view.memory_contains(&target_addr)
                    && view.instruction_containing(&target_addr).is_none()
                    && view.data_containing(&target_addr).is_none()
            };
            if !undefined {
                continue;
            }
            starts.add_range(&addr, &addr);
        }
        if starts.is_empty() {
            return;
        }
        program.request_analysis(DeferredAnalysis {
            name: "Subroutine References".to_string(),
            priority: AnalysisPriority::reference_analysis().after().after().priority(),
            set: starts,
            run: Arc::new(|db, set, monitor| {
                let mut ok = true;
                for addr in set.addresses(true) {
                    // need to create a context for each one.  Also disassembleCmd will align the address
                    let mut command = DisassembleCommand::new(addr.clone(), None, true);
                    command.set_initial_context(get_target_context_register_value_for_disassembly(db, &addr));
                    ok &= command.apply(db, monitor);
                }
                ok
            }),
        });
    }

    fn has_data_access_references(&self, target: &Address) -> bool {
        self.handles
            .lock()
            .references_to(target)
            .iter()
            .any(|r| r.reference_type().is_read() || r.reference_type().is_write())
    }

    /// `checkForExternalJump`: a jump straight into the EXTERNAL block is a call that does not
    /// return.
    fn check_for_external_jump(&self, reference: &ReferenceRecord) -> Result<bool, CancelledException> {
        let program = self.program;
        // Check any direct jumps into the EXTERNAL memory section. These don't return!
        let to_addr = reference.to_address();
        if !program.is_external_block_address(&to_addr) {
            return Ok(false);
        }
        let from_addr = reference.from_address();
        let is_jump = self.handles.lock().instruction_at(&from_addr).is_some_and(|i| i.flow_type.is_jump());

        // override flow
        if is_jump {
            let _ = program.set_flow_override(&from_addr, FlowOverride::CallReturn);
            // Get rid of any bad disassembly bookmark
            let set = AddressSet::from_address(to_addr.clone());
            let bookmarks = program.get_bookmark_store();
            bookmarks.write().unwrap_or_else(|p| p.into_inner()).remove_bookmarks_in_set(
                &set,
                Some(bookmark_type::ERROR),
                Some(Disassembler::ERROR_BOOKMARK_CATEGORY),
                self.monitor,
            )?;
        }

        // make sure function created at destination
        if function_at(program, &to_addr).is_none() {
            let mut create = CreateFunctionCmd::with_entry(
                None,
                to_addr.clone(),
                Some(AddressSet::from_address(to_addr)),
                SourceType::Analysis,
                false,
                false,
            );
            create.apply(program, self.monitor);
        }
        Ok(true)
    }

    /// `shouldBeValidFunction`: an instruction in no function with no flow, read or write
    /// references to it.
    fn should_be_valid_function(&self, target_instr: &Instr) -> bool {
        if function_containing(self.program, &target_instr.min).is_some() {
            return false;
        }
        !self.handles.lock().references_to(&target_instr.min).iter().any(|r| {
            let ref_type = r.reference_type();
            ref_type.is_flow() || ref_type.is_read() || ref_type.is_write()
        })
    }

    /// `isUsedForCalculation`: whether the p-code of `instr` computes with the constant
    /// `target_value`, other than to copy it or to use it as an address.
    fn is_used_for_calculation(&self, instr: &Instr, target_value: &Address) -> bool {
        let pcode = with_instruction(self.program, instr.id, |view| view.pcode(None));
        let mut target: Option<Varnode> = None;
        for element in &pcode {
            let op = element.opcode;
            if matches!(op, OpCode::Load | OpCode::Store) {
                // is the target varnode the target out/in location
                if let (Some(input1), Some(target)) = (element.inputs.get(1), target.as_ref()) {
                    if input1 == target {
                        return true;
                    }
                }
            }
            // is the value of the target varnode one of the inputs
            //     then the target becomes the output varnode
            for input in &element.inputs {
                if target.as_ref() == Some(input)
                    || (input.is_constant() && input.get_offset() as u64 == target_value.unsigned_offset())
                {
                    if matches!(op, OpCode::Load | OpCode::Store) {
                        continue;
                    }
                    if op != OpCode::Copy {
                        return true;
                    }
                    if let Some(output) = &element.output {
                        target = Some(output.clone());
                    }
                }
            }
        }
        false
    }

    /// `isFunctionPointer`: whether `from` is a pointer to a function definition.
    fn is_function_pointer(&self, from: &Address) -> bool {
        let Some(data) = self.defined_data_containing(from) else { return false };
        data.data_type()
            .as_pointer()
            .and_then(|pointer| pointer.get_data_type())
            .is_some_and(|referenced| referenced.as_function_definition().is_some())
    }

    /// `getAddressTable`: the table of pointers at `target`, for a reference from `instr`.
    fn get_address_table(&self, instr: &Instr, target: &Address) -> Option<AddressTable> {
        // if this is a computed jump or call, with just 1 address operand, it can't be a jump/call table
        let ftype = instr.flow_type;
        if (ftype.is_jump() || ftype.is_call()) && ftype.is_computed() {
            let (one_operand, typed_address) = with_instruction(self.program, instr.id, |view| {
                (view.num_operands() == 1, view.operand_address(0).is_some())
            });
            // `Instruction.getAddress(0)` answers the to-address of the operand's primary
            // reference first (`InstructionDB.getAddress`), so a computed call or jump whose
            // operand has a reference (the READ of a vtable slot the constant propagator found)
            // is a single-address operand as well
            let single_address = one_operand
                && (typed_address || self.handles.lock().references.primary_reference_from(&instr.min, 0).is_some());
            if single_address {
                return None;
            }
        }
        AddressTable::get_entry(
            self.program,
            target,
            self.monitor,
            true,
            OperandReferenceAnalyzer::MINIMUM_POTENTIAL_TABLE_SIZE,
            self.analyzer.switch_table_alignment,
            0,
            MINIMUM_SAFE_ADDRESS,
            self.analyzer.relocation_guide_enabled,
        )
    }

    /// `createFlowTable`: makes the pointer table when the option is on. A jump or call table also
    /// needs the switch table option, whose switch is not ported (see the module docs).
    fn create_flow_table(&self, instr: &Instr, table: &AddressTable) {
        let ftype = instr.flow_type;
        if (ftype.is_jump() || ftype.is_call()) && !self.analyzer.switch_table_enabled {
            return;
        }
        if !self.address_tables_enabled {
            return;
        }
        if self.clear_all_undefined(table.get_top_address(), table.get_byte_length()) {
            table.make_table(self.program, 0, table.get_number_address_entries(), true, false);
        }
    }

    /// `checkForAscii`: whether `target` is an ASCII string (made one, unless code is there).
    fn check_for_ascii(&self, target: &Address) -> bool {
        // check if it could be a good ANSII string
        let ascii_len = self.check_ansi_string(target);
        if ascii_len > 0 {
            if self.desired_data_memory_contains_reference(target, ascii_len) {
                // didn't create a string, but act like we did!
                return ascii_len > 4;
            }
            // Java checks whether it could be code here, with a check that always says no
            if self.clear_all_undefined(target, ascii_len) {
                // a unit that cannot be made is skipped, as `CreateStringCmd.applyTo` answers false
                let _ = self.program.create_data_with_length(target, Arc::new(StringDataType::new(None)), ascii_len);
            }
            return true;
        }
        false
    }

    /// `checkForUnicode`: whether `target` is a Unicode string (made one, unless code is there).
    fn check_for_unicode(&self, target: &Address) -> bool {
        // check if it could be a good unicode string
        let uni_len = self.check_unicode_string(target);
        if uni_len > 0 {
            if self.desired_data_memory_contains_reference(target, uni_len) {
                return false;
            }
            if self.clear_all_undefined(target, uni_len) {
                let _ = self.program.create_data_with_length(
                    target,
                    Arc::new(UnicodeDataType::new(None)),
                    2 * (uni_len + 1),
                );
            }
            return true;
        }
        false
    }

    /// `clearAllUndefined`: clears `len_bytes` at `start` of undefined data; false if anything
    /// defined is there.
    fn clear_all_undefined(&self, start: &Address, len_bytes: i32) -> bool {
        if len_bytes < 1 {
            return false;
        }
        let end = start.add_wrap(i64::from(len_bytes) - 1);
        let listing = self.program.get_listing_store();
        {
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            if listing.is_undefined(start, &end) {
                return true;
            }
            // check that all real code units are undefined
            if listing.instruction_containing(start).is_some() || listing.instructions_in(start, &end).next().is_some()
            {
                return false;
            }
            let containing = listing.defined_data_containing(start);
            for data in containing.into_iter().chain(listing.defined_data_in(start, &end)) {
                if !is_undefined_data_type(data.data_type().as_ref()) {
                    return false;
                }
            }
        }
        listing.write().unwrap_or_else(|p| p.into_inner()).clear_code_units(start, &end);
        true
    }

    /// `desiredDataMemoryContainsReference`: whether something has a reference to it within the
    /// `range_length` bytes after `range_start`.
    fn desired_data_memory_contains_reference(&self, range_start: &Address, range_length: i32) -> bool {
        let Ok(next_address) = range_start.add(1) else { return false };
        let to = range_start.space().max_address();
        let reference_address = {
            let view = self.handles.lock();
            let found = view.references.destination_addresses(&next_address, &to).next().cloned();
            found
        };
        let Some(reference_address) = reference_address else { return false };
        if !reference_address.same_address_space(range_start) {
            return false;
        }
        reference_address.subtract(range_start) < i64::from(range_length)
    }

    /// `checkForPointer`: whether the bytes at `target` are a believable pointer, making pointer
    /// data of them when `doit`.
    fn check_for_pointer(&self, target: &Address, doit: bool) -> bool {
        let program = self.program;
        if self.analyzer.relocation_guide_enabled && !is_valid_relocation_address(program, target) {
            return false;
        }

        // get the value in address form of the bytes at address a
        let memory = self.memory();
        // (the value is as wide as the program's default pointer, not the target space's: an overlay of
        // the 64-bit `OTHER` space, like a debug section's, has 8-byte pointers)
        let pointer_size = Program::get_default_pointer_size(program);
        let Some(test_addr) = self.pointer_value(memory.as_ref(), target, pointer_size) else { return false };

        // test that the value isn't 0 (normally 0 is not found in memory anyway, so better to be
        // conservative), and not a small number: don't chance it
        if test_addr.offset() >= 0 && test_addr.offset() < 4096 {
            return false;
        }

        // if the address isn't valid for this processors alignment
        if test_addr.offset() % i64::from(self.analyzer.switch_table_alignment.max(1)) != 0 {
            return false;
        }

        // if the reference is not in memory or to a well known location, then don't create it
        // because we are not sure it is correct
        if !memory.contains(&test_addr) {
            let symbols = program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let primary = symbols.get_primary_symbol(&test_addr).ok().flatten();
            if primary.is_none_or(|s| s.get_source() == SourceType::Default) {
                return false;
            }
        }

        if self.desired_data_memory_contains_reference(target, target.space().pointer_size()) {
            return false;
        }

        // make sure not offcut
        if let Some(cu) = self.code_unit_containing(&test_addr) {
            if cu.min != test_addr {
                return false;
            }
            // make sure it isn't into the middle of code
            //   If there is an instruction before this one, it should not fall into it.
            if let Some(instr) = &cu.instruction {
                if instr.in_delay_slot {
                    return false;
                }
                let fall_from = self.handles.lock().fall_from(instr);
                if fall_from.is_some() {
                    // only consider if function already exists at this instr
                    if function_at(program, &instr.min).is_none() {
                        return false;
                    }
                } else if function_containing(program, &test_addr).is_some_and(|f| f.entry() != &test_addr) {
                    // don't reference inside the middle of a function
                    return false;
                }
            }
        }

        // Even if this smells like a pointer, Java notes it should go into a constant POOL for later
        if doit && self.clear_all_undefined(target, pointer_size) {
            // `new PointerDataType()`: unsized, so the listing gives it the program's pointer size
            let pointer = PointerDataType::new(None);
            // CreateDataCmd: a failure is only a status message
            let _ = program.create_data(target, Arc::new(pointer));
        }
        true
    }

    /// `PointerDataType.getAddressValue(DumbMemBufferImpl(memory, target), size, space)`.
    fn pointer_value(&self, memory: &dyn Memory, at: &Address, size: i32) -> Option<Address> {
        let size = usize::try_from(size).ok().filter(|s| (1..=8).contains(s))?;
        let mut buf = [0u8; 8];
        if memory.get_bytes(at, &mut buf[..size]) != size {
            return None;
        }
        let value = if memory.is_big_endian() {
            buf[..size].iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
        } else {
            buf[..size].iter().rev().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
        };
        at.space().checked_address(value as i64).ok()
    }

    /// `checkAnsiString`: the length (null terminator included) of the ASCII string at `adref`, or 0.
    fn check_ansi_string(&self, adref: &Address) -> i32 {
        self.get_string_length(&*self.memory(), adref, self.processor_alignment).max(0)
    }

    /// `getStringLength`: the length of the null terminated ASCII string at `start_address`,
    /// terminator and any alignment padding included, or -1 if a non-printable character comes
    /// first or it is shorter than the minimum string length.
    fn get_string_length(&self, memory: &dyn Memory, start_address: &Address, string_alignment: i32) -> i32 {
        let mut bytes = [0u8; 1000];
        let num_bytes = memory.get_bytes(start_address, &mut bytes);
        if num_bytes == 0 {
            return -1;
        }
        let Some(null_offset) = Self::null_terminator_offset(&bytes, num_bytes) else { return -1 };
        if (null_offset as i32) < self.analyzer.min_string_length {
            return -1;
        }
        let mut length = null_offset as i32 + 1;
        if self.analyzer.align_strings_enabled {
            let mod_alignment = length % string_alignment.max(1);
            if mod_alignment != 0 {
                let num_align_bytes = string_alignment - mod_alignment;
                length += num_align_bytes;
                // If we don't have enough bytes to align it then return "bad" indicator.
                if length as usize > num_bytes {
                    return -1;
                }
            }
        }
        length
    }

    fn null_terminator_offset(bytes: &[u8], num_bytes: usize) -> Option<usize> {
        for (i, b) in bytes[..num_bytes].iter().enumerate() {
            if *b == 0 {
                return Some(i); // Found the null terminator.
            }
            if !Self::is_valid_ascii_byte(*b) {
                return None;
            }
        }
        None
    }

    /// `isValidAsciiByte`: printable, or tab, carriage return or line feed.
    fn is_valid_ascii_byte(b: u8) -> bool {
        const TAB: u8 = 0x09;
        const CARRIAGE_RETURN: u8 = 0x0a;
        const LINE_FEED: u8 = 0x0d;
        if b >= 0x7f {
            return false;
        }
        !(b < 0x20 && b != TAB && b != CARRIAGE_RETURN && b != LINE_FEED)
    }

    /// `checkUnicodeString`: the length in characters of the Unicode string at `adref`, or 0.
    fn check_unicode_string(&self, adref: &Address) -> i32 {
        let memory = self.memory();
        let len = Self::get_w_str_len(memory.as_ref(), adref);
        if len <= 0 {
            return 0;
        }
        let len2 = Self::get_w_str_len(memory.as_ref(), &adref.subtract_wrap(8));
        if len2 > len + 2 {
            return 0;
        }
        if len > 3 {
            return len;
        }
        0
    }

    /// `getWStrLen`: the number of two-byte characters of the (English only) Unicode string at
    /// `ad`, or -1 if it is not one.
    fn get_w_str_len(memory: &dyn Memory, ad: &Address) -> i32 {
        for i in 0..1000 {
            // if the address is negative (on the stack), you can end up adding like 0xa to
            // 0xfffffff6 and overflow, so this is a wrapped add
            let at = ad.add_wrap(2 * i);
            let mut buf = [0u8; 2];
            if memory.get_bytes(&at, &mut buf) != 2 {
                return -1;
            }
            let value = if memory.is_big_endian() { u16::from_be_bytes(buf) } else { u16::from_le_bytes(buf) } as i16;
            if value == 0 {
                return i as i32;
            }
            // allow tab, carriage return, and linefeed
            if value != 0x09 && value != 0x0a && value != 0x0d && !(0x20..0x7f).contains(&value) {
                return -1;
            }
        }
        -1
    }
}

impl AbstractAnalyzer for OperandReferenceAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        let Some(db) = program.as_program_db() else { return false };
        let language = db.get_language();
        let default_space = language.get_default_space();
        // segmented addresses can't tell the segment for an address from just the two byte offset
        // (a segmented space is a separate address space type, which this crate does not have)
        // if arm, turn off reference to pointer analysis
        if db.get_language_id().split(':').next() == Some("ARM") {
            self.pointer_enabled.store(false, Ordering::Relaxed);
            self.address_tables_enabled.store(false, Ordering::Relaxed);
        }
        // only analyze programs with address spaces > 16 bits
        default_space.size() > 16
    }

    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        if self.minimum_address_table_size() == -1 {
            self.calculate_minimum_address_table_size(program);
        }
        self.address_tables_enabled.store(program.get_executable_format() == PE_NAME, Ordering::Relaxed);
        true
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        if !self.ascii_enabled && !self.unicode_enabled && !self.subroutines_enabled {
            let message = "ASCII, Unicode, and Subroutines are all disabled.";
            log.append_msg_from(Some(self.base.get_name()), message);
            log.set_status(message);
            return Ok(false);
        }
        if self.minimum_address_table_size() == -1 {
            self.calculate_minimum_address_table_size(program);
        }
        let function_analysis_set = {
            let Some(db) = program.as_program_db() else { return Ok(false) };
            let mut run = Run {
                analyzer: self,
                program: db,
                handles: ProgramHandles::of(db),
                monitor,
                processor_alignment: db.get_language().get_instruction_alignment(),
                pointer_enabled: self.pointer_enabled(),
                address_tables_enabled: self.address_tables_enabled(),
                minimum_address_table_size: self.minimum_address_table_size().max(0) as usize,
                function_analysis_set: AddressSet::new(),
            };
            run.analyze(set, self.respect_execute_flags)?;
            run.function_analysis_set
        };
        if !function_analysis_set.is_empty() {
            // the one-time analysis by `FunctionAnalyzer` of the computed calls
            let mut function_analyzer = FunctionAnalyzer::new();
            Analyzer::added(&mut function_analyzer, program, &function_analysis_set, monitor, log)?;
        }
        Ok(true)
    }

    fn register_options(&self, options: &mut dyn Options, program: &dyn Program) {
        if self.minimum_address_table_size() == -1 {
            self.calculate_minimum_address_table_size(program);
        }
        let register = |options: &mut dyn Options, name: &str, value: Box<dyn std::any::Any + Send + Sync>, desc: &str| {
            options.register_option(name, value, None, desc);
        };
        register(options, Self::OPTION_NAME_ASCII, Box::new(self.ascii_enabled), "Select this check box to create an ascii string if there is a reference to it.");
        register(options, Self::OPTION_NAME_UNICODE, Box::new(self.unicode_enabled), "Select this check box to create a unicode string if there is a reference to it.");
        register(options, Self::OPTION_NAME_ALIGN_STRINGS, Box::new(self.align_strings_enabled), "Select this check box to align string length to the processors alignment if the trailing bytes are '0's");
        register(options, Self::OPTION_NAME_MIN_STRING_LENGTH, Box::new(self.min_string_length), "Minimum number of bytes for a string to be valid.");
        register(options, Self::OPTION_NAME_POINTER, Box::new(self.pointer_enabled()), "Select this check box to create pointers if there is a reference to it.");
        register(options, Self::OPTION_NAME_RELOCATION_GUIDE, Box::new(self.relocation_guide_enabled), "Select this check box to use relocation table entries to guide pointer analysis.");
        register(options, Self::OPTION_NAME_SUBROUTINE, Box::new(self.subroutines_enabled), "Select this check box to bookmark code that is a valid subroutine code flow and disassemble there.\nNOTE: this no longer makes a function.");
        register(options, Self::OPTION_NAME_ADDRESS_TABLE, Box::new(self.address_tables_enabled()), "Select this check box to create an address table if there is a reference to it.");
        register(options, Self::OPTION_NAME_SWITCH, Box::new(self.switch_table_enabled), "Select this check box to create a switch table if there is a reference to it.");
        register(options, Self::OPTION_NAME_SWITCH_ALIGNMENT, Box::new(self.switch_table_alignment), "Align Address Tables on this number of bytes.");
        register(options, Self::OPTION_NAME_MINIMUM_TABLE_SIZE, Box::new(self.minimum_address_table_size()), "Minimum run of valid pointers to be considered an address table.");
        register(options, Self::OPTION_NAME_RESPECT_EXECUTE_FLAG, Box::new(self.respect_execute_flags), "Respect Execute flag on memory blocks when checking entry points for code.");
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.min_string_length = options.get_int(Self::OPTION_NAME_MIN_STRING_LENGTH, self.min_string_length);
        self.switch_table_alignment = options.get_int(Self::OPTION_NAME_SWITCH_ALIGNMENT, self.switch_table_alignment);
        self.minimum_address_table_size.store(
            options.get_int(Self::OPTION_NAME_MINIMUM_TABLE_SIZE, self.minimum_address_table_size()),
            Ordering::Relaxed,
        );
        self.ascii_enabled = options.get_boolean(Self::OPTION_NAME_ASCII, self.ascii_enabled);
        self.unicode_enabled = options.get_boolean(Self::OPTION_NAME_UNICODE, self.unicode_enabled);
        self.align_strings_enabled = options.get_boolean(Self::OPTION_NAME_ALIGN_STRINGS, self.align_strings_enabled);
        self.pointer_enabled.store(options.get_boolean(Self::OPTION_NAME_POINTER, self.pointer_enabled()), Ordering::Relaxed);
        self.relocation_guide_enabled =
            options.get_boolean(Self::OPTION_NAME_RELOCATION_GUIDE, self.relocation_guide_enabled);
        self.subroutines_enabled = options.get_boolean(Self::OPTION_NAME_SUBROUTINE, self.subroutines_enabled);
        self.address_tables_enabled
            .store(options.get_boolean(Self::OPTION_NAME_ADDRESS_TABLE, self.address_tables_enabled()), Ordering::Relaxed);
        self.switch_table_enabled = options.get_boolean(Self::OPTION_NAME_SWITCH, self.switch_table_enabled);
        self.respect_execute_flags =
            options.get_boolean(Self::OPTION_NAME_RESPECT_EXECUTE_FLAG, self.respect_execute_flags);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::scalar_operand_analyzer::ScalarOperandAnalyzer;
    use crate::app::plugin::core::analysis::test_support::{
        at, disassemble, function_entries, run_added, x86_program, Block,
    };

    /// A `.text` at 0x401000 laid out as below, and `.data` at 0x2000 (all zero but for what a
    /// test writes there).
    ///
    /// ```text
    /// 0x401000: lea rdi, [rip+0x...] -> 0x401020      (a function whose address is taken)
    /// 0x401007: ret
    /// 0x401020: push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret
    /// 0x401040: garbage (0xff 0xff ...)
    /// ```
    fn program(test: &str, data: &[u8], text_edit: impl FnOnce(&mut Vec<u8>)) -> Option<ProgramDB> {
        let mut code = vec![0xccu8; 0x100];
        // lea rdi, [rip + 0x19]: next instruction is 0x401007, so 0x401007 + 0x19 = 0x401020
        code[..7].copy_from_slice(&[0x48, 0x8d, 0x3d, 0x19, 0x00, 0x00, 0x00]);
        code[7] = 0xc3;
        code[0x20..0x28].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]);
        for b in &mut code[0x40..0x50] {
            *b = 0xff;
        }
        text_edit(&mut code);
        let db = x86_program(
            test,
            &[
                Block { name: ".text", start: 0x401000, bytes: &code, execute: true },
                Block { name: ".data", start: 0x2000, bytes: data, execute: false },
            ],
        )?;
        disassemble(&db, 0x401000);
        Some(db)
    }

    /// The offsets of the program's instructions.
    fn instruction_offsets(db: &ProgramDB) -> Vec<i64> {
        db.instruction_summaries(&at(db, 0), &at(db, 0xff_ffff)).into_iter().map(|u| u.address.offset()).collect()
    }

    /// Runs the scalar analyzer (which makes the `lea`'s scalar a reference, as the pipeline
    /// does a step before this one), then this.
    fn run(db: &mut ProgramDB) -> bool {
        run_added(&mut ScalarOperandAnalyzer::new(), db, None);
        run_added(&mut OperandReferenceAnalyzer::new(), db, None)
    }

    #[test]
    fn it_is_the_reference_instruction_analyzer() {
        let analyzer = OperandReferenceAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "Reference");
        assert_eq!(analyzer.get_description(), "Analyzes data referenced by instructions.");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::InstructionAnalyzer);
        assert_eq!(analyzer.get_priority().priority(), AnalysisPriority::reference_analysis().priority());
    }

    #[test]
    fn the_address_of_a_valid_subroutine_is_disassembled_and_bookmarked() {
        let Some(mut db) = program("the_address_of_a_valid_subroutine", &[0u8; 0x20], |_| {}) else { return };
        assert_eq!(instruction_offsets(&db), vec![0x401000, 0x401007]);
        assert!(run(&mut db));
        // Java schedules the disassembly at REFERENCE_ANALYSIS.after().after(): nothing is
        // disassembled until the manager runs that request
        assert_eq!(instruction_offsets(&db), vec![0x401000, 0x401007]);
        let requests = db.take_deferred_analyses();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].priority, AnalysisPriority::reference_analysis().after().after().priority());
        assert!(requests[0].set.contains(&at(&db, 0x401020)));
        for request in requests {
            assert!((request.run)(&db, &request.set, &crate::util::task::DummyMonitor));
        }
        assert_eq!(instruction_offsets(&db)[2..], [0x401020, 0x401021, 0x401024, 0x401026, 0x401027]);
        let bookmarks = db.get_bookmark_store();
        let bookmarks = bookmarks.read().unwrap();
        assert!(bookmarks.bookmarks_of_type(bookmark_type::ANALYSIS).any(|b| b.address() == &at(&db, 0x401020)));
        // the analyzer does not make functions
        assert!(function_entries(&db).is_empty());
    }

    #[test]
    fn a_target_that_is_not_a_valid_subroutine_is_not_disassembled() {
        // point the lea at the 0xff bytes
        let Some(mut db) = program("a_target_that_is_not_a_valid_subroutine", &[0u8; 0x20], |code| {
            code[3] = 0x39;
        }) else {
            return;
        };
        run(&mut db);
        assert_eq!(instruction_offsets(&db), vec![0x401000, 0x401007]);
    }

    #[test]
    fn the_subroutine_option_off_leaves_the_target_alone() {
        let Some(mut db) = program("the_subroutine_option_off", &[0u8; 0x20], |_| {}) else { return };
        let mut analyzer = OperandReferenceAnalyzer::new();
        analyzer.subroutines_enabled = false;
        run_added(&mut ScalarOperandAnalyzer::new(), &mut db, None);
        run_added(&mut analyzer, &mut db, None);
        assert_eq!(instruction_offsets(&db), vec![0x401000, 0x401007]);
    }

    #[test]
    fn a_target_outside_executable_memory_is_not_disassembled_when_respecting_the_execute_flag() {
        // a reference into .data whose bytes look like a function
        let data = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0];
        let Some(mut db) = program("a_target_outside_executable_memory", &data, |code| {
            // lea rdi, [rip+X]: 0x401007 + X = 0x2000
            let x = (0x2000i64 - 0x401007) as i32;
            code[3..7].copy_from_slice(&x.to_le_bytes());
        }) else {
            return;
        };
        run(&mut db);
        assert_eq!(instruction_offsets(&db), vec![0x401000, 0x401007]);
    }

    #[test]
    fn a_reference_to_a_string_makes_a_string() {
        let mut data = b"hello, world\0".to_vec();
        data.resize(0x20, 0);
        let Some(mut db) = program("a_reference_to_a_string", &data, |code| {
            let x = (0x2000i64 - 0x401007) as i32;
            code[3..7].copy_from_slice(&x.to_le_bytes());
        }) else {
            return;
        };
        run(&mut db);
        let string = db.defined_data_at(&at(&db, 0x2000)).expect("a string");
        assert_eq!(string.data_type().get_name(), "string");
        assert_eq!(string.length(), 13);
    }

    #[test]
    fn a_reference_to_a_pointer_into_memory_makes_a_pointer() {
        let mut data = vec![0u8; 0x20];
        data[..8].copy_from_slice(&0x401020u64.to_le_bytes());
        let Some(mut db) = program("a_reference_to_a_pointer", &data, |code| {
            let x = (0x2000i64 - 0x401007) as i32;
            code[3..7].copy_from_slice(&x.to_le_bytes());
        }) else {
            return;
        };
        run(&mut db);
        let pointer = db.defined_data_at(&at(&db, 0x2000)).expect("a pointer");
        assert!(pointer.is_pointer());
    }

    /// `checkForPointer` reads `program.getDefaultPointerSize()` bytes whatever the target's space: a reference to the
    /// start of an overlay of the 64-bit `OTHER` space (a debug section the ELF loader keeps outside the image) in a
    /// 32-bit program is to a 4-byte pointer, not an 8-byte value.
    #[test]
    fn a_reference_into_an_overlay_of_a_wider_space_reads_the_programs_pointer_size() {
        use crate::app::plugin::core::analysis::test_support::program_of_language;
        use crate::program::model::address::AddressSpace;
        let test = "a_reference_into_an_overlay_of_a_wider_space_reads_the_programs_pointer_size";
        // jr ra; nop
        let code = [0x08u8, 0x00, 0xe0, 0x03, 0x00, 0x00, 0x00, 0x00];
        let Some(mut db) =
            program_of_language(test, "MIPS:LE:32:default", &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }])
        else {
            return;
        };
        disassemble(&db, 0x1000);
        // the section's first word is a length: 0x2000, inside the 0x2100 bytes of the block; the word after it is
        // zero, so an 8-byte read would be the value 0x2000 as well, except for the high word of the next field
        let mut bytes = vec![0u8; 0x2100];
        bytes[..4].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let start = {
            let memory = db.get_memory();
            let mut memory = memory.write().unwrap();
            let block = memory
                .create_initialized_block("dbg", &AddressSpace::other_space().address(0), Some(&mut &bytes[..]), bytes.len() as i64, None, true)
                .unwrap();
            let start = block.read().unwrap().get_start();
            start
        };
        db.get_reference_store()
            .write()
            .unwrap()
            .add_memory_reference(at(&db, 0x1000), start.clone(), RefType::Data, SourceType::Imported, 0)
            .unwrap();
        run_added(&mut OperandReferenceAnalyzer::new(), &mut db, None);
        let pointer = db.defined_data_at(&start).expect("a pointer at the overlay's first word");
        assert!(pointer.is_pointer());
        assert_eq!(pointer.length(), 4);
    }

    #[test]
    fn a_reference_to_a_small_number_makes_nothing() {
        let mut data = vec![0u8; 0x20];
        data[..8].copy_from_slice(&0x10u64.to_le_bytes());
        let Some(mut db) = program("a_reference_to_a_small_number", &data, |code| {
            let x = (0x2000i64 - 0x401007) as i32;
            code[3..7].copy_from_slice(&x.to_le_bytes());
        }) else {
            return;
        };
        run(&mut db);
        assert!(db.defined_data_at(&at(&db, 0x2000)).is_none());
    }

    #[test]
    fn a_pointer_component_of_a_structure_makes_the_pointer_it_references() {
        use crate::program::model::data::composite::Composite as _;
        use crate::program::model::data::pointer64_data_type::Pointer64DataType;
        use crate::program::model::data::structure_data_type::StructureDataType;
        use crate::program::model::listing::program::Program as _;

        // a structure of two pointers at 0x2000: the first is null, the second points to 0x2018,
        // which holds a pointer to the function at 0x401020
        let mut data = vec![0u8; 0x40];
        data[8..16].copy_from_slice(&0x2018u64.to_le_bytes());
        data[0x18..0x20].copy_from_slice(&0x401020u64.to_le_bytes());
        let Some(mut db) = program("a_pointer_component_of_a_structure", &data, |_| {}) else { return };
        let mut structure = StructureDataType::new("two_pointers", 0);
        for name in ["first", "second"] {
            let pointer = Pointer64DataType::new(None::<Arc<dyn DataType>>).unwrap();
            structure.add_with_name(Box::new(pointer), Some(name.to_string()), None).unwrap();
        }
        db.create_data(&at(&db, 0x2000), Arc::new(structure)).unwrap();
        run(&mut db);
        // Java's `DataDB.getReferencesFrom()` reaches the component at 0x2008, not only 0x2000
        let pointer = db.defined_data_at(&at(&db, 0x2018)).expect("a pointer at the component's target");
        assert!(pointer.is_pointer());
    }

    /// The `.data` bytes of a run of six pointers to the function at 0x401020, at 0x2000.
    fn pointer_run() -> Vec<u8> {
        let mut data = vec![0u8; 0x40];
        for slot in data.chunks_mut(8).take(6) {
            slot.copy_from_slice(&0x401020u64.to_le_bytes());
        }
        data
    }

    #[test]
    fn a_computed_call_with_one_referenced_operand_does_not_make_an_address_table() {
        // `getAddressTable`: a computed call or jump with one operand whose `getAddress(0)` (the
        // primary reference's to-address, `InstructionDB.getAddress`) is an address is a single
        // address, so the six pointers it reads are left to `checkForPointer`
        let Some(mut db) = program("a_computed_call_with_one_referenced_operand", &pointer_run(), |code| {
            // call qword ptr [rax + 8]: no operand address of its own, only the reference below
            code[..3].copy_from_slice(&[0xff, 0x50, 0x08]);
            code[3] = 0xc3;
        }) else {
            return;
        };
        {
            // the READ of the slot that constant propagation finds for the vtable call
            let references = db.get_reference_store();
            references
                .write()
                .unwrap()
                .add_memory_reference(at(&db, 0x401000), at(&db, 0x2000), RefType::Read, SourceType::Analysis, 0)
                .unwrap();
        }
        let mut analyzer = OperandReferenceAnalyzer::new();
        analyzer.switch_table_enabled = true;
        assert!(analyzer.address_tables_enabled());
        run_added(&mut analyzer, &mut db, None);
        let slot = db.defined_data_at(&at(&db, 0x2000)).expect("a pointer at the slot the call reads");
        assert!(slot.is_pointer());
        assert!(
            db.defined_data_at(&at(&db, 0x2008)).is_none(),
            "the pointers after the slot are not made into a table"
        );
    }

    #[test]
    fn a_reference_from_a_mov_still_makes_the_address_table() {
        // the same pointer run read by a plain `mov rax, [rip+X]` is a table: only a computed
        // jump or call with a single address operand is exempt
        let Some(mut db) = program("a_reference_from_a_mov_makes_the_table", &pointer_run(), |code| {
            // mov rax, qword ptr [rip + X]: the next instruction is 0x401007
            let x = (0x2000i64 - 0x401007) as i32;
            code[..3].copy_from_slice(&[0x48, 0x8b, 0x05]);
            code[3..7].copy_from_slice(&x.to_le_bytes());
        }) else {
            return;
        };
        let mut analyzer = OperandReferenceAnalyzer::new();
        analyzer.switch_table_enabled = true;
        run_added(&mut analyzer, &mut db, None);
        assert!(db.defined_data_at(&at(&db, 0x2008)).is_some(), "the run of pointers is a table");
    }

    #[test]
    fn the_options_default_as_java_does() {
        let analyzer = OperandReferenceAnalyzer::new();
        assert!(analyzer.pointer_enabled());
        assert_eq!(analyzer.minimum_address_table_size(), -1);
        let Some(db) = program("the_options_default_as_java_does", &[0u8; 0x20], |_| {}) else { return };
        let analyzer: &dyn Analyzer = &analyzer;
        assert!(analyzer.can_analyze(&db));
        // not a PE: no address tables, and a minimum size of at least 2
        assert!(analyzer.get_default_enablement(&db));
        assert!(analyzer.get_options_updater().is_none());
    }

    #[test]
    fn string_lengths_follow_the_java_rules() {
        let mut data = b"abc\0".to_vec();
        data.extend_from_slice(b"hello\0");
        data.resize(0x20, 0);
        let Some(db) = program("string_lengths_follow_the_java_rules", &data, |_| {}) else { return };
        let analyzer = OperandReferenceAnalyzer::new();
        let run = Run {
            analyzer: &analyzer,
            program: &db,
            handles: ProgramHandles::of(&db),
            monitor: &crate::util::task::DummyMonitor,
            processor_alignment: 1,
            pointer_enabled: true,
            address_tables_enabled: false,
            minimum_address_table_size: 2,
            function_analysis_set: AddressSet::new(),
        };
        // shorter than the minimum length of 5
        assert_eq!(run.check_ansi_string(&at(&db, 0x2000)), 0);
        // five characters and the terminator
        assert_eq!(run.check_ansi_string(&at(&db, 0x2004)), 6);
        // a control character is not part of a string
        assert!(!Run::is_valid_ascii_byte(0x01));
        assert!(Run::is_valid_ascii_byte(b'\t'));
        assert!(!Run::is_valid_ascii_byte(0x7f));
    }
}
