//! Port of `ghidra.app.cmd.function.DecompilerSwitchAnalysisCmd`: applies the jump tables a
//! decompile recovered to the program. For each table whose switching instruction does not
//! already reference every case, the command labels the switch (`switchD_<addr>` namespace,
//! `caseD_<value>` and `default` labels, the `switchdataD_` table labels), gives the switching
//! instruction a reference to each case, disassembles the cases, lays the table's entries down as
//! data, and re-computes the body of the function so that it includes the cases.
//!
//! The command works on a [`ProgramDB`] through the stores' own locks (each held for one query;
//! the symbol table is never held across a command that takes it itself).
//!
//! # Differences from Java
//!
//! * A function is identified by the entry of [`DecompileResults`] and
//!   [`DecompileResults::is_undefined_function`]: Java's `UndefinedFunction` is not equal to the
//!   database function at its address, so an undefined function whose address lies in a defined
//!   function's body is skipped, exactly as `containingFunction.equals(f)` is false in Java.
//! * Failures that Java raises as exceptions out of `processBranchIND` (a table with more entries
//!   than switch cases, an unreadable table) end the command with the message in
//!   [`BackgroundCommand::get_status_msg`], as `analyzeFunction`'s `catch` does.
//!
//! # Not ported
//!
//! * `markDataAsConstant` (and its `public final` accessor): the listing keeps no per-data
//!   settings, so a table entry cannot be marked `CONSTANT`. The decompiler's read-only handling
//!   of the table is unaffected: the entries lie in the memory the decompile already reads.
//! * `labelLoadTable`'s `caseSymbols` argument, which Java passes along and never reads.
//! * The `DecompInterface decompiler` field, which Java declares and never assigns.

use std::sync::Arc;

use crate::app::cmd::function::create_function_cmd::{fixup_function_body_containing, function_containing, FunctionCmdError};
use crate::app::cmd::label::add_label_cmd::AddLabelCmd;
use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::decompiler::decompile_results::DecompileResults;
use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::program::database::function::FunctionRecord;
use crate::program::database::mem::MemoryMapDB;
use crate::program::database::program_db::ProgramDB;
use crate::program::database::references::reference_store::ReferenceRecord;
use crate::program::model::address::{Address, AddressSet, AddressSetView, AddressSpaceType};
use crate::program::model::block::flow_view::{Instr, ProgramHandles};
use crate::program::model::data::abstract_integer_data_type::get_unsigned_data_type;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::unsigned_integer_data_type::UnsignedIntegerDataType;
use crate::program::model::data::unsigned_long_data_type::UnsignedLongDataType;
use crate::program::model::data::unsigned_long_long_data_type::UnsignedLongLongDataType;
use crate::program::model::data::unsigned_short_data_type::UnsignedShortDataType;
use crate::program::model::lang::language::Language;
use crate::program::model::lang::{BasicCompilerSpec, RegisterRef};
use crate::program::model::listing::{Program, ProgramContext};
use crate::program::model::pcode::jump_table::LoadTable;
use crate::program::model::pcode::JumpTable;
use crate::program::model::symbol::{Namespace, RefType, Reference, SourceType, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `DEFAULT_CASE_VALUE = 0xbad1abe1`, as the `int` Java compares the case values with.
const DEFAULT_CASE_VALUE: i32 = 0xbad1abe1_u32 as i32;

/// Why [`DecompilerSwitchAnalysisCmd`] stopped: Java's `CancelledException`, or any other
/// exception that `analyzeFunction` catches.
#[derive(Debug)]
enum CmdError {
    Cancelled,
    Failed(String),
}

impl From<CancelledException> for CmdError {
    fn from(_: CancelledException) -> Self {
        CmdError::Cancelled
    }
}

/// Applies the jump tables of one decompiled function to its program. Port of
/// `DecompilerSwitchAnalysisCmd`; see the module docs for what differs.
pub struct DecompilerSwitchAnalysisCmd {
    base: BackgroundCommandBase,
    decompiler_results: DecompileResults,
    use_arrays_for_switch_tables: bool,
}

impl DecompilerSwitchAnalysisCmd {
    /// `DecompilerSwitchAnalysisCmd(DecompileResults)`.
    pub fn new(decompile_results: DecompileResults) -> Self {
        DecompilerSwitchAnalysisCmd {
            base: BackgroundCommandBase::default(),
            decompiler_results: decompile_results,
            use_arrays_for_switch_tables: false,
        }
    }

    /// `applyTo(Program, TaskMonitor)` for a database program: false only when `monitor` is
    /// already cancelled.
    pub fn apply(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        if monitor.is_cancelled() {
            return false;
        }
        self.analyze_function(program, monitor);
        true
    }

    fn analyze_function(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) {
        if !self.decompiler_results.decompile_completed() {
            return;
        }
        let outcome = (|| {
            monitor.check_cancelled()?;
            let Some(entry) = self.decompiler_results.function_entry().cloned() else { return Ok(()) };
            let Some(high) = self.decompiler_results.high_function() else {
                // Java: "Failed to decompile function" is logged and the null `HighFunction` is
                // dereferenced; there is nothing to process
                return Ok(());
            };
            let undefined = self.decompiler_results.is_undefined_function();
            self.process_branch_ind(program, &entry, undefined, &high.jump_tables, monitor)
        })();
        match outcome {
            Ok(()) | Err(CmdError::Cancelled) => {}
            Err(CmdError::Failed(message)) => {
                if !monitor.is_cancelled() {
                    self.base.set_status_msg(message);
                }
            }
        }
    }

    /// `processBranchIND`: applies each table of `tables` whose switch has not been recovered.
    fn process_branch_ind(
        &self,
        program: &ProgramDB,
        function_entry: &Address,
        function_is_undefined: bool,
        tables: &[JumpTable],
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CmdError> {
        let handles = ProgramHandles::of(program);
        for table in tables {
            let Some(switch_addr) = table.get_switch_address().cloned() else { continue };
            let Some(instr) = handles.lock().instruction_at(&switch_addr) else { continue };

            let containing_function = function_containing(program, &switch_addr);
            if let Some(containing) = &containing_function {
                // skip switch owned by a different defined function (an undefined function is
                // never equal to a defined one)
                if function_is_undefined || containing.entry() != function_entry {
                    continue;
                }
            }

            // references already there, ignore this table
            if self.has_all_references(program, monitor, table, &instr, containing_function.as_ref())? {
                continue;
            }

            let mut flow_type = instr.flow_type;
            if flow_type.is_call() {
                flow_type = RefType::ComputedJump;
            } else {
                // clear out the old references
                program
                    .get_reference_store()
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove_all_references_from(&instr.min);
            }

            // label the table and cases
            self.label_switch(program, table, monitor)?;

            // disassemble the table
            self.disassemble_table(program, monitor, table, &instr, flow_type)?;

            // fixup the function body
            self.fixup_function(program, function_entry, function_is_undefined, &instr, monitor)?;
        }
        Ok(())
    }

    /// `fixupFunction`: recomputes the body of the function with the code the switch reached.
    fn fixup_function(
        &self,
        program: &ProgramDB,
        function_entry: &Address,
        function_is_undefined: bool,
        instr: &Instr,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CmdError> {
        let mut fixup_entry = function_entry.clone();
        // Make sure this case isn't the result of an undefined function, that somehow one of the
        // cases found a real function.
        if function_is_undefined {
            if let Some(real) = function_containing(program, &instr.min) {
                fixup_entry = real.entry().clone();
            }
        }
        let has_instruction = ProgramHandles::of(program).lock().instruction_at(&fixup_entry).is_some();
        let start = has_instruction.then_some(&fixup_entry);
        match fixup_function_body_containing(program, start, monitor) {
            Ok(_) => Ok(()),
            Err(FunctionCmdError::Cancelled(_)) => Err(CmdError::Cancelled),
            Err(e) => Err(CmdError::Failed(e.to_string())),
        }
    }

    /// `disassembleTable`: disassembles all the code reached from the table, and adds the case
    /// flow references to the switching instruction.
    fn disassemble_table(
        &self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        table: &JumpTable,
        instr: &Instr,
        flow_type: RefType,
    ) -> Result<(), CmdError> {
        let Some(switch_addr) = table.get_switch_address() else { return Ok(()) };

        // pull out the current context so we can flow anything that needs to flow
        let mut program_context = program.program_context_handle();
        let base_context_register = program.get_language().get_context_base_register();
        let mut switch_context = None;
        if let Some(register) = &base_context_register {
            // Use disassembler context based upon context register value at switch address (i.e.,
            // computed jump). Only use flowing context bits
            switch_context = program_context
                .get_register_value(register, switch_addr)
                .map(|value| program_context.get_flow_value(value));
        }

        let cases = table.get_cases();
        let case_values = table.get_label_values();
        let mut dis_set_list = AddressSet::new();
        let handles = ProgramHandles::of(program);
        let memory = program.get_memory();

        for (case_index, case_start) in cases.iter().enumerate() {
            monitor.check_cancelled()?;

            if !is_default_case(&case_values, case_index) {
                // only non-default cases should be added to the switching instruction
                // a reference from a non-memory address cannot happen: the instruction is code
                let _ = program.get_reference_store().write().unwrap_or_else(|p| p.into_inner()).add_memory_reference(
                    instr.min.clone(),
                    case_start.clone(),
                    flow_type,
                    SourceType::Analysis,
                    RefType::MNEMONIC,
                );
            }

            // if conflict skip case
            if !is_undefined_data_at(&handles, &memory, case_start) {
                continue;
            }
            // already done
            if dis_set_list.contains(case_start) {
                continue;
            }
            if set_switch_target_context(&mut program_context, case_start, switch_context.as_ref()).is_err() {
                // This can occur when two or more threads are working on the same function
                continue;
            }
            dis_set_list.add_address(case_start);
        }

        // do all cases at one time
        if !dis_set_list.is_empty() {
            let mut cmd = DisassembleCommand::with_start_set(dis_set_list, None, true);
            cmd.apply(program, monitor);
        }
        Ok(())
    }

    /// `hasAllReferences`: whether the switching instruction has all the switch references
    /// already, with an extra check that the default case is not among them, as it should not be
    /// part of the table.
    ///
    /// # Errors
    /// [`CancelledException`] when `monitor` is cancelled.
    fn has_all_references(
        &self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        table: &JumpTable,
        instr: &Instr,
        containing_function: Option<&FunctionRecord>,
    ) -> Result<bool, CancelledException> {
        let containing_body = containing_function.map(|f| f.body());
        let references_from = ProgramHandles::of(program).lock().references_from(&instr.min);
        let table_dest = table.get_cases();
        let case_values = table.get_label_values();

        // check that all cases are already a reference on the instruction, except default
        for (case_index, destination) in table_dest.iter().enumerate() {
            monitor.check_cancelled()?;

            // a case is default if it is first case to not have a value, or has a magic case value
            let is_default = is_default_case(&case_values, case_index);

            if let Some(body) = containing_body {
                if !body.contains(destination) {
                    // switch case missing from owner function's body
                    return Ok(false);
                }
            }

            let found = references_from.iter().any(|r: &ReferenceRecord| r.to_address() == *destination);
            if is_default {
                // default case should not be on switching instruction
                if found {
                    return Ok(false);
                }
            } else if !found {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `labelSwitch`: labels the switch table, the cases and the default, in a namespace of the
    /// switch.
    fn label_switch(&self, program: &ProgramDB, table: &JumpTable, monitor: &dyn TaskMonitor) -> Result<(), CmdError> {
        let Some(switch_addr) = table.get_switch_address().cloned() else { return Ok(()) };
        let mut table_name_label = AddLabelCmd::in_global_namespace(switch_addr.clone(), "switchD", SourceType::Analysis);

        // check if the table is already labeled
        let symbols = program.get_symbol_table();
        {
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let existing = symbols.get_symbols(&switch_addr).map_err(|e| CmdError::Failed(e.to_string()))?;
            if existing.iter().any(|s| s.get_name().starts_with(table_name_label.get_label_name())) {
                return Ok(());
            }
        }

        // put switch table cases into a new switch namespace
        let switch_name = format!("switchD_{}", address_string(&switch_addr));
        let space: Option<Arc<dyn Namespace>> = {
            let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
            let global = symbols.get_namespace_by_id(0).ok().flatten();
            // a duplicate name answers the existing namespace, invalid input the global one
            global.and_then(|global| symbols.get_or_create_name_space(global, &switch_name, SourceType::Analysis).ok())
        };

        // label the switch
        table_name_label.set_namespace(space.clone());
        table_name_label.apply(program);

        let switch_cases = table.get_cases();
        let case_values = table.get_label_values();

        for (case_index, case_addr) in switch_cases.iter().enumerate() {
            monitor.check_cancelled()?;

            // if there are more switchCases than switch values, just use the caseIndex
            let case_value = case_values.get(case_index).copied().unwrap_or(case_index as i32);
            let case_name =
                if is_default_case(&case_values, case_index) { "default".to_string() } else { format!("caseD_{case_value:x}") };
            let mut label_cmd = AddLabelCmd::new(case_addr.clone(), case_name, space.clone(), SourceType::Analysis);

            {
                let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
                if let Ok(Some(old_sym)) = symbols.get_primary_symbol(label_cmd.get_label_addr()) {
                    if old_sym.get_source() == SourceType::Analysis && old_sym.get_name().starts_with("Addr") {
                        // cleanup AddressTableAnalyzer label
                        symbols.remove_symbol_special(old_sym.as_ref());
                    }
                }
            }
            label_cmd.apply(program);
        }

        for load_table in table.get_load_tables() {
            self.label_load_table(program, &load_table, &switch_cases, space.as_ref(), monitor)?;
        }
        Ok(())
    }

    /// `getPointerTable`: the destinations the entries of `load_table` hold, when every entry is
    /// the (unsigned or signed) address of one of `switch_cases`.
    fn get_pointer_table(
        &self,
        program: &ProgramDB,
        load_table: &LoadTable,
        switch_cases: &[Address],
    ) -> Result<Option<Vec<Address>>, CmdError> {
        let size = load_table.get_size();
        let num = load_table.get_num();

        if size > 8 || size < 1 {
            return Ok(None);
        }
        let Some(first_case) = switch_cases.first() else { return Ok(None) };
        let unit_size = i64::from(first_case.space().unit_size());
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        let big_endian = program.get_language().is_big_endian();

        let addr = load_table.get_address();
        let mut addresses = Vec::with_capacity(num.max(0) as usize);
        for i in 0..num {
            let next_addr =
                addr.add_no_wrap(i64::from(size) * i64::from(i)).map_err(|e| CmdError::Failed(e.to_string()))?;
            let mut bytes = vec![0u8; size as usize];
            if memory.get_bytes(&next_addr, &mut bytes) != bytes.len() {
                return Err(CmdError::Failed(format!("Unable to read the switch table entry at {next_addr}")));
            }
            let mut unsigned: u64 = 0;
            if big_endian {
                for b in &bytes {
                    unsigned = (unsigned << 8) | u64::from(*b);
                }
            } else {
                for b in bytes.iter().rev() {
                    unsigned = (unsigned << 8) | u64::from(*b);
                }
            }
            let shift = 64 - 8 * size as u32;
            let signed = if shift == 0 { unsigned as i64 } else { ((unsigned << shift) as i64) >> shift };
            let unsigned_offset = (unsigned as i64).wrapping_mul(unit_size);
            let signed_offset = signed.wrapping_mul(unit_size);

            match switch_cases.iter().find(|c| c.offset() == unsigned_offset || c.offset() == signed_offset) {
                Some(found) => addresses.push(found.clone()),
                None => return Ok(None),
            }
        }
        Ok(Some(addresses))
    }

    /// `labelLoadTable`: lays the table the switch target is computed from down as data, with a
    /// `switchdataD_` label.
    fn label_load_table(
        &self,
        program: &ProgramDB,
        load_table: &LoadTable,
        switch_cases: &[Address],
        space: Option<&Arc<dyn Namespace>>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CmdError> {
        let pointers = self.get_pointer_table(program, load_table, switch_cases)?;
        let mut using_pointers = false;

        let table_addr = load_table.get_address();
        let size = load_table.get_size();
        let mut num = load_table.get_num();

        let mut entry_dt = unsigned_data_type_of_size(program, size);
        if pointers.is_some() {
            let default_ptr_size = program.get_language().get_default_space().pointer_size();
            if let Some(first_case) = switch_cases.first() {
                if default_ptr_size == size && default_ptr_size == first_case.space().pointer_size() {
                    // `PointerDataType.getPointer(null, dtmanager)`: unsized, so the listing gives it
                    // the program's pointer size and its name is `pointer`
                    let pointer = PointerDataType::new_with(None::<Arc<dyn DataType>>, -1, None)
                        .map_err(CmdError::Failed)?;
                    entry_dt = Arc::new(pointer);
                    using_pointers = true;
                }
            }
        }
        let full_dt: Arc<dyn DataType> = if num > 1 && self.use_arrays_for_switch_tables {
            let array = crate::program::model::data::array_data_type::ArrayDataType::new(entry_dt, num)
                .map_err(CmdError::Failed)?;
            num = 1;
            Arc::new(array)
        } else {
            entry_dt
        };

        // Create load table data
        for i in 0..num {
            monitor.check_cancelled()?;
            let addr = table_addr.add_wrap(i64::from(i) * i64::from(size));
            if let Some(def_data) = program.defined_data_at(&addr) {
                if !is_undefined_type(def_data.data_type().as_ref()) {
                    continue;
                }
            }
            // `CreateDataCmd(addr, true, dataType)`: conflicting data is cleared; a failure only
            // leaves the entry undefined
            let _ = program.create_data_clearing_conflicts_with_length(&addr, full_dt.clone(), -1);
        }

        // Create pointer table references when unable to apply pointer datatype
        if let (Some(_), false) = (&pointers, using_pointers) {
            let references = program.get_reference_store();
            for i in 0..num {
                monitor.check_cancelled()?;
                let addr = table_addr.add_no_wrap(i64::from(size) * i64::from(i)).map_err(|e| CmdError::Failed(e.to_string()))?;
                let Some(case) = switch_cases.get(i as usize) else {
                    return Err(CmdError::Failed(format!(
                        "Index {i} out of bounds for length {}",
                        switch_cases.len()
                    )));
                };
                let _ = references.write().unwrap_or_else(|p| p.into_inner()).add_memory_reference(
                    addr,
                    case.clone(),
                    RefType::Data,
                    SourceType::Analysis,
                    0,
                );
            }
        }

        let data_name = format!("switchdataD_{}", address_string(table_addr));
        // check if the table is already labeled
        {
            let symbols = program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let existing = symbols.get_symbols(table_addr).map_err(|e| CmdError::Failed(e.to_string()))?;
            if existing.iter().any(|s| s.get_name().starts_with(&data_name)) {
                return Ok(());
            }
        }
        let mut data_name_label = AddLabelCmd::in_global_namespace(table_addr.clone(), data_name, SourceType::Analysis);
        data_name_label.set_namespace(space.cloned());
        data_name_label.apply(program);
        Ok(())
    }
}

impl BackgroundCommand<dyn Program + 'static> for DecompilerSwitchAnalysisCmd {
    fn base(&self) -> &BackgroundCommandBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BackgroundCommandBase {
        &mut self.base
    }

    /// Applies the tables to a [`ProgramDB`]; any other program has nothing to apply them to.
    fn apply_to(&mut self, program: &mut (dyn Program + 'static), monitor: &dyn TaskMonitor) -> bool {
        match program.as_program_db() {
            Some(db) => self.apply(db, monitor),
            None => false,
        }
    }
}

/// `Address.toString()` as Java prints it: at least eight hex digits, and the name of the space
/// unless it is a RAM space.
fn address_string(addr: &Address) -> String {
    addr.format(addr.space().space_type() != AddressSpaceType::Ram, 8)
}

/// `isDefaultCase`: in general, each case target address has an associated case value. A case is
/// default if it is the first case to not have a case value, or has the magic case value. There
/// could be more than one case without a value; nothing relies on there being one.
fn is_default_case(case_values: &[i32], case_index: usize) -> bool {
    case_index == case_values.len() || (case_index < case_values.len() && case_values[case_index] == DEFAULT_CASE_VALUE)
}

/// `Listing.getUndefinedDataAt(address) != null`: the address is in memory and no instruction or
/// defined data contains it.
fn is_undefined_data_at(handles: &ProgramHandles, memory: &Arc<std::sync::RwLock<MemoryMapDB>>, address: &Address) -> bool {
    let in_memory = memory.read().unwrap_or_else(|p| p.into_inner()).contains(address);
    if !in_memory {
        return false;
    }
    let view = handles.lock();
    view.instruction_containing(address).is_none() && view.data_containing(address).is_none()
}

/// `setSwitchTargetContext`: the context that should flow to the target, so that the target
/// instruction disassembles correctly.
fn set_switch_target_context(
    program_context: &mut impl ProgramContext,
    target_start: &Address,
    switch_context: Option<&crate::program::model::lang::register_value::RegisterValue>,
) -> Result<(), crate::program::model::listing::context_change_exception::ContextChangeException> {
    let Some(switch_context) = switch_context else { return Ok(()) };

    // Combine flowed switch context with context register value at case address
    let register: RegisterRef = switch_context.register();
    let mut context = switch_context.clone();
    if let Some(current) = program_context.get_non_default_value(&register, target_start) {
        context = current.combine_values(&context);
    }

    if !context.has_any_value() {
        return Ok(());
    }

    // only store if different than what is already there, which could be a default value
    program_context.set_register_value(target_start, target_start, context)
}

/// `AbstractIntegerDataType.getUnsignedDataType(size, program.getDataTypeManager())`: the unsigned
/// C type of the program's data organization with that size, else the fixed-size unsigned type.
fn unsigned_data_type_of_size(program: &ProgramDB, size: i32) -> Arc<dyn DataType> {
    if (1..=8).contains(&size) {
        if let Some(spec) = program.basic_compiler_spec() {
            let spec: Arc<BasicCompilerSpec> = spec;
            let org = crate::program::model::lang::CompilerSpec::get_data_organization(spec.as_ref());
            if size == org.get_integer_size() {
                return Arc::new(UnsignedIntegerDataType::new(None));
            }
            if size == org.get_short_size() {
                return Arc::new(UnsignedShortDataType::new(None));
            }
            if size == org.get_long_size() {
                return Arc::new(UnsignedLongDataType::with_data_organization(org));
            }
            if size == org.get_long_long_size() {
                return Arc::new(UnsignedLongLongDataType::with_data_organization(org));
            }
        }
    }
    get_unsigned_data_type(size, None)
}

/// `Undefined.isUndefined(DataType)`.
fn is_undefined_type(data_type: &dyn DataType) -> bool {
    if data_type.is_default_data_type() || data_type.is_undefined_type() {
        return true;
    }
    data_type.as_array().is_some_and(|array| {
        let element = array.get_data_type();
        element.is_undefined_type() || element.is_default_data_type()
    })
}

#[cfg(test)]
mod tests;
