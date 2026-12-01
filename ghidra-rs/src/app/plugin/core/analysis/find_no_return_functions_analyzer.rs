//! Port of `ghidra.app.plugin.core.analysis.FindNoReturnFunctionsAnalyzer` ("Non-Returning
//! Functions - Discovered"): as code is disassembled, looks for indications that the function a
//! call goes to does not return, and when enough have been seen marks it no-return.
//!
//! # Method
//!
//! For each call instruction in the added set the analyzer looks at what the call falls through
//! to (`Run::check_non_returning_indicators`): a function defined right after the call, a
//! fall-through into data or undefined bytes, an instruction containing a function entry, a
//! flow-inconsistent reference to the fall-through (a read or write from the calling function, a
//! call), defined data, or (on x86) an `INT3`. A target with indications from
//! [`FindNoReturnFunctionsAnalyzer::OPTION_DEFAULT_EVIDENCE_THRESHOLD`] calls is no-return, and
//! so is a target with fewer whose code only reaches no-return functions
//! (`Run::target_only_calls_no_return`).
//! When some target fell short the detection runs again with the no-return set found so far.
//!
//! Each function found is marked no-return (created first if there is none), its call sites get
//! the `CALL_RETURN` flow override so they no longer fall through, the bodies of the functions
//! calling it are recomputed, and the code that was wrongly disassembled after the calls is
//! cleared and repaired with [`ClearFlowAndRepairCmd`] (never touching protected locations, the
//! no-return functions found, or external entry points).
//!
//! # Rust shape
//!
//! Java keeps `program`, `monitor` and the reason list in fields set at the start of `added` and
//! nulled at its end; here they are the fields of a private `Run` that lives for one call of
//! `added`. Instructions are read through the program's stores ([`Instr`] and the flow view), so
//! no store lock is held across a store write.
//!
//! # Not ported
//!
//! * `hasCallFixupWithFallThrough`: the function store has no call-fixup attribute, so
//!   `Function.getCallFixup()` is always null for its functions and Java's check answers false
//!   for every target. The check is therefore absent.
//! * The `HelpLocation` of the threshold option (the option registry has no help locations to
//!   resolve against).
//! * `NoReturnLocations` is `AddressableRowObject` in Java only for a table chooser the class
//!   never shows; the reasons are collected as [`NoReturnLocation`] values and dropped at the end
//!   of `added`, as Java drops its list.

use crate::app::cmd::function::create_function_cmd::{
    fixup_function_body, function_at, function_containing, function_name, get_function_body_including_functions,
    CreateFunctionCmd, FunctionCmdError,
};
use crate::app::plugin::core::clear::clear_flow_and_repair_cmd::{clear_bad_bookmarks_in_set, ClearFlowAndRepairCmd};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::function::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::{Instr, ProgramHandles};
use crate::program::model::block::SimpleBlockModel;
use crate::program::model::lang::ghidra_language_property_keys::ENABLE_NO_RETURN_ANALYSIS;
use crate::program::model::lang::Language;
use crate::program::model::listing::instruction_record::InstructionView;
use crate::program::model::listing::{bookmark_type, FlowOverride, Program};
use crate::program::model::pcode::OpCode;
use crate::program::model::symbol::{Reference, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::task::{DummyMonitor, TaskMonitor};

/// One reason a function is suspected of not returning. Port of the inner class
/// `NoReturnLocations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoReturnLocation {
    address: Option<Address>,
    why_address: Option<Address>,
    explanation: String,
}

impl NoReturnLocation {
    /// The suspect function's address (`getAddress`); `None` when a call had no flows.
    pub fn address(&self) -> Option<&Address> {
        self.address.as_ref()
    }

    /// Where the evidence is.
    pub fn why_address(&self) -> Option<&Address> {
        self.why_address.as_ref()
    }

    /// What the evidence is.
    pub fn explanation(&self) -> &str {
        &self.explanation
    }
}

/// The analyzer. Port of `FindNoReturnFunctionsAnalyzer`.
pub struct FindNoReturnFunctionsAnalyzer {
    base: AbstractAnalyzerBase,
    evidence_threshold_functions: i32,
    repair_damage_enabled: bool,
    create_bookmarks_enabled: bool,
}

impl FindNoReturnFunctionsAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Non-Returning Functions - Discovered";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "As code is disassembled, discovers indications that functions do not return.  When a threshold of evidence is crossed, functions are marked non-returning.The one-shot analysis action can be used if functions were created while this analyzer was disabled or not present.";
    /// `OPTION_FUNCTION_NONRETURN_THRESHOLD`.
    pub const OPTION_FUNCTION_NONRETURN_THRESHOLD: &'static str = "Function Non-return Threshold";
    const OPTION_DESCRIPTION_FUNCTION_NONRETURN_THRESHOLD: &'static str =
        "Enter the number of indications for a given function before it is considered non-returning.";
    /// `OPTION_DEFAULT_EVIDENCE_THRESHOLD`.
    pub const OPTION_DEFAULT_EVIDENCE_THRESHOLD: i32 = 3;
    /// `OPTION_NAME_REPAIR_DAMAGE`.
    pub const OPTION_NAME_REPAIR_DAMAGE: &'static str = "Repair Flow Damage";
    const OPTION_DESCRIPTION_REPAIR_DAMAGE: &'static str =
        "Signals to repair any flow after a call to found non-returning functions.";
    const OPTION_DEFAULT_REPAIR_DAMAGE_ENABLED: bool = true;
    /// `OPTION_NAME_CREATE_BOOKMARKS`.
    pub const OPTION_NAME_CREATE_BOOKMARKS: &'static str = "Create Analysis Bookmarks";
    const OPTION_DESCRIPTION_CREATE_BOOKMARKS: &'static str =
        "Signals to create an analysis bookmark on each function marked as non-returning.";
    const OPTION_DEFAULT_CREATE_BOOKMARKS_ENABLED: bool = true;
    /// The name of the x86 processor (`X86_NAME`).
    const X86_NAME: &'static str = "x86";

    /// `FindNoReturnFunctionsAnalyzer()`: an instruction analyzer that runs just after
    /// disassembly (`DISASSEMBLY.after().after()`), usable as a one-time analysis.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::InstructionAnalyzer);
        base.set_priority(AnalysisPriority::disassembly().after().after());
        base.set_supports_one_time_analysis(true);
        FindNoReturnFunctionsAnalyzer {
            base,
            evidence_threshold_functions: Self::OPTION_DEFAULT_EVIDENCE_THRESHOLD,
            repair_damage_enabled: Self::OPTION_DEFAULT_REPAIR_DAMAGE_ENABLED,
            create_bookmarks_enabled: Self::OPTION_DEFAULT_CREATE_BOOKMARKS_ENABLED,
        }
    }
}

impl Default for FindNoReturnFunctionsAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for FindNoReturnFunctionsAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// `getDefaultEnablement`: the language's `enableNoReturnAnalysis` property, true unless the
    /// language says otherwise.
    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        match program.as_program_db() {
            Some(db) => db.get_language().get_property_as_boolean(ENABLE_NO_RETURN_ANALYSIS, true),
            None => true,
        }
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_FUNCTION_NONRETURN_THRESHOLD,
            Box::new(Self::OPTION_DEFAULT_EVIDENCE_THRESHOLD),
            None,
            Self::OPTION_DESCRIPTION_FUNCTION_NONRETURN_THRESHOLD,
        );
        options.register_option(
            Self::OPTION_NAME_REPAIR_DAMAGE,
            Box::new(self.repair_damage_enabled),
            None,
            Self::OPTION_DESCRIPTION_REPAIR_DAMAGE,
        );
        options.register_option(
            Self::OPTION_NAME_CREATE_BOOKMARKS,
            Box::new(self.create_bookmarks_enabled),
            None,
            Self::OPTION_DESCRIPTION_CREATE_BOOKMARKS,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.evidence_threshold_functions =
            options.get_int(Self::OPTION_FUNCTION_NONRETURN_THRESHOLD, Self::OPTION_DEFAULT_EVIDENCE_THRESHOLD);
        self.repair_damage_enabled = options.get_boolean(Self::OPTION_NAME_REPAIR_DAMAGE, self.repair_damage_enabled);
        self.create_bookmarks_enabled =
            options.get_boolean(Self::OPTION_NAME_CREATE_BOOKMARKS, self.create_bookmarks_enabled);
    }

    /// Called when a function has been added: looks at the added addresses for calls to
    /// functions that do not return.
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(program) = program.as_program_db() else { return Ok(false) };
        let is_x86 = program.get_language().get_processor().name() == Self::X86_NAME;
        let mut run = Run {
            program,
            monitor,
            handles: ProgramHandles::of(program),
            is_x86,
            evidence_threshold_functions: self.evidence_threshold_functions,
            create_bookmarks_enabled: self.create_bookmarks_enabled,
            reason_list: Vec::new(),
            last_get_next_func_address: None,
            next_function: None,
        };
        monitor.set_message("NoReturn - Finding non-returning functions");

        let mut no_return_set = AddressSet::new();
        let had_other_suspicious_functions = run.detect_no_return(&mut no_return_set, set)?;

        // run again with the new known noReturnSet
        if had_other_suspicious_functions {
            run.detect_no_return(&mut no_return_set, set)?;
        }

        // mark all detected non-returning functions
        let no_returns: Vec<Address> = no_return_set.addresses(true).collect();
        for address in &no_returns {
            monitor.check_cancelled()?;

            run.set_function_non_returning(address);

            monitor.set_message(&format!("NoReturn - Clearing fallthrough at: {address}"));
            run.set_no_fall_thru(address);

            monitor.set_message(&format!("NoReturn - Fixup function bodies for: {address}"));
            run.fix_calling_function_body(address)?;
        }

        // repair the damage for all non-returning functions
        if self.repair_damage_enabled {
            for address in &no_returns {
                let potential_damaged_locations = run.find_potential_damaged_locations(address);
                run.repair_damaged_locations(&potential_damaged_locations, &no_return_set);
            }
        }
        Ok(true)
    }
}

/// The state of one call of `added`: Java's `program`, `monitor`, `reasonList` and the
/// next-function cache.
struct Run<'a> {
    program: &'a ProgramDB,
    monitor: &'a dyn TaskMonitor,
    handles: ProgramHandles,
    is_x86: bool,
    evidence_threshold_functions: i32,
    create_bookmarks_enabled: bool,
    reason_list: Vec<NoReturnLocation>,
    /// The last address used for `getFunctionAfter`.
    last_get_next_func_address: Option<Address>,
    /// The last function found after it.
    next_function: Option<Address>,
}

impl Run<'_> {
    fn reason(&mut self, address: Option<&Address>, why_address: Option<&Address>, explanation: &str) {
        self.reason_list.push(NoReturnLocation {
            address: address.cloned(),
            why_address: why_address.cloned(),
            explanation: explanation.to_string(),
        });
    }

    /// The instruction starting at `addr`.
    fn instruction_at(&self, addr: &Address) -> Option<Instr> {
        self.handles.lock().instruction_at(addr)
    }

    /// `Instruction.getFlows`: the targets of the instruction's flow references other than
    /// indirect ones, none for a lone flow of a `RETURN` override.
    fn flows(&self, instr: &Instr) -> Vec<Address> {
        let view = self.handles.lock();
        let mut flows: Vec<Address> = Vec::new();
        for reference in view.references.flow_references_from(&instr.min) {
            if !reference.reference_type().is_indirect() && !flows.contains(&reference.to_address()) {
                flows.push(reference.to_address());
            }
        }
        if view.listing.record(instr.id).flow_override() == FlowOverride::Return && flows.len() == 1 {
            return Vec::new();
        }
        flows
    }

    fn detect_no_return(
        &mut self,
        no_return_set: &mut AddressSet,
        check_set: &dyn AddressSetView,
    ) -> Result<bool, CancelledException> {
        let mut checked_set = AddressSet::new();
        let mut had_suspicious_functions = false;

        let mut sources: Vec<Address> = Vec::new();
        {
            let view = self.handles.lock();
            let mut ranges = check_set.address_ranges();
            while let Some(range) = ranges.next() {
                sources.extend(view.references.source_addresses(range.min_address(), range.max_address()).cloned());
            }
        }
        for address in sources {
            self.monitor.check_cancelled()?;

            // instruction may have already been checked from a non-returning call
            if checked_set.contains(&address) {
                continue;
            }
            checked_set.add_address(&address);

            // get the instruction there
            let Some(inst) = self.instruction_at(&address) else { continue };

            // if not a call, or has no fallthru
            if !inst.flow_type.is_call() || !inst.flow_type.has_fallthrough() {
                continue;
            }

            // check for indications the called instruction doesn't return
            if !self.check_non_returning_indicators(&inst)? {
                continue;
            }

            // detected a calling issue, check other instructions calling the same place
            let Some(flows) = self.get_all_flows(&inst) else { continue };
            for target in flows {
                let mut count = 1;
                let references_to = self.handles.lock().references_to(&target);
                for reference in references_to {
                    if !reference.reference_type().is_call() {
                        continue;
                    }

                    let from_address = reference.from_address();
                    if checked_set.contains(&from_address) {
                        continue;
                    }
                    checked_set.add_address(&from_address);

                    // call is already on the list
                    // done here so all other calls don't get re-checked
                    if no_return_set.contains(&target) {
                        continue;
                    }
                    let Some(oinst) = self.instruction_at(&from_address) else { continue };
                    if !self.check_non_returning_indicators(&oinst)? {
                        continue;
                    }

                    // add one to count, if passes threshold, tag as non-returning
                    count += 1;
                    if count >= self.evidence_threshold_functions {
                        no_return_set.add_address(&target);
                        break;
                    }
                }

                // was suspicious, but evidence didn't pass threshold
                if count < self.evidence_threshold_functions {
                    // if function only calls non-returning functions
                    if self.target_only_calls_no_return(&target, no_return_set)? {
                        self.reason(Some(&target), None, "Calls only non-returing function");
                        no_return_set.add_address(&target);
                        continue;
                    }
                    had_suspicious_functions = true;
                }
            }
        }
        Ok(had_suspicious_functions)
    }

    fn target_only_calls_no_return(
        &self,
        target: &Address,
        no_return_set: &AddressSet,
    ) -> Result<bool, CancelledException> {
        let model = SimpleBlockModel::new(self.program);

        // follow the flow of the instructions
        // if hit return, then no good
        // if hit call, check noReturn, if is stop following
        // if hit place that is called, then stop, and return no-good
        let mut todo: Vec<Address> = vec![target.clone()];
        let mut visited = AddressSet::new();
        let mut hit_no_return = false;

        while let Some(block_addr) = todo.pop() {
            let Some(block) = model.code_block_at(&block_addr, self.monitor)? else { return Ok(false) };
            if visited.contains(&block_addr) {
                continue;
            }
            visited.add_address(&block_addr);

            let flow_type = model.flow_type(&block);
            // terminal block and not a Call_Return that must be checked
            if flow_type.is_terminal() && !flow_type.is_call() {
                return Ok(false);
            }

            // if target has a call to it, then can't tell, but suspect...
            // add all destinations to todo
            let destinations = model.destinations(&block, self.monitor)?;

            // no destinations
            if destinations.is_empty() {
                return Ok(false);
            }
            for dest_ref in destinations {
                let dest_addr = dest_ref.reference;
                let dest_flow_type = dest_ref.flow_type;

                // check call or jump to non-returning destination
                if dest_flow_type.is_call() || dest_flow_type.is_jump() {
                    // check target
                    // if non-Return, set-hit no return, and continue;
                    if no_return_set.contains(&dest_addr) {
                        hit_no_return = true;
                        continue;
                    }
                    let func = function_at(self.program, &dest_addr);
                    if func.as_ref().is_some_and(|f| self.has_no_return(f.id())) {
                        hit_no_return = true;
                        continue;
                    }
                    // hit terminal with returning call (could be a JUMP as well)
                    if flow_type.is_terminal() && (dest_flow_type.is_call() || func.is_some()) {
                        return Ok(false);
                    }
                }
                if dest_flow_type.is_call() {
                    continue;
                }
                // indirect flows are not part of the function
                if dest_flow_type.is_indirect() {
                    continue;
                }
                todo.push(dest_addr);
            }
        }

        Ok(hit_no_return)
    }

    /// `Function.hasNoReturn`: a thunk answers for the function it thunks.
    fn has_no_return(&self, id: FunctionId) -> bool {
        self.program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).has_no_return(id)
    }

    /// Check for issues around a calling instruction that indicate the called function may not
    /// return. Example issues: calls refs right after, bad instruction, data after, data ref
    /// after.
    fn check_non_returning_indicators(&mut self, call_inst: &Instr) -> Result<bool, CancelledException> {
        // check the address the instruction will return to
        let mut fall_thru = call_inst.fall_through.clone();

        let calling_func = function_containing(self.program, &call_inst.min).map(|f| f.id());

        let flows = self.flows(call_inst);
        let target = flows.first().cloned();

        // get the address of the next function after this instruction
        let next_func_addr = self.get_function_after(fall_thru.as_ref());

        while let Some(current) = fall_thru {
            /* check for a function after this call */
            if next_func_addr.as_ref() == Some(&current) {
                self.reason(target.as_ref(), Some(&current), "Function defined after call");
                return Ok(true);
            }
            /* code block model detects flow into data */
            let Some(instr) = self.instruction_at(&current) else {
                self.reason(target.as_ref(), Some(&call_inst.min), "Falls into data after call");
                return Ok(true);
            };

            /* check for codeblock containing a function */
            if next_func_addr.as_ref().is_some_and(|f| *f >= instr.min && *f <= instr.max) {
                self.reason(target.as_ref(), Some(&current), "Function defined in instruction after call");
                return Ok(true);
            }

            // check for inconsistent (data/call) references at fallthru after call
            if self.has_inconsistent_refs_to(&current, calling_func, target.as_ref()) {
                return Ok(true);
            }

            // check for defined data after
            if self.handles.lock().data_at(&current).is_some() {
                self.reason(target.as_ref(), Some(&current), "Data after call");
                return Ok(true);
            }

            // on x86 INT3 after a call indicates a non-returning call from alignment padding
            if self.is_x86 && self.mnemonic_of_instruction_containing(&current).is_some_and(|m| m == "INT3") {
                self.reason(target.as_ref(), Some(&current), "INT3 interrupt after call");
                return Ok(true);
            }

            // get the next instruction in fallthru chain
            fall_thru = if instr.flow_type.is_fallthrough() { instr.fall_through.clone() } else { None };
        }
        Ok(false)
    }

    /// The mnemonic of the instruction containing `addr`.
    fn mnemonic_of_instruction_containing(&self, addr: &Address) -> Option<String> {
        let view = self.handles.lock();
        let instr = view.instruction_containing(addr)?;
        let snapshot = view.listing.snapshot(instr.id, &**self.handles.memory());
        Some(InstructionView::new(view.listing.record(instr.id), &snapshot).mnemonic())
    }

    /// Get all flows that have already been added to instruction. If there are none and this is
    /// an indirect call, get the function at the end of the read.
    fn get_all_flows(&self, call_inst: &Instr) -> Option<Vec<Address>> {
        let flows = self.flows(call_inst);
        if !flows.is_empty() {
            return Some(flows);
        }
        if !call_inst.flow_type.is_call() || !call_inst.flow_type.is_indirect() {
            return Some(flows);
        }
        // if haven't found any flows yet, check for a read of a location that refers
        // to a function.
        let references_from = self.handles.lock().references_from(&call_inst.min);
        for reference in references_from {
            if reference.reference_type().is_read() && function_at(self.program, &reference.to_address()).is_some() {
                return Some(vec![reference.to_address()]);
            }
        }
        Some(flows)
    }

    /// Whether `addr` has inconsistent (data/call) references to it; records the reason.
    fn has_inconsistent_refs_to(&mut self, addr: &Address, calling_func: Option<FunctionId>, called_addr: Option<&Address>) -> bool {
        let references_to = self.handles.lock().references_to(addr);
        for reference in references_to {
            let ref_type = reference.reference_type();
            if ref_type.is_read() || ref_type.is_write() {
                // Check function the reference is coming from is the same function as the call
                // is in. This is a better indicator of non-returning. Random references from
                // another function could be bad disassembly or references. This is especially
                // true if there is only one example for a calling reference.
                if let Some(calling_func) = calling_func {
                    let from_address = reference.from_address();
                    let function = function_containing(self.program, &from_address).map(|f| f.id());
                    // The reference must come from an address within this function before this
                    // the function call (reference fromAddress); this should get rid of
                    // considering spurious/bad data references from other functions
                    if from_address < *addr && function == Some(calling_func) {
                        self.reason(called_addr, Some(&reference.to_address()), "Data Reference from same function after call");
                        return true;
                    }
                } else {
                    // only consider references after call if the call location is not in a function
                    self.reason(called_addr, Some(&reference.to_address()), "Data Reference after call");
                    return true;
                }
            }
            if ref_type.is_call() {
                self.reason(called_addr, Some(&reference.to_address()), "Call Reference after call");
                return true;
            }
        }
        false
    }

    /// Get the next defined function after the current address.
    ///
    /// Saves the returned function along with the address: the next function is valid for any
    /// call for addresses from `last_get_next_func_address` to it, which avoids a function
    /// store search.
    fn get_function_after(&mut self, addr: Option<&Address>) -> Option<Address> {
        let addr = addr?;
        if let Some(last) = &self.last_get_next_func_address {
            if addr >= last {
                match &self.next_function {
                    None => return None,
                    Some(next) if addr <= next => return Some(next.clone()),
                    Some(_) => {}
                }
            }
        }
        let next = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            let next = functions.functions_at_or_after(addr).find(|f| !f.is_external()).map(|f| f.entry().clone());
            next
        };
        self.next_function = next.clone();
        self.last_get_next_func_address = Some(addr.clone());
        next
    }

    /// Set the function at `entry` to non-returning, creating it if there is none.
    fn set_function_non_returning(&self, entry: &Address) {
        let function = match function_at(self.program, entry) {
            Some(function) => function,
            None => {
                CreateFunctionCmd::for_entry(entry.clone()).apply(self.program, &DummyMonitor);
                let Some(function) = function_at(self.program, entry) else { return };
                function
            }
        };
        self.program.get_function_store().write().unwrap_or_else(|p| p.into_inner()).set_no_return(function.id(), true);
    }

    /// Set calls to the entry point to non-returning calls.
    fn set_no_fall_thru(&self, entry: &Address) {
        // the references are copied out first: the store locks must not be held while the flow
        // override rewrites references
        let references_to = self.handles.lock().references_to(entry);
        for reference in references_to {
            if !reference.reference_type().is_call() {
                continue;
            }
            let Some(instr) = self.instruction_at(&reference.from_address()) else { continue };
            if instr.fall_through.is_some() {
                // an instruction was just found at the address, so the override cannot fail
                let _ = self.program.set_flow_override(&instr.min, FlowOverride::CallReturn);
            }
        }
    }

    /// Bookmarks the function and recomputes the bodies of the functions that call it, which no
    /// longer run on after the call.
    fn fix_calling_function_body(&self, entry: &Address) -> Result<(), CancelledException> {
        if self.create_bookmarks_enabled {
            self.program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                entry,
                bookmark_type::ANALYSIS,
                "Non-Returning Function",
                "Non-Returning Function Found",
            );
        }
        let mut fixed_set = AddressSet::new();

        let references_to = self.handles.lock().references_to(entry);
        for reference in references_to {
            if !reference.reference_type().is_call() {
                continue;
            }
            let from_addr = reference.from_address();

            // don't fixup already fixed locations
            if fixed_set.contains(&from_addr) {
                continue;
            }
            let Some(fix_func) = function_containing(self.program, &from_addr) else { continue };
            let old_body = fix_func.body().clone();

            let new_body = get_function_body_including_functions(self.program, fix_func.entry());
            if old_body == new_body {
                fixed_set.add_set(&new_body);
                continue;
            }
            match fixup_function_body(self.program, Some(fix_func.id()), self.monitor) {
                Err(FunctionCmdError::Cancelled(e)) => return Err(e),
                Ok(_) | Err(_) => {}
            }
            if let Some(new_func) = function_containing(self.program, &from_addr) {
                fixed_set.add_set(new_func.body());
            }
        }
        Ok(())
    }

    /// Finds the locations of potential damage from calls to the non-returning function at
    /// `entry`. A cancel here implies that the entire analysis has been cancelled.
    fn find_potential_damaged_locations(&mut self, entry: &Address) -> AddressSet {
        let name = function_at(self.program, entry)
            .and_then(|f| function_name(self.program, f.id()))
            .unwrap_or_else(|| entry.to_string());

        self.monitor.set_message(&format!("NoReturn - Clearing and repairing flows for: {name}"));
        self.find_repair_locations(entry).unwrap_or_default()
    }

    /// Find locations that need repairing. The locations returned are only the start of a flow
    /// that occurs after a call to a non-returning function.
    fn find_repair_locations(&mut self, entry: &Address) -> Result<AddressSet, CancelledException> {
        let mut clear_inst_set = AddressSet::new();
        let mut clear_data_set = AddressSet::new();

        let references_to = self.handles.lock().references_to(entry);
        for reference in references_to {
            if !reference.reference_type().is_call() {
                continue;
            }
            let from_addr = reference.from_address();
            let Some(instr) = self.instruction_at(&from_addr) else { continue };
            let mut fallthru_addr = instr.fall_through.clone();
            if fallthru_addr.is_none() {
                fallthru_addr = instr.min.add_no_wrap(i64::from(self.default_fall_through_offset(&instr))).ok();
            }
            let Some(fallthru_addr) = fallthru_addr else { continue };

            // never add in the entry point that is being marked no return
            if fallthru_addr == *entry {
                continue;
            }

            // if location right below is an entry point, don't clear it
            let check_addr = self.skip_nops(&fallthru_addr);
            if self.is_external_entry_point(&check_addr) || self.is_external_entry_point(&fallthru_addr) {
                continue;
            }

            if !self.has_flow_ref_into(&fallthru_addr) && !self.has_flow_ref_into(&check_addr) {
                if self.instruction_at(&fallthru_addr).is_some() {
                    clear_inst_set.add_address(&fallthru_addr);
                } else {
                    clear_data_set.add_address(&fallthru_addr);
                }
            }
        }

        if !clear_data_set.is_empty() {
            // entries that are data should not be cleared, only possible bookmarks
            clear_bad_bookmarks_in_set(self.program, &clear_data_set, self.monitor)?;
        }

        Ok(clear_inst_set)
    }

    /// `Instruction.getDefaultFallThroughOffset`.
    fn default_fall_through_offset(&self, instr: &Instr) -> i32 {
        let view = self.handles.lock();
        let snapshot = view.listing.snapshot(instr.id, &**self.handles.memory());
        InstructionView::new(view.listing.record(instr.id), &snapshot).default_fall_through_offset()
    }

    fn is_external_entry_point(&self, addr: &Address) -> bool {
        let symbols = self.program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        symbols.is_external_entry_point(addr).unwrap_or(false)
    }

    fn has_flow_ref_into(&self, addr: &Address) -> bool {
        // check the flows into the next instruction
        self.handles.lock().references_to(addr).iter().any(|r| r.reference_type().is_flow())
    }

    /// Skips over up to 16 instructions that do nothing (no flow other than the fall-through, no
    /// loads, stores, user ops or segment ops, and no writes to anything but unique space).
    fn skip_nops(&self, start: &Address) -> Address {
        let mut addr = start.clone();
        let mut count = 0;
        while count < 16 {
            let view = self.handles.lock();
            let Some(instruction_at) = view.instruction_at(&addr) else { return addr };

            // any flow breaks
            if !instruction_at.flow_type.is_fallthrough() {
                return addr;
            }

            // instruction has PCODE, might not be a NOP
            let snapshot = view.listing.snapshot(instruction_at.id, &**self.handles.memory());
            let pcode = InstructionView::new(view.listing.record(instruction_at.id), &snapshot).pcode(None);
            // must do an operation, or assign to non-unique
            for op in &pcode {
                if matches!(op.opcode, OpCode::Load | OpCode::Store | OpCode::CallOther | OpCode::SegmentOp) {
                    return addr;
                }
                if op.output.as_ref().is_some_and(|output| !output.is_unique()) {
                    return addr;
                }
            }

            match instruction_at.fall_through {
                Some(next) => addr = next,
                // this shouldn't happen, to have no fallthru, you should have flow, but could be override
                None => return instruction_at.min,
            }
            count += 1;
        }
        addr
    }

    /// Repairs the damaged locations: clears the flow from them and repairs what is left, never
    /// clearing a protected location or one of the no-return functions found.
    fn repair_damaged_locations(&self, clear_inst_set: &AddressSet, protected_locations: &AddressSet) {
        if clear_inst_set.is_empty() {
            return;
        }
        let protected_set = self.program.analysis_protected_locations().union(protected_locations);

        // entries including data flow referenced from instructions will be repaired
        let mut cmd =
            ClearFlowAndRepairCmd::with_protected(clear_inst_set.clone(), Some(protected_set), true, false, true);
        cmd.apply(self.program, self.monitor);
    }
}

#[cfg(test)]
mod tests;

