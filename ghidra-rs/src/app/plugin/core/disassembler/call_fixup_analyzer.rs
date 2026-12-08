//! Port of the no-return half of `ghidra.app.plugin.core.disassembler.CallFixupAnalyzer`
//! ("Call-Fixup Installer"): for each function added that does not return -- including the
//! functions that thunk it, such as a PLT stub of an imported `exit` -- the calls to it stop
//! falling through. Their instructions get the `CALL_RETURN` flow override, the bodies of the
//! functions containing them are recomputed, and the code wrongly disassembled after the calls is
//! cleared and repaired (never touching protected locations or external entry points).
//!
//! This matters for ordering: a function whose code ends in a call to a PLT stub is disassembled
//! before the stub is known to be a thunk of a no-return import, so its flow runs on into
//! whatever follows. This analyzer, running right after disassembly, repairs that once the stub
//! is a function.
//!
//! The same code runs as [`CallFixupChangeAnalyzer`] when a function's modifiers change; there the
//! set is the entry points of the changed functions, an external one among them: the
//! no-return flag `NoReturnFunctionAnalyzer` puts on an external function (`longjmp`) reaches the
//! calls made through its import-table pointer.
//!
//! The call-fixup half is ported too: the compiler spec's `<callfixup>` targets name the functions that
//! get a call-fixup (`getTargetFixupMap`, `getCallFixupNameForFunction`, `Function.setCallFixup`), and a
//! fixup whose payload does not fall through repairs its call sites like a no-return function.
//!
//! # Not ported
//!
//! * `analysisMgr.functionDefined` / `codeDefined` / `blockAdded` for the repaired locations: the
//!   analyzer cannot reach the manager; what it changes in the program is reported to the manager
//!   through the program's own change tracking, as for the other ported analyzers.
//! * The `SubMonitor` status-message decoration.

use std::collections::{HashMap, HashSet};

use crate::program::model::lang::compiler_spec::CompilerSpec as _;
use crate::program::model::lang::inject_payload::{InjectPayload as _, CALLFIXUP_TYPE};
use crate::program::model::lang::inject_payload_callfixup::InjectPayloadCallfixupImpl;

use crate::app::cmd::function::create_function_cmd::{fixup_function_body, function_containing};
use crate::app::plugin::core::clear::clear_flow_and_repair_cmd::{clear_bad_bookmarks_in_set, ClearFlowAndRepairCmd};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::database::function::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::{Instr, ProgramHandles};
use crate::program::model::listing::instruction_record::InstructionView;
use crate::program::model::listing::{bookmark_type, FlowOverride, Program};
use crate::program::model::symbol::{Reference, SourceType, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Port of `CallFixupAnalyzer`; see the module docs for what is left out.
pub struct CallFixupAnalyzer {
    base: AbstractAnalyzerBase,
}

impl CallFixupAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Call-Fixup Installer";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str =
        "Finds and installs callfixups (functions that are replaced by pcode injection) for non-returning functions.";

    /// `CallFixupAnalyzer()`: a function analyzer, enabled by default, that runs just after
    /// disassembly (`DISASSEMBLY.after()`) and can be a one-time analysis.
    pub fn new() -> Self {
        Self::with_type(Self::NAME, AnalyzerType::FunctionAnalyzer, true)
    }

    /// `CallFixupAnalyzer(String, AnalyzerType, boolean)`: the analyzer under another trigger.
    fn with_type(name: &str, analyzer_type: AnalyzerType, supports_one_time_analysis: bool) -> Self {
        let mut base = AbstractAnalyzerBase::new(name, Self::DESCRIPTION, analyzer_type);
        base.set_priority(AnalysisPriority::disassembly().after());
        base.set_default_enablement(true);
        if supports_one_time_analysis {
            base.set_supports_one_time_analysis(true);
        }
        CallFixupAnalyzer { base }
    }
}

/// Port of `CallFixupChangeAnalyzer`: the same analyzer, run when the modifiers of a function
/// change (a function newly marked no-return, a thunk made, ...) rather than when a function is
/// defined. The set it is given holds the entry points of the functions that changed -- an
/// external function's among them, which is how a call through the import table to an external
/// no-return function stops falling through. It cannot be a one-time analysis.
pub struct CallFixupChangeAnalyzer {
    inner: CallFixupAnalyzer,
}

impl CallFixupChangeAnalyzer {
    /// `CallFixupChangeAnalyzer.NAME`: the same name as [`CallFixupAnalyzer::NAME`].
    pub const NAME: &'static str = CallFixupAnalyzer::NAME;

    /// `CallFixupChangeAnalyzer()`: a function-modifiers analyzer.
    pub fn new() -> Self {
        CallFixupChangeAnalyzer {
            inner: CallFixupAnalyzer::with_type(Self::NAME, AnalyzerType::FunctionModifiersAnalyzer, false),
        }
    }
}

impl Default for CallFixupChangeAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for CallFixupChangeAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.inner.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.inner.base
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        self.inner.added(program, set, monitor, log)
    }
}

impl Default for CallFixupAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for CallFixupAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(program) = program.as_program_db() else { return Ok(false) };
        let run = Run { program, monitor, handles: ProgramHandles::of(program) };

        // all locations calling a no-return function that were fixed
        let mut repaired_call_locations = AddressSet::new();
        // locations that should be protected from the clearing of fallout
        let mut protected_locs = AddressSet::new();

        let functions: Vec<(FunctionId, Address)> = {
            let store = program.get_function_store();
            let store = store.read().unwrap_or_else(|p| p.into_inner());
            // `getFunctions(set, true)`: the functions of the set, memory functions first and then
            // the external ones (their entry points are in the external space, which sorts last)
            store
                .functions()
                .chain(store.external_functions())
                .filter(|f| set.contains(f.entry()))
                .map(|f| (f.id(), f.entry().clone()))
                .collect()
        };
        let target_fixup_map = target_fixup_map(program);
        for (id, entry) in functions {
            monitor.check_cancelled()?;

            // if there is a callfixup for the function, set it
            let name = crate::app::cmd::function::create_function_cmd::function_name(program, id).unwrap_or_default();
            let fixup_name = call_fixup_name_for_function(&target_fixup_map, &name);
            let (call_fixup_applied, no_return) = {
                let store = program.get_function_store();
                let mut store = store.write().unwrap_or_else(|p| p.into_inner());
                if let Some(fixup_name) = &fixup_name {
                    if store.call_fixup(id).is_none() {
                        store.set_call_fixup(id, Some(fixup_name));
                    }
                }
                (store.call_fixup(id).map(str::to_string), store.has_no_return(id))
            };

            // if this function has a call fixup, even if we didn't apply it, assume something has changed!
            let must_fix = no_return || call_fixup_applied.as_deref().is_some_and(|name| !name.is_empty());
            if !must_fix {
                continue;
            }
            let mut is_fall_thru = true;
            if let Some(spec) = program.basic_compiler_spec() {
                if let Some(call_fixup) =
                    spec.get_pcode_inject_library().get_payload(CALLFIXUP_TYPE, call_fixup_applied.as_deref())
                {
                    is_fall_thru = call_fixup.is_fall_thru();
                }
            }
            if no_return {
                is_fall_thru = false;
            }
            if is_fall_thru {
                continue;
            }
            // must ensure that calls through thunks are also fixed-up
            let mut function_addresses = AddressSet::new();
            function_addresses.add_address(&entry);
            run.add_in_thunked_functions_to_list(set, id, &mut function_addresses);

            for function_addr in function_addresses.addresses(true) {
                protected_locs.add_address(&function_addr);
                let fixed = run.repair_locations_for_non_returning_function(id, &function_addr)?;
                repaired_call_locations.add_set(&fixed);
            }
        }

        // identified the locations, now fix them, adding in any locations that have been
        // protected from clearing for this analysis run
        protected_locs.add_set(&program.analysis_protected_locations());
        run.clear_and_repair_flows(&repaired_call_locations, &protected_locs)?;
        Ok(true)
    }
}

/// `getTargetFixupMap`: the name of the call-fixup of the compiler spec that each of its target
/// function names triggers.
fn target_fixup_map(program: &ProgramDB) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(spec) = program.basic_compiler_spec() else { return map };
    let library = spec.get_pcode_inject_library();
    for fixup_name in library.get_call_fixup_names() {
        let Some(payload) = library.get_sleigh_payload(CALLFIXUP_TYPE, &fixup_name) else { continue };
        if let Some(call_fixup) = payload.as_any().downcast_ref::<InjectPayloadCallfixupImpl>() {
            for target in call_fixup.get_targets() {
                map.insert(target, fixup_name.clone());
            }
        }
    }
    map
}

/// `getCallFixupNameForFunction`: the call-fixup for a function name, which may have lost one or two
/// leading underscores, or have a library-ID conflict prefix (a bit of a hack, as in Java).
fn call_fixup_name_for_function(target_fixup_map: &HashMap<String, String>, function_name: &str) -> Option<String> {
    let name = if function_name.starts_with("libID_conflict_") {
        function_name.replace("libID_conflict_", "")
    } else {
        function_name.to_string()
    };
    target_fixup_map
        .get(&name)
        .or_else(|| target_fixup_map.get(&format!("_{name}")))
        .or_else(|| target_fixup_map.get(&format!("__{name}")))
        .cloned()
}

/// The state of one call of `added`: Java's `program` and `monitor`.
struct Run<'a> {
    program: &'a ProgramDB,
    monitor: &'a dyn TaskMonitor,
    handles: ProgramHandles,
}

impl Run<'_> {
    /// `addInThunkedFunctionsToList`: the entry points of the functions that thunk `function`
    /// (first hop), and of the ones that thunk those, other than those within `initial_set`.
    fn add_in_thunked_functions_to_list(
        &self,
        initial_set: &dyn AddressSetView,
        function: FunctionId,
        function_addresses: &mut AddressSet,
    ) {
        let thunks: Vec<(FunctionId, Address)> = {
            let store = self.program.get_function_store();
            let store = store.read().unwrap_or_else(|p| p.into_inner());
            store.functions().filter(|f| f.thunk_target() == Some(function)).map(|f| (f.id(), f.entry().clone())).collect()
        };
        for (thunking, addr) in thunks {
            if initial_set.contains(&addr) {
                continue; // only add thunk if not contained within the initial added set
            }
            // just in case, so we don't get into recursion
            if function_addresses.contains(&addr) {
                continue;
            }
            function_addresses.add_address(&addr);
            self.add_in_thunked_functions_to_list(initial_set, thunking, function_addresses);
        }
    }

    /// `repairLocationsForNonReturningFunction`: the call locations of the function at `entry`
    /// that no longer fall through, with the bodies of the functions containing them fixed. A
    /// cancel is the whole analysis's cancel, so it propagates.
    fn repair_locations_for_non_returning_function(
        &self,
        func: FunctionId,
        entry: &Address,
    ) -> Result<AddressSet, CancelledException> {
        let name = crate::app::cmd::function::create_function_cmd::function_name(self.program, func).unwrap_or_default();
        self.monitor.set_message(&format!("Clearing fallthrough for: {name}"));
        let fixed_call_locations = self.set_no_fall_thru(entry);
        if fixed_call_locations.is_empty() {
            return Ok(fixed_call_locations);
        }
        self.monitor.set_message(&format!("Fixup function bodies for: {name}"));
        self.fix_calling_function_body(&fixed_call_locations)?;
        Ok(fixed_call_locations)
    }

    /// `setNoFallThru`: sets all locations that call the function at `entry` to be non-returning
    /// calls, returning those that no longer have a fall-through.
    fn set_no_fall_thru(&self, entry: &Address) -> AddressSet {
        let mut called_locations = AddressSet::new();
        // the references are copied out first: the store locks must not be held while the flow
        // override rewrites references
        let references_to = self.handles.lock().references_to(entry);
        for reference in references_to {
            if !reference.reference_type().is_call() {
                continue;
            }
            let Some(instr) = self.instruction_at(&reference.from_address()) else { continue };
            if instr.fall_through.is_none() {
                continue;
            }
            if self.flow_override_of(&instr) == FlowOverride::CallReturn {
                continue;
            }
            // an instruction was just found at the address, so the override cannot fail
            let _ = self.program.set_flow_override(&instr.min, FlowOverride::CallReturn);
            // some overridden flows, like conditional call, keep their fall-through; no need to
            // fix these locations
            if self.instruction_at(&instr.min).is_some_and(|i| i.flow_type.has_fallthrough()) {
                continue;
            }
            called_locations.add_address(&instr.min);
        }
        called_locations
    }

    /// `fixCallingFunctionBody`: recomputes the body of every function containing one of
    /// `call_locations`, whose flow no longer runs on past the call.
    fn fix_calling_function_body(&self, call_locations: &AddressSet) -> Result<(), CancelledException> {
        let mut fixed_set = AddressSet::new();
        for from_addr in call_locations.addresses(true) {
            self.monitor.check_cancelled()?;
            // don't fixup already fixed locations
            if fixed_set.contains(&from_addr) {
                continue;
            }
            let Some(fix_func) = function_containing(self.program, &from_addr) else { continue };

            // any function could have an internal call to a non-returning function: the internal
            // flows changed, so the body is recomputed
            match fixup_function_body(self.program, Some(fix_func.id()), self.monitor) {
                Err(crate::app::cmd::function::create_function_cmd::FunctionCmdError::Cancelled(e)) => return Err(e),
                Ok(_) | Err(_) => {}
            }
            if let Some(new_func) = function_containing(self.program, &from_addr) {
                fixed_set.add_set(new_func.body());
            }
        }
        Ok(())
    }

    /// `clearAndRepairFlows`: clears the code the repaired calls used to fall through into, and
    /// repairs what that code led to.
    fn clear_and_repair_flows(
        &self,
        repaired_call_locations: &AddressSet,
        protected_locs: &AddressSet,
    ) -> Result<(), CancelledException> {
        if repaired_call_locations.is_empty() {
            return Ok(());
        }
        self.monitor.set_message("Clearing and repairing flows");
        let mut clear_inst_set = AddressSet::new();
        let mut clear_data_set = AddressSet::new();
        let mut seen: HashSet<Address> = HashSet::new();

        for from_addr in repaired_call_locations.addresses(true) {
            self.monitor.check_cancelled()?;
            let Some(instr) = self.instruction_at(&from_addr) else { continue };
            let mut fallthru_addr = instr.fall_through.clone();
            if fallthru_addr.is_none() {
                fallthru_addr = instr.min.add_no_wrap(i64::from(self.default_fall_through_offset(&instr))).ok();
            }
            let Some(fallthru_addr) = fallthru_addr else { continue };
            if !seen.insert(fallthru_addr.clone()) {
                continue;
            }
            // if the location right below is an entry point, don't clear it
            if self.is_external_entry_point(&fallthru_addr) {
                continue;
            }
            // if there is a non-default function below, don't clear
            if self.non_default_function_at(&fallthru_addr) {
                continue;
            }
            if !self.has_flow_ref_into(&fallthru_addr) {
                if self.instruction_at(&fallthru_addr).is_some() {
                    clear_inst_set.add_address(&fallthru_addr);
                } else {
                    clear_data_set.add_address(&fallthru_addr);
                }
            }
        }

        self.program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).remove_bookmarks_in_set(
            repaired_call_locations,
            Some(bookmark_type::ERROR),
            None,
            self.monitor,
        )?;

        if !clear_inst_set.is_empty() {
            // entries including data flow referenced from instructions will be repaired
            let protect = repaired_call_locations.union(protected_locs);
            let mut cmd =
                ClearFlowAndRepairCmd::with_protected(clear_inst_set, Some(protect), true, false, true);
            cmd.apply(self.program, self.monitor);
        }
        if !clear_data_set.is_empty() {
            // entries that are data should not be cleared, only possible bookmarks
            clear_bad_bookmarks_in_set(self.program, &clear_data_set, self.monitor)?;
        }
        Ok(())
    }

    fn instruction_at(&self, addr: &Address) -> Option<Instr> {
        self.handles.lock().instruction_at(addr)
    }

    fn flow_override_of(&self, instr: &Instr) -> FlowOverride {
        self.handles.lock().listing.record(instr.id).flow_override()
    }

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

    /// Whether a function whose symbol is not `DEFAULT` starts at `addr`.
    fn non_default_function_at(&self, addr: &Address) -> bool {
        let store = self.program.get_function_store();
        let store = store.read().unwrap_or_else(|p| p.into_inner());
        let Some(function) = store.function_at(addr) else { return false };
        let symbols = self.program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        function
            .symbol_id()
            .and_then(|id| SymbolTable::get_symbol(&*symbols, id).ok().flatten())
            .is_some_and(|s| s.get_source() != SourceType::Default)
    }

    /// `hasFlowRefInto`: whether a flow reference ends at `addr`.
    fn has_flow_ref_into(&self, addr: &Address) -> bool {
        self.handles.lock().references_to(addr).iter().any(|r| r.reference_type().is_flow())
    }
}

#[cfg(test)]
mod tests;
