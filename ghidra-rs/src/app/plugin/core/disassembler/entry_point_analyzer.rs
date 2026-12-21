//! Port of `ghidra.app.plugin.core.disassembler.EntryPointAnalyzer` ("Disassemble Entry Points"):
//! disassembles the entry points and code labels of newly added memory, and creates functions at
//! external entry points.
//!
//! # What `added` does
//!
//! 1. Restricts the added set to executable memory (when the program has any).
//! 2. Finds placeholder functions (a function whose body is one address) in the set: those with no
//!    code are disassembled first, and those with a one-address body have their bodies recomputed
//!    afterwards (`findDummyFunctions`, `fixDummyFunctionBodies`).
//! 3. Collects the label symbols in the set and the external entry points that have no symbol of
//!    their own, and disassembles from them (`addCodeSymbolsToSet`, `addExternalSymbolsToSet`,
//!    `doDisassembly`).
//! 4. Creates a function at each disassembled external entry point not already inside a function.
//!
//! # Suspect entry points
//!
//! A label that is not an external entry point is disassembled only if
//! [`PseudoDisassembler`] finds a valid subroutine there (`moveSuspectSymbolsToDoLaterSet`,
//! `checkDoLaterSet`, `processDoLaterSet`); with a single external entry point there is nothing to
//! doubt. As in Java, the doubted labels are put off (`processDoLaterSet`) with a one-time analysis
//! at `REFERENCE_ANALYSIS.before()`, after the code analyzers (the decompiler switch analysis among
//! them) have run over what the entry points reached: a function nothing calls is disassembled
//! only then. An analyzer here is not handed the manager, so the request travels on the program
//! ([`ProgramDB::request_analysis`]).
//!
//! # Not ported
//!
//! * The relocation check of `checkDoLaterSet` (a program has no relocation table here), and the language-defined
//!   entry points of `isLanguageDefinedEntry`/`layDownCodePointer` (processors whose pspec lists
//!   code pointers as default symbols).
//! * Telling the manager what was disassembled (`codeDefined`): the program's store records the
//!   code it creates and the manager reads that journal.

use std::collections::BTreeSet;

use crate::app::cmd::function::create_function_cmd::{
    fixup_function_body, function_at, function_containing, CreateFunctionCmd,
};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::pseudo_disassembler::PseudoDisassembler;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::program_db::{DeferredAnalysis, ProgramDB};
use crate::program::disassemble::disassembler::Disassembler;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::listing::Program;
use crate::program::model::mem::{Memory, MemoryBlock};
use crate::program::model::symbol::{Reference, SourceType, SymbolTable, SymbolType};
use crate::util::exception::CancelledException;
use crate::util::task::{DummyMonitor, TaskMonitor};
use std::sync::Arc;

/// The program's executable memory: `Memory.getExecuteSet()`.
pub(crate) fn execute_set(program: &ProgramDB) -> AddressSet {
    let memory = program.get_memory();
    let memory = memory.read().unwrap_or_else(|p| p.into_inner());
    let mut set = AddressSet::new();
    for handle in memory.get_block_handles() {
        let block = handle.read().unwrap_or_else(|p| p.into_inner());
        if block.is_execute() {
            set.add_range(&block.get_start(), &block.get_end());
        }
    }
    set
}

/// The analyzer. Port of `EntryPointAnalyzer`.
pub struct EntryPointAnalyzer {
    base: AbstractAnalyzerBase,
    respect_execute_flags: bool,
}

impl EntryPointAnalyzer {
    /// `EntryPointAnalyzer.NAME`.
    pub const NAME: &'static str = "Disassemble Entry Points";
    /// `EntryPointAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Disassembles entry points in newly added memory.";
    /// `EntryPointAnalyzer.OPTION_NAME_RESPECT_EXECUTE_FLAG`.
    pub const OPTION_NAME_RESPECT_EXECUTE_FLAG: &'static str = "Respect Execute Flag";
    const OPTION_DESCRIPTION_RESPECT_EXECUTE_FLAG: &'static str =
        "Respect Execute flag on memory blocks when checking entry points for code.";
    const OPTION_DEFAULT_RESPECT_EXECUTE_ENABLED: bool = true;

    /// `EntryPointAnalyzer()`: a byte analyzer at `BLOCK_ANALYSIS`, enabled by default.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_priority(AnalysisPriority::block_analysis());
        base.set_default_enablement(true);
        EntryPointAnalyzer { base, respect_execute_flags: Self::OPTION_DEFAULT_RESPECT_EXECUTE_ENABLED }
    }

    /// The `Respect Execute Flag` option's value.
    pub fn respects_execute_flags(&self) -> bool {
        self.respect_execute_flags
    }

    /// `findDummyFunctions`: the functions with an entry in `set` that have a one-address body
    /// (`redo`: their bodies are recomputed after disassembly) and those among them that have no
    /// code (`dummy`: disassembled first). Functions whose entry holds defined data are left alone.
    fn find_dummy_functions(program: &ProgramDB, set: &dyn AddressSetView) -> (BTreeSet<Address>, BTreeSet<Address>) {
        let mut dummy = BTreeSet::new();
        let mut redo = BTreeSet::new();
        let entries: Vec<(Address, u64)> = {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            let found = functions
                .functions()
                .filter(|f| set.contains(f.entry()))
                .map(|f| (f.entry().clone(), f.body().num_addresses()))
                .collect();
            found
        };
        let listing = program.get_listing_store();
        for (entry, body_size) in entries {
            // if there is data here, don't do
            if program.defined_data_at(&entry).is_some() {
                continue;
            }
            // if the function has a wimpy body, put on list to re-do
            if body_size == 1 {
                redo.insert(entry.clone());
            }
            // no code here, re-disassemble
            if listing.read().unwrap_or_else(|p| p.into_inner()).instruction_at(&entry).is_some() {
                continue;
            }
            dummy.insert(entry);
        }
        (dummy, redo)
    }

    /// `addCodeSymbolsToSet`: the label symbols in `set`.
    fn add_code_symbols_to_set(
        program: &ProgramDB,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        entries: &mut BTreeSet<Address>,
    ) -> Result<(), CancelledException> {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        let mut iter = symbols.get_all_symbols(false);
        while let Some(symbol) = iter.next_symbol() {
            monitor.check_cancelled()?;
            if symbol.get_symbol_type() == SymbolType::Label && set.contains(&symbol.get_address()) {
                entries.insert(symbol.get_address());
            }
        }
        Ok(())
    }

    /// `addExternalSymbolsToSet`: the external entry points in `set` that have no named symbol.
    fn add_external_symbols_to_set(
        program: &ProgramDB,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        entries: &mut BTreeSet<Address>,
    ) -> Result<usize, CancelledException> {
        let mut external_count = 0;
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        for entry in symbols.get_external_entry_point_iterator() {
            external_count += 1;
            monitor.check_cancelled()?;
            let primary = symbols.get_primary_symbol(&entry).ok().flatten();
            // make sure to put on things that are external entry points, but not defined symbols
            // (Java's primary symbol there is a dynamic one, of DEFAULT source; here there is none)
            if set.contains(&entry) && primary.is_none_or(|s| s.get_source() == SourceType::Default) {
                entries.insert(entry);
            }
        }
        Ok(external_count)
    }

    /// `isSingleExternalEntryPoint`: whether the program has one external entry point and it is
    /// the one thing to disassemble now.
    fn is_single_external_entry_point(program: &ProgramDB, external_count: usize, do_now: &BTreeSet<Address>) -> bool {
        if external_count != 1 || do_now.len() != 1 {
            return false;
        }
        let only = do_now.iter().next().expect("one entry");
        program.get_symbol_table().read().unwrap_or_else(|p| p.into_inner()).is_external_entry_point(only).unwrap_or(false)
    }

    /// `moveSuspectSymbolsToDoLaterSet`: drops what is disassembled already from `do_now`, and
    /// moves to `do_later` the labels that are not external entry points and the external entry
    /// points where no valid subroutine starts.
    fn move_suspect_symbols_to_do_later_set(
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        do_now: &mut BTreeSet<Address>,
        do_later: &mut BTreeSet<Address>,
    ) -> Result<(), CancelledException> {
        let mut pdis = PseudoDisassembler::new(program);
        monitor.initialize(do_now.len() as i64);
        let entries: Vec<Address> = do_now.iter().cloned().collect();
        for (count, entry) in entries.into_iter().enumerate() {
            monitor.set_progress(count as i64);
            monitor.check_cancelled()?;

            // already disassembled
            let undefined = program
                .get_listing_store()
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_undefined(&entry, &entry);
            if !undefined {
                do_now.remove(&entry);
                continue;
            }

            //  It is not smart enough to pick up valid weird code. Need to look at things that are
            //  marked as an entry point to see if we should disassemble...
            //  Save the bad ones to do last.
            let is_entry_point = program
                .get_symbol_table()
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_external_entry_point(&entry)
                .unwrap_or(false);
            if !is_entry_point || !pdis.is_valid_subroutine(&entry) {
                do_now.remove(&entry);
                do_later.insert(entry);
            }
        }
        Ok(())
    }

    /// `checkDoLaterSet`: keeps in `do_later` the undefined addresses where a subroutine is valid,
    /// loosely (existing code allowed, termination not required).
    fn check_do_later_set(
        &self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        do_later: &mut BTreeSet<Address>,
    ) -> Result<(), CancelledException> {
        let mut pdis = PseudoDisassembler::new(program);
        pdis.set_respect_execute_flag(self.respect_execute_flags);
        let entries: Vec<Address> = do_later.iter().cloned().collect();
        for entry in entries {
            monitor.check_cancelled()?;
            let undefined = program
                .get_listing_store()
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_undefined(&entry, &entry);
            if !undefined || !pdis.is_valid_subroutine_full(&entry, true, false) {
                do_later.remove(&entry);
            }
        }
        Ok(())
    }

    /// `disassembleCodeMapMarkers`: disassembles from every address the importer marked as code in
    /// the `CodeMap` address-set property (the ELF loader marks AArch64's `$x` mapping symbols).
    fn disassemble_code_map_markers(program: &ProgramDB) {
        let marked = program.address_set_property("CodeMap");
        let entries: BTreeSet<Address> = marked.addresses(true).collect();
        Self::do_disassembly(program, &entries);
    }

    /// `doDisassembly`: disassembles from `entries` (flowing from each), then creates a function at
    /// each entry that now holds an instruction, is an external entry point and is in no function.
    /// The disassembler keeps its monitor, which cannot borrow the analyzer's, so it runs under a
    /// monitor that never cancels; the caller checks for cancellation between calls.
    fn do_disassembly(program: &ProgramDB, entries: &BTreeSet<Address>) {
        if entries.is_empty() {
            return;
        }
        let mut dis_set = AddressSet::new();
        for entry in entries {
            dis_set.add_range(entry, entry);
        }
        let mut disassembler = Disassembler::get_program_disassembler(program, Arc::new(DummyMonitor), None);
        disassembler.disassemble_program_set(program, &dis_set, None, true);

        let mut function_entries = AddressSet::new();
        for entry in entries {
            let has_instruction = program
                .get_listing_store()
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .instruction_at(entry)
                .is_some();
            if !has_instruction {
                continue;
            }
            let is_entry_point = program
                .get_symbol_table()
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_external_entry_point(entry)
                .unwrap_or(false);
            if is_entry_point && function_containing(program, entry).is_none() {
                function_entries.add_range(entry, entry);
            }
        }
        if !function_entries.is_empty() {
            CreateFunctionCmd::for_entries(function_entries).apply(program, &DummyMonitor);
        }
    }

    /// `fixDummyFunctionBodies`: recomputes the bodies of the one-address functions in `redo` that
    /// now have code, and of the functions that jump or fall into them.
    fn fix_dummy_function_bodies(
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        redo: &BTreeSet<Address>,
    ) -> Result<(), CancelledException> {
        let mut recreate: BTreeSet<Address> = BTreeSet::new();
        for entry in redo {
            monitor.check_cancelled()?;
            let Some(function) = function_at(program, entry) else { continue };
            let handles = ProgramHandles::of(program);
            let thunked_by_others = {
                let functions = program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                let thunked = functions.functions().any(|f| f.thunk_target() == Some(function.id()));
                thunked
            };
            let is_entry_point = program
                .get_symbol_table()
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_external_entry_point(entry)
                .unwrap_or(false);
            let view = handles.lock();
            let Some(instr) = view.instruction_at(entry) else { continue };

            // go through the references, and see if there are any non-jumps to them
            let references = view.references_to(entry);
            let found_non_jump_ref = references.iter().any(|r| !r.reference_type().is_jump()) || thunked_by_others;

            // if found non-jump ref, or is external
            if is_entry_point || found_non_jump_ref {
                recreate.insert(entry.clone());
                continue;
            }
            // find all functions that jumped to this one, and re-create them
            let from_addresses: Vec<Address> = references.iter().map(|r| r.from_address()).collect();
            let fall_from = view.fall_from(&instr);
            drop(view);
            for from in from_addresses.iter().chain(fall_from.iter()) {
                if let Some(func) = function_containing(program, from) {
                    recreate.insert(func.entry().clone());
                }
            }
            // never clear functions that are already created
            recreate.insert(entry.clone());
        }

        // now re-create the function bodies for those left
        for entry in recreate {
            let function = function_at(program, &entry).map(|f| f.id());
            // a body the store rejects is left as it was
            let _ = fixup_function_body(program, function, monitor);
        }
        Ok(())
    }
}

impl Default for EntryPointAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for EntryPointAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_RESPECT_EXECUTE_FLAG,
            Box::new(self.respect_execute_flags),
            None,
            Self::OPTION_DESCRIPTION_RESPECT_EXECUTE_FLAG,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.respect_execute_flags =
            options.get_boolean(Self::OPTION_NAME_RESPECT_EXECUTE_FLAG, self.respect_execute_flags);
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(program) = program.as_program_db() else { return Ok(false) };
        self.added_to(program, set, monitor)
    }
}

impl EntryPointAnalyzer {
    /// `added`, on a database program.
    ///
    /// # Errors
    /// [`CancelledException`] when `monitor` is cancelled.
    pub fn added_to(
        &mut self,
        program: &ProgramDB,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, CancelledException> {
        monitor.initialize(set.num_addresses() as i64);

        let executable = execute_set(program);
        let restricted;
        let address_set: &dyn AddressSetView = if executable.is_empty() {
            set
        } else {
            restricted = set.intersect(&executable);
            &restricted
        };

        // look at the codemap property laid down by the importer: it knows what was code, so
        // disassemble it first
        monitor.check_cancelled()?;
        Self::disassemble_code_map_markers(program);

        // find any functions that are defined that have no code, and a single address body
        // someone created them as a placeholder: disassemble them, and remember them so the
        // function body can be fixed later
        let (dummy_functions, redo_functions) = Self::find_dummy_functions(program, address_set);

        // disassemble dummy functions now, re-create the function bodies later
        monitor.check_cancelled()?;
        Self::do_disassembly(program, &dummy_functions);

        // add any symbols that are marked as code symbols, and the external entry points
        let mut do_now = BTreeSet::new();
        let mut do_later = BTreeSet::new();
        Self::add_code_symbols_to_set(program, address_set, monitor, &mut do_now)?;
        let external_count = Self::add_external_symbols_to_set(program, address_set, monitor, &mut do_now)?;

        // If there is more than one external entry point, check each one for suspect functions:
        // the doubtful go on a do-later set
        if !Self::is_single_external_entry_point(program, external_count, &do_now) {
            Self::move_suspect_symbols_to_do_later_set(program, monitor, &mut do_now, &mut do_later)?;
        }

        // anything already disassembled is not an entry to do
        {
            let listing = program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            do_now.retain(|entry| listing.is_undefined(entry, entry));
        }
        monitor.check_cancelled()?;
        Self::do_disassembly(program, &do_now);

        // Anything on the do-later set is checked
        self.check_do_later_set(program, monitor, &mut do_later)?;
        monitor.check_cancelled()?;

        // and what is valid is disassembled, later
        self.process_do_later_set(program, &do_later);

        // look at the single function entry points, and see if they need to be re-created
        Self::fix_dummy_function_bodies(program, monitor, &redo_functions)?;
        Ok(true)
    }

    /// `processDoLaterSet`: at `BLOCK_ANALYSIS` the do-later set is put off with a one-time
    /// analysis at `REFERENCE_ANALYSIS.before()`; the one-time analysis (any other priority) has
    /// come back in, and disassembles it now.
    fn process_do_later_set(&self, program: &ProgramDB, do_later: &BTreeSet<Address>) {
        // nothing to do
        if do_later.is_empty() {
            return;
        }
        if *self.base.get_priority() == AnalysisPriority::block_analysis() {
            let mut set = AddressSet::new();
            for address in do_later {
                set.add_range(address, address);
            }
            let respect_execute_flags = self.respect_execute_flags;
            let later = AnalysisPriority::reference_analysis().before();
            program.request_analysis(DeferredAnalysis {
                name: format!("{} - One Time", Self::NAME),
                priority: later.priority(),
                set,
                run: Arc::new(move |db, set, monitor| {
                    let mut analyzer = EntryPointAnalyzer::new();
                    analyzer.base.set_priority(later.clone());
                    analyzer.respect_execute_flags = respect_execute_flags;
                    analyzer.added_to(db, set, monitor).unwrap_or(false)
                }),
            });
        } else {
            // came back in, just do it now
            Self::do_disassembly(program, do_later);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{
        at, disassemble, external_entry, function, function_entries, instruction_offsets, label, run_added, x86_program,
        Block,
    };
    use crate::app::plugin::core::function::function_analyzer::call_graph_program;
    use crate::app::services::analyzer::Analyzer;

    /// Runs the one-time analyses the analyzer asked the program for (what the manager does at
    /// their priority), and says how many there were.
    fn run_deferred(program: &ProgramDB) -> usize {
        let requests = program.take_deferred_analyses();
        for request in &requests {
            assert_eq!(request.name, "Disassemble Entry Points - One Time");
            // REFERENCE_ANALYSIS.before()
            assert_eq!(request.priority, AnalysisPriority::reference_analysis().before().priority());
            assert!((request.run)(program, &request.set, &DummyMonitor));
        }
        requests.len()
    }

    #[test]
    fn it_is_the_disassemble_entry_points_byte_analyzer() {
        let analyzer = EntryPointAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "Disassemble Entry Points");
        assert_eq!(analyzer.get_description(), "Disassembles entry points in newly added memory.");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::ByteAnalyzer);
        // BLOCK_ANALYSIS
        assert_eq!(analyzer.get_priority().priority(), 200);
        assert!(EntryPointAnalyzer::new().respects_execute_flags());
    }

    #[test]
    fn labels_and_external_entry_points_are_disassembled_and_entry_points_get_functions() {
        let Some(mut program) =
            call_graph_program("labels_and_external_entry_points_are_disassembled_and_entry_points_get_functions")
        else {
            return;
        };
        label(&program, 0x1000, "_start");
        external_entry(&program, 0x1000);
        label(&program, 0x1040, "helper");
        let mut analyzer = EntryPointAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut program, None));

        // the flow from the entry is disassembled; the other label's code is put off (Java's
        // `processDoLaterSet`) until the one-time analysis runs
        assert_eq!(
            instruction_offsets(&program),
            vec![0x1000, 0x1005, 0x100a, 0x1010, 0x1011, 0x1012, 0x1020, 0x1030]
        );
        assert_eq!(run_deferred(&program), 1);
        assert_eq!(
            instruction_offsets(&program),
            vec![0x1000, 0x1005, 0x100a, 0x1010, 0x1011, 0x1012, 0x1020, 0x1030, 0x1040, 0x1045]
        );
        // only the external entry point becomes a function here
        assert_eq!(function_entries(&program), vec![0x1000]);
    }

    #[test]
    fn code_the_importer_marked_in_the_code_map_is_disassembled_first() {
        let Some(mut program) = call_graph_program("code_the_importer_marked_in_the_code_map_is_disassembled_first") else {
            return;
        };
        // the ELF loader's `$x` mapping symbols mark their address as code (`markAsCode`)
        let marked = at(&program, 0x1040);
        program.add_to_address_set_property("CodeMap", &marked);
        let mut analyzer = EntryPointAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut program, None));
        // no label or entry point is there, yet the marked code is disassembled; it is not an
        // external entry point, so it does not become a function
        assert_eq!(instruction_offsets(&program), vec![0x1040, 0x1045]);
        assert!(function_entries(&program).is_empty());
    }

    #[test]
    fn an_external_entry_point_without_a_symbol_is_disassembled() {
        let Some(mut program) = call_graph_program("an_external_entry_point_without_a_symbol_is_disassembled") else {
            return;
        };
        external_entry(&program, 0x1010);
        let mut analyzer = EntryPointAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        assert_eq!(instruction_offsets(&program), vec![0x1010, 0x1011, 0x1012]);
        assert_eq!(function_entries(&program), vec![0x1010]);
    }

    #[test]
    fn only_executable_memory_is_disassembled() {
        let Some(mut program) = x86_program(
            "only_executable_memory_is_disassembled",
            &[
                Block { name: "text", start: 0x1000, bytes: &PROLOGUE, execute: true },
                Block { name: "data", start: 0x2000, bytes: &PROLOGUE, execute: false },
            ],
        ) else {
            return;
        };
        label(&program, 0x1000, "code");
        label(&program, 0x2000, "not_code");
        let mut analyzer = EntryPointAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        assert_eq!(run_deferred(&program), 1);
        assert_eq!(instruction_offsets(&program), vec![0x1000, 0x1001, 0x1004, 0x1006, 0x1007]);
    }

    /// `push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret`
    const PROLOGUE: [u8; 8] = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];

    #[test]
    fn a_label_on_bytes_that_are_not_a_valid_subroutine_is_not_disassembled() {
        let Some(mut program) = x86_program(
            "a_label_on_bytes_that_are_not_a_valid_subroutine_is_not_disassembled",
            &[Block { name: "text", start: 0x1000, bytes: &[0xff; 0x20], execute: true }],
        ) else {
            return;
        };
        label(&program, 0x1000, "garbage");
        label(&program, 0x1010, "also_garbage");
        let mut analyzer = EntryPointAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        assert!(instruction_offsets(&program).is_empty());
    }

    #[test]
    fn a_label_on_a_valid_subroutine_is_disassembled_but_not_made_a_function() {
        let Some(mut program) = x86_program(
            "a_label_on_a_valid_subroutine_is_disassembled_but_not_made_a_function",
            &[Block { name: "text", start: 0x1000, bytes: &PROLOGUE, execute: true }],
        ) else {
            return;
        };
        label(&program, 0x1000, "helper");
        let mut analyzer = EntryPointAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        // a label that is not an external entry point is checked, and disassembled later
        assert!(instruction_offsets(&program).is_empty());
        assert_eq!(run_deferred(&program), 1);
        assert_eq!(instruction_offsets(&program).len(), 5);
        assert!(function_entries(&program).is_empty());
    }

    /// What `macho/classes-arm64-O2`'s `printInitListAsType` (called by nothing) needs: the decompiler switch analysis
    /// runs over the code the entry points reached before a label's code is disassembled, so the one-time analysis
    /// is a request on the program, at `REFERENCE_ANALYSIS.before()`, covering the label; the one-time analyzer
    /// (any other priority than `BLOCK_ANALYSIS`) disassembles at once and asks for nothing.
    #[test]
    fn the_code_of_a_doubted_label_is_a_one_time_request_and_the_one_time_analyzer_does_it_now() {
        let Some(mut program) = x86_program(
            "the_code_of_a_doubted_label_is_a_one_time_request_and_the_one_time_analyzer_does_it_now",
            &[Block { name: "text", start: 0x1000, bytes: &PROLOGUE, execute: true }],
        ) else {
            return;
        };
        label(&program, 0x1000, "helper");
        let mut analyzer = EntryPointAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        let requests = program.take_deferred_analyses();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].set.contains(&at(&program, 0x1000)));
        assert_eq!(requests[0].set.num_addresses(), 1);

        let mut one_time = EntryPointAnalyzer::new();
        one_time.base.set_priority(AnalysisPriority::reference_analysis().before());
        let set = AddressSet::from_address(at(&program, 0x1000));
        assert!(one_time.added_to(&program, &set, &DummyMonitor).unwrap());
        assert_eq!(instruction_offsets(&program).len(), 5);
        assert!(program.take_deferred_analyses().is_empty());
    }

    #[test]
    fn code_that_is_already_disassembled_is_left_alone() {
        let Some(mut program) = call_graph_program("code_that_is_already_disassembled_is_left_alone") else { return };
        disassemble(&program, 0x1040);
        label(&program, 0x1045, "inside");
        let mut analyzer = EntryPointAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        assert_eq!(instruction_offsets(&program), vec![0x1040, 0x1045]);
        assert!(function_entries(&program).is_empty());
    }

    #[test]
    fn a_placeholder_function_with_no_code_is_disassembled_and_gets_its_body() {
        let Some(mut program) = call_graph_program("a_placeholder_function_with_no_code_is_disassembled_and_gets_its_body")
        else {
            return;
        };
        let entry = at(&program, 0x1010);
        program
            .create_function("placeholder", &entry, &AddressSet::from_address(entry.clone()), SourceType::Imported)
            .unwrap();
        let mut analyzer = EntryPointAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        assert_eq!(instruction_offsets(&program), vec![0x1010, 0x1011, 0x1012]);
        // the one-address body is recomputed once there is code (nothing calls it, but nothing
        // jumps to it either)
        assert_eq!(function(&program, 0x1010).unwrap().body().num_addresses(), 3);
    }

    #[test]
    fn a_placeholder_function_with_code_gets_its_body_after_the_code_is_found() {
        let Some(mut program) =
            call_graph_program("a_placeholder_function_with_code_gets_its_body_after_the_code_is_found")
        else {
            return;
        };
        disassemble(&program, 0x1000);
        let entry = at(&program, 0x1010);
        program
            .create_function("placeholder", &entry, &AddressSet::from_address(entry.clone()), SourceType::Imported)
            .unwrap();
        let mut analyzer = EntryPointAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        // `call 0x1010` is not a jump: the function is re-created
        assert_eq!(function(&program, 0x1010).unwrap().body().num_addresses(), 3);
    }
}
