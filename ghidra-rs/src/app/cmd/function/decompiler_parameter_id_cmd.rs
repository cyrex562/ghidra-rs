//! Port of `ghidra.app.cmd.function.DecompilerParameterIdCmd`: decompile each function of an
//! address set, bottom up, and commit the parameters and return value the decompiler recovers.
//!
//! # Differences from Java
//!
//! * **Scoped threads, not a `ConcurrentGraphQ`.** Java decompiles the independent functions of the
//!   call graph on a pool of threads, each with its own `DecompInterface`. So do the workers of
//!   [`DecompilerParameterIdCmd::analyze_in_dependency_order`], which hand out a ready function
//!   of [`CallDependencyGraph::bottom_up_order`]: a function is decompiled after
//!   every function it calls, which is what lets it see their committed signatures. The ready function
//!   whose chain of waiting callers is costliest (by body size) goes first, so the chain that decides the
//!   end of the run starts early; the order does not change a result.
//! * **The results are the concrete [`HighFunctionResults`]**, not a `HighFunction`: the commit is
//!   [`commit_params_to_database`] and `hasInconsistentResults` reads
//!   [`HighFunctionResults::unknown_register_inputs`].
//! * **`commitDataTypes` off.** Java then asks the decompiler for parameter measures
//!   (`toggleParamMeasures`, `HighParamID`, ranked `ParamMeasure`s) and stores those. The core has
//!   no parameter measures; this runs the `paramid` simplification and commits the recovered
//!   prototype with `undefined<size>` types, and a return value only when there is one, which is
//!   what `HighParamID.storeParametersToDatabase` / `storeReturnToDatabase` store from the
//!   best-ranked measure. The ranking of several candidate outputs is not reproduced.
//! * **`resetFunctionSourceTypes`** resets the signature source only. Java also re-sets the return
//!   parameter at `SourceType.DEFAULT`; the store has no source of its own for the return value.
//! * **`DecompileOptions.grabFromProgram`** is not applied (the options that program options set
//!   are the display ones the in-process core does not read); the interface runs the defaults
//!   with `eliminateUnreachable` off, as Java sets.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use crate::app::decompiler::recovered_prototype_commit::commit_params_to_database;
use crate::app::decompiler::{DecompInterface, DecompileOptions, HighFunctionResults};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::lang::compiler_spec::CALLING_CONVENTION_CDECL;
use crate::program::model::lang::compiler_spec::{CompilerSpec, CALLING_CONVENTION_STDCALL};
use crate::program::model::listing::bookmark_type;
use crate::program::model::pcode::high_function_db_util::ReturnCommitOption;
use crate::program::model::symbol::SourceType;
use crate::program::model::util::acyclic_call_graph_builder::{AcyclicCallGraphBuilder, CallDependencyGraph};
use crate::util::system_utilities::SystemUtilities;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `MemoryBlock.EXTERNAL_BLOCK_NAME`.
const EXTERNAL_BLOCK_NAME: &str = "EXTERNAL";

/// The category of the bookmark `hasInconsistentResults` sets.
pub const PARAM_ID_BOOKMARK_CATEGORY: &str = "DecompilerParamID";

/// Is the function at `entry` in a block of code that is external or "glue": that is not to be
/// analyzed, and whose signatures are to be kept (`funcIsExternalGlue`)? A function with no
/// memory block under its entry point is not.
pub fn func_is_external_glue(program: &ProgramDB, entry: &Address) -> bool {
    let memory = program.get_memory();
    let memory = memory.read().unwrap_or_else(|p| p.into_inner());
    let Some(block) = memory.get_block(entry) else { return false };
    let block = block.read().unwrap_or_else(|p| p.into_inner());
    let name = block.get_name();
    name == EXTERNAL_BLOCK_NAME || name == ".plt" || name == "__stub_helper"
}

/// Was the decompile's result not sane enough to store (`hasInconsistentResults`): did it leave
/// an input the decompiler could not match to a parameter, an `in_` symbol held in a register
/// (other than `in_FS_OFFSET`)? If so, a `WARNING` bookmark, category
/// [`PARAM_ID_BOOKMARK_CATEGORY`], is set at `entry` naming the symbol.
pub fn has_inconsistent_results(program: &ProgramDB, entry: &Address, function_name: &str, high: &HighFunctionResults) -> bool {
    let Some(symbol) = high.unknown_register_inputs.first() else { return false };
    program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
        entry,
        bookmark_type::WARNING,
        PARAM_ID_BOOKMARK_CATEGORY,
        &format!("Problem recovering parameters in function {function_name} at {entry} unknown input variable {symbol}"),
    );
    true
}

/// `checkModelNameConsistency`: a `__stdcall` function with parameters whose stack purge is zero
/// cannot be one that pops its parameters; it becomes `__cdecl`. Returns the status message when
/// the program's compiler spec has no such convention.
fn check_model_name_consistency(program: &ProgramDB, entry: &Address) -> Option<String> {
    let store = program.get_function_store();
    let mut functions = store.write().unwrap_or_else(|p| p.into_inner());
    let record = functions.function_at(entry)?;
    let id = record.id();
    let parameter_count = functions.signature(id).map_or(0, |s| s.parameters.len());
    let model = functions.calling_convention_of(id).unwrap_or("unknown");
    if functions.stack_purge_size(id) == Some(0) && parameter_count > 0 && model == CALLING_CONVENTION_STDCALL {
        let known = program.basic_compiler_spec().is_some_and(|spec| spec.get_calling_convention(CALLING_CONVENTION_CDECL).is_some());
        if !known {
            return Some(format!("Unknown calling convention: {CALLING_CONVENTION_CDECL}"));
        }
        functions.set_calling_convention(id, Some(CALLING_CONVENTION_CDECL));
    }
    None
}

/// The command. Port of `DecompilerParameterIdCmd`.
pub struct DecompilerParameterIdCmd {
    name: String,
    entry_points: AddressSet,
    source_type_clear_level: SourceType,
    commit_data_types: bool,
    commit_void_return: bool,
    decompiler_timeout_secs: i32,
    status_msg: Option<String>,
}

impl DecompilerParameterIdCmd {
    /// `DecompilerParameterIdCmd(name, entries, sourceTypeClearLevel, commitDataTypes,
    /// commitVoidReturn, decompilerTimeoutSecs)`.
    pub fn new(
        name: &str,
        entries: &dyn AddressSetView,
        source_type_clear_level: SourceType,
        commit_data_types: bool,
        commit_void_return: bool,
        decompiler_timeout_secs: i32,
    ) -> Self {
        let mut entry_points = AddressSet::new();
        entry_points.add_set(entries);
        DecompilerParameterIdCmd {
            name: name.to_string(),
            entry_points,
            source_type_clear_level,
            commit_data_types,
            commit_void_return,
            decompiler_timeout_secs,
            status_msg: None,
        }
    }

    /// The command's name.
    pub fn get_name(&self) -> &str {
        &self.name
    }

    /// `getStatusMsg`: the last message the command set.
    pub fn get_status_msg(&self) -> Option<&str> {
        self.status_msg.as_deref()
    }

    /// The decompiler `DecompilerFactory.doCreate` makes: the `decompile` style when the data
    /// types are committed, `paramid` otherwise; no unreachable-code elimination, as a switch
    /// could be there.
    pub fn create_decompiler<'p>(&self, program: &'p ProgramDB) -> Result<DecompInterface<'p>, String> {
        let mut decompiler = DecompInterface::new();
        decompiler.toggle_c_code(false);
        // no syntax tree in the results, so no `HighVariable` on any symbol
        decompiler.toggle_syntax_tree(false);
        decompiler.set_simplification_style(if self.commit_data_types { "decompile" } else { "paramid" });
        let mut options = DecompileOptions::new();
        options.set_eliminate_unreachable(false);
        decompiler.set_options(options);
        if !decompiler.open_program(program) {
            return Err(decompiler.get_last_message().unwrap_or("Unable to create decompiler").to_string());
        }
        Ok(decompiler)
    }

    /// `applyTo`: decompile the functions of the address set and commit what is recovered. False
    /// when the call graph could not be built; a cancelled monitor stops the command and is not a
    /// failure.
    pub fn apply_to(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        match self.run(program, monitor) {
            Ok(done) => done,
            Err(_) => true,
        }
    }

    fn run(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.set_message(&format!("{} - creating dependency graph...", self.name));
        let graph = AcyclicCallGraphBuilder::new(program, &self.entry_points, true).get_dependency_graph(monitor)?;
        if graph.is_empty() {
            return Ok(true);
        }
        let order = graph.bottom_up_order();
        self.reset_function_source_types(program, &order, monitor)?;

        let decompiler = match self.create_decompiler(program) {
            Ok(decompiler) => decompiler,
            Err(message) => {
                self.status_msg = Some(message);
                return Ok(false);
            }
        };
        monitor.set_message(&format!("{} - analyzing...", self.name));
        monitor.initialize(order.len() as i64);
        let outcome = self.analyze_in_dependency_order(program, decompiler, &graph, &order, monitor);
        if let Some(status) = outcome.status {
            self.status_msg = status;
        }
        if let Some(payload) = outcome.panic {
            std::panic::resume_unwind(payload);
        }
        monitor.check_cancelled()?;
        Ok(true)
    }

    /// Decompile and commit every function of `order`, a function only after the functions it
    /// depends on (its callees) have been committed. Java hands the independent functions of the
    /// graph to a pool of threads (`ConcurrentGraphQ`), each with its own decompiler; so do the
    /// workers here, scoped threads that take the ready function earliest in `order`. A function
    /// reads the committed signatures of its callees and commits only to itself, and a call that
    /// closed a cycle added no dependency because its callee depends on the caller, so each result
    /// is the one of the sequential run, whatever the number of workers.
    fn analyze_in_dependency_order(
        &self,
        program: &ProgramDB,
        first: DecompInterface<'_>,
        graph: &CallDependencyGraph,
        order: &[Address],
        monitor: &dyn TaskMonitor,
    ) -> ParallelOutcome {
        let count = order.len();
        let position: HashMap<&Address, usize> = order.iter().enumerate().map(|(i, a)| (a, i)).collect();
        let mut remaining = vec![0usize; count];
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); count];
        for (index, entry) in order.iter().enumerate() {
            for callee in graph.dependencies_of(entry) {
                if let Some(&callee_index) = position.get(&callee) {
                    if callee_index != index {
                        remaining[index] += 1;
                        dependents[callee_index].push(index);
                    }
                }
            }
        }
        // A function's priority is the cost of the longest chain that ends in it and runs through the functions that
        // wait for it (bodies are the estimate of a decompile's cost), so the chain that decides the end of the run
        // is started first. `order` lists a callee before its callers, so one backward pass sees every dependent first.
        let own: Vec<u64> = {
            let store = program.get_function_store();
            let functions = store.read().unwrap_or_else(|p| p.into_inner());
            order.iter().map(|entry| functions.function_at(entry).map_or(1, |record| record.body().num_addresses().max(1))).collect()
        };
        let chain = chain_costs(&own, &dependents);
        let ready: BinaryHeap<(u64, Reverse<usize>)> =
            (0..count).filter(|&i| remaining[i] == 0).map(|i| (chain[i], Reverse(i))).collect();
        let queue = Mutex::new(Schedule { ready, remaining, finished: 0, aborted: false });
        let chain = &chain;
        let changed = Condvar::new();
        let outcome = Mutex::new(ParallelOutcome { status: None, status_index: None, panic: None });
        let workers = SystemUtilities::get_default_thread_pool_size().min(count).max(1);
        let work = |decompiler: &DecompInterface<'_>| loop {
            let index = {
                let mut state = queue.lock().unwrap_or_else(|p| p.into_inner());
                loop {
                    if state.aborted || state.finished == count {
                        return;
                    }
                    if monitor.is_cancelled() {
                        state.aborted = true;
                        changed.notify_all();
                        return;
                    }
                    if let Some((_, Reverse(index))) = state.ready.pop() {
                        break index;
                    }
                    state = changed.wait_timeout(state, Duration::from_millis(100)).unwrap_or_else(|p| p.into_inner()).0;
                }
            };
            let entry = &order[index];
            monitor.set_message(&format!("{} - decompile {entry}", self.name));
            let result = catch_unwind(AssertUnwindSafe(|| self.analyze_function(program, decompiler, entry, monitor)));
            {
                let mut results = outcome.lock().unwrap_or_else(|p| p.into_inner());
                match result {
                    Ok(Some(status)) => {
                        if results.status_index.is_none_or(|seen| seen < index) {
                            results.status = Some(status);
                            results.status_index = Some(index);
                        }
                    }
                    Ok(None) => {}
                    Err(payload) => {
                        results.panic.get_or_insert(payload);
                    }
                }
            }
            monitor.increment_progress(1);
            let mut state = queue.lock().unwrap_or_else(|p| p.into_inner());
            state.finished += 1;
            for &dependent in &dependents[index] {
                state.remaining[dependent] -= 1;
                if state.remaining[dependent] == 0 {
                    state.ready.push((chain[dependent], Reverse(dependent)));
                }
            }
            changed.notify_all();
        };
        std::thread::scope(|scope| {
            for _ in 1..workers {
                scope.spawn(|| {
                    if let Ok(decompiler) = self.create_decompiler(program) {
                        work(&decompiler);
                    }
                });
            }
            work(&first);
        });
        outcome.into_inner().unwrap_or_else(|p| p.into_inner())
    }

    /// `resetFunctionSourceTypes`: move the signature source of each function to be processed
    /// from the clear level (`ANALYSIS` by default) or lower back to `DEFAULT`, keeping the
    /// higher sources fixed. External functions and those in glue blocks are left alone.
    fn reset_function_source_types(
        &self,
        program: &ProgramDB,
        entries: &[Address],
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        monitor.set_message(&format!("{} - resetting function source types...", self.name));
        monitor.initialize(entries.len() as i64);
        for entry in entries {
            monitor.check_cancelled()?;
            monitor.increment_progress(1);
            let store = program.get_function_store();
            let (id, external) = {
                let functions = store.read().unwrap_or_else(|p| p.into_inner());
                let Some(record) = functions.function_at(entry) else { continue };
                (record.id(), record.is_external())
            };
            if external || func_is_external_glue(program, entry) {
                continue;
            }
            let mut functions = store.write().unwrap_or_else(|p| p.into_inner());
            if functions.signature_source(id).is_lower_or_equal_priority_than(&self.source_type_clear_level) {
                functions.set_signature_source(id, SourceType::Default);
            }
        }
        Ok(())
    }

    /// `analyzeFunction`.
    ///
    /// The command's new status message, when the function set one (`Some(None)` clears it).
    fn analyze_function(
        &self,
        program: &ProgramDB,
        decompiler: &DecompInterface<'_>,
        entry: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Option<Option<String>> {
        // the name is read after the function store's lock is released: `function_name_at` takes that
        // lock itself, and a thread that asks for a read lock it holds waits behind a queued writer
        let skip = {
            let store = program.get_function_store();
            let functions = store.read().unwrap_or_else(|p| p.into_inner());
            let record = functions.function_at(entry)?;
            record.is_thunk() || functions.signature_source(record.id()) != SourceType::Default || record.is_external()
        };
        let name = program.function_name_at(entry).unwrap_or_default();
        if skip || func_is_external_glue(program, entry) {
            return None;
        }
        if monitor.is_cancelled() {
            return None;
        }
        let results = decompiler.decompile_function_at(entry, self.decompiler_timeout_secs, monitor);
        // Java's error message is the failure's; a completed decompile's warnings are not one
        let status = if results.decompile_completed() { None } else { results.get_error_message().map(str::to_string) };
        if monitor.is_cancelled() || !results.decompile_completed() {
            return Some(status);
        }
        let Some(high) = results.high_function() else { return Some(status) };
        // if results lack sanity, don't store them
        if has_inconsistent_results(program, entry, &name, high) {
            return Some(Some(format!("Error function {name} has inconsistent parameters")));
        }
        let committed = if self.commit_data_types {
            let return_commit =
                if self.commit_void_return { ReturnCommitOption::Commit } else { ReturnCommitOption::CommitNoVoid };
            commit_params_to_database(program, entry, &high.prototype, true, return_commit, SourceType::Analysis)
        } else {
            let return_commit =
                if high.prototype.return_value.is_some() { ReturnCommitOption::Commit } else { ReturnCommitOption::NoCommit };
            commit_params_to_database(program, entry, &high.prototype, false, return_commit, SourceType::Analysis)
        };
        Some(match committed {
            Ok(()) => check_model_name_consistency(program, entry).or(status),
            Err(error) => Some(error.to_string()),
        })
    }
}

/// The cost of the longest chain that starts at each function and runs through the functions waiting for it:
/// `own[i]` plus the largest chain cost among `dependents[i]`. Every dependent sits after its callee in the
/// order, so one backward pass sees them all first.
fn chain_costs(own: &[u64], dependents: &[Vec<usize>]) -> Vec<u64> {
    let mut chain = vec![0u64; own.len()];
    for index in (0..own.len()).rev() {
        let after = dependents[index].iter().map(|&d| chain[d]).max().unwrap_or(0);
        chain[index] = own[index] + after;
    }
    chain
}

/// The ready functions (by position in the sequential order) and the bookkeeping of the workers.
struct Schedule {
    /// `(chain cost, Reverse(position))`: the most expensive chain first, the earlier position among equals.
    ready: BinaryHeap<(u64, Reverse<usize>)>,
    remaining: Vec<usize>,
    finished: usize,
    aborted: bool,
}

/// What the workers leave: the status message of the function latest in the sequential order that
/// set one, and the first panic.
struct ParallelOutcome {
    status: Option<Option<String>>,
    status_index: Option<usize>,
    panic: Option<Box<dyn std::any::Any + Send>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_cost_follows_the_costliest_waiting_chain() {
        // 0 is called by 1 and 2, and 1 by 3: the chain through 1 and 3 outweighs the one through 2
        let own = [5, 1, 10, 20];
        let dependents = vec![vec![1, 2], vec![3], vec![], vec![]];
        assert_eq!(chain_costs(&own, &dependents), vec![26, 21, 10, 20]);
        assert!(chain_costs(&[], &[]).is_empty());
    }

    use crate::app::decompiler::RecoveredPrototype;
    use crate::program::database::function::StoredSignature;
    use crate::program::model::data::function_definition_value::SignatureDataType;
    use crate::app::plugin::core::analysis::test_support::{all_memory, at, x86_program, Block};
    use crate::util::task::DummyMonitor;

    const ADD_O0: [u8; 18] =
        [0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xfc, 0x89, 0x75, 0xf8, 0x8b, 0x45, 0xfc, 0x03, 0x45, 0xf8, 0x5d, 0xc3];

    fn high(unknown: &[&str]) -> HighFunctionResults {
        HighFunctionResults {
            jump_tables: Vec::new(),
            prototype: RecoveredPrototype {
                calling_convention: None,
                params: Vec::new(),
                return_value: None,
                input_locked: false,
                output_locked: false,
                model_locked: false,
                has_var_args: false,
                no_return: false,
                extra_pop: 0,
                input_errors: false,
                custom_storage: false,
                custom_storage_untyped: false,
            },
            unknown_register_inputs: unknown.iter().map(|s| s.to_string()).collect(),
            global_symbols: Vec::new(),
            call_ops: Vec::new(),
            stored_hidden_return: false,
        }
    }

    /// `int add(int a, int b)` compiled at -O0 at 0x1000 in `.text`: `push rbp; mov rbp, rsp;
    /// mov [rbp-4], edi; mov [rbp-8], esi; mov eax, [rbp-4]; add eax, [rbp-8]; pop rbp; ret`. And a
    /// `ret` at 0x1020 in a `.plt` block.
    fn program(test: &str) -> Option<ProgramDB> {
        let program = x86_program(
            test,
            &[
                Block { name: ".text", start: 0x1000, bytes: &ADD_O0, execute: true },
                Block { name: ".plt", start: 0x1020, bytes: &[0xc3], execute: true },
            ],
        )?;
        for (name, offset, end) in [("add", 0x1000, 0x1011), ("stub", 0x1020, 0x1020)] {
            let body = AddressSet::from_start_end(at(&program, offset), at(&program, end));
            program.create_function(name, &at(&program, offset), &body, SourceType::UserDefined).unwrap();
        }
        crate::app::plugin::core::analysis::test_support::disassemble(&program, 0x1000);
        crate::app::plugin::core::analysis::test_support::disassemble(&program, 0x1020);
        Some(program)
    }

    fn command(program: &ProgramDB, clear: SourceType, commit_data_types: bool) -> DecompilerParameterIdCmd {
        DecompilerParameterIdCmd::new("Decompiler Parameter ID", &all_memory(program), clear, commit_data_types, false, 60)
    }

    #[test]
    fn results_without_unknown_register_inputs_are_consistent() {
        let Some(program) = program("results_without_unknown_register_inputs_are_consistent") else { return };
        assert!(!has_inconsistent_results(&program, &at(&program, 0x1000), "add", &high(&[])));
        assert_eq!(program.get_bookmark_store().read().unwrap().get_bookmark_count(), 0);
    }

    #[test]
    fn an_unknown_register_input_is_inconsistent_and_bookmarked() {
        let Some(program) = program("an_unknown_register_input_is_inconsistent_and_bookmarked") else { return };
        let entry = at(&program, 0x1000);
        assert!(has_inconsistent_results(&program, &entry, "add", &high(&["in_RAX", "in_RCX"])));
        let bookmarks = program.get_bookmark_store();
        let bookmarks = bookmarks.read().unwrap();
        let bookmark = bookmarks.get_bookmark(&entry, bookmark_type::WARNING, PARAM_ID_BOOKMARK_CATEGORY).expect("a bookmark");
        assert!(bookmark.comment().starts_with("Problem recovering parameters in function add at "));
        assert!(bookmark.comment().ends_with("unknown input variable in_RAX"));
    }

    #[test]
    fn a_function_in_the_plt_block_is_external_glue_and_one_in_text_is_not() {
        let Some(program) = program("a_function_in_the_plt_block_is_external_glue_and_one_in_text_is_not") else { return };
        assert!(func_is_external_glue(&program, &at(&program, 0x1020)));
        assert!(!func_is_external_glue(&program, &at(&program, 0x1000)));
        // no block under the address: not glue
        assert!(!func_is_external_glue(&program, &at(&program, 0x9000)));
    }

    #[test]
    fn the_command_commits_the_recovered_parameters_with_the_analysis_source() {
        let Some(program) = program("the_command_commits_the_recovered_parameters_with_the_analysis_source") else { return };
        let mut cmd = command(&program, SourceType::Analysis, true);
        assert!(cmd.apply_to(&program, &DummyMonitor), "{:?}", cmd.get_status_msg());
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let add = functions.function_at(&at(&program, 0x1000)).unwrap();
        assert_eq!(add.own_signature_source(), SourceType::Analysis);
        let signature = add.own_signature().expect("a committed signature");
        assert_eq!(signature.return_type.display_name(), "int", "{signature:?}");
        assert!(add.calling_convention().is_some());
        // the glue function is left as it was
        let stub = functions.function_at(&at(&program, 0x1020)).unwrap();
        assert_eq!(stub.own_signature_source(), SourceType::Default);
        assert!(stub.own_signature().is_none());
    }

    #[test]
    fn a_signature_a_user_gave_is_neither_cleared_nor_replaced() {
        let Some(program) = program("a_signature_a_user_gave_is_neither_cleared_nor_replaced") else { return };
        {
            let store = program.get_function_store();
            let mut functions = store.write().unwrap();
            let id = functions.function_at(&at(&program, 0x1000)).unwrap().id();
            let signature = StoredSignature {
                return_type: SignatureDataType::BuiltIn("int".into()),
                parameters: Vec::new(),
                has_var_args: false,
            };
            assert!(functions.set_signature(id, signature, SourceType::UserDefined));
        }
        let mut cmd = command(&program, SourceType::Analysis, true);
        assert!(cmd.apply_to(&program, &DummyMonitor));
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let add = functions.function_at(&at(&program, 0x1000)).unwrap();
        assert_eq!(add.own_signature_source(), SourceType::UserDefined);
        assert!(add.own_signature().unwrap().parameters.is_empty());
    }

    #[test]
    fn a_higher_clear_level_resets_a_user_signature_which_is_then_recovered() {
        let Some(program) = program("a_higher_clear_level_resets_a_user_signature_which_is_then_recovered") else { return };
        {
            let store = program.get_function_store();
            let mut functions = store.write().unwrap();
            let id = functions.function_at(&at(&program, 0x1000)).unwrap().id();
            functions.set_signature_source(id, SourceType::UserDefined);
        }
        let mut cmd = command(&program, SourceType::UserDefined, true);
        assert!(cmd.apply_to(&program, &DummyMonitor), "{:?}", cmd.get_status_msg());
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let add = functions.function_at(&at(&program, 0x1000)).unwrap();
        assert_eq!(add.own_signature_source(), SourceType::Analysis);
    }

    #[test]
    fn the_paramid_style_commits_undefined_types() {
        let Some(program) = program("the_paramid_style_commits_undefined_types") else { return };
        let mut cmd = command(&program, SourceType::Analysis, false);
        assert!(cmd.apply_to(&program, &DummyMonitor), "{:?}", cmd.get_status_msg());
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let signature = functions.function_at(&at(&program, 0x1000)).unwrap().own_signature().unwrap();
        assert_eq!(signature.return_type.display_name(), "undefined4");
        assert!(signature.parameters.iter().all(|p| p.data_type.is_undefined()), "{signature:?}");
    }

    /// `rax = rax + 1`: the function reads `RAX`, which is no parameter register.
    fn reads_rax_program(test: &str) -> Option<ProgramDB> {
        let program = x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &[0x48, 0x83, 0xc0, 0x01, 0xc3], execute: true }])?;
        let body = AddressSet::from_start_end(at(&program, 0x1000), at(&program, 0x1004));
        program.create_function("probe", &at(&program, 0x1000), &body, SourceType::UserDefined).unwrap();
        crate::app::plugin::core::analysis::test_support::disassemble(&program, 0x1000);
        Some(program)
    }

    #[test]
    fn the_commands_decompiler_sends_no_syntax_tree_so_no_input_is_unknown() {
        let Some(program) = reads_rax_program("the_commands_decompiler_sends_no_syntax_tree_so_no_input_is_unknown") else { return };
        let entry = at(&program, 0x1000);
        // a plain decompiler (syntax tree on) finds the `in_RAX` input the core could not match
        let mut plain = DecompInterface::new();
        assert!(plain.open_program(&program));
        let results = plain.decompile_function_at(&entry, 0, &DummyMonitor);
        assert_eq!(results.high_function().unwrap().unknown_register_inputs, ["in_RAX"]);
        // the command's has none of the symbols' variables, as in Java, where `hasInconsistentResults`
        // therefore finds nothing
        let cmd = command(&program, SourceType::Analysis, true);
        let decompiler = cmd.create_decompiler(&program).unwrap();
        let results = decompiler.decompile_function_at(&entry, 0, &DummyMonitor);
        let high = results.high_function().unwrap();
        assert!(high.unknown_register_inputs.is_empty());
        assert!(!has_inconsistent_results(&program, &entry, "probe", high));
        assert_eq!(program.get_bookmark_store().read().unwrap().get_bookmark_count(), 0);
    }

    #[test]
    fn a_function_that_reads_a_register_that_is_no_parameter_is_still_committed() {
        let Some(program) = reads_rax_program("a_function_that_reads_a_register_that_is_no_parameter_is_still_committed") else { return };
        let mut cmd = command(&program, SourceType::Analysis, true);
        assert!(cmd.apply_to(&program, &DummyMonitor), "{:?}", cmd.get_status_msg());
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let probe = functions.function_at(&at(&program, 0x1000)).unwrap();
        assert_eq!(probe.own_signature_source(), SourceType::Analysis);
        assert!(probe.calling_convention().is_some());
    }

    #[test]
    fn a_cancelled_monitor_leaves_the_program_alone() {
        let Some(program) = program("a_cancelled_monitor_leaves_the_program_alone") else { return };
        let mut cmd = command(&program, SourceType::Analysis, true);
        let monitor = crate::app::plugin::core::analysis::test_support::CancelledMonitor;
        assert!(cmd.apply_to(&program, &monitor));
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        assert!(functions.function_at(&at(&program, 0x1000)).unwrap().own_signature().is_none());
    }
}
