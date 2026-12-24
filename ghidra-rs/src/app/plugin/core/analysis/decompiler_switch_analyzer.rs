//! Port of `ghidra.app.plugin.core.analysis.DecompilerSwitchAnalyzer` ("Decompiler Switch
//! Analysis"): creates switch statements for computed jumps that have no references, using the
//! decompiler. It finds the jump instructions whose targets nothing recovered
//! ([`DecompilerSwitchAnalyzer::find_locations`]), the function each belongs to (a defined
//! function, or the function the simple block model says the code would be), decompiles every one
//! with jump loads on and dead-code elimination off, and applies the jump tables of the results
//! ([`DecompilerSwitchAnalysisCmd`]).
//!
//! # Differences from Java
//!
//! * **Batches of scoped threads.** Java finds the functions on the shared analysis thread pool
//!   (`ConcurrentQ`/`FindFunctionCallback`) and decompiles them with `ParallelDecompiler`, applying
//!   each result as it arrives. Here the defined functions are taken smallest body first (the order
//!   Java's parallel decompiles tend to finish in; see `find_functions`), `SWITCH_BATCH` at a time
//!   by worker threads that each own a [`DecompInterface`], and the results of a batch are applied
//!   in that same order once the batch is done, so what a function sees does not depend on how the
//!   threads were scheduled.
//! * **A function is its entry.** Java's `HashSet<Function>` holds `Function` objects, among them
//!   `UndefinedFunction`s; here a defined function is its [`FunctionRecord`] and an undefined one
//!   the address `UndefinedFunction.findFunctionUsingSimpleBlockModel` found.
//! * `restartRemainingLater` is a [`DeferredAnalysis`] request on the program, which the
//!   manager queues after the analyzer returns (analyzers are not handed the manager). The
//!   request runs a new analyzer with this one's timeout, at this analyzer's priority.
//!
//! # Not ported
//!
//! * `isCallFixup` (a computed-jump location is also one when the instruction calls a function
//!   with a call fixup): the function store has no call-fixup attribute, so no function has one
//!   (see [`CallFixupAnalyzer`](crate::app::plugin::core::disassembler::call_fixup_analyzer)).
//! * `hasUnrecoverableCallOther` reads the p-code without the instruction's p-code overrides
//!   (`getPcode(true)`): an override changes the flow ops (`CALL`, `RETURN`, `BRANCH`), never a
//!   `CALLOTHER` or the `BRANCHIND` that follows it.
//! * The `ConcurrentQ` thread pool, `DecompilerCallback` and `ParallelDecompiler`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::app::cmd::function::create_function_cmd::{fixup_function_body, function_containing};
use crate::app::cmd::function::decompiler_switch_analysis_cmd::DecompilerSwitchAnalysisCmd;
use crate::app::decompiler::decomp_interface::DecompInterface;
use crate::app::decompiler::decompile_results::DecompileResults;
use crate::app::plugin::core::analysis::switch_analysis_decompile_configurer::SwitchAnalysisDecompileConfigurer;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::function::{FunctionId, FunctionRecord};
use crate::program::database::program_db::{DeferredAnalysis, ProgramDB};
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::{Instr, ProgramHandles};
use crate::program::model::block::SimpleBlockModel;
use crate::program::model::data::data_type::DataType;
use crate::program::model::lang::inject_payload::{CALLOTHERFIXUP_TYPE, EXECUTABLEPCODE_TYPE};
use crate::program::model::lang::language::Language;
use crate::program::model::lang::CompilerSpec;
use crate::program::model::listing::instruction_record::InstructionView;
use crate::program::model::listing::Program;
use crate::program::model::pcode::{OpCode, PcodeOp, Varnode};
use crate::util::system_utilities::SystemUtilities;
use crate::program::model::symbol::{RefType, Reference};
use crate::program::util::context_evaluator::ContextEvaluator;
use crate::program::util::context_evaluator_adapter::ContextEvaluatorAdapter;
use crate::program::util::symbolic_propogator::SymbolicPropogator;
use crate::program::util::varnode_context::VarnodeContext;
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;
use crate::util::undefined_function::find_entry_block;

const NAME: &str = "Decompiler Switch Analysis";

/// How many functions are decompiled together before their jump tables are applied.
const SWITCH_BATCH: usize = 64;

/// The shared state of the decompiling workers: the next function to take, the end of the batch
/// they may take up to, the number finished, and the finished results (or a worker's panic).
struct Batches {
    next: usize,
    limit: usize,
    done: usize,
    results: Vec<Option<Result<DecompileResults, Box<dyn std::any::Any + Send>>>>,
    stop: bool,
}
const DESCRIPTION: &str = "Creates switch statements for dynamic instructions using Decompiler.";

const OPTION_NAME_DECOMPILER_TIMEOUT_SECS: &str = "Analysis Decompiler Timeout (sec)";
const OPTION_DESCRIPTION_DECOMPILER_TIMEOUT_SECS: &str = "Set timeout in seconds for analyzer decompiler calls.";
/// `OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS`.
pub const OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS: i32 = 60;

/// A function the analysis decompiles: a defined function, or the entry of code that is in none
/// (Java's `UndefinedFunction`, whose body is the entry address alone).
#[derive(Clone)]
struct Candidate {
    entry: Address,
    body: AddressSet,
}

/// Port of `DecompilerSwitchAnalyzer`; see the module docs for what differs.
pub struct DecompilerSwitchAnalyzer {
    base: AbstractAnalyzerBase,
    decompiler_timeout_seconds_option: i32,
    /// `injectPayloadCache`: whether a callother index has an injection.
    inject_payload_cache: HashMap<i64, bool>,
    hit_non_returning_thunk_function: bool,
}

impl DecompilerSwitchAnalyzer {
    /// `DecompilerSwitchAnalyzer()`: an instruction analyzer at `CODE_ANALYSIS`, enabled by
    /// default, that can be run once on a selection.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(NAME, DESCRIPTION, AnalyzerType::InstructionAnalyzer);
        base.set_priority(AnalysisPriority::code_analysis());
        base.set_default_enablement(true);
        base.set_supports_one_time_analysis(true);
        DecompilerSwitchAnalyzer {
            base,
            decompiler_timeout_seconds_option: OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS,
            inject_payload_cache: HashMap::new(),
            hit_non_returning_thunk_function: false,
        }
    }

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
        let locations = self.find_locations(program, set, monitor)?;
        if locations.is_empty() {
            return Ok(true);
        }

        let (defined_functions, undefined_functions) = self.find_functions(program, &locations, monitor)?;

        if self.hit_non_returning_thunk_function {
            self.hit_non_returning_thunk_function = false;
            // if hit a non-returning function, code needs to be fixed up before wasting time on
            // analyzing potentially bad code. This will also clean out locations that were thunks
            // for the next go round.
            self.restart_remaining_later(program, &defined_functions, &undefined_functions);
            return Ok(true);
        }

        monitor.check_cancelled()?;
        self.run_decompiler_analysis(program, &defined_functions, monitor)?;
        monitor.check_cancelled()?;
        self.run_decompiler_analysis(program, &undefined_functions, monitor)?;
        monitor.check_cancelled()?;
        Ok(true)
    }

    /// `restartRemainingLater`: schedules this analysis again, over the bodies of the functions
    /// found, after the code has been fixed up.
    fn restart_remaining_later(&self, program: &ProgramDB, defined: &[Candidate], undefined: &[Candidate]) {
        let mut func_set = AddressSet::new();
        for function in defined.iter().chain(undefined) {
            func_set.add_set(&function.body);
        }
        let timeout = self.decompiler_timeout_seconds_option;
        program.request_analysis(DeferredAnalysis {
            name: format!("{NAME} - One Time"),
            priority: self.base.get_priority().priority(),
            set: func_set,
            run: Arc::new(move |db, set, monitor| {
                let mut analyzer = DecompilerSwitchAnalyzer::new();
                analyzer.decompiler_timeout_seconds_option = timeout;
                analyzer.added_to(db, set, monitor).unwrap_or(false)
            }),
        });
        Msg::info("DecompilerSwitchAnalyzer", &"hit non-returning function, restarting decompiler switch analyzer later");
    }

    /// `runDecompilerAnalysis`: decompiles `functions` and applies the jump tables of each result.
    fn run_decompiler_analysis(
        &self,
        program: &ProgramDB,
        functions: &[Candidate],
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        if functions.is_empty() {
            return Ok(());
        }
        let open = || {
            let mut decompiler = DecompInterface::new();
            SwitchAnalysisDecompileConfigurer::new().configure(&mut decompiler);
            if decompiler.open_program(program) {
                Ok(decompiler)
            } else {
                Err(decompiler.get_last_message().unwrap_or("Unable to open the program").to_string())
            }
        };
        let first = match open() {
            Ok(decompiler) => decompiler,
            Err(message) => {
                Msg::error("DecompilerSwitchAnalyzer", &message);
                return Ok(());
            }
        };
        let timeout = self.decompiler_timeout_seconds_option;
        let workers = SystemUtilities::get_default_thread_pool_size().min(functions.len()).max(1);
        // Within a batch the biggest body is taken first, so the longest decompile does not wait for a free thread
        // behind the small ones; where a result goes (its position in `functions`) is not affected
        let dispatch: Vec<usize> = (0..functions.len())
            .step_by(SWITCH_BATCH)
            .flat_map(|start| {
                let mut window: Vec<usize> = (start..(start + SWITCH_BATCH).min(functions.len())).collect();
                window.sort_by_key(|&i| std::cmp::Reverse(functions[i].body.num_addresses()));
                window
            })
            .collect();
        let state = Mutex::new(Batches { next: 0, limit: 0, done: 0, results: (0..functions.len()).map(|_| None).collect(), stop: false });
        let changed = Condvar::new();
        let work = |decompiler: &DecompInterface<'_>| loop {
            let index = {
                let mut batches = state.lock().unwrap_or_else(|p| p.into_inner());
                loop {
                    if batches.stop {
                        return;
                    }
                    if batches.next < batches.limit {
                        break;
                    }
                    batches = changed.wait(batches).unwrap_or_else(|p| p.into_inner());
                }
                batches.next += 1;
                dispatch[batches.next - 1]
            };
            let result = catch_unwind(AssertUnwindSafe(|| decompiler.decompile_function_at(&functions[index].entry, timeout, monitor)));
            let mut batches = state.lock().unwrap_or_else(|p| p.into_inner());
            batches.results[index] = Some(result);
            batches.done += 1;
            changed.notify_all();
        };
        let mut outcome = Ok(());
        std::thread::scope(|scope| {
            for _ in 1..workers {
                scope.spawn(|| {
                    if let Ok(decompiler) = open() {
                        work(&decompiler);
                    }
                });
            }
            scope.spawn(|| work(&first));
            // The functions of a batch are decompiled together, against the program as the previous
            // batches left it, and their jump tables applied in list order (smallest body first) once all are done: a
            // result never depends on how the threads were scheduled, nor on the number of them.
            let mut start = 0;
            while start < functions.len() {
                let end = (start + SWITCH_BATCH).min(functions.len());
                {
                    let mut batches = state.lock().unwrap_or_else(|p| p.into_inner());
                    batches.limit = end;
                    changed.notify_all();
                    while batches.done < end {
                        batches = changed.wait_timeout(batches, Duration::from_millis(100)).unwrap_or_else(|p| p.into_inner()).0;
                        if monitor.is_cancelled() {
                            break;
                        }
                    }
                }
                for index in start..end {
                    if let Err(cancelled) = monitor.check_cancelled() {
                        outcome = Err(cancelled);
                        break;
                    }
                    let result = state.lock().unwrap_or_else(|p| p.into_inner()).results[index].take();
                    match result {
                        Some(Ok(results)) => {
                            let mut cmd = DecompilerSwitchAnalysisCmd::new(results);
                            cmd.apply(program, monitor);
                        }
                        Some(Err(payload)) => {
                            state.lock().unwrap_or_else(|p| p.into_inner()).stop = true;
                            changed.notify_all();
                            std::panic::resume_unwind(payload);
                        }
                        None => {}
                    }
                }
                if outcome.is_err() {
                    break;
                }
                start = end;
            }
            state.lock().unwrap_or_else(|p| p.into_inner()).stop = true;
            changed.notify_all();
        });
        outcome
    }

    /// `findFunctions`: the function of each location, split into defined and undefined ones.
    /// A thunk is dropped, unless it does not return, which is remembered.
    fn find_functions(
        &mut self,
        program: &ProgramDB,
        locations: &[Address],
        monitor: &dyn TaskMonitor,
    ) -> Result<(Vec<Candidate>, Vec<Candidate>), CancelledException> {
        let mut defined: BTreeMap<Address, Candidate> = BTreeMap::new();
        let mut undefined: BTreeMap<Address, Candidate> = BTreeMap::new();
        for location in locations {
            monitor.check_cancelled()?;
            let Some(found) = find_function_for_location(program, location, monitor)? else { continue };
            // kids, don't do thunks
            if let FoundFunction::Defined(record) = &found {
                if record.is_thunk() {
                    // unless they are non-returning
                    let no_return = program
                        .get_function_store()
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .has_no_return(record.id());
                    if no_return {
                        self.hit_non_returning_thunk_function = true;
                    }
                    continue;
                }
            }
            match found {
                FoundFunction::Defined(record) => {
                    defined.insert(
                        record.entry().clone(),
                        Candidate { entry: record.entry().clone(), body: record.body().clone() },
                    );
                }
                FoundFunction::Undefined(entry) => {
                    undefined.insert(
                        entry.clone(),
                        Candidate { body: AddressSet::from_address(entry.clone()), entry },
                    );
                }
            }
        }
        // Java decompiles the functions in parallel (`ParallelDecompiler`) and applies each one's switches as its
        // decompile finishes, so the smaller functions are labelled first (whose labels name a case shared by two
        // functions' switches): the same order, taken sequentially
        let mut defined: Vec<Candidate> = defined.into_values().collect();
        defined.sort_by_key(|candidate| candidate.body.num_addresses());
        Ok((defined, undefined.into_values().collect()))
    }

    /// `findLocations`: the instructions that could be an unrecovered switch: computed jumps whose
    /// target is not blocked by a `CALLOTHER` with no injection.
    ///
    /// # Errors
    /// [`CancelledException`] when `monitor` is cancelled.
    fn find_locations(
        &mut self,
        program: &ProgramDB,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
    ) -> Result<Vec<Address>, CancelledException> {
        monitor.set_message("Finding function locations...");
        let total = set.num_addresses() as i64;
        monitor.initialize(total);
        let max_address = set.max_address();
        let mut locations = Vec::new();
        let handles = ProgramHandles::of(program);

        let mut ranges = set.address_ranges();
        while let Some(range) = ranges.next() {
            let candidates: Vec<(Instr, Vec<PcodeOp>)> = {
                let view = handles.lock();
                view.listing
                    .instructions_in(range.min_address(), range.max_address())
                    .filter_map(|id| {
                        let instr = view.instr(id);
                        let flow_type = instr.flow_type;
                        if !flow_type.is_jump() || !flow_type.is_computed() {
                            return None;
                        }
                        let snapshot = view.listing.snapshot(id, handles.memory().as_ref());
                        let pcode = InstructionView::new(view.listing.record(id), &snapshot).pcode(None);
                        Some((instr, pcode))
                    })
                    .collect()
            };
            for (instr, pcode) in candidates {
                monitor.check_cancelled()?;

                // check for break type construct
                if self.has_unrecoverable_call_other(program, &pcode) {
                    continue;
                }

                let address = instr.min.clone();
                if let Some(max) = &max_address {
                    let remaining = max.unsigned_offset().wrapping_sub(address.unsigned_offset()) as i64
                        + i64::from(address.space().size() / 8).max(1);
                    monitor.set_progress(total - remaining);
                }
                locations.push(address);
            }
        }
        Ok(locations)
    }

    /// `hasUnrecoverableCallOther`: whether `pcode` of a branching instruction computes its
    /// destination from the output of a `CALLOTHER` that has no associated injection. With an
    /// injection the destination might yet be recoverable.
    fn has_unrecoverable_call_other(&mut self, program: &ProgramDB, pcode: &[PcodeOp]) -> bool {
        let mut call_other_outputs: HashSet<Varnode> = HashSet::new();

        for op in pcode {
            if op.opcode == OpCode::CallOther {
                // if callother has defined pcode inject replacement then could recover
                if self.has_pcode_inject(program, op) {
                    continue;
                }
                // save callother output varnode
                if let Some(dest) = &op.output {
                    call_other_outputs.insert(dest.clone());
                }
                continue;
            }
            if !call_other_outputs.is_empty() && op.opcode == OpCode::BranchInd {
                // check if branching to an output varnode of callother
                if op.inputs.first().is_some_and(|target| call_other_outputs.contains(target)) {
                    // target is computed from a callother output
                    return true;
                }
                continue;
            }

            // if have a callother destinations, check for it as an input
            if !call_other_outputs.is_empty() {
                for input in &op.inputs {
                    if call_other_outputs.contains(input) {
                        if let Some(dest) = &op.output {
                            call_other_outputs.insert(dest.clone());
                        }
                    }
                }
            }
        }
        false
    }

    /// `hasPcodeInject`: whether the `CALLOTHER` op has an associated injection.
    fn has_pcode_inject(&mut self, program: &ProgramDB, op: &PcodeOp) -> bool {
        let Some(index) = op.inputs.first().map(|v| v.get_offset()) else { return false };
        self.find_pcode_injection(program, index)
    }

    /// `findPcodeInjection`: whether a callother pcode op has a pcode injection attached to it.
    /// The segment op is special: its injection is the executable p-code `segment_pcode`.
    fn find_pcode_injection(&mut self, program: &ProgramDB, call_other_index: i64) -> bool {
        if let Some(&known) = self.inject_payload_cache.get(&call_other_index) {
            return known;
        }
        let op_name = program.get_language().get_user_defined_op_name(call_other_index as i32);
        let has_payload = program.basic_compiler_spec().is_some_and(|spec| {
            let library = spec.get_pcode_inject_library();
            if op_name.as_deref() == Some("segment") {
                // segment is special named injection
                library.get_payload(EXECUTABLEPCODE_TYPE, Some("segment_pcode")).is_some()
            } else {
                library.get_payload(CALLOTHERFIXUP_TYPE, op_name.as_deref()).is_some()
            }
        });

        // save payload in cache for next lookup
        self.inject_payload_cache.insert(call_other_index, has_payload);
        has_payload
    }
}

impl Default for DecompilerSwitchAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// What `FindFunctionCallback.process` answers for a location.
enum FoundFunction {
    Defined(FunctionRecord),
    Undefined(Address),
}

/// `FindFunctionCallback.process`: the function the jump at `location` belongs to, `None` when
/// the location has a computed flow reference already, when the jump resolves by itself and its
/// function (if any) does not return, or when no function can be had.
fn find_function_for_location(
    program: &ProgramDB,
    location: &Address,
    monitor: &dyn TaskMonitor,
) -> Result<Option<FoundFunction>, CancelledException> {
    monitor.increment_progress(1);
    let references_from = ProgramHandles::of(program).lock().references_from(location);

    // if any flow references, don't do it.
    //   This could be changed to one, for things that might not have gotten all references
    if references_from.iter().any(|reference| reference.reference_type().is_computed()) {
        return Ok(None);
    }

    if resolve_computable_flow(program, location, monitor)? {
        // an instruction that is no call fixup (see the module docs): fixup the function body
        let fixup_func = function_containing(program, location);
        if let Some(function) = fixup_func {
            // fixupFunctionBody throws only for a cancel; a body the store refuses is left as is
            let _ = fixup_function_body(program, Some(function.id()), monitor);
            // send function back, so non-returning nature will be picked up
            if has_no_return(program, function.id()) {
                if let Some(record) = program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function(function.id()).cloned() {
                    return Ok(Some(FoundFunction::Defined(record)));
                }
            }
        }
        return Ok(None);
    }

    if let Some(function) = function_containing(program, location) {
        return Ok(Some(FoundFunction::Defined(function)));
    }
    // UndefinedFunction.findFunctionUsingSimpleBlockModel
    monitor.set_message(&format!("Find undefined entry for {location} (simple model)"));
    if ProgramHandles::of(program).lock().instruction_containing(location).is_none() {
        // if no instruction, don't try getting the function body
        return Ok(None);
    }
    let model = SimpleBlockModel::new(program);
    match find_entry_block(&model, location, monitor) {
        Ok(Some(block)) => Ok(Some(FoundFunction::Undefined(block.first_start_address().clone()))),
        Ok(None) | Err(_) => Ok(None),
    }
}

fn has_no_return(program: &ProgramDB, id: FunctionId) -> bool {
    program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).has_no_return(id)
}

/// `resolveComputableFlow`: flows constants from the start of the basic block holding `location`,
/// and says whether exactly one computed flow reference to memory was found there. If the jump
/// target is computable with only the instructions of the basic block it is in, it is not a
/// switch statement.
fn resolve_computable_flow(
    program: &ProgramDB,
    location: &Address,
    monitor: &dyn TaskMonitor,
) -> Result<bool, CancelledException> {
    // NOTE: Assumption, the decompiler won't get the switch if there is no guard
    let model = SimpleBlockModel::new(program);
    // NOTE: Assumption, we have found all flows leading to the switch that might split the basic
    // block
    let Some(jump_block) = model.first_code_block_containing(location, monitor)? else { return Ok(false) };

    let mut propagator = SymbolicPropogator::with_options(Arc::new(program.shared_handle()), false);
    let mut evaluator = CountingEvaluator { adapter: ContextEvaluatorAdapter::new(), program, found_count: 0 };
    propagator.flow_constants(jump_block.first_start_address(), Some(jump_block.body()), &mut evaluator, false, monitor)?;

    // only found one reference
    // NOTE: This is overly protective, since we restricted the constant following to the block
    Ok(evaluator.found_count == 1)
}

/// The anonymous `ContextEvaluatorAdapter` of `resolveComputableFlow`: counts the computed flow
/// references into memory and places none of them.
struct CountingEvaluator<'a> {
    adapter: ContextEvaluatorAdapter,
    program: &'a ProgramDB,
    found_count: usize,
}

impl ContextEvaluator for CountingEvaluator<'_> {
    fn evaluate_context_before(
        &mut self,
        _context: &mut VarnodeContext,
        instr: &dyn crate::program::model::listing::Instruction,
    ) -> bool {
        // The release: there shouldn't be any branching because a branch would split a block, but
        // there could be internal p-code branches, as the basic block algorithm can't detect these
        // cases correctly. Stop at an instruction that has one.
        instr.get_pcode().iter().any(|op| op.opcode == OpCode::CBranch)
    }

    fn evaluate_context(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn crate::program::model::listing::Instruction,
    ) -> bool {
        self.adapter.evaluate_context(context, instr)
    }

    fn evaluate_reference(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn crate::program::model::listing::Instruction,
        _pcodeop: i32,
        address: &Address,
        _size: i32,
        _data_type: Option<&dyn DataType>,
        ref_type: RefType,
    ) -> bool {
        // go ahead and place the reference, since it is a constant.
        if ref_type.is_computed()
            && ref_type.is_flow()
            && Program::get_memory(self.program).is_some_and(|memory| memory.contains(address))
        {
            self.found_count += 1;
        }
        false
    }

    fn evaluate_constant(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn crate::program::model::listing::Instruction,
        pcodeop: i32,
        constant: &Address,
        size: i32,
        data_type: Option<&dyn DataType>,
        ref_type: RefType,
    ) -> Option<Address> {
        self.adapter.evaluate_constant(context, instr, pcodeop, constant, size, data_type, ref_type)
    }

    fn evaluate_destination(
        &mut self,
        context: &mut VarnodeContext,
        instruction: &dyn crate::program::model::listing::Instruction,
    ) -> bool {
        self.adapter.evaluate_destination(context, instruction)
    }

    fn evaluate_return(
        &mut self,
        ret_vn: &Varnode,
        context: &mut VarnodeContext,
        instruction: &dyn crate::program::model::listing::Instruction,
    ) -> bool {
        self.adapter.evaluate_return(ret_vn, context, instruction)
    }

    fn unknown_value(
        &mut self,
        context: &mut VarnodeContext,
        instruction: &dyn crate::program::model::listing::Instruction,
        node: &Varnode,
    ) -> Option<i64> {
        self.adapter.unknown_value(context, instruction, node)
    }

    fn follow_false_conditional_branches(&self) -> bool {
        // The release: a branch would split the block, but there could be internal branches.
        false
    }

    fn evaluate_symbolic_reference(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn crate::program::model::listing::Instruction,
        address: &Address,
    ) -> bool {
        self.adapter.evaluate_symbolic_reference(context, instr, address)
    }

    fn allow_access(&mut self, _context: &mut VarnodeContext, _addr: &Address) -> bool {
        false
    }
}

impl AbstractAnalyzer for DecompilerSwitchAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        program.get_language().is_some_and(|language| language.supports_pcode())
    }

    fn get_default_enablement(&self, _program: &dyn Program) -> bool {
        true
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            OPTION_NAME_DECOMPILER_TIMEOUT_SECS,
            Box::new(self.decompiler_timeout_seconds_option),
            None,
            OPTION_DESCRIPTION_DECOMPILER_TIMEOUT_SECS,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.decompiler_timeout_seconds_option =
            options.get_int(OPTION_NAME_DECOMPILER_TIMEOUT_SECS, self.decompiler_timeout_seconds_option);
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(true) };
        self.added_to(db, set, monitor)
    }
}

#[cfg(test)]
mod tests;
