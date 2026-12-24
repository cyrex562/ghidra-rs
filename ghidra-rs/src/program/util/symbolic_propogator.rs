//! Port of `ghidra.program.util.SymbolicPropogator`.
//!
//! Simulates the flow of constants (and register-relative values) through a subroutine's
//! p-code, creating references and recording register values along the way. It is built on two
//! other classes: [`VarnodeContext`] (the register/memory value store the interpreter reads and
//! writes) and [`ContextEvaluator`] (the caller-supplied callback interface).
//!
//! # Rust shape
//!
//! Java declares `SymbolicPropogator` a concrete class that nothing extends, so it is a plain
//! `struct` (this type used to be a trait, kept as a dependency-cycle cut-point). It works over
//! the concrete [`ProgramDB`]: instructions come from the listing store, references are added to
//! the reference store, functions come from the function store.
//!
//! The Java class is split across three files here, all `impl SymbolicPropogator`:
//!
//! * this file: construction, the body-following [`flow_constants`](SymbolicPropogator::flow_constants)
//!   worklist, call side effects, register value queries and the instruction/function caches;
//! * `apply_pcode`: the p-code interpreter (`applyPcode`) and p-code injection;
//! * `references`: reference creation (`makeReference` and the param/return/load/store
//!   reference producers).
//!
//! # Differences from Java
//!
//! * **Overloads** get suffixes: the three `flowConstants` overloads are
//!   [`flow_constants`](SymbolicPropogator::flow_constants) /
//!   [`flow_constants_with_context`](SymbolicPropogator::flow_constants_with_context) /
//!   [`flow_constants_from`](SymbolicPropogator::flow_constants_from) and the two
//!   `makeReference` overloads are [`make_reference`](SymbolicPropogator::make_reference) /
//!   [`make_reference_full`](SymbolicPropogator::make_reference_full).
//! * **The evaluator** is a required `&mut dyn ContextEvaluator` argument of every `flowConstants`
//!   call (Java stores it in a field and null-checks it in places, but dereferences it
//!   unconditionally in `CBRANCH`, so a null evaluator never worked) and is threaded through the
//!   interpreter instead of being kept in a field.
//! * **The context** is owned by the propagator (`context`); an external context passed to
//!   [`flow_constants_with_context`](SymbolicPropogator::flow_constants_with_context) is used for
//!   the whole flow, including call side effects (Java's `handleFunctionSideEffects` reads the
//!   field `context` even when an external one was given).
//! * **`programContext`/`spaceContext`**: Java swaps two `ProgramContextImpl`s around the flow;
//!   only `programContext` is ever read (by `VarnodeContext`'s `getRegisterValueAddressRanges` /
//!   `hasValueOverRange`, and nothing writes it), so each `VarnodeContext` gets a fresh, empty one
//!   and `spaceContext` is not kept. The program's own register values at the start address are
//!   copied into the flow from the program's context, as `flowConstants` does.
//! * **Overlay spaces** do not exist in this crate's address model, so `memorySpaces` only holds
//!   the default code/data spaces and `getOverlayAddress` is the identity.
//! * **Functions** are [`FunctionRecord`]s, which carry no parameters, signature or parent
//!   namespace (the call fixup, the stack purge size and the signature are read from the function
//!   store by id, see the `parameter_storage` module). The parameter-reference pass reads the
//!   function's parameters as the function store has them, with the storage the calling
//!   convention assigns, and passes no data type on to the evaluator: the data type's one effect
//!   there that the default options leave on, applying a function definition to a pointer to one
//!   (`createFunctionApplySignature`), is not ported. `CallDepthChangeInfo.getStackDepthChange` (a user override of a call's
//!   stack depth) is not ported, so `addStackOverride` is the identity.
//! * **Instruction identity.** Java compares `instr.getPrototype().hashCode()` to detect a run of
//!   the same instruction; here the hash is taken over the mnemonic, operand text and length
//!   (equal prototypes have equal text and length, and the byte comparison that follows decides).
//! * `AssertException`s become panics, as elsewhere in this crate; `conflicts` (an address set
//!   Java never adds to) is not kept.

mod apply_pcode;
mod parameter_storage;
mod references;

use crate::util::fast_hash::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::program::database::function::FunctionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView, AddressSpace, SpecialAddress};
use crate::program::model::lang::compiler_spec::CompilerSpec;
use crate::program::model::lang::prototype_model::UNKNOWN_EXTRAPOP;
use crate::program::model::lang::register::{Register, RegisterRef};
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::{BasicCompilerSpec, Language, ProcessorContextView, PrototypeModel};
use crate::program::model::listing::function::{INVALID_STACK_DEPTH_CHANGE, UNKNOWN_STACK_DEPTH_CHANGE};
use crate::program::model::listing::{FlowOverride, Instruction, Program, ProgramContext};
use crate::program::model::pcode::{OpCode, Varnode};
use crate::program::model::symbol::RefType;
use crate::program::util::context_evaluator::ContextEvaluator;
use crate::program::util::program_context_impl::ProgramContextImpl;
use crate::program::util::varnode_context::VarnodeContext;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;
use crate::util::Msg;

/// Mask for sub-piece extraction, indexed by size in bytes (`maskSize`).
pub(crate) const MASK_SIZE: [i64; 9] = [
    0xff,
    0xff,
    0xffff,
    0xff_ffff,
    0xffff_ffff,
    0xff_ffff_ffff,
    0xffff_ffff_ffff,
    0xff_ffff_ffff_ffff,
    -1,
];

/// Maximum exact instructions to execute (ie. a run of shift instructions).
const MAX_EXACT_INSTRUCTIONS: i32 = 100;

/// Indicates not currently executing code that has already been followed.
const NOT_CONTINUING_CURRENTLY: i32 = -1;

/// Maximum instructions to continue along a path that has been followed already.
const MAX_EXTRA_INSTRUCTION_FLOW: i32 = 16;

/// Number of entries the instruction/function caches hold before they are emptied.
const CACHE_SIZE: usize = 4096;

/// A constant value or register-relative value produced by constant propagation.
///
/// Port of `SymbolicPropogator.Value`.
#[derive(Debug, Clone, PartialEq)]
pub struct SymbolicValue {
    relative_register: Option<RegisterRef>,
    value: i64,
}

impl SymbolicValue {
    /// Construct a plain constant value.
    pub fn new_constant(value: i64) -> Self {
        SymbolicValue { relative_register: None, value }
    }

    /// Construct a value relative to the given register.
    pub fn new_relative(relative_register: RegisterRef, value: i64) -> Self {
        SymbolicValue { relative_register: Some(relative_register), value }
    }

    /// Constant value. This value is register-relative if
    /// [`SymbolicValue::is_register_relative_value`] returns true.
    ///
    /// Port of `SymbolicPropogator.Value.getValue()`.
    pub fn get_value(&self) -> i64 {
        match &self.relative_register {
            Some(reg) => {
                let size = reg.bit_length();
                let shift = (64 - size) as u32;
                self.value.wrapping_shl(shift).wrapping_shr(shift)
            }
            None => self.value,
        }
    }

    /// True if this value is relative to a particular input register.
    ///
    /// Port of `SymbolicPropogator.Value.isRegisterRelativeValue()`.
    pub fn is_register_relative_value(&self) -> bool {
        self.relative_register.is_some()
    }

    /// The relative register, or `None` if this value is a simple constant.
    ///
    /// Port of `SymbolicPropogator.Value.getRelativeRegister()`.
    pub fn get_relative_register(&self) -> Option<RegisterRef> {
        self.relative_register.clone()
    }
}

/// A flow waiting to be followed: where it came from, where it goes, the kind of flow, and the
/// p-code index to resume at. Creating one saves the context's memory state; popping it restores
/// it.
///
/// Port of `SymbolicPropogator.SavedFlowState`.
pub(crate) struct SavedFlowState {
    flow_type: Option<RefType>,
    source: Address,
    destination: Address,
    pcode_index: i32,
    continue_after_hitting_flow: i32,
}

impl SavedFlowState {
    /// Saves `v_context`'s state (keeping the temporary unique values when resuming inside an
    /// instruction) and records the flow.
    pub(crate) fn new(
        v_context: &mut VarnodeContext,
        flow_type: Option<RefType>,
        source: Address,
        destination: Address,
        pcode_index: i32,
        continue_after_hitting_flow: i32,
    ) -> Self {
        v_context.push_mem_state(pcode_index != 0);
        SavedFlowState { flow_type, source, destination, pcode_index, continue_after_hitting_flow }
    }

    /// Restores the state saved when this flow was created.
    fn restore_state(&self, v_context: &mut VarnodeContext) {
        v_context.pop_mem_state();
    }
}

/// Simulates the flow of constants through a subroutine, creating references and recording
/// register values along the way.
///
/// Port of `ghidra.program.util.SymbolicPropogator`; see the module docs.
pub struct SymbolicPropogator {
    program: Arc<ProgramDB>,
    language: Arc<SleighLanguage>,
    compiler_spec: Option<Arc<BasicCompilerSpec>>,
    /// The value store. Taken out for the duration of a flow that uses it.
    context: Option<VarnodeContext>,
    record_start_end_state: bool,
    debug: bool,

    /// Real memory spaces a speculative reference may point into (default space first).
    memory_spaces: Vec<Arc<AddressSpace>>,
    /// True if the data space and default space are the same space.
    default_spaces_are_the_same: bool,

    canceled: bool,
    read_executable_address: bool,
    /// Body of processed instructions.
    visited_body: AddressSet,
    /// No branching so far; shared with evaluators that ask `encounteredBranch()` while the
    /// propagator is running them.
    hit_code_flow: Arc<std::sync::atomic::AtomicBool>,

    pointer_mask: i64,
    pointer_size: i32,

    // Used to stop runs of the same exact instruction.
    last_full_hash_code: i64,
    last_instr_code: i64,
    same_instr_count: i32,

    check_for_param_refs: bool,
    check_for_param_pointer_refs: bool,
    check_for_return_refs: bool,
    check_for_stored_refs: bool,

    // Caches that avoid re-reading the program (see the Java class's note on lock contention).
    instruction_flows_cache: HashMap<Address, Vec<Address>>,
    pcode_cache: HashMap<Address, Arc<Vec<crate::program::model::pcode::PcodeOp>>>,
    instruction_at_cache: HashMap<Address, Option<Arc<dyn Instruction>>>,
    instruction_containing_cache: HashMap<Address, Option<Arc<dyn Instruction>>>,
    function_at_cache: HashMap<Address, Option<FunctionRecord>>,
    /// Call-other index to the `(type, name)` of the payload that handles it.
    inject_payload_cache: HashMap<i64, Option<(i32, String)>>,
}

impl SymbolicPropogator {
    /// Create a propagator for `program` that records all values at the beginning and ending of
    /// instructions. Recording all values can take more time and memory, so when the
    /// [`ContextEvaluator`] callback mechanism is used, prefer
    /// [`with_options`](Self::with_options) with `false`.
    ///
    /// Port of `SymbolicPropogator(Program)`.
    pub fn new(program: Arc<ProgramDB>) -> Self {
        Self::with_options(program, true)
    }

    /// Create a propagator for `program`, either recording the register state at the start/end of
    /// each instruction or not.
    ///
    /// NOTE: to inspect values at instructions after `flow_constants` has completed, pass `true`
    /// for `record_start_end_state`; with a custom evaluator pass `false`.
    ///
    /// Port of `SymbolicPropogator(Program, boolean)`.
    pub fn with_options(program: Arc<ProgramDB>, record_start_end_state: bool) -> Self {
        let language = program.get_language().clone();
        let compiler_spec = program
            .get_compiler_spec_id()
            .and_then(|id| language.get_basic_compiler_spec_by_id(&id).ok());

        // set up a pointer mask to be used when creating pointers into this memory
        let mut pointer_size = Program::get_default_pointer_size(&*program);
        if pointer_size > 8 {
            pointer_size = 8;
        }
        let pointer_mask = MASK_SIZE[pointer_size.clamp(0, 8) as usize];

        let mut context =
            VarnodeContext::new(program.clone(), Some(Self::new_program_context(&language)), record_start_end_state);
        context.set_debug(false);
        SymbolicPropogator {
            program,
            language,
            compiler_spec,
            context: Some(context),
            record_start_end_state,
            debug: false,
            memory_spaces: Vec::new(),
            default_spaces_are_the_same: false,
            canceled: false,
            read_executable_address: false,
            visited_body: AddressSet::new(),
            hit_code_flow: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pointer_mask,
            pointer_size,
            last_full_hash_code: 0,
            last_instr_code: -1,
            same_instr_count: 0,
            check_for_param_refs: true,
            check_for_param_pointer_refs: true,
            check_for_return_refs: true,
            check_for_stored_refs: true,
            instruction_flows_cache: HashMap::default(),
            pcode_cache: HashMap::default(),
            instruction_at_cache: HashMap::default(),
            instruction_containing_cache: HashMap::default(),
            function_at_cache: HashMap::default(),
            inject_payload_cache: HashMap::default(),
        }
    }

    /// Enable/disable verbose debug logging of each instruction/p-code op as it is evaluated.
    ///
    /// Port of `setDebug(boolean)`.
    pub fn set_debug(&mut self, debug: bool) {
        self.debug = debug;
        if let Some(context) = &mut self.context {
            context.set_debug(debug);
        }
    }

    /// The value store (when no flow is running).
    fn ctx(&self) -> &VarnodeContext {
        self.context.as_ref().expect("the propagator's context is in use by a running flow")
    }

    /// The program being analyzed.
    pub fn program(&self) -> &Arc<ProgramDB> {
        &self.program
    }

    // ------------------------------------------------------------------ flowConstants

    /// Process a subroutine using the processor function. The process function can control what
    /// flows are followed and when to stop.
    ///
    /// With `save_context` the propagator's own context keeps the values found (so
    /// [`get_register_value`](Self::get_register_value) sees them); without it a fresh context
    /// is used for the flow and replaces the old one.
    ///
    /// Returns the address set of instructions that were followed.
    ///
    /// Port of `flowConstants(Address, AddressSetView, ContextEvaluator, boolean, TaskMonitor)`.
    pub fn flow_constants(
        &mut self,
        start_addr: &Address,
        restrict_set: Option<&dyn AddressSetView>,
        eval: &mut dyn ContextEvaluator,
        save_context: bool,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        self.init_valid_address_spaces();

        let mut v_context = if save_context {
            self.context.take().expect("the propagator's context is in use by a running flow")
        } else {
            // Save off the current context and set the current context to a copy. This is done
            // so that the values in the context are not changed, but can be used for computation.
            let mut fresh = VarnodeContext::new(
                self.program.clone(),
                Some(Self::new_program_context(&self.language)),
                self.record_start_end_state,
            );
            fresh.set_debug(self.debug);
            fresh
        };

        v_context.flow_to_address(&SpecialAddress::no_address(), start_addr);

        // copy any current registers with values into the context
        self.copy_program_register_values(&mut v_context, start_addr);
        v_context.propogate_results(false);

        let result = self.flow_constants_from(
            &SpecialAddress::no_address(),
            start_addr,
            restrict_set,
            eval,
            &mut v_context,
            monitor,
        );

        self.read_executable_address = v_context.read_executable_code();
        // the context the flow ran in is the propagator's context from here on
        self.context = Some(v_context);
        result
    }

    /// A fresh, empty `ProgramContextImpl(language)`: what Java's propagator hands its
    /// `VarnodeContext` as `programContext`.
    fn new_program_context(language: &Arc<SleighLanguage>) -> Box<dyn ProgramContext> {
        let language: Arc<dyn Language> = language.clone();
        Box::new(ProgramContextImpl::new(language))
    }

    /// Every register the program's context holds a value for becomes a constant in the flow at
    /// `start_addr`, when the value is complete.
    fn copy_program_register_values(&self, v_context: &mut VarnodeContext, start_addr: &Address) {
        let program_context = self.program.program_context_handle();
        for reg_with_val in program_context.get_registers_with_values() {
            let Some(reg_val) = program_context.get_register_value(&reg_with_val, start_addr) else {
                continue;
            };
            if !reg_val.has_value() {
                continue;
            }
            let Some(unsigned) = reg_val.unsigned_value() else { continue };
            let reg = reg_val.register();
            let register_varnode = v_context.get_register_varnode(&reg);
            let constant = v_context.create_constant_varnode(unsigned as i64, reg.minimum_byte_size());
            v_context.put_value(Some(&register_varnode), Some(constant), false);
        }
    }

    /// Initialize address spaces to be used for a potential reference with an unknown space.
    ///
    /// Port of `initValidAddressSpaces()`.
    fn init_valid_address_spaces(&mut self) {
        let default_data_space = self.language.get_default_data_space();
        let default_space = self.language.get_default_space();
        self.default_spaces_are_the_same = default_space.space_id() == default_data_space.space_id();

        let factory = self.language.get_address_factory();
        let default_addr_space = factory.get_default_address_space();

        // Only make reference if other reference or symbol exists
        self.memory_spaces.clear();
        for space in factory.get_address_spaces() {
            if !space.is_loaded_memory_space() {
                continue;
            }
            // only default or defaultData based spaces are added
            if !(space.space_id() == default_data_space.space_id() || space.space_id() == default_space.space_id()) {
                continue;
            }
            let is_default = default_addr_space.as_ref().is_some_and(|d| d.space_id() == space.space_id());
            if is_default {
                // default space is always at index 0
                self.memory_spaces.insert(0, space);
            } else {
                self.memory_spaces.push(space);
            }
        }
    }

    /// Process a subroutine starting at `start_addr` using an existing varnode context.
    ///
    /// Port of `flowConstants(Address, AddressSetView, ContextEvaluator, VarnodeContext, TaskMonitor)`,
    /// which forwards to [`flow_constants_from`](Self::flow_constants_from) with
    /// `Address.NO_ADDRESS` as the source address.
    pub fn flow_constants_with_context(
        &mut self,
        start_addr: &Address,
        restrict_set: Option<&dyn AddressSetView>,
        eval: &mut dyn ContextEvaluator,
        v_context: &mut VarnodeContext,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        self.flow_constants_from(&SpecialAddress::no_address(), start_addr, restrict_set, eval, v_context, monitor)
    }

    /// Process a subroutine, flowing from `from_addr` into `start_addr`, using an existing
    /// varnode context. Returns the address set of instructions that were followed.
    ///
    /// Port of `flowConstants(Address, Address, AddressSetView, ContextEvaluator, VarnodeContext, TaskMonitor)`.
    pub fn flow_constants_from(
        &mut self,
        from_addr: &Address,
        start_addr: &Address,
        restrict_set: Option<&dyn AddressSetView>,
        eval: &mut dyn ContextEvaluator,
        v_context: &mut VarnodeContext,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        self.visited_body = AddressSet::new();

        // Locations that were jump and are now call targets and might be on saved future flows
        let mut do_not_flow_to: HashSet<Address> = HashSet::default();

        // prime the context stack with the entry point address
        let mut context_stack: Vec<SavedFlowState> = Vec::new();
        let first = SavedFlowState::new(
            v_context,
            None,
            from_addr.clone(),
            start_addr.clone(),
            0,
            NOT_CONTINUING_CURRENTLY,
        );
        context_stack.push(first);
        self.canceled = false;
        let mut visited_map: HashMap<Address, HashSet<Address>> = HashMap::default();

        while let Some(next_flow) = context_stack.pop() {
            monitor.check_cancelled()?;
            if self.canceled {
                return Ok(self.visited_body.clone());
            }

            let mut just_popped = true;
            let next_flow_addr = next_flow.destination.clone();
            let flow_from_addr = next_flow.source.clone();
            let flow_type = next_flow.flow_type;
            let mut pcode_start_index = next_flow.pcode_index;
            let mut continue_after_hitting_flow = next_flow.continue_after_hitting_flow;
            next_flow.restore_state(v_context);

            if let Some(flow_type) = flow_type {
                // if call flow, is inlined call, only inlined flows are pushed onto the flow stack
                if flow_type.is_call() {
                    let saved_body = self.visited_body.clone();
                    if let Some(func) = self.get_function_at(&next_flow_addr) {
                        self.flow_constants_from(
                            &next_flow.source,
                            &next_flow_addr,
                            Some(func.body()),
                            eval,
                            v_context,
                            monitor,
                        )?;
                    }
                    self.visited_body = saved_body;
                    continue;
                }

                // if jump flow, make sure it isn't jumping to another function
                if flow_type.is_jump() && !flow_type.is_conditional() {
                    // only jump to a computed location if there is no function there
                    let func = self.get_function_at(&next_flow_addr);
                    if func.as_ref().is_some_and(|f| !f.body().contains(start_addr)) {
                        // handle jump as if it were a call
                        v_context.flow_start(&next_flow_addr);
                        if let Some(jump_instr) = self.get_instruction_at(&flow_from_addr) {
                            self.handle_function_side_effects(
                                &jump_instr,
                                Some(&next_flow_addr),
                                v_context,
                                eval,
                                monitor,
                            );
                        }
                        continue;
                    }
                }
            }

            // don't follow flow if on list of jump targets that were turned into calls
            if do_not_flow_to.contains(&next_flow_addr) {
                continue;
            }

            match visited_map.get_mut(&next_flow_addr) {
                Some(visit_set) => {
                    // already flowed to nextAddr from flowFromAddr
                    if visit_set.contains(&flow_from_addr) {
                        continue;
                    }
                    // already hit nextAddr once; continue for some number of instructions
                    if continue_after_hitting_flow == NOT_CONTINUING_CURRENTLY {
                        continue_after_hitting_flow = 0;
                    }
                    visit_set.insert(flow_from_addr.clone());
                }
                None => {
                    let mut visit_set = HashSet::default();
                    // never flowed to here, but have visited before
                    if continue_after_hitting_flow == NOT_CONTINUING_CURRENTLY
                        && self.visited_body.contains(&next_flow_addr)
                    {
                        continue_after_hitting_flow = 0;
                    }
                    visit_set.insert(flow_from_addr.clone());
                    visited_map.insert(next_flow_addr.clone(), visit_set);
                }
            }

            // record new flow from one basic block to another
            v_context.flow_to_address(from_addr, &next_flow_addr);

            self.last_full_hash_code = 0;
            self.last_instr_code = -1;
            self.same_instr_count = 0;
            let mut next_addr = Some(next_flow_addr);
            while let Some(current_addr) = next_addr.take() {
                monitor.check_cancelled()?;

                // special flow start, retrieves the flow from/to saved state if there is one, and
                // applies it as if a mergeFuture flow had been done.
                v_context.flow_start(&current_addr);

                if !self.visited_body.contains(&current_addr) {
                    // got to a flow never been to before, turn off any continue flow behavior
                    continue_after_hitting_flow = NOT_CONTINUING_CURRENTLY;
                }

                if restrict_set.is_some_and(|set| !set.contains(&current_addr)) {
                    break;
                }

                let Some(mut instr) = self.get_instruction_at(&current_addr) else { break };
                let original_flow_type = instr.get_flow_type();

                // check that we aren't in a string of the same instruction
                if self.check_same_instruction_run(&instr) {
                    break;
                }

                let min_instr_address = instr.get_min_address();
                let mut max_addr = instr.get_max_address();

                // if this instruction has a delay slot, adjust maxAddr accordingly
                if instr.get_prototype().has_delay_slots() {
                    max_addr = min_instr_address.add_wrap(i64::from(instr.get_default_fall_through_offset()) - 1);
                }

                v_context.set_current_instruction(Some(instr.clone()));

                if eval.evaluate_context_before(v_context, &*instr) {
                    return Ok(self.visited_body.clone());
                }

                // apply the pcode effects
                let continue_current_trace = self.apply_pcode(
                    &mut context_stack,
                    v_context,
                    &instr,
                    pcode_start_index,
                    continue_after_hitting_flow,
                    eval,
                    monitor,
                );
                pcode_start_index = 0;

                // Allow evaluateContext routine to override the flowtype of an instruction.
                // Jumps changed to calls will now continue processing.
                if eval.evaluate_context(v_context, &*instr) {
                    return Ok(self.visited_body.clone());
                }
                instr = self.refresh_instruction(&instr);

                // if the instruction changed it's type to a call, need to handle the call side effects
                let instr_flow = instr.get_flow_type();
                if original_flow_type != instr_flow && instr_flow.is_call() {
                    for target in self.get_instruction_flows(&instr) {
                        self.handle_function_side_effects(&instr, Some(&target), v_context, eval, monitor);
                        // a jump target has already been pushed as a future flow trace
                        // need to make sure values aren't propagated into the call targets
                        do_not_flow_to.insert(target);
                    }
                }

                // if already hit a flow, only continue through code until MAX_EXTRA instructions or hit a call
                if self.visited_body.contains(&min_instr_address) && !just_popped {
                    // even if second time through, run a few more instructions to see if get to a call
                    if continue_after_hitting_flow > NOT_CONTINUING_CURRENTLY {
                        continue_after_hitting_flow += 1;
                    } else {
                        continue_after_hitting_flow = 0; // start counting, hit body
                    }
                    if continue_after_hitting_flow >= MAX_EXTRA_INSTRUCTION_FLOW || instr_flow.is_call() {
                        break;
                    }
                }
                // add this instruction to processed body set
                self.visited_body.add_range(&min_instr_address, &max_addr);

                just_popped = false;

                v_context.flow_end(&min_instr_address);

                let simple_flow = Self::is_simple_fall_through(instr_flow);
                // once we encounter any flow, must set the hitCodeFlow flag. This should be set
                // after the current instruction has been processed.
                if !simple_flow {
                    self.hit_code_flow.store(true, std::sync::atomic::Ordering::Relaxed);
                }

                // go to the fall thru address, unless this instruction had flow then add it's flow
                // to the end of the list and process other flows
                if continue_current_trace {
                    next_addr = instr.get_fall_through();
                }
            }
        }

        Ok(self.visited_body.clone())
    }

    fn is_simple_fall_through(instr_flow: RefType) -> bool {
        !instr_flow.is_call() && !instr_flow.is_jump() && !instr_flow.is_terminal() && instr_flow.has_fallthrough()
    }

    /// Check that we haven't hit a run of the same exact instruction. Uses hashes in an attempt
    /// to be as fast as possible.
    ///
    /// Returns true if we have hit the max number of exact same instructions.
    ///
    /// Port of `checkSameInstructionRun(Instruction)`.
    fn check_same_instruction_run(&mut self, instr: &Arc<dyn Instruction>) -> bool {
        let prototype_hash = Self::prototype_hash(&**instr);
        if self.last_instr_code == prototype_hash {
            // allow same prototype once, before starting to get bytes and do careful check
            if self.last_full_hash_code == 0 {
                self.last_full_hash_code = -1;
            } else {
                let instr_byte_hash_code = match instr.get_parsed_bytes() {
                    Ok(bytes) => hash_of(&bytes),
                    // this should NEVER happen, should always be able to get the bytes...
                    Err(_) => hash_of(&instr.get_mnemonic_string()),
                };
                if self.last_full_hash_code == -1 {
                    self.last_full_hash_code = instr_byte_hash_code;
                }
                if self.last_full_hash_code == instr_byte_hash_code {
                    self.same_instr_count += 1;
                    if self.same_instr_count > MAX_EXACT_INSTRUCTIONS {
                        return true;
                    }
                } else {
                    // isn't exactly the same
                    self.last_full_hash_code = 0;
                    self.same_instr_count = 0;
                }
            }
        } else {
            // isn't exactly the same
            self.same_instr_count = 0;
            self.last_full_hash_code = 0;
        }
        self.last_instr_code = prototype_hash;
        false
    }

    /// A hash that is equal for instructions of the same length and bytes. Java hashes the
    /// instruction's prototype; the bytes stand in for it here: describing the instruction
    /// (its mnemonic, operands) parses it afresh, which costs more than the rest of the check,
    /// and only a run of instructions with the same bytes is what the check looks for.
    fn prototype_hash(instr: &dyn Instruction) -> i64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        match instr.get_parsed_bytes() {
            Ok(bytes) => bytes.hash(&mut hasher),
            Err(_) => instr.get_mnemonic_string().hash(&mut hasher),
        }
        instr.get_length().hash(&mut hasher);
        // never collide with the "no previous instruction" marker
        (hasher.finish() as i64) & i64::MAX
    }

    // ------------------------------------------------------------------ caches

    /// Get the p-code for an instruction, using (and populating) the propagator's cache.
    ///
    /// Port of `getInstructionPcode(Instruction)`.
    pub fn get_instruction_pcode(&mut self, instruction: &dyn Instruction) -> Arc<Vec<crate::program::model::pcode::PcodeOp>> {
        let key = instruction.get_min_address();
        if let Some(ops) = self.pcode_cache.get(&key) {
            return Arc::clone(ops);
        }
        let ops = Arc::new(instruction.get_pcode_with_overrides(true));
        if self.pcode_cache.len() >= CACHE_SIZE {
            self.pcode_cache.clear();
        }
        self.pcode_cache.insert(key, Arc::clone(&ops));
        ops
    }

    /// Get the instruction at the given address, using (and populating) the propagator's cache.
    ///
    /// Port of `getInstructionAt(Address)`.
    pub fn get_instruction_at(&mut self, addr: &Address) -> Option<Arc<dyn Instruction>> {
        if let Some(cached) = self.instruction_at_cache.get(addr) {
            return cached.clone();
        }
        let instr = self.read_instruction_at(addr);
        self.cache_instruction(addr, instr.clone());
        instr
    }

    /// The instruction at `addr`, as the listing has it now.
    fn read_instruction_at(&self, addr: &Address) -> Option<Arc<dyn Instruction>> {
        let memory = Program::get_memory(&*self.program)?;
        let listing = self.program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        let id = listing.instruction_at(addr)?;
        self.build_instruction(&listing, id, &*memory)
    }

    fn build_instruction(
        &self,
        listing: &crate::program::database::code::listing_store::ListingStore,
        id: crate::program::database::code::listing_store::InstructionId,
        memory: &dyn crate::program::model::mem::Memory,
    ) -> Option<Arc<dyn Instruction>> {
        let program: Arc<dyn Program> = self.program.clone();
        let instruction = listing.to_instruction(id, memory, Some(program), SleighLanguage::get_address_factory(&self.language))?;
        let instruction: Arc<dyn Instruction> = Arc::new(instruction);
        Some(instruction)
    }

    /// The instruction as the listing has it now when its flow override changed under us (an
    /// evaluator overrode the flow), else `instruction` itself. The Java instruction object is
    /// live; this one is a snapshot.
    fn refresh_instruction(&mut self, instruction: &Arc<dyn Instruction>) -> Arc<dyn Instruction> {
        let addr = instruction.get_min_address();
        let stored_override = {
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            listing.instruction_at(&addr).map(|id| listing.record(id).flow_override())
        };
        match stored_override {
            Some(stored) if stored != instruction.get_flow_override() => {
                self.pcode_cache.remove(&addr);
                self.instruction_flows_cache.remove(&addr);
                self.instruction_at_cache.remove(&addr);
                self.instruction_containing_cache.clear();
                self.get_instruction_at(&addr).unwrap_or_else(|| instruction.clone())
            }
            _ => instruction.clone(),
        }
    }

    fn cache_instruction(&mut self, addr: &Address, instr: Option<Arc<dyn Instruction>>) {
        if self.instruction_at_cache.len() >= CACHE_SIZE {
            self.instruction_at_cache.clear();
        }
        self.instruction_at_cache.insert(addr.clone(), instr.clone());
        if let Some(instr) = instr {
            if self.instruction_containing_cache.len() >= CACHE_SIZE {
                self.instruction_containing_cache.clear();
            }
            self.instruction_containing_cache.insert(instr.get_max_address(), Some(instr.clone()));
            // pre-fill the pcode cache for this instruction
            self.get_instruction_pcode(&*instr);
        }
    }

    /// Get the function at the given address, using (and populating) the propagator's cache.
    ///
    /// Port of `getFunctionAt(Address)`.
    pub fn get_function_at(&mut self, addr: &Address) -> Option<FunctionRecord> {
        if let Some(cached) = self.function_at_cache.get(addr) {
            return cached.clone();
        }
        let func = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            functions.function_at(addr).cloned()
        };
        if self.function_at_cache.len() >= CACHE_SIZE {
            self.function_at_cache.clear();
        }
        self.function_at_cache.insert(addr.clone(), func.clone());
        func
    }

    /// Get the instruction containing the given address, using (and populating) the
    /// propagator's caches.
    ///
    /// Port of `getInstructionContaining(Address)`.
    pub fn get_instruction_containing(&mut self, addr: &Address) -> Option<Arc<dyn Instruction>> {
        // try at cache first
        if let Some(instr) = self.get_instruction_at(addr) {
            return Some(instr);
        }
        // then try containing
        if let Some(cached) = self.instruction_containing_cache.get(addr) {
            return cached.clone();
        }
        let instr = {
            let memory = Program::get_memory(&*self.program);
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            match (memory, listing.instruction_containing(addr)) {
                (Some(memory), Some(id)) => self.build_instruction(&listing, id, &*memory),
                _ => None,
            }
        };
        if self.instruction_containing_cache.len() >= CACHE_SIZE {
            self.instruction_containing_cache.clear();
        }
        self.instruction_containing_cache.insert(addr.clone(), instr.clone());
        instr
    }

    /// `Instruction.getNext()` on the listing's instruction: the first instruction starting after
    /// `instruction`. The propagator's instructions are built outside the listing, so the
    /// instruction's own `get_next` (the program listing's next code unit) has nothing to ask.
    pub(crate) fn get_next_instruction(&mut self, instruction: &Arc<dyn Instruction>) -> Option<Arc<dyn Instruction>> {
        let next = {
            let memory = Program::get_memory(&*self.program)?;
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            let id = listing.instruction_after(&instruction.get_min_address())?;
            self.build_instruction(&listing, id, &*memory)
        };
        next
    }

    /// `Instruction.getNext()` for an evaluator that is handed the propagator's instruction (see
    /// [`SymbolicPropogator::get_next_instruction`]) and has no propagator of its own: the first
    /// instruction of `program` that starts after `address`, built the way the propagator builds its own.
    pub(crate) fn instruction_after(program: &Arc<ProgramDB>, address: &Address) -> Option<Arc<dyn Instruction>> {
        let memory = Program::get_memory(&**program)?;
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        let id = listing.instruction_after(address)?;
        let language = program.get_language().clone();
        let handle: Arc<dyn Program> = program.clone();
        let instruction = listing.to_instruction(id, &*memory, Some(handle), SleighLanguage::get_address_factory(&language))?;
        let instruction: Arc<dyn Instruction> = Arc::new(instruction);
        Some(instruction)
    }

    fn get_instruction_flows(&mut self, instruction: &Arc<dyn Instruction>) -> Vec<Address> {
        let addr = instruction.get_min_address();
        if let Some(flows) = self.instruction_flows_cache.get(&addr) {
            return flows.clone();
        }
        // `InstructionDB.getFlows`: the destinations of the flow references from the instruction (the computed
        // jumps a switch recovery added included), not the prototype's default flows a freshly built instruction
        // reports
        let mut flows: Vec<Address> = Vec::new();
        for reference in self.program.references_from(&addr) {
            use crate::program::model::symbol::Reference as _;
            let reference_type = reference.reference_type();
            if reference_type.is_flow() && !reference_type.is_indirect() && !flows.contains(&reference.to_address()) {
                flows.push(reference.to_address());
            }
        }
        if instruction.get_flow_override() == FlowOverride::Return && flows.len() == 1 {
            flows.clear();
        }
        if self.instruction_flows_cache.len() >= CACHE_SIZE {
            self.instruction_flows_cache.clear();
        }
        self.instruction_flows_cache.insert(addr, flows.clone());
        flows
    }

    // ------------------------------------------------------------------ call side effects

    /// Applies the effects of a call to `target` (clearing the return and killed-by-call
    /// varnodes, adjusting the stack pointer by the callee's purge, noting a no-return callee).
    ///
    /// Port of `handleFunctionSideEffects(Instruction, Address, TaskMonitor)`.
    fn handle_function_side_effects(
        &mut self,
        instruction: &Arc<dyn Instruction>,
        target: Option<&Address>,
        v_context: &mut VarnodeContext,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
    ) {
        let target_func = target.and_then(|t| self.get_function_at(t));
        let fall_thru_addr = instruction.get_fall_through();
        // if the call is right below this routine, ignore the call; otherwise clear out the
        // return and killed by call variables
        let is_fall_thru_call = match (&fall_thru_addr, target) {
            (Some(fall), Some(target)) => target.offset() == fall.offset(),
            _ => false,
        };
        if !is_fall_thru_call {
            // need to pass noAddress if don't know the target, in case evaluator wants to look
            // something up about the function
            let evaluated_target = target.cloned().unwrap_or_else(SpecialAddress::no_address);
            if self.check_for_param_refs
                && eval.evaluate_reference(
                    v_context,
                    &**instruction,
                    OpCode::Unimplemented as i32,
                    &evaluated_target,
                    0,
                    None,
                    RefType::UnconditionalCall,
                )
            {
                // put references on any register parameters with values in them.
                self.add_param_references(target_func.as_ref(), target, instruction, v_context, eval, monitor);
            }

            // clear out settings for any return variables
            let returns = match self.custom_return_varnodes(target_func.as_ref(), v_context) {
                Some(custom) => custom,
                None => v_context.get_return_varnode(target_func.as_ref()),
            };
            for varnode in returns {
                let bad = v_context.create_bad_varnode();
                v_context.put_value(Some(&varnode), Some(bad), false);
            }

            // clear out any killed by call variables
            for varnode in v_context.get_killed_varnodes(target_func.as_ref()) {
                let bad = v_context.create_bad_varnode();
                v_context.put_value(Some(&varnode), Some(bad), false);
            }
        }

        // inlined function, don't worry about it's function effects
        if target_func.as_ref().is_some_and(|f| f.is_inline()) {
            return;
        }

        if let Some(func) = &target_func {
            let no_return = {
                let functions = self.program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                functions.has_no_return(func.id())
            };
            if no_return {
                v_context.propogate_results(false);
            }
        }

        // Update the stack offset if necessary
        let Some(out_stack) = v_context.get_stack_varnode() else { return };
        let purge = self.get_function_purge(target_func.as_ref());
        // (user stack depth overrides, `addStackOverride`, are not ported: see the module docs)

        if purge == UNKNOWN_STACK_DEPTH_CHANGE || purge == INVALID_STACK_DEPTH_CHANGE {
            let mut cur_val = None;
            if let Some(fall_thru) = &fall_thru_addr {
                // find any flowing addresses to this location in hopes of finding a good stack
                // value right after this function from some other flow
                if let Some(stack_reg) = v_context.get_stack_register() {
                    for known_flow_to in v_context.get_known_flow_to_addresses(fall_thru) {
                        cur_val = v_context.get_register_varnode_value_at(&stack_reg, &known_flow_to, fall_thru, false);
                        if cur_val.is_some() {
                            break;
                        }
                    }
                }
            }
            if let Some(cur_val) = cur_val {
                v_context.put_value(Some(&out_stack), Some(cur_val), false);
            } else if instruction.get_length() != 1 {
                v_context.put_value(Some(&out_stack), None, false);
            }
        } else if purge != 0 {
            let purge_var = v_context.create_constant_varnode(i64::from(purge), out_stack.get_size());
            let val1 = v_context.get_varnode_value_signed(Some(&out_stack), true, Some(&mut *eval));
            let val2 = match val1 {
                Some(val1) => v_context.add(Some(&val1), Some(&purge_var), Some(&mut *eval)),
                None => None,
            };
            v_context.put_value(Some(&out_stack), val2, false);
        }
    }

    /// The storage a function in custom storage mode returns its value in: the storage the
    /// decompiler committed with its signature (`getReturnVarnode` with
    /// `Function.hasCustomVariableStorage`, whose return may have no storage at all). `None` for
    /// a function that is not in custom storage mode, or whose return is not in a register.
    ///
    /// A custom storage mode function whose return storage was not committed (a DWARF function:
    /// "its storage isn't typically specified in dwarf info") has the storage its calling
    /// convention assigns the return type, and none when it returns nothing.
    fn custom_return_varnodes(&self, function: Option<&FunctionRecord>, v_context: &mut VarnodeContext) -> Option<Vec<Varnode>> {
        let function = function?;
        let (output, return_type) = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            let committed = functions.committed_storage(function.id())?;
            if !committed.custom {
                return None;
            }
            (committed.output.clone(), functions.signature(function.id()).map(|s| s.return_type.clone()))
        };
        let Some(output) = output else {
            // no signature, or one that returns nothing: no storage
            let Some(return_type) = return_type.filter(|t| !t.is_void()) else { return Some(Vec::new()) };
            let conv = self.calling_convention_of(Some(function))?;
            return Some(self.dynamic_return_varnodes(&conv, &return_type));
        };
        if output.space != "register" {
            return None;
        }
        let space_id = v_context.get_address_space(&output.space, 0);
        Some(vec![v_context.create_varnode(output.offset as i64, space_id, output.size as i32)])
    }

    /// The model of `function`'s calling convention, or the compiler spec's default.
    pub(crate) fn calling_convention_of(&self, function: Option<&FunctionRecord>) -> Option<Arc<PrototypeModel>> {
        let spec = self.compiler_spec.as_ref()?;
        function
            .and_then(|f| f.calling_convention())
            .and_then(|name| spec.get_calling_convention(name))
            .or_else(|| spec.get_default_calling_convention())
    }

    /// Get/compute the purge size from the stack for `function` (the model's default when the
    /// function is unknown).
    ///
    /// Port of `getFunctionPurge(Program, Function)`: a function whose stack purge size is valid
    /// (`Function.isStackPurgeSizeValid`, which a thunk answers for the function it thunks) adds
    /// that purge to the calling convention's stack shift; any other function has an unknown depth.
    fn get_function_purge(&self, function: Option<&FunctionRecord>) -> i32 {
        let depth = function
            .and_then(|f| {
                let functions = self.program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                functions.stack_purge_size(f.id())
            })
            // `isStackPurgeSizeValid`: `getStackPurgeSize() <= 0xffffff` (the unknown and invalid
            // depth changes are far above it)
            .filter(|purge| *purge <= 0xff_ffff)
            .unwrap_or(UNKNOWN_STACK_DEPTH_CHANGE);
        let Some(model) = self.calling_convention_of(function) else {
            return UNKNOWN_STACK_DEPTH_CHANGE;
        };
        // Port of getDefaultStackDepthChange(prog, model, depth)
        let call_stack_mod = model.get_extrapop();
        let call_stack_shift = model.get_stackshift();
        if call_stack_mod != UNKNOWN_EXTRAPOP {
            return call_stack_shift;
        }
        if depth == UNKNOWN_STACK_DEPTH_CHANGE || depth == INVALID_STACK_DEPTH_CHANGE {
            return UNKNOWN_STACK_DEPTH_CHANGE;
        }
        call_stack_shift + depth
    }

    // ------------------------------------------------------------------ register values

    /// Get the constant or register relative value assigned to `reg` at `to_addr`.
    ///
    /// Note: this can only be called safely if the propagator records the start/end state;
    /// otherwise it just returns the current value, not the value at the given address.
    ///
    /// Port of `getRegisterValue(Address, Register)`.
    pub fn get_register_value(&self, to_addr: &Address, reg: &Register) -> Option<SymbolicValue> {
        let val = self.ctx().get_register_varnode_value_at(reg, &SpecialAddress::no_address(), to_addr, true);
        self.symbolic_value_of(val)
    }

    /// Get the constant or register relative value assigned to `reg` at `to_addr` after the
    /// instruction has executed.
    ///
    /// # Panics
    /// Panics if the propagator was created without `record_start_end_state` (Java throws
    /// `UnsupportedOperationException`).
    ///
    /// Port of `getEndRegisterValue(Address, Register)`.
    pub fn get_end_register_value(&self, to_addr: &Address, reg: &Register) -> Option<SymbolicValue> {
        let val = self.ctx().get_end_register_varnode_value(reg, &SpecialAddress::no_address(), to_addr, true);
        self.symbolic_value_of(val)
    }

    fn symbolic_value_of(&self, val: Option<crate::program::model::pcode::Varnode>) -> Option<SymbolicValue> {
        let val = val?;
        let context = self.ctx();
        if context.is_constant(Some(&val)) {
            return Some(SymbolicValue::new_constant(val.get_offset()));
        }
        let space = val.get_address().space().clone();
        if space.name().starts_with("track_") {
            return Some(SymbolicValue::new_constant(val.get_offset()));
        }
        let relative_reg = self.language.get_register_by_name(space.name())?;
        Some(SymbolicValue::new_relative(relative_reg, val.get_offset()))
    }

    /// A display-debugging representation of the value assigned to `reg` at `addr`. Do not depend
    /// on this; it will change.
    ///
    /// Port of `getRegisterValueRepresentation(Address, Register)`.
    pub fn get_register_value_representation(&self, addr: &Address, reg: &Register) -> String {
        let context = self.ctx();
        let Some(val) = context.get_register_varnode_value_at(reg, &SpecialAddress::no_address(), addr, true) else {
            return "-".to_string();
        };
        if val.is_constant() {
            return match context.get_register_value_from_to(reg, &SpecialAddress::no_address(), addr) {
                Some(value) => {
                    let bytes = value.to_bytes();
                    let half = bytes.len() / 2;
                    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
                    format!("RegisterValue({}): mask=0x{} value=0x{}", reg.name(), hex(&bytes[..half]), hex(&bytes[half..]))
                }
                None => "null".to_string(),
            };
        }
        let space = val.get_address().space().clone();
        if space.name().starts_with("track_") {
            return format!("{}+{:x}", reg.name(), val.get_offset());
        }
        if context.is_symbol(Some(&val)) {
            return format!("{} + {}", space.name(), val.get_offset());
        }
        "-".to_string()
    }

    /// Directly set the value of a register (typically a stack pointer) at the given address to
    /// point at offset zero of its own symbolic space, without running the flow-constants
    /// interpreter.
    ///
    /// Port of `setRegister(Address, Register)`.
    pub fn set_register(&mut self, addr: &Address, stack_reg: &Register) {
        let context = self.context.as_mut().expect("the propagator's context is in use by a running flow");
        context.flow_to_address(&SpecialAddress::no_address(), addr);
        let space_id = context.get_address_space(stack_reg.name(), stack_reg.bit_length());
        let vnode = context.create_varnode(0, space_id, stack_reg.bit_length() / 8);
        let register_varnode = context.get_register_varnode(stack_reg);
        context.put_value(Some(&register_varnode), Some(vnode), false);
        context.propogate_results(false);
        context.flow_end(addr);
    }

    // ------------------------------------------------------------------ options

    /// True if any branching instructions have been encountered.
    ///
    /// Port of `encounteredBranch()`.
    pub fn encountered_branch(&self) -> bool {
        self.hit_code_flow.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The flag [`encountered_branch`](Self::encountered_branch) reads, for an evaluator the
    /// propagator is running (which cannot borrow the propagator to ask).
    pub fn encountered_branch_handle(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.hit_code_flow)
    }

    /// True if the code ever read from an executable location.
    ///
    /// Port of `readExecutable()`.
    pub fn read_executable(&self) -> bool {
        self.read_executable_address
    }

    /// Enable/disable checking parameters for constant references.
    ///
    /// Port of `setParamRefCheck(boolean)`.
    pub fn set_param_ref_check(&mut self, check_param_refs_option: bool) {
        self.check_for_param_refs = check_param_refs_option;
    }

    /// Enable/disable creating param references for constants only if the function parameter is
    /// specified as a known pointer.
    ///
    /// Port of `setParamPointerRefCheck(boolean)`.
    pub fn set_param_pointer_ref_check(&mut self, check_param_refs_option: bool) {
        self.check_for_param_pointer_refs = check_param_refs_option;
    }

    /// Enable/disable checking returned values for constant references.
    ///
    /// Port of `setReturnRefCheck(boolean)`.
    pub fn set_return_ref_check(&mut self, check_return_refs_option: bool) {
        self.check_for_return_refs = check_return_refs_option;
    }

    /// Enable/disable checking stored values for constant references.
    ///
    /// Port of `setStoredRefCheck(boolean)`.
    pub fn set_stored_ref_check(&mut self, check_stored_refs_option: bool) {
        self.check_for_stored_refs = check_stored_refs_option;
    }
}

/// Hash of anything hashable, as an `i64` that is never `0` or `-1` (those mean "unset").
fn hash_of<T: Hash + ?Sized>(value: &T) -> i64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    let hash = hasher.finish() as i64;
    if hash == 0 || hash == -1 {
        1
    } else {
        hash
    }
}

#[cfg(test)]
mod tests;
