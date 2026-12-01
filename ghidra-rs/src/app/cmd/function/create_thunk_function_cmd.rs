//! Port of `ghidra.app.cmd.function.CreateThunkFunctionCmd`: creating a thunk function, and
//! deciding whether the code at an address is a thunk.
//!
//! A thunk is a function whose whole job is to jump to (or call-and-return into) another
//! function. [`get_thunked_addr`] is Java's `getThunkedAddr`: it reads the first few
//! instructions at an address, checks their p-code for side effects (a store to memory, a
//! register read before it was set, a register set and never used) and reports where they end
//! up -- through a direct jump, or through a pointer (the GOT-style `jmp [rip+X]`).
//!
//! # Rust shape
//!
//! Java returns `Address.NO_ADDRESS` for "a thunk, but the target is not known"; here that is
//! [`ThunkTarget::Unknown`] inside an `Option` (`None` is Java's `null`, "not a thunk").
//! Functions are named by [`FunctionId`] in the program's
//! [`FunctionStore`](crate::program::database::function::FunctionStore) rather than held as
//! objects.
//!
//! # External functions
//!
//! A thunk can end at an external function. [`get_thunked_external_function_address`] is Java's
//! `getThunkedExternalFunctionAddress`: a lone global label in the EXTERNAL memory block (an
//! imported symbol that did not identify itself as a function) becomes an external function in
//! `<EXTERNAL>` -- or reuses the one of that name -- and the label is removed. A target in the
//! EXTERNAL block with no function gets a one-address thunk of its own (recursively), a target in
//! the `EXTERNAL` address space gets its location's function, and one outside program memory gets
//! the external function for that memory address (`getExternalFunction`).
//!
//! # Not ported
//!
//! * The `Symbol`-taking constructor (`referencedSymbol`): it only matters for external
//!   locations; a thunk to a function is made from its address.
//! * `resolveComputableFlow` is ported (`resolve_computable_flow`): a computed jump's target is
//!   found by constant propagation, which places the flow reference; an unresolvable thunk falls
//!   back to the first block's jump or call (`getFirstBlockJumpCall`), as Java does.
//! * `addSetRegisters`: registers holding a value at the entry point. Only processor-context
//!   registers have stored values in a [`ProgramDB`], and Java skips those, so the set is empty.
//! * The thunk function's default comment, never applied by Java's `applyTo` either.

use std::collections::HashSet;
use std::sync::Arc;

use crate::app::cmd::function::create_function_cmd::{
    function_at, function_containing, function_name, CreateFunctionCmd,
};
use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::program::database::function::{FunctionError, FunctionId};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::{FlowView, Instr, ProgramHandles};
use crate::program::model::block::basic_block_model;
use crate::program::model::block::SimpleBlockModel;
use crate::program::model::data::data_type::DataType;
use crate::program::model::lang::{ProcessorContextView, RegisterRef};
use crate::program::model::listing::{Instruction, Program, ProgramContext};
use crate::program::util::context_evaluator::ContextEvaluator;
use crate::program::util::context_evaluator_adapter::ContextEvaluatorAdapter;
use crate::program::util::symbolic_propogator::SymbolicPropogator;
use crate::program::util::varnode_context::VarnodeContext;
use crate::util::exception::CancelledException;
use crate::program::model::lang::language::Language;
use crate::program::model::listing::instruction_record::InstructionView;
use crate::program::model::listing::FlowOverride;
use crate::program::model::mem::Memory;
use crate::program::model::pcode::{OpCode, PcodeOp, Varnode};
use crate::program::database::external::ExternalStore;
use crate::program::model::symbol::{RefType, Reference, SourceType, SymbolTable, SymbolType};
use crate::util::task::TaskMonitor;

/// `CreateThunkFunctionCmd.MAX_NUMBER_OF_THUNKING_INSTRUCTIONS`.
const MAX_NUMBER_OF_THUNKING_INSTRUCTIONS: usize = 8;

/// `CreateThunkFunctionCmd.resolveComputableFlow`: flows constants from the start of the basic
/// block holding `location` and places the computed flow reference it finds (Java's
/// `ContextEvaluatorAdapter` lets the propagator make it by answering true from
/// `evaluateReference`), so that [`get_thunked_addr`] can read the target from it. The
/// propagation does not save its context.
///
/// Returns whether exactly one computed flow reference was found: that recovered a good thunk.
///
/// # Errors
/// [`CancelledException`] when the monitor is cancelled.
fn resolve_computable_flow(program: &ProgramDB, location: &Address, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
    let (isa_mode_switch, isa_mode) = {
        let context = program.get_program_context_store();
        let context = context.read().unwrap_or_else(|p| p.into_inner());
        (context.get_register("ISAModeSwitch"), context.get_register("ISA_MODE"))
    };

    // NOTE: Assumption, target address must be computable in single flow, or else isn't a thunk
    let model = basic_block_model::new(program);
    let Some(jump_block) = model.first_code_block_containing(location, monitor)? else { return Ok(false) };

    let mut propagator = SymbolicPropogator::with_options(Arc::new(program.shared_handle()), false);
    let mut eval = ThunkFlowEvaluator {
        adapter: ContextEvaluatorAdapter::new(),
        program,
        isa_mode_switch,
        isa_mode,
        found_count: 0,
    };
    // try to compute the thunk by flowing constants from the start of the block
    propagator.flow_constants(jump_block.first_start_address(), Some(jump_block.body()), &mut eval, false, monitor)?;

    // If added only one computed flow reference, then recovered a good thunk.
    Ok(eval.found_count == 1)
}

/// The anonymous `ContextEvaluatorAdapter` of `resolveComputableFlow`.
struct ThunkFlowEvaluator<'a> {
    adapter: ContextEvaluatorAdapter,
    program: &'a ProgramDB,
    isa_mode_switch: Option<RegisterRef>,
    isa_mode: Option<RegisterRef>,
    found_count: usize,
}

impl ThunkFlowEvaluator<'_> {
    /// `propogateCodeMode`: the `ISAModeSwitch` value, when the flow sets one, becomes the
    /// `ISA_MODE` context of the destination if no instruction is there yet.
    fn propogate_code_mode(&self, context: &mut VarnodeContext, addr: &Address) {
        let (Some(switch), Some(mode)) = (self.isa_mode_switch.as_ref(), self.isa_mode.as_ref()) else { return };
        let Some(value) = context.get_register_value(switch).and_then(|v| v.unsigned_value()) else { return };
        let has_instruction =
            self.program.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).instruction_at(addr).is_some();
        if has_instruction {
            return;
        }
        // a ContextChangeException is ignored
        let _ = self
            .program
            .get_program_context_store()
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .set_value(mode, addr, addr, Some(value as i128));
    }
}

impl ContextEvaluator for ThunkFlowEvaluator<'_> {
    fn evaluate_context_before(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        self.adapter.evaluate_context_before(context, instr)
    }

    fn evaluate_context(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        self.adapter.evaluate_context(context, instr)
    }

    fn evaluate_reference(
        &mut self,
        context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _pcodeop: i32,
        address: &Address,
        _size: i32,
        _data_type: Option<&dyn DataType>,
        ref_type: RefType,
    ) -> bool {
        // go ahead and place the reference, since it is a constant.
        if ref_type.is_computed() && ref_type.is_flow() && Program::get_memory(self.program).is_some_and(|m| m.contains(address)) {
            self.propogate_code_mode(context, address);
            self.found_count += 1;
            return true;
        }
        false
    }

    fn evaluate_constant(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn Instruction,
        pcodeop: i32,
        constant: &Address,
        size: i32,
        data_type: Option<&dyn DataType>,
        ref_type: RefType,
    ) -> Option<Address> {
        self.adapter.evaluate_constant(context, instr, pcodeop, constant, size, data_type, ref_type)
    }

    fn evaluate_destination(&mut self, context: &mut VarnodeContext, instruction: &dyn Instruction) -> bool {
        self.adapter.evaluate_destination(context, instruction)
    }

    fn evaluate_return(&mut self, ret_vn: &Varnode, context: &mut VarnodeContext, instruction: &dyn Instruction) -> bool {
        self.adapter.evaluate_return(ret_vn, context, instruction)
    }

    fn unknown_value(&mut self, context: &mut VarnodeContext, instruction: &dyn Instruction, node: &Varnode) -> Option<i64> {
        self.adapter.unknown_value(context, instruction, node)
    }

    fn follow_false_conditional_branches(&self) -> bool {
        self.adapter.follow_false_conditional_branches()
    }

    fn evaluate_symbolic_reference(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction, address: &Address) -> bool {
        self.adapter.evaluate_symbolic_reference(context, instr, address)
    }

    fn allow_access(&mut self, _context: &mut VarnodeContext, _addr: &Address) -> bool {
        true
    }
}

/// Where a thunk goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThunkTarget {
    /// The code is a thunk but its target is not known (Java's `Address.NO_ADDRESS`).
    Unknown,
    /// The address of the function the code thunks.
    Address(Address),
}

/// Command for creating a thunk function. Port of `CreateThunkFunctionCmd`; see the module docs.
pub struct CreateThunkFunctionCmd {
    base: BackgroundCommandBase,
    entry: Address,
    body: Option<AddressSet>,
    referenced_function_addr: Option<Address>,
    thunk_function: Option<FunctionId>,
    referenced_function: Option<FunctionId>,
    referring_thunk_addresses: Vec<Address>,
    check_for_side_effects: bool,
}

impl CreateThunkFunctionCmd {
    /// A command creating a thunk at `entry` to the function at `referenced_function_addr` (`None`
    /// finds it, as [`CreateThunkFunctionCmd::for_entry`] does). With no `body` and a function
    /// already at `entry`, that function is converted to a thunk; a function is created at the
    /// referenced address if there is none (see the module docs for the external case).
    /// `referring_thunk_addresses` are the thunks that led here, for circularity checks; `entry`
    /// is always added to them. Port of `CreateThunkFunctionCmd(Address, AddressSetView, Address,
    /// List<Address>)`.
    pub fn new(
        entry: Address,
        body: Option<AddressSet>,
        referenced_function_addr: Option<Address>,
        referring_thunk_addresses: &[Address],
    ) -> Self {
        let mut referring = referring_thunk_addresses.to_vec();
        if !referring.contains(&entry) {
            referring.push(entry.clone());
        }
        CreateThunkFunctionCmd {
            base: BackgroundCommandBase::new("Create Thunk Function", false, false, false),
            entry,
            body,
            referenced_function_addr,
            thunk_function: None,
            referenced_function: None,
            referring_thunk_addresses: referring,
            check_for_side_effects: true,
        }
    }

    /// A command creating a thunk at `entry` that works out what it thunks, optionally ignoring
    /// side effects. Port of `CreateThunkFunctionCmd(Address, boolean)`.
    pub fn for_entry(entry: Address, check_for_side_effects: bool) -> Self {
        let mut cmd = Self::new(entry, None, None, &[]);
        cmd.check_for_side_effects = check_for_side_effects;
        cmd
    }

    /// The function created (or converted) by the last successful application. Port of
    /// `getThunkFunction`.
    pub fn get_thunk_function(&self) -> Option<FunctionId> {
        self.thunk_function
    }

    /// The function the thunk refers to, after a successful application. Port of
    /// `getReferencedFunction`.
    pub fn get_referenced_function(&self) -> Option<FunctionId> {
        self.referenced_function
    }

    /// Port of `applyTo(Program, TaskMonitor)` for a [`ProgramDB`]; on failure the status message
    /// says why.
    pub fn apply(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        self.thunk_function = function_at(program, &self.entry).map(|f| f.id());
        if let Some(body) = &self.body {
            let overlapping = program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).functions_overlapping(body);
            for other in overlapping {
                if Some(other) != self.thunk_function {
                    let (name, entry) = function_name_and_entry(program, other);
                    self.base.set_status_msg(format!("Specified body overlaps existing function '{name}' at {entry}"));
                    return false;
                }
            }
        }

        let auto = self.referenced_function_addr.is_none();
        let Some(referenced) = self.resolve_referenced_function(auto, program, monitor) else {
            self.thunk_function = None;
            return false;
        };
        self.referenced_function = Some(referenced);
        let referenced_entry = function_entry(program, referenced);
        self.referenced_function_addr = Some(referenced_entry.clone());

        if let Some(thunk) = self.thunk_function {
            let result = program.get_function_store().write().unwrap_or_else(|p| p.into_inner()).set_thunked_function(thunk, Some(referenced));
            if let Err(FunctionError::IllegalArgument(msg)) = result {
                self.base.set_status_msg(format!("Invalid thunked function specified: {msg}"));
                return false;
            }
            if let Some(body) = &self.body {
                let result = program.get_function_store().write().unwrap_or_else(|p| p.into_inner()).set_body(thunk, body);
                if let Err(e) = result {
                    self.base.set_status_msg(format!("Specified body overlaps existing function(s): {e}"));
                    return false;
                }
            }
            return true;
        }

        if function_containing(program, &self.entry).is_some() {
            self.base.set_status_msg("Thunk function entry contained within another function");
            return false;
        }

        let body = match self.body.take() {
            None => match self.compute_thunk_body(program) {
                Some(body) => body,
                None => return false,
            },
            Some(body) if body.contains(&referenced_entry) => {
                // only the simple cases of fixing the body are handled, as in Java
                let referenced_body = function_body(program, referenced);
                let body = body.subtract(&referenced_body);
                if body.num_address_ranges() != 1 || !body.contains(&self.entry) {
                    return false;
                }
                body
            }
            Some(body) => body,
        };

        let (name, source) = {
            let symbols = program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            match symbols.stored_primary_symbol(&self.entry).ok().flatten() {
                Some(symbol) => (symbol.get_name().to_string(), symbol.get_source()),
                None => (String::new(), SourceType::Default),
            }
        };
        match program.create_thunk_function(&name, &self.entry, &body, referenced, source) {
            Ok(id) => {
                self.thunk_function = Some(id);
                true
            }
            Err(FunctionError::Overlap(e)) => {
                self.base.set_status_msg(format!("Specified body overlaps existing function(s): {e}"));
                false
            }
            Err(e) => {
                self.base.set_status_msg(e.to_string());
                false
            }
        }
    }

    /// `computeThunkBody`: the entry address itself in the EXTERNAL block, else the single instruction
    /// at the entry, when it is a jump or call-return.
    fn compute_thunk_body(&mut self, program: &ProgramDB) -> Option<AddressSet> {
        if program.is_external_block_address(&self.entry) {
            return Some(AddressSet::from_start_end(self.entry.clone(), self.entry.clone()));
        }
        let handles = ProgramHandles::of(program);
        let view = handles.lock();
        let Some(instr) = view.instruction_at(&self.entry) else { return None };
        if matches!(
            instr.flow_type,
            RefType::UnconditionalJump | RefType::ComputedJump | RefType::ComputedCallTerminator | RefType::CallTerminator
        ) {
            return Some(AddressSet::from_start_end(instr.min, instr.max));
        }
        self.base.set_status_msg("Must specify thunk function body");
        None
    }

    /// `getReferencedFunction(boolean, Program, TaskMonitor)`: the function this thunk refers to, creating it when the address
    /// holds code but no function.
    fn resolve_referenced_function(&mut self, auto_thunk_ok: bool, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Option<FunctionId> {
        let language = program.get_language();
        if self.referenced_function_addr.is_none() && auto_thunk_ok {
            // first try to get the address that is already there
            let mut addr = get_thunked_external_function_address(program, &self.entry);
            if addr.is_none() {
                addr = match get_thunked_addr(program, &self.entry, self.check_for_side_effects) {
                    Some(ThunkTarget::Address(a)) => Some(a),
                    _ => None,
                };
                // if can't get an address, try to calculate it
                if addr.is_none() {
                    match resolve_computable_flow(program, &self.entry, monitor) {
                        Ok(true) => {
                            addr = match get_thunked_addr(program, &self.entry, self.check_for_side_effects) {
                                Some(ThunkTarget::Address(a)) => Some(a),
                                _ => None,
                            };
                        }
                        Ok(false) => {}
                        // a cancel stops the command
                        Err(_) => return None,
                    }
                }
            }
            // if still no thunk address, grab the first basic block and the call/jump at its end
            if addr.is_none() {
                addr = self.first_block_jump_call(program, monitor);
            }
            self.referenced_function_addr = addr;
        } else if let Some(addr) = self.referenced_function_addr.take() {
            // ignore the low bit for certain languages (e.g., Thumb)
            self.referenced_function_addr = Some(normalized_disassembly_address(language.as_ref(), addr));
        }

        let Some(target) = self.referenced_function_addr.clone() else {
            self.base.set_status_msg(format!("Failed to create thunk at {}: unable to find thunked function", self.entry));
            return None;
        };

        let mut existing = function_at(program, &target).map(|f| f.id());
        if existing.is_none() && program.is_external_block_address(&target) {
            // a target in the EXTERNAL block: attempt to create a thunk function for it
            let mut external_thunk = CreateThunkFunctionCmd::for_entry(target.clone(), false);
            if external_thunk.apply(program, monitor) {
                existing = external_thunk.get_thunk_function();
            }
        }
        if let Some(id) = existing {
            // no circular thunking allowed
            if function_entry(program, id) == self.entry {
                self.base.set_status_msg("Invalid referenced function: circular reference");
                return None;
            }
            return Some(id);
        }

        if target.is_external_address() {
            // convert the external location to a function
            let location = {
                let externals = program.get_external_store();
                let externals = externals.read().unwrap_or_else(|p| p.into_inner());
                externals.location_at(&target).ok().flatten().map(|l| l.id())
            };
            return location.and_then(|location| program.create_ext_location_function(location).ok());
        }
        if !target.is_memory_address() {
            self.base.set_status_msg("Referenced address/symbol is not a valid memory location");
            return None;
        }
        let in_memory = program.get_memory().read().unwrap_or_else(|p| p.into_inner()).contains(&target);
        if !in_memory {
            return match program.external_function_for_address(&target) {
                Ok(id) => Some(id),
                Err(e) => {
                    self.base.set_status_msg(format!("Failed to create thunk at {}: {e}", self.entry));
                    None
                }
            };
        }

        let has_instruction = program.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).instruction_at(&target).is_some();
        if function_containing(program, &target).is_some() || !has_instruction {
            self.base.set_status_msg("Invalid referenced function entry address");
            return None;
        }

        if self.referring_thunk_addresses.contains(&target) {
            self.base.set_status_msg("Invalid referenced function: circular reference");
            return None;
        }

        let mut create = CreateFunctionCmd::for_thunk_target(target.clone(), self.referring_thunk_addresses.clone());
        if create.apply(program, monitor) {
            return create.get_function();
        }
        self.base.set_status_msg(format!(
            "Failed to create thunk at {}: unable to create thunked-function at {}",
            self.entry, target
        ));
        None
    }

    /// `getFirstBlockJumpCall`: the destination of the first block's unconditional jump or call.
    fn first_block_jump_call(&self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Option<Address> {
        let model = SimpleBlockModel::new(program);
        let block = model.code_block_at(&self.entry, monitor).ok().flatten()?;
        let destinations = model.destinations(&block, monitor).ok()?;
        destinations
            .iter()
            .find(|d| (d.flow_type.is_call() || d.flow_type.is_jump()) && d.flow_type.is_unconditional())
            .map(|d| d.destination_address().clone())
    }
}

impl BackgroundCommand<ProgramDB> for CreateThunkFunctionCmd {
    fn base(&self) -> &BackgroundCommandBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BackgroundCommandBase {
        &mut self.base
    }

    fn apply_to(&mut self, obj: &mut ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        self.apply(obj, monitor)
    }
}

/// Port of `CreateThunkFunctionCmd.getThunkedExternalFunctionAddress`: converts a lone global
/// label in the reserved EXTERNAL block to an external function that can be thunked. This may be
/// necessary when a loaded symbol failed to identify itself as a function.
///
/// When a suitable external symbol is found or created the original label at `entry` is removed.
/// The external symbol is the one of the label's name in a library (an `<EXTERNAL>` function is
/// created when there is none); several such symbols are ambiguous and give `None`. Returns the
/// external function's address, or `None` when `entry` is not in the EXTERNAL block, holds
/// anything but one non-dynamic global label, or the external function cannot be made.
pub fn get_thunked_external_function_address(program: &ProgramDB, entry: &Address) -> Option<Address> {
    if !program.is_external_block_address(entry) {
        return None;
    }
    let (name, source) = {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        let found = symbols.get_symbols(entry).ok()?;
        let [symbol] = found.as_slice() else { return None };
        if symbol.is_dynamic() || symbol.get_symbol_type() != SymbolType::Label || !symbol.is_global() {
            return None;
        }
        (symbol.get_name().to_string(), symbol.get_source())
    };

    // only external symbols directly in a library are considered
    let existing: Vec<u32> = {
        let externals = program.get_external_store();
        let externals = externals.read().unwrap_or_else(|p| p.into_inner());
        externals
            .locations()
            .filter(|l| externals.display_name(l.id()).as_deref() == Some(name.as_str()))
            .map(|l| l.ext_addr())
            .collect()
    };
    let ext_addr = match existing.as_slice() {
        [] => {
            let (location, _) = program.add_ext_function(None, &name, source).ok()?;
            let externals = program.get_external_store();
            let externals = externals.read().unwrap_or_else(|p| p.into_inner());
            externals.location(location)?.ext_addr()
        }
        [only] => *only,
        // multiple ambiguous external symbols - can't decide
        _ => return None,
    };

    // remove the original symbol from the EXTERNAL block
    let symbols = program.get_symbol_table();
    let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
    let label = symbols.get_symbols(entry).ok()?.into_iter().next()?;
    symbols.remove_symbol_special(&*label);
    Some(ExternalStore::external_address(ext_addr))
}

/// `PseudoDisassembler.getNormalizedDisassemblyAddress`: the low bit of a code address is a mode
/// flag in languages that have the `LowBitCodeMode` register (Thumb).
fn normalized_disassembly_address(language: &dyn Language, addr: Address) -> Address {
    if addr.is_memory_address() && addr.offset() & 1 == 1 && language.get_register_by_name("LowBitCodeMode").is_some() {
        Address::new(addr.space().clone(), addr.offset() & !1)
    } else {
        addr
    }
}

fn function_entry(program: &ProgramDB, id: FunctionId) -> Address {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    functions.function(id).map(|f| f.entry().clone()).expect("function exists")
}

fn function_body(program: &ProgramDB, id: FunctionId) -> AddressSet {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    functions.function(id).map(|f| f.body().clone()).expect("function exists")
}

fn function_name_and_entry(program: &ProgramDB, id: FunctionId) -> (String, Address) {
    (function_name(program, id).unwrap_or_default(), function_entry(program, id))
}

/// Port of `CreateThunkFunctionCmd.isThunk(Program, Function)`: whether the code at the
/// function's entry point is a thunk.
pub fn is_thunk(program: &ProgramDB, entry: &Address) -> bool {
    get_thunked_addr(program, entry, true).is_some()
}

/// If the code starting at `entry` is a thunk, where it goes; `None` if it is not one. Port of
/// `getThunkedAddr(Program, Address)` (side effects are checked).
pub fn get_thunked_addr_checked(program: &ProgramDB, entry: &Address) -> Option<ThunkTarget> {
    get_thunked_addr(program, entry, true)
}

/// The address that the code at `entry` would thunk, if it is a valid thunk: a jump, or a call
/// that returns, reached within a few instructions with nothing else of effect in between.
/// `check_for_side_effects` requires that no memory is written and no register is left set or
/// read unset. Port of `getThunkedAddr(Program, Address, boolean)`.
pub fn get_thunked_addr(program: &ProgramDB, entry: &Address, check_for_side_effects: bool) -> Option<ThunkTarget> {
    let handles = ProgramHandles::of(program);
    let view = handles.lock();
    let memory = handles.memory().clone();
    let probe = Probe { view: &view, memory: memory.as_ref() };
    let language = program.get_language();

    let mut instr = view.instruction_at(entry);
    // an instruction with no p-code (x86 ENDBR64): assume fallthrough and look at the next one
    if let Some(i) = &instr {
        if probe.pcode(i).is_empty() {
            instr = view.instruction_after(entry);
        }
    }
    let first = instr.clone()?;

    // a single jump or call-return is a thunk
    if let Some(simple) = probe.simple_flow(&first) {
        return Some(ThunkTarget::Address(simple));
    }

    // 8-bit registers are normally flag registers; for 16-bit address spaces the registers may be
    // too small, so don't allow non-use of an 8-bit register
    let allow_8bit_non_use = language.get_default_space().size() > 16;

    let set_at_start_registers: HashSet<Varnode> = HashSet::new();
    let mut set_registers: HashSet<Varnode> = HashSet::new();
    let mut used_registers: HashSet<Varnode> = HashSet::new();

    let mut num_instr = 1;
    let mut current = Some(first);
    while let Some(instr) = current.take() {
        if num_instr > MAX_NUMBER_OF_THUNKING_INSTRUCTIONS {
            break;
        }
        num_instr += 1;
        let flow_type = instr.flow_type;

        // keep track of register reads and writes to find side effects; a store is never allowed
        for op in probe.pcode(&instr) {
            if check_for_side_effects && op.get_opcode() == OpCode::Store {
                return None;
            }
            if check_for_side_effects
                && !add_register_usage(language.as_ref(), &set_at_start_registers, &mut set_registers, &mut used_registers, &op, allow_8bit_non_use)
            {
                return None;
            }
        }

        // an instruction with a delay slot is really a branch
        if instr.flow_type.is_fallthrough() && instr.has_fallthrough && instr.delay_slot_depth == 0 {
            current = instr.fall_through.as_ref().and_then(|a| view.instruction_at(a));
            continue;
        }

        // keep going if the flow target is right below: a simple local branch
        if let Some(target) = probe.local_branch(&instr, flow_type) {
            current = view.instruction_at(&target);
            continue;
        }

        // reached a flow, end of the line
        return flowing_addr_from_final_state(
            language.as_ref(),
            &probe,
            &instr,
            flow_type,
            check_for_side_effects,
            &mut set_registers,
            &mut used_registers,
        );
    }
    None
}

/// An instruction's p-code and flows, read against the locked stores.
struct Probe<'a, 'g> {
    view: &'a FlowView<'g>,
    memory: &'a dyn Memory,
}

impl Probe<'_, '_> {
    fn pcode(&self, instr: &Instr) -> Vec<PcodeOp> {
        let snapshot = self.view.listing.snapshot(instr.id, self.memory);
        InstructionView::new(self.view.listing.record(instr.id), &snapshot).pcode(None)
    }

    /// `Instruction.getFlows`: the targets of the flow references, other than indirect ones.
    fn flows(&self, instr: &Instr) -> Vec<Address> {
        let refs = self.view.references.flow_references_from(&instr.min);
        let mut flows: Vec<Address> = Vec::new();
        for r in refs {
            if !r.reference_type().is_indirect() && !flows.contains(&r.to_address()) {
                flows.push(r.to_address());
            }
        }
        if self.view.listing.record(instr.id).flow_override() == FlowOverride::Return && flows.len() == 1 {
            return Vec::new();
        }
        flows
    }

    /// `getSimpleFlow`: the target of a lone unconditional jump, or call that terminates.
    fn simple_flow(&self, instr: &Instr) -> Option<Address> {
        let flow_type = instr.flow_type;
        if instr.delay_slot_depth == 0
            && !flow_type.is_conditional()
            && (flow_type.is_jump() || (flow_type.is_call() && flow_type.is_terminal()))
        {
            let flows = self.flows(instr);
            if flows.len() == 1 {
                return flows.into_iter().next();
            }
        }
        None
    }

    /// `isLocalBranch`: an unconditional jump at most 8 bytes away within the address space, which
    /// allows for an embedded address or a mini-thunk to another thunk. The branch target.
    fn local_branch(&self, instr: &Instr, flow_type: RefType) -> Option<Address> {
        if !flow_type.is_jump() || flow_type.is_conditional() {
            return None;
        }
        let flows = self.flows(instr);
        if flows.len() != 1 || !instr.min.same_address_space(&flows[0]) {
            return None;
        }
        (flows[0].subtract(&instr.min).abs() <= 8).then(|| flows[0].clone())
    }

    /// `getFlowingAddress`: the single flow destination from an instruction's references.
    fn flowing_address(&self, instr: &Instr) -> Option<ThunkTarget> {
        let mut flow_ref = None;
        let mut data_ref = None;
        for reference in self.view.references_from(&instr.min) {
            let ref_type = reference.reference_type();
            if ref_type.is_data() {
                data_ref = Some(reference);
                continue;
            }
            if !ref_type.is_flow() {
                continue;
            }
            if flow_ref.is_some() {
                return None; // can't handle multiple flow references
            }
            flow_ref = Some(reference);
        }
        let flow_ref = flow_ref.or(data_ref);
        if let Some(flow_ref) = flow_ref {
            let ref_type = flow_ref.reference_type();
            if ref_type.is_data() || ref_type.is_indirect() {
                // some references are INDIRECT: flow via a pointer
                let from_pointer = self.view.references_from(&flow_ref.to_address());
                if from_pointer.len() == 1 && from_pointer[0].reference_type() == RefType::Data {
                    return Some(ThunkTarget::Address(from_pointer[0].to_address()));
                }
                return None; // can't use indirection in a single flow
            }
            return Some(ThunkTarget::Address(flow_ref.to_address()));
        }
        // it would have been a thunk, so signal that it was
        Some(ThunkTarget::Unknown)
    }
}

/// `getFlowingAddrFromFinalState`.
fn flowing_addr_from_final_state(
    language: &dyn Language,
    probe: &Probe<'_, '_>,
    instr: &Instr,
    flow_type: RefType,
    check_for_side_effects: bool,
    set_registers: &mut HashSet<Varnode>,
    used_registers: &mut HashSet<Varnode>,
) -> Option<ThunkTarget> {
    let is_jump = flow_type.is_jump();
    let is_call = flow_type.is_call();
    let is_conditional = flow_type.is_conditional();

    // only jump and call are allowed, and no conditional jumps
    if !(is_jump || is_call) || (is_jump && is_conditional) {
        return None;
    }
    if is_call {
        // any conditional call has side effects
        if is_conditional && check_for_side_effects {
            return None;
        }
        // CALL_TERMINATOR and COMPUTED_CALL_TERMINATOR are fine; a simple call has side effects
        if !flow_type.is_terminal()
            && matches!(flow_type, RefType::ComputedCall | RefType::UnconditionalCall)
            && check_for_side_effects
        {
            return None;
        }
    }

    // the program counter is assumed to be used
    if let Some(pc) = language.get_program_counter() {
        used_registers.insert(Varnode::new(pc.address().clone(), pc.minimum_byte_size()));
    }
    set_registers.retain(|v| !used_registers.contains(v));

    // the set registers must all be hidden, meaning don't care
    set_registers.retain(|v| match language.get_register_at(v.get_address(), v.get_size()) {
        // the register access could have fallen in the middle of a register: no register there
        Some(reg) => !reg.is_hidden(),
        None => true,
    });

    if !check_for_side_effects || set_registers.is_empty() {
        return probe.flowing_address(instr);
    }
    None
}

/// `addRegisterUsage`: records the registers `op` reads and writes, false when it reads a
/// register that was never set.
fn add_register_usage(
    language: &dyn Language,
    set_at_start_registers: &HashSet<Varnode>,
    set_registers: &mut HashSet<Varnode>,
    used_registers: &mut HashSet<Varnode>,
    op: &PcodeOp,
    allow_8bit_non_use: bool,
) -> bool {
    let output = op.get_output();
    if op.get_opcode() == OpCode::Copy {
        if let Some(output) = output {
            // copying to a memory address is an unknown output
            if output.is_address() {
                return false;
            }
            // a copy onto itself is a NOP
            if op.get_input(0).is_some_and(|i| i == output) {
                return true;
            }
        }
    }

    for input in op.get_inputs() {
        // scalars and memory loads are fine; a register must have been set
        if input.is_register() {
            if (!allow_8bit_non_use || input.get_size() > 1)
                && !contains_register(language, set_registers, input)
                && !contains_register(language, set_at_start_registers, input)
            {
                return false;
            }
            // it doesn't count as use if the sizes aren't equivalent: some instructions set flags
            // as a side effect
            if output.is_none_or(|o| o.get_size() >= input.get_size()) {
                used_registers.insert(input.clone());
            }
        }
    }

    if let Some(output) = output {
        if output.is_register() && (!allow_8bit_non_use || output.get_size() > 1) {
            set_registers.insert(output.clone());
            // it was set, so it needs a new use
            used_registers.remove(output);
        }
    }
    true
}

/// `containsRegister`: whether `set_registers` holds the varnode or its parent register.
fn contains_register(language: &dyn Language, set_registers: &HashSet<Varnode>, register: &Varnode) -> bool {
    if set_registers.contains(register) {
        return true;
    }
    let Some(reg) = language.get_register_at(register.get_address(), register.get_size()) else {
        return false;
    };
    let Some(parent) = reg.parent_register() else { return false };
    set_registers.contains(&Varnode::new(parent.address().clone(), parent.bit_length() / 8))
}

