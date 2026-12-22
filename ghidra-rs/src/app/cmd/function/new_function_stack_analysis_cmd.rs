//! Port of `ghidra.app.cmd.function.NewFunctionStackAnalysisCmd`: finds the stack variables of
//! functions by flowing the stack pointer symbolically through each one
//! ([`SymbolicPropogator`]) and noting every operand that lands on a stack offset.
//!
//! For each function whose stack has no referenced variables yet (or with `force_processing`) the
//! command
//!
//! 1. flows the stack pointer from the entry point (`setRegister`, then `flowConstants`) with an
//!    evaluator that, for every operand the propagator resolves to a stack-pointer-relative
//!    address (and for an x86 `LEA` whose result is one), records a stack reference on the
//!    operand and *accumulates* a variable: an `undefinedN` of the size of the access, merged
//!    with any variable it overlaps;
//! 2. drops the variables that conflict with ones the user (or an importer) defined, adds the
//!    stack parameters it found if parameters are being created, and replaces the function's old
//!    default locals by the new ones.
//!
//! # Rust shape
//!
//! The function is a [`FunctionId`] in the program's
//! [`FunctionStore`](crate::program::database::function::FunctionStore); its variables and the
//! stack references that use them are its [`FunctionFrame`]. The propagator takes the evaluator
//! by `&mut` while it runs, so the evaluator collects the sorted variables and the new references
//! in itself and the command writes them to the frame once the flow is done; no store lock is
//! held during the flow.
//!
//! # Differences from Java
//!
//! * Stack references are recorded on the function's frame, not in the reference manager (the
//!   reference store holds memory references only): see
//!   [`FrameStackReference`](crate::program::database::function::FrameStackReference). The
//!   reference type Java derives from the operand (`RefTypeFactory.getDefaultStackRefType`) is
//!   therefore not recorded either.
//! * `getRefSize` reads the instruction's p-code (`get_pcode_with_overrides`) directly instead of
//!   through the propagator's cache, which the running flow owns.
//! * Stack parameters (`addStackParameters`) are written to the frame's parameter variables:
//!   the store has no function signature to replace, so Java's `replaceParameters` (and the
//!   storage-conflict retry with custom storage) reduce to replacing the frame's stack
//!   parameters. The variable-storage conflict check is [`stack_conflicts`], the stack-storage
//!   case of `VariableStorageConflicts`.
//! * The computed `purge` (the stack pointer's constant value at a terminal instruction) is
//!   returned by [`NewFunctionStackAnalysisCmd::create_stack_pointer_variables`] as in Java, which
//!   does not apply it to the function either.
//! * Stack parameters are added only when the function's signature source is neither IMPORTED nor
//!   USER_DEFINED, as in Java (the store records the source an applied signature came from).

use std::sync::Arc;

use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::program::database::function::{
    FrameDataType, FrameGeometry, FrameStackReference, FunctionFrame, FunctionId, StackVariable, StackVariableKind,
};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::lang::{CompilerSpec, ProcessorContextView, Register};
use crate::program::model::listing::{Instruction, OperandValue, Program};
use crate::program::model::pcode::{OpCode, Varnode};
use crate::program::model::symbol::SourceType;
use crate::program::util::context_evaluator::ContextEvaluator;
use crate::program::util::symbolic_propogator::SymbolicPropogator;
use crate::program::util::varnode_context::VarnodeContext;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `MAX_PARAM_OFFSET`: max size of the parameter reference space.
const MAX_PARAM_OFFSET: i32 = 2048;
/// `MAX_LOCAL_OFFSET`: max size of the local reference space.
const MAX_LOCAL_OFFSET: i32 = -(64 * 1024);
/// `X86_NAME`.
const X86_NAME: &str = "x86";

/// The command. Port of `NewFunctionStackAnalysisCmd`; see the module docs.
pub struct NewFunctionStackAnalysisCmd {
    base: BackgroundCommandBase,
    force_processing: bool,
    create_stack_params: bool,
    create_local_stack_vars: bool,
    entry_points: AddressSet,
}

impl NewFunctionStackAnalysisCmd {
    /// `NewFunctionStackAnalysisCmd(AddressSetView entries, boolean forceProcessing)`: create
    /// local variables, not parameters.
    pub fn new(entries: &dyn AddressSetView, force_processing: bool) -> Self {
        Self::with_options(entries, false, true, force_processing)
    }

    /// `NewFunctionStackAnalysisCmd(Address entry, boolean forceProcessing)`.
    pub fn for_entry(entry: &Address, force_processing: bool) -> Self {
        Self::with_options(&AddressSet::from_start_end(entry.clone(), entry.clone()), false, true, force_processing)
    }

    /// `NewFunctionStackAnalysisCmd(AddressSetView, boolean createStackParams, boolean
    /// createLocalStackVars, boolean forceProcessing)`.
    pub fn with_options(
        entries: &dyn AddressSetView,
        create_stack_params: bool,
        create_local_stack_vars: bool,
        force_processing: bool,
    ) -> Self {
        NewFunctionStackAnalysisCmd {
            base: BackgroundCommandBase::new("Create Function Stack Variables", true, true, false),
            force_processing,
            create_stack_params,
            create_local_stack_vars,
            entry_points: AddressSet::from_set(entries),
        }
    }

    /// `applyTo`: analyze the stack of every function whose entry point is in the entry set.
    /// False if the command was cancelled.
    pub fn apply(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        let is_x86 = Self::check_for_x86(program);

        let functions: Vec<FunctionId> = {
            let store = program.get_function_store();
            let store = store.read().unwrap_or_else(|p| p.into_inner());
            store.functions().filter(|f| self.entry_points.contains(f.entry())).map(|f| f.id()).collect()
        };
        let mut count = self.entry_points.num_addresses() as i64;
        // is this a bigger set, or individual function locations
        if self.entry_points.num_address_ranges() as i64 != count {
            let store = program.get_function_store();
            count = store.read().unwrap_or_else(|p| p.into_inner()).function_count() as i64;
        }
        monitor.initialize(count);

        for (index, id) in functions.into_iter().enumerate() {
            if monitor.is_cancelled() {
                break;
            }
            monitor.set_progress(index as i64 + 1);
            let name = {
                let store = program.get_function_store();
                let store = store.read().unwrap_or_else(|p| p.into_inner());
                store.function(id).map(|f| f.entry().to_string()).unwrap_or_default()
            };
            monitor.set_message(&format!("Stack {name}"));
            // a cancellation inside a function ends that function's analysis only, as in Java
            let _ = self.analyze_function(program, id, is_x86, monitor);
        }
        if monitor.is_cancelled() {
            self.base.set_status_msg("Function Stack analysis cancelled");
            return false;
        }
        true
    }

    /// `checkForX86`: an x86 program with a default pointer of 32 or fewer *bytes* (Java compares
    /// `getDefaultPointerSize()`, in bytes, against 32: true for every x86 program).
    fn check_for_x86(program: &ProgramDB) -> bool {
        program.get_language().processor_name().is_some_and(|name| name == X86_NAME)
            && Program::get_default_pointer_size(program) <= 32
    }

    /// `analyzeFunction`: build the function's stack frame from its stack references.
    fn analyze_function(
        &self,
        program: &ProgramDB,
        id: FunctionId,
        is_x86: bool,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        monitor.check_cancelled()?;
        // Java walks a stack of functions starting at `f`; only `f` is ever pushed, so the list
        // is `f` itself when it needs its stack looked at. A thunk has no stack of its own.
        let needs_analysis = {
            let store = program.get_function_store();
            let store = store.read().unwrap_or_else(|p| p.into_inner());
            let Some(record) = store.function(id) else { return Ok(()) };
            if record.is_thunk() {
                return Ok(());
            }
            // If the function has no references to stack or local variables, compute them.
            // (Later this should change to stack locked.)
            let frame = record.frame();
            let has_references = frame.variables().iter().any(|v| frame.has_references_to(v));
            self.force_processing || frame.variables().is_empty() || !has_references
        };
        if needs_analysis {
            monitor.check_cancelled()?;
            self.create_stack_pointer_variables(program, id, is_x86, monitor)?;
        }
        Ok(())
    }

    /// Create locals and parameters based on references involving purely the stack pointer.
    /// Pushes, pops and arithmetic manipulation of the stack pointer are tracked by the
    /// propagator. Returns the stack purge the flow computed (`createStackPointerVariables`).
    ///
    /// # Errors
    /// [`CancelledException`] when the monitor is cancelled during the flow.
    pub fn create_stack_pointer_variables(
        &self,
        program: &ProgramDB,
        id: FunctionId,
        is_x86: bool,
        monitor: &dyn TaskMonitor,
    ) -> Result<i32, CancelledException> {
        let Some(spec) = program.basic_compiler_spec() else { return Ok(0) };
        let Some(stack_reg) = spec.get_stack_pointer() else { return Ok(0) };
        let (entry, body, frame, calling_convention) = {
            let store = program.get_function_store();
            let store = store.read().unwrap_or_else(|p| p.into_inner());
            let Some(record) = store.function(id) else { return Ok(0) };
            (
                record.entry().clone(),
                record.body().clone(),
                record.frame().clone(),
                record.calling_convention().map(str::to_string),
            )
        };
        let geometry = program.frame_geometry(calling_convention.as_deref());

        let shared = Arc::new(program.shared_handle());
        let mut evaluator = StackEvaluator {
            program,
            shared: shared.clone(),
            stack_reg: stack_reg.clone(),
            is_x86,
            geometry,
            purge: 0,
            frame: frame.clone(),
            new_references: Vec::new(),
            sorted: Vec::new(),
            create_local_stack_vars: self.create_local_stack_vars,
            create_stack_params: self.create_stack_params,
        };
        // Add stack variables with undefined types to map to simplify merging
        evaluator.add_function_stack_variables_to_sorted_list(&frame);

        let mut sym_eval = SymbolicPropogator::with_options(shared, false);
        sym_eval.set_param_ref_check(false);
        sym_eval.set_return_ref_check(false);
        sym_eval.set_stored_ref_check(false);

        // set the stack pointer to be tracked, then follow all flows building up context; use
        // the context to fill out stack offsets on the operands that use them
        sym_eval.set_register(&entry, &stack_reg);
        sym_eval.flow_constants(&entry, Some(&body), &mut evaluator, true, monitor)?;

        let StackEvaluator { sorted, new_references, purge, .. } = evaluator;

        let store = program.get_function_store();
        let mut store = store.write().unwrap_or_else(|p| p.into_inner());
        let signature_cc = calling_convention.as_deref();
        let signature_source = store.signature_source(id);
        let Some(frame) = store.frame_mut(id) else { return Ok(purge) };
        for reference in new_references {
            frame.add_reference(reference);
        }
        if !sorted.is_empty() {
            let protected: Vec<StackVariable> =
                frame.variables().iter().filter(|v| is_protected_variable(v)).cloned().collect();
            let conflicts = stack_conflicts(&sorted, &protected);
            if signature_source != SourceType::Imported && signature_source != SourceType::UserDefined {
                add_stack_parameters(frame, &sorted, &conflicts, &geometry, program, signature_cc);
            }
            add_stack_local_variables(frame, &sorted, &conflicts);
        }
        Ok(purge)
    }
}

impl BackgroundCommand<ProgramDB> for NewFunctionStackAnalysisCmd {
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

/// `isProtectedVariable`: a variable analysis must not replace: not on the stack, with a defined
/// data type, or named by an importer or the user.
fn is_protected_variable(variable: &StackVariable) -> bool {
    !variable.is_undefined() || variable.source().is_higher_or_equal_priority_than(&SourceType::Imported)
}

/// `VariableStorageConflicts.isConflicted` for stack storage: which of the `sorted` variables
/// (which do not overlap one another) conflict with the `protected` ones. A variable of the same
/// kind, offset and length as a protected variable matches it and never conflicts; one that
/// overlaps a protected variable conflicts, and so does anything overlapping a conflicted
/// variable's storage in turn. A conflicted parameter pulls in every parameter, as in Java.
pub fn stack_conflicts(sorted: &[StackVariable], protected: &[StackVariable]) -> Vec<bool> {
    let mut remaining: Vec<&StackVariable> = protected.iter().collect();
    let mut matched = vec![false; sorted.len()];
    for (i, variable) in sorted.iter().enumerate() {
        if let Some(position) = remaining
            .iter()
            .position(|p| p.is_parameter() == variable.is_parameter() && p.offset() == variable.offset() && p.length() == variable.length())
        {
            remaining.remove(position);
            matched[i] = true;
        }
    }
    let mut conflicted = vec![false; sorted.len()];
    // the storage covered by what overlaps so far: the unmatched protected variables seed it
    let mut covered: Vec<(i32, i32)> = Vec::new();
    let mut changed = true;
    let mut protected_taken = vec![false; remaining.len()];
    while changed {
        changed = false;
        for (i, variable) in sorted.iter().enumerate() {
            if matched[i] || conflicted[i] {
                continue;
            }
            let overlaps_protected = remaining.iter().any(|p| p.intersects(variable));
            let overlaps_covered = covered.iter().any(|(lo, hi)| variable.offset() <= *hi && *lo <= variable.last_offset());
            if overlaps_protected || overlaps_covered {
                conflicted[i] = true;
                covered.push((variable.offset(), variable.last_offset()));
                changed = true;
                if variable.is_parameter() {
                    for (j, other) in sorted.iter().enumerate() {
                        if other.is_parameter() && !matched[j] && !conflicted[j] {
                            conflicted[j] = true;
                            covered.push((other.offset(), other.last_offset()));
                        }
                    }
                }
            }
        }
        // protected variables overlapping the covered storage join the overlap
        for (k, p) in remaining.iter().enumerate() {
            if !protected_taken[k] && covered.iter().any(|(lo, hi)| p.offset() <= *hi && *lo <= p.last_offset()) {
                protected_taken[k] = true;
                covered.push((p.offset(), p.last_offset()));
                changed = true;
            }
        }
    }
    conflicted
}

/// `addStackLocalVariables`: put the new locals in the frame, replacing the old default locals
/// they overlap, and skipping any that conflict with what is protected.
fn add_stack_local_variables(frame: &mut FunctionFrame, sorted: &[StackVariable], conflicts: &[bool]) {
    let unprotected_locals: Vec<i32> = frame
        .variables()
        .iter()
        .filter(|v| !v.is_parameter() && !is_protected_variable(v))
        .map(StackVariable::offset)
        .collect();
    let mut old_locals: Vec<StackVariable> =
        frame.variables().iter().filter(|v| unprotected_locals.contains(&v.offset())).cloned().collect();
    for (i, variable) in sorted.iter().enumerate() {
        if variable.is_parameter() || conflicts[i] {
            continue;
        }
        let overlapping: Vec<i32> = old_locals.iter().filter(|old| old.intersects(variable)).map(StackVariable::offset).collect();
        for offset in overlapping {
            frame.remove_variable(offset);
            old_locals.retain(|old| old.offset() != offset);
        }
        // skip the variable if it conflicts with a non-default variable
        let _ = frame.add_variable(variable.clone());
    }
}

/// `addStackParameters`: put the stack parameters found in the frame's parameter list, replacing
/// the old parameter at the same offset.
fn add_stack_parameters(
    frame: &mut FunctionFrame,
    sorted: &[StackVariable],
    conflicts: &[bool],
    geometry: &FrameGeometry,
    program: &ProgramDB,
    calling_convention: Option<&str>,
) {
    let count = sorted.len();
    // find the first parameter (growing negative: parameters sort last) or the last one
    let mut index: i64 = 0;
    while (index as usize) < count {
        let variable = &sorted[index as usize];
        if geometry.grows_negative && variable.is_parameter() {
            break;
        } else if !geometry.grows_negative && !variable.is_parameter() {
            index -= 1;
            break;
        }
        index += 1;
    }
    if index < 0 || index as usize == count {
        return; // no parameters found
    }
    let index = index as usize;

    let Some(spec) = program.basic_compiler_spec() else { return };
    let convention = calling_convention
        .and_then(|name| spec.get_calling_convention(name))
        .or_else(|| spec.get_default_calling_convention());
    let Some(convention) = convention else { return };
    // don't add parameters when the convention passes none on the stack
    if convention.get_stack_parameter_offset().is_none() {
        return;
    }

    let mut new_parameters: Vec<StackVariable> = Vec::new();
    if geometry.grows_negative {
        for i in index..count {
            if !conflicts[i] {
                new_parameters.push(sorted[i].clone());
            }
        }
    } else {
        for i in (0..=index).rev() {
            if !conflicts[i] {
                new_parameters.push(sorted[i].clone());
            }
        }
    }
    // the old parameters the new ones do not replace stay
    let mut parameters: Vec<StackVariable> = frame
        .parameters()
        .filter(|old| !new_parameters.iter().any(|new| new.offset() == old.offset()))
        .cloned()
        .collect();
    parameters.extend(new_parameters);
    parameters.sort_by_key(StackVariable::offset);
    frame.replace_parameters(parameters);
}

/// `extendOffset`: properly extend the stack offset for -/+.
fn extend_offset(offset: i64, bit_length: i32) -> i64 {
    let shift = 64 - bit_length;
    (offset << shift) >> shift
}

/// The evaluator `createStackPointerVariables` hands the propagator: the anonymous
/// `ContextEvaluatorAdapter` of Java plus the state its enclosing command holds
/// (`sortedVariables`, `purge`).
struct StackEvaluator<'p> {
    program: &'p ProgramDB,
    /// The program as the propagator holds it, to find the instruction in a delay slot.
    shared: Arc<ProgramDB>,
    stack_reg: Register,
    is_x86: bool,
    geometry: FrameGeometry,
    purge: i32,
    /// The function's frame as it was when the flow began, for the stack references already
    /// there.
    frame: FunctionFrame,
    /// The references this flow recorded.
    new_references: Vec<FrameStackReference>,
    /// `sortedVariables`: the candidate stack variables by ascending offset, no two overlapping.
    sorted: Vec<StackVariable>,
    create_local_stack_vars: bool,
    create_stack_params: bool,
}

impl StackEvaluator<'_> {
    /// `addFunctionStackVariablesToSortedList`: the function's unprotected stack variables, as
    /// new variables with no name.
    fn add_function_stack_variables_to_sorted_list(&mut self, frame: &FunctionFrame) {
        for variable in frame.variables() {
            if is_protected_variable(variable) {
                continue;
            }
            let copy = StackVariable::new(
                variable.kind(),
                variable.offset(),
                variable.length(),
                variable.data_type().clone(),
                SourceType::Default,
            );
            self.add_variable_to_sorted_list(copy);
        }
    }

    /// `addVariableToSortedList`: add a non-overlapping variable to the sorted list. The caller
    /// ensures no variable in the list conflicts with it.
    fn add_variable_to_sorted_list(&mut self, variable: StackVariable) {
        let index = self.sorted.partition_point(|v| v.offset() < variable.offset());
        self.sorted.insert(index, variable);
    }

    /// `getVariableContaining`: the index of the variable whose range includes `offset`.
    fn variable_containing(&self, offset: i32) -> Option<usize> {
        let index = self.sorted.partition_point(|v| v.offset() <= offset).checked_sub(1)?;
        (self.sorted[index].offset() + self.sorted[index].length() > offset).then_some(index)
    }

    /// `getVariablesIntersecting`: the indices of the variables that share a byte with
    /// `size` bytes at `offset`, ascending.
    fn variables_intersecting(&self, mut offset: i32, size: i32) -> Vec<usize> {
        let max_offset = offset + size - 1;
        let mut found = Vec::new();
        while offset <= max_offset {
            match self.variable_containing(offset) {
                Some(index) => {
                    found.push(index);
                    offset += self.sorted[index].length();
                }
                None => offset += 1,
            }
        }
        found
    }

    /// `accumulateVariable`: note an access of `ref_size` bytes at stack `offset`, merging it
    /// with the variables it overlaps.
    fn accumulate_variable(&mut self, offset: i32, ref_size: i32) {
        let size = if ref_size > 0 { ref_size } else { 1 };

        let param_offset = self.geometry.parameter_offset();
        let grows_negative = self.geometry.grows_negative;
        let is_param = (grows_negative && offset >= param_offset) || (!grows_negative && offset <= param_offset);

        // Check exclusion options
        if !self.create_local_stack_vars && !is_param {
            return;
        }
        if !self.create_stack_params && is_param {
            return;
        }

        let intersecting = self.variables_intersecting(offset, size);
        let (offset, length) = if let (Some(&first), Some(&last)) = (intersecting.first(), intersecting.last()) {
            let first_var = &self.sorted[first];
            if first_var.length() == size {
                return; // exact match
            }
            let end_offset = offset + size - 1;
            let last_var = &self.sorted[last];
            let mut min_offset = first_var.offset();
            let mut max_offset = last_var.offset() + last_var.length() - 1;
            // combine all intersecting variables into one
            for index in intersecting.iter().rev() {
                self.sorted.remove(*index);
            }
            min_offset = min_offset.min(offset);
            max_offset = max_offset.max(end_offset);
            (min_offset, (max_offset - min_offset).abs() + 1)
        } else {
            (offset, size)
        };

        // `new LocalVariableImpl(...)` -> `VariableStorage`: a stack varnode may not span the 0 offset (locals and
        // parameters stay separate), which throws InvalidInputException after the intersecting variables were merged
        // away; `defineFuncVariable` logs it and the stack reference stays.
        if offset < 0 && i64::from(-offset) < i64::from(length) {
            return;
        }
        let kind = if is_param { StackVariableKind::Parameter } else { StackVariableKind::Local };
        self.add_variable_to_sorted_list(StackVariable::new(
            kind,
            offset,
            length,
            FrameDataType::Undefined,
            SourceType::Default,
        ));
    }

    /// `getRefSize`: look at the result of the instruction's p-code to figure out the size of
    /// the stack access.
    fn get_ref_size(instr: &dyn Instruction) -> i32 {
        let pcode = instr.get_pcode_with_overrides(true);
        for op in pcode.iter().rev() {
            match op.get_opcode() {
                OpCode::Load => return op.get_output().map_or(0, Varnode::get_size),
                OpCode::Store => return op.get_input(2).map_or(0, Varnode::get_size),
                _ => {}
            }
        }
        0
    }

    /// `defineFuncVariable`: record a stack reference on the operand and accumulate the
    /// variable it uses.
    fn define_func_variable(&mut self, instr: &dyn Instruction, op_index: i32, stack_offset: i32) {
        let ref_size = Self::get_ref_size(instr);
        // don't create crazy offsets
        if stack_offset > MAX_PARAM_OFFSET || stack_offset < MAX_LOCAL_OFFSET {
            return;
        }
        let from = instr.get_min_address();

        // check if the operand already has a stack reference created
        let existing = self
            .frame
            .reference_at(&from, op_index)
            .or_else(|| self.new_references.iter().find(|r| r.from == from && r.op_index == op_index))
            .cloned();
        if let Some(reference) = existing {
            // the function's variables are only changed once the flow is done, so a reference
            // made earlier in this flow has no variable yet
            if self.frame.variable_containing(reference.offset).is_none() {
                self.accumulate_variable(reference.offset, ref_size);
            }
            return;
        }
        // any other primary reference on the operand stays as it is
        let has_other_reference = {
            let references = self.program.get_reference_store();
            let references = references.read().unwrap_or_else(|p| p.into_inner());
            references.primary_reference_from(&from, op_index).is_some()
        };
        if has_other_reference {
            return;
        }
        self.new_references.push(FrameStackReference { from, op_index, offset: stack_offset });
        self.accumulate_variable(stack_offset, ref_size);
    }

    /// `getStackOpIndex`: the operand of `instr` whose stack-pointer-relative value is `offset`.
    fn get_stack_op_index(&self, context: &VarnodeContext, instr: &dyn Instruction, offset: i32) -> i32 {
        for op_index in 0..instr.get_num_operands() {
            let objects = instr.get_op_objects(op_index);
            let mut local_offset: i32 = 0;
            for object in &objects {
                match object {
                    OperandValue::Register(register) => {
                        // check if any register is the stack pointer; if it is, the stack depth
                        // offset for the function is needed
                        let Some(vnode) = context.get_register_varnode_value(register) else { continue };
                        let space_name = vnode.get_address().space().name().to_string();
                        if space_name.starts_with("track_") || context.is_stack_space_name(&space_name) {
                            local_offset = local_offset.wrapping_add(vnode.get_offset() as i32);
                        } else {
                            continue;
                        }
                    }
                    OperandValue::Scalar(scalar) => {
                        local_offset = local_offset.wrapping_add(scalar.get_signed_value() as i32);
                    }
                    _ => continue,
                }
                if local_offset == offset {
                    return op_index;
                }
                if (local_offset & 0xffff) == offset {
                    return op_index;
                }
            }
        }
        -1
    }

    /// `checkForStackOffset`: if `address` is in a stack-pointer-relative space, define the
    /// variable the operand uses. An `op_index` of -1 is looked for among the operands.
    fn check_for_stack_offset(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn Instruction,
        address: &Address,
        mut op_index: i32,
    ) {
        let space_name = address.space().name().to_string();
        if !(space_name.starts_with("track_") || context.is_stack_space_name(&space_name)) {
            return;
        }
        let mut delay_slot: Option<Arc<dyn Instruction>> = None;
        if op_index == -1 {
            op_index = self.get_stack_op_index(context, instr, address.offset() as i32);
            // if didn't get the right opIndex, and has a delay slot, check for a good stack ref
            if op_index == -1 && instr.get_prototype().has_delay_slots() {
                // the propagator's instructions are built outside the listing, so their own `get_next` is empty
                let Some(next) = crate::program::util::symbolic_propogator::SymbolicPropogator::instruction_after(&self.shared, &instr.get_min_address())
                else {
                    return;
                };
                op_index = self.get_stack_op_index(context, &*next, address.offset() as i32);
                delay_slot = Some(next);
            }
        }
        if op_index == -1 {
            return;
        }
        let target: &dyn Instruction = delay_slot.as_deref().unwrap_or(instr);
        // if restoring the same value into the register, don't record the reference
        // (the POP EBP problem: only very few cases of this)
        if self.is_x86 && target.get_mnemonic_string() == "POP" {
            if let Some(register) = Instruction::get_register(target, op_index) {
                if register.name().contains("BP") {
                    return;
                }
            }
        }
        let extended_offset = extend_offset(address.offset(), self.stack_reg.bit_length());
        self.define_func_variable(target, op_index, extended_offset as i32);
    }
}

impl ContextEvaluator for StackEvaluator<'_> {
    fn evaluate_context_before(&mut self, _context: &mut VarnodeContext, _instr: &dyn Instruction) -> bool {
        false
    }

    fn evaluate_context(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        if instr.get_flow_type().is_terminal() {
            if let Some(value) = context.get_register_value(&self.stack_reg) {
                if let Some(signed) = value.signed_value() {
                    self.purge = signed as i32;
                }
            }
        }
        if self.is_x86 && instr.get_mnemonic_string() == "LEA" {
            if let Some(dest) = Instruction::get_register(instr, 0) {
                if let Some(value) = context.get_register_varnode_value(&dest) {
                    let address = value.get_address().clone();
                    self.check_for_stack_offset(context, instr, &address, 0);
                }
            }
        }
        false
    }

    fn evaluate_reference(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _pcodeop: i32,
        _address: &Address,
        _size: i32,
        _data_type: Option<&dyn crate::program::model::data::data_type::DataType>,
        _ref_type: crate::program::model::symbol::RefType,
    ) -> bool {
        false
    }

    fn evaluate_constant(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _pcodeop: i32,
        _constant: &Address,
        _size: i32,
        _data_type: Option<&dyn crate::program::model::data::data_type::DataType>,
        _ref_type: crate::program::model::symbol::RefType,
    ) -> Option<Address> {
        None
    }

    fn evaluate_destination(&mut self, _context: &mut VarnodeContext, _instruction: &dyn Instruction) -> bool {
        false
    }

    fn evaluate_return(
        &mut self,
        _ret_vn: &Varnode,
        _context: &mut VarnodeContext,
        _instruction: &dyn Instruction,
    ) -> bool {
        false
    }

    fn unknown_value(
        &mut self,
        _context: &mut VarnodeContext,
        _instruction: &dyn Instruction,
        _node: &Varnode,
    ) -> Option<i64> {
        None
    }

    fn follow_false_conditional_branches(&self) -> bool {
        true
    }

    fn evaluate_symbolic_reference(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction, address: &Address) -> bool {
        if instr.get_flow_type().is_terminal() {
            return false;
        }
        self.check_for_stack_offset(context, instr, address, -1);
        false
    }

    fn allow_access(&mut self, _context: &mut VarnodeContext, _addr: &Address) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
